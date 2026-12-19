//! Edge chunk cache for ranged reads, backed by the Workers Cache API.
//!
//! [`ChunkCache`] executes the plan from [`multistore::chunk_cache`]: a ranged
//! `GET` on a cacheable bucket (one whose [`ForwardRequest::cache_key`] is set)
//! is answered from aligned chunks in the data center's cache, and only the
//! missing chunks are fetched from the backend. Read the core module's docs for
//! what is cached and why; this module covers the Workers specifics:
//!
//! * Chunks and manifests are stored with `cache.put` as plain `200`s under
//!   synthetic URLs, with a `Cache-Control: max-age` TTL.
//! * A chunk is read with a `Range` header on `cache.match`, so the Cache API
//!   returns only the slice the client asked for.
//! * Cache writes happen after the response is built. With a
//!   [`worker::Context`] ([`ChunkCache::with_context`]) they run in
//!   `waitUntil` and never delay the client; without one they are spawned
//!   best-effort and may be cut short when the response completes.
//! * The Cache API is per data center: a chunk cached in one location is not
//!   visible in another.
//!
//! Cache failures never fail a request: a read that can't be served from the
//! cache falls back to the ordinary backend fetch.

use crate::headers::WsHeaders;
use crate::response::headermap_from_js;
use futures::future::join_all;
use http::HeaderMap;
use js_sys::Uint8Array;
use multistore::backend::ForwardResponse;
use multistore::chunk_cache::{
    cacheable_range, missing_runs, ByteRange, CacheStatus, ChunkCacheConfig, ObjectManifest,
};
use multistore::route_handler::ForwardRequest;
use std::future::Future;
use std::sync::Arc;
use wasm_bindgen_futures::JsFuture;

/// Chunk-aligned edge cache for ranged object reads.
///
/// Enable it on a [`WorkerBackend`](crate::WorkerBackend) with
/// [`WorkerBackend::with_chunk_cache`](crate::WorkerBackend::with_chunk_cache).
/// It applies only to reads the gateway marked cacheable (see
/// [`BucketConfig::cacheable`](multistore::types::BucketConfig::cacheable)), so
/// the integrator decides per bucket which content may be shared.
///
/// ```rust,ignore
/// let ctx = Arc::new(ctx);
/// let backend = WorkerBackend::default().with_chunk_cache(
///     ChunkCache::new(ChunkCacheConfig::default()).with_context(ctx.clone()),
/// );
/// ```
#[derive(Clone)]
pub struct ChunkCache {
    config: ChunkCacheConfig,
    ctx: Option<Arc<worker::Context>>,
}

/// What [`WorkerBackend::forward`](crate::WorkerBackend) does after asking the cache.
pub(crate) enum Outcome {
    /// The cache built the response.
    Served(ForwardResponse<web_sys::Response>),
    /// Forward as usual, then record the object's manifest from the response,
    /// so the next read of it can be served from chunks.
    Learn,
    /// Forward as usual.
    Bypass,
}

/// Why a cached read fell back to the backend.
enum Fallback {
    /// The object changed (or vanished) since its manifest was cached.
    Stale,
    /// The cache or backend misbehaved; logged, then forwarded as usual.
    Failed(String),
}

impl ChunkCache {
    /// A chunk cache with `config`'s chunk size, range limit and TTLs.
    pub fn new(config: ChunkCacheConfig) -> Self {
        Self { config, ctx: None }
    }

    /// Run cache writes in this request's `waitUntil`, after the response is
    /// sent. Strongly recommended: without it, writes race the response.
    pub fn with_context(mut self, ctx: Arc<worker::Context>) -> Self {
        self.ctx = Some(ctx);
        self
    }

    /// Serve `request` (a `GET` for `content_key`) from the cache if it can.
    pub(crate) async fn serve(&self, request: &ForwardRequest, content_key: &str) -> Outcome {
        let Some(wanted) = cacheable_range(&request.headers) else {
            return Outcome::Bypass;
        };
        let cache = worker::Cache::default();
        let manifest_key = self.config.manifest_key(content_key);

        let Some(manifest) = self.manifest(&cache, &manifest_key).await else {
            // Without a manifest the size is unknown, so only a bounded range
            // can be aligned. Suffix and open ranges (a Parquet footer read)
            // go to the backend once, and teach us the size for next time.
            return match wanted.bounded() {
                Some(bound) if self.config.within_limit(bound) => {
                    match self.serve_cold(request, content_key, wanted, bound).await {
                        Ok(Some(resp)) => Outcome::Served(resp),
                        Ok(None) => Outcome::Bypass,
                        Err(fallback) => self.fall_back(fallback),
                    }
                }
                _ => Outcome::Learn,
            };
        };

        if manifest.encoded {
            return Outcome::Bypass;
        }
        let Some(range) = wanted.resolve(manifest.size) else {
            return Outcome::Bypass;
        };
        if !self.config.within_limit(range) {
            return Outcome::Bypass;
        }
        match self
            .serve_known(&cache, request, content_key, &manifest, range)
            .await
        {
            Ok(resp) => Outcome::Served(resp),
            Err(fallback) => self.fall_back(fallback),
        }
    }

    /// Record `content_key`'s manifest from a backend response to a forwarded
    /// ranged read: replace it if the response carries one, drop it if the
    /// object is gone.
    pub(crate) fn learn(&self, content_key: &str, status: u16, headers: &HeaderMap) {
        if let Some((manifest, _)) = ObjectManifest::from_partial_response(status, headers) {
            self.put_manifest(content_key, &manifest);
        } else if status == 404 {
            let key = self.config.manifest_key(content_key);
            self.defer(async move {
                let _ = worker::Cache::default().delete(key, false).await;
            });
        }
    }

    fn fall_back(&self, fallback: Fallback) -> Outcome {
        match fallback {
            // The forwarded read's response replaces the stale manifest.
            Fallback::Stale => Outcome::Learn,
            Fallback::Failed(e) => {
                tracing::warn!(error = %e, "chunk cache unavailable; forwarding");
                Outcome::Bypass
            }
        }
    }

    /// Serve `range` of a known object version: cached chunks are read in
    /// place, missing runs are fetched from the backend with `If-Match`.
    async fn serve_known(
        &self,
        cache: &worker::Cache,
        request: &ForwardRequest,
        content_key: &str,
        manifest: &ObjectManifest,
        range: ByteRange,
    ) -> Result<ForwardResponse<web_sys::Response>, Fallback> {
        let (first, last) = self.config.chunk_span(range);
        let wanted = |index: u64| -> ByteRange {
            let chunk = self.config.span_range(index, index, Some(manifest.size));
            chunk.intersect(range).unwrap_or(chunk)
        };

        let lookups = (first..=last).map(|index| {
            let key = self.config.chunk_key(content_key, &manifest.etag, index);
            let chunk_start = index * self.config.chunk_size;
            let part = wanted(index);
            async move {
                let relative = ByteRange {
                    start: part.start - chunk_start,
                    end: part.end - chunk_start,
                };
                lookup_slice(cache, &key, relative).await
            }
        });
        let mut parts: Vec<Option<Uint8Array>> = join_all(lookups).await;

        let present: Vec<bool> = parts.iter().map(Option::is_some).collect();
        let runs = missing_runs(first, &present);
        let status = if runs.is_empty() {
            CacheStatus::Hit
        } else if present.iter().any(|p| *p) {
            CacheStatus::Partial
        } else {
            CacheStatus::Miss
        };

        let fetches = runs.iter().map(|&(run_first, run_last)| {
            let span = self
                .config
                .span_range(run_first, run_last, Some(manifest.size));
            async move {
                let fetched = fetch_span(request, span, Some(&manifest.etag)).await?;
                match fetched {
                    Fetched::Partial { headers, bytes, .. }
                        if etag_of(&headers) == Some(manifest.etag.as_str()) =>
                    {
                        Ok((run_first, run_last, span, bytes))
                    }
                    _ => Err(Fallback::Stale),
                }
            }
        });
        for fetched in join_all(fetches).await {
            let (run_first, run_last, span, bytes) = fetched?;
            self.put_chunks(content_key, manifest, run_first, run_last, span, &bytes);
            for index in run_first..=run_last {
                let part = wanted(index);
                parts[(index - first) as usize] = Some(bytes.subarray(
                    (part.start - span.start) as u32,
                    (part.end - span.start + 1) as u32,
                ));
            }
        }

        let parts: Vec<Uint8Array> = parts.into_iter().flatten().collect();
        respond(manifest, range, status, &parts)
    }

    /// Serve a bounded `wanted` range of an object with no cached manifest:
    /// fetch its aligned chunks in one request, which also yields the
    /// object's size and `ETag`. `Ok(None)` forwards the read unchanged.
    async fn serve_cold(
        &self,
        request: &ForwardRequest,
        content_key: &str,
        wanted: multistore::chunk_cache::RangeRequest,
        bound: ByteRange,
    ) -> Result<Option<ForwardResponse<web_sys::Response>>, Fallback> {
        let (first, last) = self.config.chunk_span(bound);
        let span = self.config.span_range(first, last, None);
        let Fetched::Partial {
            status,
            headers,
            bytes,
        } = fetch_span(request, span, None).await?
        else {
            // A 416 (the range starts past the end) or an error: the backend
            // answers the client's own range better than we can.
            return Ok(None);
        };
        let Some((manifest, got)) = ObjectManifest::from_partial_response(status, &headers) else {
            return Ok(None);
        };
        self.put_manifest(content_key, &manifest);
        if manifest.encoded {
            return Ok(None);
        }
        let Some(range) = wanted.resolve(manifest.size) else {
            return Ok(None);
        };
        let (_, got_last) = self.config.chunk_span(got);
        self.put_chunks(content_key, &manifest, first, got_last, got, &bytes);
        let part = bytes.subarray(
            (range.start - got.start) as u32,
            (range.end - got.start + 1) as u32,
        );
        respond(&manifest, range, CacheStatus::Miss, &[part]).map(Some)
    }

    async fn manifest(&self, cache: &worker::Cache, key: &str) -> Option<ObjectManifest> {
        let mut resp = cache.get(key, false).await.ok()??;
        serde_json::from_str(&resp.text().await.ok()?).ok()
    }

    fn put_manifest(&self, content_key: &str, manifest: &ObjectManifest) {
        let Ok(json) = serde_json::to_string(manifest) else {
            return;
        };
        let key = self.config.manifest_key(content_key);
        let ttl = self.config.manifest_ttl_secs;
        self.defer(async move {
            let body = Uint8Array::from(json.as_bytes());
            put(&key, &body, "application/json", ttl).await;
        });
    }

    /// Store chunks `first..=last` of `manifest`'s object, whose bytes `span`
    /// holds in `bytes`.
    fn put_chunks(
        &self,
        content_key: &str,
        manifest: &ObjectManifest,
        first: u64,
        last: u64,
        span: ByteRange,
        bytes: &Uint8Array,
    ) {
        let ttl = self.config.chunk_ttl_secs;
        let chunks: Vec<(String, Uint8Array)> = (first..=last)
            .filter_map(|index| {
                let whole = self.config.span_range(index, index, Some(manifest.size));
                // A chunk is stored only whole, so a lookup never mistakes a
                // partial chunk for the real one.
                let chunk = whole.intersect(span).filter(|c| *c == whole)?;
                Some((
                    self.config.chunk_key(content_key, &manifest.etag, index),
                    bytes.subarray(
                        (chunk.start - span.start) as u32,
                        (chunk.end - span.start + 1) as u32,
                    ),
                ))
            })
            .collect();
        self.defer(async move {
            join_all(
                chunks
                    .iter()
                    .map(|(key, body)| put(key, body, "application/octet-stream", ttl)),
            )
            .await;
        });
    }

    fn defer(&self, fut: impl Future<Output = ()> + 'static) {
        match &self.ctx {
            Some(ctx) => ctx.wait_until(fut),
            None => wasm_bindgen_futures::spawn_local(fut),
        }
    }
}

/// A backend response to a span fetch.
enum Fetched {
    /// A `206` and its bytes, which hold exactly the span requested.
    Partial {
        status: u16,
        headers: HeaderMap,
        bytes: Uint8Array,
    },
    /// Anything else; the body is not read.
    Other,
}

/// `GET` `span` of the object from the backend, conditional on `if_match`.
async fn fetch_span(
    request: &ForwardRequest,
    span: ByteRange,
    if_match: Option<&str>,
) -> Result<Fetched, Fallback> {
    let mut headers = request.headers.clone();
    let mut set = |name: http::header::HeaderName, value: &str| {
        if let Ok(value) = value.parse() {
            headers.insert(name, value);
        }
    };
    set(http::header::RANGE, &span.range_header());
    if let Some(etag) = if_match {
        set(http::header::IF_MATCH, etag);
    }
    let init = web_sys::RequestInit::new();
    init.set_method("GET");
    init.set_headers(&WsHeaders::from(&headers).into_inner().into());
    init.set_cache(web_sys::RequestCache::NoStore);
    let req = web_sys::Request::new_with_str_and_init(request.url.as_str(), &init)
        .map_err(|e| Fallback::Failed(format!("request build failed: {e:?}")))?;
    let resp: web_sys::Response = worker::Fetch::Request(req.into())
        .send()
        .await
        .map_err(|e| Fallback::Failed(format!("fetch failed: {e}")))?
        .into();

    let status = resp.status();
    if status != 206 {
        return Ok(Fetched::Other);
    }
    let headers = headermap_from_js(&resp.headers());
    let bytes = read_bytes(&resp)
        .await
        .map_err(|e| Fallback::Failed(format!("body read failed: {e}")))?;
    let expected = match multistore::chunk_cache::parse_content_range(
        headers
            .get(http::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
    ) {
        Some((got, _)) if got.start == span.start && got.end <= span.end => got.len(),
        _ => return Ok(Fetched::Other),
    };
    if u64::from(bytes.length()) != expected {
        return Ok(Fetched::Other);
    }
    Ok(Fetched::Partial {
        status,
        headers,
        bytes,
    })
}

/// Read `relative` (offsets within the chunk) of the chunk cached at `key`.
async fn lookup_slice(cache: &worker::Cache, key: &str, relative: ByteRange) -> Option<Uint8Array> {
    let init = web_sys::RequestInit::new();
    init.set_method("GET");
    let headers = web_sys::Headers::new().ok()?;
    headers.set("range", &relative.range_header()).ok()?;
    init.set_headers(&headers.into());
    let req: worker::Request = web_sys::Request::new_with_str_and_init(key, &init)
        .ok()?
        .into();
    let resp: web_sys::Response = cache.get(&req, false).await.ok()??.into();
    let bytes = read_bytes(&resp).await.ok()?;
    // The Cache API answers a ranged match with a 206 slice; a 200 is the
    // whole chunk, sliced here.
    let bytes = match resp.status() {
        206 => bytes,
        200 if u64::from(bytes.length()) > relative.end => {
            bytes.subarray(relative.start as u32, (relative.end + 1) as u32)
        }
        _ => return None,
    };
    (u64::from(bytes.length()) == relative.len()).then_some(bytes)
}

async fn read_bytes(resp: &web_sys::Response) -> Result<Uint8Array, String> {
    let buf = JsFuture::from(resp.array_buffer().map_err(|e| format!("{e:?}"))?)
        .await
        .map_err(|e| format!("{e:?}"))?;
    Ok(Uint8Array::new(&buf))
}

/// Store `body` at `key` for `ttl` seconds. A failed put costs only a later
/// miss, so it is logged rather than returned.
async fn put(key: &str, body: &Uint8Array, content_type: &str, ttl: u32) {
    let init = web_sys::ResponseInit::new();
    init.set_status(200);
    let mut headers = HeaderMap::new();
    let mut set = |name: &'static str, value: String| {
        if let Ok(value) = value.parse() {
            headers.insert(name, value);
        }
    };
    set("content-type", content_type.to_string());
    set("content-length", body.length().to_string());
    set("cache-control", format!("public, max-age={ttl}"));
    init.set_headers(&WsHeaders::from(&headers).into_inner().into());
    let Ok(resp) = web_sys::Response::new_with_opt_buffer_source_and_init(Some(body), &init) else {
        return;
    };
    if let Err(e) = worker::Cache::default()
        .put(key, worker::Response::from(resp))
        .await
    {
        tracing::warn!(error = %e, "chunk cache put failed");
    }
}

/// The `206` for `range` of `manifest`'s object, assembled from `parts`.
fn respond(
    manifest: &ObjectManifest,
    range: ByteRange,
    status: CacheStatus,
    parts: &[Uint8Array],
) -> Result<ForwardResponse<web_sys::Response>, Fallback> {
    let len = range.len();
    let total: u64 = parts.iter().map(|p| u64::from(p.length())).sum();
    if total != len {
        return Err(Fallback::Failed(format!(
            "assembled {total} bytes for a {len}-byte range"
        )));
    }
    let body = match parts {
        [one] => one.clone(),
        _ => {
            let out = Uint8Array::new_with_length(len as u32);
            let mut offset = 0;
            for part in parts {
                out.set(part, offset);
                offset += part.length();
            }
            out
        }
    };
    let init = web_sys::ResponseInit::new();
    init.set_status(206);
    let resp = web_sys::Response::new_with_opt_buffer_source_and_init(Some(&body), &init)
        .map_err(|e| Fallback::Failed(format!("response build failed: {e:?}")))?;
    Ok(ForwardResponse {
        status: 206,
        headers: manifest.response_headers(range, status),
        body: resp,
        content_length: Some(len),
    })
}

/// The response's `ETag`, as the backend sent it.
fn etag_of(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(http::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
}
