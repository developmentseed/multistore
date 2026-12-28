//! Pluggable route handler trait for pre-dispatch request interception.
//!
//! Route handlers are checked in registration order before the main proxy
//! dispatch. Each handler can inspect the request and optionally return a
//! [`ProxyResult`] to short-circuit further processing. If no handler
//! matches, the request proceeds to the normal resolve/dispatch pipeline.
//!
//! This module also defines the action/result types shared between route
//! handlers and the proxy gateway.

use crate::maybe_send::{MaybeSend, MaybeSync};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use url::Url;

/// The body of a proxy response.
///
/// Only used for responses the handler constructs directly (errors, LIST XML,
/// multipart XML responses, HEAD metadata). Streaming GET/PUT bodies bypass this type
/// entirely via the `Forward` action.
pub enum ProxyResponseBody {
    /// Fixed bytes (error XML, list XML, multipart XML responses, etc.).
    Bytes(Bytes),
    /// Empty body (HEAD responses, etc.).
    Empty,
}

impl ProxyResponseBody {
    /// Create a response body from raw bytes.
    pub fn from_bytes(bytes: Bytes) -> Self {
        if bytes.is_empty() {
            Self::Empty
        } else {
            Self::Bytes(bytes)
        }
    }
}

/// The action the handler wants the runtime to take.
pub enum HandlerAction {
    /// A fully formed response (LIST results, errors, synthetic responses).
    Response(ProxyResult),
    /// A presigned or re-signed request for the runtime to execute with its
    /// native HTTP client.
    /// The runtime streams request/response bodies directly — no handler involvement.
    Forward(ForwardRequest),
    /// The handler needs the request body to continue (multipart operations).
    /// The runtime should materialize the body and call `handle_with_body`.
    /// Boxed: `PendingRequest` is far larger than the other variants.
    NeedsBody(Box<PendingRequest>),
}

/// A presigned or re-signed request for the runtime to execute.
pub struct ForwardRequest {
    /// HTTP method for the backend request.
    pub method: Method,
    /// Presigned URL to the backend (includes auth in query params).
    pub url: Url,
    /// Headers to include in the backend request (Range, If-Match, Content-Type, etc.).
    pub headers: HeaderMap,
    /// Unique request identifier for tracing and metering correlation.
    pub request_id: String,
}

impl ForwardRequest {
    /// Whether the runtime must skip any shared/CDN cache when executing this
    /// forward (e.g. set Cloudflare's `RequestCache::NoStore` on the subrequest).
    ///
    /// Two request shapes are unsafe against a full-object `GET` cache:
    ///
    /// * **`HEAD`** — a CDN that only caches `GET` (e.g. Cloudflare) may rewrite
    ///   an outbound `HEAD` on a cacheable-looking URL (a key with a static-asset
    ///   extension such as `.dmg`/`.tif`/`.zip`/`.gif`) into a `GET`. Because the
    ///   backend URL is presigned for the *original* method, the rewritten `GET`
    ///   fails SigV4 and the store returns `403 SignatureDoesNotMatch`.
    /// * **`Range`** — a partial (`206`) response must never be written to or
    ///   served from the full-object cache entry.
    ///
    /// Plain full-object `GET` is intentionally left cacheable so the edge can
    /// serve public objects.
    pub fn should_bypass_cache(&self) -> bool {
        self.method == Method::HEAD || self.headers.contains_key(http::header::RANGE)
    }

    /// Whether the backend can report a failure inside a `200` response.
    ///
    /// S3 sends the status of a `CompleteMultipartUpload` before it finishes
    /// the work, so a failure arrives as an `<Error>` body. Runtimes that fill
    /// [`ForwardResponse::error_code`](crate::backend::ForwardResponse) should
    /// read the body of these responses whatever their status. It is small, but
    /// can take minutes to finish. Only multipart control requests are `POST`.
    pub fn can_fail_in_200(&self) -> bool {
        self.method == Method::POST
    }

    /// The `Accept-Encoding` the runtime should send the backend, if any.
    ///
    /// Reads ask for the stored encoding as-is. Object stores ignore the header
    /// (S3 serves an object exactly as stored), but a runtime in front of them
    /// may not: on Cloudflare, a subrequest without it has an object stored with
    /// `Content-Encoding` (e.g. uploaded brotli-compressed) decoded before the
    /// Worker sees it, so every client gets the uncompressed body with the
    /// header dropped. With it, the encoded body passes through and the edge
    /// decodes it only for clients whose `Accept-Encoding` can't take it.
    /// Covers `br` and `gzip`, the encodings Cloudflare decodes for clients.
    ///
    /// Ranged reads get none: Cloudflare strips `Content-Encoding` from a `206`
    /// either way, so the header gains nothing there and would only invite a
    /// backend that compresses on request to return a compressed slice.
    ///
    /// Runtimes opt in by sending this on their backend request; only the
    /// Cloudflare Workers backend does.
    pub fn accept_encoding(&self) -> Option<&'static str> {
        let read = matches!(self.method, Method::GET | Method::HEAD);
        (read && !self.headers.contains_key(http::header::RANGE)).then_some("br, gzip")
    }
}

/// The result of handling a proxy request.
pub struct ProxyResult {
    /// HTTP status code for the response.
    pub status: u16,
    /// Response headers to send to the client.
    pub headers: HeaderMap,
    /// Response body (XML, JSON, or empty).
    pub body: ProxyResponseBody,
    /// The error this response was built from, when the gateway answered a
    /// [`ProxyError`](crate::error::ProxyError) with an S3 error response.
    ///
    /// Unless debug errors are on, the body carries only
    /// [`safe_message`](crate::error::ProxyError::safe_message), so this is the
    /// one place a runtime can still see which error it was: to log it, count
    /// it, or tell an upstream failure from a proxy bug. Never send it to the
    /// client.
    ///
    /// `None` for every other response, including some that report a failure:
    /// a response a route handler or middleware builds itself (STS error
    /// responses among them), and a multipart or `CopyObject` error status
    /// passed through from the backend.
    pub error: Option<crate::error::ProxyError>,
}

impl ProxyResult {
    /// Create a JSON response with the given status and body.
    pub fn json(status: u16, body: impl Into<String>) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        Self {
            status,
            headers,
            body: ProxyResponseBody::from_bytes(Bytes::from(body.into())),
            error: None,
        }
    }

    /// Create an XML response with the given status and body.
    pub fn xml(status: u16, body: impl Into<String>) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("application/xml"));
        Self {
            status,
            headers,
            body: ProxyResponseBody::from_bytes(Bytes::from(body.into())),
            error: None,
        }
    }
}

/// Opaque state for an operation that needs the request body before it can be
/// completed (batch delete).
pub struct PendingRequest {
    pub(crate) operation: crate::types::S3Operation,
    pub(crate) bucket_config: crate::types::BucketConfig,
    pub(crate) original_headers: HeaderMap,
    pub(crate) request_id: String,
    /// The resolved caller identity, needed for per-key authorization.
    pub(crate) identity: crate::types::ResolvedIdentity,
}

/// Response headers that must NOT be forwarded to clients.
///
/// Uses a denylist approach: all headers pass through except those that are
/// genuinely dangerous to forward from a reverse proxy. This allows cloud
/// provider metadata (x-amz-meta-*, x-ms-meta-*, x-goog-meta-*) and useful
/// operational headers to flow through without explicit allowlisting.
pub const RESPONSE_HEADER_DENYLIST: &[&str] = &[
    // Hop-by-hop (RFC 7230 §6.1)
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
    // Auth/cookies
    "proxy-authenticate",
    "proxy-authorization",
    "www-authenticate",
    "set-cookie",
    // Proxy routing
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-forwarded-port",
    "via",
    // Encryption key material (lets attackers validate guessed keys)
    "x-amz-server-side-encryption-customer-key-md5",
    "x-amz-server-side-encryption-aws-kms-key-id",
    "x-ms-encryption-key-sha256",
    "x-goog-encryption-key-sha256",
];

/// Filter a `HeaderMap` by removing headers in the [`RESPONSE_HEADER_DENYLIST`].
///
/// Blocks hop-by-hop, auth/cookie, proxy routing, and encryption key material
/// headers. Everything else (content metadata, cloud provider headers, user
/// metadata) passes through.
pub fn filter_response_headers(source: &http::HeaderMap) -> http::HeaderMap {
    let mut out = http::HeaderMap::new();
    for (name, value) in source.iter() {
        if !RESPONSE_HEADER_DENYLIST.contains(&name.as_str()) {
            out.insert(name.clone(), value.clone());
        }
    }
    out
}

/// Boxed future used by [`ErasedRouteHandler`] to type-erase handlers.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) type RouteHandlerFuture<'a> =
    Pin<Box<dyn Future<Output = Option<ProxyResult>> + Send + 'a>>;

/// Boxed future used by [`ErasedRouteHandler`] to type-erase handlers.
#[cfg(target_arch = "wasm32")]
pub(crate) type RouteHandlerFuture<'a> = Pin<Box<dyn Future<Output = Option<ProxyResult>> + 'a>>;

/// Extracted path parameters from route matching.
///
/// When a route pattern like `/api/buckets/{id}` matches a request path,
/// the router populates this with the extracted parameters (e.g. `id` → `"my-bucket"`).
/// Handlers access parameters by name via [`Params::get`].
#[derive(Debug, Clone, Default)]
pub struct Params(Vec<(String, String)>);

impl Params {
    /// Look up a parameter value by name.
    ///
    /// Returns `None` if the parameter was not captured by the route pattern.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Create `Params` from a `matchit::Params` match result.
    pub(crate) fn from_matchit(params: &matchit::Params<'_, '_>) -> Self {
        Self(
            params
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    }
}

/// Maximum form body size a runtime should collect into
/// [`RequestInfo::form_body`]. STS `AssumeRoleWithWebIdentity` bodies are a
/// JWT plus a few short parameters, so 64 KiB is generous.
pub const FORM_BODY_MAX_BYTES: usize = 64 * 1024;

/// Parsed request metadata passed to route handlers.
pub struct RequestInfo<'a> {
    /// The HTTP method (GET, PUT, HEAD, etc.).
    pub method: &'a Method,
    /// The URL path (e.g. "/bucket/key").
    pub path: &'a str,
    /// The raw query string, if present.
    pub query: Option<&'a str>,
    /// The HTTP request headers.
    pub headers: &'a HeaderMap,
    /// The IP address of the client that originated this request.
    ///
    /// Populated by runtimes that can extract client addresses (e.g. from
    /// `ConnectInfo` in axum, or request headers in Lambda/Workers).
    /// `None` when the source IP is unavailable or not yet extracted.
    pub source_ip: Option<IpAddr>,
    /// Path parameters extracted by the router during dispatch.
    ///
    /// Populated by the router when a route pattern matches. Empty when the
    /// request is constructed via [`RequestInfo::new`].
    pub params: Params,
    /// The original path as seen by the client, used for SigV4 signature
    /// verification when the proxy rewrites paths before dispatch.
    ///
    /// This **must** be the raw, percent-**encoded** path exactly as the client
    /// sent (and signed) it — e.g. `/bucket/my%20key`, not the decoded
    /// `/bucket/my key`. The SigV4 canonical URI is the encoded path, so a
    /// decoded path (such as one that has been through `percent_decode`) will
    /// fail with `SignatureDoesNotMatch` for any key containing an escaped
    /// character (space, `#`, non-ASCII, …).
    ///
    /// When `None`, `path` is used for both operation parsing and signature
    /// verification — so if `path` is decoded, set this explicitly.
    pub signing_path: Option<&'a str>,
    /// The original query string as seen by the client, used for SigV4
    /// signature verification when the proxy rewrites query parameters.
    ///
    /// When `None`, `query` is used for both operation parsing and signature
    /// verification.
    pub signing_query: Option<&'a str>,
    /// The `x-amz-copy-source` value rewritten into the gateway's bucket
    /// namespace, for proxies that rewrite paths before dispatch.
    ///
    /// `CopyObject` names its source in a header, not the URL, so a proxy that
    /// maps client paths onto internal bucket names (see
    /// `multistore-path-mapping`) must map the copy-source too — otherwise the
    /// source resolves as a client-facing name the registry has never heard of
    /// and the copy fails with `NoSuchBucket`. The header itself is signed by
    /// the client and must not be mutated, so the mapped value is passed
    /// alongside it here: signature verification keeps using the original
    /// header, while source resolution uses this value.
    ///
    /// Expects the same wire format as the header
    /// (`[/]bucket/percent-encoded-key[?versionId=id]`). When `None`, the
    /// `x-amz-copy-source` header is used as sent.
    pub copy_source: Option<&'a str>,
    /// The form-encoded request body, for handlers that accept parameters in
    /// the body as well as the query string.
    ///
    /// AWS query-protocol operations (STS `AssumeRoleWithWebIdentity` in
    /// particular) are sent by AWS SDKs as `POST` requests with an
    /// `application/x-www-form-urlencoded` body instead of a query string, so
    /// a body-blind dispatch can never serve unmodified SDK clients. Runtimes
    /// that want SDK compatibility should collect the body of such requests
    /// (see [`should_collect_form_body`](Self::should_collect_form_body)) and
    /// attach it here via [`with_form_body`](Self::with_form_body).
    ///
    /// `Content-Type` is client-controlled, so a request carrying a form
    /// content type is not necessarily an STS request — an S3 `POST`
    /// (`CompleteMultipartUpload`, `DeleteObjects`) could be mislabeled.
    /// Collecting the body must therefore never *consume* it: the runtime
    /// must pass the same bytes downstream so a request that falls through
    /// to the S3 pipeline is unaffected.
    pub form_body: Option<&'a str>,
}

impl<'a> RequestInfo<'a> {
    /// Create a new `RequestInfo` from the parsed HTTP request components.
    pub fn new(
        method: &'a Method,
        path: &'a str,
        query: Option<&'a str>,
        headers: &'a HeaderMap,
        source_ip: Option<IpAddr>,
    ) -> Self {
        Self {
            method,
            path,
            query,
            headers,
            source_ip,
            params: Params::default(),
            signing_path: None,
            signing_query: None,
            copy_source: None,
            form_body: None,
        }
    }

    /// Attach a form-encoded request body for handlers that accept parameters
    /// in the body (AWS query-protocol operations like STS). See
    /// [`RequestInfo::form_body`].
    pub fn with_form_body(mut self, form_body: Option<&'a str>) -> Self {
        self.form_body = form_body;
        self
    }

    /// Whether a runtime should collect this request's body into
    /// [`form_body`](Self::form_body): a form-urlencoded `POST` (see
    /// [`is_form_urlencoded_post`](Self::is_form_urlencoded_post)) whose
    /// declared `Content-Length` is present, parseable, and within
    /// [`FORM_BODY_MAX_BYTES`].
    ///
    /// The length gate bounds how much body a runtime buffers into memory on
    /// an unauthenticated pre-dispatch path. A request with a missing or
    /// oversized declared length cannot be a legitimate SDK STS request
    /// (those always declare a small `Content-Length`), so runtimes leave its
    /// body untouched and let it fall through rather than rejecting it.
    pub fn should_collect_form_body(&self) -> bool {
        self.is_form_urlencoded_post()
            && self
                .headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<usize>().ok())
                .is_some_and(|len| len <= FORM_BODY_MAX_BYTES)
    }

    /// Whether this request is a `POST` with an
    /// `application/x-www-form-urlencoded` body — the shape AWS SDKs use for
    /// query-protocol operations like STS `AssumeRoleWithWebIdentity`.
    ///
    /// The check ignores any `; charset=...` parameter on the content type.
    /// `Content-Type` is client-controlled, so this does **not** prove the
    /// request is STS — see [`form_body`](Self::form_body) for why collection
    /// must not consume the body. Runtimes should gate collection on
    /// [`should_collect_form_body`](Self::should_collect_form_body), which
    /// also bounds the body size.
    pub fn is_form_urlencoded_post(&self) -> bool {
        self.method == Method::POST
            && self
                .headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|v| {
                    v.split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                })
                .unwrap_or(false)
    }

    /// Set the original client-facing path for SigV4 signature verification.
    ///
    /// Use this when the proxy rewrites paths (e.g. path-mapping) so that
    /// signature verification uses the path the client actually signed. Pass the
    /// raw, percent-**encoded** path (`/bucket/my%20key`), not the decoded form
    /// — see [`RequestInfo::signing_path`] for why.
    pub fn with_signing_path(mut self, signing_path: &'a str) -> Self {
        self.signing_path = Some(signing_path);
        self
    }

    /// Set the original client-facing query string for SigV4 signature verification.
    ///
    /// Use this when the proxy rewrites query parameters (e.g. path-mapping
    /// strips prefix segments from the `prefix` parameter) so that signature
    /// verification uses the query string the client actually signed.
    pub fn with_signing_query(mut self, signing_query: Option<&'a str>) -> Self {
        self.signing_query = signing_query;
        self
    }

    /// Set the namespace-rewritten `x-amz-copy-source` value for `CopyObject`.
    /// See [`RequestInfo::copy_source`].
    pub fn with_copy_source(mut self, copy_source: Option<&'a str>) -> Self {
        self.copy_source = copy_source;
        self
    }
}

/// A pluggable handler that can intercept requests before proxy dispatch.
///
/// Implementations inspect the [`RequestInfo`] and return:
/// - `Some(result)` to handle the request (stops further handler checks)
/// - `None` to pass the request to the next handler or the proxy
///
/// `handle` is a native async method: implement it with `async fn` and the
/// router boxes the future internally, the same way [`Middleware`] is erased.
///
/// ```rust,ignore
/// struct HealthCheck;
///
/// impl RouteHandler for HealthCheck {
///     async fn handle<'a>(&'a self, _req: &'a RequestInfo<'a>) -> Option<ProxyResult> {
///         Some(ProxyResult::json(200, r#"{"ok":true}"#))
///     }
/// }
///
/// router.route("/health", HealthCheck);
/// ```
///
/// [`Middleware`]: crate::middleware::Middleware
pub trait RouteHandler: MaybeSend + MaybeSync {
    /// Handle an incoming request.
    ///
    /// Return `Some(result)` to short-circuit, or `None` to fall through
    /// to the next handler or the proxy dispatch pipeline.
    fn handle<'a>(
        &'a self,
        req: &'a RequestInfo<'a>,
    ) -> impl Future<Output = Option<ProxyResult>> + MaybeSend + 'a;
}

/// Object-safe adapter over [`RouteHandler`].
///
/// `RouteHandler::handle` returns `impl Future`, which makes the trait
/// non-object-safe. The router stores `Box<dyn ErasedRouteHandler>` instead;
/// this blanket impl boxes the future so implementors never have to.
pub(crate) trait ErasedRouteHandler: MaybeSend + MaybeSync {
    fn handle<'a>(&'a self, req: &'a RequestInfo<'a>) -> RouteHandlerFuture<'a>;
}

impl<T: RouteHandler> ErasedRouteHandler for T {
    fn handle<'a>(&'a self, req: &'a RequestInfo<'a>) -> RouteHandlerFuture<'a> {
        Box::pin(<T as RouteHandler>::handle(self, req))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forward(method: Method, range: Option<&str>) -> ForwardRequest {
        let mut headers = http::HeaderMap::new();
        if let Some(r) = range {
            headers.insert(http::header::RANGE, r.parse().unwrap());
        }
        ForwardRequest {
            method,
            url: "https://example.com/bucket/object".parse().unwrap(),
            headers,
            request_id: "test".into(),
        }
    }

    #[test]
    fn should_bypass_cache_predicate() {
        // HEAD must bypass: a GET-only CDN rewrites it to GET on a
        // cacheable-extension URL, and the presigned (HEAD-signed) backend URL
        // then fails SigV4 -> 403 SignatureDoesNotMatch.
        assert!(forward(Method::HEAD, None).should_bypass_cache());
        // Range (any method) must bypass: don't serve/write partials to the
        // full-object cache entry.
        assert!(forward(Method::GET, Some("bytes=0-0")).should_bypass_cache());
        assert!(forward(Method::HEAD, Some("bytes=0-1023")).should_bypass_cache());
        // Full-object GET stays cacheable; writes don't match.
        assert!(!forward(Method::GET, None).should_bypass_cache());
        assert!(!forward(Method::PUT, None).should_bypass_cache());
    }

    #[test]
    fn accept_encoding_on_reads_only() {
        // Reads take the stored encoding as-is (see `accept_encoding`).
        assert_eq!(
            forward(Method::GET, None).accept_encoding(),
            Some("br, gzip")
        );
        assert_eq!(
            forward(Method::HEAD, None).accept_encoding(),
            Some("br, gzip")
        );
        // Ranged reads gain nothing (Cloudflare strips `Content-Encoding` from
        // 206s) and must not invite a backend to compress the slice.
        assert_eq!(
            forward(Method::GET, Some("bytes=0-9")).accept_encoding(),
            None
        );
        assert_eq!(
            forward(Method::HEAD, Some("bytes=0-9")).accept_encoding(),
            None
        );
        // Writes return no body worth negotiating.
        assert_eq!(forward(Method::PUT, None).accept_encoding(), None);
        assert_eq!(forward(Method::POST, None).accept_encoding(), None);
    }

    #[test]
    fn test_blocks_hop_by_hop_headers() {
        let mut headers = http::HeaderMap::new();
        headers.insert("transfer-encoding", "chunked".parse().unwrap());
        headers.insert("connection", "keep-alive".parse().unwrap());
        headers.insert("content-type", "text/plain".parse().unwrap());

        let filtered = filter_response_headers(&headers);
        assert!(filtered.get("transfer-encoding").is_none());
        assert!(filtered.get("connection").is_none());
        assert!(filtered.get("content-type").is_some());
    }

    #[test]
    fn test_blocks_auth_and_cookie_headers() {
        let mut headers = http::HeaderMap::new();
        headers.insert("www-authenticate", "Basic".parse().unwrap());
        headers.insert("set-cookie", "session=abc".parse().unwrap());
        headers.insert("etag", "\"abc\"".parse().unwrap());

        let filtered = filter_response_headers(&headers);
        assert!(filtered.get("www-authenticate").is_none());
        assert!(filtered.get("set-cookie").is_none());
        assert!(filtered.get("etag").is_some());
    }

    #[test]
    fn test_blocks_encryption_key_material() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "x-amz-server-side-encryption-aws-kms-key-id",
            "arn:aws:kms:us-east-1:123456:key/abc".parse().unwrap(),
        );
        headers.insert(
            "x-amz-server-side-encryption-customer-key-md5",
            "abc123".parse().unwrap(),
        );
        headers.insert("x-amz-server-side-encryption", "aws:kms".parse().unwrap());

        let filtered = filter_response_headers(&headers);
        assert!(filtered
            .get("x-amz-server-side-encryption-aws-kms-key-id")
            .is_none());
        assert!(filtered
            .get("x-amz-server-side-encryption-customer-key-md5")
            .is_none());
        // Encryption method (not key material) should pass through
        assert!(filtered.get("x-amz-server-side-encryption").is_some());
    }

    #[test]
    fn test_passes_cloud_metadata_headers() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-amz-meta-author", "alice".parse().unwrap());
        headers.insert("x-ms-meta-version", "2".parse().unwrap());
        headers.insert("x-goog-meta-project", "test".parse().unwrap());
        headers.insert("x-amz-storage-class", "STANDARD".parse().unwrap());
        headers.insert("x-amz-version-id", "v1".parse().unwrap());

        let filtered = filter_response_headers(&headers);
        assert_eq!(filtered.len(), 5);
    }

    #[test]
    fn test_passes_standard_content_headers() {
        let mut headers = http::HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        headers.insert("content-length", "1234".parse().unwrap());
        headers.insert("content-range", "bytes 0-499/1000".parse().unwrap());
        headers.insert("etag", "\"abc\"".parse().unwrap());
        headers.insert(
            "last-modified",
            "Mon, 01 Jan 2024 00:00:00 GMT".parse().unwrap(),
        );
        headers.insert("accept-ranges", "bytes".parse().unwrap());
        headers.insert("cache-control", "max-age=3600".parse().unwrap());
        headers.insert("location", "/new".parse().unwrap());

        let filtered = filter_response_headers(&headers);
        assert_eq!(filtered.len(), 8);
    }

    #[test]
    fn test_blocks_proxy_routing_headers() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-forwarded-for", "1.2.3.4".parse().unwrap());
        headers.insert("via", "1.1 proxy".parse().unwrap());
        headers.insert("forwarded", "for=1.2.3.4".parse().unwrap());

        let filtered = filter_response_headers(&headers);
        assert!(filtered.is_empty());
    }

    #[test]
    fn test_is_form_urlencoded_post() {
        let form = |ct: &str| {
            let mut headers = http::HeaderMap::new();
            headers.insert("content-type", ct.parse().unwrap());
            headers
        };

        let headers = form("application/x-www-form-urlencoded");
        assert!(
            RequestInfo::new(&Method::POST, "/", None, &headers, None).is_form_urlencoded_post()
        );
        // Charset parameter and casing are ignored.
        let headers = form("Application/X-WWW-Form-Urlencoded; charset=UTF-8");
        assert!(
            RequestInfo::new(&Method::POST, "/", None, &headers, None).is_form_urlencoded_post()
        );
        // Wrong method.
        let headers = form("application/x-www-form-urlencoded");
        assert!(
            !RequestInfo::new(&Method::GET, "/", None, &headers, None).is_form_urlencoded_post()
        );
        // Wrong content type (S3 batch delete is a POST with XML).
        let headers = form("application/xml");
        assert!(
            !RequestInfo::new(&Method::POST, "/", None, &headers, None).is_form_urlencoded_post()
        );
        // No content type at all.
        let headers = http::HeaderMap::new();
        assert!(
            !RequestInfo::new(&Method::POST, "/", None, &headers, None).is_form_urlencoded_post()
        );
    }

    #[test]
    fn test_should_collect_form_body() {
        let form_headers = |content_length: Option<&str>| {
            let mut headers = http::HeaderMap::new();
            headers.insert(
                "content-type",
                "application/x-www-form-urlencoded".parse().unwrap(),
            );
            if let Some(len) = content_length {
                headers.insert("content-length", len.parse().unwrap());
            }
            headers
        };
        let collect = |headers: &http::HeaderMap| {
            RequestInfo::new(&Method::POST, "/", None, headers, None).should_collect_form_body()
        };

        // Small and boundary declared lengths are collected.
        assert!(collect(&form_headers(Some("1024"))));
        assert!(collect(&form_headers(Some(
            &FORM_BODY_MAX_BYTES.to_string()
        ))));
        // Oversized, missing, or unparseable Content-Length: leave the body
        // alone — it cannot be a legitimate SDK STS request.
        assert!(!collect(&form_headers(Some(
            &(FORM_BODY_MAX_BYTES + 1).to_string()
        ))));
        assert!(!collect(&form_headers(None)));
        assert!(!collect(&form_headers(Some("not-a-number"))));
        // Not a form post at all.
        let mut headers = form_headers(Some("1024"));
        headers.insert("content-type", "application/xml".parse().unwrap());
        assert!(!collect(&headers));
    }
}
