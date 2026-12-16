//! Chunk-aligned caching of ranged object reads.
//!
//! Cloud-native readers (Parquet, COG, PMTiles, Zarr) open an object with a
//! chain of small ranged `GET`s: a footer or header, then metadata, then a few
//! row groups or tiles. Each one pays a full round trip to the backend.
//! Caching those reads at the edge removes most of that latency, but two
//! obvious approaches don't work:
//!
//! * Caching client ranges verbatim: shared caches (Cloudflare's Cache API
//!   among them) refuse to store `206` responses, and overlapping but unequal
//!   ranges would never share an entry anyway.
//! * Caching whole objects: a 50-byte footer read of a multi-GB object would
//!   pull the whole object from the backend first.
//!
//! Instead the object is split into fixed-size, aligned *chunks*
//! ([`ChunkCacheConfig::chunk_size`]). A client range is served from the chunks
//! it overlaps, each cached as a plain `200`; only missing chunks are fetched,
//! and contiguous missing chunks are fetched in one backend request. Small
//! chunks keep the cost of a cold read close to that of the read itself.
//!
//! An [`ObjectManifest`] (size and `ETag`) is cached per object with a short
//! TTL. It resolves suffix ranges (`bytes=-N`, how Parquet readers find the
//! footer) without a backend round trip, and its `ETag` is part of every chunk
//! key, so an overwritten object never mixes bytes from two versions: chunks
//! are fetched with `If-Match`, and a new version starts a new set of keys.
//!
//! What is *not* cached, by design:
//!
//! * full-object `GET`s (no `Range`), so large objects never land whole in the
//!   cache;
//! * ranges larger than [`ChunkCacheConfig::max_range`], which stream from the
//!   backend as before;
//! * multi-range requests and conditional requests (`If-*`), whose semantics
//!   the backend applies;
//! * objects stored with a `Content-Encoding`, whose bytes the runtime may
//!   decode in flight.
//!
//! This module is runtime-agnostic: it parses and plans. A runtime adapter
//! (`multistore-cf-workers`'s `ChunkCache`) executes the plan against its cache.
//! Whether a read may be cached at all is decided per bucket by
//! [`BucketConfig::cacheable`](crate::types::BucketConfig::cacheable), which the
//! gateway turns into [`ForwardRequest::cache_key`](crate::route_handler::ForwardRequest::cache_key).
//! Authorization runs on every request, hit or miss.

use http::HeaderMap;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};

/// Response header naming how a cacheable read was served (see
/// [`CacheStatus`]). Integrators can log it, e.g. as an analytics dimension.
pub const CACHE_STATUS_HEADER: &str = "x-multistore-cache";

/// Synthetic origin for cache keys. Keys are URLs (the Cache API requires it)
/// but are never fetched. The version segment changes whenever the key layout
/// does, so old entries are simply never read again.
const KEY_BASE: &str = "https://chunk-cache.multistore.internal/v1";

/// Everything but RFC 3986 unreserved characters, so a key or `ETag` (with its
/// quotes) is one unambiguous path segment.
const KEY_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Escapes `/` (and `%`, to keep the escaping unambiguous) in a bucket name, so
/// the first `/` of a content key always ends the bucket.
const BUCKET_SEGMENT: &AsciiSet = &percent_encoding::CONTROLS.add(b'/').add(b'%');

/// How a cacheable read was served, reported in [`CACHE_STATUS_HEADER`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheStatus {
    /// Every chunk came from the cache; the backend was not contacted.
    Hit,
    /// Some chunks came from the cache, the rest from the backend.
    Partial,
    /// Every chunk came from the backend (and was cached for next time).
    Miss,
    /// The read was not eligible (see the module docs) and went to the backend.
    Bypass,
}

impl CacheStatus {
    /// The header value: `HIT`, `PARTIAL`, `MISS` or `BYPASS`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hit => "HIT",
            Self::Partial => "PARTIAL",
            Self::Miss => "MISS",
            Self::Bypass => "BYPASS",
        }
    }
}

/// Tuning for the chunk cache.
///
/// The defaults favour the small, scattered reads of cloud-native formats: a
/// cold 8-byte footer read costs one 1 MiB backend range, and anything over
/// 8 MiB is treated as a bulk read and streamed uncached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkCacheConfig {
    /// Size of each aligned chunk, in bytes. Part of every chunk key, so
    /// changing it starts a fresh set of entries.
    pub chunk_size: u64,
    /// Largest client range served through the cache, in bytes. Bounds the
    /// cache lookups, backend bytes and memory a single request can cost.
    pub max_range: u64,
    /// How long an object's size and `ETag` are trusted. An overwritten object
    /// can be served at its old version for at most this long.
    pub manifest_ttl_secs: u32,
    /// How long a chunk is kept. Chunks are keyed by `ETag`, so this only
    /// bounds storage, never staleness.
    pub chunk_ttl_secs: u32,
}

impl Default for ChunkCacheConfig {
    fn default() -> Self {
        Self {
            chunk_size: 1024 * 1024,
            max_range: 8 * 1024 * 1024,
            manifest_ttl_secs: 300,
            chunk_ttl_secs: 86_400,
        }
    }
}

impl ChunkCacheConfig {
    /// Whether `range` is small enough to serve through the cache.
    pub fn within_limit(&self, range: ByteRange) -> bool {
        range.len() <= self.max_range
    }

    /// The inclusive chunk indices `range` overlaps.
    pub fn chunk_span(&self, range: ByteRange) -> (u64, u64) {
        (range.start / self.chunk_size, range.end / self.chunk_size)
    }

    /// The bytes chunks `first..=last` hold, clipped to `size` when known.
    pub fn span_range(&self, first: u64, last: u64, size: Option<u64>) -> ByteRange {
        let start = first * self.chunk_size;
        let mut end = (last + 1) * self.chunk_size - 1;
        if let Some(size) = size {
            end = end.min(size.saturating_sub(1));
        }
        ByteRange { start, end }
    }

    /// Cache key for an object's [`ObjectManifest`].
    pub fn manifest_key(&self, content_key: &str) -> String {
        format!(
            "{KEY_BASE}/{}/manifest",
            utf8_percent_encode(content_key, KEY_SEGMENT)
        )
    }

    /// Cache key for chunk `index` of the object version `etag`.
    pub fn chunk_key(&self, content_key: &str, etag: &str, index: u64) -> String {
        format!(
            "{KEY_BASE}/{}/{}/{}/{index}",
            utf8_percent_encode(content_key, KEY_SEGMENT),
            utf8_percent_encode(etag, KEY_SEGMENT),
            self.chunk_size,
        )
    }
}

/// The content identity of an object, used as [`ForwardRequest::cache_key`].
///
/// Built from the client-facing bucket name and key only. It carries no
/// credentials or caller identity, so it is safe to share across callers that
/// the gateway has authorized.
///
/// [`ForwardRequest::cache_key`]: crate::route_handler::ForwardRequest::cache_key
pub fn content_key(bucket: &str, key: &str) -> String {
    format!("{}/{key}", utf8_percent_encode(bucket, BUCKET_SEGMENT))
}

/// An inclusive byte range, `start..=end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    /// First byte.
    pub start: u64,
    /// Last byte, inclusive.
    pub end: u64,
}

impl ByteRange {
    /// Number of bytes in the range.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> u64 {
        self.end - self.start + 1
    }

    /// The `Range` request header value, e.g. `bytes=0-1023`.
    pub fn range_header(&self) -> String {
        format!("bytes={}-{}", self.start, self.end)
    }

    /// The `Content-Range` response header value for an object of `size`.
    pub fn content_range(&self, size: u64) -> String {
        format!("bytes {}-{}/{size}", self.start, self.end)
    }

    /// The part of `self` inside `other`, if they overlap.
    pub fn intersect(&self, other: ByteRange) -> Option<ByteRange> {
        let start = self.start.max(other.start);
        let end = self.end.min(other.end);
        (start <= end).then_some(ByteRange { start, end })
    }
}

/// A single client byte range, as written in a `Range` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeRequest {
    /// `bytes=start-end`.
    Bounded {
        /// First byte.
        start: u64,
        /// Last byte, inclusive; may run past the end of the object.
        end: u64,
    },
    /// `bytes=start-`: from `start` to the end of the object.
    From {
        /// First byte.
        start: u64,
    },
    /// `bytes=-len`: the last `len` bytes.
    Suffix {
        /// Number of trailing bytes.
        len: u64,
    },
}

impl RangeRequest {
    /// Parse a `Range` header holding exactly one byte range. Multi-range,
    /// other units and malformed values return `None` and are left to the
    /// backend.
    pub fn parse(value: &str) -> Option<Self> {
        let spec = value.trim().strip_prefix("bytes=")?.trim();
        if spec.contains(',') {
            return None;
        }
        let (start, end) = spec.split_once('-')?;
        let (start, end) = (start.trim(), end.trim());
        let num = |s: &str| -> Option<u64> {
            if s.bytes().all(|b| b.is_ascii_digit()) {
                s.parse().ok()
            } else {
                None
            }
        };
        match (start.is_empty(), end.is_empty()) {
            (true, false) => match num(end)? {
                0 => None,
                len => Some(Self::Suffix { len }),
            },
            (false, true) => Some(Self::From { start: num(start)? }),
            (false, false) => {
                let (start, end) = (num(start)?, num(end)?);
                (start <= end).then_some(Self::Bounded { start, end })
            }
            (true, true) => None,
        }
    }

    /// The bytes this asks for from an object of `size`, or `None` if the
    /// range is unsatisfiable (the backend answers those with `416`).
    pub fn resolve(self, size: u64) -> Option<ByteRange> {
        if size == 0 {
            return None;
        }
        let last = size - 1;
        match self {
            Self::Bounded { start, end } if start <= last => Some(ByteRange {
                start,
                end: end.min(last),
            }),
            Self::From { start } if start <= last => Some(ByteRange { start, end: last }),
            Self::Suffix { len } => Some(ByteRange {
                start: size.saturating_sub(len),
                end: last,
            }),
            _ => None,
        }
    }

    /// The range as an upper bound, for when the object's size isn't known
    /// yet. Only a bounded range has one.
    pub fn bounded(self) -> Option<ByteRange> {
        match self {
            Self::Bounded { start, end } => Some(ByteRange { start, end }),
            _ => None,
        }
    }
}

/// Request headers that hand a read's semantics to the backend.
const CONDITIONAL_HEADERS: &[&str] = &[
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
    "if-range",
];

/// The client range of a read that the chunk cache may serve, or `None` if
/// the read must go to the backend: no `Range`, more than one range, or a
/// conditional header.
pub fn cacheable_range(headers: &HeaderMap) -> Option<RangeRequest> {
    if CONDITIONAL_HEADERS.iter().any(|h| headers.contains_key(*h)) {
        return None;
    }
    let mut values = headers.get_all(http::header::RANGE).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    RangeRequest::parse(value)
}

/// Response headers not kept in an [`ObjectManifest`]: they describe one
/// response rather than the object, and are set afresh on each one built from
/// the cache.
const PER_RESPONSE_HEADERS: &[&str] = &[
    "content-length",
    "content-range",
    "date",
    "age",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "set-cookie",
    "server-timing",
    "x-amz-request-id",
    "x-amz-id-2",
    "x-ms-request-id",
    "x-ms-client-request-id",
    "x-guploader-uploadid",
    "cf-ray",
    "cf-cache-status",
];

/// What the cache knows about one version of an object: enough to resolve
/// any range and to rebuild a backend-equivalent response around cached bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectManifest {
    /// Object size in bytes.
    pub size: u64,
    /// The backend's strong `ETag`, quotes included. Keys every chunk.
    pub etag: String,
    /// The object is stored with a `Content-Encoding`; its reads bypass the
    /// chunk cache.
    pub encoded: bool,
    /// The backend's object-level response headers (content type, last
    /// modified, user metadata, ...), replayed on cached responses.
    pub headers: Vec<(String, String)>,
}

impl ObjectManifest {
    /// Build a manifest from a backend `206` response, returning it with the
    /// range the response holds. `None` if the response can't anchor one: not a
    /// `206`, no total size in `Content-Range`, or no strong `ETag`.
    pub fn from_partial_response(status: u16, headers: &HeaderMap) -> Option<(Self, ByteRange)> {
        if status != 206 {
            return None;
        }
        let header = |name: http::header::HeaderName| headers.get(name)?.to_str().ok();
        let (range, size) = parse_content_range(header(http::header::CONTENT_RANGE)?)?;
        let etag = header(http::header::ETAG)?.trim();
        if etag.is_empty() || etag.starts_with("W/") {
            return None;
        }
        let encoded = header(http::header::CONTENT_ENCODING)
            .is_some_and(|v| !v.trim().is_empty() && !v.trim().eq_ignore_ascii_case("identity"));
        let kept = headers
            .iter()
            .filter(|(name, _)| !PER_RESPONSE_HEADERS.contains(&name.as_str()))
            .filter_map(|(name, value)| Some((name.to_string(), value.to_str().ok()?.to_string())))
            .collect();
        Some((
            Self {
                size,
                etag: etag.to_string(),
                encoded,
                headers: kept,
            },
            range,
        ))
    }

    /// Headers for a `206` serving `range` of this object from the cache.
    pub fn response_headers(&self, range: ByteRange, status: CacheStatus) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in &self.headers {
            if let (Ok(name), Ok(value)) = (
                http::header::HeaderName::from_bytes(name.as_bytes()),
                http::header::HeaderValue::from_str(value),
            ) {
                headers.append(name, value);
            }
        }
        let mut set = |name: &str, value: String| {
            if let (Ok(name), Ok(value)) = (
                http::header::HeaderName::from_bytes(name.as_bytes()),
                http::header::HeaderValue::from_str(&value),
            ) {
                headers.insert(name, value);
            }
        };
        set("content-range", range.content_range(self.size));
        set("content-length", range.len().to_string());
        set("accept-ranges", "bytes".to_string());
        set(CACHE_STATUS_HEADER, status.as_str().to_string());
        headers
    }
}

/// Parse `Content-Range: bytes start-end/size`. An unknown size (`*`) is
/// `None`: without it no later range can be resolved.
pub fn parse_content_range(value: &str) -> Option<(ByteRange, u64)> {
    let rest = value.trim().strip_prefix("bytes ")?;
    let (range, size) = rest.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let range = ByteRange {
        start: start.trim().parse().ok()?,
        end: end.trim().parse().ok()?,
    };
    let size: u64 = size.trim().parse().ok()?;
    (range.start <= range.end && range.end < size).then_some((range, size))
}

/// Group the chunks that are missing into runs of consecutive indices, so each
/// run is fetched with one backend request. `present[i]` is whether chunk
/// `first + i` was found; runs are returned as inclusive chunk indices.
pub fn missing_runs(first: u64, present: &[bool]) -> Vec<(u64, u64)> {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for (offset, found) in present.iter().enumerate() {
        if *found {
            continue;
        }
        let index = first + offset as u64;
        match runs.last_mut() {
            Some((_, last)) if *last + 1 == index => *last = index,
            _ => runs.push((index, index)),
        }
    }
    runs
}

#[cfg(test)]
mod tests;
