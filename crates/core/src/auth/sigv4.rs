//! SigV4 signature parsing and verification for inbound requests.
//!
//! Two request shapes are supported:
//! - **Header auth** — SigV4 material in the `Authorization` header
//!   ([`parse_sigv4_auth`] + [`verify_sigv4_signature`]).
//! - **Presigned URLs** — SigV4 material in the query string
//!   ([`parse_sigv4_presigned`] + [`verify_sigv4_presigned`]). Browsers can't
//!   set an `Authorization` header, so `<img>`/`<a>`/`fetch` use this form.

use crate::error::ProxyError;
use hmac::{Hmac, Mac};
use http::HeaderMap;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Parsed SigV4 credential scope, signed headers, and signature.
///
/// Shared by both header-based and presigned requests — only the *source* of
/// these fields differs, not their meaning.
#[derive(Debug, Clone)]
pub struct SigV4Auth {
    /// The access key ID from the credential scope.
    pub access_key_id: String,
    /// The date stamp (YYYYMMDD) from the credential scope.
    pub date_stamp: String,
    /// The AWS region from the credential scope.
    pub region: String,
    /// The AWS service name from the credential scope (e.g. "s3").
    pub service: String,
    /// The list of header names included in the signature.
    pub signed_headers: Vec<String>,
    /// The hex-encoded HMAC-SHA256 signature.
    pub signature: String,
}

/// SigV4 material extracted from a presigned URL's query string.
#[derive(Debug, Clone)]
pub struct PresignedSig {
    /// The credential scope, signed headers, and signature.
    pub auth: SigV4Auth,
    /// The `X-Amz-Date` query param (`YYYYMMDDTHHMMSSZ`) — used as the
    /// string-to-sign date instead of the `x-amz-date` header.
    pub amz_date: String,
    /// The `X-Amz-Expires` value, in seconds after `amz_date`.
    pub expires: u64,
    /// The `X-Amz-Security-Token`, percent-decoded, if present.
    pub session_token: Option<String>,
}

/// Parse a SigV4 Authorization header.
///
/// Format: `AWS4-HMAC-SHA256 Credential=AKID/20240101/us-east-1/s3/aws4_request,
///           SignedHeaders=host;x-amz-date, Signature=abcdef...`
pub fn parse_sigv4_auth(auth_header: &str) -> Result<SigV4Auth, ProxyError> {
    let auth_header = auth_header
        .strip_prefix("AWS4-HMAC-SHA256 ")
        .ok_or_else(|| ProxyError::InvalidRequest("invalid auth scheme".into()))?;

    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;

    for part in auth_header.split(", ") {
        if let Some(val) = part.strip_prefix("Credential=") {
            credential = Some(val);
        } else if let Some(val) = part.strip_prefix("SignedHeaders=") {
            signed_headers = Some(val);
        } else if let Some(val) = part.strip_prefix("Signature=") {
            signature = Some(val);
        }
    }

    let credential =
        credential.ok_or_else(|| ProxyError::InvalidRequest("missing Credential".into()))?;
    let signed_headers =
        signed_headers.ok_or_else(|| ProxyError::InvalidRequest("missing SignedHeaders".into()))?;
    let signature =
        signature.ok_or_else(|| ProxyError::InvalidRequest("missing Signature".into()))?;

    build_sigv4_auth(credential, signed_headers, signature)
}

/// Is this query string a SigV4 presigned request?
///
/// True when it carries `X-Amz-Algorithm=AWS4-HMAC-SHA256`.
pub fn is_presigned(query: &str) -> bool {
    query_param(query, "X-Amz-Algorithm") == Some("AWS4-HMAC-SHA256")
}

/// Parse SigV4 material from a presigned URL query string.
///
/// Query param *values* are percent-decoded for parsing (e.g. `X-Amz-Credential`
/// arrives as `AKID%2F.../aws4_request`). The raw, still-encoded query string is
/// what gets canonicalized during verification — do not decode it there.
pub fn parse_sigv4_presigned(query: &str) -> Result<PresignedSig, ProxyError> {
    let require = |key: &str| {
        query_param(query, key)
            .map(decode)
            .ok_or_else(|| ProxyError::InvalidRequest(format!("missing {key}")))
    };

    let credential = require("X-Amz-Credential")?;
    let signed_headers = require("X-Amz-SignedHeaders")?;
    let signature = require("X-Amz-Signature")?;
    let amz_date = require("X-Amz-Date")?;
    let expires = require("X-Amz-Expires")?
        .parse::<u64>()
        .map_err(|_| ProxyError::InvalidRequest("invalid X-Amz-Expires".into()))?;

    Ok(PresignedSig {
        auth: build_sigv4_auth(&credential, &signed_headers, &signature)?,
        amz_date,
        expires,
        session_token: query_param(query, "X-Amz-Security-Token").map(decode),
    })
}

/// Verify a header-auth SigV4 signature against a known secret key.
///
/// The string-to-sign date is read from the `x-amz-date` header; the payload
/// hash is supplied by the caller (from `x-amz-content-sha256`).
///
/// Before checking the signature this also enforces, like S3, what the
/// signature alone can't: that the request was signed within 15 minutes of now
/// and that every `x-amz-*` header on it was signed. Errors are returned for
/// those; `Ok(false)` means only that the signature didn't match.
pub fn verify_sigv4_signature(
    method: &http::Method,
    uri_path: &str,
    query_string: &str,
    headers: &HeaderMap,
    auth: &SigV4Auth,
    secret_access_key: &str,
    payload_hash: &str,
) -> Result<bool, ProxyError> {
    let amz_date = headers
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    check_request_time(amz_date)?;
    // The signature already covers this header's value, as `payload_hash`.
    check_amz_headers_signed(headers, auth, &["x-amz-content-sha256"])?;

    let canonical_query = canonicalize_query_string(query_string);
    verify_signed(
        method,
        uri_path,
        &canonical_query,
        headers,
        auth,
        secret_access_key,
        payload_hash,
        amz_date,
    )
}

/// Verify a presigned-URL SigV4 signature against a known secret key.
///
/// Differs from header auth: `X-Amz-Signature` is excluded from the canonical
/// query, the payload hash is the literal `UNSIGNED-PAYLOAD`, and the
/// string-to-sign date comes from the `X-Amz-Date` query param.
///
/// Before checking the signature this also enforces what the signature alone
/// can't: the URL's validity window and that every `x-amz-*` header on the
/// request was signed. Errors are returned for those; `Ok(false)` means only
/// that the signature didn't match.
pub fn verify_sigv4_presigned(
    method: &http::Method,
    uri_path: &str,
    query_string: &str,
    headers: &HeaderMap,
    presigned: &PresignedSig,
    secret_access_key: &str,
) -> Result<bool, ProxyError> {
    check_presigned_window(&presigned.amz_date, presigned.expires)?;
    check_amz_headers_signed(headers, &presigned.auth, &[])?;

    // Canonical query is every param except the signature itself, sorted.
    let canonical_query = canonicalize_query_string(
        &query_string
            .split('&')
            .filter(|p| !p.starts_with("X-Amz-Signature="))
            .collect::<Vec<_>>()
            .join("&"),
    );
    verify_signed(
        method,
        uri_path,
        &canonical_query,
        headers,
        &presigned.auth,
        secret_access_key,
        "UNSIGNED-PAYLOAD",
        &presigned.amz_date,
    )
}

/// How far a signer's clock may be from ours, matching S3.
const MAX_CLOCK_SKEW: chrono::Duration = chrono::Duration::minutes(15);

/// Parse a SigV4 timestamp (`YYYYMMDDTHHMMSSZ`).
fn parse_amz_date(amz_date: &str) -> Result<chrono::DateTime<chrono::Utc>, ProxyError> {
    chrono::NaiveDateTime::parse_from_str(amz_date, "%Y%m%dT%H%M%SZ")
        .map(|d| d.and_utc())
        .map_err(|_| ProxyError::InvalidRequest("missing or invalid x-amz-date".into()))
}

/// Reject a header-signed request whose `x-amz-date` is more than
/// [`MAX_CLOCK_SKEW`] from now. Otherwise a captured request could be replayed
/// for as long as its credential lives.
fn check_request_time(amz_date: &str) -> Result<(), ProxyError> {
    let age = chrono::Utc::now() - parse_amz_date(amz_date)?;
    if age.abs() > MAX_CLOCK_SKEW {
        tracing::warn!(%amz_date, "request time too skewed");
        return Err(ProxyError::RequestTimeTooSkewed);
    }
    Ok(())
}

/// Longest presigned-URL lifetime accepted, in seconds (7 days, matching S3).
const MAX_PRESIGNED_EXPIRES: u64 = 604_800;

/// Reject a presigned request outside `[X-Amz-Date, X-Amz-Date + X-Amz-Expires]`.
///
/// Like S3, a signing time up to 15 minutes ahead of our clock is tolerated
/// (signer clock drift); the trailing edge gets only a few seconds. The
/// `X-Amz-Expires` cap also keeps the date arithmetic far from overflow on
/// unauthenticated input.
fn check_presigned_window(amz_date: &str, expires_secs: u64) -> Result<(), ProxyError> {
    const EXPIRY_SKEW: chrono::Duration = chrono::Duration::seconds(5);

    if expires_secs > MAX_PRESIGNED_EXPIRES {
        return Err(ProxyError::InvalidRequest(format!(
            "X-Amz-Expires must be at most {MAX_PRESIGNED_EXPIRES} seconds"
        )));
    }
    let signed = parse_amz_date(amz_date)?;
    let now = chrono::Utc::now();

    if now + MAX_CLOCK_SKEW < signed {
        tracing::warn!(%amz_date, "presigned URL not yet valid");
        return Err(ProxyError::AccessDenied);
    }
    if now > signed + chrono::Duration::seconds(expires_secs as i64) + EXPIRY_SKEW {
        tracing::warn!(%amz_date, expires_secs, "presigned URL expired");
        return Err(ProxyError::ExpiredCredentials);
    }
    Ok(())
}

/// Reject `x-amz-*` request headers that weren't signed (S3's
/// `HeadersNotSigned`). Unsigned, they could change what a signed request does,
/// e.g. `x-amz-copy-source` turns a signed PUT into a CopyObject.
///
/// `x-amz-cf-id` is exempt, as in S3: CloudFront (and edge-optimized API
/// Gateway) adds it to every origin request.
/// `optional` names further headers that may be left unsigned.
fn check_amz_headers_signed(
    headers: &HeaderMap,
    auth: &SigV4Auth,
    optional: &[&str],
) -> Result<(), ProxyError> {
    if let Some(name) = headers.keys().map(|k| k.as_str()).find(|name| {
        name.starts_with("x-amz-")
            && *name != "x-amz-cf-id"
            && !optional.contains(name)
            && !auth.signed_headers.iter().any(|h| h == name)
    }) {
        tracing::warn!(
            header = name,
            "signed request carries an unsigned x-amz-* header"
        );
        return Err(ProxyError::AccessDenied);
    }
    Ok(())
}

/// The query string with the `X-Amz-Signature` and `X-Amz-Security-Token`
/// values replaced by `REDACTED`, for logging. A logged presigned URL is
/// otherwise a working bearer credential until it expires. Use it wherever a
/// request's query string is logged.
pub fn redact_query(query: &str) -> String {
    query
        .split('&')
        .map(|p| match p.split_once('=') {
            Some((k @ ("X-Amz-Signature" | "X-Amz-Security-Token"), _)) => {
                format!("{k}=REDACTED")
            }
            _ => p.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Shared core: reconstruct the canonical request, derive the signing key, and
/// constant-time compare against the provided signature. Callers supply the
/// already-canonicalized query, payload hash, and string-to-sign date so the
/// header vs. presigned differences live entirely in the thin wrappers above.
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_signed(
    method: &http::Method,
    uri_path: &str,
    canonical_query: &str,
    headers: &HeaderMap,
    auth: &SigV4Auth,
    secret_access_key: &str,
    payload_hash: &str,
    amz_date: &str,
) -> Result<bool, ProxyError> {
    let canonical_headers: String = auth
        .signed_headers
        .iter()
        .map(|name| {
            // Every value of a repeated header is signed, comma-joined per the
            // SigV4 spec. Otherwise a second value could be added unsigned.
            let value = headers
                .get_all(name.as_str())
                .iter()
                .map(|v| v.to_str().unwrap_or("").trim())
                .collect::<Vec<_>>()
                .join(",");
            format!("{}:{}\n", name, value)
        })
        .collect();

    let signed_headers_str = auth.signed_headers.join(";");

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method, uri_path, canonical_query, canonical_headers, signed_headers_str, payload_hash
    );

    let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));

    let credential_scope = format!(
        "{}/{}/{}/aws4_request",
        auth.date_stamp, auth.region, auth.service
    );

    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date, credential_scope, canonical_request_hash
    );

    // Derive signing key
    let k_date = hmac_sha256(
        format!("AWS4{}", secret_access_key).as_bytes(),
        auth.date_stamp.as_bytes(),
    )?;
    let k_region = hmac_sha256(&k_date, auth.region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, auth.service.as_bytes())?;
    let signing_key = hmac_sha256(&k_service, b"aws4_request")?;

    let expected_signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes())?);

    let matched = constant_time_eq(expected_signature.as_bytes(), auth.signature.as_bytes());

    if !matched {
        tracing::warn!(
            access_key_id = %auth.access_key_id,
            region = %auth.region,
            "SigV4 signature mismatch"
        );
        // A literal space in the canonical URI means a decoded path reached
        // signing (clients sign `%20`) — the usual cause of this mismatch.
        if uri_path.contains(' ') {
            tracing::warn!("signing path has a literal space; pass the percent-encoded path, not the decoded one");
        }
        tracing::debug!(
            // The canonical query still holds X-Amz-Security-Token.
            canonical_request = %canonical_request
                .lines()
                .map(redact_query)
                .collect::<Vec<_>>()
                .join("\n"),
            string_to_sign = %string_to_sign,
            "SigV4 signature mismatch details — compare canonical_request with client-side (aws --debug)"
        );
    }

    Ok(matched)
}

/// Build a [`SigV4Auth`] from the raw credential scope, signed headers, and
/// signature strings (decoded — no percent-encoding).
///
/// As in S3, `host` must be signed: without it the signature would verify on
/// any deployment that shares the credential.
fn build_sigv4_auth(
    credential: &str,
    signed_headers: &str,
    signature: &str,
) -> Result<SigV4Auth, ProxyError> {
    // Parse credential: AKID/date/region/service/aws4_request
    let cred_parts: Vec<&str> = credential.split('/').collect();
    if cred_parts.len() != 5 || cred_parts[4] != "aws4_request" {
        return Err(ProxyError::InvalidRequest(
            "malformed credential scope".into(),
        ));
    }

    let signed_headers: Vec<String> = signed_headers.split(';').map(String::from).collect();
    if !signed_headers.iter().any(|h| h == "host") {
        return Err(ProxyError::InvalidRequest(
            "SignedHeaders must include host".into(),
        ));
    }

    Ok(SigV4Auth {
        access_key_id: cred_parts[0].to_string(),
        date_stamp: cred_parts[1].to_string(),
        region: cred_parts[2].to_string(),
        service: cred_parts[3].to_string(),
        signed_headers,
        signature: signature.to_string(),
    })
}

/// Look up a query param by exact key, returning its raw (still-encoded) value.
fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k == key).then_some(v)
    })
}

/// Percent-decode a query param value (lossy on invalid UTF-8).
fn decode(value: &str) -> String {
    percent_encoding::percent_decode_str(value)
        .decode_utf8_lossy()
        .into_owned()
}

/// Build the SigV4 canonical query string: every parameter as `key=value`,
/// sorted.
///
/// A value-less flag parameter (e.g. `?uploads`, `?delete`) is canonicalized
/// with an empty value and a trailing `=` per the SigV4 spec. Clients (and
/// backends) sign it that way, so the proxy must reconstruct it identically on
/// both the inbound-verification and outbound-signing sides or the signature
/// will not match. Empty segments (from a stray `&`) are dropped.
pub(crate) fn canonicalize_query_string(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    // Borrow params that are already `key=value`; only the value-less flags
    // (`?delete`, `?uploads`) need an owned `key=`. This keeps the common path
    // allocation-free on the per-request signing/verification hot path.
    let mut parts: Vec<std::borrow::Cow<str>> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            if p.contains('=') {
                std::borrow::Cow::Borrowed(p)
            } else {
                std::borrow::Cow::Owned(format!("{p}="))
            }
        })
        .collect();
    parts.sort_unstable();
    parts.join("&")
}

pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, ProxyError> {
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|e| ProxyError::Internal(e.to_string()))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

/// Compare two byte slices in constant time (for a given length), so the
/// comparison doesn't leak how many leading bytes matched.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

#[cfg(test)]
mod tests {
    use super::canonicalize_query_string;

    #[test]
    fn empty_query_is_empty() {
        assert_eq!(canonicalize_query_string(""), "");
    }

    #[test]
    fn value_less_flag_gets_trailing_equals() {
        // The bug that broke multipart and batch delete: `?uploads` / `?delete`
        // must canonicalize to `uploads=` / `delete=`.
        assert_eq!(canonicalize_query_string("uploads"), "uploads=");
        assert_eq!(canonicalize_query_string("delete"), "delete=");
    }

    #[test]
    fn valued_params_are_sorted_and_unchanged() {
        assert_eq!(
            canonicalize_query_string("list-type=2&prefix=foo"),
            "list-type=2&prefix=foo"
        );
        // Sorting is by the full encoded parameter.
        assert_eq!(
            canonicalize_query_string("partNumber=1&uploadId=abc"),
            "partNumber=1&uploadId=abc"
        );
        assert_eq!(canonicalize_query_string("b=2&a=1"), "a=1&b=2");
    }

    #[test]
    fn mixed_flag_and_valued_params() {
        // Real shape of a versioned delete-style request.
        assert_eq!(
            canonicalize_query_string("versionId=v1&delete"),
            "delete=&versionId=v1"
        );
    }

    #[test]
    fn redact_query_hides_signature_and_token() {
        assert_eq!(
            super::redact_query("a=1&X-Amz-Signature=abc&X-Amz-Security-Token=t&b"),
            "a=1&X-Amz-Signature=REDACTED&X-Amz-Security-Token=REDACTED&b"
        );
    }

    #[test]
    fn stray_empty_segments_are_dropped() {
        assert_eq!(canonicalize_query_string("delete&"), "delete=");
    }
}
