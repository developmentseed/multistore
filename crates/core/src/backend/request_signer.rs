//! Outbound SigV4 request signing.
//!
//! [`S3RequestSigner`] signs raw HTTP requests destined for S3-compatible
//! backends using AWS Signature Version 4. Used for the operations that go
//! through [`backend::ProxyBackend::send_raw`](crate::backend::ProxyBackend::send_raw)
//! rather than presigned URLs: multipart operations (CreateMultipartUpload,
//! UploadPart, CompleteMultipartUpload, AbortMultipartUpload) and batch delete
//! (DeleteObjects).

use crate::auth::sigv4::{canonicalize_query_string, hmac_sha256};
use crate::error::ProxyError;
use http::{HeaderMap, HeaderValue};

/// Build a [`HeaderValue`] from a string produced at runtime.
///
/// Header values must be visible ASCII; anything else (a control character in
/// a configured session token, say) is an error to report, not a reason to
/// panic mid-request. The value itself is deliberately kept out of the
/// message because it may be a credential.
pub(crate) fn header_value(name: &str, value: &str) -> Result<HeaderValue, ProxyError> {
    HeaderValue::from_str(value)
        .map_err(|_| ProxyError::Internal(format!("invalid value for `{name}` header")))
}

/// Signs outbound HTTP requests using AWS SigV4.
pub struct S3RequestSigner {
    /// AWS access key ID.
    pub access_key_id: String,
    /// AWS secret access key used for HMAC signing.
    pub secret_access_key: String,
    /// AWS region (e.g. "us-east-1").
    pub region: String,
    /// AWS service name (typically "s3").
    pub service: String,
    /// Optional session token for temporary credentials.
    pub session_token: Option<String>,
}

impl S3RequestSigner {
    /// Create a new signer for the given credentials and region.
    pub fn new(
        access_key_id: String,
        secret_access_key: String,
        region: String,
        session_token: Option<String>,
    ) -> Self {
        Self {
            access_key_id,
            secret_access_key,
            region,
            service: "s3".to_string(),
            session_token,
        }
    }

    /// Sign an outbound request using AWS SigV4.
    ///
    /// This adds Authorization, x-amz-date, x-amz-content-sha256, and Host
    /// headers to the provided header map.
    pub fn sign_request(
        &self,
        method: &http::Method,
        url: &url::Url,
        headers: &mut HeaderMap,
        payload_hash: &str,
    ) -> Result<(), ProxyError> {
        use chrono::Utc;

        let now = Utc::now();
        let date_stamp = now.format("%Y%m%d").to_string();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();

        // Set required headers
        headers.insert("x-amz-date", header_value("x-amz-date", &amz_date)?);
        headers.insert(
            "x-amz-content-sha256",
            header_value("x-amz-content-sha256", payload_hash)?,
        );

        if let Some(token) = &self.session_token {
            headers.insert(
                "x-amz-security-token",
                header_value("x-amz-security-token", token)?,
            );
        }

        let host = url
            .host_str()
            .ok_or_else(|| ProxyError::Internal("no host in URL".into()))?;
        let host_header = if let Some(port) = url.port() {
            format!("{}:{}", host, port)
        } else {
            host.to_string()
        };
        headers.insert("host", header_value("host", &host_header)?);

        // Canonical request. The query must be in SigV4 canonical form — every
        // parameter as `key=value` (value-less flags like `?uploads`/`?delete`
        // get a trailing `=`), sorted — or the backend rejects the signature.
        let canonical_uri = url.path();
        let canonical_querystring = canonicalize_query_string(url.query().unwrap_or(""));

        let mut signed_header_names: Vec<&str> = headers.keys().map(|k| k.as_str()).collect();
        signed_header_names.sort();

        let canonical_headers: String = signed_header_names
            .iter()
            .map(|k| {
                let v = headers.get(*k).and_then(|v| v.to_str().ok()).unwrap_or("");
                // SigV4 trims values and collapses runs of spaces.
                let v = v.split_whitespace().collect::<Vec<_>>().join(" ");
                format!("{}:{}\n", k, v)
            })
            .collect();

        let signed_headers = signed_header_names.join(";");

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method,
            canonical_uri,
            canonical_querystring,
            canonical_headers,
            signed_headers,
            payload_hash
        );

        // String to sign
        let credential_scope = format!(
            "{}/{}/{}/aws4_request",
            date_stamp, self.region, self.service
        );

        use sha2::{Digest, Sha256};
        let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));

        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            amz_date, credential_scope, canonical_request_hash
        );

        // Derive signing key
        let k_date = hmac_sha256(
            format!("AWS4{}", self.secret_access_key).as_bytes(),
            date_stamp.as_bytes(),
        )?;
        let k_region = hmac_sha256(&k_date, self.region.as_bytes())?;
        let k_service = hmac_sha256(&k_region, self.service.as_bytes())?;
        let signing_key = hmac_sha256(&k_service, b"aws4_request")?;

        // Signature
        let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes())?);

        // Authorization header
        let auth_header = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            self.access_key_id, credential_scope, signed_headers, signature
        );
        headers.insert(
            "authorization",
            header_value("authorization", &auth_header)?,
        );

        Ok(())
    }
}

/// Hash a payload for SigV4. For streaming/unsigned payloads, use the
/// special sentinel value.
pub fn hash_payload(payload: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(payload))
}

/// The SigV4 sentinel for unsigned payloads (used with streaming uploads).
pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

#[cfg(test)]
mod tests {
    use super::*;

    /// SigV4 collapses runs of spaces in header values before signing, and the
    /// backend does the same, so both spellings must get the same signature.
    #[test]
    fn repeated_spaces_in_a_header_value_are_collapsed_before_signing() {
        let url = "https://s3.us-east-1.amazonaws.com/b/k".parse().unwrap();
        let signer = S3RequestSigner::new("AK".into(), "SK".into(), "us-east-1".into(), None);
        let sign = |content_type: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert("content-type", content_type.parse().unwrap());
            signer
                .sign_request(&http::Method::PUT, &url, &mut headers, UNSIGNED_PAYLOAD)
                .unwrap();
            headers
        };
        // Signatures only compare within the same second.
        let (one, two) = loop {
            let pair = (
                sign("text/plain; charset=utf-8"),
                sign(" text/plain;  charset=utf-8"),
            );
            if pair.0["x-amz-date"] == pair.1["x-amz-date"] {
                break pair;
            }
        };
        assert_eq!(one["authorization"], two["authorization"]);
    }
}
