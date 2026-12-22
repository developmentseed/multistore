//! Backend URL building and request signing for raw signed (non-presigned)
//! S3 operations.
//!
//! These helpers build the backend URL and sign the request for the operations
//! that go through [`ProxyBackend::send_raw`](crate::backend::ProxyBackend::send_raw):
//! the multipart operations (CreateMultipartUpload, UploadPart,
//! CompleteMultipartUpload, AbortMultipartUpload) and batch delete
//! (DeleteObjects).

use crate::backend::request_signer::{header_value, S3RequestSigner};
use crate::error::ProxyError;
use crate::types::{BucketConfig, S3Operation};
use http::{HeaderMap, Method};
use url::Url;

/// SigV4 canonical path encoding: everything but RFC 3986 unreserved
/// characters is percent-encoded; `/` stays raw as the segment separator.
///
/// AWS (and MinIO) reconstruct the canonical URI by strict-encoding the
/// decoded request path, and `url::Url` leaves `=` and friends literal in
/// paths — so the key must be encoded with this exact set before it is
/// spliced into the URL, or the backend signature won't match
/// (`SignatureDoesNotMatch`). This is the same strict set `object_store`
/// applies when building presigned URLs for the CRUD operations.
pub(crate) const S3_PATH_ENCODE_SET: &percent_encoding::AsciiSet =
    &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~')
        .remove(b'/');

/// Map a client-visible key into the backend key space by prepending
/// `backend_prefix`.
pub(crate) fn apply_backend_prefix(config: &BucketConfig, key: &str) -> String {
    match &config.backend_prefix {
        Some(prefix) => {
            let p = prefix.trim_end_matches('/');
            if p.is_empty() {
                key.to_string()
            } else {
                format!("{p}/{key}")
            }
        }
        None => key.to_string(),
    }
}

/// Build the backend URL for an S3 operation.
///
/// Used by every request that goes through raw signed HTTP rather than a
/// presigned URL: multipart, batch delete, copy and version-scoped reads.
pub fn build_backend_url(
    config: &BucketConfig,
    operation: &S3Operation,
) -> Result<String, ProxyError> {
    // `endpoint` is optional for S3 buckets: without one, derive AWS's regional
    // endpoint the same way the presigned (`object_store`) path does, so both
    // paths address the same backend.
    let endpoint = match config.option("endpoint") {
        Some(e) if !e.is_empty() => e.to_string(),
        _ => format!(
            "https://s3.{}.amazonaws.com",
            config.option("region").unwrap_or("us-east-1")
        ),
    };
    let base = endpoint.trim_end_matches('/');
    let bucket = config.option("bucket_name").unwrap_or("");
    let bucket_is_empty = bucket.is_empty();

    // Batch delete targets the bucket, not a key: `{base}[/{bucket}]?delete`.
    if matches!(operation, S3Operation::DeleteObjects { .. }) {
        return Ok(if bucket_is_empty {
            format!("{base}?delete")
        } else {
            format!("{base}/{bucket}?delete")
        });
    }

    // Backstop: keys are validated at operation-parse time
    // (`build_s3_operation`); enforce here too so a hand-built operation can
    // never splice a degenerate key (`a//b`, `..`) into a URL that
    // normalizes to a different — possibly cross-bucket — target.
    crate::api::request::validate_key(operation.key())?;

    let key = apply_backend_prefix(config, operation.key());
    let key = percent_encoding::utf8_percent_encode(&key, S3_PATH_ENCODE_SET).to_string();

    let mut url = if bucket_is_empty {
        format!("{}/{}", base, key)
    } else {
        format!("{}/{}/{}", base, bucket, key)
    };

    match operation {
        S3Operation::CreateMultipartUpload { .. } => {
            url.push_str("?uploads");
        }
        S3Operation::UploadPart {
            upload_id,
            part_number,
            ..
        } => {
            let qs = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("partNumber", &part_number.to_string())
                .append_pair("uploadId", upload_id)
                .finish();
            url.push('?');
            url.push_str(&qs);
        }
        S3Operation::GetObject {
            version: Some(version),
            ..
        }
        | S3Operation::HeadObject {
            version: Some(version),
            ..
        } => {
            let qs = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("versionId", version)
                .finish();
            url.push('?');
            url.push_str(&qs);
        }
        S3Operation::CompleteMultipartUpload { upload_id, .. }
        | S3Operation::AbortMultipartUpload { upload_id, .. } => {
            let qs = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("uploadId", upload_id)
                .finish();
            url.push('?');
            url.push_str(&qs);
        }
        _ => {}
    }

    Ok(url)
}

/// Sign an outbound S3 request using credentials from the bucket config.
///
/// Used for multipart operations only. CRUD operations use presigned URLs.
pub(crate) fn sign_s3_request(
    method: &Method,
    url: &str,
    headers: &mut HeaderMap,
    config: &BucketConfig,
    payload_hash: &str,
) -> Result<(), ProxyError> {
    let access_key = config.option("access_key_id").unwrap_or("");
    let secret_key = config.option("secret_access_key").unwrap_or("");
    let region = config.option("region").unwrap_or("us-east-1");
    let has_credentials = !access_key.is_empty() && !secret_key.is_empty();

    let parsed_url =
        Url::parse(url).map_err(|e| ProxyError::Internal(format!("invalid backend URL: {}", e)))?;

    if has_credentials {
        let session_token = config.option("token").map(|s| s.to_string());
        let signer = S3RequestSigner::new(
            access_key.to_string(),
            secret_key.to_string(),
            region.to_string(),
            session_token,
        );
        signer.sign_request(method, &parsed_url, headers, payload_hash)?;
    } else {
        let host = parsed_url
            .host_str()
            .ok_or_else(|| ProxyError::Internal("no host in URL".into()))?;
        let host_header = if let Some(port) = parsed_url.port() {
            format!("{}:{}", host, port)
        } else {
            host.to_string()
        };
        headers.insert("host", header_value("host", &host_header)?);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn test_bucket_config() -> BucketConfig {
        let mut backend_options = HashMap::new();
        backend_options.insert(
            "endpoint".into(),
            "https://s3.us-east-1.amazonaws.com".into(),
        );
        backend_options.insert("bucket_name".into(), "my-backend-bucket".into());
        BucketConfig {
            name: "test".into(),
            backend_type: crate::types::BackendType::S3,
            backend_prefix: None,
            anonymous_access: false,
            allowed_roles: vec![],
            backend_options,
        }
    }

    /// `endpoint` is optional for S3 buckets (derived from `region`), so a
    /// region-only config must still produce an absolute URL — otherwise a
    /// versioned read or multipart call fails with a 500 "invalid backend URL".
    #[test]
    fn endpoint_is_derived_from_region_when_omitted() {
        let mut config = test_bucket_config();
        config.backend_options.remove("endpoint");
        config
            .backend_options
            .insert("region".into(), "eu-west-2".into());
        let op = S3Operation::GetObject {
            bucket: "test".into(),
            key: "obj.txt".into(),
            version: Some("v42".into()),
        };

        let url = build_backend_url(&config, &op).unwrap();

        assert_eq!(
            url,
            "https://s3.eu-west-2.amazonaws.com/my-backend-bucket/obj.txt?versionId=v42"
        );
        assert!(Url::parse(&url).is_ok());
    }

    /// An empty (or `/`) `backend_prefix` means "no prefix", as it does on the
    /// presigned path — not a leading empty segment (`bucket//key`), which
    /// would address a different object than an unversioned read of the key.
    #[test]
    fn empty_backend_prefix_adds_no_segment() {
        let mut config = test_bucket_config();
        config.backend_prefix = Some("/".into());
        let op = S3Operation::GetObject {
            bucket: "test".into(),
            key: "obj.txt".into(),
            version: Some("v42".into()),
        };

        let url = build_backend_url(&config, &op).unwrap();

        assert!(
            url.ends_with("/my-backend-bucket/obj.txt?versionId=v42"),
            "{url}"
        );
    }

    #[test]
    fn degenerate_keys_are_rejected_before_url_build() {
        let config = test_bucket_config();
        for key in ["a//b.txt", "a/../b.txt"] {
            let op = S3Operation::CreateMultipartUpload {
                bucket: "test".into(),
                key: key.into(),
            };
            assert!(
                build_backend_url(&config, &op).is_err(),
                "hand-built op with key {key:?} must not reach the URL"
            );
        }
    }

    #[test]
    fn upload_id_with_special_chars_is_encoded() {
        let config = test_bucket_config();
        let malicious_upload_id = "abc&x-amz-acl=public-read&foo=bar";
        let op = S3Operation::UploadPart {
            bucket: "test".into(),
            key: "file.bin".into(),
            upload_id: malicious_upload_id.into(),
            part_number: 1,
        };

        let url = build_backend_url(&config, &op).unwrap();

        // The & and = characters in upload_id must be percent-encoded so they
        // cannot act as query parameter separators/assignments.
        let query = url.split_once('?').unwrap().1;
        let params: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();

        // Should be exactly 2 params: partNumber and uploadId
        assert_eq!(
            params.len(),
            2,
            "expected 2 query params, got: {:?}",
            params
        );
        assert!(params.iter().any(|(k, v)| k == "partNumber" && v == "1"));
        assert!(params
            .iter()
            .any(|(k, v)| k == "uploadId" && v == malicious_upload_id));
    }

    #[test]
    fn upload_id_encoded_in_complete_multipart() {
        let config = test_bucket_config();
        let op = S3Operation::CompleteMultipartUpload {
            bucket: "test".into(),
            key: "file.bin".into(),
            upload_id: "id&injected=true".into(),
        };

        let url = build_backend_url(&config, &op).unwrap();

        assert!(
            !url.contains("injected=true"),
            "upload_id was not encoded: {}",
            url
        );
    }

    #[test]
    fn key_special_chars_percent_encoded_in_backend_path() {
        let config = test_bucket_config();
        let op = S3Operation::CreateMultipartUpload {
            bucket: "test".into(),
            key: "by_country/country_iso=ETH/ETH file.pmtiles".into(),
        };

        let url = build_backend_url(&config, &op).unwrap();

        // `=` and space are outside the AWS strict set and must be encoded;
        // `/` stays raw as the segment separator.
        assert_eq!(
            url,
            "https://s3.us-east-1.amazonaws.com/my-backend-bucket/by_country/country_iso%3DETH/ETH%20file.pmtiles?uploads"
        );
        // Url::parse must not re-encode the result: what sign_request signs
        // (`url.path()`) is byte-identical to the wire path.
        assert_eq!(
            Url::parse(&url).unwrap().path(),
            "/my-backend-bucket/by_country/country_iso%3DETH/ETH%20file.pmtiles"
        );
    }

    #[test]
    fn key_aws_special_chars_encoded_slash_preserved() {
        let config = test_bucket_config();
        let op = S3Operation::UploadPart {
            bucket: "test".into(),
            key: "p!('*'):@+,;$&/f.bin".into(),
            upload_id: "uid".into(),
            part_number: 1,
        };

        let url = build_backend_url(&config, &op).unwrap();

        let path = url.split_once('?').unwrap().0;
        assert_eq!(
            path,
            "https://s3.us-east-1.amazonaws.com/my-backend-bucket/p%21%28%27%2A%27%29%3A%40%2B%2C%3B%24%26/f.bin"
        );
    }

    #[test]
    fn key_with_literal_percent_triplet_is_double_encoded() {
        // A key that literally contains `%3D` (already decoded upstream) must
        // go out as `%253D`, not be mistaken for an encoded `=`.
        let config = test_bucket_config();
        let op = S3Operation::CreateMultipartUpload {
            bucket: "test".into(),
            key: "weird/%3D-literal.txt".into(),
        };

        let url = build_backend_url(&config, &op).unwrap();

        assert_eq!(
            url,
            "https://s3.us-east-1.amazonaws.com/my-backend-bucket/weird/%253D-literal.txt?uploads"
        );
    }

    #[test]
    fn normal_upload_id_works() {
        let config = test_bucket_config();
        let op = S3Operation::UploadPart {
            bucket: "test".into(),
            key: "file.bin".into(),
            upload_id: "2~abcdef1234567890".into(),
            part_number: 3,
        };

        let url = build_backend_url(&config, &op).unwrap();

        assert!(url.starts_with("https://s3.us-east-1.amazonaws.com/my-backend-bucket/file.bin?"));
        assert!(url.contains("partNumber=3"));
        assert!(
            url.contains("uploadId=2~abcdef1234567890")
                || url.contains("uploadId=2%7Eabcdef1234567890")
        );
    }
}
