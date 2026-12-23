//! Parse incoming HTTP requests into typed S3 operations.

use crate::error::ProxyError;
use crate::types::S3Operation;
use http::Method;

/// Extract the bucket and key from a path-style S3 request.
///
/// Path-style: `/{bucket}/{key}`
/// Virtual-hosted-style: Host header `{bucket}.s3.example.com` with path `/{key}`
///
/// `copy_source_override` replaces the `x-amz-copy-source` header when
/// resolving a `CopyObject` or `UploadPartCopy` source — see
/// [`RequestInfo::copy_source`]. Pass `None` to use the header as the client
/// sent it.
///
/// [`RequestInfo::copy_source`]: crate::route_handler::RequestInfo::copy_source
pub fn parse_s3_request(
    method: &Method,
    uri_path: &str,
    query: Option<&str>,
    headers: &http::HeaderMap,
    host_style: HostStyle,
    copy_source_override: Option<&str>,
) -> Result<S3Operation, ProxyError> {
    // GET / with path-style → ListBuckets (no bucket in path)
    if matches!(host_style, HostStyle::Path) && uri_path.trim_start_matches('/').is_empty() {
        if *method == Method::GET {
            return Ok(S3Operation::ListBuckets);
        }
        return Err(ProxyError::InvalidRequest(
            "unsupported operation on /".into(),
        ));
    }

    let (bucket, key) = match host_style {
        HostStyle::Path => parse_path_style(uri_path)?,
        HostStyle::VirtualHosted { bucket } => {
            (bucket, uri_path.trim_start_matches('/').to_string())
        }
    };

    // Server-side copy (CopyObject, and UploadPartCopy when the PUT also
    // carries `uploadId`/`partNumber`) arrives as a PUT carrying
    // `x-amz-copy-source`.
    // It cannot go through the presigned forward path (which would drop the
    // header and overwrite the destination with an empty body), so it parses
    // into its own operation handled by `execute_copy`. Callers that invoke
    // `build_s3_operation` directly (custom resolvers) must replicate this
    // check — `build_s3_operation` has no access to headers.
    if *method == Method::PUT && headers.contains_key("x-amz-copy-source") {
        // The override (a namespace-mapped copy-source) wins when present; the
        // header itself stays untouched because the client signed it.
        let copy_source = match copy_source_override {
            Some(mapped) => mapped,
            None => headers["x-amz-copy-source"].to_str().map_err(|_| {
                ProxyError::InvalidRequest("x-amz-copy-source is not valid UTF-8".into())
            })?,
        };
        return build_copy_object(bucket, key, copy_source, query);
    }

    build_s3_operation(method, bucket, key, query)
}

/// Build a copy operation from the destination bucket/key and the
/// `x-amz-copy-source` header value.
///
/// A copy-source PUT carrying `uploadId` is an
/// [`UploadPartCopy`](S3Operation::UploadPartCopy) (it then also needs
/// `partNumber`); otherwise it is a single-request
/// [`CopyObject`](S3Operation::CopyObject). Both share the copy-source parsing
/// and key validation.
fn build_copy_object(
    dest_bucket: String,
    dest_key: String,
    copy_source: &str,
    query: Option<&str>,
) -> Result<S3Operation, ProxyError> {
    validate_key(&dest_key)?;
    let (src_bucket, src_key, src_version) = parse_copy_source(copy_source)?;
    validate_key(&src_key)?;

    let query_params = parse_query_params(query);
    let upload_id = query_params
        .iter()
        .find(|(k, _)| k == "uploadId")
        .map(|(_, v)| v.clone());

    if let Some(upload_id) = upload_id {
        let part_number = parse_part_number(&query_params)?;
        return Ok(S3Operation::UploadPartCopy {
            bucket: dest_bucket,
            key: dest_key,
            upload_id,
            part_number,
            src_bucket,
            src_key,
            src_version,
        });
    }

    Ok(S3Operation::CopyObject {
        bucket: dest_bucket,
        key: dest_key,
        src_bucket,
        src_key,
        src_version,
    })
}

/// Read the `partNumber` query parameter of a multipart part request.
fn parse_part_number(query_params: &[(String, String)]) -> Result<u32, ProxyError> {
    query_params
        .iter()
        .find(|(k, _)| k == "partNumber")
        .and_then(|(_, v)| v.parse().ok())
        .ok_or_else(|| ProxyError::InvalidRequest("missing partNumber".into()))
}

/// Parse an `x-amz-copy-source` value into `(bucket, key, versionId)`.
///
/// The wire format is `[/]sourcebucket/sourcekey[?versionId=id]` with the key
/// percent-encoded (per the S3 spec). The key is decoded to its client-visible
/// form here; the backend copy-source header re-encodes it against the backend
/// key space when the copy is dispatched.
fn parse_copy_source(raw: &str) -> Result<(String, String, Option<String>), ProxyError> {
    let s = raw.strip_prefix('/').unwrap_or(raw);
    let (path, version) = match s.split_once("?versionId=") {
        Some((p, v)) => (p, (!v.is_empty()).then(|| v.to_string())),
        None => (s, None),
    };
    let (bucket, key_encoded) = path.split_once('/').ok_or_else(|| {
        ProxyError::InvalidRequest("x-amz-copy-source must be `bucket/key`".into())
    })?;
    if bucket.is_empty() {
        return Err(ProxyError::InvalidRequest(
            "x-amz-copy-source has an empty bucket".into(),
        ));
    }
    let key = percent_encoding::percent_decode_str(key_encoded)
        .decode_utf8()
        .map_err(|_| ProxyError::InvalidRequest("x-amz-copy-source key is not valid UTF-8".into()))?
        .into_owned();
    if key.is_empty() {
        return Err(ProxyError::InvalidRequest(
            "x-amz-copy-source has an empty key".into(),
        ));
    }
    Ok((bucket.to_string(), key, version))
}

/// Build an [`S3Operation`] from an already-extracted bucket, key, and query.
///
/// This is used by both [`parse_s3_request`] and custom resolvers that parse
/// the path themselves (e.g., Source Cooperative).
pub fn build_s3_operation(
    method: &Method,
    bucket: String,
    key: String,
    query: Option<&str>,
) -> Result<S3Operation, ProxyError> {
    validate_key(&key)?;
    let query_params = parse_query_params(query);

    // Check for multipart upload query params
    let upload_id = query_params
        .iter()
        .find(|(k, _)| k == "uploadId")
        .map(|(_, v)| v.clone());

    let has = |name: &str| query_params.iter().any(|(k, _)| k == name);

    // Object versions are not addressable through the proxy: reads and deletes
    // would hit the *current* object, and the version list cannot be produced
    // (object_store does not list versions). Refuse rather than answer for a
    // different object. A versioned copy-source is handled separately.
    if has("versionId") || has("versions") {
        return Err(ProxyError::NotImplemented(
            "object versioning (versionId / ListObjectVersions) is not supported".into(),
        ));
    }

    match *method {
        Method::GET => {
            if key.is_empty() {
                // ListBucket — pass the raw query string through so the proxy
                // can forward all list params (prefix, delimiter, max-keys,
                // continuation-token, list-type, start-after, etc.) to the backend.
                Ok(S3Operation::ListBucket {
                    bucket,
                    raw_query: query.map(|q| q.to_string()),
                })
            } else {
                Ok(S3Operation::GetObject {
                    bucket,
                    key,
                    version: None,
                })
            }
        }
        Method::HEAD => Ok(S3Operation::HeadObject { bucket, key }),
        Method::PUT => {
            if let Some(upload_id) = upload_id {
                let part_number = parse_part_number(&query_params)?;

                Ok(S3Operation::UploadPart {
                    bucket,
                    key,
                    upload_id,
                    part_number,
                })
            } else {
                // `x-amz-copy-source` (CopyObject / UploadPartCopy) is handled
                // upstream in `parse_s3_request` before it reaches here. Callers that invoke
                // `build_s3_operation` directly (custom resolvers) are
                // responsible for their own copy-source handling.
                // ponytail: deferred — trailer checksums (`x-amz-checksum-*`)
                // sent on writes are dropped, not forwarded; they need the
                // header-signing forward path. See
                // .plans/2026-06-23-data-edit-operations-design.md.
                Ok(S3Operation::PutObject { bucket, key })
            }
        }
        Method::POST => {
            if has("uploads") {
                Ok(S3Operation::CreateMultipartUpload { bucket, key })
            } else if let Some(upload_id) = upload_id {
                Ok(S3Operation::CompleteMultipartUpload {
                    bucket,
                    key,
                    upload_id,
                })
            } else if has("delete") {
                // Batch delete: `POST /{bucket}?delete` with an XML body listing
                // keys. The keys (and per-key authorization) are handled once the
                // body is materialized.
                Ok(S3Operation::DeleteObjects { bucket })
            } else {
                Err(ProxyError::InvalidRequest(
                    "unsupported POST operation".into(),
                ))
            }
        }
        Method::DELETE => {
            if let Some(upload_id) = upload_id {
                Ok(S3Operation::AbortMultipartUpload {
                    bucket,
                    key,
                    upload_id,
                })
            } else if !key.is_empty() {
                Ok(S3Operation::DeleteObject { bucket, key })
            } else {
                Err(ProxyError::InvalidRequest(
                    "unsupported DELETE operation".into(),
                ))
            }
        }
        _ => Err(ProxyError::InvalidRequest(format!(
            "unsupported method: {}",
            method
        ))),
    }
}

/// Validate a client-visible object key before any backend path is built.
///
/// Every backend URL builder must agree on what a key addresses. The
/// presigned path's `Path::parse` rejects empty and `.`/`..` segments but
/// silently strips a leading/trailing `/`; the raw-signed path
/// (`build_backend_url`) would accept all of them — writing objects the
/// presigned path can't address, breaking listings (object_store fails to
/// parse listed keys with empty segments), and letting a literal `..` reach
/// URL normalization. Reject the whole class loudly, once, for every keyed
/// operation. Real S3 accepts these keys; the proxy is deliberately
/// stricter. Batch-delete body keys are deliberately exempt — they never
/// enter a URL path, and permissiveness there is the remediation route for
/// legacy degenerate keys already on a backend.
pub fn validate_key(key: &str) -> Result<(), ProxyError> {
    if key.is_empty() {
        return Ok(()); // bucket-level operation
    }
    let degenerate_segment = key
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..");
    if degenerate_segment || key.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ProxyError::InvalidRequest(format!(
            "invalid object key {key:?}: empty, `.`, or `..` path segments, \
             leading/trailing slashes, and control characters are not allowed"
        )));
    }
    Ok(())
}

/// How the bucket name was addressed in the incoming request.
#[derive(Debug, Clone)]
pub enum HostStyle {
    /// Path-style: `/{bucket}/{key}`
    Path,
    /// Virtual-hosted-style: bucket extracted from Host header.
    VirtualHosted {
        /// The bucket name taken from the `Host` header.
        bucket: String,
    },
}

fn parse_path_style(path: &str) -> Result<(String, String), ProxyError> {
    let trimmed = path.trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(ProxyError::InvalidRequest("empty path".into()));
    }

    match trimmed.split_once('/') {
        Some((bucket, key)) => Ok((bucket.to_string(), key.to_string())),
        None => Ok((trimmed.to_string(), String::new())),
    }
}

fn parse_query_params(query: Option<&str>) -> Vec<(String, String)> {
    query
        .map(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(
        method: Method,
        path: &str,
        query: Option<&str>,
        headers: &http::HeaderMap,
    ) -> Result<S3Operation, ProxyError> {
        parse_s3_request(&method, path, query, headers, HostStyle::Path, None)
    }

    #[test]
    fn batch_delete_parses_as_delete_objects() {
        let op = parse(
            Method::POST,
            "/my-bucket",
            Some("delete"),
            &http::HeaderMap::new(),
        )
        .unwrap();
        assert!(
            matches!(op, S3Operation::DeleteObjects { ref bucket } if bucket == "my-bucket"),
            "POST ?delete should parse as DeleteObjects, got {op:?}"
        );
    }

    #[test]
    fn post_without_known_subresource_is_rejected() {
        let err = parse(
            Method::POST,
            "/my-bucket/key",
            None,
            &http::HeaderMap::new(),
        )
        .unwrap_err();
        assert!(matches!(err, ProxyError::InvalidRequest(_)));
    }

    #[test]
    fn copy_source_put_parses_as_copy_object() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-amz-copy-source", "/src-bucket/src-key".parse().unwrap());
        let op = parse(Method::PUT, "/dst-bucket/dst-key", None, &headers).unwrap();
        assert!(
            matches!(
                op,
                S3Operation::CopyObject {
                    ref bucket,
                    ref key,
                    ref src_bucket,
                    ref src_key,
                    src_version: None,
                } if bucket == "dst-bucket"
                    && key == "dst-key"
                    && src_bucket == "src-bucket"
                    && src_key == "src-key"
            ),
            "copy-source PUT must parse as CopyObject, got {op:?}"
        );
    }

    /// A path-mapping proxy hands the gateway a copy-source rewritten into the
    /// internal bucket namespace; the signed header keeps its client-facing
    /// form, so the override — not the header — must resolve the source.
    #[test]
    fn copy_source_override_replaces_the_signed_header() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "x-amz-copy-source",
            "/account/product/README.md".parse().unwrap(),
        );
        let op = parse_s3_request(
            &Method::PUT,
            "/account:product/dst-key",
            None,
            &headers,
            HostStyle::Path,
            Some("/account:product/README.md"),
        )
        .unwrap();
        match op {
            S3Operation::CopyObject {
                src_bucket,
                src_key,
                ..
            } => {
                assert_eq!(src_bucket, "account:product");
                assert_eq!(src_key, "README.md");
            }
            other => panic!("expected CopyObject, got {other:?}"),
        }
    }

    /// The override applies only to a request that is already a copy: a PUT
    /// with no `x-amz-copy-source` header stays a plain `PutObject`.
    #[test]
    fn copy_source_override_without_the_header_is_ignored() {
        let headers = http::HeaderMap::new();
        let op = parse_s3_request(
            &Method::PUT,
            "/dst-bucket/dst-key",
            None,
            &headers,
            HostStyle::Path,
            Some("/account:product/README.md"),
        )
        .unwrap();
        assert!(
            matches!(op, S3Operation::PutObject { .. }),
            "expected PutObject, got {op:?}"
        );
    }

    #[test]
    fn copy_source_without_leading_slash_and_with_version_parses() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "x-amz-copy-source",
            "src-bucket/a%20b.txt?versionId=v1".parse().unwrap(),
        );
        let op = parse(Method::PUT, "/dst/k", None, &headers).unwrap();
        match op {
            S3Operation::CopyObject {
                src_bucket,
                src_key,
                src_version,
                ..
            } => {
                assert_eq!(src_bucket, "src-bucket");
                // The encoded key is decoded to its client-visible form.
                assert_eq!(src_key, "a b.txt");
                assert_eq!(src_version.as_deref(), Some("v1"));
            }
            other => panic!("expected CopyObject, got {other:?}"),
        }
    }

    #[test]
    fn copy_source_with_empty_version_id_parses_key_without_suffix() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "x-amz-copy-source",
            "src-bucket/key?versionId=".parse().unwrap(),
        );
        let op = parse(Method::PUT, "/dst/k", None, &headers).unwrap();
        match op {
            S3Operation::CopyObject {
                src_key,
                src_version,
                ..
            } => {
                // The `?versionId=` suffix must be stripped, not glued onto the key.
                assert_eq!(src_key, "key");
                assert_eq!(src_version, None);
            }
            other => panic!("expected CopyObject, got {other:?}"),
        }
    }

    /// Version-scoped requests are rejected rather than served as their
    /// unversioned counterparts: the backend would otherwise return, or
    /// delete, the *current* object for a request naming an older one.
    #[test]
    fn version_scoped_requests_are_rejected_not_implemented() {
        let headers = http::HeaderMap::new();
        for (method, path, query) in [
            (Method::GET, "/b/k", "versionId=v1"),
            (Method::HEAD, "/b/k", "versionId=v1"),
            (Method::DELETE, "/b/k", "versionId=v1"),
            (Method::GET, "/b/k", "versionId="),
            (Method::GET, "/b", "versions"),
        ] {
            let err = parse(method.clone(), path, Some(query), &headers).unwrap_err();
            assert!(
                matches!(err, ProxyError::NotImplemented(_)),
                "{method} {path}?{query} must be NotImplemented, got {err:?}"
            );
        }
        // The unversioned forms still parse.
        for (method, path) in [(Method::GET, "/b/k"), (Method::DELETE, "/b/k")] {
            assert!(parse(method, path, None, &headers).is_ok());
        }
    }

    /// A copy-source PUT carrying `partNumber`/`uploadId` is a part copy, not
    /// a whole-object copy: it must keep the upload target and the source.
    #[test]
    fn copy_source_put_with_upload_id_parses_as_upload_part_copy() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-amz-copy-source", "/src/dir/a%20b.bin".parse().unwrap());
        let op = parse(
            Method::PUT,
            "/dst/k",
            Some("partNumber=3&uploadId=abc"),
            &headers,
        )
        .unwrap();
        match op {
            S3Operation::UploadPartCopy {
                bucket,
                key,
                upload_id,
                part_number,
                src_bucket,
                src_key,
                src_version,
            } => {
                assert_eq!(bucket, "dst");
                assert_eq!(key, "k");
                assert_eq!(upload_id, "abc");
                assert_eq!(part_number, 3);
                assert_eq!(src_bucket, "src");
                assert_eq!(src_key, "dir/a b.bin");
                assert_eq!(src_version, None);
            }
            other => panic!("expected UploadPartCopy, got {other:?}"),
        }
    }

    /// `x-amz-copy-source-range` does not change the parsed operation (it is
    /// forwarded at dispatch), and a source `versionId` is kept so the source
    /// read is authorized as versioned.
    #[test]
    fn upload_part_copy_with_range_and_version_parses() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "x-amz-copy-source",
            "src/big.parquet?versionId=v7".parse().unwrap(),
        );
        headers.insert(
            "x-amz-copy-source-range",
            "bytes=0-8388607".parse().unwrap(),
        );
        let op = parse(
            Method::PUT,
            "/dst/big.parquet",
            Some("uploadId=xyz&partNumber=1"),
            &headers,
        )
        .unwrap();
        match op {
            S3Operation::UploadPartCopy {
                part_number,
                upload_id,
                src_key,
                src_version,
                ..
            } => {
                assert_eq!(part_number, 1);
                assert_eq!(upload_id, "xyz");
                assert_eq!(src_key, "big.parquet");
                assert_eq!(src_version.as_deref(), Some("v7"));
            }
            other => panic!("expected UploadPartCopy, got {other:?}"),
        }
    }

    #[test]
    fn upload_part_copy_without_part_number_is_rejected() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-amz-copy-source", "/src/k".parse().unwrap());
        for query in ["uploadId=abc", "uploadId=abc&partNumber=x"] {
            let err = parse(Method::PUT, "/dst/k", Some(query), &headers).unwrap_err();
            assert!(
                matches!(err, ProxyError::InvalidRequest(_)),
                "{query:?} must be InvalidRequest, got {err:?}"
            );
        }
    }

    /// A part copy validates the source key exactly as `CopyObject` does.
    #[test]
    fn upload_part_copy_rejects_a_degenerate_source_key() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-amz-copy-source", "/src/a/../b".parse().unwrap());
        let err = parse(
            Method::PUT,
            "/dst/k",
            Some("partNumber=1&uploadId=abc"),
            &headers,
        )
        .unwrap_err();
        assert!(matches!(err, ProxyError::InvalidRequest(_)), "got {err:?}");
    }

    #[test]
    fn copy_source_with_malformed_value_is_rejected() {
        let headers = |v: &str| {
            let mut h = http::HeaderMap::new();
            h.insert("x-amz-copy-source", v.parse().unwrap());
            h
        };
        for bad in ["", "/", "no-slash", "src-bucket/", "/src-bucket/"] {
            let err = parse(Method::PUT, "/dst/k", None, &headers(bad)).unwrap_err();
            assert!(
                matches!(err, ProxyError::InvalidRequest(_)),
                "copy-source {bad:?} must be InvalidRequest, got {err:?}"
            );
        }
    }

    #[test]
    fn plain_put_still_parses_as_put_object() {
        let op = parse(Method::PUT, "/b/k.txt", None, &http::HeaderMap::new()).unwrap();
        assert!(matches!(op, S3Operation::PutObject { .. }));
    }

    #[test]
    fn degenerate_keys_are_rejected_for_every_keyed_operation() {
        let headers = http::HeaderMap::new();
        for key in [
            "a//b.txt",
            "a/./b.txt",
            "a/../b.txt",
            "/a.txt",
            "dir/",
            "a\nb",
        ] {
            for (method, query) in [
                (Method::GET, None),
                (Method::PUT, None),
                (Method::DELETE, None),
                (Method::POST, Some("uploads")),
            ] {
                let err = build_s3_operation(&method, "b".into(), key.into(), query).unwrap_err();
                assert!(
                    matches!(err, ProxyError::InvalidRequest(_)),
                    "{method} of key {key:?} must be InvalidRequest, got {err:?}"
                );
            }
        }
        // Bucket-level operations (empty key) are unaffected.
        assert!(parse(Method::GET, "/b", None, &headers).is_ok());
        assert!(parse(Method::POST, "/b", Some("delete"), &headers).is_ok());
    }
}
