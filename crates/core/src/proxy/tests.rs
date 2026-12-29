//! Unit tests for [`ProxyGateway`](super::ProxyGateway).

use super::*;
use crate::api::response::BucketEntry;
use crate::backend::RawResponse;
use crate::registry::{BucketRegistry, CredentialRegistry, ResolvedBucket};
use crate::types::{ResolvedIdentity, RoleConfig, StoredCredential};
use object_store::list::PaginatedListStore;
use object_store::signer::Signer;
use std::collections::HashMap;
use std::sync::Arc;

// ── Mocks ───────────────────────────────────────────────────────

#[derive(Clone)]
struct MockBackend;

impl ProxyBackend for MockBackend {
    type ResponseBody = ();
    type Body = ();

    async fn forward(
        &self,
        _request: ForwardRequest,
        _body: (),
    ) -> Result<ForwardResponse<()>, ProxyError> {
        unimplemented!("not needed for resolve_request tests")
    }

    fn create_paginated_store(
        &self,
        _config: &BucketConfig,
    ) -> Result<Box<dyn PaginatedListStore>, ProxyError> {
        unimplemented!("not needed for forward tests")
    }

    fn create_signer(&self, config: &BucketConfig) -> Result<Arc<dyn Signer>, ProxyError> {
        // Build a real S3 signer from the test config — produces a valid presigned URL.
        crate::backend::build_signer(config)
    }

    async fn send_raw(
        &self,
        _method: http::Method,
        _url: String,
        _headers: HeaderMap,
        _body: Bytes,
    ) -> Result<RawResponse, ProxyError> {
        unimplemented!("not needed for forward tests")
    }
}

#[derive(Clone)]
struct MockRegistry;

impl BucketRegistry for MockRegistry {
    async fn get_bucket(
        &self,
        name: &str,
        _identity: &ResolvedIdentity,
        _operation: &S3Operation,
    ) -> Result<ResolvedBucket, ProxyError> {
        Ok(ResolvedBucket {
            config: test_bucket_config(name),
            list_rewrite: None,
            display_name: None,
        })
    }

    async fn list_buckets(
        &self,
        _identity: &ResolvedIdentity,
    ) -> Result<Vec<BucketEntry>, ProxyError> {
        Ok(vec![])
    }
}

#[derive(Clone)]
struct MockCreds;

impl CredentialRegistry for MockCreds {
    async fn get_credential(
        &self,
        _access_key_id: &str,
    ) -> Result<Option<StoredCredential>, ProxyError> {
        Ok(None)
    }

    async fn get_role(&self, _role_id: &str) -> Result<Option<RoleConfig>, ProxyError> {
        Ok(None)
    }
}

fn test_bucket_config(name: &str) -> BucketConfig {
    let mut backend_options = HashMap::new();
    backend_options.insert(
        "endpoint".into(),
        "https://s3.us-east-1.amazonaws.com".into(),
    );
    backend_options.insert("bucket_name".into(), "backend-bucket".into());
    backend_options.insert("region".into(), "us-east-1".into());
    backend_options.insert("access_key_id".into(), "AKIAIOSFODNN7EXAMPLE".into());
    backend_options.insert(
        "secret_access_key".into(),
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
    );
    // A bucket named `azure-*` resolves to a non-S3 backend so tests can
    // exercise the non-S3 rejection paths; everything else is S3.
    let backend_type = if name.starts_with("azure") {
        crate::types::BackendType::Azure
    } else {
        crate::types::BackendType::S3
    };
    BucketConfig {
        name: name.to_string(),
        backend_type,
        backend_prefix: None,
        anonymous_access: true,
        allowed_roles: vec![],
        backend_options,
    }
}

fn run<F: std::future::Future>(f: F) -> F::Output {
    futures::executor::block_on(f)
}

fn gateway() -> ProxyGateway<MockBackend, MockRegistry, MockCreds> {
    ProxyGateway::new(MockBackend, MockRegistry, MockCreds, None)
}

// ── Tests ───────────────────────────────────────────────────────

#[test]
fn get_forward_preserves_range_header() {
    run(async {
        let gw = gateway();
        let mut headers = HeaderMap::new();
        headers.insert("range", "bytes=0-99".parse().unwrap());
        let action = gw
            .resolve_request(Method::GET, "/test-bucket/key.txt", None, &headers, None)
            .await;

        match action {
            HandlerAction::Forward(fwd) => {
                assert_eq!(fwd.method, Method::GET);
                assert_eq!(
                    fwd.headers.get("range").map(|v| v.to_str().unwrap()),
                    Some("bytes=0-99"),
                    "GET forward should pass through the Range header"
                );
            }
            other => panic!("expected Forward, got {:?}", std::mem::discriminant(&other)),
        }
    });
}

#[test]
fn head_forward_preserves_range_header() {
    run(async {
        let gw = gateway();
        let mut headers = HeaderMap::new();
        headers.insert("range", "bytes=0-1023".parse().unwrap());
        let action = gw
            .resolve_request(Method::HEAD, "/test-bucket/key.txt", None, &headers, None)
            .await;

        match action {
            HandlerAction::Forward(fwd) => {
                assert_eq!(fwd.method, Method::HEAD);
                assert_eq!(
                    fwd.headers.get("range").map(|v| v.to_str().unwrap()),
                    Some("bytes=0-1023"),
                    "HEAD forward should pass through the Range header"
                );
            }
            other => panic!("expected Forward, got {:?}", std::mem::discriminant(&other)),
        }
    });
}

#[test]
fn put_forward_preserves_conditional_headers() {
    run(async {
        let gw = gateway();
        let mut headers = HeaderMap::new();
        headers.insert("if-match", "\"abc123\"".parse().unwrap());
        headers.insert("if-none-match", "*".parse().unwrap());
        let action = gw
            .resolve_request(Method::PUT, "/test-bucket/key.txt", None, &headers, None)
            .await;

        match action {
            HandlerAction::Forward(fwd) => {
                assert_eq!(fwd.method, Method::PUT);
                assert_eq!(
                    fwd.headers.get("if-match").map(|v| v.to_str().unwrap()),
                    Some("\"abc123\""),
                    "PUT forward should pass through If-Match so the backend enforces the precondition (412)"
                );
                assert_eq!(
                    fwd.headers
                        .get("if-none-match")
                        .map(|v| v.to_str().unwrap()),
                    Some("*"),
                    "PUT forward should pass through If-None-Match"
                );
            }
            other => panic!("expected Forward, got {:?}", std::mem::discriminant(&other)),
        }
    });
}

// -- User-Agent tests ----------------------------------------------------

#[test]
fn forward_includes_user_agent_header() {
    run(async {
        let gw = gateway();
        let headers = HeaderMap::new();
        let action = gw
            .resolve_request(Method::GET, "/test-bucket/key.txt", None, &headers, None)
            .await;

        match action {
            HandlerAction::Forward(fwd) => {
                let ua = fwd
                    .headers
                    .get(http::header::USER_AGENT)
                    .expect("forward should include User-Agent header");
                assert!(
                    ua.to_str().unwrap().starts_with("multistore/"),
                    "User-Agent should start with 'multistore/', got: {}",
                    ua.to_str().unwrap()
                );
            }
            other => panic!("expected Forward, got {:?}", std::mem::discriminant(&other)),
        }
    });
}

#[test]
fn put_forward_includes_user_agent_header() {
    run(async {
        let gw = gateway();
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/octet-stream".parse().unwrap());
        let action = gw
            .resolve_request(Method::PUT, "/test-bucket/key.txt", None, &headers, None)
            .await;

        match action {
            HandlerAction::Forward(fwd) => {
                let ua = fwd
                    .headers
                    .get(http::header::USER_AGENT)
                    .expect("PUT forward should include User-Agent header");
                assert!(
                    ua.to_str().unwrap().starts_with("multistore/"),
                    "User-Agent should start with 'multistore/', got: {}",
                    ua.to_str().unwrap()
                );
            }
            other => panic!("expected Forward, got {:?}", std::mem::discriminant(&other)),
        }
    });
}

#[test]
fn delete_forward_includes_user_agent_header() {
    run(async {
        let gw = gateway();
        let headers = HeaderMap::new();
        let action = gw
            .resolve_request(Method::DELETE, "/test-bucket/key.txt", None, &headers, None)
            .await;

        match action {
            HandlerAction::Forward(fwd) => {
                let ua = fwd
                    .headers
                    .get(http::header::USER_AGENT)
                    .expect("DELETE forward should include User-Agent header");
                assert_eq!(ua.to_str().unwrap(), DEFAULT_USER_AGENT);
            }
            other => panic!("expected Forward, got {:?}", std::mem::discriminant(&other)),
        }
    });
}

#[test]
fn invalid_user_agent_is_rejected_at_configuration() {
    // A newline is not a valid header value. It must be rejected when the
    // gateway is configured, not panic on the first forwarded request.
    assert!(gateway().with_user_agent("bad\nagent").is_err());
}

#[test]
fn custom_user_agent_is_used_in_forward() {
    run(async {
        let gw = gateway()
            .with_user_agent("myapp/1.0 multistore/0.2.0")
            .expect("valid user agent");
        let headers = HeaderMap::new();
        let action = gw
            .resolve_request(Method::GET, "/test-bucket/key.txt", None, &headers, None)
            .await;

        match action {
            HandlerAction::Forward(fwd) => {
                let ua = fwd
                    .headers
                    .get(http::header::USER_AGENT)
                    .expect("forward should include User-Agent header");
                assert_eq!(ua.to_str().unwrap(), "myapp/1.0 multistore/0.2.0");
            }
            other => panic!("expected Forward, got {:?}", std::mem::discriminant(&other)),
        }
    });
}

#[test]
fn multipart_forward_includes_user_agent() {
    let headers = HeaderMap::new();
    let fwd = resolve_forward(
        Method::POST,
        "/test-bucket/key.txt",
        Some("uploads"),
        &headers,
    );
    let ua = fwd.headers.get(http::header::USER_AGENT).unwrap();
    assert!(ua.to_str().unwrap().starts_with("multistore/"));
}

/// Resolve a request that must be forwarded.
fn resolve_forward(
    method: Method,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
) -> ForwardRequest {
    match run(gateway().resolve_request(method, path, query, headers, None)) {
        HandlerAction::Forward(fwd) => fwd,
        other => panic!("expected Forward, got {:?}", std::mem::discriminant(&other)),
    }
}

/// The names in a forwarded request's `SignedHeaders`.
fn signed_headers(fwd: &ForwardRequest) -> Vec<&str> {
    let auth = fwd.headers["authorization"].to_str().unwrap();
    let names = auth.split("SignedHeaders=").nth(1).unwrap();
    names.split(',').next().unwrap().split(';').collect()
}

// -- Payload hash handed to the backend -----------------------------------

const MULTIPART_WRITES: [(Method, &str); 4] = [
    (Method::PUT, "partNumber=1&uploadId=u1"),
    (Method::POST, "uploads"),
    (Method::POST, "uploadId=u1"),
    (Method::DELETE, "uploadId=u1"),
];

/// The backend compares the body with the hash the client signed, so a swapped
/// body is refused without the proxy reading it.
#[test]
fn streamed_writes_are_signed_with_the_clients_payload_hash() {
    let hash = hash_payload(b"hello");
    let mut headers = HeaderMap::new();
    headers.insert("x-amz-content-sha256", hash.parse().unwrap());

    let put = (Method::PUT, None);
    let multipart = MULTIPART_WRITES.map(|(m, q)| (m, Some(q)));
    for (method, query) in std::iter::once(put).chain(multipart) {
        let fwd = resolve_forward(method.clone(), "/test-bucket/key", query, &headers);
        assert_eq!(fwd.method, method, "{query:?}");
        assert_eq!(fwd.headers["x-amz-content-sha256"], hash, "{query:?}");
        assert!(
            signed_headers(&fwd).contains(&"x-amz-content-sha256"),
            "{method} {query:?}"
        );
    }
}

#[test]
fn streamed_writes_without_a_payload_hash_stay_unsigned() {
    let mut opted_out = HeaderMap::new();
    opted_out.insert("x-amz-content-sha256", UNSIGNED_PAYLOAD.parse().unwrap());
    for headers in [HeaderMap::new(), opted_out] {
        for (method, query) in MULTIPART_WRITES {
            let fwd = resolve_forward(method, "/test-bucket/key", Some(query), &headers);
            assert_eq!(fwd.headers["x-amz-content-sha256"], UNSIGNED_PAYLOAD);
        }
        // With nothing for the backend to check, PutObject stays presigned.
        let fwd = resolve_forward(Method::PUT, "/test-bucket/key", None, &headers);
        assert!(!fwd.headers.contains_key("authorization"));
        assert!(fwd.url.query().unwrap().contains("X-Amz-Signature="));
    }
}

/// Entity headers and preconditions must survive the move off the presigned
/// path. They stay unsigned, as they are there, so a runtime that rewrites one
/// can't break the signature. `x-amz-*` headers must be signed.
#[test]
fn signed_put_forwards_entity_and_checksum_headers() {
    let entity = [
        ("content-disposition", "attachment"),
        ("content-encoding", "gzip"),
        ("content-language", "en"),
        ("cache-control", "max-age=60"),
        ("expires", "Thu, 01 Dec 2033 16:00:00 GMT"),
        ("if-match", "\"abc\""),
        ("if-none-match", "*"),
        ("content-length", "5"),
    ];
    let signed = [
        ("content-type", "text/plain"),
        ("content-md5", "XUFAKrxLKna5cZ2REBfFkg=="),
        ("x-amz-checksum-crc32", "NhCmhg=="),
        ("x-amz-sdk-checksum-algorithm", "CRC32"),
    ];
    let mut headers = HeaderMap::new();
    for (name, value) in entity.iter().chain(&signed) {
        headers.insert(*name, value.parse().unwrap());
    }
    headers.insert(
        "x-amz-content-sha256",
        hash_payload(b"hello").parse().unwrap(),
    );

    let fwd = resolve_forward(Method::PUT, "/test-bucket/key", None, &headers);
    for (name, value) in entity {
        assert_eq!(fwd.headers[name], value);
        assert!(!signed_headers(&fwd).contains(&name), "{name} is signed");
    }
    for (name, value) in signed {
        assert_eq!(fwd.headers[name], value);
        assert!(signed_headers(&fwd).contains(&name), "{name} is unsigned");
    }
}

/// The re-sign is S3 SigV4, so other backends keep their own presigned URLs.
#[test]
fn put_to_a_non_s3_backend_is_not_resigned() {
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-amz-content-sha256",
        hash_payload(b"hello").parse().unwrap(),
    );
    let action =
        run(gateway().resolve_request(Method::PUT, "/azure-bucket/key", None, &headers, None));
    if let HandlerAction::Forward(fwd) = action {
        assert!(!fwd.headers.contains_key("authorization"));
    }
}

/// Reads drop a leading slash from `backend_prefix`, so a write that kept it
/// would store the object where no read finds it.
#[test]
fn signed_put_and_get_address_the_same_key_for_a_slashed_prefix() {
    let hash = hash_payload(b"hello");
    let headers = HeaderMap::new();
    let op = S3Operation::PutObject {
        bucket: "test-bucket".into(),
        key: "a.txt".into(),
    };
    for prefix in ["", "/", "v2", "v2/", "/v2", "/v2/"] {
        let mut config = test_bucket_config("test-bucket");
        config.backend_prefix = Some(prefix.into());
        let gw = gateway();
        let get = run(gw.build_forward(Method::GET, &config, "a.txt", &headers, &[], "r")).unwrap();
        let put = gw
            .build_streaming_forward(
                &config,
                &op,
                &hash,
                is_plain_write_header,
                &[],
                &headers,
                "r",
            )
            .unwrap();
        assert_eq!(put.url.path(), get.url.path(), "prefix {prefix:?}");
    }
}

/// Preconditions apply to the request that creates the object, not to parts:
/// a backend may refuse them there.
#[test]
fn multipart_preconditions_go_only_with_the_completion() {
    let mut headers = HeaderMap::new();
    headers.insert("if-none-match", "*".parse().unwrap());
    let has = |method, query| {
        resolve_forward(method, "/test-bucket/key", Some(query), &headers)
            .headers
            .contains_key("if-none-match")
    };
    assert!(has(Method::POST, "uploadId=u1"));
    assert!(!has(Method::PUT, "partNumber=1&uploadId=u1"));
}

/// Runtimes send no body with a `DELETE`. A forwarded `Content-Length` would
/// make the backend read the next request on a reused connection as the body.
#[test]
fn abort_multipart_drops_the_clients_content_length() {
    let mut headers = HeaderMap::new();
    headers.insert("content-length", "50".parse().unwrap());
    let has = |method, query| {
        resolve_forward(method, "/test-bucket/key", Some(query), &headers)
            .headers
            .contains_key("content-length")
    };
    assert!(!has(Method::DELETE, "uploadId=u1"));
    assert!(has(Method::POST, "uploadId=u1"));
}

/// Only uploads can be `aws-chunked`. On a control request a streaming sentinel
/// is no hash for the backend to check the body against.
#[test]
fn multipart_control_requests_with_a_streaming_sentinel_are_rejected() {
    for sentinel in [
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
        "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
    ] {
        let mut headers = HeaderMap::new();
        headers.insert("x-amz-content-sha256", sentinel.parse().unwrap());
        for (method, query) in [
            (Method::POST, "uploads"),
            (Method::POST, "uploadId=u1"),
            (Method::DELETE, "uploadId=u1"),
        ] {
            let path = "/test-bucket/key";
            match run(gateway().resolve_request(method, path, Some(query), &headers, None)) {
                HandlerAction::Response(r) => assert_eq!(r.status, 400, "{sentinel} {query}"),
                _ => panic!("{sentinel} {query} was forwarded"),
            }
        }
    }
}

// -- Max upload size (EntityTooLarge) ------------------------------------

#[test]
fn put_over_max_body_size_is_rejected() {
    run(async {
        let gw = gateway().with_max_request_body_size(1024);
        let mut headers = HeaderMap::new();
        headers.insert("content-length", "2048".parse().unwrap());
        let action = gw
            .resolve_request(Method::PUT, "/test-bucket/big.bin", None, &headers, None)
            .await;
        match action {
            HandlerAction::Response(r) => assert_eq!(
                r.status, 400,
                "oversized PUT should be rejected with EntityTooLarge (400)"
            ),
            other => panic!(
                "expected Response, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
    });
}

#[test]
fn put_under_max_body_size_forwards() {
    run(async {
        let gw = gateway().with_max_request_body_size(1_000_000);
        let mut headers = HeaderMap::new();
        headers.insert("content-length", "1024".parse().unwrap());
        let action = gw
            .resolve_request(Method::PUT, "/test-bucket/ok.bin", None, &headers, None)
            .await;
        assert!(
            matches!(action, HandlerAction::Forward(_)),
            "PUT within the limit should forward"
        );
    });
}

#[test]
fn put_with_no_limit_forwards_large_body() {
    run(async {
        let gw = gateway(); // default: no proxy-enforced limit
        let mut headers = HeaderMap::new();
        headers.insert("content-length", "999999999".parse().unwrap());
        let action = gw
            .resolve_request(Method::PUT, "/test-bucket/huge.bin", None, &headers, None)
            .await;
        assert!(
            matches!(action, HandlerAction::Forward(_)),
            "with no limit configured, large PUT should still forward"
        );
    });
}

/// An aws-chunked unsigned-payload upload (the modern aws-cli default) is
/// re-signed for the backend and streamed through — not buffered, not
/// presigned. The forwarded request reuses the streaming sentinel and
/// carries a fresh backend Authorization plus the de-chunk headers.
fn unsigned_aws_chunked_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("content-encoding", "aws-chunked".parse().unwrap());
    headers.insert(
        "x-amz-content-sha256",
        "STREAMING-UNSIGNED-PAYLOAD-TRAILER".parse().unwrap(),
    );
    headers.insert("content-length", "52".parse().unwrap());
    headers.insert("x-amz-decoded-content-length", "7".parse().unwrap());
    headers.insert("x-amz-trailer", "x-amz-checksum-crc64nvme".parse().unwrap());
    headers
}

#[test]
fn put_unsigned_aws_chunked_streams_via_resign() {
    run(async {
        let gw = gateway();
        let headers = unsigned_aws_chunked_headers();
        let action = gw
            .resolve_request(Method::PUT, "/test-bucket/test.md", None, &headers, None)
            .await;
        match action {
            HandlerAction::Forward(fwd) => {
                assert_eq!(fwd.method, Method::PUT);
                // Re-signed seed reusing the streaming sentinel (not decoded).
                assert_eq!(
                    fwd.headers.get("x-amz-content-sha256").unwrap(),
                    "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
                );
                // De-chunk headers preserved, fresh backend auth attached.
                assert_eq!(fwd.headers.get("content-encoding").unwrap(), "aws-chunked");
                assert!(fwd.headers.contains_key("x-amz-decoded-content-length"));
                assert!(fwd.headers.contains_key("authorization"));
            }
            other => panic!("expected Forward, got {:?}", std::mem::discriminant(&other)),
        }
    });
}

/// Writes asking for encryption the proxy would silently drop (SSE-C, or a
/// named KMS key) return 501, whether the parameter is a header or in the query.
#[test]
fn unforwardable_sse_writes_are_rejected_501() {
    run(async {
        let gw = gateway();
        let ssec = "x-amz-server-side-encryption-customer-algorithm";
        let kms = "x-amz-server-side-encryption-aws-kms-key-id";
        for (method, query, header) in [
            (Method::PUT, None, Some(ssec)),             // PutObject
            (Method::POST, Some("uploads"), Some(ssec)), // CreateMultipartUpload
            (Method::PUT, Some("partNumber=1&uploadId=abc"), Some(ssec)), // UploadPart
            (Method::PUT, None, Some(kms)),
            (
                Method::PUT,
                Some("x-amz-server-side-encryption-customer-algorithm=AES256"),
                None,
            ),
            (
                Method::PUT,
                Some("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id=k"),
                None,
            ),
        ] {
            let mut headers = HeaderMap::new();
            if let Some(h) = header {
                headers.insert(h, "x".parse().unwrap());
            }
            let action = gw
                .resolve_request(
                    method.clone(),
                    "/test-bucket/test.md",
                    query,
                    &headers,
                    None,
                )
                .await;
            assert!(
                matches!(action, HandlerAction::Response(r) if r.status == 501),
                "{method} {query:?} {header:?}"
            );
        }
    });
}

/// A bare `x-amz-server-side-encryption` (SSE-S3/KMS with the bucket default
/// key) is still accepted: tools send it by default and the bucket default applies.
#[test]
fn bare_sse_write_is_not_rejected() {
    run(async {
        let gw = gateway();
        let mut headers = HeaderMap::new();
        headers.insert("x-amz-server-side-encryption", "AES256".parse().unwrap());
        let action = gw
            .resolve_request(Method::PUT, "/test-bucket/test.md", None, &headers, None)
            .await;
        assert!(matches!(action, HandlerAction::Forward(_)));
    });
}

#[test]
fn put_signed_aws_chunked_is_rejected() {
    run(async {
        let gw = gateway();
        let mut headers = HeaderMap::new();
        headers.insert("content-encoding", "aws-chunked".parse().unwrap());
        headers.insert(
            "x-amz-content-sha256",
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD".parse().unwrap(),
        );
        let action = gw
            .resolve_request(Method::PUT, "/test-bucket/test.md", None, &headers, None)
            .await;
        match action {
            HandlerAction::Response(r) => assert_eq!(
                r.status, 501,
                "signed aws-chunked uploads should be rejected with NotImplemented"
            ),
            other => panic!(
                "expected Response(501), got {:?}",
                std::mem::discriminant(&other)
            ),
        }
    });
}

#[test]
fn upload_part_unsigned_aws_chunked_streams_via_resign() {
    run(async {
        let gw = gateway();
        let headers = unsigned_aws_chunked_headers();
        let action = gw
            .resolve_request(
                Method::PUT,
                "/test-bucket/key.bin",
                Some("partNumber=1&uploadId=abc"),
                &headers,
                None,
            )
            .await;
        match action {
            HandlerAction::Forward(fwd) => {
                // The arm-specific behavior: the part query must survive into
                // the forwarded backend URL (otherwise S3 treats it as a PUT).
                let q = fwd.url.query().unwrap_or("");
                assert!(
                    q.contains("partNumber=1") && q.contains("uploadId=abc"),
                    "UploadPart forward must carry partNumber/uploadId, got query {q:?}"
                );
                assert_eq!(
                    fwd.headers.get("x-amz-content-sha256").unwrap(),
                    "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
                );
            }
            other => panic!(
                "expected Forward (stream via re-sign, not buffer), got {:?}",
                std::mem::discriminant(&other)
            ),
        }
    });
}

#[test]
fn streaming_put_on_non_s3_backend_is_rejected() {
    run(async {
        let gw = gateway();
        let headers = unsigned_aws_chunked_headers();
        // `azure-bucket` resolves to a non-S3 backend (see test_bucket_config).
        // A streaming upload there has no presign or seed-sign path, so it
        // must reject cleanly rather than mis-route into S3 signing.
        let action = gw
            .resolve_request(Method::PUT, "/azure-bucket/test.md", None, &headers, None)
            .await;
        match action {
            HandlerAction::Response(r) => assert_eq!(
                r.status, 400,
                "aws-chunked PUT to a non-S3 backend should be rejected, not mis-signed"
            ),
            other => panic!(
                "expected Response(400), got {:?}",
                std::mem::discriminant(&other)
            ),
        }
    });
}

#[test]
fn upload_part_over_max_body_size_is_rejected() {
    run(async {
        let gw = gateway().with_max_request_body_size(1024);
        let mut headers = HeaderMap::new();
        headers.insert("content-length", "5000".parse().unwrap());
        let action = gw
            .resolve_request(
                Method::PUT,
                "/test-bucket/key.bin",
                Some("partNumber=1&uploadId=abc"),
                &headers,
                None,
            )
            .await;
        match action {
            HandlerAction::Response(r) => assert_eq!(
                r.status, 400,
                "oversized UploadPart should be rejected with EntityTooLarge (400)"
            ),
            other => panic!(
                "expected Response, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
    });
}

/// A plain (non-aws-chunked) part streams through with UNSIGNED-PAYLOAD
/// header signing instead of being buffered, carrying the part query and
/// preserving the client's checksum header so S3 still validates integrity.
#[test]
fn upload_part_plain_streams_unsigned_preserving_checksum() {
    run(async {
        let gw = gateway();
        let mut headers = HeaderMap::new();
        headers.insert("content-length", "7".parse().unwrap());
        headers.insert("x-amz-checksum-crc32", "AAAAAA==".parse().unwrap());
        let action = gw
            .resolve_request(
                Method::PUT,
                "/test-bucket/key.bin",
                Some("partNumber=2&uploadId=xyz"),
                &headers,
                None,
            )
            .await;
        match action {
            HandlerAction::Forward(fwd) => {
                let q = fwd.url.query().unwrap_or("");
                assert!(
                    q.contains("partNumber=2") && q.contains("uploadId=xyz"),
                    "plain UploadPart must carry partNumber/uploadId, got {q:?}"
                );
                // Streamed, not buffered: the seed is signed UNSIGNED-PAYLOAD.
                assert_eq!(
                    fwd.headers.get("x-amz-content-sha256").unwrap(),
                    "UNSIGNED-PAYLOAD"
                );
                // Checksum forwarded (and signed) so S3 validates the part.
                assert_eq!(fwd.headers.get("x-amz-checksum-crc32").unwrap(), "AAAAAA==");
            }
            other => panic!(
                "expected Forward (stream, not buffer), got {:?}",
                std::mem::discriminant(&other)
            ),
        }
    });
}

/// The eager-collect classifier must match exactly the operations that
/// resolve to `NeedsBody` — only batch delete — and must exclude the zero-copy
/// streaming/read ops.
#[test]
fn op_needs_buffered_body_matches_needsbody_ops() {
    let gw = gateway();
    let h = HeaderMap::new();
    let buffered = |m: &Method, path: &'static str, q: Option<&'static str>| {
        gw.op_needs_buffered_body(&RequestInfo::new(m, path, q, &h, None))
    };

    // Batch delete buffers its (small) body.
    assert!(buffered(&Method::POST, "/test-bucket", Some("delete")));

    // Everything else streams.
    assert!(!buffered(
        &Method::POST,
        "/test-bucket/key",
        Some("uploads")
    ));
    for method in [Method::POST, Method::DELETE] {
        assert!(!buffered(&method, "/test-bucket/key", Some("uploadId=abc")));
    }
    assert!(!buffered(&Method::PUT, "/test-bucket/key", None));
    assert!(!buffered(
        &Method::PUT,
        "/test-bucket/key",
        Some("partNumber=1&uploadId=abc")
    ));
    assert!(!buffered(&Method::GET, "/test-bucket/key", None));
    assert!(!buffered(&Method::GET, "/test-bucket", None));
}

// -- Middleware test types -----------------------------------------------

struct BlockMiddleware;

impl crate::middleware::Middleware for BlockMiddleware {
    async fn handle<'a>(
        &'a self,
        _ctx: crate::middleware::DispatchContext<'a>,
        _next: crate::middleware::Next<'a>,
    ) -> Result<HandlerAction, ProxyError> {
        Ok(HandlerAction::Response(ProxyResult {
            status: 429,
            headers: HeaderMap::new(),
            body: ProxyResponseBody::Empty,
            error: None,
        }))
    }
}

struct PassMiddleware;

impl crate::middleware::Middleware for PassMiddleware {
    async fn handle<'a>(
        &'a self,
        ctx: crate::middleware::DispatchContext<'a>,
        next: crate::middleware::Next<'a>,
    ) -> Result<HandlerAction, ProxyError> {
        next.run(ctx).await
    }
}

// -- Middleware integration tests ----------------------------------------

#[test]
fn middleware_short_circuits_request() {
    run(async {
        let gw = gateway().with_middleware(BlockMiddleware);
        let headers = HeaderMap::new();
        let action = gw
            .resolve_request(Method::GET, "/test-bucket/key.txt", None, &headers, None)
            .await;

        match action {
            HandlerAction::Response(resp) => {
                assert_eq!(resp.status, 429, "blocking middleware should return 429");
            }
            other => panic!(
                "expected Response, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
    });
}

#[test]
fn middleware_passthrough_allows_request() {
    run(async {
        let gw = gateway().with_middleware(PassMiddleware);
        let headers = HeaderMap::new();
        let action = gw
            .resolve_request(Method::GET, "/test-bucket/key.txt", None, &headers, None)
            .await;

        match action {
            HandlerAction::Forward(fwd) => {
                assert_eq!(
                    fwd.method,
                    Method::GET,
                    "passthrough middleware should allow normal forwarding"
                );
            }
            other => panic!("expected Forward, got {:?}", std::mem::discriminant(&other)),
        }
    });
}

// -- Server-Timing tests --------------------------------------------------

/// Mock backend that returns a canned ForwardResponse, or fails to forward.
#[derive(Clone, Default)]
struct ForwardMockBackend {
    fail: bool,
}

impl ProxyBackend for ForwardMockBackend {
    type ResponseBody = ();
    type Body = ();

    async fn forward(
        &self,
        _request: ForwardRequest,
        _body: (),
    ) -> Result<ForwardResponse<()>, ProxyError> {
        if self.fail {
            return Err(ProxyError::BackendError(
                "fetch failed: connection reset".into(),
            ));
        }
        Ok(ForwardResponse {
            status: 200,
            headers: HeaderMap::new(),
            body: (),
            content_length: Some(0),
            error_code: None,
        })
    }

    fn create_paginated_store(
        &self,
        _config: &BucketConfig,
    ) -> Result<Box<dyn PaginatedListStore>, ProxyError> {
        unimplemented!()
    }

    fn create_signer(&self, config: &BucketConfig) -> Result<Arc<dyn Signer>, ProxyError> {
        crate::backend::build_signer(config)
    }

    async fn send_raw(
        &self,
        _method: http::Method,
        _url: String,
        _headers: HeaderMap,
        _body: Bytes,
    ) -> Result<RawResponse, ProxyError> {
        unimplemented!()
    }
}

fn forward_gateway() -> ProxyGateway<ForwardMockBackend, MockRegistry, MockCreds> {
    ProxyGateway::new(ForwardMockBackend::default(), MockRegistry, MockCreds, None)
}

fn extract_server_timing(response: &GatewayResponse<()>) -> Option<String> {
    let headers = match response {
        GatewayResponse::Response(r) => &r.headers,
        GatewayResponse::Forward(f) => &f.headers,
    };
    headers
        .get("server-timing")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

#[test]
fn server_timing_present_on_forward_response() {
    run(async {
        let gw = forward_gateway();
        let headers = HeaderMap::new();
        let req = RequestInfo::new(&Method::GET, "/test-bucket/key.txt", None, &headers, None);
        let response = gw
            .handle_request(&req, (), |_| async { Ok::<_, String>(Bytes::new()) })
            .await;

        let timing = extract_server_timing(&response)
            .expect("forwarded response should have Server-Timing header");
        assert!(
            timing.contains("total;dur="),
            "should contain total: {timing}"
        );
        assert!(
            timing.contains("dispatch;dur="),
            "should contain dispatch: {timing}"
        );
        assert!(
            timing.contains("backend;dur="),
            "should contain backend: {timing}"
        );
    });
}

#[test]
fn server_timing_present_on_error_response() {
    run(async {
        let gw = forward_gateway();
        let headers = HeaderMap::new();
        // Request for a non-existent path that triggers an error response
        let req = RequestInfo::new(&Method::GET, "/", None, &headers, None);
        let response = gw
            .handle_request(&req, (), |_| async { Ok::<_, String>(Bytes::new()) })
            .await;

        let timing = extract_server_timing(&response)
            .expect("error response should have Server-Timing header");
        assert!(
            timing.contains("total;dur="),
            "should contain total: {timing}"
        );
    });
}

#[test]
fn server_timing_disabled_when_configured() {
    run(async {
        let gw = forward_gateway().with_server_timing(false);
        let headers = HeaderMap::new();
        let req = RequestInfo::new(&Method::GET, "/test-bucket/key.txt", None, &headers, None);
        let response = gw
            .handle_request(&req, (), |_| async { Ok::<_, String>(Bytes::new()) })
            .await;

        assert!(
            extract_server_timing(&response).is_none(),
            "Server-Timing should not be present when disabled"
        );
    });
}

// -- Batch delete (DeleteObjects) -----------------------------------------

/// Backend that captures the forwarded delete body and returns a canned
/// `DeleteResult` marking `allowed/a.txt` deleted.
#[derive(Clone)]
struct DeleteMockBackend {
    captured: Arc<std::sync::Mutex<Option<Bytes>>>,
}

impl ProxyBackend for DeleteMockBackend {
    type ResponseBody = ();
    type Body = ();

    async fn forward(
        &self,
        _request: ForwardRequest,
        _body: (),
    ) -> Result<ForwardResponse<()>, ProxyError> {
        unimplemented!()
    }

    fn create_paginated_store(
        &self,
        _config: &BucketConfig,
    ) -> Result<Box<dyn PaginatedListStore>, ProxyError> {
        unimplemented!()
    }

    fn create_signer(&self, config: &BucketConfig) -> Result<Arc<dyn Signer>, ProxyError> {
        crate::backend::build_signer(config)
    }

    async fn send_raw(
        &self,
        _method: http::Method,
        _url: String,
        _headers: HeaderMap,
        body: Bytes,
    ) -> Result<RawResponse, ProxyError> {
        *self.captured.lock().unwrap() = Some(body);
        Ok(RawResponse {
            status: 200,
            headers: HeaderMap::new(),
            body: Bytes::from_static(
                b"<?xml version=\"1.0\"?><DeleteResult><Deleted><Key>allowed/a.txt</Key></Deleted></DeleteResult>",
            ),
        })
    }
}

#[test]
fn batch_delete_filters_unauthorized_keys_per_key() {
    use crate::types::{AccessScope, AuthenticatedIdentity};
    run(async {
        let captured = Arc::new(std::sync::Mutex::new(None));
        let backend = DeleteMockBackend {
            captured: captured.clone(),
        };
        let gw = ProxyGateway::new(backend, MockRegistry, MockCreds, None);

        let identity = ResolvedIdentity::Authenticated(AuthenticatedIdentity {
            principal_name: "tester".into(),
            allowed_scopes: vec![AccessScope {
                bucket: "test-bucket".into(),
                prefixes: vec!["allowed/".into()],
                actions: vec![Action::DeleteObject],
            }],
        });

        let pending = PendingRequest {
            operation: S3Operation::DeleteObjects {
                bucket: "test-bucket".into(),
            },
            bucket_config: test_bucket_config("test-bucket"),
            original_headers: HeaderMap::new(),
            request_id: "rid".into(),
            identity,
        };

        let body = Bytes::from_static(
            br#"<Delete><Object><Key>allowed/a.txt</Key></Object><Object><Key>denied/b.txt</Key></Object></Delete>"#,
        );

        let result = gw.handle_with_body(pending, body).await;
        assert_eq!(result.status, 200);

        let xml = match result.body {
            ProxyResponseBody::Bytes(b) => String::from_utf8(b.to_vec()).unwrap(),
            ProxyResponseBody::Empty => panic!("expected a body"),
        };
        // Authorized key deleted; unauthorized key reported as AccessDenied.
        assert!(
            xml.contains("<Deleted><Key>allowed/a.txt</Key></Deleted>"),
            "{xml}"
        );
        assert!(xml.contains("<Key>denied/b.txt</Key>"), "{xml}");
        assert!(xml.contains("<Code>AccessDenied</Code>"), "{xml}");

        // The denied key must never be forwarded to the backend.
        let sent = captured
            .lock()
            .unwrap()
            .clone()
            .expect("backend was called");
        let sent = String::from_utf8(sent.to_vec()).unwrap();
        assert!(sent.contains("allowed/a.txt"), "forwarded body: {sent}");
        assert!(
            !sent.contains("denied/b.txt"),
            "denied key leaked to backend: {sent}"
        );
    });
}

#[test]
fn batch_delete_all_denied_skips_backend() {
    use crate::types::{AccessScope, AuthenticatedIdentity};
    run(async {
        let captured = Arc::new(std::sync::Mutex::new(None));
        let backend = DeleteMockBackend {
            captured: captured.clone(),
        };
        let gw = ProxyGateway::new(backend, MockRegistry, MockCreds, None);

        // Scope grants only a different prefix → every requested key is denied.
        let identity = ResolvedIdentity::Authenticated(AuthenticatedIdentity {
            principal_name: "tester".into(),
            allowed_scopes: vec![AccessScope {
                bucket: "test-bucket".into(),
                prefixes: vec!["other/".into()],
                actions: vec![Action::DeleteObject],
            }],
        });

        let pending = PendingRequest {
            operation: S3Operation::DeleteObjects {
                bucket: "test-bucket".into(),
            },
            bucket_config: test_bucket_config("test-bucket"),
            original_headers: HeaderMap::new(),
            request_id: "rid".into(),
            identity,
        };

        let body =
            Bytes::from_static(br#"<Delete><Object><Key>secret/a.txt</Key></Object></Delete>"#);
        let result = gw.handle_with_body(pending, body).await;
        assert_eq!(result.status, 200);
        // Backend must not be contacted when nothing is authorized.
        assert!(
            captured.lock().unwrap().is_none(),
            "backend should be skipped"
        );
    });
}

// -- Signed body hash (x-amz-content-sha256) ------------------------------

const CLIENT_KEY: &str = "AKCLIENT";
const CLIENT_SECRET: &str = "client-secret";

/// Knows one long-lived credential, so tests can send client-signed requests.
#[derive(Clone)]
struct SignedCreds;

impl CredentialRegistry for SignedCreds {
    async fn get_credential(
        &self,
        access_key_id: &str,
    ) -> Result<Option<StoredCredential>, ProxyError> {
        Ok((access_key_id == CLIENT_KEY).then(|| StoredCredential {
            access_key_id: CLIENT_KEY.into(),
            secret_access_key: CLIENT_SECRET.into(),
            principal_name: "tester".into(),
            allowed_scopes: vec![crate::types::AccessScope {
                bucket: "test-bucket".into(),
                prefixes: vec![],
                actions: vec![Action::DeleteObject],
            }],
            created_at: chrono::Utc::now(),
            expires_at: None,
            enabled: true,
        }))
    }

    async fn get_role(&self, _role_id: &str) -> Result<Option<RoleConfig>, ProxyError> {
        Ok(None)
    }
}

/// Send a client-signed batch delete through the whole gateway: sign it over
/// `payload_hash`, let `tamper` edit the signed headers, then deliver
/// `sent_body`. Returns the status, the response XML and whether the backend
/// was called.
fn send_signed_delete(
    payload_hash: &str,
    tamper: impl FnOnce(&mut HeaderMap),
    sent_body: &'static str,
) -> (u16, String, bool) {
    send_signed_delete_with(payload_hash, &[], tamper, sent_body)
}

/// Like [`send_signed_delete`], with `extra` headers included in the signature.
fn send_signed_delete_with(
    payload_hash: &str,
    extra: &[(&'static str, &str)],
    tamper: impl FnOnce(&mut HeaderMap),
    sent_body: &'static str,
) -> (u16, String, bool) {
    let captured = Arc::new(std::sync::Mutex::new(None));
    let backend = DeleteMockBackend {
        captured: captured.clone(),
    };
    let gw = ProxyGateway::new(backend, MockRegistry, SignedCreds, None);

    let mut headers = HeaderMap::new();
    for (name, value) in extra {
        headers.insert(*name, value.parse().unwrap());
    }
    let (path, query) = ("/test-bucket", "delete");
    let url = url::Url::parse(&format!("https://proxy.example.com{path}?{query}")).unwrap();
    crate::backend::request_signer::S3RequestSigner::new(
        CLIENT_KEY.into(),
        CLIENT_SECRET.into(),
        "us-east-1".into(),
        None,
    )
    .sign_request(&Method::POST, &url, &mut headers, payload_hash)
    .unwrap();
    tamper(&mut headers);

    let req = RequestInfo::new(&Method::POST, path, Some(query), &headers, None);
    let response = run(gw.handle_request(&req, (), |()| async move {
        Ok::<_, String>(Bytes::from_static(sent_body.as_bytes()))
    }));
    let GatewayResponse::Response(result) = response else {
        panic!("expected Response");
    };
    let xml = match result.body {
        ProxyResponseBody::Bytes(b) => String::from_utf8(b.to_vec()).unwrap(),
        ProxyResponseBody::Empty => String::new(),
    };
    let backend_called = captured.lock().unwrap().is_some();
    (result.status, xml, backend_called)
}

const DELETE_A: &str = "<Delete><Object><Key>allowed/a.txt</Key></Object></Delete>";
const DELETE_B: &str = "<Delete><Object><Key>allowed/b.txt</Key></Object></Delete>";

/// A captured signed request must not be replayable with another body: the
/// signature covers the hash, so only comparing the hash catches the swap.
#[test]
fn buffered_body_that_does_not_match_its_signed_hash_is_rejected() {
    for sent in [DELETE_B, ""] {
        let (status, xml, backend_called) =
            send_signed_delete(&hash_payload(DELETE_A.as_bytes()), |_| {}, sent);
        assert_eq!(status, 400, "{sent:?}: {xml}");
        assert!(
            xml.contains("<Code>XAmzContentSHA256Mismatch</Code>"),
            "{sent:?}: {xml}"
        );
        assert!(!backend_called, "{sent:?} reached the backend");
    }
}

#[test]
fn buffered_body_that_matches_its_signed_hash_is_accepted() {
    let (status, xml, backend_called) =
        send_signed_delete(&hash_payload(DELETE_A.as_bytes()), |_| {}, DELETE_A);
    assert_eq!(status, 200, "{xml}");
    assert!(backend_called);
}

/// Streaming sentinels sign no whole-body hash, and nothing here checks chunk
/// signatures, so a buffered operation can't accept them.
#[test]
fn buffered_body_with_a_streaming_sentinel_is_rejected() {
    for sentinel in [
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
        "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
    ] {
        let (status, xml, backend_called) = send_signed_delete(sentinel, |_| {}, DELETE_A);
        assert_eq!(status, 400, "{sentinel}: {xml}");
        assert!(!backend_called, "{sentinel} reached the backend");
    }
}

/// The hash can't be edited or dropped to fit a new body, because it is part
/// of the signed text.
#[test]
fn signed_body_hash_cannot_be_replaced_or_removed() {
    let signed = hash_payload(DELETE_A.as_bytes());
    let replace = |h: &mut HeaderMap| {
        let hash = hash_payload(DELETE_B.as_bytes());
        h.insert("x-amz-content-sha256", hash.parse().unwrap());
    };
    let remove = |h: &mut HeaderMap| {
        h.remove("x-amz-content-sha256");
    };
    for (status, xml, backend_called) in [
        send_signed_delete(&signed, replace, DELETE_B),
        send_signed_delete(&signed, remove, DELETE_B),
    ] {
        assert_eq!(status, 403, "{xml}");
        assert!(xml.contains("<Code>SignatureDoesNotMatch</Code>"), "{xml}");
        assert!(!backend_called);
    }
}

/// `UNSIGNED-PAYLOAD` is the client opting out of body signing, as in S3.
#[test]
fn unsigned_payload_body_is_not_hashed() {
    let (status, xml, backend_called) = send_signed_delete(UNSIGNED_PAYLOAD, |_| {}, DELETE_A);
    assert_eq!(status, 200, "{xml}");
    assert!(backend_called);
}

/// With `UNSIGNED-PAYLOAD`, a signed digest header is what binds the key list to
/// the signature. The backend gets a rebuilt body, so only the proxy can check it.
#[test]
fn batch_delete_body_is_checked_against_its_digest_headers() {
    use base64::Engine;
    use sha2::Digest;
    let sha256 =
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(DELETE_A.as_bytes()));
    for (name, digest) in [
        ("content-md5", content_md5(DELETE_A.as_bytes())),
        ("x-amz-checksum-sha256", sha256),
    ] {
        let signed = [(name, digest.as_str())];

        let (status, xml, backend_called) =
            send_signed_delete_with(UNSIGNED_PAYLOAD, &signed, |_| {}, DELETE_B);
        assert_eq!(status, 400, "{name}: {xml}");
        assert!(xml.contains("<Code>BadDigest</Code>"), "{name}: {xml}");
        assert!(!backend_called, "{name}: reached the backend");

        let (status, xml, backend_called) =
            send_signed_delete_with(UNSIGNED_PAYLOAD, &signed, |_| {}, DELETE_A);
        assert_eq!(status, 200, "{name}: {xml}");
        assert!(backend_called, "{name}");
    }
}

/// Backend that captures the headers forwarded to `send_raw`.
#[derive(Clone)]
struct CaptureHeadersBackend {
    captured: Arc<std::sync::Mutex<Option<HeaderMap>>>,
}

impl ProxyBackend for CaptureHeadersBackend {
    type ResponseBody = ();
    type Body = ();

    async fn forward(
        &self,
        _request: ForwardRequest,
        _body: (),
    ) -> Result<ForwardResponse<()>, ProxyError> {
        unimplemented!()
    }

    fn create_paginated_store(
        &self,
        _config: &BucketConfig,
    ) -> Result<Box<dyn PaginatedListStore>, ProxyError> {
        unimplemented!()
    }

    fn create_signer(&self, config: &BucketConfig) -> Result<Arc<dyn Signer>, ProxyError> {
        crate::backend::build_signer(config)
    }

    async fn send_raw(
        &self,
        _method: http::Method,
        _url: String,
        headers: HeaderMap,
        _body: Bytes,
    ) -> Result<RawResponse, ProxyError> {
        *self.captured.lock().unwrap() = Some(headers);
        Ok(RawResponse {
            status: 200,
            headers: HeaderMap::new(),
            body: Bytes::new(),
        })
    }
}

/// Regression guard: modern AWS CLI/SDK enable CRC32 integrity checksums by
/// default, so CompleteMultipartUpload carries `x-amz-checksum-*` headers.
/// They must be forwarded to *and signed for* the backend — dropping them
/// leaves the upload with no checksum context and S3 fails the completion
/// with `InvalidPart`.
#[test]
fn complete_multipart_forwards_and_signs_checksum_headers() {
    let checksums = [
        ("x-amz-checksum-crc32", "AAAAAA=="),
        ("x-amz-checksum-type", "FULL_OBJECT"),
        ("x-amz-sdk-checksum-algorithm", "CRC32"),
    ];
    let mut headers = HeaderMap::new();
    for (name, value) in checksums {
        headers.insert(name, value.parse().unwrap());
    }

    let query = Some("uploadId=upload-1");
    let fwd = resolve_forward(Method::POST, "/test-bucket/big.dmg", query, &headers);
    for (name, value) in checksums {
        assert_eq!(fwd.headers[name], value);
        // Unsigned, S3 ignores them and the completion fails with InvalidPart.
        assert!(signed_headers(&fwd).contains(&name), "{name} is unsigned");
    }
}

#[test]
fn object_path_is_byte_faithful() {
    let config = test_bucket_config("test");
    for key in ["report*.pdf", "100%.txt", "a~b#c.bin", "dir/%3D-lit.txt"] {
        let path = build_object_path(&config, key).unwrap();
        assert_eq!(path.as_ref(), key, "logical key must not be rewritten");
    }
}

#[test]
fn object_path_applies_backend_prefix_byte_faithfully() {
    let mut config = test_bucket_config("test");
    config.backend_prefix = Some("data/".into());
    let path = build_object_path(&config, "report*.pdf").unwrap();
    assert_eq!(path.as_ref(), "data/report*.pdf");
}

#[test]
fn object_path_rejects_degenerate_segments() {
    let config = test_bucket_config("test");
    for key in ["a//b.txt", "a/./b.txt", "a/../b.txt"] {
        let err = build_object_path(&config, key).unwrap_err();
        assert_eq!(err.status_code(), 400, "key {key:?} must be a 400");
    }
}

#[test]
fn same_s3_endpoint_matches_shared_endpoint_and_region() {
    // Two virtual buckets on the same endpoint but different backend
    // buckets are copy-compatible — a cross-bucket copy is native.
    let mut a = test_bucket_config("src");
    let mut b = test_bucket_config("dst");
    b.backend_options
        .insert("bucket_name".into(), "other-backend-bucket".into());
    assert!(same_s3_endpoint(&a, &b));

    // Different endpoint → a copy can't reach across.
    b.backend_options
        .insert("endpoint".into(), "https://minio.example.com".into());
    assert!(!same_s3_endpoint(&a, &b));

    // Different region → likewise.
    let mut c = test_bucket_config("dst2");
    c.backend_options
        .insert("region".into(), "eu-west-1".into());
    assert!(!same_s3_endpoint(&a, &c));

    // A non-S3 backend is never a copy-compatible store.
    a.backend_type = crate::types::BackendType::Azure;
    let d = test_bucket_config("dst3");
    assert!(!same_s3_endpoint(&a, &d));
}

/// A credential-injecting middleware (`AwsBackendAuth`) resolves
/// `auth_type=oidc` into minted STS keys, but only on the *destination*
/// config in the dispatch context — the copy source is resolved afterwards
/// and still carries its unresolved form. Comparing credentials therefore
/// rejected every copy on such a deployment; the endpoint is what matters.
#[test]
fn middleware_resolved_destination_still_matches_unresolved_source() {
    let mut src = test_bucket_config("src");
    src.backend_options.remove("access_key_id");
    src.backend_options.remove("secret_access_key");
    src.backend_options
        .insert("auth_type".into(), "oidc".into());
    src.backend_options.insert(
        "oidc_role_arn".into(),
        "arn:aws:iam::123:role/Reader".into(),
    );

    // Post-middleware destination: `auth_type` swapped for minted keys.
    let mut dst = test_bucket_config("dst");
    dst.backend_options
        .insert("access_key_id".into(), "ASIAMINTEDBYSTS".into());
    dst.backend_options
        .insert("secret_access_key".into(), "minted-secret".into());
    dst.backend_options
        .insert("token".into(), "sts-session-token".into());

    assert!(same_s3_endpoint(&src, &dst));
}

#[test]
fn copy_source_header_encodes_backend_key_and_version() {
    let mut config = test_bucket_config("src");
    config.backend_prefix = Some("data/".into());
    let value = build_copy_source_header(&config, "a b/c=d.txt", Some("v9")).unwrap();
    // Prefix applied, space and `=` percent-encoded, `/` preserved.
    assert_eq!(value, "/backend-bucket/data/a%20b/c%3Dd.txt?versionId=v9");
}

#[test]
fn copy_source_header_without_bucket_name_is_rejected() {
    let mut config = test_bucket_config("src");
    config.backend_options.remove("bucket_name");
    let err = build_copy_source_header(&config, "k", None).unwrap_err();
    assert!(matches!(err, ProxyError::NotImplemented(_)));
}

/// End-to-end same-store `CopyObject`: a `PUT` carrying `x-amz-copy-source`
/// drives a re-signed backend `PUT` with an empty body. Exercises the whole
/// path — parse → authorize destination (as `PutObject`) → authorize source
/// (as `GetObject`) → same-store check → build backend copy-source → sign →
/// `send_raw` — and pins the wire request the backend actually receives.
#[test]
fn copy_object_end_to_end_sends_resigned_backend_put() {
    run(async {
        let captured = Arc::new(std::sync::Mutex::new(None));
        let backend = CaptureHeadersBackend {
            captured: captured.clone(),
        };
        let gw = ProxyGateway::new(backend, MockRegistry, MockCreds, None);

        let mut headers = HeaderMap::new();
        // Wire key is percent-encoded per the S3 spec (space → %20).
        headers.insert(
            "x-amz-copy-source",
            "/src-bucket/src%20key.txt".parse().unwrap(),
        );
        // Copy-relevant client headers must be forwarded AND signed.
        headers.insert("x-amz-metadata-directive", "REPLACE".parse().unwrap());
        headers.insert("x-amz-meta-team", "platform".parse().unwrap());

        let action = gw
            .resolve_request(Method::PUT, "/dst-bucket/dst-key.txt", None, &headers, None)
            .await;

        let status = match action {
            HandlerAction::Response(resp) => resp.status,
            other => panic!(
                "expected Response, got {:?}",
                std::mem::discriminant(&other)
            ),
        };
        assert_eq!(status, 200, "same-store copy returns the backend's status");

        let sent = captured
            .lock()
            .unwrap()
            .clone()
            .expect("backend was called");

        // Copy-source is decoded, mapped into the source's backend bucket/key
        // space, then re-encoded with S3's canonical path set.
        assert_eq!(
            sent.get("x-amz-copy-source").unwrap(),
            "/backend-bucket/src%20key.txt"
        );
        // Copy-relevant client headers reached the backend.
        assert_eq!(sent.get("x-amz-metadata-directive").unwrap(), "REPLACE");
        assert_eq!(sent.get("x-amz-meta-team").unwrap(), "platform");
        // Empty body: the signed payload hash is sha256("").
        assert_eq!(
            sent.get("x-amz-content-sha256").unwrap(),
            hash_payload(&[]).as_str()
        );
        // The backend request carries a fresh proxy signature (the copy is
        // re-signed with backend credentials, never the client's)...
        let auth = sent.get("authorization").unwrap().to_str().unwrap();
        assert!(
            auth.starts_with("AWS4-HMAC-SHA256 Credential="),
            "expected re-signed Authorization, got: {auth}"
        );
        // ...and the copy-relevant headers are part of SignedHeaders (else S3
        // silently ignores the copy-source and the copy does nothing).
        assert!(
            auth.contains("x-amz-copy-source")
                && auth.contains("x-amz-metadata-directive")
                && auth.contains("x-amz-meta-team"),
            "copy headers missing from SignedHeaders: {auth}"
        );
    });
}

/// A `versionId` on the copy-source rides through to the backend copy-source.
#[test]
fn copy_object_forwards_version_id_to_backend() {
    run(async {
        let captured = Arc::new(std::sync::Mutex::new(None));
        let gw = ProxyGateway::new(
            CaptureHeadersBackend {
                captured: captured.clone(),
            },
            MockRegistry,
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-copy-source",
            "/src-bucket/obj.txt?versionId=v42".parse().unwrap(),
        );
        let action = gw
            .resolve_request(Method::PUT, "/dst-bucket/dst.txt", None, &headers, None)
            .await;
        assert!(matches!(action, HandlerAction::Response(_)));
        let sent = captured
            .lock()
            .unwrap()
            .clone()
            .expect("backend was called");
        assert_eq!(
            sent.get("x-amz-copy-source").unwrap(),
            "/backend-bucket/obj.txt?versionId=v42"
        );
    });
}

/// A cross-store copy (source resolves to a different backend) cannot be a
/// native S3 copy, so it is rejected with `501` and the backend is never
/// contacted — no bytes are streamed through the proxy.
#[test]
fn cross_store_copy_is_rejected_501() {
    run(async {
        let captured = Arc::new(std::sync::Mutex::new(None));
        let gw = ProxyGateway::new(
            CaptureHeadersBackend {
                captured: captured.clone(),
            },
            MockRegistry,
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        // `azure-*` names resolve to a non-S3 backend in the test registry,
        // so source and destination are on different stores.
        headers.insert("x-amz-copy-source", "/azure-src/obj.txt".parse().unwrap());
        let action = gw
            .resolve_request(Method::PUT, "/dst-bucket/dst.txt", None, &headers, None)
            .await;
        match action {
            HandlerAction::Response(resp) => assert_eq!(resp.status, 501),
            other => panic!(
                "expected 501 Response, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
        assert!(
            captured.lock().unwrap().is_none(),
            "backend must not be contacted for a rejected cross-store copy"
        );
    });
}

/// A registry that only knows internal, already-mapped bucket names — the
/// shape a path-mapping proxy presents (`/{account}/{product}/{key}` is
/// rewritten to the bucket `account:product` before dispatch).
#[derive(Clone)]
struct MappedMockRegistry;

impl BucketRegistry for MappedMockRegistry {
    async fn get_bucket(
        &self,
        name: &str,
        _identity: &ResolvedIdentity,
        _operation: &S3Operation,
    ) -> Result<ResolvedBucket, ProxyError> {
        if !name.contains(':') {
            return Err(ProxyError::BucketNotFound(name.to_string()));
        }
        Ok(ResolvedBucket {
            config: test_bucket_config(name),
            list_rewrite: None,
            display_name: None,
        })
    }

    async fn list_buckets(
        &self,
        _identity: &ResolvedIdentity,
    ) -> Result<Vec<BucketEntry>, ProxyError> {
        Ok(vec![])
    }
}

/// `x-amz-copy-source` carries a *client-facing* path, which the URL
/// rewrite never touches. Without a mapped override the gateway resolves
/// the raw first segment (an account, not a bucket) and the copy dies with
/// `NoSuchBucket` — the failure every SDK client hits, since they all send
/// the client-facing form.
#[test]
fn unmapped_copy_source_fails_on_a_path_mapping_registry() {
    run(async {
        let captured = Arc::new(std::sync::Mutex::new(None));
        let gw = ProxyGateway::new(
            CaptureHeadersBackend {
                captured: captured.clone(),
            },
            MappedMockRegistry,
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-copy-source",
            "/account/product/README.md".parse().unwrap(),
        );
        let action = gw
            .resolve_request(
                Method::PUT,
                "/account:product/README.md.copy",
                None,
                &headers,
                None,
            )
            .await;
        match action {
            HandlerAction::Response(resp) => assert_eq!(resp.status, 404),
            other => panic!(
                "expected 404 Response, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
        assert!(captured.lock().unwrap().is_none());
    });
}

/// The same request succeeds once the proxy supplies the copy-source
/// mapped into the gateway's bucket namespace. The signed header is left
/// alone; only source resolution uses the override.
#[test]
fn mapped_copy_source_override_resolves_the_source() {
    run(async {
        let captured = Arc::new(std::sync::Mutex::new(None));
        let gw = ProxyGateway::new(
            CaptureHeadersBackend {
                captured: captured.clone(),
            },
            MappedMockRegistry,
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-copy-source",
            "/account/product/README.md".parse().unwrap(),
        );
        let method = Method::PUT;
        let req = RequestInfo::new(
            &method,
            "/account:product/README.md.copy",
            None,
            &headers,
            None,
        )
        .with_copy_source(Some("/account:product/README.md"));

        let (action, _) = gw.resolve_request_with_metadata(&req).await;
        match action {
            HandlerAction::Response(resp) => assert_eq!(resp.status, 200),
            other => panic!(
                "expected 200 Response, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
        let sent = captured
            .lock()
            .unwrap()
            .clone()
            .expect("backend was called");
        assert_eq!(
            sent.get("x-amz-copy-source").unwrap(),
            "/backend-bucket/README.md"
        );
    });
}

/// A registry whose configs carry `auth_type=oidc` — credentials are minted
/// by middleware, which only ever sees the destination config.
#[derive(Clone)]
struct OidcRegistry;

impl BucketRegistry for OidcRegistry {
    async fn get_bucket(
        &self,
        name: &str,
        _identity: &ResolvedIdentity,
        operation: &S3Operation,
    ) -> Result<ResolvedBucket, ProxyError> {
        let mut config = test_bucket_config(name);
        // The destination has been through the credential middleware; the
        // copy source (resolved later, as a GetObject) has not.
        if matches!(operation, S3Operation::GetObject { .. }) {
            config.backend_options.remove("access_key_id");
            config.backend_options.remove("secret_access_key");
            config
                .backend_options
                .insert("auth_type".into(), "oidc".into());
        } else {
            config
                .backend_options
                .insert("token".into(), "sts-session-token".into());
        }
        Ok(ResolvedBucket {
            config,
            list_rewrite: None,
            display_name: None,
        })
    }

    async fn list_buckets(
        &self,
        _identity: &ResolvedIdentity,
    ) -> Result<Vec<BucketEntry>, ProxyError> {
        Ok(vec![])
    }
}

/// Source and destination are the same product on the same endpoint, so the
/// copy is native — even though only the destination carries the STS
/// credentials the middleware minted.
#[test]
fn copy_succeeds_when_only_the_destination_has_minted_credentials() {
    run(async {
        let captured = Arc::new(std::sync::Mutex::new(None));
        let gw = ProxyGateway::new(
            CaptureHeadersBackend {
                captured: captured.clone(),
            },
            OidcRegistry,
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-amz-copy-source", "/src-bucket/obj.txt".parse().unwrap());
        let action = gw
            .resolve_request(
                Method::PUT,
                "/dst-bucket/obj.txt.copy",
                None,
                &headers,
                None,
            )
            .await;
        match action {
            HandlerAction::Response(resp) => assert_eq!(
                resp.status, 200,
                "asymmetric credential materialization must not read as a cross-store copy"
            ),
            other => panic!(
                "expected 200 Response, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
        assert_eq!(
            captured
                .lock()
                .unwrap()
                .clone()
                .expect("backend was called")
                .get("x-amz-copy-source")
                .unwrap(),
            "/backend-bucket/obj.txt"
        );
    });
}

/// Records every authorization the gateway asks for, and optionally denies
/// one action so a half-authorized caller can be simulated.
#[derive(Clone, Default)]
struct RecordingRegistry {
    seen: Arc<std::sync::Mutex<Vec<(String, Action, String)>>>,
    /// Versions seen on read authorizations, in order.
    versions: Arc<std::sync::Mutex<Vec<Option<String>>>>,
    deny: Option<Action>,
    /// Deny any read that names an object version, standing in for a
    /// registry whose policy is not version-aware.
    deny_versioned_reads: bool,
}

impl BucketRegistry for RecordingRegistry {
    async fn get_bucket(
        &self,
        name: &str,
        _identity: &ResolvedIdentity,
        operation: &S3Operation,
    ) -> Result<ResolvedBucket, ProxyError> {
        self.seen.lock().unwrap().push((
            name.to_string(),
            operation.action(),
            operation.key().to_string(),
        ));
        if let S3Operation::GetObject { version, .. } = operation {
            self.versions.lock().unwrap().push(version.clone());
        }
        if self.deny == Some(operation.action()) {
            return Err(ProxyError::AccessDenied);
        }
        if self.deny_versioned_reads
            && matches!(
                operation,
                S3Operation::GetObject {
                    version: Some(_),
                    ..
                }
            )
        {
            return Err(ProxyError::AccessDenied);
        }
        Ok(ResolvedBucket {
            config: test_bucket_config(name),
            list_rewrite: None,
            display_name: None,
        })
    }

    async fn list_buckets(
        &self,
        _identity: &ResolvedIdentity,
    ) -> Result<Vec<BucketEntry>, ProxyError> {
        Ok(vec![])
    }
}

/// A copy is two permissions, not one. The registry — the authorization
/// seam — must be asked to authorize the destination as a write *and* the
/// source as a read, each against the key that end actually touches. A
/// registry that scopes by key prefix can only enforce that if the right
/// key reaches it.
#[test]
fn copy_authorizes_destination_write_and_source_read() {
    run(async {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let gw = ProxyGateway::new(
            CaptureHeadersBackend {
                captured: Arc::new(std::sync::Mutex::new(None)),
            },
            RecordingRegistry {
                seen: seen.clone(),
                versions: Arc::new(std::sync::Mutex::new(Vec::new())),
                deny: None,
                deny_versioned_reads: false,
            },
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-copy-source",
            "/src-bucket/secret/obj.txt".parse().unwrap(),
        );
        let action = gw
            .resolve_request(
                Method::PUT,
                "/dst-bucket/public/obj.txt",
                None,
                &headers,
                None,
            )
            .await;
        assert!(matches!(action, HandlerAction::Response(_)));

        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            seen,
            vec![
                (
                    "dst-bucket".to_string(),
                    Action::PutObject,
                    "public/obj.txt".to_string()
                ),
                (
                    "src-bucket".to_string(),
                    Action::GetObject,
                    "secret/obj.txt".to_string()
                ),
            ],
            "a copy must authorize the destination write and the source read"
        );
    });
}

/// Write access to the destination is not enough: a caller who may not read
/// the source cannot launder it into a bucket they control. The denial
/// lands before the backend is contacted, so no bytes move.
#[test]
fn copy_denied_when_the_caller_cannot_read_the_source() {
    run(async {
        let captured = Arc::new(std::sync::Mutex::new(None));
        let gw = ProxyGateway::new(
            CaptureHeadersBackend {
                captured: captured.clone(),
            },
            RecordingRegistry {
                seen: Arc::new(std::sync::Mutex::new(Vec::new())),
                versions: Arc::new(std::sync::Mutex::new(Vec::new())),
                deny: Some(Action::GetObject),
                deny_versioned_reads: false,
            },
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-amz-copy-source", "/src-bucket/obj.txt".parse().unwrap());
        let action = gw
            .resolve_request(Method::PUT, "/dst-bucket/obj.txt", None, &headers, None)
            .await;
        match action {
            HandlerAction::Response(resp) => assert_eq!(resp.status, 403),
            other => panic!(
                "expected 403 Response, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
        assert!(
            captured.lock().unwrap().is_none(),
            "an unauthorized source read must never reach the backend"
        );
    });
}

/// The mirror case: read access to the source does not let a caller write
/// the destination. Denied before the source is even resolved.
#[test]
fn copy_denied_when_the_caller_cannot_write_the_destination() {
    run(async {
        let captured = Arc::new(std::sync::Mutex::new(None));
        let gw = ProxyGateway::new(
            CaptureHeadersBackend {
                captured: captured.clone(),
            },
            RecordingRegistry {
                seen: Arc::new(std::sync::Mutex::new(Vec::new())),
                versions: Arc::new(std::sync::Mutex::new(Vec::new())),
                deny: Some(Action::PutObject),
                deny_versioned_reads: false,
            },
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-amz-copy-source", "/src-bucket/obj.txt".parse().unwrap());
        let action = gw
            .resolve_request(Method::PUT, "/dst-bucket/obj.txt", None, &headers, None)
            .await;
        match action {
            HandlerAction::Response(resp) => assert_eq!(resp.status, 403),
            other => panic!(
                "expected 403 Response, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
        assert!(captured.lock().unwrap().is_none());
    });
}

/// A versioned copy-source reads bytes that no other operation can reach —
/// the read path ignores `?versionId=` and serves the current object. The
/// version must therefore reach the registry on the source authorization,
/// or a policy that would reject it never sees it.
#[test]
fn copy_source_version_reaches_the_source_authorization() {
    run(async {
        let versions = Arc::new(std::sync::Mutex::new(Vec::new()));
        let gw = ProxyGateway::new(
            CaptureHeadersBackend {
                captured: Arc::new(std::sync::Mutex::new(None)),
            },
            RecordingRegistry {
                seen: Arc::new(std::sync::Mutex::new(Vec::new())),
                versions: versions.clone(),
                deny: None,
                deny_versioned_reads: false,
            },
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-copy-source",
            "/src-bucket/obj.txt?versionId=v42".parse().unwrap(),
        );
        let action = gw
            .resolve_request(Method::PUT, "/dst-bucket/obj.txt", None, &headers, None)
            .await;
        assert!(matches!(action, HandlerAction::Response(_)));
        assert_eq!(
            versions.lock().unwrap().clone(),
            vec![Some("v42".to_string())],
            "the source read must be authorized against the version it copies"
        );
    });
}

/// An unversioned copy-source authorizes an unversioned read — the version
/// field describes the read that actually happens, not the request shape.
#[test]
fn unversioned_copy_source_authorizes_an_unversioned_read() {
    run(async {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let gw = ProxyGateway::new(
            CaptureHeadersBackend {
                captured: Arc::new(std::sync::Mutex::new(None)),
            },
            RecordingRegistry {
                seen: seen.clone(),
                versions: Arc::new(std::sync::Mutex::new(Vec::new())),
                deny: None,
                // Would reject a versioned read; this copy names no version.
                deny_versioned_reads: true,
            },
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-amz-copy-source", "/src-bucket/obj.txt".parse().unwrap());
        let action = gw
            .resolve_request(Method::PUT, "/dst-bucket/obj.txt", None, &headers, None)
            .await;
        match action {
            HandlerAction::Response(resp) => assert_eq!(resp.status, 200),
            other => panic!(
                "expected 200 Response, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
    });
}

/// A registry whose policy is not version-aware can now refuse the read,
/// and the refusal lands before the backend is contacted — no versioned
/// bytes move.
#[test]
fn registry_can_deny_a_versioned_copy_source() {
    run(async {
        let captured = Arc::new(std::sync::Mutex::new(None));
        let gw = ProxyGateway::new(
            CaptureHeadersBackend {
                captured: captured.clone(),
            },
            RecordingRegistry {
                seen: Arc::new(std::sync::Mutex::new(Vec::new())),
                versions: Arc::new(std::sync::Mutex::new(Vec::new())),
                deny: None,
                deny_versioned_reads: true,
            },
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-copy-source",
            "/src-bucket/obj.txt?versionId=v42".parse().unwrap(),
        );
        let action = gw
            .resolve_request(Method::PUT, "/dst-bucket/obj.txt", None, &headers, None)
            .await;
        match action {
            HandlerAction::Response(resp) => assert_eq!(resp.status, 403),
            other => panic!(
                "expected 403 Response, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
        assert!(
            captured.lock().unwrap().is_none(),
            "a denied versioned read must never reach the backend"
        );
    });
}

// ── The error behind a gateway-built response ─────────────────

fn get_object<B, R>(gw: &ProxyGateway<B, R, MockCreds>) -> GatewayResponse<B::ResponseBody>
where
    B: ProxyBackend<Body = ()>,
    R: BucketRegistry,
{
    let headers = HeaderMap::new();
    let req = RequestInfo::new(&Method::GET, "/test-bucket/key.txt", None, &headers, None);
    run(gw.handle_request(&req, (), |_| async { Ok::<_, String>(Bytes::new()) }))
}

fn response_error<S>(response: &GatewayResponse<S>) -> Option<&ProxyError> {
    match response {
        GatewayResponse::Response(r) => r.error.as_ref(),
        GatewayResponse::Forward(_) => panic!("expected a gateway-built response"),
    }
}

#[test]
fn registry_error_is_kept_on_the_response() {
    let gw = ProxyGateway::new(
        MockBackend,
        RecordingRegistry {
            deny: Some(Action::GetObject),
            ..Default::default()
        },
        MockCreds,
        None,
    );
    let response = get_object(&gw);
    assert!(matches!(
        response_error(&response),
        Some(ProxyError::AccessDenied)
    ));
}

#[test]
fn forward_error_is_kept_on_the_response() {
    let gw = ProxyGateway::new(
        ForwardMockBackend { fail: true },
        MockRegistry,
        MockCreds,
        None,
    );
    let response = get_object(&gw);
    assert!(matches!(
        response_error(&response),
        Some(ProxyError::BackendError(m)) if m.contains("connection reset")
    ));
}

// -- What `after_dispatch` learns about the backend ------------------------

/// The backend facts of a `CompletedRequest`, owned so a test can keep them.
#[derive(Clone, Debug, PartialEq)]
struct Facts {
    reached: bool,
    timed: bool,
    status: u16,
    operation: Option<&'static str>,
    error_code: Option<String>,
    deleted_keys: Vec<String>,
    etag: Option<String>,
}

#[derive(Clone, Default)]
struct FactsRecorder(Arc<std::sync::Mutex<Vec<Facts>>>);

impl Middleware for FactsRecorder {
    async fn handle<'a>(
        &'a self,
        ctx: DispatchContext<'a>,
        next: Next<'a>,
    ) -> Result<HandlerAction, ProxyError> {
        next.run(ctx).await
    }

    fn after_dispatch(
        &self,
        c: &CompletedRequest<'_>,
    ) -> impl std::future::Future<Output = ()> + crate::maybe_send::MaybeSend + '_ {
        self.0.lock().unwrap().push(Facts {
            reached: c.reached_backend,
            timed: c.backend_time.is_some(),
            status: c.status,
            operation: c.operation.map(|op| match op {
                S3Operation::GetObject { .. } => "GetObject",
                S3Operation::ListBucket { .. } => "ListBucket",
                S3Operation::CopyObject { .. } => "CopyObject",
                S3Operation::DeleteObjects { .. } => "DeleteObjects",
                S3Operation::CreateMultipartUpload { .. } => "CreateMultipartUpload",
                S3Operation::CompleteMultipartUpload { .. } => "CompleteMultipartUpload",
                _ => "other",
            }),
            error_code: c.error_code.map(str::to_string),
            deleted_keys: c.deleted_keys.to_vec(),
            etag: c
                .response_headers
                .get("etag")
                .map(|v| v.to_str().unwrap().to_string()),
        });
        async {}
    }
}

/// How the mock backend answers every request.
#[derive(Clone, Copy)]
enum Answer {
    Ok,
    /// S3 answers 403 `AccessDenied`.
    Denied,
    /// S3 answers 200, then fails: the body is an `<Error>`.
    FailedIn200,
    /// No response at all: a DNS or connection failure.
    Unreachable,
}

#[derive(Clone)]
struct FactsBackend(Answer);

const DENIED_XML: &str = "<?xml version=\"1.0\"?><Error><Code>AccessDenied</Code></Error>";

#[async_trait::async_trait]
impl PaginatedListStore for FactsBackend {
    async fn list_paginated(
        &self,
        _prefix: Option<&str>,
        _opts: PaginatedListOptions,
    ) -> object_store::Result<object_store::list::PaginatedListResult> {
        use object_store::client::{HttpError, HttpErrorKind};
        match self.0 {
            Answer::Ok | Answer::FailedIn200 => Ok(object_store::list::PaginatedListResult {
                result: object_store::ListResult {
                    common_prefixes: vec![],
                    objects: vec![],
                    extensions: Default::default(),
                },
                page_token: None,
            }),
            Answer::Denied => Err(object_store::Error::PermissionDenied {
                path: String::new(),
                source: "403".into(),
            }),
            Answer::Unreachable => Err(object_store::Error::Generic {
                store: "S3",
                source: Box::new(HttpError::new(
                    HttpErrorKind::Connect,
                    std::io::Error::other("dns"),
                )),
            }),
        }
    }
}

impl ProxyBackend for FactsBackend {
    type ResponseBody = ();
    type Body = ();

    async fn forward(
        &self,
        request: ForwardRequest,
        _body: (),
    ) -> Result<ForwardResponse<()>, ProxyError> {
        let mut headers = HeaderMap::new();
        headers.insert("etag", "\"e\"".parse().unwrap());
        match self.0 {
            Answer::Ok | Answer::FailedIn200 => Ok(ForwardResponse {
                status: 200,
                headers,
                body: (),
                content_length: Some(3),
                // As a runtime does: read the code only where asked to.
                error_code: (matches!(self.0, Answer::FailedIn200) && request.can_fail_in_200())
                    .then(|| "InternalError".into()),
            }),
            Answer::Denied => Ok(ForwardResponse {
                status: 403,
                headers,
                body: (),
                content_length: None,
                error_code: Some("AccessDenied".into()),
            }),
            Answer::Unreachable => Err(ProxyError::BackendError("dns".into())),
        }
    }

    fn create_paginated_store(
        &self,
        _config: &BucketConfig,
    ) -> Result<Box<dyn PaginatedListStore>, ProxyError> {
        Ok(Box::new(self.clone()))
    }

    fn create_signer(&self, config: &BucketConfig) -> Result<Arc<dyn Signer>, ProxyError> {
        crate::backend::build_signer(config)
    }

    async fn send_raw(
        &self,
        _method: http::Method,
        _url: String,
        _headers: HeaderMap,
        _body: Bytes,
    ) -> Result<RawResponse, ProxyError> {
        let (status, body) = match self.0 {
            Answer::Ok => (200, "<DeleteResult></DeleteResult>"),
            Answer::Denied => (403, DENIED_XML),
            Answer::FailedIn200 => (200, "<Error><Code>InternalError</Code></Error>"),
            Answer::Unreachable => return Err(ProxyError::BackendError("dns".into())),
        };
        Ok(RawResponse {
            status,
            headers: HeaderMap::new(),
            body: Bytes::from_static(body.as_bytes()),
        })
    }
}

/// `MockRegistry`, with every key allowed so a batch delete reaches the backend
/// for all but `denied`.
#[derive(Clone)]
struct FactsRegistry;

impl BucketRegistry for FactsRegistry {
    async fn get_bucket(
        &self,
        name: &str,
        identity: &ResolvedIdentity,
        operation: &S3Operation,
    ) -> Result<ResolvedBucket, ProxyError> {
        MockRegistry.get_bucket(name, identity, operation).await
    }

    async fn list_buckets(
        &self,
        _identity: &ResolvedIdentity,
    ) -> Result<Vec<BucketEntry>, ProxyError> {
        Ok(vec![])
    }

    async fn authorize_key(
        &self,
        _name: &str,
        _identity: &ResolvedIdentity,
        _action: Action,
        key: &str,
    ) -> bool {
        key != "denied"
    }
}

/// Send one request through a gateway whose backend gives `answer`.
fn facts(
    answer: Answer,
    method: Method,
    path: &str,
    query: Option<&str>,
    copy_source: Option<&str>,
    body: &'static str,
) -> Facts {
    let recorder = FactsRecorder::default();
    let gw = ProxyGateway::new(FactsBackend(answer), FactsRegistry, MockCreds, None)
        .with_middleware(recorder.clone());
    let mut headers = HeaderMap::new();
    if let Some(source) = copy_source {
        headers.insert("x-amz-copy-source", source.parse().unwrap());
    }
    let req = RequestInfo::new(&method, path, query, &headers, None);
    run(gw.handle_request(&req, (), |_| async move {
        Ok::<_, String>(Bytes::from_static(body.as_bytes()))
    }));
    let seen = recorder.0.lock().unwrap();
    assert_eq!(seen.len(), 1, "after_dispatch runs once");
    seen[0].clone()
}

const DELETE_BODY: &str = "<Delete><Object><Key>a</Key></Object>\
    <Object><Key>denied</Key></Object><Object><Key>b</Key></Object></Delete>";

/// One request of each way the gateway talks to a backend: forwarded, listed
/// through object_store, buffered and signed, batch-deleted, and copied.
#[allow(clippy::type_complexity)]
fn each_operation() -> [(
    &'static str,
    Method,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
    &'static str,
); 5] {
    [
        ("GetObject", Method::GET, "/bkt/k", None, None, ""),
        (
            "ListBucket",
            Method::GET,
            "/bkt",
            Some("list-type=2"),
            None,
            "",
        ),
        (
            "CreateMultipartUpload",
            Method::POST,
            "/bkt/k",
            Some("uploads"),
            None,
            "",
        ),
        (
            "CopyObject",
            Method::PUT,
            "/bkt/k",
            None,
            Some("/src/k"),
            "",
        ),
        (
            "DeleteObjects",
            Method::POST,
            "/bkt",
            Some("delete"),
            None,
            DELETE_BODY,
        ),
    ]
}

#[test]
fn a_backend_answer_counts_as_reached_for_every_operation() {
    for (name, method, path, query, source, body) in each_operation() {
        for answer in [Answer::Ok, Answer::Denied] {
            let f = facts(answer, method.clone(), path, query, source, body);
            assert!(f.reached, "{name}: {f:?}");
            assert!(f.timed, "{name}: {f:?}");
            assert_eq!(f.operation, Some(name), "{f:?}");
            match answer {
                Answer::Ok => assert_eq!((f.status, f.error_code), (200, None), "{name}"),
                _ => assert!(f.status >= 400 && f.error_code.is_some(), "{name}: {f:?}"),
            }
        }
    }
}

#[test]
fn no_backend_answer_is_not_reached() {
    for (name, method, path, query, source, body) in each_operation() {
        let f = facts(Answer::Unreachable, method, path, query, source, body);
        assert!(!f.reached, "{name}: {f:?}");
        assert!(!f.timed, "{name}: {f:?}");
        assert_eq!(
            f.error_code.as_deref(),
            Some("ServiceUnavailable"),
            "{name}"
        );
    }
}

#[test]
fn a_relayed_error_reports_the_backends_own_code() {
    let get = facts(Answer::Denied, Method::GET, "/bkt/k", None, None, "");
    assert_eq!(get.error_code.as_deref(), Some("AccessDenied"));
    let copy = facts(
        Answer::Denied,
        Method::PUT,
        "/bkt/k",
        None,
        Some("/s/k"),
        "",
    );
    assert_eq!(copy.error_code.as_deref(), Some("AccessDenied"));
}

#[test]
fn a_failure_inside_a_200_reports_its_code() {
    for (name, method, query, source) in [
        ("CopyObject", Method::PUT, None, Some("/src/k")),
        (
            "CompleteMultipartUpload",
            Method::POST,
            Some("uploadId=u"),
            None,
        ),
    ] {
        let f = facts(Answer::FailedIn200, method, "/bkt/k", query, source, "");
        assert_eq!((f.operation, f.status), (Some(name), 200), "{f:?}");
        assert_eq!(f.error_code.as_deref(), Some("InternalError"), "{name}");
    }
}

#[test]
fn a_refused_request_never_reaches_the_backend() {
    // Cross-store copies and unsupported encryption are refused by the gateway.
    let f = facts(
        Answer::Ok,
        Method::PUT,
        "/bkt/k",
        None,
        Some("/azure-b/k"),
        "",
    );
    assert_eq!((f.reached, f.status), (false, 501), "{f:?}");
    let all_denied = "<Delete><Object><Key>denied</Key></Object></Delete>";
    let f = facts(
        Answer::Ok,
        Method::POST,
        "/bkt",
        Some("delete"),
        None,
        all_denied,
    );
    assert_eq!((f.reached, f.status), (false, 200), "{f:?}");
    assert!(f.deleted_keys.is_empty());
}

#[test]
fn a_batch_delete_reports_the_keys_it_sent() {
    for answer in [Answer::Ok, Answer::Denied] {
        let f = facts(
            answer,
            Method::POST,
            "/bkt",
            Some("delete"),
            None,
            DELETE_BODY,
        );
        assert_eq!(f.deleted_keys, ["a", "b"]);
    }
}

#[test]
fn response_headers_are_visible_after_dispatch() {
    let f = facts(Answer::Ok, Method::GET, "/bkt/k", None, None, "");
    assert_eq!(f.etag.as_deref(), Some("\"e\""));
}

// ── UploadPartCopy ──────────────────────────────────────────────

/// A backend request captured by [`CapturePartCopyBackend`].
#[derive(Clone, Debug)]
struct SentRequest {
    method: http::Method,
    url: String,
    headers: HeaderMap,
    body: Bytes,
}

/// Backend that records the raw request (URL included, which
/// [`CaptureHeadersBackend`] drops) and answers with a fixed body.
#[derive(Clone)]
struct CapturePartCopyBackend {
    sent: Arc<std::sync::Mutex<Option<SentRequest>>>,
    response_body: &'static str,
}

impl CapturePartCopyBackend {
    fn new(response_body: &'static str) -> Self {
        Self {
            sent: Arc::new(std::sync::Mutex::new(None)),
            response_body,
        }
    }
}

impl ProxyBackend for CapturePartCopyBackend {
    type ResponseBody = ();
    type Body = ();

    async fn forward(
        &self,
        _request: ForwardRequest,
        _body: (),
    ) -> Result<ForwardResponse<()>, ProxyError> {
        unimplemented!()
    }

    fn create_paginated_store(
        &self,
        _config: &BucketConfig,
    ) -> Result<Box<dyn PaginatedListStore>, ProxyError> {
        unimplemented!()
    }

    fn create_signer(&self, config: &BucketConfig) -> Result<Arc<dyn Signer>, ProxyError> {
        crate::backend::build_signer(config)
    }

    async fn send_raw(
        &self,
        method: http::Method,
        url: String,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<RawResponse, ProxyError> {
        *self.sent.lock().unwrap() = Some(SentRequest {
            method,
            url,
            headers,
            body,
        });
        Ok(RawResponse {
            status: 200,
            headers: HeaderMap::new(),
            body: Bytes::from_static(self.response_body.as_bytes()),
        })
    }
}

const COPY_PART_RESULT: &str = "<CopyPartResult><ETag>\"etag-1\"</ETag>\
     <LastModified>2026-01-01T00:00:00.000Z</LastModified></CopyPartResult>";

fn response_text(action: HandlerAction) -> (u16, String) {
    match action {
        HandlerAction::Response(resp) => {
            let body = match resp.body {
                ProxyResponseBody::Bytes(b) => String::from_utf8(b.to_vec()).unwrap(),
                ProxyResponseBody::Empty => String::new(),
            };
            (resp.status, body)
        }
        other => panic!(
            "expected Response, got {:?}",
            std::mem::discriminant(&other)
        ),
    }
}

/// End-to-end same-store `UploadPartCopy`: the backend receives a re-signed,
/// empty-body `PUT` to the destination part (`?partNumber=&uploadId=`) with
/// the copy-source mapped into backend space and the range forwarded and
/// signed. The `CopyPartResult` passes through unchanged.
#[test]
fn upload_part_copy_end_to_end_sends_resigned_backend_part_put() {
    run(async {
        let backend = CapturePartCopyBackend::new(COPY_PART_RESULT);
        let sent = backend.sent.clone();
        let gw = ProxyGateway::new(backend, MockRegistry, MockCreds, None);

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-copy-source",
            "/src-bucket/big%20file.parquet".parse().unwrap(),
        );
        headers.insert(
            "x-amz-copy-source-range",
            "bytes=8388608-16777215".parse().unwrap(),
        );
        headers.insert("x-amz-copy-source-if-match", "\"abc\"".parse().unwrap());
        // Object-level headers belong on CreateMultipartUpload, not on a part.
        headers.insert("x-amz-metadata-directive", "REPLACE".parse().unwrap());
        headers.insert("x-amz-meta-team", "platform".parse().unwrap());

        let action = gw
            .resolve_request(
                Method::PUT,
                "/dst-bucket/big file.parquet",
                Some("partNumber=2&uploadId=up%2Fload-1"),
                &headers,
                None,
            )
            .await;
        let (status, body) = response_text(action);
        assert_eq!(status, 200);
        assert_eq!(body, COPY_PART_RESULT, "CopyPartResult passes through");

        let sent = sent.lock().unwrap().clone().expect("backend was called");
        assert_eq!(sent.method, Method::PUT);
        assert!(sent.body.is_empty(), "a part copy has no request body");
        let url = url::Url::parse(&sent.url).unwrap();
        assert_eq!(url.path(), "/backend-bucket/big%20file.parquet");
        let query: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            query,
            vec![
                ("partNumber".to_string(), "2".to_string()),
                ("uploadId".to_string(), "up/load-1".to_string()),
            ]
        );

        let h = &sent.headers;
        assert_eq!(
            h.get("x-amz-copy-source").unwrap(),
            "/backend-bucket/big%20file.parquet"
        );
        assert_eq!(
            h.get("x-amz-copy-source-range").unwrap(),
            "bytes=8388608-16777215"
        );
        assert_eq!(h.get("x-amz-copy-source-if-match").unwrap(), "\"abc\"");
        assert!(h.get("x-amz-metadata-directive").is_none());
        assert!(h.get("x-amz-meta-team").is_none());
        assert_eq!(
            h.get("x-amz-content-sha256").unwrap(),
            hash_payload(&[]).as_str()
        );
        let auth = h.get("authorization").unwrap().to_str().unwrap();
        assert!(
            auth.starts_with("AWS4-HMAC-SHA256 Credential=")
                && auth.contains("x-amz-copy-source")
                && auth.contains("x-amz-copy-source-range")
                && auth.contains("x-amz-copy-source-if-match"),
            "part-copy headers must be signed: {auth}"
        );
    });
}

/// Without `x-amz-copy-source-range` the whole source is copied into the
/// part, and no range header is invented.
#[test]
fn upload_part_copy_without_range_copies_the_whole_source() {
    run(async {
        let backend = CapturePartCopyBackend::new(COPY_PART_RESULT);
        let sent = backend.sent.clone();
        let gw = ProxyGateway::new(backend, MockRegistry, MockCreds, None);

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-copy-source",
            "/src-bucket/obj.bin?versionId=v3".parse().unwrap(),
        );
        let action = gw
            .resolve_request(
                Method::PUT,
                "/dst-bucket/obj.bin",
                Some("uploadId=u1&partNumber=1"),
                &headers,
                None,
            )
            .await;
        assert_eq!(response_text(action).0, 200);

        let sent = sent.lock().unwrap().clone().expect("backend was called");
        assert!(sent.headers.get("x-amz-copy-source-range").is_none());
        assert_eq!(
            sent.headers.get("x-amz-copy-source").unwrap(),
            "/backend-bucket/obj.bin?versionId=v3"
        );
        assert!(
            sent.url.ends_with("?partNumber=1&uploadId=u1"),
            "{}",
            sent.url
        );
    });
}

/// S3 can answer a copy with `200 OK` and an `<Error>` body. The proxy keeps
/// that response intact so the client's SDK sees the error (botocore and the
/// other SDKs check for it on UploadPartCopy, as on CopyObject).
#[test]
fn upload_part_copy_passes_an_error_embedded_in_200_through() {
    run(async {
        const EMBEDDED: &str =
            "<Error><Code>InternalError</Code><Message>try again</Message></Error>";
        let gw = ProxyGateway::new(
            CapturePartCopyBackend::new(EMBEDDED),
            MockRegistry,
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-amz-copy-source", "/src-bucket/obj.bin".parse().unwrap());
        let action = gw
            .resolve_request(
                Method::PUT,
                "/dst-bucket/obj.bin",
                Some("partNumber=1&uploadId=u1"),
                &headers,
                None,
            )
            .await;
        assert_eq!(response_text(action), (200, EMBEDDED.to_string()));
    });
}

/// A part copy is authorized like `CopyObject`: the destination as a part
/// write (`UploadPart`) and the source as a read, each on its own key.
#[test]
fn upload_part_copy_authorizes_destination_part_write_and_source_read() {
    run(async {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let gw = ProxyGateway::new(
            CapturePartCopyBackend::new(COPY_PART_RESULT),
            RecordingRegistry {
                seen: seen.clone(),
                versions: Arc::new(std::sync::Mutex::new(Vec::new())),
                deny: None,
                deny_versioned_reads: false,
            },
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-copy-source",
            "/src-bucket/secret/obj.bin".parse().unwrap(),
        );
        let action = gw
            .resolve_request(
                Method::PUT,
                "/dst-bucket/public/obj.bin",
                Some("partNumber=1&uploadId=u1"),
                &headers,
                None,
            )
            .await;
        assert_eq!(response_text(action).0, 200);
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![
                (
                    "dst-bucket".to_string(),
                    Action::UploadPart,
                    "public/obj.bin".to_string()
                ),
                (
                    "src-bucket".to_string(),
                    Action::GetObject,
                    "secret/obj.bin".to_string()
                ),
            ]
        );
    });
}

/// Holding the multipart upload is not enough: a caller who may not read the
/// source cannot copy it into a part. Denied before the backend is contacted.
#[test]
fn upload_part_copy_denied_when_the_caller_cannot_read_the_source() {
    run(async {
        let backend = CapturePartCopyBackend::new(COPY_PART_RESULT);
        let sent = backend.sent.clone();
        let gw = ProxyGateway::new(
            backend,
            RecordingRegistry {
                seen: Arc::new(std::sync::Mutex::new(Vec::new())),
                versions: Arc::new(std::sync::Mutex::new(Vec::new())),
                deny: Some(Action::GetObject),
                deny_versioned_reads: false,
            },
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-amz-copy-source", "/src-bucket/obj.bin".parse().unwrap());
        let action = gw
            .resolve_request(
                Method::PUT,
                "/dst-bucket/obj.bin",
                Some("partNumber=1&uploadId=u1"),
                &headers,
                None,
            )
            .await;
        assert_eq!(response_text(action).0, 403);
        assert!(
            sent.lock().unwrap().is_none(),
            "an unauthorized source read must never reach the backend"
        );
    });
}

/// A versioned part-copy source is authorized as a versioned read, so a
/// policy that denies `GetObjectVersion` blocks it.
#[test]
fn upload_part_copy_versioned_source_is_authorized_as_a_versioned_read() {
    run(async {
        let backend = CapturePartCopyBackend::new(COPY_PART_RESULT);
        let sent = backend.sent.clone();
        let gw = ProxyGateway::new(
            backend,
            RecordingRegistry {
                seen: Arc::new(std::sync::Mutex::new(Vec::new())),
                versions: Arc::new(std::sync::Mutex::new(Vec::new())),
                deny: None,
                deny_versioned_reads: true,
            },
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-copy-source",
            "/src-bucket/obj.bin?versionId=old".parse().unwrap(),
        );
        let action = gw
            .resolve_request(
                Method::PUT,
                "/dst-bucket/obj.bin",
                Some("partNumber=1&uploadId=u1"),
                &headers,
                None,
            )
            .await;
        assert_eq!(response_text(action).0, 403);
        assert!(sent.lock().unwrap().is_none());
    });
}

/// A caller without `UploadPart` on the destination is denied before the
/// source is resolved.
#[test]
fn upload_part_copy_denied_without_upload_part_on_the_destination() {
    run(async {
        let backend = CapturePartCopyBackend::new(COPY_PART_RESULT);
        let sent = backend.sent.clone();
        let gw = ProxyGateway::new(
            backend,
            RecordingRegistry {
                seen: Arc::new(std::sync::Mutex::new(Vec::new())),
                versions: Arc::new(std::sync::Mutex::new(Vec::new())),
                deny: Some(Action::UploadPart),
                deny_versioned_reads: false,
            },
            MockCreds,
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-amz-copy-source", "/src-bucket/obj.bin".parse().unwrap());
        let action = gw
            .resolve_request(
                Method::PUT,
                "/dst-bucket/obj.bin",
                Some("partNumber=1&uploadId=u1"),
                &headers,
                None,
            )
            .await;
        assert_eq!(response_text(action).0, 403);
        assert!(sent.lock().unwrap().is_none());
    });
}

/// A part copy across backends cannot be a native S3 copy, so it stays `501`
/// like `CopyObject`, and the backend is never contacted.
#[test]
fn cross_store_upload_part_copy_is_rejected_501() {
    run(async {
        let backend = CapturePartCopyBackend::new(COPY_PART_RESULT);
        let sent = backend.sent.clone();
        let gw = ProxyGateway::new(backend, MockRegistry, MockCreds, None);
        let mut headers = HeaderMap::new();
        headers.insert("x-amz-copy-source", "/azure-src/obj.bin".parse().unwrap());
        let action = gw
            .resolve_request(
                Method::PUT,
                "/dst-bucket/obj.bin",
                Some("partNumber=1&uploadId=u1"),
                &headers,
                None,
            )
            .await;
        assert_eq!(response_text(action).0, 501);
        assert!(sent.lock().unwrap().is_none());
    });
}

#[test]
fn part_copy_forwards_only_part_level_headers() {
    for name in [
        "x-amz-copy-source-range",
        "x-amz-copy-source-if-match",
        "x-amz-copy-source-if-none-match",
        "x-amz-copy-source-if-modified-since",
        "x-amz-copy-source-if-unmodified-since",
        "x-amz-server-side-encryption-customer-algorithm",
        "x-amz-server-side-encryption-customer-key",
        "x-amz-server-side-encryption-customer-key-md5",
    ] {
        assert!(
            is_part_copy_forward_header(name),
            "{name} must be forwarded"
        );
    }
    for name in [
        "x-amz-metadata-directive",
        "x-amz-meta-team",
        "x-amz-tagging",
        "content-type",
        "authorization",
        "x-amz-copy-source",
        "x-amz-server-side-encryption",
        "x-amz-storage-class",
    ] {
        assert!(
            !is_part_copy_forward_header(name),
            "{name} must not be forwarded"
        );
    }
    // The range is part-copy only; CopyObject does not take one.
    assert!(!is_copy_forward_header("x-amz-copy-source-range"));
}
