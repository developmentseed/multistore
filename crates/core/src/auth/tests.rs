use super::*;
use crate::auth::TemporaryCredentialResolver;
use crate::error::ProxyError;
use crate::types::{AccessScope, Action, RoleConfig, StoredCredential, TemporaryCredentials};
use http::HeaderMap;
use sha2::{Digest, Sha256};

// ── Mock config provider ──────────────────────────────────────────

#[derive(Clone)]
struct MockConfig {
    credentials: Vec<StoredCredential>,
}

impl MockConfig {
    fn with_credential(secret: &str) -> Self {
        Self {
            credentials: vec![StoredCredential {
                access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
                secret_access_key: secret.into(),
                principal_name: "test-user".into(),
                allowed_scopes: vec![AccessScope {
                    bucket: "test-bucket".into(),
                    prefixes: vec![],
                    actions: vec![Action::GetObject],
                }],
                created_at: chrono::Utc::now(),
                expires_at: None,
                enabled: true,
            }],
        }
    }

    fn empty() -> Self {
        Self {
            credentials: vec![],
        }
    }
}

impl crate::registry::CredentialRegistry for MockConfig {
    async fn get_credential(
        &self,
        access_key_id: &str,
    ) -> Result<Option<StoredCredential>, ProxyError> {
        Ok(self
            .credentials
            .iter()
            .find(|c| c.access_key_id == access_key_id)
            .cloned())
    }
    async fn get_role(&self, _: &str) -> Result<Option<RoleConfig>, ProxyError> {
        Ok(None)
    }
}

// ── Test signing helper ───────────────────────────────────────────

/// SigV4 signature (hex) over `canonical_request` for the `s3` service.
fn derive_signature(
    canonical_request: &str,
    secret_access_key: &str,
    date_stamp: &str,
    amz_date: &str,
    region: &str,
) -> String {
    let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let credential_scope = format!("{}/{}/s3/aws4_request", date_stamp, region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date, credential_scope, canonical_request_hash
    );

    let k_date = sigv4::hmac_sha256(
        format!("AWS4{}", secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    )
    .unwrap();
    let k_region = sigv4::hmac_sha256(&k_date, region.as_bytes()).unwrap();
    let k_service = sigv4::hmac_sha256(&k_region, b"s3").unwrap();
    let signing_key = sigv4::hmac_sha256(&k_service, b"aws4_request").unwrap();
    let signature =
        hex::encode(sigv4::hmac_sha256(&signing_key, string_to_sign.as_bytes()).unwrap());
    signature
}

/// Build a valid SigV4 Authorization header value for testing.
#[allow(clippy::too_many_arguments)] // test helper mirrors the SigV4 parameter list
fn sign_request(
    method: &http::Method,
    uri_path: &str,
    query_string: &str,
    headers: &HeaderMap,
    access_key_id: &str,
    secret_access_key: &str,
    date_stamp: &str,
    amz_date: &str,
    region: &str,
    signed_header_names: &[&str],
    payload_hash: &str,
) -> String {
    let canonical_headers: String = signed_header_names
        .iter()
        .map(|name| {
            let value = headers
                .get(*name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .trim();
            format!("{}:{}\n", name, value)
        })
        .collect();

    let signed_headers_str = signed_header_names.join(";");

    // AWS SDKs sort query parameters when constructing the canonical request
    let canonical_query = sigv4::canonicalize_query_string(query_string);

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method, uri_path, canonical_query, canonical_headers, signed_headers_str, payload_hash
    );

    let signature = derive_signature(
        &canonical_request,
        secret_access_key,
        date_stamp,
        amz_date,
        region,
    );

    format!(
        "AWS4-HMAC-SHA256 Credential={}/{}/{}/s3/aws4_request, SignedHeaders={}, Signature={}",
        access_key_id, date_stamp, region, signed_headers_str, signature
    )
}

/// Build headers with a valid SigV4 GET signature over `signing_path`.
fn signed_get_headers(
    signing_path: &str,
    access_key_id: &str,
    secret_access_key: &str,
) -> HeaderMap {
    let (date_stamp, amz_date) = now_stamps();
    let region = "us-east-1";
    let payload_hash = "UNSIGNED-PAYLOAD";

    let mut headers = HeaderMap::new();
    headers.insert("host", "s3.example.com".parse().unwrap());
    headers.insert("x-amz-date", amz_date.parse().unwrap());
    headers.insert("x-amz-content-sha256", payload_hash.parse().unwrap());

    let auth = sign_request(
        &http::Method::GET,
        signing_path,
        "",
        &headers,
        access_key_id,
        secret_access_key,
        &date_stamp,
        &amz_date,
        region,
        &["host", "x-amz-content-sha256", "x-amz-date"],
        payload_hash,
    );
    headers.insert("authorization", auth.parse().unwrap());
    headers
}

/// Build headers and auth for a simple GET request.
fn make_signed_headers(access_key_id: &str, secret_access_key: &str) -> HeaderMap {
    signed_get_headers("/test-bucket/key.txt", access_key_id, secret_access_key)
}

// ── Tests ─────────────────────────────────────────────────────────

fn run<F: std::future::Future>(f: F) -> F::Output {
    futures::executor::block_on(f)
}

#[test]
fn no_auth_header_returns_anonymous() {
    run(async {
        let headers = HeaderMap::new();
        let config = MockConfig::empty();

        let identity = resolve_identity(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "",
            &headers,
            &config,
            None,
        )
        .await
        .unwrap();

        assert!(matches!(
            identity,
            crate::types::ResolvedIdentity::Anonymous
        ));
    });
}

#[test]
fn valid_signature_resolves_identity() {
    run(async {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let config = MockConfig::with_credential(secret);
        let headers = make_signed_headers("AKIAIOSFODNN7EXAMPLE", secret);

        let identity = resolve_identity(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "",
            &headers,
            &config,
            None,
        )
        .await
        .unwrap();

        assert!(matches!(
            identity,
            crate::types::ResolvedIdentity::Authenticated(_)
        ));
    });
}

#[test]
fn valid_signature_with_unsorted_query_params() {
    run(async {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let config = MockConfig::with_credential(secret);

        let (date_stamp, amz_date) = now_stamps();
        let payload_hash = "UNSIGNED-PAYLOAD";

        let mut headers = HeaderMap::new();
        headers.insert("host", "s3.example.com".parse().unwrap());
        headers.insert("x-amz-date", amz_date.parse().unwrap());
        headers.insert("x-amz-content-sha256", payload_hash.parse().unwrap());

        // Sign with sorted query (as AWS SDKs do internally)
        let auth = sign_request(
            &http::Method::GET,
            "/test-bucket",
            "list-type=2&prefix=&delimiter=%2F&encoding-type=url",
            &headers,
            "AKIAIOSFODNN7EXAMPLE",
            secret,
            &date_stamp,
            &amz_date,
            "us-east-1",
            &["host", "x-amz-content-sha256", "x-amz-date"],
            payload_hash,
        );
        headers.insert("authorization", auth.parse().unwrap());

        // Pass UNSORTED query string (as it arrives from the raw URL)
        let identity = resolve_identity(
            &http::Method::GET,
            "/test-bucket",
            "list-type=2&prefix=&delimiter=%2F&encoding-type=url",
            &headers,
            &config,
            None,
        )
        .await
        .unwrap();

        assert!(matches!(
            identity,
            crate::types::ResolvedIdentity::Authenticated(_)
        ));
    });
}

#[test]
fn wrong_signature_is_rejected() {
    run(async {
        let real_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let wrong_secret = "WRONGSECRETKEYWRONGSECRETSECRET00000000000";
        let config = MockConfig::with_credential(real_secret);
        // Sign with wrong secret — access_key_id is correct, signature won't match
        let headers = make_signed_headers("AKIAIOSFODNN7EXAMPLE", wrong_secret);

        let err = resolve_identity(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "",
            &headers,
            &config,
            None,
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, ProxyError::SignatureDoesNotMatch),
            "expected SignatureDoesNotMatch, got: {:?}",
            err
        );
    });
}

#[test]
fn garbage_signature_is_rejected() {
    run(async {
        let real_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let config = MockConfig::with_credential(real_secret);

        let mut headers = HeaderMap::new();
        headers.insert("host", "s3.example.com".parse().unwrap());
        let (date_stamp, amz_date) = now_stamps();
        headers.insert("x-amz-date", amz_date.parse().unwrap());
        headers.insert("x-amz-content-sha256", "UNSIGNED-PAYLOAD".parse().unwrap());
        headers.insert(
            "authorization",
            format!(
                "AWS4-HMAC-SHA256 \
                 Credential=AKIAIOSFODNN7EXAMPLE/{date_stamp}/us-east-1/s3/aws4_request, \
                 SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={}",
                "0".repeat(64)
            )
            .parse()
            .unwrap(),
        );

        let err = resolve_identity(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "",
            &headers,
            &config,
            None,
        )
        .await
        .unwrap_err();

        assert!(matches!(err, ProxyError::SignatureDoesNotMatch));
    });
}

#[test]
fn unknown_access_key_is_rejected() {
    run(async {
        let config = MockConfig::empty();
        let headers = make_signed_headers("AKIAUNKNOWN000000000", "some-secret");

        let err = resolve_identity(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "",
            &headers,
            &config,
            None,
        )
        .await
        .unwrap_err();

        assert!(matches!(err, ProxyError::AccessDenied));
    });
}

#[test]
fn encoded_signing_path_verifies() {
    run(async {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let config = MockConfig::with_credential(secret);
        // The client signs the percent-encoded path (a space → `%20`); verifying
        // against that same encoded path succeeds.
        let headers = signed_get_headers("/test-bucket/foo%20bar", "AKIAIOSFODNN7EXAMPLE", secret);

        let identity = resolve_identity(
            &http::Method::GET,
            "/test-bucket/foo%20bar",
            "",
            &headers,
            &config,
            None,
        )
        .await
        .unwrap();

        assert!(matches!(
            identity,
            crate::types::ResolvedIdentity::Authenticated(_)
        ));
    });
}

#[test]
fn decoded_signing_path_is_rejected() {
    // Regression: the client signs `/test-bucket/foo%20bar`, but verifying
    // against the *decoded* `/test-bucket/foo bar` produces a different canonical
    // URI, so it must fail — the exact shape of the bug that broke uploads of
    // keys containing spaces (a decoded path reached signing).
    run(async {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let config = MockConfig::with_credential(secret);
        let headers = signed_get_headers("/test-bucket/foo%20bar", "AKIAIOSFODNN7EXAMPLE", secret);

        let err = resolve_identity(
            &http::Method::GET,
            "/test-bucket/foo bar", // decoded — wrong for signing
            "",
            &headers,
            &config,
            None,
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, ProxyError::SignatureDoesNotMatch),
            "decoded signing path must not verify, got: {:?}",
            err
        );
    });
}

#[test]
fn temporary_credential_wrong_session_token_is_rejected() {
    run(async {
        let config = MockConfig::empty();

        let secret = "TempSecretKey1234567890EXAMPLE000000000000";
        let wrong_token = "NOT_A_VALID_TOKEN";

        // Resolver only accepts "VALID_TOKEN", so "NOT_A_VALID_TOKEN" returns None
        let resolver = MockResolver {
            expected_token: "VALID_TOKEN".into(),
            creds: TemporaryCredentials {
                access_key_id: "ASIATEMP1234EXAMPLE".into(),
                secret_access_key: secret.into(),
                session_token: "VALID_TOKEN".into(),
                expiration: chrono::Utc::now() + chrono::Duration::hours(1),
                allowed_scopes: vec![AccessScope {
                    bucket: "test-bucket".into(),
                    prefixes: vec![],
                    actions: vec![Action::GetObject],
                }],
                assumed_role_id: "role-1".into(),
                source_identity: "test".into(),
            },
        };

        let (date_stamp, amz_date) = now_stamps();
        let payload_hash = "UNSIGNED-PAYLOAD";

        let mut headers = HeaderMap::new();
        headers.insert("host", "s3.example.com".parse().unwrap());
        headers.insert("x-amz-date", amz_date.parse().unwrap());
        headers.insert("x-amz-content-sha256", payload_hash.parse().unwrap());
        headers.insert("x-amz-security-token", wrong_token.parse().unwrap());

        let auth = sign_request(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "",
            &headers,
            "ASIATEMP1234EXAMPLE",
            secret,
            &date_stamp,
            &amz_date,
            "us-east-1",
            &[
                "host",
                "x-amz-content-sha256",
                "x-amz-date",
                "x-amz-security-token",
            ],
            payload_hash,
        );
        headers.insert("authorization", auth.parse().unwrap());

        let err = resolve_identity(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "",
            &headers,
            &config,
            Some(&resolver as &dyn TemporaryCredentialResolver),
        )
        .await
        .unwrap_err();

        assert!(matches!(err, ProxyError::AccessDenied));
    });
}

#[test]
fn temporary_credential_wrong_signature_is_rejected() {
    run(async {
        let real_secret = "TempSecretKey1234567890EXAMPLE000000000000";
        let wrong_secret = "WRONGSECRETKEYWRONGSECRETSECRET00000000000";
        let mock_token = "MOCK_SESSION_TOKEN";

        let resolver = MockResolver {
            expected_token: mock_token.into(),
            creds: TemporaryCredentials {
                access_key_id: "ASIATEMP1234EXAMPLE".into(),
                secret_access_key: real_secret.into(),
                session_token: mock_token.into(),
                expiration: chrono::Utc::now() + chrono::Duration::hours(1),
                allowed_scopes: vec![AccessScope {
                    bucket: "test-bucket".into(),
                    prefixes: vec![],
                    actions: vec![Action::GetObject],
                }],
                assumed_role_id: "role-1".into(),
                source_identity: "test".into(),
            },
        };

        let config = MockConfig::empty();

        let (date_stamp, amz_date) = now_stamps();
        let payload_hash = "UNSIGNED-PAYLOAD";

        let mut headers = HeaderMap::new();
        headers.insert("host", "s3.example.com".parse().unwrap());
        headers.insert("x-amz-date", amz_date.parse().unwrap());
        headers.insert("x-amz-content-sha256", payload_hash.parse().unwrap());
        headers.insert("x-amz-security-token", mock_token.parse().unwrap());

        // Sign with wrong secret — resolver returns valid creds but sig won't match
        let auth = sign_request(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "",
            &headers,
            "ASIATEMP1234EXAMPLE",
            wrong_secret,
            &date_stamp,
            &amz_date,
            "us-east-1",
            &[
                "host",
                "x-amz-content-sha256",
                "x-amz-date",
                "x-amz-security-token",
            ],
            payload_hash,
        );
        headers.insert("authorization", auth.parse().unwrap());

        let err = resolve_identity(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "",
            &headers,
            &config,
            Some(&resolver as &dyn TemporaryCredentialResolver),
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, ProxyError::SignatureDoesNotMatch),
            "expected SignatureDoesNotMatch, got: {:?}",
            err
        );
    });
}

#[test]
fn disabled_credential_is_rejected_before_sig_check() {
    run(async {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let mut config = MockConfig::with_credential(secret);
        config.credentials[0].enabled = false;

        let headers = make_signed_headers("AKIAIOSFODNN7EXAMPLE", secret);

        let err = resolve_identity(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "",
            &headers,
            &config,
            None,
        )
        .await
        .unwrap_err();

        assert!(matches!(err, ProxyError::AccessDenied));
    });
}

// ── SigV4 spec compliance tests ──────────────────────────────────

/// Validate our SigV4 implementation against the official AWS test suite.
/// Test vector: "get-vanilla" from
/// https://docs.aws.amazon.com/general/latest/gr/signature-v4-test-suite.html
#[test]
fn sigv4_test_vector_get_vanilla() {
    let access_key_id = "AKIDEXAMPLE";
    let secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    let date_stamp = "20150830";
    let amz_date = "20150830T123600Z";
    let payload_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    let mut headers = HeaderMap::new();
    headers.insert("host", "example.amazonaws.com".parse().unwrap());
    headers.insert("x-amz-date", amz_date.parse().unwrap());

    let auth = SigV4Auth {
        access_key_id: access_key_id.to_string(),
        date_stamp: date_stamp.to_string(),
        region: "us-east-1".to_string(),
        service: "service".to_string(),
        signed_headers: vec!["host".to_string(), "x-amz-date".to_string()],
        signature: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31".to_string(),
    };

    let result = sigv4::verify_signed(
        &http::Method::GET,
        "/",
        "",
        &headers,
        &auth,
        secret,
        payload_hash,
        amz_date,
    )
    .unwrap();

    assert!(result, "AWS SigV4 test vector 'get-vanilla' must pass");
}

/// Test vector: "get-vanilla-query-order-key" — verifies query parameter sorting.
#[test]
fn sigv4_test_vector_query_order() {
    let secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    let date_stamp = "20150830";
    let amz_date = "20150830T123600Z";
    let payload_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    let mut headers = HeaderMap::new();
    headers.insert("host", "example.amazonaws.com".parse().unwrap());
    headers.insert("x-amz-date", amz_date.parse().unwrap());

    let auth = SigV4Auth {
        access_key_id: "AKIDEXAMPLE".to_string(),
        date_stamp: date_stamp.to_string(),
        region: "us-east-1".to_string(),
        service: "service".to_string(),
        signed_headers: vec!["host".to_string(), "x-amz-date".to_string()],
        signature: "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500".to_string(),
    };

    // Pass UNSORTED query — our canonicalization should sort to Param1=value1&Param2=value2
    let result = sigv4::verify_signed(
        &http::Method::GET,
        "/",
        &sigv4::canonicalize_query_string("Param2=value2&Param1=value1"),
        &headers,
        &auth,
        secret,
        payload_hash,
        amz_date,
    )
    .unwrap();

    assert!(
        result,
        "AWS SigV4 test vector 'get-vanilla-query-order-key' must pass"
    );
}

/// Realistic S3 ListObjectsV2 request with host:port, security token,
/// and unsorted query parameters — mirrors what `aws s3 ls` sends.
#[test]
fn sigv4_list_objects_with_security_token_and_port() {
    let secret = "TempSecretKey1234567890EXAMPLE000000000000";
    let session_token = "FwoGZXIvYXdzEBYaDGFiY2RlZjEyMzQ1Ng";
    let (date_stamp, amz_date) = now_stamps();
    let payload_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    let mut headers = HeaderMap::new();
    headers.insert("host", "localhost:8787".parse().unwrap());
    headers.insert("x-amz-date", amz_date.parse().unwrap());
    headers.insert("x-amz-content-sha256", payload_hash.parse().unwrap());
    headers.insert("x-amz-security-token", session_token.parse().unwrap());

    // Sign with sorted query (as AWS SDKs do)
    let auth = sign_request(
        &http::Method::GET,
        "/private-uploads",
        "list-type=2&prefix=&delimiter=%2F&encoding-type=url",
        &headers,
        "ASIATEMP1234EXAMPLE",
        secret,
        &date_stamp,
        &amz_date,
        "us-east-1",
        &[
            "host",
            "x-amz-content-sha256",
            "x-amz-date",
            "x-amz-security-token",
        ],
        payload_hash,
    );
    headers.insert("authorization", auth.parse().unwrap());

    // Verify with UNSORTED query (as it arrives from the raw URL)
    let sig = parse_sigv4_auth(headers.get("authorization").unwrap().to_str().unwrap()).unwrap();

    let result = verify_sigv4_signature(
        &http::Method::GET,
        "/private-uploads",
        "list-type=2&prefix=&delimiter=%2F&encoding-type=url",
        &headers,
        &sig,
        secret,
        payload_hash,
    )
    .unwrap();

    assert!(
        result,
        "S3 ListObjects with security token and host:port must verify"
    );
}

// ── Mock credential resolver ────────────────────────────────────

/// A mock `TemporaryCredentialResolver` that returns fixed credentials
/// when the token matches a known value, or `None` otherwise.
struct MockResolver {
    /// The token string to match against.
    expected_token: String,
    /// The credentials to return when the token matches.
    creds: TemporaryCredentials,
}

impl TemporaryCredentialResolver for MockResolver {
    fn resolve(&self, token: &str) -> Result<Option<TemporaryCredentials>, ProxyError> {
        if token == self.expected_token {
            Ok(Some(self.creds.clone()))
        } else {
            Ok(None)
        }
    }
}

// ── Temporary credential resolver tests ─────────────────────────

#[test]
fn temporary_credential_round_trip() {
    run(async {
        let secret = "TempSecretKey1234567890EXAMPLE000000000000";
        let mock_token = "MOCK_SESSION_TOKEN";
        let creds = TemporaryCredentials {
            access_key_id: "ASIATEMP1234EXAMPLE".into(),
            secret_access_key: secret.into(),
            session_token: mock_token.into(),
            expiration: chrono::Utc::now() + chrono::Duration::hours(1),
            allowed_scopes: vec![AccessScope {
                bucket: "test-bucket".into(),
                prefixes: vec![],
                actions: vec![Action::GetObject],
            }],
            assumed_role_id: "role-1".into(),
            source_identity: "test".into(),
        };

        let resolver = MockResolver {
            expected_token: mock_token.into(),
            creds,
        };
        let config = MockConfig::empty();

        let (date_stamp, amz_date) = now_stamps();
        let payload_hash = "UNSIGNED-PAYLOAD";

        let mut headers = HeaderMap::new();
        headers.insert("host", "s3.example.com".parse().unwrap());
        headers.insert("x-amz-date", amz_date.parse().unwrap());
        headers.insert("x-amz-content-sha256", payload_hash.parse().unwrap());
        headers.insert("x-amz-security-token", mock_token.parse().unwrap());

        let auth = sign_request(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "",
            &headers,
            "ASIATEMP1234EXAMPLE",
            secret,
            &date_stamp,
            &amz_date,
            "us-east-1",
            &[
                "host",
                "x-amz-content-sha256",
                "x-amz-date",
                "x-amz-security-token",
            ],
            payload_hash,
        );
        headers.insert("authorization", auth.parse().unwrap());

        let identity = resolve_identity(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "",
            &headers,
            &config,
            Some(&resolver as &dyn TemporaryCredentialResolver),
        )
        .await
        .unwrap();

        assert!(matches!(
            identity,
            crate::types::ResolvedIdentity::Authenticated(_)
        ));
    });
}

// ── Presigned URL (query-string auth) tests ─────────────────────

/// Build a valid SigV4 presigned query string for testing.
///
/// Returns the full query (params in an intentionally-unsorted order, with
/// `X-Amz-Signature` appended) so the verify path exercises its own
/// canonicalization/sorting. Param values are AWS-style percent-encoded.
#[allow(clippy::too_many_arguments)]
fn sign_presigned(
    method: &http::Method,
    uri_path: &str,
    host: &str,
    access_key_id: &str,
    secret_access_key: &str,
    date_stamp: &str,
    amz_date: &str,
    region: &str,
    expires: u64,
    session_token: Option<&str>,
) -> String {
    use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
    // AWS leaves the RFC 3986 unreserved set unencoded.
    const ENC: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~');
    let e = |s: &str| utf8_percent_encode(s, ENC).to_string();

    let credential = format!(
        "{}/{}/{}/s3/aws4_request",
        access_key_id, date_stamp, region
    );

    let mut params = vec![
        "X-Amz-Algorithm=AWS4-HMAC-SHA256".to_string(),
        format!("X-Amz-Credential={}", e(&credential)),
        format!("X-Amz-Date={}", amz_date),
        format!("X-Amz-Expires={}", expires),
        format!("X-Amz-SignedHeaders={}", e("host")),
    ];
    if let Some(token) = session_token {
        params.push(format!("X-Amz-Security-Token={}", e(token)));
    }

    // Canonical query = the params (minus signature) sorted lexicographically.
    let canonical_query = sigv4::canonicalize_query_string(&params.join("&"));

    let canonical_headers = format!("host:{}\n", host);
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method, uri_path, canonical_query, canonical_headers, "host", "UNSIGNED-PAYLOAD"
    );
    let signature = derive_signature(
        &canonical_request,
        secret_access_key,
        date_stamp,
        amz_date,
        region,
    );

    // Append the signature to the (unsorted) params — as it arrives off the wire.
    params.push(format!("X-Amz-Signature={}", signature));
    params.join("&")
}

/// Current UTC as (date_stamp, amz_date) so signing-window checks pass.
fn now_stamps() -> (String, String) {
    let now = chrono::Utc::now();
    (
        now.format("%Y%m%d").to_string(),
        now.format("%Y%m%dT%H%M%SZ").to_string(),
    )
}

/// Resolve a long-lived-credential presigned GET with the given signing time
/// and expiry window.
fn resolve_presigned_at(
    date_stamp: &str,
    amz_date: &str,
    expires: u64,
) -> Result<crate::types::ResolvedIdentity, ProxyError> {
    run(async {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let config = MockConfig::with_credential(secret);
        let mut headers = HeaderMap::new();
        headers.insert("host", "s3.example.com".parse().unwrap());
        let query = sign_presigned(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "s3.example.com",
            "AKIAIOSFODNN7EXAMPLE",
            secret,
            date_stamp,
            amz_date,
            "us-east-1",
            expires,
            None,
        );
        resolve_identity(
            &http::Method::GET,
            "/test-bucket/key.txt",
            &query,
            &headers,
            &config,
            None,
        )
        .await
    })
}

#[test]
fn presigned_url_resolves_identity() {
    let (date_stamp, amz_date) = now_stamps();
    let identity = resolve_presigned_at(&date_stamp, &amz_date, 3600).unwrap();
    assert!(matches!(
        identity,
        crate::types::ResolvedIdentity::Authenticated(_)
    ));
}

#[test]
fn presigned_expired_is_rejected() {
    // Signed in the distant past with a 1h window — long expired.
    let err = resolve_presigned_at("20200101", "20200101T000000Z", 3600).unwrap_err();
    assert!(matches!(err, ProxyError::ExpiredCredentials));
}

#[test]
fn presigned_url_with_security_token_resolves_identity() {
    run(async {
        let secret = "TempSecretKey1234567890EXAMPLE000000000000";
        let mock_token = "FwoGZXIvYXdzEBYaDGFiY2RlZjEyMzQ1Ng==";
        let (date_stamp, amz_date) = now_stamps();

        let creds = TemporaryCredentials {
            access_key_id: "ASIATEMP1234EXAMPLE".into(),
            secret_access_key: secret.into(),
            session_token: mock_token.into(),
            expiration: chrono::Utc::now() + chrono::Duration::hours(1),
            allowed_scopes: vec![AccessScope {
                bucket: "test-bucket".into(),
                prefixes: vec![],
                actions: vec![Action::GetObject],
            }],
            assumed_role_id: "role-1".into(),
            source_identity: "test".into(),
        };
        let resolver = MockResolver {
            expected_token: mock_token.into(),
            creds,
        };
        let config = MockConfig::empty();

        let mut headers = HeaderMap::new();
        headers.insert("host", "s3.example.com".parse().unwrap());

        let query = sign_presigned(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "s3.example.com",
            "ASIATEMP1234EXAMPLE",
            secret,
            &date_stamp,
            &amz_date,
            "us-east-1",
            3600,
            Some(mock_token),
        );

        let identity = resolve_identity(
            &http::Method::GET,
            "/test-bucket/key.txt",
            &query,
            &headers,
            &config,
            Some(&resolver as &dyn TemporaryCredentialResolver),
        )
        .await
        .unwrap();

        assert!(matches!(
            identity,
            crate::types::ResolvedIdentity::Authenticated(_)
        ));
    });
}

#[test]
fn presigned_tampered_query_is_rejected() {
    run(async {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let (date_stamp, amz_date) = now_stamps();
        let config = MockConfig::with_credential(secret);

        let mut headers = HeaderMap::new();
        headers.insert("host", "s3.example.com".parse().unwrap());

        let query = sign_presigned(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "s3.example.com",
            "AKIAIOSFODNN7EXAMPLE",
            secret,
            &date_stamp,
            &amz_date,
            "us-east-1",
            3600,
            None,
        );
        // Inject an unsigned query param — changes the canonical query.
        let tampered = format!("{}&evil=1", query);

        let err = resolve_identity(
            &http::Method::GET,
            "/test-bucket/key.txt",
            &tampered,
            &headers,
            &config,
            None,
        )
        .await
        .unwrap_err();

        assert!(matches!(err, ProxyError::SignatureDoesNotMatch));
    });
}

#[test]
fn presigned_access_key_mismatch_is_rejected() {
    run(async {
        let secret = "TempSecretKey1234567890EXAMPLE000000000000";
        let mock_token = "MOCK_SESSION_TOKEN";
        let (date_stamp, amz_date) = now_stamps();

        // Resolver returns creds keyed to a *different* access key than the URL.
        let creds = TemporaryCredentials {
            access_key_id: "ASIATEMP1234EXAMPLE".into(),
            secret_access_key: secret.into(),
            session_token: mock_token.into(),
            expiration: chrono::Utc::now() + chrono::Duration::hours(1),
            allowed_scopes: vec![],
            assumed_role_id: "role-1".into(),
            source_identity: "test".into(),
        };
        let resolver = MockResolver {
            expected_token: mock_token.into(),
            creds,
        };
        let config = MockConfig::empty();

        let mut headers = HeaderMap::new();
        headers.insert("host", "s3.example.com".parse().unwrap());

        let query = sign_presigned(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "s3.example.com",
            "AKIADIFFERENTKEYEXAMPLE",
            secret,
            &date_stamp,
            &amz_date,
            "us-east-1",
            3600,
            Some(mock_token),
        );

        let err = resolve_identity(
            &http::Method::GET,
            "/test-bucket/key.txt",
            &query,
            &headers,
            &config,
            Some(&resolver as &dyn TemporaryCredentialResolver),
        )
        .await
        .unwrap_err();

        assert!(matches!(err, ProxyError::AccessDenied));
    });
}

#[test]
fn query_without_sigv4_params_is_anonymous() {
    run(async {
        let headers = HeaderMap::new();
        let config = MockConfig::empty();

        let identity = resolve_identity(
            &http::Method::GET,
            "/test-bucket",
            "list-type=2&prefix=data%2F",
            &headers,
            &config,
            None,
        )
        .await
        .unwrap();

        assert!(matches!(
            identity,
            crate::types::ResolvedIdentity::Anonymous
        ));
    });
}

#[test]
fn presigned_oversized_expires_is_rejected_without_panic() {
    let (date_stamp, amz_date) = now_stamps();
    // Previously overflowed `chrono::Duration::seconds` and panicked.
    for expires in [604_801, 9_223_372_036_854_775_802, u64::MAX] {
        let err = resolve_presigned_at(&date_stamp, &amz_date, expires).unwrap_err();
        assert!(
            matches!(err, ProxyError::InvalidRequest(_)),
            "{expires}: {err:?}"
        );
    }
}

#[test]
fn presigned_max_expires_is_accepted() {
    let (date_stamp, amz_date) = now_stamps();
    assert!(resolve_presigned_at(&date_stamp, &amz_date, 604_800).is_ok());
}

#[test]
fn presigned_future_dated_is_rejected() {
    let tomorrow = chrono::Utc::now() + chrono::Duration::days(1);
    let err = resolve_presigned_at(
        &tomorrow.format("%Y%m%d").to_string(),
        &tomorrow.format("%Y%m%dT%H%M%SZ").to_string(),
        60,
    )
    .unwrap_err();
    assert!(matches!(err, ProxyError::AccessDenied), "{err:?}");
}

#[test]
fn presigned_slightly_future_dated_is_accepted() {
    // Signer's clock 30s ahead of ours: within S3's 15-minute tolerance.
    let ahead = chrono::Utc::now() + chrono::Duration::seconds(30);
    assert!(resolve_presigned_at(
        &ahead.format("%Y%m%d").to_string(),
        &ahead.format("%Y%m%dT%H%M%SZ").to_string(),
        60,
    )
    .is_ok());
}

#[test]
fn presigned_unsigned_amz_header_is_rejected() {
    run(async {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let (date_stamp, amz_date) = now_stamps();
        let config = MockConfig::with_credential(secret);
        let mut headers = HeaderMap::new();
        headers.insert("host", "s3.example.com".parse().unwrap());
        let query = sign_presigned(
            &http::Method::PUT,
            "/test-bucket/upload.bin",
            "s3.example.com",
            "AKIAIOSFODNN7EXAMPLE",
            secret,
            &date_stamp,
            &amz_date,
            "us-east-1",
            3600,
            None,
        );
        for (name, value) in [
            // Would turn the presigned PUT into a CopyObject.
            ("x-amz-copy-source", "/private-bucket/secret.csv"),
            // Optional in header auth, but a presigned signature doesn't cover it.
            ("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
        ] {
            let mut headers = headers.clone();
            headers.insert(name, value.parse().unwrap());
            let err = resolve_identity(
                &http::Method::PUT,
                "/test-bucket/upload.bin",
                &query,
                &headers,
                &config,
                None,
            )
            .await
            .unwrap_err();
            assert!(matches!(err, ProxyError::AccessDenied), "{name}: {err:?}");
        }
    });
}

#[test]
fn presigned_without_signed_host_is_rejected() {
    let query = "X-Amz-Algorithm=AWS4-HMAC-SHA256\
        &X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20240101%2Fus-east-1%2Fs3%2Faws4_request\
        &X-Amz-Date=20240101T000000Z&X-Amz-Expires=60\
        &X-Amz-SignedHeaders=x-amz-meta-foo&X-Amz-Signature=abc";
    let err = sigv4::parse_sigv4_presigned(query).unwrap_err();
    assert!(matches!(err, ProxyError::InvalidRequest(_)), "{err:?}");
}

#[test]
fn presigned_through_cloudfront_is_accepted() {
    run(async {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let (date_stamp, amz_date) = now_stamps();
        let config = MockConfig::with_credential(secret);
        let mut headers = HeaderMap::new();
        headers.insert("host", "s3.example.com".parse().unwrap());
        let query = sign_presigned(
            &http::Method::GET,
            "/test-bucket/key.txt",
            "s3.example.com",
            "AKIAIOSFODNN7EXAMPLE",
            secret,
            &date_stamp,
            &amz_date,
            "us-east-1",
            3600,
            None,
        );
        // Added by CloudFront (and edge-optimized API Gateway) to origin requests.
        headers.insert("x-amz-cf-id", "abc123==".parse().unwrap());
        let identity = resolve_identity(
            &http::Method::GET,
            "/test-bucket/key.txt",
            &query,
            &headers,
            &config,
            None,
        )
        .await
        .unwrap();
        assert!(matches!(
            identity,
            crate::types::ResolvedIdentity::Authenticated(_)
        ));
    });
}

/// Presign a request, then replay it with the signature material moved from the
/// query string into headers, as anyone holding the URL can: both forms sign
/// the same text. Returns the outcome as presigned, then as replayed.
fn replay_presigned_as_header_auth(
    method: http::Method,
    signed_at: chrono::DateTime<chrono::Utc>,
    expires: u64,
    extra_header: Option<(&'static str, &'static str)>,
) -> [Result<crate::types::ResolvedIdentity, ProxyError>; 2] {
    run(async {
        let access_key_id = "ASIATEMP1234EXAMPLE";
        let secret = "TempSecretKey1234567890EXAMPLE000000000000";
        let token = "FwoGZXIvYXdzEBYaDGFiY2RlZjEyMzQ1Ng==";
        let path = "/test-bucket/key.txt";
        let date_stamp = signed_at.format("%Y%m%d").to_string();
        let amz_date = signed_at.format("%Y%m%dT%H%M%SZ").to_string();
        let resolver = MockResolver {
            expected_token: token.into(),
            creds: TemporaryCredentials {
                access_key_id: access_key_id.into(),
                secret_access_key: secret.into(),
                session_token: token.into(),
                expiration: chrono::Utc::now() + chrono::Duration::hours(1),
                allowed_scopes: vec![],
                assumed_role_id: "role-1".into(),
                source_identity: "test".into(),
            },
        };
        let config = MockConfig::empty();

        let mut headers = HeaderMap::new();
        headers.insert("host", "s3.example.com".parse().unwrap());
        if let Some((name, value)) = extra_header {
            headers.insert(name, value.parse().unwrap());
        }

        let presigned_query = sign_presigned(
            &method,
            path,
            "s3.example.com",
            access_key_id,
            secret,
            &date_stamp,
            &amz_date,
            "us-east-1",
            expires,
            Some(token),
        );
        let as_presigned = resolve_identity(
            &method,
            path,
            &presigned_query,
            &headers,
            &config,
            Some(&resolver),
        )
        .await;

        let (query, signature) = presigned_query.split_once("&X-Amz-Signature=").unwrap();
        headers.insert(
            "authorization",
            format!(
                "AWS4-HMAC-SHA256 \
                 Credential={access_key_id}/{date_stamp}/us-east-1/s3/aws4_request, \
                 SignedHeaders=host, Signature={signature}"
            )
            .parse()
            .unwrap(),
        );
        headers.insert("x-amz-date", amz_date.parse().unwrap());
        headers.insert("x-amz-security-token", token.parse().unwrap());
        let as_header =
            resolve_identity(&method, path, query, &headers, &config, Some(&resolver)).await;

        // Dropping the presigned params gets past the mixed-auth check, but the
        // `x-amz-*` headers header auth needs were not signed by the URL, and
        // an old signing time is refused before that.
        let stripped =
            resolve_identity(&method, path, "", &headers, &config, Some(&resolver)).await;
        assert!(
            matches!(
                stripped,
                Err(ProxyError::AccessDenied | ProxyError::RequestTimeTooSkewed)
            ),
            "{stripped:?}"
        );

        [as_presigned, as_header]
    })
}

#[test]
fn expired_presigned_url_replayed_as_header_auth_is_rejected() {
    let signed_at = chrono::Utc::now() - chrono::Duration::minutes(50);
    let [as_presigned, as_header] =
        replay_presigned_as_header_auth(http::Method::GET, signed_at, 60, None);
    assert!(
        matches!(as_presigned, Err(ProxyError::ExpiredCredentials)),
        "{as_presigned:?}"
    );
    assert!(
        matches!(as_header, Err(ProxyError::InvalidRequest(_))),
        "{as_header:?}"
    );
}

#[test]
fn presigned_put_replayed_as_header_auth_copy_is_rejected() {
    let [as_presigned, as_header] = replay_presigned_as_header_auth(
        http::Method::PUT,
        chrono::Utc::now(),
        3600,
        // Would turn the presigned PUT into a CopyObject.
        Some(("x-amz-copy-source", "/private-bucket/secret.csv")),
    );
    assert!(
        matches!(as_presigned, Err(ProxyError::AccessDenied)),
        "{as_presigned:?}"
    );
    assert!(
        matches!(as_header, Err(ProxyError::InvalidRequest(_))),
        "{as_header:?}"
    );
}

// ── Header-auth policy checks ───────────────────────────────────

/// Resolve a PUT signed at `signed_at` over `signed_headers`, with
/// `extra_header` added after signing.
fn resolve_header_auth(
    signed_at: chrono::DateTime<chrono::Utc>,
    signed_headers: &[&str],
    extra_header: Option<(&'static str, &'static str)>,
) -> Result<crate::types::ResolvedIdentity, ProxyError> {
    let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let path = "/test-bucket/key.txt";
    let amz_date = signed_at.format("%Y%m%dT%H%M%SZ").to_string();
    let mut headers = HeaderMap::new();
    headers.insert("host", "s3.example.com".parse().unwrap());
    headers.insert("x-amz-date", amz_date.parse().unwrap());
    headers.insert("x-amz-content-sha256", "UNSIGNED-PAYLOAD".parse().unwrap());
    let auth = sign_request(
        &http::Method::PUT,
        path,
        "",
        &headers,
        "AKIAIOSFODNN7EXAMPLE",
        secret,
        &amz_date[..8],
        &amz_date,
        "us-east-1",
        signed_headers,
        "UNSIGNED-PAYLOAD",
    );
    headers.insert("authorization", auth.parse().unwrap());
    if let Some((name, value)) = extra_header {
        headers.insert(name, value.parse().unwrap());
    }
    run(resolve_identity(
        &http::Method::PUT,
        path,
        "",
        &headers,
        &MockConfig::with_credential(secret),
        None,
    ))
}

const SIGNED: &[&str] = &["host", "x-amz-content-sha256", "x-amz-date"];

#[test]
fn header_auth_enforces_the_clock_skew() {
    for (minutes, ok) in [(-16, false), (-14, true), (14, true), (16, false)] {
        let signed_at = chrono::Utc::now() + chrono::Duration::minutes(minutes);
        let result = resolve_header_auth(signed_at, SIGNED, None);
        let skewed = matches!(result, Err(ProxyError::RequestTimeTooSkewed));
        assert!(
            result.is_ok() == ok && skewed != ok,
            "{minutes} min: {result:?}"
        );
    }
}

#[test]
fn header_auth_with_an_invalid_date_is_rejected() {
    let result = resolve_header_auth(
        chrono::Utc::now(),
        SIGNED,
        Some(("x-amz-date", "not-a-date")),
    );
    assert!(
        matches!(result, Err(ProxyError::InvalidRequest(_))),
        "{result:?}"
    );
}

#[test]
fn header_auth_with_an_unsigned_amz_header_is_rejected() {
    // Would turn the signed PUT into a CopyObject.
    let copy_source = Some(("x-amz-copy-source", "/private-bucket/secret.csv"));
    let result = resolve_header_auth(chrono::Utc::now(), SIGNED, copy_source);
    assert!(
        matches!(result, Err(ProxyError::AccessDenied)),
        "{result:?}"
    );
}

#[test]
fn header_auth_with_a_second_value_for_a_signed_header_is_rejected() {
    // Its name is in `SignedHeaders`, so only the signature can catch the value.
    let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let path = "/test-bucket/key.txt";
    let (date_stamp, amz_date) = now_stamps();
    let mut headers = HeaderMap::new();
    headers.insert("host", "s3.example.com".parse().unwrap());
    headers.insert("x-amz-acl", "private".parse().unwrap());
    headers.insert("x-amz-content-sha256", "UNSIGNED-PAYLOAD".parse().unwrap());
    headers.insert("x-amz-date", amz_date.parse().unwrap());
    let auth = sign_request(
        &http::Method::PUT,
        path,
        "",
        &headers,
        "AKIAIOSFODNN7EXAMPLE",
        secret,
        &date_stamp,
        &amz_date,
        "us-east-1",
        &["host", "x-amz-acl", "x-amz-content-sha256", "x-amz-date"],
        "UNSIGNED-PAYLOAD",
    );
    headers.insert("authorization", auth.parse().unwrap());
    headers.append("x-amz-acl", "public-read".parse().unwrap());

    let result = run(resolve_identity(
        &http::Method::PUT,
        path,
        "",
        &headers,
        &MockConfig::with_credential(secret),
        None,
    ));
    assert!(
        matches!(result, Err(ProxyError::SignatureDoesNotMatch)),
        "{result:?}"
    );
}

#[test]
fn header_auth_may_leave_the_payload_hash_header_unsigned() {
    // S3 allows it: the signature covers the value as the payload hash.
    let signed = &["host", "x-amz-date"];
    let result = resolve_header_auth(chrono::Utc::now(), signed, None);
    assert!(result.is_ok(), "{result:?}");

    // So changing the value still breaks the signature.
    let changed = Some(("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"));
    let result = resolve_header_auth(chrono::Utc::now(), signed, changed);
    assert!(
        matches!(result, Err(ProxyError::SignatureDoesNotMatch)),
        "{result:?}"
    );
}

#[test]
fn header_auth_through_cloudfront_is_accepted() {
    let result = resolve_header_auth(chrono::Utc::now(), SIGNED, Some(("x-amz-cf-id", "abc")));
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn header_auth_without_signed_host_is_rejected() {
    let result = resolve_header_auth(chrono::Utc::now(), &SIGNED[1..], None);
    assert!(
        matches!(result, Err(ProxyError::InvalidRequest(_))),
        "{result:?}"
    );
}
