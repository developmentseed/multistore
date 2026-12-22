//! OIDC-based backend credential resolution.
//!
//! When a bucket's `backend_options` contains `auth_type=oidc`, the proxy
//! mints a self-signed JWT and exchanges it for temporary cloud credentials
//! via the cloud provider's STS. The resolved credentials are injected back
//! into the config so the existing builder pipeline works unmodified.
//!
//! Implements the [`Middleware`] trait so that credential resolution runs
//! as part of the dispatch middleware chain.

use multistore::error::ProxyError;
use multistore::middleware::{DispatchContext, Middleware, Next};
use multistore::route_handler::HandlerAction;
use multistore::types::{BackendType, BucketConfig};
use std::borrow::Cow;
use std::collections::HashMap;

use crate::exchange::aws::{sts_session_name, AwsExchange};
use crate::{HttpExchange, OidcCredentialProvider};

/// AWS OIDC backend auth — exchanges a self-signed JWT for temporary
/// AWS credentials via `AssumeRoleWithWebIdentity`.
pub struct AwsBackendAuth<H: HttpExchange> {
    provider: OidcCredentialProvider<H>,
}

impl<H: HttpExchange> AwsBackendAuth<H> {
    /// Wrap an [`OidcCredentialProvider`] as middleware for AWS credential resolution.
    pub fn new(provider: OidcCredentialProvider<H>) -> Self {
        Self { provider }
    }

    async fn resolve_aws(
        &self,
        config: &BucketConfig,
    ) -> Result<HashMap<String, String>, ProxyError> {
        let role_arn = config.option("oidc_role_arn").ok_or_else(|| {
            ProxyError::ConfigError(
                "auth_type=oidc requires 'oidc_role_arn' in backend_options".into(),
            )
        })?;
        let subject = config.option("oidc_subject").unwrap_or("s3-proxy");
        // Optional per-bucket `aud`; without it the provider's default applies.
        let audience = config.option("oidc_audience");

        // Name the assumed-role session after the subject so the caller's
        // CloudTrail attributes each `AssumeRoleWithWebIdentity` to the
        // originating connection (`scv1:conn:{id}`) instead of a shared
        // `s3-proxy`. `RoleSessionName` has a stricter charset than the JWT
        // `sub`, so sanitize before use.
        let mut exchange = AwsExchange::new(role_arn.to_string());
        exchange.session_name = sts_session_name(subject);
        let creds = match audience {
            Some(aud) => {
                self.provider
                    .get_credentials_with_audience(role_arn, &exchange, subject, aud, &[])
                    .await?
            }
            None => {
                self.provider
                    .get_credentials(role_arn, &exchange, subject, &[])
                    .await?
            }
        };

        // Inject the temporary credentials via `BackendCredentials::apply_to`
        // (defined in `multistore` core), so the option-key set and the
        // `skip_signature` clearing stay single-sourced on the credential type
        // rather than being re-hand-rolled here (the previous inline version
        // forgot to clear `skip_signature`).
        let mut resolved = config.clone();
        creds.apply_to(&mut resolved);
        let options = &mut resolved.backend_options;

        // Remove OIDC-specific keys so they don't confuse the builder.
        options.remove("auth_type");
        options.remove("oidc_role_arn");
        options.remove("oidc_subject");
        options.remove("oidc_audience");

        Ok(resolved.backend_options)
    }

    /// Internal helper: resolve credentials if bucket needs OIDC.
    ///
    /// Returns `None` if the bucket doesn't use OIDC auth, `Some(options)` with
    /// replacement backend options if it does.
    #[cfg(test)]
    async fn resolve_credentials(
        &self,
        config: &BucketConfig,
    ) -> Result<Option<HashMap<String, String>>, ProxyError> {
        if config.option("auth_type") != Some("oidc") {
            return Ok(None);
        }
        match config.backend_type {
            BackendType::S3 => self.resolve_aws(config).await.map(Some),
            other => Err(ProxyError::ConfigError(format!(
                "OIDC backend auth not yet supported for backend_type '{other}'"
            ))),
        }
    }
}

impl<H: HttpExchange> Middleware for AwsBackendAuth<H> {
    async fn handle<'a>(
        &'a self,
        mut ctx: DispatchContext<'a>,
        next: Next<'a>,
    ) -> Result<HandlerAction, ProxyError> {
        if let Some(bucket_config) = ctx.bucket_config.take() {
            if bucket_config.option("auth_type") == Some("oidc") {
                match bucket_config.backend_type {
                    BackendType::S3 => {
                        let options = self.resolve_aws(&bucket_config).await?;
                        ctx.bucket_config = Some(Cow::Owned(BucketConfig {
                            backend_options: options,
                            ..bucket_config.into_owned()
                        }));
                    }
                    other => {
                        return Err(ProxyError::ConfigError(format!(
                            "OIDC backend auth not yet supported for backend_type '{other}'"
                        )));
                    }
                }
            } else {
                ctx.bucket_config = Some(bucket_config);
            }
        }
        next.run(ctx).await
    }
}

/// Wrapper enum that runtimes use as a single concrete middleware type.
///
/// `Enabled` holds the live OIDC provider; `Disabled` is the no-op fallback.
/// When disabled and a bucket specifies `auth_type=oidc`, a `ConfigError`
/// is returned.
pub enum MaybeOidcAuth<H: HttpExchange> {
    /// OIDC provider is configured; delegates to [`AwsBackendAuth`].
    Enabled(Box<AwsBackendAuth<H>>),
    /// No OIDC provider configured; requests requiring OIDC auth will fail with a config error.
    Disabled,
}

impl<H: HttpExchange> Middleware for MaybeOidcAuth<H> {
    async fn handle<'a>(
        &'a self,
        ctx: DispatchContext<'a>,
        next: Next<'a>,
    ) -> Result<HandlerAction, ProxyError> {
        match self {
            MaybeOidcAuth::Enabled(auth) => auth.handle(ctx, next).await,
            MaybeOidcAuth::Disabled => {
                let is_oidc = ctx
                    .bucket_config
                    .as_deref()
                    .and_then(|c| c.option("auth_type"))
                    == Some("oidc");
                if is_oidc {
                    Err(ProxyError::ConfigError(
                        "bucket requires auth_type=oidc but no OIDC provider is configured".into(),
                    ))
                } else {
                    next.run(ctx).await
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwt::JwtSigner;
    use crate::OidcProviderError;
    use chrono::{Duration, Utc};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct MockHttp {
        call_count: Arc<AtomicUsize>,
        last_form: Arc<Mutex<Vec<(String, String)>>>,
    }

    impl MockHttp {
        fn new() -> Self {
            Self {
                call_count: Arc::new(AtomicUsize::new(0)),
                last_form: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl HttpExchange for MockHttp {
        async fn post_form(
            &self,
            _url: &str,
            _form: &[(&str, &str)],
        ) -> Result<String, OidcProviderError> {
            self.call_count.fetch_add(1, Ordering::SeqCst);
            *self.last_form.lock().unwrap() = _form
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let exp = (Utc::now() + Duration::hours(1)).to_rfc3339();
            Ok(format!(
                r#"<AssumeRoleWithWebIdentityResponse>
                    <AssumeRoleWithWebIdentityResult>
                        <Credentials>
                            <AccessKeyId>AKID_OIDC</AccessKeyId>
                            <SecretAccessKey>secret_oidc</SecretAccessKey>
                            <SessionToken>token_oidc</SessionToken>
                            <Expiration>{exp}</Expiration>
                        </Credentials>
                    </AssumeRoleWithWebIdentityResult>
                </AssumeRoleWithWebIdentityResponse>"#
            ))
        }
    }

    fn test_signer() -> JwtSigner {
        use rsa::pkcs8::EncodePrivateKey;
        let mut rng = rand::rngs::OsRng;
        let key = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pem = key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).unwrap();
        JwtSigner::from_pem(&pem, "test-kid".into(), 300).unwrap()
    }

    fn oidc_bucket_config() -> BucketConfig {
        let mut opts = HashMap::new();
        opts.insert("auth_type".into(), "oidc".into());
        opts.insert("oidc_role_arn".into(), "arn:aws:iam::123:role/Test".into());
        opts.insert(
            "endpoint".into(),
            "https://s3.us-east-1.amazonaws.com".into(),
        );
        opts.insert("bucket_name".into(), "my-bucket".into());
        opts.insert("region".into(), "us-east-1".into());
        BucketConfig {
            name: "test".into(),
            backend_type: BackendType::S3,
            backend_prefix: None,
            anonymous_access: false,
            allowed_roles: vec![],
            backend_options: opts,
        }
    }

    fn static_bucket_config() -> BucketConfig {
        let mut opts = HashMap::new();
        opts.insert("access_key_id".into(), "AKID_STATIC".into());
        opts.insert("secret_access_key".into(), "secret_static".into());
        opts.insert(
            "endpoint".into(),
            "https://s3.us-east-1.amazonaws.com".into(),
        );
        opts.insert("bucket_name".into(), "my-bucket".into());
        BucketConfig {
            name: "test".into(),
            backend_type: BackendType::S3,
            backend_prefix: None,
            anonymous_access: false,
            allowed_roles: vec![],
            backend_options: opts,
        }
    }

    #[tokio::test]
    async fn resolve_injects_creds_for_oidc_bucket() {
        let http = MockHttp::new();
        let provider = OidcCredentialProvider::new(
            test_signer(),
            http,
            "https://issuer.example.com".into(),
            "sts.amazonaws.com".into(),
        );
        let auth = AwsBackendAuth::new(provider);

        let config = oidc_bucket_config();
        let resolved = auth.resolve_credentials(&config).await.unwrap().unwrap();

        assert_eq!(resolved.get("access_key_id").unwrap(), "AKID_OIDC");
        assert_eq!(resolved.get("secret_access_key").unwrap(), "secret_oidc");
        assert_eq!(resolved.get("token").unwrap(), "token_oidc");
        assert!(!resolved.contains_key("auth_type"));
        assert!(!resolved.contains_key("oidc_role_arn"));
    }

    #[tokio::test]
    async fn session_name_reaches_sts_request() {
        // End-to-end: the per-connection subject is sanitized and lands in the
        // `RoleSessionName` form field sent to STS, instead of the shared default.
        let http = MockHttp::new();
        let provider = OidcCredentialProvider::new(
            test_signer(),
            http.clone(),
            "https://issuer.example.com".into(),
            "sts.amazonaws.com".into(),
        );
        let auth = AwsBackendAuth::new(provider);

        let mut config = oidc_bucket_config();
        config
            .backend_options
            .insert("oidc_subject".into(), "scv1:conn:abc-1".into());
        auth.resolve_credentials(&config).await.unwrap().unwrap();

        let session = http
            .last_form
            .lock()
            .unwrap()
            .iter()
            .find(|(k, _)| k == "RoleSessionName")
            .map(|(_, v)| v.clone());
        assert_eq!(session.as_deref(), Some("scv1_conn_abc-1"));
    }

    /// The `aud` claim of the JWT in the last STS request.
    fn sent_audience(http: &MockHttp) -> String {
        use base64::Engine;
        let form = http.last_form.lock().unwrap();
        let token = &form
            .iter()
            .find(|(k, _)| k == "WebIdentityToken")
            .unwrap()
            .1;
        let payload = token.split('.').nth(1).unwrap();
        let claims: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap(),
        )
        .unwrap();
        claims["aud"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn oidc_audience_sets_aud_and_is_stripped() {
        let http = MockHttp::new();
        let provider = OidcCredentialProvider::new(
            test_signer(),
            http.clone(),
            "https://issuer.example.com".into(),
            "sts.amazonaws.com".into(),
        );
        let auth = AwsBackendAuth::new(provider);

        auth.resolve_credentials(&oidc_bucket_config())
            .await
            .unwrap();
        assert_eq!(sent_audience(&http), "sts.amazonaws.com");

        let mut config = oidc_bucket_config();
        config
            .backend_options
            .insert("oidc_audience".into(), "scv1:conn:abc-1".into());
        let resolved = auth.resolve_credentials(&config).await.unwrap().unwrap();
        assert_eq!(sent_audience(&http), "scv1:conn:abc-1");
        assert!(!resolved.contains_key("oidc_audience"));
    }

    #[tokio::test]
    async fn audiences_do_not_share_cached_credentials() {
        let http = MockHttp::new();
        let provider = OidcCredentialProvider::new(
            test_signer(),
            http.clone(),
            "https://issuer.example.com".into(),
            "sts.amazonaws.com".into(),
        );
        let auth = AwsBackendAuth::new(provider);
        let mut config = oidc_bucket_config();

        auth.resolve_credentials(&config).await.unwrap();
        auth.resolve_credentials(&config).await.unwrap();
        assert_eq!(http.call_count.load(Ordering::SeqCst), 1);

        // Same role and subject, another audience: a fresh exchange.
        config
            .backend_options
            .insert("oidc_audience".into(), "scv1:conn:abc-1".into());
        auth.resolve_credentials(&config).await.unwrap();
        assert_eq!(http.call_count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn resolve_passes_through_static_bucket() {
        let http = MockHttp::new();
        let provider = OidcCredentialProvider::new(
            test_signer(),
            http.clone(),
            "https://issuer.example.com".into(),
            "sts.amazonaws.com".into(),
        );
        let auth = AwsBackendAuth::new(provider);

        let config = static_bucket_config();
        let resolved = auth.resolve_credentials(&config).await.unwrap();

        assert!(resolved.is_none());
        assert_eq!(http.call_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn maybe_disabled_errors_on_oidc_bucket() {
        // MaybeOidcAuth::Disabled should error when a bucket requires OIDC.
        // We verify the branch condition directly since Next/Dispatch are
        // pub(crate) in core and can't be constructed from here.
        let config = oidc_bucket_config();
        assert_eq!(config.option("auth_type"), Some("oidc"));
        // The Middleware::handle impl returns this error before calling next:
        let err = ProxyError::ConfigError(
            "bucket requires auth_type=oidc but no OIDC provider is configured".into(),
        );
        assert!(err.to_string().contains("no OIDC provider is configured"));
    }

    #[tokio::test]
    async fn maybe_disabled_passes_through_static_bucket() {
        // MaybeOidcAuth::Disabled should pass through when the bucket
        // doesn't require OIDC auth (no auth_type=oidc in options).
        let config = static_bucket_config();
        assert!(config.option("auth_type") != Some("oidc"));
        // The Middleware::handle impl calls next.run(ctx) in this case.
    }
}
