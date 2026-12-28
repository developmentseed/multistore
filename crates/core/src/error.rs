//! Error types for the proxy.

use thiserror::Error;

/// Central error type for the proxy, mapping each variant to an S3-compatible HTTP response.
#[derive(Clone, Debug, Error)]
pub enum ProxyError {
    /// The requested virtual bucket does not exist in the registry.
    #[error("bucket not found: {0}")]
    BucketNotFound(String),

    /// The requested object key was not found in the backend store.
    #[error("no such key: {0}")]
    NoSuchKey(String),

    /// The caller's identity lacks permission for the requested operation.
    #[error("access denied")]
    AccessDenied,

    /// The SigV4 signature in the request does not match the expected value.
    #[error("signature mismatch")]
    SignatureDoesNotMatch,

    /// The request is malformed or contains invalid parameters.
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    /// The XML in the request body was not well-formed or did not validate
    /// against the expected schema (e.g. a batch-delete body that is malformed,
    /// empty, or exceeds the 1000-key limit). Maps to S3's `400 MalformedXML`.
    #[error("malformed XML: {0}")]
    MalformedXml(String),

    /// The requested S3 operation is recognized but not supported by the proxy
    /// (e.g. server-side copy via `x-amz-copy-source`). Maps to S3's
    /// `501 NotImplemented`.
    #[error("not implemented: {0}")]
    NotImplemented(String),

    /// The upload body exceeds the proxy's configured maximum size. Returned
    /// as S3's `EntityTooLarge` so clients get an actionable error instead of a
    /// runtime-specific rejection (e.g. Cloudflare's edge `413`).
    #[error("entity too large")]
    EntityTooLarge,

    /// The request body does not hash to its `x-amz-content-sha256` header.
    /// Maps to S3's `400 XAmzContentSHA256Mismatch`.
    #[error("the provided x-amz-content-sha256 header does not match what was computed")]
    ContentSha256Mismatch,

    /// A batch-delete body does not match its `Content-MD5` or
    /// `x-amz-checksum-sha256` header. Maps to S3's `400 BadDigest`.
    #[error("the Content-MD5 or checksum value you specified did not match what we received")]
    BadDigest,

    /// The request contains no authentication credentials.
    #[error("missing authentication")]
    MissingAuth,

    /// The credentials used to sign the request have expired.
    #[error("expired credentials")]
    ExpiredCredentials,

    /// The request was signed too long before or after the proxy's current
    /// time. SDKs recognize S3's `RequestTimeTooSkewed` code as a clock problem.
    #[error("the difference between the request time and the server's time is too large")]
    RequestTimeTooSkewed,

    /// The OIDC token provided for STS role assumption is invalid or untrusted.
    #[error("invalid OIDC token: {0}")]
    InvalidOidcToken(String),

    /// The IAM role specified in an STS request does not exist.
    #[error("role not found: {0}")]
    RoleNotFound(String),

    /// The upstream object store backend returned an error.
    #[error("backend error: {0}")]
    BackendError(String),

    /// The proxy could not obtain credentials from the backend cloud's identity
    /// broker — e.g. AWS STS rejected the proxy's federated identity
    /// (`InvalidIdentityToken`), or the broker was unreachable. Kept distinct
    /// from [`Internal`](Self::Internal) so a federation/trust misconfiguration
    /// surfaces as a diagnosable `502` rather than an opaque `500`. Carries the
    /// provider error *code* only (safe to expose); the full provider message —
    /// which may contain role ARNs / account IDs — is logged at the conversion
    /// site, not returned to the caller.
    #[error("backend authentication failed: {0}")]
    BackendAuthError(String),

    /// The proxy could not reach the backend cloud's identity broker, could not
    /// read its reply, or was told of a temporary fault there. It maps to `503`
    /// like [`BackendError`](Self::BackendError), but stays distinct from it so
    /// a runtime can tell a credential exchange that failed from a store that
    /// failed. A broker that answers with a rejection is a
    /// [`BackendAuthError`](Self::BackendAuthError) instead, so this one is
    /// retryable. Carries the error's text, which is logged and never sent to
    /// the client.
    #[error("credential broker unavailable: {0}")]
    CredentialBrokerUnavailable(String),

    /// A conditional request header (e.g. `If-Match`) was not satisfied.
    #[error("precondition failed")]
    PreconditionFailed,

    /// The object has not been modified since the time specified by `If-Modified-Since`.
    #[error("not modified")]
    NotModified,

    /// The proxy configuration is invalid or incomplete.
    #[error("config error: {0}")]
    ConfigError(String),

    /// An unexpected internal error occurred.
    #[error("internal error: {0}")]
    Internal(String),
}

impl ProxyError {
    /// Return the S3-compatible XML error code.
    pub fn s3_error_code(&self) -> &'static str {
        match self {
            Self::BucketNotFound(_) => "NoSuchBucket",
            Self::NoSuchKey(_) => "NoSuchKey",
            Self::AccessDenied => "AccessDenied",
            Self::SignatureDoesNotMatch => "SignatureDoesNotMatch",
            Self::InvalidRequest(_) => "InvalidRequest",
            Self::MalformedXml(_) => "MalformedXML",
            Self::NotImplemented(_) => "NotImplemented",
            Self::EntityTooLarge => "EntityTooLarge",
            Self::ContentSha256Mismatch => "XAmzContentSHA256Mismatch",
            Self::BadDigest => "BadDigest",
            Self::MissingAuth => "AccessDenied",
            Self::ExpiredCredentials => "ExpiredToken",
            Self::RequestTimeTooSkewed => "RequestTimeTooSkewed",
            Self::InvalidOidcToken(_) => "InvalidIdentityToken",
            Self::RoleNotFound(_) => "AccessDenied",
            Self::BackendError(_) | Self::CredentialBrokerUnavailable(_) => "ServiceUnavailable",
            Self::BackendAuthError(_) => "BackendAuthenticationFailed",
            Self::PreconditionFailed => "PreconditionFailed",
            Self::NotModified => "NotModified",
            Self::ConfigError(_) => "InternalError",
            Self::Internal(_) => "InternalError",
        }
    }

    /// HTTP status code for this error.
    pub fn status_code(&self) -> u16 {
        match self {
            Self::BucketNotFound(_) | Self::NoSuchKey(_) => 404,
            Self::AccessDenied | Self::MissingAuth | Self::ExpiredCredentials => 403,
            Self::SignatureDoesNotMatch | Self::RequestTimeTooSkewed => 403,
            Self::InvalidRequest(_) => 400,
            Self::MalformedXml(_) => 400,
            Self::NotImplemented(_) => 501,
            Self::EntityTooLarge => 400,
            Self::ContentSha256Mismatch => 400,
            Self::BadDigest => 400,
            Self::InvalidOidcToken(_) => 400,
            Self::RoleNotFound(_) => 403,
            Self::PreconditionFailed => 412,
            Self::NotModified => 304,
            Self::BackendError(_) | Self::CredentialBrokerUnavailable(_) => 503,
            Self::BackendAuthError(_) => 502,
            Self::ConfigError(_) | Self::Internal(_) => 500,
        }
    }

    /// Return a message safe to show to external clients.
    ///
    /// For server-side errors (5xx), returns a generic message to avoid
    /// leaking backend infrastructure details. For client errors (4xx),
    /// returns the full message (the client already knows the bucket name,
    /// key, etc.).
    pub fn safe_message(&self) -> String {
        match self {
            Self::BackendError(_) | Self::CredentialBrokerUnavailable(_) => {
                "Service unavailable".to_string()
            }
            Self::ConfigError(_) | Self::Internal(_) => "Internal server error".to_string(),
            // Safe to surface: holds only the provider error code (e.g.
            // `InvalidIdentityToken`), never the raw provider message.
            Self::BackendAuthError(code) => {
                format!("Failed to obtain backend credentials: {code}")
            }
            other => other.to_string(),
        }
    }
}

/// Classify an `object_store` failure into the S3 error the client should see.
///
/// `NotFound`, `Precondition`, and `NotModified` map to their S3 equivalents
/// (404 `NoSuchKey`, 412, 304). Everything else is a 503 `BackendError`
/// carrying the store's message, which [`ProxyError::safe_message`] hides
/// from clients. Lets call sites use `?` directly on `object_store` results.
impl From<object_store::Error> for ProxyError {
    fn from(e: object_store::Error) -> Self {
        match e {
            object_store::Error::NotFound { path, .. } => Self::NoSuchKey(path),
            object_store::Error::Precondition { .. } => Self::PreconditionFailed,
            object_store::Error::NotModified { .. } => Self::NotModified,
            _ => Self::BackendError(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_auth_error_is_502_and_not_opaque() {
        let err = ProxyError::BackendAuthError("InvalidIdentityToken".into());
        assert_eq!(err.status_code(), 502);
        assert_eq!(err.s3_error_code(), "BackendAuthenticationFailed");
        // Distinct from the generic internal-error message, and surfaces the
        // provider code so the failure is diagnosable from the response alone.
        let msg = err.safe_message();
        assert_ne!(msg, "Internal server error");
        assert!(msg.contains("InvalidIdentityToken"), "got: {msg}");
    }

    #[test]
    fn object_store_errors_classify_to_s3_equivalents() {
        let not_found = object_store::Error::NotFound {
            path: "a/b.txt".into(),
            source: "gone".into(),
        };
        assert!(matches!(ProxyError::from(not_found), ProxyError::NoSuchKey(p) if p == "a/b.txt"));

        let precondition = object_store::Error::Precondition {
            path: "a/b.txt".into(),
            source: "etag mismatch".into(),
        };
        assert!(matches!(
            ProxyError::from(precondition),
            ProxyError::PreconditionFailed
        ));

        let not_modified = object_store::Error::NotModified {
            path: "a/b.txt".into(),
            source: "same".into(),
        };
        assert!(matches!(
            ProxyError::from(not_modified),
            ProxyError::NotModified
        ));

        let other = object_store::Error::Generic {
            store: "S3",
            source: "boom".into(),
        };
        let err = ProxyError::from(other);
        assert!(matches!(err, ProxyError::BackendError(_)));
        assert_eq!(err.status_code(), 503);
        // 5xx detail stays out of the client-facing message.
        assert_eq!(err.safe_message(), "Service unavailable");
    }

    #[test]
    fn internal_error_stays_opaque_5xx() {
        // Genuine internal errors keep the generic message (no detail leak).
        let err = ProxyError::Internal("secret backend detail".into());
        assert_eq!(err.status_code(), 500);
        assert_eq!(err.safe_message(), "Internal server error");
    }
}
