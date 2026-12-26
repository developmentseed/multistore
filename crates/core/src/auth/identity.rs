//! Identity resolution from inbound requests.
//!
//! Parses SigV4 material from either the `Authorization` header or a presigned
//! URL's query string, looks up the credential, verifies the signature, and
//! returns the resolved identity. Everything after parsing is shared between
//! the two request shapes.

use super::sigv4::{
    constant_time_eq, is_presigned, parse_sigv4_auth, parse_sigv4_presigned,
    verify_sigv4_presigned, verify_sigv4_signature, PresignedSig, SigV4Auth,
};
use super::TemporaryCredentialResolver;
use crate::error::ProxyError;
use crate::registry::CredentialRegistry;
use crate::types::{AuthenticatedIdentity, ResolvedIdentity};
use http::HeaderMap;

/// How the request carried its SigV4 material, plus the mode-specific inputs to
/// signature verification.
enum SigMode {
    /// `Authorization` header. Payload hash comes from `x-amz-content-sha256`.
    Header {
        sig: SigV4Auth,
        payload_hash: String,
    },
    /// Presigned query string; verification also enforces its validity window.
    Presigned(PresignedSig),
}

/// Resolve the identity of an incoming request.
///
/// Authenticates SigV4 requests signed via the `Authorization` header or via a
/// presigned URL (query-string auth). A request carrying both is refused.
/// Unsigned requests resolve to [`ResolvedIdentity::Anonymous`].
pub async fn resolve_identity<C: CredentialRegistry>(
    method: &http::Method,
    uri_path: &str,
    query_string: &str,
    headers: &HeaderMap,
    config: &C,
    credential_resolver: Option<&dyn TemporaryCredentialResolver>,
) -> Result<ResolvedIdentity, ProxyError> {
    // Parse SigV4 material from the header or, failing that, a presigned query.
    // The tail below (resolve → verify → Authenticated) is mode-agnostic.
    let mode = if let Some(auth_header) = headers.get("authorization").and_then(|v| v.to_str().ok())
    {
        // A holder of a presigned URL can move its signature into the header:
        // both forms sign the same text. Header auth checks neither the URL's
        // validity window nor its unsigned `x-amz-*` headers, so accepting both
        // would let the header lift those limits. The holder can't drop
        // `X-Amz-Algorithm` to get past this, because it is signed.
        if is_presigned(query_string) {
            return Err(ProxyError::InvalidRequest(
                "only one auth mechanism allowed: use either the Authorization header or \
                 presigned query parameters"
                    .into(),
            ));
        }
        // For streaming uploads the payload hash is the UNSIGNED-PAYLOAD or
        // STREAMING-AWS4-HMAC-SHA256-PAYLOAD sentinel — both are valid
        // canonical-request inputs per the SigV4 spec.
        let payload_hash = headers
            .get("x-amz-content-sha256")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("UNSIGNED-PAYLOAD")
            .to_string();
        SigMode::Header {
            sig: parse_sigv4_auth(auth_header)?,
            payload_hash,
        }
    } else if is_presigned(query_string) {
        SigMode::Presigned(parse_sigv4_presigned(query_string)?)
    } else {
        return Ok(ResolvedIdentity::Anonymous);
    };
    let (sig, session_token) = match &mode {
        SigMode::Header { sig, .. } => (
            sig,
            headers
                .get("x-amz-security-token")
                .and_then(|v| v.to_str().ok()),
        ),
        SigMode::Presigned(p) => (&p.auth, p.session_token.as_deref()),
    };

    // Verify against a candidate secret, dispatching on how the request was signed.
    let verify = |secret: &str| -> Result<bool, ProxyError> {
        match &mode {
            SigMode::Header { sig, payload_hash } => verify_sigv4_signature(
                method,
                uri_path,
                query_string,
                headers,
                sig,
                secret,
                payload_hash,
            ),
            SigMode::Presigned(presigned) => {
                verify_sigv4_presigned(method, uri_path, query_string, headers, presigned, secret)
            }
        }
    };

    // Temporary credentials: resolve the session token to recover credentials.
    if let Some(session_token) = session_token {
        let resolver = credential_resolver.ok_or_else(|| {
            tracing::warn!("session token present but no credential resolver configured");
            ProxyError::AccessDenied
        })?;

        match resolver.resolve(session_token)? {
            Some(creds) => {
                if !constant_time_eq(sig.access_key_id.as_bytes(), creds.access_key_id.as_bytes()) {
                    tracing::warn!(
                        request_key = %sig.access_key_id,
                        resolved_key = %creds.access_key_id,
                        "access key mismatch between request and session token"
                    );
                    return Err(ProxyError::AccessDenied);
                }
                if !verify(&creds.secret_access_key)? {
                    return Err(ProxyError::SignatureDoesNotMatch);
                }
                tracing::debug!(
                    access_key = %creds.access_key_id,
                    role = %creds.assumed_role_id,
                    scopes = ?creds.allowed_scopes,
                    "temporary credential identity resolved"
                );
                return Ok(ResolvedIdentity::Authenticated(AuthenticatedIdentity {
                    principal_name: creds.source_identity.clone(),
                    allowed_scopes: creds.allowed_scopes.clone(),
                }));
            }
            None => {
                tracing::warn!(
                    access_key_id = %sig.access_key_id,
                    token_len = session_token.len(),
                    "session token could not be resolved — possible key mismatch, token corruption, or expired key rotation"
                );
                return Err(ProxyError::AccessDenied);
            }
        }
    }

    // Check long-lived credentials
    if let Some(cred) = config.get_credential(&sig.access_key_id).await? {
        if !cred.enabled {
            return Err(ProxyError::AccessDenied);
        }
        if let Some(expires) = cred.expires_at {
            if expires <= chrono::Utc::now() {
                return Err(ProxyError::ExpiredCredentials);
            }
        }

        if !verify(&cred.secret_access_key)? {
            return Err(ProxyError::SignatureDoesNotMatch);
        }

        return Ok(ResolvedIdentity::Authenticated(AuthenticatedIdentity {
            principal_name: cred.principal_name.clone(),
            allowed_scopes: cred.allowed_scopes,
        }));
    }

    Err(ProxyError::AccessDenied)
}
