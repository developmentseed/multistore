//! Credential exchange — trade a self-signed JWT for cloud provider credentials.

pub mod aws;
#[cfg(feature = "azure")]
pub mod azure;
#[cfg(feature = "gcp")]
pub mod gcp;

use crate::{BackendCredentials, HttpExchange, OidcProviderError};

/// Trait for exchanging a self-signed JWT for cloud provider credentials.
///
/// Each cloud provider has a different token exchange flow:
/// - AWS: `AssumeRoleWithWebIdentity` via STS
/// - Azure: Federated token exchange via Azure AD
/// - GCP: STS token exchange + `generateAccessToken` via IAM
pub trait CredentialExchange<H: HttpExchange>:
    multistore::maybe_send::MaybeSend + multistore::maybe_send::MaybeSync
{
    /// Trade a self-signed JWT for temporary cloud credentials.
    fn exchange(
        &self,
        http: &H,
        jwt: &str,
    ) -> impl std::future::Future<Output = Result<BackendCredentials, OidcProviderError>>
           + multistore::maybe_send::MaybeSend;
}

/// The error a token service reported in its JSON reply, if it reported one.
///
/// Reads both shapes in use: an OAuth error (`{"error": "invalid_grant",
/// "error_description": "…"}`) and a Google API error (`{"error": {"status":
/// "PERMISSION_DENIED", "message": "…"}}`). A rejection is a
/// [`StsError`](OidcProviderError::StsError), as for AWS STS. A code that
/// reports a temporary fault is an
/// [`ExchangeError`](OidcProviderError::ExchangeError), so it stays retryable.
#[cfg(any(feature = "azure", feature = "gcp"))]
fn error_document(reply: &serde_json::Value) -> Option<OidcProviderError> {
    let err = reply.get("error")?;
    let code = err
        .as_str()
        .or(err["status"].as_str())
        .unwrap_or("unknown_error")
        .to_string();
    let message = reply["error_description"]
        .as_str()
        .or(err["message"].as_str())
        .map_or_else(|| err.to_string(), str::to_string);

    Some(match code.as_str() {
        "temporarily_unavailable"
        | "server_error"
        | "UNAVAILABLE"
        | "INTERNAL"
        | "RESOURCE_EXHAUSTED"
        | "DEADLINE_EXCEEDED" => OidcProviderError::ExchangeError(format!("{code}: {message}")),
        _ => OidcProviderError::StsError { code, message },
    })
}
