# Error Codes

The proxy returns S3-compatible error responses in XML format:

```xml
<Error>
  <Code>AccessDenied</Code>
  <Message>Access Denied</Message>
  <RequestId>550e8400-e29b-41d4-a716-446655440000</RequestId>
</Error>
```

## Error Types

| Error | HTTP Status | S3 Code | When |
|-------|------------|---------|------|
| BucketNotFound | 404 | `NoSuchBucket` | Requested bucket doesn't exist in config |
| NoSuchKey | 404 | `NoSuchKey` | Key not found in backend (forwarded from backend response) |
| AccessDenied | 403 | `AccessDenied` | Caller lacks permission for the requested operation |
| SignatureDoesNotMatch | 403 | `SignatureDoesNotMatch` | SigV4 signature verification failed |
| MissingAuth | 403 | `AccessDenied` | Authentication required but no credentials provided |
| ExpiredCredentials | 403 | `ExpiredToken` | Temporary credentials have expired |
| RequestTimeTooSkewed | 403 | `RequestTimeTooSkewed` | `x-amz-date` on a header-signed request is more than 15 minutes from the proxy's clock |
| InvalidOidcToken | 400 | `InvalidIdentityToken` | JWT validation failed (bad signature, untrusted issuer, etc.) |
| RoleNotFound | 403 | `AccessDenied` | Requested role doesn't exist in config |
| InvalidRequest | 400 | `InvalidRequest` | Malformed S3 request |
| MalformedXml | 400 | `MalformedXML` | Request body XML is malformed, empty, or exceeds limits (e.g. a batch delete naming no objects or more than 1000 keys) |
| NotImplemented | 501 | `NotImplemented` | Recognized but unsupported operation (e.g. cross-store `CopyObject`, `UploadPartCopy`, SSE-C or named-KMS-key writes) |
| EntityTooLarge | 400 | `EntityTooLarge` | Upload `Content-Length` exceeds the configured maximum body size |
| ContentSha256Mismatch | 400 | `XAmzContentSHA256Mismatch` | A batch-delete or multipart control request body doesn't match its `x-amz-content-sha256` header |
| BadDigest | 400 | `BadDigest` | A batch-delete body doesn't match its `Content-MD5` or `x-amz-checksum-sha256` header |
| BackendError | 503 | `ServiceUnavailable` | Backend object store is unreachable or returned an error |
| BackendAuthError | 502 | `BackendAuthenticationFailed` | The backend's identity broker rejected the proxy's federated identity (AWS STS, Azure AD, GCP STS or IAM), or the proxy could not sign its assertion |
| CredentialBrokerUnavailable | 503 | `ServiceUnavailable` | The backend's identity broker (e.g. AWS STS) could not be reached, timed out, reported a temporary fault (e.g. throttling), or sent a reply that could not be read. A broker that rejects the exchange is a `BackendAuthError` (502) instead |
| PreconditionFailed | 412 | `PreconditionFailed` | Conditional request failed (If-Match, etc.) |
| NotModified | 304 | `NotModified` | Conditional request — content not changed |
| ConfigError | 500 | `InternalError` | Invalid proxy configuration |
| Internal | 500 | `InternalError` | Unexpected internal error |

## STS Error Responses

STS errors follow the AWS STS error format:

```xml
<ErrorResponse>
  <Error>
    <Code>InvalidIdentityToken</Code>
    <Message>Token signature verification failed</Message>
  </Error>
  <RequestId>550e8400-e29b-41d4-a716-446655440000</RequestId>
</ErrorResponse>
```

| HTTP Status | Code | When |
|------------|------|------|
| 400 | `MalformedPolicyDocument` | Role not found in config |
| 400 | `InvalidIdentityToken` | JWT invalid, untrusted issuer, algorithm unsupported, subject mismatch |
| 400 | `InvalidParameterValue` | Missing required STS parameters |
| 403 | `AccessDenied` | General authorization failure |
| 500 | `InternalError` | Unexpected error during token exchange |

## Error Message Safety

> [!NOTE]
> For 5xx errors, the proxy returns generic messages to avoid leaking internal infrastructure details. The full error is logged server-side but not exposed to clients. For 4xx errors, descriptive messages are returned to help clients debug authentication and authorization issues.

## Reading the Error in a Runtime

When the gateway answers a `ProxyError` with an S3 error response (the first table above), the `ProxyResult` in `GatewayResponse::Response` keeps that error in its `error` field. Unless debug errors are on, the response body carries only the safe message, so `error` is how a runtime tells, for example, a backend failure from a registry failure, to log it or count it. It must never be sent to the client.

`error` is `None` on every other response, including some that report a failure: STS error responses, which the STS route handler builds itself; any response a route handler or middleware builds itself; and a multipart or `CopyObject` error status passed through from the backend.

```rust
let response = gateway.handle_request(&req, body, collect).await;
if let GatewayResponse::Response(result) = &response {
    if let Some(err) = &result.error {
        tracing::warn!(status = result.status, error = %err, "gateway error response");
    }
}
```
