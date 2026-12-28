# Request Lifecycle

Every request flows through the `ProxyGateway`: first through the `Router` (which maps paths to handlers for STS, OIDC discovery, etc.), then into the proxy dispatch pipeline (middleware chain → backend dispatch → post-dispatch callbacks). The recommended entry point is `ProxyGateway::handle_request`, which returns a two-variant `GatewayResponse` for simple runtime integration.

## Overview

```mermaid
sequenceDiagram
    participant Client
    participant Runtime as Runtime<br/>(Server, Lambda, or Workers)
    participant Gateway as ProxyGateway
    participant Router as Router<br/>(STS, OIDC)
    participant Middleware as Middleware Chain
    participant BucketReg as BucketRegistry
    participant CredReg as CredentialRegistry
    participant Backend as Backend Store

    Client->>Runtime: HTTP request
    Runtime->>Gateway: handle_request(req_info, body, collect_body)
    Gateway->>Router: dispatch(req_info)
    alt Router matches (STS, OIDC discovery)
        Router-->>Gateway: Some(HandlerAction::Response)
        Gateway-->>Runtime: GatewayResponse::Response
        Runtime-->>Client: Return response
    else No route matches
        Router-->>Gateway: None
        Gateway->>Gateway: Parse S3 operation
        Gateway->>CredReg: resolve_identity (SigV4 verification)
        CredReg-->>Gateway: ResolvedIdentity
        Gateway->>Middleware: handle(ctx, next)
        Note over Middleware: Pre-dispatch (e.g. quota check)
        alt ListBuckets
            Gateway->>BucketReg: list_buckets(identity)
            BucketReg-->>Gateway: Vec<BucketEntry>
        else Bucket operation
            Gateway->>BucketReg: get_bucket(name, identity, operation)
            BucketReg-->>Gateway: ResolvedBucket (config + authz)
            Gateway->>Gateway: Dispatch operation
        end

        alt Forward (GET/HEAD/PUT/DELETE, multipart)
            Gateway->>Backend: ProxyBackend::forward(request, body)
            Backend->>Backend: Execute presigned or re-signed request
            Backend-->>Gateway: ForwardResponse<ResponseBody> (status, headers, body)
            Note over Middleware: after_dispatch(CompletedRequest)
            Gateway-->>Runtime: GatewayResponse::Forward(ForwardResponse)
            Runtime-->>Client: Stream response body (opaque, zero-copy)
        else Response (LIST, errors)
            Note over Middleware: after_dispatch(CompletedRequest)
            Gateway-->>Runtime: GatewayResponse::Response
            Runtime-->>Client: Return response body
        else NeedsBody (batch delete)
            Gateway->>Gateway: collect_body(body) → bytes
            Gateway->>Backend: Signed batch-delete request
            Backend-->>Gateway: Response
            Note over Middleware: after_dispatch(CompletedRequest)
            Gateway-->>Runtime: GatewayResponse::Response
            Runtime-->>Client: Response
        end
    end
```

## Router

Before the proxy dispatch pipeline runs, the `Router` matches the request path against registered routes using `matchit`. Exact paths take priority over catch-all patterns, so OIDC discovery endpoints (`/.well-known/*`) are matched before the STS catch-all (`/{*path}`).

When a route matches, the router extracts path parameters from the pattern and populates `RequestInfo::params`. Handlers access parameters by name via `params.get("name")`.

Built-in route handlers:

- **`OidcRouterExt`** (`multistore-oidc-provider`) — Registers handlers for `/.well-known/openid-configuration` and `/.well-known/jwks.json`
- **`StsRouterExt`** (`multistore-sts`) — Registers a handler that intercepts `AssumeRoleWithWebIdentity` STS requests

### Implementing a handler

Handlers implement the `RouteHandler` trait's single method, `handle`, as a native `async fn`. Return `Some(result)` to answer the request, or `None` to decline and let it fall through to the next handler or the S3 pipeline. The router boxes the future internally, so no `Box::pin` is needed (the same erasure pattern `Middleware` uses):

```rust
use multistore::route_handler::{ProxyResult, RequestInfo, RouteHandler};
use multistore::router::Router;

struct HealthCheck;

impl RouteHandler for HealthCheck {
    async fn handle<'a>(&'a self, req: &'a RequestInfo<'a>) -> Option<ProxyResult> {
        (req.method == http::Method::GET).then(|| ProxyResult::json(200, r#"{"ok":true}"#))
    }
}

let router = Router::new()
    .route("/api/health", HealthCheck);
```

### Extension traits

Extension crates provide `Router` extension traits for one-call registration:

```rust
use multistore::router::Router;
use multistore_oidc_provider::route_handler::OidcRouterExt;
use multistore_sts::route_handler::StsRouterExt;

let router = Router::new()
    .with_oidc_discovery(issuer, signers)
    .with_sts("/.sts", sts_creds, jwks_cache, token_key);

let gateway = ProxyGateway::new(backend, bucket_registry, cred_registry, domain)
    .with_credential_resolver(token_key)
    .with_middleware(oidc_auth)
    .with_router(router);
```

## Phase 1: Request Resolution

The `ProxyGateway` owns S3 request parsing, identity resolution, and bucket authorization:

1. **Parse the S3 operation** from the HTTP method, path, query, and headers
   - Path-style: `GET /bucket/key` → GetObject on `bucket` with key `key`
   - Virtual-hosted: `GET /key` with `Host: bucket.s3.example.com` → same operation
2. **Resolve identity** via the `CredentialRegistry` — verifies SigV4 signatures against stored or sealed credentials
3. **Resolve bucket** via the `BucketRegistry` — looks up the bucket config and authorizes the caller
4. **Dispatch** the operation based on type (forward, list, or body-bearing — batch delete)

Custom `BucketRegistry` implementations can provide entirely different authorization logic, namespace mapping, or dynamic bucket configuration.

## Phase 2: Proxy Dispatch

The gateway takes the resolved bucket config and dispatches it based on the S3 operation type. When using `handle_request`, the three internal action types are collapsed into a two-variant `GatewayResponse`:

### `Forward(ForwardResponse<S>)`

Used for: **GET, HEAD, PUT, DELETE, and multipart operations**

The handler generates a presigned URL using the backend's `Signer`, or a request re-signed with the backend credentials, then the core calls the runtime-provided `ProxyBackend::forward` to execute the HTTP request. `forward` returns a `ForwardResponse<ResponseBody>` with the backend's status, headers, content length, and an opaque streaming body. The core observes the response metadata (status, content length) and fires `after_dispatch` callbacks on all middleware before returning the response to the runtime. The response body type is the `ProxyBackend::ResponseBody` associated type (and the request body the `ProxyBackend::Body` associated type) — on CF Workers `ResponseBody` is a `web_sys::Response` (zero-copy), on native runtimes it's a `reqwest::Response` or similar.

- Presigned URL TTL: 300 seconds
- On an error response, a runtime can set `ForwardResponse::error_code` from the body with `error_code_from_xml`. The Cloudflare Workers backend reads up to 64 KiB of a copy of the body for this, for at most one second; the client still gets the original stream. S3 can also report a failed `CompleteMultipartUpload` inside a `200`, so runtimes read those responses to the end first (`ForwardRequest::can_fail_in_200`).
- Headers forwarded: `range`, `if-match`, `if-none-match`, `if-modified-since`, `if-unmodified-since`, `content-type`, `content-length`, `content-md5`, `content-encoding`, `content-disposition`, `cache-control`, `x-amz-content-sha256`
- `ForwardRequest::accept_encoding` gives the `Accept-Encoding` a runtime should send the backend: `br, gzip` on non-ranged reads (GET/HEAD), so a runtime that would otherwise decode stored `Content-Encoding` bodies passes them through. Runtimes opt in by sending it; only the Cloudflare Workers backend does.

### `Response(ProxyResult)`

Used for: **LIST, errors, synthetic responses**

For LIST operations, the handler calls `list_paginated()` via the backend's `PaginatedListStore`, builds S3 XML from the results, and returns it as a complete response. Both ListObjectsV1 and ListObjectsV2 are supported — the proxy detects the version from the `list-type` query parameter and produces the appropriate XML format. If a `ListRewrite` is configured, key prefixes are transformed in the XML.

LIST supports backend-side pagination. V2 uses `continuation-token` and `start-after`; V1 uses `marker`. Both versions support `max-keys`, fetching only one page per request.

### `NeedsBody(PendingRequest)` (internal)

Used for: **DeleteObjects (batch delete)**

This operation needs the request body: it holds the key list, and each key is authorized individually once the body arrives. When using `handle_request`, this is resolved internally — the gateway calls the `collect_body` closure provided by the runtime and returns the result as `GatewayResponse::Response`. Runtimes never see this variant.

The client's signature covers the `x-amz-content-sha256` header, not the body itself. So before acting on the body, the gateway hashes it and refuses a mismatch with `400 XAmzContentSHA256Mismatch`. Requests signed with `UNSIGNED-PAYLOAD` skip this check, as in S3. The body must also match its `Content-MD5` and `x-amz-checksum-sha256` headers when they are present (`400 BadDigest`), because the backend is sent a rebuilt body and can't check them. CRC and SHA-1 checksums on a batch delete aren't checked. Streamed writes are checked by the backend instead: see [writes and request headers](../reference/operations.md#writes-and-request-headers).

The client's signature covers the `x-amz-content-sha256` header, not the body itself. So before acting on the body, the gateway hashes it and refuses a mismatch with `400 XAmzContentSHA256Mismatch`. Requests signed with `UNSIGNED-PAYLOAD` skip this check, as in S3. A `DeleteObjects` body must also match its `Content-MD5` and `x-amz-checksum-sha256` headers when they are present (`400 BadDigest`), because the backend is sent a rebuilt body and can't check them. CRC and SHA-1 checksums on a batch delete aren't checked. Bodies that are streamed (`PutObject`, `UploadPart`) aren't checked, because their hash is only known once they have been forwarded.

For lower-level control, `ProxyGateway::handle` returns the raw three-variant `HandlerAction`, and runtimes call `handle_with_body()` themselves.

> [!WARNING]
> Multipart uploads and batch delete are only supported for `backend_type = "s3"`. Non-S3 backends should use single PUT/DELETE requests (object_store handles chunking internally).

## Outbound User-Agent

All outbound requests to backend object stores include a `User-Agent` header identifying multistore as the caller. This applies to both presigned URL forwards (GET, HEAD, PUT, single-object DELETE) and signed requests (multipart, batch delete and copy).

The default value is `multistore/{version}`, where `{version}` is derived from the crate version (`CARGO_PKG_VERSION`) — e.g. `multistore/0.4.0`. Override it via the gateway builder to include your application name:

```rust
let gateway = ProxyGateway::new(backend, bucket_registry, cred_registry, domain)
    .with_user_agent("myapp/1.0 multistore/0.4.0")?;
```

`with_user_agent` validates the value up front and returns `ProxyError::ConfigError` if it is not a legal HTTP header value, so a bad setting fails at startup rather than on the first forwarded request.

This is useful for backend access log analysis and debugging.

## Server-Timing Header

Responses include a `Server-Timing` header with gateway processing metrics. This follows the [W3C Server-Timing](https://www.w3.org/TR/server-timing/) specification and is visible in browser DevTools and monitoring tools.

Metrics included:

| Metric     | Description                                          |
|-----------|------------------------------------------------------|
| `total`    | End-to-end gateway processing time (ms)              |
| `dispatch` | Time in the middleware/dispatch pipeline (ms)        |
| `backend`  | Time waiting for the backend (ms, when applicable)   |

Example header value:

```
Server-Timing: total;dur=42, dispatch;dur=38, backend;dur=15
```

Enabled by default. Disable via the gateway builder if you don't want to expose timing information:

```rust
let gateway = ProxyGateway::new(backend, bucket_registry, cred_registry, domain)
    .with_server_timing(false);
```

## Response Header Filtering

The proxy uses a denylist to strip dangerous headers from backend responses before forwarding to clients. All headers pass through except:

- **Hop-by-hop** (RFC 7230 §6.1): `transfer-encoding`, `connection`, `keep-alive`, `te`, `trailer`, `upgrade`, `proxy-connection`
- **Auth/cookies**: `proxy-authenticate`, `proxy-authorization`, `www-authenticate`, `set-cookie`
- **Proxy routing**: `forwarded`, `x-forwarded-for`, `x-forwarded-proto`, `x-forwarded-host`, `x-forwarded-port`, `via`
- **Encryption key material**: `x-amz-server-side-encryption-customer-key-md5`, `x-amz-server-side-encryption-aws-kms-key-id`, `x-ms-encryption-key-sha256`, `x-goog-encryption-key-sha256`

This means content headers, cloud provider metadata (e.g. `x-amz-storage-class`), and user metadata from any provider (`x-amz-meta-*`, `x-ms-meta-*`, `x-goog-meta-*`) all flow through to clients automatically.
