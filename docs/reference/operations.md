# Supported Operations

## S3 Operations

| Operation | HTTP Method | Dispatch | Description |
|-----------|------------|----------|-------------|
| GetObject | `GET /{bucket}/{key}` | Forward | Download a file |
| HeadObject | `HEAD /{bucket}/{key}` | Forward | Get file metadata |
| PutObject | `PUT /{bucket}/{key}` | Forward | Upload a file |
| CopyObject | `PUT /{bucket}/{key}` + `x-amz-copy-source` | Response | Server-side copy within one S3 endpoint |
| DeleteObject | `DELETE /{bucket}/{key}` | Forward | Delete a file |
| DeleteObjects | `POST /{bucket}?delete` | NeedsBody | Batch-delete up to 1000 keys (`aws s3 rm --recursive`, `delete_objects`) |
| ListBucket | `GET /{bucket}` | Response | List objects in a bucket (ListObjectsV1 and V2) |
| ListBuckets | `GET /` | Response | List all virtual buckets |
| CreateMultipartUpload | `POST /{bucket}/{key}?uploads` | Forward | Initiate a multipart upload |
| UploadPart | `PUT /{bucket}/{key}?partNumber=N&uploadId=ID` | Forward | Upload a part |
| UploadPartCopy | `PUT /{bucket}/{key}?partNumber=N&uploadId=ID` + `x-amz-copy-source` | Response | Server-side copy of a byte range into a part, within one S3 endpoint |
| CompleteMultipartUpload | `POST /{bucket}/{key}?uploadId=ID` | Forward | Complete a multipart upload |
| AbortMultipartUpload | `DELETE /{bucket}/{key}?uploadId=ID` | Forward | Abort a multipart upload |

### Dispatch Types

- **Forward** — A presigned URL, or a request re-signed with the backend credentials, is returned to the runtime, which executes it with its native HTTP client. Bodies stream directly between client and backend without buffering.
- **Response** — The handler builds a complete response (XML for LIST, error responses) and returns it. No presigned URL involved.
- **NeedsBody** — The runtime collects the request body, then the handler signs and sends the request via raw HTTP (`backend.send_raw()`). Used by batch delete.

### Batch delete authorization

`DeleteObjects` carries its keys in the request body, so authorization happens in two stages: the bucket-level check confirms the caller may delete *something* in the bucket, then **each key in the body is authorized individually** against the caller's allowed prefixes. Keys the caller is not permitted to delete are returned as per-key `AccessDenied` entries in the `DeleteResult` (S3's partial-result semantics) and are never forwarded to the backend; authorized keys are deleted regardless. Anonymous callers cannot batch-delete.

### Server-side copy

`CopyObject` is a `PUT /{bucket}/{key}` carrying an `x-amz-copy-source: /{src-bucket}/{src-key}[?versionId=…]` header. The proxy resolves and authorizes **both** ends — the source as a read (`GetObject`) and the destination as a write (`PutObject`) — then delegates the copy to the backend: a signed `PUT` to the destination key carries `x-amz-copy-source` rewritten into the source's backend bucket/key space. The backend's `CopyObjectResult` XML (and any error, including S3's "error embedded in a `200 OK`" case) is passed straight through. Copy-relevant client headers are forwarded and signed: `x-amz-metadata-directive`, `x-amz-tagging-directive`, `x-amz-tagging`, `x-amz-acl`, `x-amz-storage-class`, `x-amz-website-redirect-location`, `x-amz-meta-*`, `x-amz-server-side-encryption*`, and the `x-amz-copy-source-if-*` preconditions.

**Same-endpoint only.** A native S3 copy needs one endpoint that can read the source and write the destination, so source and destination must resolve to the same S3 endpoint and region (the backend bucket names may differ, so cross-bucket copies work). A copy across endpoints, or from a backend without a `bucket_name`, is rejected with `501 NotImplemented`. The same applies to `UploadPartCopy`.

Credentials are *not* compared between the two ends. The copy is signed with the destination's credentials and the source contributes only its bucket name and prefix, so the source's own credentials are never used; whether the destination's credentials may read the source is an IAM question S3 answers with `AccessDenied`. (Comparing them would also be meaningless: a credential-injecting middleware such as `AwsBackendAuth` runs only against the destination config, so a source resolved from the same `auth_type=oidc` connection could never match.) The caller's own authorization is unaffected — the source is separately authorized as a read.

**Versioned sources are authorized as versioned reads.** An `x-amz-copy-source` may carry `?versionId=`, and that version is copied — bytes the read path cannot otherwise reach, since a plain `GET` with `?versionId=` is rejected (see "Limitations"). The version is therefore carried on the synthetic `GetObject` used to authorize the source (`S3Operation::GetObject::version`), which makes the authorization action `get_object_version` rather than `get_object` — mirroring S3's own split between `s3:GetObject` and `s3:GetObjectVersion`. This is not merely advice to registry implementors: the bundled policy (`auth::authorize`, which `multistore-static-config` calls) enforces it, because a version-scoped read resolves to its own [action](../configuration/roles.md). A caller granted `get_object` over a prefix therefore cannot read — or copy out — an older version of an object in it, and an anonymous caller never can; the scope must list `get_object_version` explicitly. Prefix-scoped policy cannot express "may read version X", so the default is to deny rather than silently permit. A registry with its own policy should draw the same distinction.

**Multipart copy (`UploadPartCopy`).** A copy-source `PUT` that also carries `?partNumber=N&uploadId=ID` copies the source (or the byte range named by `x-amz-copy-source-range: bytes=first-last`) into one part of an in-progress multipart upload. The AWS CLI (`aws s3 cp`/`mv`/`sync` between two S3 URLs), boto3's managed `copy()`, object_store and rclone all switch to CreateMultipartUpload → UploadPartCopy × N → CompleteMultipartUpload once the object is over their multipart threshold (8 MB by default for the AWS CLI and boto3), so this is what any copy of a larger object uses. It is handled exactly like `CopyObject`, with three differences: the destination is authorized as `upload_part` (the action a plain part upload needs) rather than `put_object`; the backend `PUT` goes to the part URL (`?partNumber=&uploadId=`); and only `x-amz-copy-source-range`, the `x-amz-copy-source-if-*` preconditions and the SSE-C key headers (`x-amz-server-side-encryption-customer-*`) are forwarded, since metadata, tagging, ACLs, storage class and SSE settings are fixed by `CreateMultipartUpload`. The source is authorized as a read (versioned when the copy-source names a version), the same-endpoint rule applies, and the backend's `CopyPartResult` XML passes through unchanged, as does an error embedded in a `200 OK`. A caller doing a multipart copy therefore needs `create_multipart_upload`, `upload_part` and `complete_multipart_upload` on the destination and `get_object` on the source.

**Path-mapped deployments must map the copy-source.** `CopyObject` (and `UploadPartCopy`) names its source in a header, so a proxy that rewrites client paths onto internal bucket names must rewrite the copy-source too — otherwise the source resolves as a client-facing name the registry has never heard of and every copy fails with `404 NoSuchBucket`. The client signed that header, so it must not be mutated; pass the mapped value alongside it via `RequestInfo::with_copy_source`, and signature verification keeps using the header as sent. `PathMapping::rewrite_copy_source` produces the mapped value:

```rust
let mapped = headers
    .get("x-amz-copy-source")
    .and_then(|v| v.to_str().ok())
    .and_then(|v| mapping.rewrite_copy_source(v));

let req = RequestInfo::new(&method, &rewrite.path, query, &headers, None)
    .with_signing_path(&rewrite.signing_path)
    .with_copy_source(mapped.as_deref());
```

### Writes and request headers

**Payload hashes.** When the client signed a SHA-256 of the body (`x-amz-content-sha256`), the proxy signs the backend request with the same hash, so the backend refuses a body that doesn't match. This covers `PutObject`, `UploadPart` and the multipart control requests on S3 backends, without the proxy buffering or hashing anything. The error is the backend's own: S3 returns `400 XAmzContentSHA256Mismatch`, while RustFS returns `400 BadDigest`, or `500 InternalError` for `CompleteMultipartUpload`. A backend that ignores the hash gives no protection. A bucket configured without credentials may get none either: its requests are sent unsigned, and RustFS doesn't check the hash on those. Batch delete is checked by the proxy itself, because the backend is sent a rebuilt body. Multipart control requests carrying a `STREAMING-…` value instead of a hash are refused with `400 InvalidRequest`.

`PutObject` forwards the request body plus standard HTTP entity headers (`Content-Type`, `Content-Disposition`, `Content-Encoding`, `Content-Language`, `Cache-Control`, `Expires`, `Content-MD5`) and the conditional-write preconditions (`If-Match`, `If-None-Match`) to the backend. S3 applies all of these even when they are not signed. `x-amz-*` headers (user metadata `x-amz-meta-*`, storage class, tagging, ACLs, SSE, and the `x-amz-copy-source-if-*` copy preconditions) are **not** forwarded. S3 rejects unsigned `x-amz-*` headers, so a presigned `PutObject` can't carry them. The re-signed path, used when the client signed a payload hash, forwards and signs the `x-amz-checksum-*` headers but not the others yet — see the design note in `.plans/`.

**Conditional writes.** `If-Match` / `If-None-Match` are enforced by the backend: a write with a stale or wrong ETag fails with **412 Precondition Failed** (and `If-None-Match: *` fails when the object already exists) instead of silently clobbering. This is the compare-and-swap that native Zarr/Icechunk writers rely on to protect refs from concurrent commits, and it holds across every write path that produces an object:

- **`PutObject`, plain bodies** — presigned, or re-signed when the client signed a payload hash; preconditions forwarded unsigned (S3 applies them anyway).
- **`PutObject`, `aws-chunked` streaming path** — what AWS SDKs and the CLI use by default; preconditions forwarded *and* signed via the header-signing re-sign.
- **`CompleteMultipartUpload`** — the request that materializes a multipart object; preconditions forwarded unsigned, so large multipart writes get the same guarantee.

Either way the backend's 412 passes through unchanged.

**SSE-C and named KMS keys are rejected on writes.** A `PutObject`, `CreateMultipartUpload` or `UploadPart` carrying any `x-amz-server-side-encryption-customer-*`, `x-amz-server-side-encryption-aws-kms-key-id` or `x-amz-server-side-encryption-context` parameter, as a header or in the query string, returns `501 NotImplemented`. The other dropped `x-amz-*` headers lose a setting; dropping these changes the encryption itself. An SSE-C object would be stored unencrypted, and a named KMS key would be replaced by the bucket default, so principals that key's policy excludes could read the object. Either way the client would get a `200` and believe its choice was applied. Supporting these would take:

- **`aws-chunked` `PutObject` and `UploadPart`**: add the `x-amz-server-side-encryption*` headers to `AWS_CHUNKED_FORWARD_HEADERS` (this path signs every forwarded header).
- **Re-signed `PutObject`, `UploadPart` and `CreateMultipartUpload`**: add the same headers to `is_plain_write_header` (also a signing path).
- **Presigned `PutObject`**: plain-body writes can't carry them, because S3 rejects unsigned `x-amz-*` headers on presigned URLs. Route such a plain PUT through the re-signed path instead.
- **Reads and copies**: forward the customer-key headers on `GetObject`/`HeadObject` (presigned today, so the same constraint applies) and the `x-amz-copy-source-server-side-encryption-customer-*` headers on `CopyObject`.
- **Tests**: MinIO refuses SSE-C over plain HTTP, so regressions need a real-S3 smoke test.

A bare `x-amz-server-side-encryption` (`AES256` or `aws:kms` with no key named) is still accepted and dropped: tools send it by default, and the bucket's default encryption gives the same result.

## STS Operations

Handled by an STS closure (registered on the `Router` via `StsRouterExt`).

| Operation | HTTP Method | Description |
|-----------|------------|-------------|
| AssumeRoleWithWebIdentity | `POST /?Action=AssumeRoleWithWebIdentity&...` (params in the query string or a form-encoded body, as AWS SDKs send them) | Exchange OIDC JWT for temporary credentials |
| GetCallerIdentity | `POST /?Action=GetCallerIdentity` (SigV4-signed with the temporary credentials) | Validate assumed credentials; returns a synthetic identity. Called unconditionally by `aws-actions/configure-aws-credentials`. |

## OIDC Discovery Endpoints

Handled by OIDC discovery closures (registered on the `Router` via `OidcRouterExt`). Served when `OIDC_PROVIDER_KEY` and `OIDC_PROVIDER_ISSUER` are configured.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/.well-known/openid-configuration` | GET | OpenID Connect discovery document |
| `/.well-known/jwks.json` | GET | JSON Web Key Set (proxy's RSA public key) |

## Limitations

> [!WARNING]
> - **Multipart and batch delete are S3 only** — Both use raw HTTP with `S3RequestSigner` and are gated to `backend_type = "s3"`. Non-S3 backends should use single PUT/DELETE requests.
> - **DeleteObject does not return confirmation** — The proxy forwards the DELETE and returns the backend's response status.
> - **Server-side copy is same-endpoint only** — `CopyObject` and `UploadPartCopy` work when source and destination resolve to the same S3 endpoint and region (see "Server-side copy" above). A copy across endpoints is rejected with `501 NotImplemented`.
> - **Path-mapped proxies must map the copy-source** — `CopyObject` names its source in a header, which no URL rewrite touches. Pass the mapped value via `RequestInfo::with_copy_source` or every copy fails with `404 NoSuchBucket` (see "Server-side copy" above).
> - **`x-amz-*` write headers are dropped** — Object metadata, storage class, tagging, ACLs, SSE, and checksum headers on writes are not forwarded (see "Writes and request headers" above).
> - **SSE-C and named KMS keys are rejected on writes** — A write carrying SSE-C parameters or a specific KMS key returns `501 NotImplemented` instead of being stored without the requested encryption (see "Writes and request headers" above).
> - **Object versions are not addressable** — Any request with a `versionId` or `versions` query parameter (versioned `GET`, `HEAD` or `DELETE`, `ListObjectVersions`) returns `501 NotImplemented` rather than acting on the current objects in their place. Backend `x-amz-version-id` response headers are still passed through, so clients that pin reads to the returned version (e.g. DuckDB's `s3_version_id_pinning`) must turn that off. The only version-scoped operation supported is a `CopyObject` whose `x-amz-copy-source` names a version. MFA delete is not handled.
> - **Degenerate object keys are rejected** — Keys containing empty, `.`, or `..` path segments (including leading/trailing slashes, e.g. `dir/` folder markers), or ASCII control characters, return `400 InvalidRequest` on every keyed operation. Real S3 accepts such keys; the proxy is deliberately stricter because they cannot be addressed consistently across its presigned and raw-signed backend paths. Batch-delete body keys are exempt, as the remediation route for legacy keys already stored under such names.
> - **Keys are otherwise byte-faithful** — All other keys (including `*`, `%`, `~`, `#`, unicode) are stored on the backend exactly as sent. Objects written through versions **before 0.6.4** via single presigned PUT with characters in object_store's rewrite set (`*`, `%`, `~`, `#`, `?`, `[`, `]`, ...) were silently stored under percent-encoded names (`a*.bin` as `a%2A.bin`); they remain addressable only by that literal mangled name and need a one-time rename to recover their logical keys.

### Upload size on the Cloudflare Workers runtime

The Workers runtime is bounded by Cloudflare's [request-body size limit](https://developers.cloudflare.com/workers/platform/limits/#request-and-response-limits) — 100 MB on Free/Pro, 200 MB on Business, 500 MB (default) on Enterprise. This is a **hard platform limit enforced at Cloudflare's edge**: a request body larger than the plan limit is rejected with `413` before the proxy can act on it, and the proxy cannot raise it.

Consequences and guidance:

- **A single `PutObject` cannot exceed the plan body limit.** Upload larger objects as a **multipart upload**: each `UploadPart` is a separate request, so only the *part* size must stay under the limit. With S3's 10,000-part maximum, 100 MB parts allow objects up to ~1 TB even on Free/Pro.
- **Configure clients to chunk below the limit.** e.g. boto3 `TransferConfig(multipart_threshold=…, multipart_chunksize=…)` with a chunk size under the plan limit; aws-cli's `s3.multipart_chunksize`.
- Until [streaming `UploadPart`](https://github.com/developmentseed/multistore/issues/89) lands, parts on Workers are additionally capped by the 128 MB worker memory limit (parts are buffered in WASM). Keep `multipart_chunksize` comfortably below 100 MB.
- The native server and Lambda runtimes have their own, generally higher, limits — this constraint is specific to Workers.

**Surfacing a clean error.** Configure the gateway with [`with_max_request_body_size`](https://docs.rs/multistore/latest/multistore/proxy/struct.ProxyGateway.html) so a body-bearing write (`PutObject`, `UploadPart`, or `DeleteObjects`) whose `Content-Length` exceeds the limit is rejected up front with S3's `EntityTooLarge` (HTTP 400) — an actionable error instead of Cloudflare's opaque `413`. The Workers example reads this from the `MAX_UPLOAD_BYTES` environment variable; set it to your plan's request-body limit (e.g. `104857600` for 100 MB). The check requires a declared `Content-Length`; unknown-length streaming requests fall through to the platform limit.
