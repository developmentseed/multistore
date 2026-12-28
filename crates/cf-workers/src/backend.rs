//! Backend client for the Cloudflare Workers runtime.
//!
//! Contains [`WorkerBackend`], which implements [`ProxyBackend`] by forwarding
//! requests through the Workers Fetch API and reading responses as
//! `web_sys::Response` streams.

use crate::body::JsBody;
use crate::fetch_connector::FetchConnector;
use crate::headers::WsHeaders;
use crate::response::headermap_from_js;
use bytes::Bytes;
use futures::{future, StreamExt};
use http::HeaderMap;
use multistore::backend::ForwardResponse;
use multistore::backend::{
    build_signer, create_builder, error_code_from_xml, ProxyBackend, RawResponse, StoreBuilder,
};
use multistore::error::ProxyError;
use multistore::route_handler::ForwardRequest;
use multistore::types::BucketConfig;

use object_store::list::PaginatedListStore;
use object_store::signer::Signer;
use object_store::RetryConfig;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;
use worker::{Delay, Fetch};

/// Backend for the Cloudflare Workers runtime.
///
/// Uses `FetchConnector` for `object_store` HTTP requests and `web_sys::fetch`
/// for batch delete and server-side copy.
#[derive(Clone)]
pub struct WorkerBackend;

/// The byte length to wrap a streamed request body in, or `None` to forward the raw
/// stream. Returns `None` for aws-chunked bodies (S3 sizes those from
/// `x-amz-decoded-content-length`) and for bodies with no usable
/// `Content-Length`.
fn fixed_body_length(headers: &HeaderMap) -> Option<u64> {
    let aws_chunked = headers
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("aws-chunked"))
        .unwrap_or(false);
    if aws_chunked {
        return None;
    }
    headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
}

/// Build a Cloudflare `FixedLengthStream` of the given length (parts can exceed
/// `u32::MAX`, so fall back to the BigInt constructor).
fn new_fixed_length_stream(
    len: u64,
) -> Result<worker::worker_sys::FixedLengthStream, wasm_bindgen::JsValue> {
    if len <= u32::MAX as u64 {
        worker::worker_sys::FixedLengthStream::new(len as u32)
    } else {
        worker::worker_sys::FixedLengthStream::new_big_int(js_sys::BigInt::from(len))
    }
}

/// Most of an error body to read for its code. S3's are under 1 KiB; the bound
/// is for a backend that answers an error with something large.
const MAX_ERROR_BODY: usize = 64 * 1024;

/// Longest to hold up an error response while reading its code. A body normally
/// arrives with its headers; the bound is for a backend that stalls.
const ERROR_CODE_TIMEOUT: Duration = Duration::from_secs(1);

/// The S3 error code in `response`'s body, read from a clone so the body still
/// streams to the client. `None` if the body has no code, can't be read, or takes
/// longer than [`ERROR_CODE_TIMEOUT`].
async fn error_code(response: &web_sys::Response) -> Option<String> {
    let read = pin!(read_error_code(response));
    match future::select(read, Delay::from(ERROR_CODE_TIMEOUT)).await {
        future::Either::Left((code, _)) => code,
        future::Either::Right(_) => None,
    }
}

async fn read_error_code(response: &web_sys::Response) -> Option<String> {
    let mut chunks = worker::ByteStream::from(response.clone().ok()?.body()?);
    let mut body = Vec::new();
    // Stop at the code rather than the end of the body, so a backend that
    // stalls after it does not hold up the response.
    while body.len() < MAX_ERROR_BODY {
        let Some(Ok(chunk)) = chunks.next().await else {
            break;
        };
        body.extend_from_slice(&chunk);
        if let Some(code) = error_code_from_xml(&body) {
            return Some(code);
        }
    }
    None
}

impl ProxyBackend for WorkerBackend {
    type ResponseBody = web_sys::Response;
    type Body = JsBody;

    async fn forward(
        &self,
        request: ForwardRequest,
        body: JsBody,
    ) -> Result<ForwardResponse<Self::ResponseBody>, ProxyError> {
        let js_body = body;
        let is_head = request.method == http::Method::HEAD;
        let can_fail_in_200 = request.can_fail_in_200();

        // Build web_sys::RequestInit.
        let init = web_sys::RequestInit::new();
        init.set_method(request.method.as_str());
        let headers = WsHeaders::from(&request.headers).into_inner();
        if let Some(accept_encoding) = request.accept_encoding() {
            let _ = headers.set("accept-encoding", accept_encoding);
        }
        init.set_headers(&headers.into());

        // Bypass Cloudflare's subrequest cache for reads where leaving it on
        // would break the request (HEAD rewritten to GET on cacheable-extension
        // URLs, or Range poisoning the full-object cache). See
        // `ForwardRequest::should_bypass_cache`.
        if request.should_bypass_cache() {
            init.set_cache(web_sys::RequestCache::NoStore);
        }

        // For PUT and POST: stream the body through without buffering it in WASM memory.
        // A bare `ReadableStream` body makes the Workers runtime send the
        // subrequest with
        // `Transfer-Encoding: chunked` and *drop* `Content-Length` — which S3
        // rejects for a non-aws-chunked payload (it can't size the object/part),
        // leaving the subrequest hung until the whole body streams through.
        // Wrapping the stream in a `FixedLengthStream` makes the runtime emit a
        // real `Content-Length`. aws-chunked bodies are sized by S3 from
        // `x-amz-decoded-content-length` and keep their chunk framing, so those
        // pass through raw.
        if matches!(request.method, http::Method::PUT | http::Method::POST) {
            if let Some(stream) = js_body.stream() {
                match fixed_body_length(&request.headers) {
                    Some(len) => {
                        let fls = new_fixed_length_stream(len).map_err(|e| {
                            ProxyError::Internal(format!("FixedLengthStream init failed: {e:?}"))
                        })?;
                        let transform: &web_sys::TransformStream = fls.as_ref();
                        // The outbound fetch consuming `readable` pulls the body
                        // through the transform; the pipe is driven by that
                        // backpressure, so it streams rather than buffers. The
                        // returned promise is intentionally dropped: a pipe
                        // failure (e.g. the client sending fewer/more bytes than
                        // Content-Length, which errors the FixedLengthStream)
                        // also errors `readable`, so the awaited outbound fetch
                        // fails and the error surfaces there.
                        let _ = stream.pipe_to(&transform.writable());
                        init.set_body(&transform.readable());
                    }
                    None => init.set_body(stream),
                }
            }
        }

        // Build the outgoing request.
        let ws_request = web_sys::Request::new_with_str_and_init(request.url.as_str(), &init)
            .map_err(|e| ProxyError::Internal(format!("failed to create request: {:?}", e)))?;

        // Fetch via the worker crate's Fetch API.
        let worker_req: worker::Request = ws_request.into();
        let worker_resp = worker::Fetch::Request(worker_req)
            .send()
            .await
            .map_err(|e| ProxyError::BackendError(format!("fetch failed: {}", e)))?;

        // Convert to web_sys::Response to access the body stream.
        let backend_ws: web_sys::Response = worker_resp.into();
        let status = backend_ws.status();

        let headers = headermap_from_js(&backend_ws.headers());
        let content_length = headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());

        let error_code = if can_fail_in_200 {
            // No timeout: S3 can take minutes to finish a completion, and only
            // then says whether it failed.
            read_error_code(&backend_ws).await
        } else if status >= 400 && !is_head {
            error_code(&backend_ws).await
        } else {
            None
        };

        Ok(ForwardResponse {
            status,
            headers,
            body: backend_ws,
            content_length,
            error_code,
        })
    }

    fn create_paginated_store(
        &self,
        config: &BucketConfig,
    ) -> Result<Box<dyn PaginatedListStore>, ProxyError> {
        // Disable retries: object_store's retry logic uses `tokio::time::sleep`
        // which panics on WASM (`std::time::Instant::now` is unsupported).
        // See: https://github.com/apache/arrow-rs-object-store/issues/624
        let no_retry = RetryConfig {
            max_retries: 0,
            ..Default::default()
        };
        let builder = match create_builder(config)? {
            StoreBuilder::S3(s) => {
                StoreBuilder::S3(s.with_http_connector(FetchConnector).with_retry(no_retry))
            }
            #[cfg(feature = "azure")]
            StoreBuilder::Azure(a) => {
                StoreBuilder::Azure(a.with_http_connector(FetchConnector).with_retry(no_retry))
            }
            #[cfg(feature = "gcp")]
            StoreBuilder::Gcs(g) => {
                StoreBuilder::Gcs(g.with_http_connector(FetchConnector).with_retry(no_retry))
            }
        };
        builder.build()
    }

    fn create_signer(&self, config: &BucketConfig) -> Result<Arc<dyn Signer>, ProxyError> {
        build_signer(config)
    }

    async fn send_raw(
        &self,
        method: http::Method,
        url: String,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<RawResponse, ProxyError> {
        tracing::debug!(
            method = %method,
            url = %url,
            "worker: sending raw backend request via Fetch API"
        );

        // Build web_sys::RequestInit
        let init = web_sys::RequestInit::new();
        init.set_method(method.as_str());
        init.set_headers(&WsHeaders::from(&headers).into_inner().into());

        // Set body for methods that carry one
        if !body.is_empty() {
            let uint8 = js_sys::Uint8Array::from(body.as_ref());
            init.set_body(&uint8.into());
        }

        let ws_request = web_sys::Request::new_with_str_and_init(&url, &init)
            .map_err(|e| ProxyError::BackendError(format!("failed to create request: {:?}", e)))?;

        // Fetch via worker
        let worker_req: worker::Request = ws_request.into();
        let worker_resp = Fetch::Request(worker_req)
            .send()
            .await
            .map_err(|e| ProxyError::BackendError(format!("fetch failed: {}", e)))?;

        let status = worker_resp.status_code();

        // Convert to `web_sys::Response` and read the headers BEFORE consuming
        // the body. The `worker::Response → web_sys::Response` conversion panics
        // once the body has been read, so reading bytes first (and converting
        // after) blew up `send_raw` on every multipart/batch-delete response.
        // `forward()` relies on the same before-body ordering.
        let ws_response: web_sys::Response = worker_resp.into();
        let resp_headers = headermap_from_js(&ws_response.headers());

        // Read the (small) response body via `arrayBuffer()`.
        let buf = wasm_bindgen_futures::JsFuture::from(
            ws_response
                .array_buffer()
                .map_err(|e| ProxyError::Internal(format!("arrayBuffer() failed: {:?}", e)))?,
        )
        .await
        .map_err(|e| ProxyError::Internal(format!("failed to read response: {:?}", e)))?;
        let resp_bytes = js_sys::Uint8Array::new(&buf).to_vec();

        Ok(RawResponse {
            status,
            headers: resp_headers,
            body: Bytes::from(resp_bytes),
        })
    }
}
