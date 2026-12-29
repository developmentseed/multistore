//! Server backend using reqwest for raw HTTP and default object_store connector.

use axum::body::HttpBody;
use bytes::Bytes;
use futures::TryStreamExt;
use http::HeaderMap;
use http_body_util::BodyStream;
use multistore::backend::ForwardResponse;
use multistore::backend::{
    build_signer, create_builder, error_code_from_xml, ProxyBackend, RawResponse,
};
use multistore::error::ProxyError;
use multistore::route_handler::ForwardRequest;
use multistore::types::BucketConfig;
use multistore_oidc_provider::{HttpExchange, OidcProviderError};
use object_store::list::PaginatedListStore;
use object_store::signer::Signer;
use std::sync::Arc;

/// Backend for the Tokio/Hyper server runtime.
///
/// Uses reqwest for raw HTTP (multipart operations) and the default
/// object_store HTTP connector for high-level operations.
#[derive(Clone)]
pub struct ServerBackend {
    client: reqwest::Client,
}

impl ServerBackend {
    /// Create a backend with a pooled `reqwest` client.
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::builder()
                .pool_max_idle_per_host(20)
                .build()
                .expect("failed to build reqwest client"),
        }
    }

    /// Access the underlying reqwest client for Forward request execution.
    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }
}

impl Default for ServerBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyBackend for ServerBackend {
    type ResponseBody = reqwest::Response;
    type Body = axum::body::Body;

    async fn forward(
        &self,
        request: ForwardRequest,
        body: axum::body::Body,
    ) -> Result<ForwardResponse<Self::ResponseBody>, ProxyError> {
        let can_fail_in_200 = request.can_fail_in_200();
        let mut req_builder = self
            .client
            .request(request.method.clone(), request.url.as_str());

        for (k, v) in request.headers.iter() {
            req_builder = req_builder.header(k, v);
        }

        // Attach a streaming body for PUT and POST. An empty one is left off: a
        // wrapped stream has no known length, so it would be sent chunked.
        if matches!(request.method, http::Method::PUT | http::Method::POST) && !body.is_end_stream()
        {
            let body_stream = BodyStream::new(body)
                .try_filter_map(|frame| async move { Ok(frame.into_data().ok()) });
            req_builder = req_builder.body(reqwest::Body::wrap_stream(body_stream));
        }

        let backend_resp = req_builder
            .send()
            .await
            .map_err(|e| ProxyError::BackendError(e.to_string()))?;

        let status = backend_resp.status().as_u16();

        let headers = backend_resp.headers().clone();

        let content_length = backend_resp.content_length();

        // Other bodies stream through unread, so their error code is not
        // reported.
        let (body, error_code) = if can_fail_in_200 {
            let bytes = backend_resp
                .bytes()
                .await
                .map_err(|e| ProxyError::BackendError(e.to_string()))?;
            let code = error_code_from_xml(&bytes);
            let mut rebuilt = http::Response::new(bytes);
            *rebuilt.status_mut() = http::StatusCode::from_u16(status)
                .map_err(|e| ProxyError::Internal(e.to_string()))?;
            *rebuilt.headers_mut() = headers.clone();
            (rebuilt.into(), code)
        } else {
            (backend_resp, None)
        };

        Ok(ForwardResponse {
            status,
            headers,
            body,
            content_length,
            error_code,
        })
    }

    fn create_paginated_store(
        &self,
        config: &BucketConfig,
    ) -> Result<Box<dyn PaginatedListStore>, ProxyError> {
        create_builder(config)?.build()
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
            "server: sending raw backend request via reqwest"
        );

        let mut req_builder = self.client.request(method, &url);

        for (key, value) in headers.iter() {
            req_builder = req_builder.header(key, value);
        }

        if !body.is_empty() {
            req_builder = req_builder.body(body);
        }

        let response = req_builder.send().await.map_err(|e| {
            tracing::error!(error = %e, "reqwest raw request failed");
            ProxyError::BackendError(e.to_string())
        })?;

        let status = response.status().as_u16();
        let resp_headers = response.headers().clone();
        let resp_body = response.bytes().await.map_err(|e| {
            ProxyError::BackendError(format!("failed to read raw response body: {}", e))
        })?;

        Ok(RawResponse {
            status,
            headers: resp_headers,
            body: resp_body,
        })
    }
}

/// [`HttpExchange`] implementation using reqwest (native).
#[derive(Clone)]
pub struct ReqwestHttpExchange {
    client: reqwest::Client,
}

impl ReqwestHttpExchange {
    /// Wrap an existing `reqwest` client.
    pub fn new(client: reqwest::Client) -> Self {
        Self { client }
    }
}

impl HttpExchange for ReqwestHttpExchange {
    async fn post_form(
        &self,
        url: &str,
        form: &[(&str, &str)],
    ) -> Result<String, OidcProviderError> {
        let resp = self
            .client
            .post(url)
            .form(form)
            .send()
            .await
            .map_err(|e| OidcProviderError::HttpError(e.to_string()))?;

        resp.text()
            .await
            .map_err(|e| OidcProviderError::HttpError(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::any;

    /// S3 can fail a multipart completion inside a 200. The code must reach
    /// middleware, and the client must still get the body.
    #[tokio::test]
    async fn a_completion_that_fails_in_a_200_reports_its_code() {
        const FAILED: &str = "<Error><Code>InternalError</Code></Error>";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/b/k", listener.local_addr().unwrap());
        let app = axum::Router::new().fallback(any(|| async { FAILED }));
        tokio::spawn(async move { axum::serve(listener, app).await });

        for (method, code) in [
            (http::Method::POST, Some("InternalError")),
            (http::Method::GET, None),
        ] {
            let request = ForwardRequest {
                method,
                url: url.parse().unwrap(),
                headers: HeaderMap::new(),
                request_id: "test".into(),
            };
            let resp = ServerBackend::new()
                .forward(request, axum::body::Body::empty())
                .await
                .unwrap();
            assert_eq!((resp.status, resp.error_code.as_deref()), (200, code));
            assert_eq!(resp.body.text().await.unwrap(), FAILED);
        }
    }
}
