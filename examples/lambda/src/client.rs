//! Lambda backend using reqwest for raw HTTP and default object_store connector.

use bytes::Bytes;
use http::HeaderMap;
use lambda_http::Body;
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

/// Backend for the Lambda runtime.
///
/// Uses reqwest for raw HTTP (multipart operations) and the default
/// object_store HTTP connector for high-level operations.
#[derive(Clone)]
pub struct LambdaBackend {
    client: reqwest::Client,
}

impl LambdaBackend {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::builder()
                .pool_max_idle_per_host(5)
                .build()
                .expect("failed to build reqwest client"),
        }
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }
}

/// Collect a Lambda body into bytes.
pub async fn body_to_bytes(body: Body) -> Result<Bytes, Box<dyn std::error::Error>> {
    match body {
        Body::Empty => Ok(Bytes::new()),
        Body::Text(s) => Ok(Bytes::from(s)),
        Body::Binary(b) => Ok(Bytes::from(b)),
    }
}

impl ProxyBackend for LambdaBackend {
    type ResponseBody = Body;
    type Body = Body;

    async fn forward(
        &self,
        request: ForwardRequest,
        body: Body,
    ) -> Result<ForwardResponse<Self::ResponseBody>, ProxyError> {
        let can_fail_in_200 = request.can_fail_in_200();
        let mut req_builder = self
            .client
            .request(request.method.clone(), request.url.as_str());

        for (k, v) in request.headers.iter() {
            req_builder = req_builder.header(k, v);
        }

        // Attach body for PUT and POST requests
        if matches!(request.method, http::Method::PUT | http::Method::POST) {
            let bytes = body_to_bytes(body)
                .await
                .map_err(|e| ProxyError::Internal(format!("failed to read request body: {e}")))?;
            req_builder = req_builder.body(bytes);
        }

        let backend_resp = req_builder
            .send()
            .await
            .map_err(|e| ProxyError::Internal(format!("forward request failed: {e}")))?;

        let status = backend_resp.status().as_u16();

        let headers = backend_resp.headers().clone();

        let content_length = backend_resp.content_length();

        // Buffer the response body (Lambda doesn't support streaming responses)
        let body_bytes = backend_resp
            .bytes()
            .await
            .map_err(|e| ProxyError::Internal(format!("failed to read backend response: {e}")))?;

        let error_code = (status >= 400 || can_fail_in_200)
            .then(|| error_code_from_xml(&body_bytes))
            .flatten();

        Ok(ForwardResponse {
            status,
            headers,
            body: Body::Binary(body_bytes.to_vec()),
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
            "lambda: sending raw backend request via reqwest"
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
