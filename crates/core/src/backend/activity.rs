//! What one request did at its backend, collected for `after_dispatch`.
//!
//! The gateway talks to a backend from several places: the forwarded path, the
//! paginated list, and the raw signed calls behind multipart, copy and batch
//! delete. Each notes its calls on the request's [`BackendActivity`], so
//! [`CompletedRequest`](crate::middleware::CompletedRequest) can report them
//! the same way whichever path ran.

use chrono::{DateTime, Utc};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Shared by the clones one request makes; never held across an await.
#[derive(Clone, Debug, Default)]
pub(crate) struct BackendActivity(Arc<Mutex<Inner>>);

#[derive(Debug, Default)]
struct Inner {
    first_sent: Option<DateTime<Utc>>,
    last_answered: Option<DateTime<Utc>>,
    deleted_keys: Vec<String>,
}

impl BackendActivity {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // Every critical section is a field assignment, so a poisoned lock
        // still holds valid data.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run one backend call. `answered` says whether its result means the
    /// backend responded, which an error response also does.
    pub(crate) async fn call<T>(
        &self,
        call: impl Future<Output = T>,
        answered: impl FnOnce(&T) -> bool,
    ) -> T {
        self.lock().first_sent.get_or_insert_with(Utc::now);
        let result = call.await;
        if answered(&result) {
            self.lock().last_answered = Some(Utc::now());
        }
        result
    }

    /// The keys, as the client named them, of a batch delete about to be sent.
    pub(crate) fn deleting(&self, keys: Vec<String>) {
        self.lock().deleted_keys = keys;
    }

    /// Whether any call got a response.
    pub(crate) fn reached(&self) -> bool {
        self.lock().last_answered.is_some()
    }

    /// From the first call sent to the last response.
    pub(crate) fn elapsed(&self) -> Option<Duration> {
        let inner = self.lock();
        // A clock stepping back gives a negative delta; report zero.
        Some(
            (inner.last_answered? - inner.first_sent?)
                .to_std()
                .unwrap_or_default(),
        )
    }

    pub(crate) fn deleted_keys(&self) -> Vec<String> {
        self.lock().deleted_keys.clone()
    }
}

/// Whether an `object_store` call got a response from the backend. Its errors
/// carry an `HttpError` in their source chain only when the transport failed.
pub(crate) fn object_store_answered<T>(result: &object_store::Result<T>) -> bool {
    let Err(e) = result else { return true };
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(e) = source {
        if e.is::<object_store::client::HttpError>() {
            return false;
        }
        source = e.source();
    }
    true
}

/// The `<Code>` of an S3 (or Azure, or GCS) XML error body, for example
/// `NoSuchKey`. `None` when the body has none.
///
/// Runtimes use it to fill [`ForwardResponse::error_code`](super::ForwardResponse).
pub fn error_code_from_xml(body: &[u8]) -> Option<String> {
    // Codes are short bare words; a longer or stranger one is not a code.
    const MAX_CODE_LEN: usize = 128;
    let body = String::from_utf8_lossy(body);
    let (_, rest) = body.split_once("<Code>")?;
    let (code, _) = rest.split_once("</Code>")?;
    let code = code.trim();
    let valid = !code.is_empty()
        && code.len() <= MAX_CODE_LEN
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    valid.then(|| code.to_string())
}

/// Whether `body` is an S3 `<Error>` document. S3 can answer a copy or a
/// multipart completion 200 and only then fail, so the status alone does not
/// tell. Per-key errors inside another document (a `DeleteResult`) don't count.
pub(crate) fn is_error_document(body: &[u8]) -> bool {
    let body = body.trim_ascii_start();
    let root = match body.strip_prefix(b"<?xml") {
        Some(rest) => match rest.windows(2).position(|w| w == b"?>") {
            // S3 pads a slow response with whitespace after the declaration.
            Some(end) => rest[end + 2..].trim_ascii_start(),
            None => return false,
        },
        None => body,
    };
    root.starts_with(b"<Error>") || root.starts_with(b"<Error ")
}

#[cfg(test)]
mod tests {
    use super::{error_code_from_xml, is_error_document};

    #[test]
    fn only_an_error_root_is_an_error_document() {
        for yes in [
            "<Error><Code>A</Code></Error>",
            "<?xml version=\"1.0\"?>\n  \n<Error><Code>A</Code></Error>",
            " <Error xmlns=\"x\"><Code>A</Code></Error>",
        ] {
            assert!(is_error_document(yes.as_bytes()), "{yes:?}");
        }
        for no in [
            "",
            "<?xml version",
            "<CopyObjectResult/>",
            "<DeleteResult><Error><Code>AccessDenied</Code></Error></DeleteResult>",
        ] {
            assert!(!is_error_document(no.as_bytes()), "{no:?}");
        }
    }

    #[test]
    fn reads_the_code_of_an_error_body() {
        let code = |s: &str| error_code_from_xml(s.as_bytes());
        assert_eq!(
            code("<?xml version=\"1.0\"?>\n<Error><Code>NoSuchKey</Code><Key>a</Key></Error>")
                .as_deref(),
            Some("NoSuchKey")
        );
        for none in [
            "",
            "<html>502</html>",
            "<Code></Code>",
            "<Code>a b</Code>",
            "<Code>cut",
        ] {
            assert_eq!(code(none), None, "{none:?}");
        }
        assert_eq!(code(&format!("<Code>{}</Code>", "x".repeat(129))), None);
    }
}
