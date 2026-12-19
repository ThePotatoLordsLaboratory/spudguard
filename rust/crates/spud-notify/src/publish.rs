//! Async ntfy adapter. Only explicit worker calls publish; construction and tests
//! send nothing. Acceptance is publication, never a handset acknowledgement.
use crate::{
    config::{NotifyConfig, read_token, read_topic},
    error::{NotifyError, Result},
    message::OutgoingMessage,
    outbox::PublishOutcome,
};
use rustls::pki_types::pem::PemObject;
use std::sync::Arc;

/// Longest message body sent.
const MAX_BODY_BYTES: usize = 4096;
/// Longest answer read. The provider sends the message back as JSON, which writes one byte of it
/// as up to six (`<` as `\u003c`), beside a topic, a title and a few fields of its own.
const MAX_RESPONSE_BYTES: usize = 32 * 1024;
const _: () = assert!(MAX_RESPONSE_BYTES >= 6 * MAX_BODY_BYTES + 4096);

/// Validate even messages built outside this crate, before reading a topic or opening a request.
/// Keep the wire vocabulary in step with the case, brief, health and test message builders.
fn validate_message(message: &OutgoingMessage) -> Result<()> {
    if message.body.len() > MAX_BODY_BYTES {
        return Err(NotifyError::rejected("notification_body_limit"));
    }
    if message.body.is_empty() || std::str::from_utf8(&message.body).is_err() || message.body.contains(&0) {
        return Err(NotifyError::rejected("notification_body_format"));
    }
    if !(1..=128).contains(&message.title.len())
        || message.title.trim() != message.title
        || !message.title.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
        || !matches!(message.priority, "default" | "high")
        || !matches!(message.tags, None | Some("shield"))
    {
        return Err(NotifyError::rejected("notification_header_format"));
    }
    Ok(())
}

pub struct HttpPublisher {
    config: NotifyConfig,
    client: reqwest::Client,
}
impl HttpPublisher {
    pub fn new(config: NotifyConfig) -> Result<Self> {
        config.validate()?;
        let (pem, _) = spud_store::fs::read_trusted_config(&config.ca_bundle, 1024 * 1024)?;
        let mut roots = rustls::RootCertStore::empty();
        let mut count = 0;
        for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
            if count >= 256 {
                return Err(NotifyError::Transport("notify_ca_budget"));
            }
            roots
                .add(cert.map_err(|_| NotifyError::Transport("notify_ca_invalid"))?)
                .map_err(|_| NotifyError::Transport("notify_ca_invalid"))?;
            count += 1;
        }
        if count == 0 {
            return Err(NotifyError::Transport("notify_ca_invalid"));
        }
        // rustls 0.23.48 deprecated ring for PQ; ring stays pinned for offline reproducible builds without aws-lc-rs/CMake.
        #[allow(deprecated)]
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| NotifyError::Transport("notify_tls"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_millis(config.connect_timeout_ms))
            .timeout(std::time::Duration::from_millis(config.request_timeout_ms))
            .build()
            .map_err(|_| NotifyError::Transport("notify_client"))?;
        Ok(Self { config, client })
    }
    pub async fn publish(&self, message: &OutgoingMessage) -> PublishOutcome {
        match self.attempt(message).await {
            Ok(outcome) => outcome,
            Err(e) => PublishOutcome::Failed { code: e.code() },
        }
    }
    async fn attempt(&self, message: &OutgoingMessage) -> Result<PublishOutcome> {
        validate_message(message)?;
        let topic = read_topic(&self.config.topic_file)?;
        let mut url = self.config.server_url()?;
        url.set_path(topic.expose());
        let mut request = self
            .client
            .post(url)
            .header("Title", message.title)
            .header("Priority", message.priority)
            .body(message.body.clone());
        if let Some(tags) = message.tags {
            request = request.header("Tags", tags);
        }
        if let Some(path) = &self.config.token_file {
            let token = read_token(path)?;
            request = request.bearer_auth(token.expose());
        }
        let response = request.send().await.map_err(|_| NotifyError::Transport("notification_transport_failed"))?;
        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let delay = response
                .headers()
                .get("retry-after")
                .and_then(|h| h.to_str().ok())
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(60)
                .clamp(1, 3600);
            return Ok(PublishOutcome::RateLimited { retry_after_secs: delay });
        }
        if response.status() != reqwest::StatusCode::OK {
            return Err(NotifyError::Transport("notification_http_status"));
        }
        Ok(PublishOutcome::Accepted { message_id: message_id(response).await? })
    }
}

/// The provider's ID in the bounded answer to an accepted message, if it has a valid one.
async fn message_id(mut response: reqwest::Response) -> Result<Option<String>> {
    let mut body = Vec::new();
    while let Some(chunk) =
        response.chunk().await.map_err(|_| NotifyError::Transport("notification_transport_failed"))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(NotifyError::Transport("notification_response_budget"));
        }
        body.extend_from_slice(&chunk);
    }
    let limits = spud_proto::strict::Limits::with_max_bytes(MAX_RESPONSE_BYTES);
    Ok(spud_proto::strict::parse(&body, &limits).ok().and_then(|v| {
        v.get("id")
            .and_then(spud_proto::Value::as_str)
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 128
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
            .map(str::to_owned)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message() -> OutgoingMessage {
        OutgoingMessage { title: "SpudGuard: review needed", priority: "high", tags: None, body: b"Review".to_vec() }
    }

    #[test]
    fn publisher_limits_headers_to_fixed_protocol_values() {
        for title in ["", " title", "title ", "one\r\ntwo", "line\nbreak", "a\tb", "a\0b", "a\x7f", "résumé"] {
            let m = OutgoingMessage { title, ..message() };
            assert_eq!(validate_message(&m).unwrap_err().code(), "notification_header_format");
        }
        const LONG: &str = concat!(
            "0123456789012345678901234567890123456789012345678901234567890123",
            "01234567890123456789012345678901234567890123456789012345678901234"
        );
        assert_eq!(LONG.len(), 129);
        assert!(validate_message(&OutgoingMessage { title: LONG, ..message() }).is_err());
        validate_message(&OutgoingMessage { title: &LONG[..128], ..message() }).unwrap();
        for priority in ["", "high,default", "high\r\n", "high ", "urgent", "5"] {
            let m = OutgoingMessage { priority, ..message() };
            assert_eq!(validate_message(&m).unwrap_err().code(), "notification_header_format");
        }
        for tags in ["", "shield,other", "other", "shield\r\n", "shield\t", " shield"] {
            let m = OutgoingMessage { tags: Some(tags), ..message() };
            assert_eq!(validate_message(&m).unwrap_err().code(), "notification_header_format");
        }
        for priority in ["default", "high"] {
            for tags in [None, Some("shield")] {
                let m = OutgoingMessage { priority, tags, ..message() };
                validate_message(&m).unwrap();
            }
        }
    }

    #[test]
    fn publisher_requires_bounded_utf8_plain_text() {
        for body in [Vec::new(), vec![0xff], b"one\0two".to_vec()] {
            let m = OutgoingMessage { body, ..message() };
            assert_eq!(validate_message(&m).unwrap_err().code(), "notification_body_format");
        }
        let mut m = OutgoingMessage { body: "é".repeat(MAX_BODY_BYTES / 2).into_bytes(), ..message() };
        validate_message(&m).unwrap();
        m.body.push(b'\n');
        assert_eq!(validate_message(&m).unwrap_err().code(), "notification_body_limit");
    }

    /// Offline: an answer made up here.
    fn read(answer: String) -> Result<Option<String>> {
        let response = reqwest::Response::from(axum::http::Response::new(answer));
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(message_id(response))
    }

    /// Audit 15H: an accepted message near the size limit was reported as failed and sent again up
    /// to three times, because the provider's answer, which holds the message, was over its bound.
    #[test]
    fn the_answer_to_the_longest_message_is_read() {
        for byte in ["a", "\n", "\"", "\u{1}"] {
            let message = serde_json::to_string(&byte.repeat(MAX_BODY_BYTES)).unwrap();
            let topic = "t".repeat(160);
            let answer =
                read(format!(r#"{{"id":"fixtureId001","event":"message","topic":"{topic}","message":{message}}}"#));
            assert_eq!(answer.unwrap().as_deref(), Some("fixtureId001"), "{byte:?}");
        }
    }

    #[test]
    fn an_answer_is_bounded_and_its_text_is_not_trusted() {
        let error = read(" ".repeat(MAX_RESPONSE_BYTES + 1)).unwrap_err();
        assert_eq!(error.code(), "notification_response_budget");
        for odd in ["", "not json", r#"{"id":7}"#, r#"{"id":""}"#, r#"{"id":"a\nb"}"#, r#"{"id":"a","id":"b"}"#] {
            assert_eq!(read(odd.to_owned()).unwrap(), None, "{odd}");
        }
        assert_eq!(read(format!(r#"{{"id":"{}"}}"#, "a".repeat(129))).unwrap(), None);
    }
}
