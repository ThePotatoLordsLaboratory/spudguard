//! "Send a test": one labelled message to see whether the provider accepts it.
//!
//! Rules:
//! - **The provider accepting it is not the phone receiving it.** A receipt always says
//!   `phone_delivery_verified: false`; [`crate::probe`] is what can verify a phone.
//! - It is not an alert. The message says so, and nothing is written: no outbox, no request
//!   budget, no health record.
//! - Neither the topic nor a token appears in a receipt, an error or `Debug`. Nor does the
//!   provider's message id: it is the provider's text.

use crate::config::{NotifyConfig, read_token, read_topic};
use crate::error::{NotifyError, Result};
use crate::message::OutgoingMessage;
use crate::outbox::{NotificationHealth, PublishOutcome, Transport};
use serde::Serialize;

/// Longest label, in bytes (it is ASCII).
pub const MAX_LABEL_BYTES: usize = 32;

const TITLE: &str = "TEST: SpudGuard";
const BODY: &str = "[TEST] SpudGuard notification check. Not an alert or incident.";

/// How the one request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TestNotificationOutcome {
    /// The provider took the message. Says nothing about the phone.
    Accepted,
    /// The provider asked to wait.
    RateLimited {
        /// For how long.
        retry_after_secs: u32,
    },
    /// Not sent.
    Failed {
        /// Static, log-safe code.
        code: &'static str,
    },
}

/// What one test showed. Only [`send_test_notification`] makes one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct TestNotificationReceipt {
    /// How it ended.
    pub outcome: TestNotificationOutcome,
    /// The provider took the message.
    pub provider_accepted: bool,
    /// Always false: a person has to look at the phone.
    pub phone_delivery_verified: bool,
    /// One sentence for the operator.
    pub summary: String,
}

/// The label goes into a message that may cross a public server.
fn label_ok(label: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&label.len())
        && label.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'.' | b'-'))
}

/// Publish one test message through `transport`, which must be the one that publishes to the
/// `topic_file` of `cfg`. `label` is at most [`MAX_LABEL_BYTES`] of `[A-Za-z0-9 _.-]`.
///
/// `Ok` means the request was made, whatever came of it. Errors: the configuration and credential
/// codes, and `test_notification_label`; nothing was sent then.
pub fn send_test_notification(
    cfg: &NotifyConfig,
    transport: &dyn Transport,
    label: Option<&str>,
) -> Result<TestNotificationReceipt> {
    if !label.is_none_or(label_ok) {
        return Err(NotifyError::rejected("test_notification_label"));
    }
    cfg.validate()?;
    // Only that both can be read: the transport reads them again itself.
    drop(read_topic(&cfg.topic_file)?);
    if let Some(path) = &cfg.token_file {
        drop(read_token(path)?);
    }

    let body = match label {
        Some(label) => format!("{BODY} Label: {label}"),
        None => BODY.to_owned(),
    };
    let message = OutgoingMessage { title: TITLE, priority: "default", tags: None, body: body.into_bytes() };
    let (outcome, summary) = match transport.publish(&message) {
        PublishOutcome::Accepted { .. } => (
            TestNotificationOutcome::Accepted,
            "The notification provider accepted the test. Check your phone: SpudGuard cannot see whether it arrived."
                .to_owned(),
        ),
        PublishOutcome::RateLimited { retry_after_secs } => (
            TestNotificationOutcome::RateLimited { retry_after_secs },
            format!("The notification provider is busy. Nothing was sent; try again in {retry_after_secs} seconds."),
        ),
        PublishOutcome::Failed { code } => (
            TestNotificationOutcome::Failed { code },
            format!("The test was not accepted ({code}). Check the notification settings and the network."),
        ),
    };
    Ok(TestNotificationReceipt {
        outcome,
        provider_accepted: outcome == TestNotificationOutcome::Accepted,
        phone_delivery_verified: NotificationHealth::PHONE_DELIVERY_VERIFIED,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    const TOPIC: &str = "synthetic-topic-0123456789";
    const TOKEN: &str = "tk_synthetic0123456789";

    struct Lab {
        dir: tempfile::TempDir,
        cfg: NotifyConfig,
        sent: RefCell<Vec<OutgoingMessage>>,
    }

    impl Lab {
        fn new() -> Self {
            let mode = std::fs::Permissions::from_mode(0o700);
            let dir = tempfile::Builder::new().permissions(mode).tempdir().unwrap();
            let topic = Self::secret(dir.path(), "topic", TOPIC);
            let mut cfg = NotifyConfig::with_topic_file(topic);
            cfg.token_file = Some(Self::secret(dir.path(), "token", TOKEN));
            Self { dir, cfg, sent: RefCell::default() }
        }

        fn secret(dir: &Path, name: &str, text: &str) -> PathBuf {
            let path = dir.join(name);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            path
        }

        fn send(&self, label: Option<&str>, outcome: PublishOutcome) -> Result<TestNotificationReceipt> {
            let transport = |m: &OutgoingMessage| {
                self.sent.borrow_mut().push(m.clone());
                outcome.clone()
            };
            send_test_notification(&self.cfg, &transport, label)
        }
    }

    fn accepted() -> PublishOutcome {
        PublishOutcome::Accepted { message_id: Some(TOPIC.to_owned()) }
    }

    #[test]
    fn acceptance_is_not_phone_delivery() {
        let lab = Lab::new();
        let cases = [
            (accepted(), TestNotificationOutcome::Accepted, true),
            (
                PublishOutcome::RateLimited { retry_after_secs: 90 },
                TestNotificationOutcome::RateLimited { retry_after_secs: 90 },
                false,
            ),
            (
                PublishOutcome::Failed { code: "notification_http_status" },
                TestNotificationOutcome::Failed { code: "notification_http_status" },
                false,
            ),
        ];
        for (given, outcome, ok) in cases {
            let receipt = lab.send(None, given).unwrap();
            assert_eq!((receipt.outcome, receipt.provider_accepted), (outcome, ok));
            assert!(!receipt.phone_delivery_verified);
            let shown = format!("{receipt:?} {} {}", receipt.summary, serde_json::to_string(&receipt).unwrap());
            assert!(!shown.contains(TOPIC) && !shown.contains(TOKEN), "{shown}");
        }
        assert_eq!(lab.sent.borrow().len(), 3, "one request each");
    }

    #[test]
    fn the_message_says_that_it_is_a_test_and_leaves_nothing_behind() {
        let lab = Lab::new();
        lab.send(None, accepted()).unwrap();
        lab.send(Some("Desk phone_2.b-1"), accepted()).unwrap();
        let sent = lab.sent.borrow();
        assert_eq!(sent[0].body, b"[TEST] SpudGuard notification check. Not an alert or incident.");
        assert_eq!(
            sent[1].body,
            b"[TEST] SpudGuard notification check. Not an alert or incident. Label: Desk phone_2.b-1"
        );
        assert!(sent.iter().all(|m| m.title.starts_with("TEST") && m.priority == "default"));
        let mut names: Vec<_> = std::fs::read_dir(lab.dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        names.sort();
        assert_eq!(names, ["token", "topic"], "no ledger");
    }

    #[test]
    fn a_label_is_short_and_plain() {
        let lab = Lab::new();
        assert!(lab.send(Some(&"a".repeat(32)), accepted()).is_ok());
        for bad in ["", "a\nb", "a\rb", "a\tb", "a\0b", "a/b", "caf\u{e9}", "<b>", "\u{202e}a", "a:b", &"a".repeat(33)] {
            assert_eq!(lab.send(Some(bad), accepted()).unwrap_err().code(), "test_notification_label", "{bad:?}");
        }
        assert_eq!(lab.sent.borrow().len(), 1, "a refusal sends nothing");
    }

    #[test]
    fn a_configuration_that_cannot_work_sends_nothing() {
        let mut lab = Lab::new();
        std::fs::set_permissions(&lab.cfg.topic_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(lab.send(None, accepted()).unwrap_err().code(), "notification_credential_permissions");
        lab.cfg.topic_file = lab.dir.path().join("absent");
        assert_eq!(lab.send(None, accepted()).unwrap_err().code(), "notification_credential_missing");
        lab.cfg.server = "http://ntfy.example.test".into();
        assert_eq!(lab.send(None, accepted()).unwrap_err().code(), "notify_server_url");
        assert!(lab.sent.borrow().is_empty());
    }

    #[test]
    fn a_token_that_cannot_be_used_sends_nothing() {
        let mut lab = Lab::new();
        let token = lab.cfg.token_file.clone().unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(lab.send(None, accepted()).unwrap_err().code(), "notification_credential_permissions");
        Lab::secret(lab.dir.path(), "token", "not a token");
        assert_eq!(lab.send(None, accepted()).unwrap_err().code(), "notification_credential_format");
        Lab::secret(lab.dir.path(), "token", TOKEN);
        let link = lab.dir.path().join("link");
        std::os::unix::fs::symlink(&token, &link).unwrap();
        lab.cfg.token_file = Some(link);
        assert_eq!(lab.send(None, accepted()).unwrap_err().code(), "notification_credential_permissions");
        lab.cfg.token_file = Some(lab.dir.path().join("absent"));
        assert_eq!(lab.send(None, accepted()).unwrap_err().code(), "notification_credential_missing");
        assert!(lab.sent.borrow().is_empty());
        // None is needed.
        lab.cfg.token_file = None;
        assert!(lab.send(None, accepted()).is_ok());
    }
}
