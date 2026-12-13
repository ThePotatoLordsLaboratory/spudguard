//! Explicit publication adapters; construction never sends a request.
use crate::{Error, Result};
use spud_notify::{
    config::NotifyConfig,
    message::OutgoingMessage,
    outbox::{Notifier, PublishOutcome, Transport},
    publish::HttpPublisher,
};
use std::path::Path;

/// Default live behavior remains local outcome recording.
#[derive(Clone, Debug, Default)]
pub enum Publication {
    #[default]
    RecordOnly,
    Publish(NotifyConfig),
}

/// Synchronous boundary shared by the checker and the live outbox.
pub struct HttpTransport(HttpPublisher);
impl HttpTransport {
    pub fn new(config: NotifyConfig) -> Result<Self> {
        Ok(Self(HttpPublisher::new(config)?))
    }
}
impl Transport for HttpTransport {
    fn publish(&self, message: &OutgoingMessage) -> PublishOutcome {
        // Live's caller may already be inside a Tokio runtime. Use a scoped thread
        // rather than nesting block_on there. The publisher bounds each request.
        std::thread::scope(|scope| {
            scope
                .spawn(|| match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    Ok(runtime) => runtime.block_on(self.0.publish(message)),
                    Err(_) => PublishOutcome::Failed { code: "notify_runtime" },
                })
                .join()
                .unwrap_or(PublishOutcome::Failed { code: "notify_worker" })
        })
    }
}

/// Require an owner-only config even though the generic notify loader permits 0644.
pub fn load_config(path: &Path) -> Result<NotifyConfig> {
    let bytes = private_bytes(path)?;
    match path.extension().and_then(|s| s.to_str()) {
        Some("json") => Ok(NotifyConfig::from_json(&bytes)?),
        Some("toml") => Ok(NotifyConfig::from_toml(&bytes)?),
        _ => Err(Error::new("notify_config_format")),
    }
}
pub(crate) fn private_bytes(path: &Path) -> Result<Vec<u8>> {
    if !path.is_absolute() {
        return Err(Error::new("notify_absolute_path"));
    }
    Ok(spud_store::fs::read_private_file_bounded(path, 65536, spud_store::fs::ModeRule::ExactlyOwnerRw)?)
}

/// `[publication] role` of the site file: whose messages this manager sends (2026-12-02).
/// `trial` (absent: exactly the messages before, byte for byte) or `live` (the system the owner
/// relies on, after the swap from the old system).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// A trial's messages: titled [`TRIAL_TITLE`], with the test text and priority.
    #[default]
    Trial,
    /// The live system's: titled [`LIVE_TITLE`], with the text and priority `spud-notify` gives a
    /// real high or critical message; a new high or critical case from the gateway device, the
    /// storage servers' audit or the flow collector queues one too.
    Live,
}
impl Role {
    pub fn code(self) -> &'static str {
        match self {
            Role::Trial => "trial",
            Role::Live => "live",
        }
    }
    /// The title of every message this role sends.
    pub fn title(self) -> &'static str {
        match self {
            Role::Trial => TRIAL_TITLE,
            Role::Live => LIVE_TITLE,
        }
    }
}
/// The title of a trial's messages (as before).
pub const TRIAL_TITLE: &str = "[shadow] SpudGuard review needed";
/// The title of the live system's messages.
pub const LIVE_TITLE: &str = "SpudGuard: review needed";
/// The start is refused with this code when the site says live and nothing can be sent.
pub const LIVE_WITHOUT_CONFIG: &str = "publication_live_without_config";

/// `[publication]` of the site file. An older manager refuses the section (unknown key).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationSection {
    #[serde(default)]
    pub role: Role,
}

/// A site that says live and a start that can send nothing do not go together: refused, so such
/// a manager never runs quietly with no message reaching anyone.
pub fn check_role(role: Role, publication: &Publication) -> Result<()> {
    match (role, publication) {
        (Role::Live, Publication::RecordOnly) => Err(Error::new(LIVE_WITHOUT_CONFIG)),
        _ => Ok(()),
    }
}

/// The publishing transport, with the title of the role in force: the site's, or the one an admin
/// switched to from the console (Wave 30B, [`crate::console_changes::modes`]). The role is read
/// for each message, so a switch titles the very next one.
pub struct ShadowTransport {
    inner: Box<dyn Transport>,
    live: std::sync::atomic::AtomicBool,
}
impl ShadowTransport {
    pub fn new(inner: Box<dyn Transport>, role: Role) -> Self {
        ShadowTransport { inner, live: std::sync::atomic::AtomicBool::new(role == Role::Live) }
    }
    /// The role messages are titled with from now on.
    pub fn set_role(&self, role: Role) {
        self.live.store(role == Role::Live, std::sync::atomic::Ordering::SeqCst);
    }
    /// The role in force.
    pub fn role(&self) -> Role {
        if self.live.load(std::sync::atomic::Ordering::SeqCst) { Role::Live } else { Role::Trial }
    }
}
impl Transport for ShadowTransport {
    fn publish(&self, message: &OutgoingMessage) -> PublishOutcome {
        let mut message = message.clone();
        message.title = self.role().title();
        self.inner.publish(&message)
    }
}
pub type ShadowNotifier = Notifier<ShadowTransport>;

impl crate::runtime::Manager {
    /// Uses the existing claim/finish machinery; never opens a second database handle.
    ///
    /// `elapsed` says how many seconds have passed since `now` was read. It is asked again for
    /// each time `publish_one` reads its clock, so the time it finishes a batch with is read
    /// after the request, not before it: a request that outlasts the batch's lease
    /// (`spud_notify::outbox::LEASE_SECONDS`) is refused as `stale_notification_attempt`
    /// instead of being recorded under a lease that ran out. Only whole seconds are added, so a
    /// request that takes less than one second finishes at exactly `now`, as before.
    pub(crate) fn publish_shadow(
        &mut self,
        notifier: &mut ShadowNotifier,
        now: spud_proto::types::Timestamp,
        elapsed: &mut dyn FnMut() -> f64,
    ) -> Result<spud_notify::outbox::PublishReport> {
        let base = now.as_f64();
        notifier.publish_one(self.queue.0.db_mut(), &mut || base + elapsed().max(0.0).floor()).map_err(Into::into)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use spud_notify::outbox::{Admission, NOTIFY_PROVENANCE, PublishStatus};
    use spud_proto::types::{EventId, Severity, Timestamp};
    use std::{cell::Cell, rc::Rc};

    /// A manager with one urgent notification waiting, and a notifier whose request moves a
    /// shared clock on by `request_seconds` (a slow provider), recording each message.
    fn rig(request_seconds: f64) -> (tempfile::TempDir, crate::runtime::Manager, ShadowNotifier, Rc<Cell<f64>>) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("offline-manager-publication");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let manager = crate::runtime::Manager::open(&state).unwrap();
        let id = EventId::parse(&format!("evt-{:064x}", 1)).unwrap();
        let admission =
            Admission { event_id: &id, provenance: NOTIFY_PROVENANCE, severity: Severity::High, observed_at: 1000.0, test_event: false };
        spud_notify::outbox::admit(manager.queue.0.db(), &admission, 1000.0).unwrap();
        let elapsed = Rc::new(Cell::new(0.0));
        let clock = Rc::clone(&elapsed);
        let slow = move |_: &OutgoingMessage| {
            clock.set(clock.get() + request_seconds);
            PublishOutcome::Accepted { message_id: None }
        };
        let notifier = spud_notify::outbox::Notifier::new(ShadowTransport::new(Box::new(slow), Role::Trial));
        (dir, manager, notifier, elapsed)
    }

    #[test]
    fn a_request_that_outlasts_its_lease_is_refused_as_stale() {
        let (_dir, mut manager, mut notifier, elapsed) = rig(spud_notify::outbox::LEASE_SECONDS + 1.0);
        let now = Timestamp::from_secs_f64(1000.0).unwrap();
        let error = manager.publish_shadow(&mut notifier, now, &mut || elapsed.get()).unwrap_err();
        assert_eq!(error.code(), "stale_notification_attempt");
        // Not recorded as published: the row is still the outbox's to send again.
        assert_eq!(spud_notify::outbox::health(manager.queue.0.db()).unwrap().published.unwrap_or(0), 0);
    }

    #[test]
    fn a_request_within_its_lease_is_published_at_the_time_it_finished() {
        let (_dir, mut manager, mut notifier, elapsed) = rig(0.4);
        let now = Timestamp::from_secs_f64(1000.0).unwrap();
        let report = manager.publish_shadow(&mut notifier, now, &mut || elapsed.get()).unwrap();
        assert_eq!(report.status, PublishStatus::Published);
        assert_eq!(spud_notify::outbox::health(manager.queue.0.db()).unwrap().published, Some(1));
    }
}
