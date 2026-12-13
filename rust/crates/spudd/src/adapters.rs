//! Local newtypes join real ports; no second queue, case store or scheduler.
use crate::{VERSION, fixture::PinnedFixture, object};
use spud_core::{
    CoreResult,
    queue::{
        WorkQueue,
        hooks::{AdmissionHook, SealedDigests},
    },
};
use spud_proto::{Map, Value, types::Timestamp};
use spud_store::{Db, rusqlite::Connection};
use std::{collections::BTreeMap, path::Path};

pub struct QueuePort(pub(crate) WorkQueue);
impl QueuePort {
    pub fn new(queue: WorkQueue) -> Self {
        Self(queue)
    }
}
impl spud_cases::queue::HotQueue for QueuePort {
    fn db_mut(&mut self) -> &mut Db {
        self.0.db_mut()
    }
    fn max_events(&self) -> i64 {
        i64::from(self.0.max_events)
    }
}

pub(crate) struct FixtureNormalizer<'a>(pub &'a PinnedFixture);
impl spud_core::recovery::Normalizer for FixtureNormalizer<'_> {
    fn normalize(&self, record: &Value) -> CoreResult<Map> {
        let mut event = spud_ingest::intake::normalize(record, "wazuh-alert", &self.0.collector)?;
        // Source provenance/identity/severity remain exactly as assigned by ingest.
        event.insert(
            "offline_replay".into(),
            Value::Object(object([("schema", VERSION.into()), ("device_authenticated", false.into())])),
        );
        if let Some(input) = self.0.input {
            event.insert(crate::agent_decide::INPUT_MEMBER.into(), input.into());
        }
        // A case folded from several agent records carries what was folded; its compact form goes
        // where the model reviewer reads the source's own description. A record without it (every
        // case of one record) gives exactly the event it gave before.
        if let Some(Value::Object(fold)) = record.get(crate::fold::FOLD_MEMBER)
            && spud_proto::canonical::to_vec(&Value::Object(fold.clone())).len() <= 16 * 1024
        {
            if let Some(Value::Object(meta)) = event.get_mut("source_metadata") {
                meta.insert("folded".into(), Value::Object(crate::fold::compact(fold)));
            }
            event.insert(crate::fold::FOLD_MEMBER.into(), Value::Object(fold.clone()));
        }
        if self.0.shadow {
            event.insert("shadow_replay".into(), true.into());
        } else {
            event.insert("test_event".into(), true.into());
        }
        if let Some(Value::Array(notes)) = event.get_mut("limitations") {
            notes.push(
                "Hash-pinned offline fixture; no live collection, device authentication or response authority.".into(),
            );
        }
        event.remove("event_id");
        let id = spud_proto::digest::event_id_for(&event);
        event.insert("event_id".into(), id.as_str().into());
        Ok(event)
    }
}

pub(crate) struct NotifyAdmission {
    /// Live state only. An offline state keeps exactly the schema its snapshot format pins,
    /// so the extra inputs' admission history is neither created nor used there.
    pub(crate) native_feeds: bool,
    pub(crate) network_first: bool,
    pub(crate) agent_new_cases_per_window: Option<i64>,
    /// Cases from agent records queue a notification, exactly as a case from the alert file
    /// does. Set by the live loop when `[feeds.agents] cases = "on"`; off otherwise, so a case
    /// decided under `on` and admitted after a switch to `shadow` queues none.
    pub(crate) agent_notify: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// `[publication] role = "live"` (set by the live loop; off by default): a notification is
    /// queued as a real one (not a test one), and a new high or critical case from the native
    /// feeds queues one under the same outbox rules ([`crate::feeds::notify`]). Off: exactly as
    /// before.
    pub(crate) live_messages: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Closing by class in shadow: first appearances, and the decision for a case from agent
    /// records. Required sensor facts and novelty are part of the admission transaction.
    pub(crate) closing: crate::closing::Slot,
    /// Actions in shadow: the decision for a case from agent records. Never fails the admission.
    pub(crate) actions: crate::actions::Slot,
}
impl AdmissionHook for NotifyAdmission {
    fn initialize(&self, conn: &Connection) -> CoreResult<()> {
        spud_notify::schema::initialize(conn).map_err(|e| spud_proto::Rejected::new(e.code()))?;
        if self.native_feeds {
            crate::feeds::initialize(conn)?;
            crate::day_counts::create_queue_tables(conn).map_err(|e| spud_proto::Rejected::new(e.code()))?;
        }
        Ok(())
    }
    fn admit(&self, conn: &Connection, event: &Map, now: Timestamp) -> CoreResult<()> {
        // The day counts the brief reads ([`crate::day_counts`]), in this transaction (live only).
        if self.native_feeds {
            crate::day_counts::case_admitted(conn, event, now.as_f64()).map_err(|e| spud_proto::Rejected::new(e.code()))?;
        }
        if crate::feeds::is_native(event) {
            if !self.native_feeds {
                return Err(spud_proto::Rejected::new("native_feed_live_state_required").into());
            }
            crate::feeds::admission(conn, event, now, self.network_first)?;
            if self.live_messages.load(std::sync::atomic::Ordering::SeqCst) {
                crate::feeds::notify(conn, event, now)?;
            }
            return Ok(());
        }
        if event.get("offline_replay").and_then(|v| v.get("schema")).and_then(Value::as_str) != Some(VERSION)
            || (event.get("test_event") != Some(&Value::Bool(true))
                && event.get("shadow_replay") != Some(&Value::Bool(true)))
        {
            return Err(spud_proto::Rejected::new("offline_event_required").into());
        }
        if crate::agent_decide::is_agent_case(event) {
            // Cases from agent records: the extra inputs' limits first; then, with `cases = "on"`,
            // the very same notification step as a case from the alert file, in this transaction.
            if !self.native_feeds {
                return Err(spud_proto::Rejected::new("agent_case_live_state_required").into());
            }
            let handoff_error = || spud_proto::Rejected::new(crate::agent_decide::HANDOFF_STORE);
            let prepared = crate::agent_decide::admitting(conn, event)?.ok_or_else(handoff_error)?;
            crate::closing::on_sensor_admission(&self.closing, conn, event, &prepared, now)
                .map_err(|_| handoff_error())?;
            crate::agent_decide::admission(conn, event, now, self.agent_new_cases_per_window, &prepared)?;
            // What the action classes would do about it, recorded in this transaction (shadow).
            crate::actions::on_admission(&self.actions, conn, event, prepared.authenticated, now);
            if !self.agent_notify.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(());
            }
        } else {
            crate::closing::on_admission(&self.closing, conn, event, now);
        }
        let alert = spud_ingest::intake::to_alert(event)?;
        // Explicit OFFLINE eligibility mapping: notify's port only admits verified-local
        // signals. We exercise that outbox contract with a test fixture; we never rewrite
        // the retained source provenance and never connect this queue to a live publisher.
        let admission = spud_notify::outbox::Admission {
            provenance: spud_notify::outbox::NOTIFY_PROVENANCE,
            // A trial's notification is a test one (as before); the live system's is real.
            test_event: !self.live_messages.load(std::sync::atomic::Ordering::SeqCst),
            ..spud_notify::outbox::Admission::from(&alert)
        };
        spud_notify::outbox::admit(conn, &admission, now.as_f64()).map_err(|e| spud_proto::Rejected::new(e.code()))?;
        Ok(())
    }
}

pub(crate) struct SegmentDigests;
impl SealedDigests for SegmentDigests {
    fn find_digests(&self, directory: &Path, ids: &[&str]) -> CoreResult<BTreeMap<String, String>> {
        match std::fs::symlink_metadata(directory) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(e.into()),
            Ok(_) => (),
        }
        let reader = spud_cases::segments::SegmentReader::open(directory, None, None)
            .map_err(|e| spud_proto::Rejected::new(e.code()))?;
        reader
            .find_digests(&ids.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
            .map_err(|e| spud_proto::Rejected::new(e.code()).into())
    }
}
