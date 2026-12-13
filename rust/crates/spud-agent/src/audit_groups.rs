//! Durable bounded audit boot/serial metadata assembly. Staged state commits
//! with the safe tail cursor; failed admission discards the staged consumer.
use crate::{
    audit::AuditConsumer,
    error::{AgentError, reject},
    event::{AgentEvent, Route, Source},
    tail::{Finish, FinishContext, LineConsumer, LineContext},
};
use spud_proto::{Map, Rejected, Value};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use std::collections::BTreeMap;
const MAX_GROUPS: usize = 256;
const MAX_COMPONENTS: i64 = 32;
pub(crate) const MAX_TURN_SUMMARIES: usize = 16;
#[derive(Clone, PartialEq)]
struct Group {
    serial: String,
    epoch: i64,
    first: i64,
    records: i64,
    start: i64,
    tainted: bool,
    facts: Map,
}
#[derive(PartialEq)]
struct CheckpointView {
    groups: BTreeMap<String, Group>,
    done: Option<(String, i64)>,
    taint_epoch: Option<i64>,
    boot: String,
    boot_known: bool,
}
pub struct AuditGroups {
    id: String,
    boot: String,
    groups: BTreeMap<String, Group>,
    incomplete: u64,
    epoch: Option<i64>,
    done: Option<(String, i64)>,
    taint_new: bool,
    taint_epoch: Option<i64>,
    boot_known: bool,
    capacity: usize,
    now_ms: i64,
    remaining_summaries: usize,
    /// The audit time stamp (ms) of each open group's first record, by serial. Saved beside
    /// the groups in `endpoint_audit_time` (a table of its own, so a build that does not
    /// know it still reads and writes `endpoint_audit` as before); a group without one
    /// (saved by such a build) takes its collection time.
    times: BTreeMap<String, i64>,
}
impl AuditGroups {
    fn view(&self) -> CheckpointView {
        CheckpointView {
            groups: self.groups.clone(),
            done: self.done.clone(),
            taint_epoch: self.taint_epoch,
            boot: self.boot.clone(),
            boot_known: self.boot_known,
        }
    }
    fn checkpoint_if_current(&mut self, db: &Connection, expected: &CheckpointView) -> Result<(), AgentError> {
        // A restart overlap must refuse a stale source view, not replace groups
        // or watermarks committed after the retirement metadata was read.
        if Self::load_inner(db, &self.id, true)?.view() != *expected {
            return Err(reject("audit_state_changed"));
        }
        self.checkpoint(db)
    }
    /// Persist the immutable configured boot binding. Legacy groups from a
    /// removed source can be retired with explicitly unknown boot metadata.
    pub(crate) fn register_source(db: &Connection, id: &str, boot: &str) -> Result<(), AgentError> {
        Self::register(db, id, boot, false)
    }
    /// `follow`: the source learns its boot from the kernel (`boot_id = "auto"`), and a
    /// saved boot that is not `boot` is the boot before a restart of the host. The label
    /// then changes, once no group of the old boot is open (they are closed by the
    /// timeout under the old label, before any collection: [`Self::retire`]); until then
    /// the source waits (`audit_boot_change_pending`). The serial high-water mark goes
    /// with it (serials start again at a boot). Unlike `audit_exec`, this kind does not
    /// look for where the new boot begins in the file: records of the old boot still
    /// unread when the agent starts are labelled with the new boot.
    fn register(db: &Connection, id: &str, boot: &str, follow: bool) -> Result<(), AgentError> {
        spud_proto::types::text::label(id, 48)?;
        spud_proto::types::text::label(boot, 64)?;
        let registered: bool =
            db.query_row("SELECT EXISTS(SELECT 1 FROM endpoint_sources WHERE id=?1)", [id], |r| r.get(0))?;
        if !registered {
            return Err(reject("audit_source_unregistered"));
        }
        let existing: Option<Option<String>> = db
            .query_row("SELECT substr(boot,1,65) FROM endpoint_audit_state WHERE source=?1", [id], |r| r.get(0))
            .optional()?;
        match existing {
            Some(Some(old)) if old != boot && follow => {
                let open: bool =
                    db.query_row("SELECT EXISTS(SELECT 1 FROM endpoint_audit WHERE source=?1)", [id], |r| r.get(0))?;
                if open {
                    return Err(reject("audit_boot_change_pending"));
                }
                db.execute("UPDATE endpoint_audit_state SET boot=?2 WHERE source=?1", params![id, boot])?;
                db.execute("DELETE FROM endpoint_audit_done WHERE source=?1", [id])?;
                crate::state::bump(db, "audit_boot_changes", 1)?;
            }
            Some(Some(old)) if old != boot => return Err(reject("audit_boot_identity_conflict")),
            Some(None) => {
                db.execute("UPDATE endpoint_audit_state SET boot=?2 WHERE source=?1 AND NOT EXISTS(SELECT 1 FROM endpoint_audit WHERE source=?1)",params![id,boot])?;
            }
            None => {
                // Upgrade conservatively from retained malformed-record evidence.
                let taint: Option<i64> =
                    db.query_row("SELECT min(epoch) FROM tail_quarantine WHERE collector_id=?1", [id], |r| r.get(0))?;
                db.execute("INSERT INTO endpoint_audit_state VALUES(?1,?2,?3)", params![id, boot, taint])?;
            }
            _ => {}
        }
        db.execute("UPDATE endpoint_audit_state SET taint_epoch=coalesce(taint_epoch,(SELECT min(epoch) FROM tail_quarantine WHERE collector_id=?1)) WHERE source=?1",[id])?;
        Ok(())
    }
    pub fn load(db: &Connection, id: &str, boot: &str) -> Result<Self, AgentError> {
        Self::register_source(db, id, boot)?;
        Self::load_inner(db, id, false)
    }
    /// [`Self::load`] for a source with `boot_id = "auto"`: `kernel` is this boot's id
    /// (see [`Self::register`] for a changed boot).
    pub fn load_auto(db: &Connection, id: &str, kernel: &str) -> Result<Self, AgentError> {
        Self::register(db, id, kernel, true)?;
        Self::load_inner(db, id, false)
    }
    fn load_inner(db: &Connection, id: &str, allow_unknown_boot: bool) -> Result<Self, AgentError> {
        spud_proto::types::text::label(id, 48)?;
        let (boot, taint_epoch): (Option<String>, Option<i64>) = db.query_row(
            "SELECT substr(boot,1,65),taint_epoch FROM endpoint_audit_state WHERE source=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let boot_known = boot.is_some();
        if !boot_known && !allow_unknown_boot {
            return Err(reject("audit_boot_unresolved"));
        }
        let boot = boot.unwrap_or_else(|| "unresolved".into());
        spud_proto::types::text::label(&boot, 64)?;
        if taint_epoch.is_some_and(|e| e < 0) {
            return Err(reject("audit_state_invalid"));
        }
        let mut st = db.prepare("SELECT substr(serial,1,21),epoch,first_ms,records,start_offset,tainted,substr(facts,1,513) FROM endpoint_audit WHERE source=?1 ORDER BY serial LIMIT 257")?;
        let rows = st.query_map([id], |r| {
            Ok(Group {
                serial: r.get(0)?,
                epoch: r.get(1)?,
                first: r.get(2)?,
                records: r.get(3)?,
                start: r.get(4)?,
                tainted: r.get(5)?,
                facts: {
                    let bytes: Vec<u8> = r.get(6)?;
                    spud_proto::strict::parse(&bytes, &spud_proto::strict::Limits::with_max_bytes(512))
                        .map_err(|_| spud_store::rusqlite::Error::InvalidQuery)?
                        .as_object()
                        .cloned()
                        .ok_or(spud_store::rusqlite::Error::InvalidQuery)?
                },
            })
        })?;
        let mut groups = BTreeMap::new();
        for g in rows {
            let mut g = g?;
            if g.serial.len() > 20
                || g.serial.parse::<u64>().is_err()
                || g.epoch < 0
                || g.first < 0
                || !(1..MAX_COMPONENTS).contains(&g.records)
                || g.start < 0
                || g.facts.iter().any(|(k, v)| {
                    !matches!(k.as_str(), "auid" | "uid" | "euid" | "pid" | "ppid")
                        || v.as_i64().is_none_or(|n| u32::try_from(n).is_err())
                })
            {
                return Err(reject("audit_state_invalid"));
            }
            // Legacy pending groups may predate persistent source uncertainty.
            // Backfilled quarantine must taint those groups too, not only new ones.
            g.tainted |= taint_epoch.is_some();
            groups.insert(g.serial.clone(), g);
        }
        if groups.len() > MAX_GROUPS {
            return Err(reject("audit_state_limit"));
        }
        let others: i64 = db.query_row("SELECT count(*) FROM endpoint_audit WHERE source<>?1", [id], |r| r.get(0))?;
        let capacity = MAX_GROUPS.saturating_sub(usize::try_from(others).unwrap_or(MAX_GROUPS));
        let done = db
            .query_row("SELECT substr(serial,1,21),epoch FROM endpoint_audit_done WHERE source=?1", [id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        if done.as_ref().is_some_and(|(s, e): &(String, i64)| s.len() > 20 || s.parse::<u64>().is_err() || *e < 0) {
            return Err(reject("audit_state_invalid"));
        }
        // A saved time belongs to a group only when it was saved for the same record (the
        // same serial, epoch and offset); a row left by a build that does not keep times
        // and has since reused the serial is ignored.
        let mut times = BTreeMap::new();
        {
            let mut st = db.prepare_cached(
                "SELECT t.serial,t.audit_ms FROM endpoint_audit_time t JOIN endpoint_audit a ON a.source=t.source \
                 AND a.serial=t.serial AND a.epoch=t.epoch AND a.start_offset=t.start_offset WHERE t.source=?1 LIMIT 257",
            )?;
            for row in st.query_map([id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
                let (serial, ms) = row?;
                if ms >= 0 && groups.contains_key(&serial) {
                    times.insert(serial, ms);
                }
            }
        }
        Ok(Self {
            id: id.into(),
            boot,
            groups,
            incomplete: 0,
            epoch: None,
            done,
            taint_new: taint_epoch.is_some(),
            taint_epoch,
            boot_known,
            capacity,
            now_ms: 0,
            remaining_summaries: MAX_TURN_SUMMARIES,
            times,
        })
    }
    pub(crate) fn with_summary_budget(mut self, remaining: usize) -> Result<Self, AgentError> {
        if remaining > MAX_TURN_SUMMARIES {
            return Err(reject("audit_summary_budget"));
        }
        self.remaining_summaries = remaining;
        Ok(self)
    }
    /// The summary of a closed group. Its envelope time is `at`, the audit time stamp of the
    /// group's first record (never later than `now`), or `now` when it has none.
    fn event(
        &mut self,
        g: &Group,
        now: i64,
        reason: &str,
        complete: bool,
        at: Option<i64>,
    ) -> Result<AgentEvent, AgentError> {
        self.remaining_summaries =
            self.remaining_summaries.checked_sub(1).ok_or_else(|| reject("audit_summary_budget"))?;
        let numeric = |s: &str| s.parse::<u64>().unwrap_or(0);
        if self.done.as_ref().is_none_or(|(s, e)| g.epoch > *e || (g.epoch == *e && numeric(&g.serial) > numeric(s))) {
            self.done = Some((g.serial.clone(), g.epoch));
        }
        if !complete {
            self.incomplete = self.incomplete.saturating_add(1);
        }
        AgentEvent::build_at(
            Source::Audit,
            Route::RetainOnly,
            at,
            now,
            Map::from([
                ("collector_id".into(), Value::from(self.id.as_str())),
                ("boot_id".into(), Value::from(self.boot.as_str())),
                ("boot_id_known".into(), Value::Bool(self.boot_known)),
                ("serial".into(), Value::from(g.serial.as_str())),
                ("epoch".into(), Value::from(g.epoch)),
                ("start_offset".into(), Value::from(g.start)),
                ("first_observed_ms".into(), Value::from(g.first)),
                ("records".into(), Value::from(g.records)),
                ("assembly_complete".into(), Value::Bool(complete)),
                ("completion".into(), Value::from(reason)),
                ("process_metadata".into(), Value::Object(g.facts.clone())),
                ("arguments_redacted".into(), Value::Bool(true)),
                ("native_origin_verified".into(), Value::Bool(false)),
            ]),
        )
    }

    /// Bounded metadata-only retirement, independent of opening any source.
    /// Summary admission, pending removal, watermark and loss counters share one
    /// FULL-synchronous spool transaction. Failure leaves the group retryable.
    pub(crate) fn retire(
        db: &Connection,
        sink: &crate::spool::SpoolSink<'_>,
        active: &std::collections::BTreeSet<String>,
        now: i64,
    ) -> Result<usize, AgentError> {
        let candidates = {
            let mut st = db.prepare("SELECT substr(source,1,49),substr(serial,1,21),first_ms FROM endpoint_audit ORDER BY first_ms,source,serial LIMIT 257")?;
            let rows =
                st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?;
            let mut all = Vec::new();
            for row in rows {
                all.push(row?);
            }
            if all.len() > MAX_GROUPS {
                return Err(reject("audit_state_limit"));
            }
            all.into_iter()
                .filter(|(id, _, first)| !active.contains(id) || now < *first || now.saturating_sub(*first) >= 2000)
                .take(MAX_TURN_SUMMARIES)
                .collect::<Vec<_>>()
        };
        let mut retired = 0;
        for (id, serial, _) in candidates {
            spud_proto::types::text::label(&id, 48)?;
            let registered: bool =
                db.query_row("SELECT EXISTS(SELECT 1 FROM endpoint_sources WHERE id=?1)", [&id], |r| r.get(0))?;
            if !registered {
                return Err(reject("audit_source_unregistered"));
            }
            // Old removed-source rows may predate boot metadata. Never invent
            // a real boot identity or open the removed path to recover one.
            db.execute(
                "INSERT OR IGNORE INTO endpoint_audit_state(source,boot,taint_epoch) VALUES(?1,NULL,NULL)",
                [&id],
            )?;
            let mut staged = Self::load_inner(db, &id, true)?;
            let expected = staged.view();
            let g = staged.groups.remove(&serial).ok_or_else(|| reject("audit_state_changed"))?;
            staged.now_ms = now;
            let at = staged.times.remove(&serial);
            let event = staged.event(
                &g,
                now,
                if active.contains(&id) { "timeout_or_restart_clock" } else { "source_retired" },
                false,
                at,
            )?;
            sink.admit_checkpoint(std::slice::from_ref(&event), |tx| staged.checkpoint_if_current(tx, &expected))?;
            retired += 1;
        }
        Ok(retired)
    }
}
impl LineConsumer for AuditGroups {
    fn ready_for_line(&self) -> bool {
        // A line may first retire an interrupted group and then emit an orphan
        // or completed group. Reserve both before reading/advancing its cursor.
        self.remaining_summaries >= 2
    }
    fn consume(&mut self, ctx: &LineContext<'_>, line: &[u8]) -> Result<Vec<AgentEvent>, Rejected> {
        // Even rejected input has a known source gap epoch. Persist uncertainty
        // with that cursor instead of losing it when no group was open.
        self.now_ms = ctx.now_ms;
        self.epoch = Some(ctx.epoch);
        let e = AuditConsumer
            .consume(ctx, line)?
            .into_iter()
            .next()
            .ok_or(Rejected::new("audit_encoding"))?
            .to_value()
            .map_err(|_| Rejected::new("audit_encoding"))?;
        let d = e.get("data").ok_or(Rejected::new("audit_encoding"))?;
        let serial = d
            .get("serial")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(Rejected::new("audit_header"))?
            .to_string();
        let kind = d.get("record_type").and_then(Value::as_str).ok_or(Rejected::new("audit_type"))?;
        // This record's own audit time stamp.
        let line_ms = d.get("audit_time").and_then(Value::as_str).and_then(crate::audit_exec::audit_time_ms);
        let mut events = Vec::new();
        self.now_ms = ctx.now_ms;
        self.epoch = Some(ctx.epoch);
        // A closed serial high-water mark is conservative for unseen reordered
        // components. Existing pending groups may finish out of serial order.
        if !self.groups.contains_key(&serial)
            && self.done.as_ref().is_some_and(|(s, e)| {
                *e == ctx.epoch && serial.parse::<u64>().unwrap_or(0) <= s.parse::<u64>().unwrap_or(0)
            })
        {
            let g = Group {
                serial,
                epoch: ctx.epoch,
                first: ctx.now_ms,
                records: 1,
                start: i64::try_from(ctx.start_offset).unwrap_or(i64::MAX),
                tainted: true,
                facts: Map::new(),
            };
            return self
                .event(&g, ctx.now_ms, "late_component", false, line_ms)
                .map(|e| vec![e])
                .map_err(|_| Rejected::new("audit_encoding"));
        }
        if let Some(g) = self
            .groups
            .get(&serial)
            .filter(|g| g.epoch != ctx.epoch || ctx.now_ms < g.first || ctx.now_ms.saturating_sub(g.first) >= 2000)
            .cloned()
        {
            self.groups.remove(&serial);
            let at = self.times.remove(&serial);
            events.push(
                self.event(
                    &g,
                    ctx.now_ms,
                    if g.epoch != ctx.epoch { "rotation_interrupted" } else { "timeout_or_restart_clock" },
                    false,
                    at,
                )
                .map_err(|_| Rejected::new("audit_encoding"))?,
            );
        }
        if !self.groups.contains_key(&serial) && self.capacity == 0 {
            let g = Group {
                serial,
                epoch: ctx.epoch,
                first: ctx.now_ms,
                records: 1,
                start: i64::try_from(ctx.start_offset).unwrap_or(i64::MAX),
                tainted: true,
                facts: Map::new(),
            };
            return self
                .event(&g, ctx.now_ms, "group_capacity", false, line_ms)
                .map(|e| vec![e])
                .map_err(|_| Rejected::new("audit_encoding"));
        }
        if !self.groups.contains_key(&serial) && self.groups.len() >= self.capacity {
            // Retain an explicit incomplete summary; never silently evict evidence.
            let key = self.groups.keys().next().cloned().ok_or(Rejected::new("audit_state"))?;
            if let Some(g) = self.groups.remove(&key) {
                let at = self.times.remove(&key);
                events.push(
                    self.event(&g, ctx.now_ms, "group_capacity", false, at)
                        .map_err(|_| Rejected::new("audit_encoding"))?,
                );
            }
        }
        if !self.groups.contains_key(&serial)
            && self.done.as_ref().is_some_and(|(s, e)| {
                *e == ctx.epoch && serial.parse::<u64>().unwrap_or(0) <= s.parse::<u64>().unwrap_or(0)
            })
        {
            let g = Group {
                serial,
                epoch: ctx.epoch,
                first: ctx.now_ms,
                records: 1,
                start: i64::try_from(ctx.start_offset).unwrap_or(i64::MAX),
                tainted: true,
                facts: Map::new(),
            };
            events.push(
                self.event(&g, ctx.now_ms, "late_component", false, line_ms)
                    .map_err(|_| Rejected::new("audit_encoding"))?,
            );
            return Ok(events);
        }
        if !self.groups.contains_key(&serial) {
            // A new group: its time is that of its first record.
            match line_ms {
                Some(t) => self.times.insert(serial.clone(), t),
                None => self.times.remove(&serial),
            };
        }
        let mut g = self.groups.remove(&serial).unwrap_or(Group {
            serial: serial.clone(),
            epoch: ctx.epoch,
            first: ctx.now_ms,
            records: 0,
            start: i64::try_from(ctx.start_offset).unwrap_or(i64::MAX),
            tainted: self.taint_new,
            facts: Map::new(),
        });
        for key in ["auid", "uid", "euid", "pid", "ppid"] {
            if let Some(v) = d.get(key) {
                g.facts.insert(key.into(), v.clone());
            }
        }
        g.records = g.records.saturating_add(1);
        if kind == "EOE" || g.records >= MAX_COMPONENTS {
            // EOE alone cannot establish a complete group; require a preceding component.
            let complete = kind == "EOE" && g.records > 1 && g.records <= MAX_COMPONENTS && !g.tainted;
            let at = self.times.remove(&serial);
            events.push(
                self.event(
                    &g,
                    ctx.now_ms,
                    if complete {
                        "eoe"
                    } else if kind == "EOE" {
                        "orphan_eoe"
                    } else {
                        "component_limit"
                    },
                    complete,
                    at,
                )
                .map_err(|_| Rejected::new("audit_encoding"))?,
            );
        } else {
            self.groups.insert(serial, g);
        }
        Ok(events)
    }
    fn rejected(&mut self) {
        self.taint_new = true;
        self.taint_epoch = self.taint_epoch.or(self.epoch).or(Some(0));
        for g in self.groups.values_mut() {
            g.tainted = true;
        }
    }
    fn finish(&mut self, ctx: &FinishContext) -> Result<Finish, AgentError> {
        self.now_ms = ctx.now_ms;
        let keys: Vec<_> = self
            .groups
            .iter()
            .filter(|(_, g)| {
                self.epoch.is_some_and(|e| e != g.epoch)
                    || ctx.now_ms < g.first
                    || ctx.now_ms.saturating_sub(g.first) >= 2000
            })
            .take(self.remaining_summaries)
            .map(|(k, _)| k.clone())
            .collect();
        let mut events = Vec::new();
        for k in keys {
            if let Some(g) = self.groups.remove(&k) {
                let at = self.times.remove(&k);
                events.push(self.event(&g, ctx.now_ms, "timeout_or_restart_clock", false, at)?);
            }
        }
        Ok(Finish { events, hold_offset: None, hold_epoch: None })
    }
    fn checkpoint(&mut self, db: &Connection) -> Result<(), AgentError> {
        let changed = db.execute(
            "UPDATE endpoint_audit_state SET taint_epoch=coalesce(taint_epoch,?2) WHERE source=?1",
            params![self.id, self.taint_epoch],
        )?;
        if changed != 1 {
            return Err(reject("audit_state_changed"));
        }
        db.execute("DELETE FROM endpoint_audit WHERE source=?1", [&self.id])?;
        db.execute("DELETE FROM endpoint_audit_time WHERE source=?1", [&self.id])?;
        for g in self.groups.values() {
            if let Some(t) = self.times.get(&g.serial) {
                db.execute(
                    "INSERT INTO endpoint_audit_time(source,serial,epoch,start_offset,audit_ms) VALUES(?1,?2,?3,?4,?5)",
                    params![self.id, g.serial, g.epoch, g.start, t],
                )?;
            }
            db.execute(
                "INSERT INTO endpoint_audit VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    self.id,
                    g.serial,
                    g.epoch,
                    g.first,
                    g.records,
                    g.start,
                    g.tainted,
                    spud_proto::canonical::to_vec_serialize(&Value::Object(g.facts.clone()))
                        .map_err(|_| reject("audit_state_encoding"))?
                ],
            )?;
        }
        if let Some((serial, epoch)) = &self.done {
            db.execute("INSERT INTO endpoint_audit_done VALUES(?1,?2,?3) ON CONFLICT(source) DO UPDATE SET serial=excluded.serial,epoch=excluded.epoch",params![self.id,serial,epoch])?;
        }
        crate::state::bump(db, "audit_incomplete_groups", self.incomplete)?;
        if self.incomplete > 0 {
            let known: bool =
                db.query_row("SELECT EXISTS(SELECT 1 FROM latches WHERE name='audit_incomplete')", [], |r| r.get(0))?;
            crate::state::latch(db, "audit_incomplete", self.now_ms)?;
            if !known {
                crate::state::bump(db, "fault_transitions", 1)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retirement_rechecks_source_state_inside_the_atomic_spool_transaction() {
        let dir = crate::state::testutil::tmpdir();
        let input = crate::state::testutil::tmpdir();
        let path = input.path().join("audit");
        std::fs::write(&path, b"").unwrap();
        let config = crate::supervisor::Config {
            state_dir: dir.path().into(),
            device: "01".repeat(32),
            epoch: 1,
            policy_digest: "02".repeat(32),
            sources: vec![crate::supervisor::SourceConfig {
                argv_mode: Default::default(),
                id: "a".into(),
                kind: crate::supervisor::Kind::Audit,
                path: Some(path),
                expected_uid: spud_store::fs::current_uid(),
                boot_id: "fixture".into(),
                root: None,
                root_id: String::new(),
                interval_ms: 1000,
                message_text: Vec::new(),
                line_text: false,
                detect: false,
                extra_roots: Vec::new(),
                from_start: false,
                coalesce_seconds: 0,
                box_exec: false,
                secret_watch: None,
                product_logins: Vec::new(),
                journal_reader: Default::default(),
                hash_content: false,
                delivery: Default::default(),
                watch_ports: Vec::new(),
                idle_look_ms: None,
                fanout_hosts: 0,
                fanout_ports: 0,
                record_baseline_and_closing: false,
            }],
            tick_ms: 1000,
            max_records: 16,
            max_bytes: 256 * 1024,
            turn: Default::default(),
            spool: Default::default(),
            blackbox: None,
            keep_local: Vec::new(),
            config_sha256: "03".repeat(32),
            uplink: None,
        };
        let supervisor = crate::supervisor::Supervisor::open(config, 0, Default::default()).unwrap();
        let db = supervisor.db();
        db.execute("INSERT INTO endpoint_audit VALUES('a','1',0,0,1,0,0,?1)", [b"{}".as_slice()]).unwrap();
        let mut staged = AuditGroups::load(db, "a", "fixture").unwrap();
        let expected = staged.view();
        let group = staged.groups.remove("1").unwrap();
        staged.now_ms = 3000;
        let event = staged.event(&group, 3000, "timeout_or_restart_clock", false, None).unwrap();
        // A second supported state writer added work after the original view.
        db.execute("INSERT INTO endpoint_audit VALUES('a','2',0,1000,1,10,0,?1)", [b"{}".as_slice()]).unwrap();
        let sink = crate::spool::SpoolSink::new(
            db,
            spud_wire::ids::DeviceId::parse(&"01".repeat(32)).unwrap(),
            1,
            spud_proto::Sha256Hex::parse(&"02".repeat(32)).unwrap(),
            Default::default(),
        )
        .unwrap();
        assert_eq!(
            sink.admit_checkpoint(&[event], |tx| staged.checkpoint_if_current(tx, &expected)).unwrap_err().code(),
            "audit_state_changed"
        );
        assert_eq!(db.query_row("SELECT count(*) FROM endpoint_audit", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
        assert_eq!(
            db.query_row("SELECT count(*) FROM spool WHERE source='audit'", [], |r| r.get::<_, i64>(0)).unwrap(),
            0
        );
        assert_eq!(crate::state::counter(db, "audit_incomplete_groups").unwrap(), 0);
    }
}
