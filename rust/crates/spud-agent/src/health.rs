//! Durable loss reporting. Admission precedes marking a gap reported, so crashes
//! replay the same identity and cannot erase counters or loss evidence.
use crate::{
    error::AgentError,
    event::{AgentEvent, EventSink, Route, Source, uint},
};
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, OptionalExtension, params};

/// The `gap` event that reports one gap row (its id covers the row id, so it is unique).
fn gap_event(row: &GapRow) -> Result<AgentEvent, AgentError> {
    let (id, source, collector, reason, at, new_ref) = row;
    // Every string here came from local validated source configuration/static codes.
    let mut data = Map::from([
        ("gap_id".into(), Value::from(*id)),
        ("source".into(), Value::from(source.as_str())),
        ("collector_id".into(), Value::from(collector.as_str())),
        ("reason".into(), Value::from(reason.as_str())),
    ]);
    // A journal gap says where its reader resumed: `resume_mode` and, when the resumption
    // is time-bounded, `resume_since_s` (Unix seconds; earlier records are not read again).
    // Absent on rows written before this field, so their event (and id) is unchanged.
    if source == "journal"
        && let Some(r) = new_ref.as_deref().and_then(crate::journal::Resume::from_ref)
    {
        data.insert("resume_mode".into(), Value::from(r.mode.as_str()));
        if let Some(since) = r.since_s {
            data.insert("resume_since_s".into(), Value::from(since));
        }
    }
    // An over-long tail line skipped says its size in bytes, newline included.
    if source == "tail"
        && reason == crate::tail::OVERSIZED_LINE_SKIPPED
        && let Some(n) = new_ref.as_deref().and_then(|r| r.parse::<u64>().ok())
    {
        data.insert("line_bytes".into(), uint(n));
    }
    AgentEvent::build(Source::Gap, Route::RetainOnly, *at, data)
}
type GapRow = (i64, String, String, String, i64, Option<String>);
fn gap_rows(db: &Connection, sql: &str, limit: usize) -> Result<Vec<GapRow>, AgentError> {
    let mut stmt = db.prepare_cached(sql)?;
    let rows = stmt
        .query_map([limit as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}
/// The spool sequence an event was stored under, if the spool holds it.
fn spool_seq(db: &Connection, event: &AgentEvent) -> Result<Option<i64>, AgentError> {
    Ok(db
        .prepare_cached("SELECT seq FROM spool WHERE event_id=?1")?
        .query_row([event.id().as_str()], |r| r.get(0))
        .optional()?)
}

/// Report up to `max_records` unreported gap rows as `gap` events (retain-only, on the
/// control lane), then mark them reported with the spool sequence of their event, so
/// that the acknowledgement of that sequence deletes them
/// ([`crate::state::release_acknowledged_gaps`]). Also resolves up to `max_records` rows
/// an earlier agent marked reported without a sequence: one whose event the spool still
/// holds gets its sequence; one whose event the spool no longer holds was acknowledged
/// (the spool drops a record only then) and is released now.
pub fn report_gaps(db: &Connection, sink: &mut dyn EventSink, max_records: usize) -> Result<usize, AgentError> {
    if !(1..=64).contains(&max_records) {
        return Err(crate::error::reject("health_batch_limit"));
    }
    let legacy = gap_rows(
        db,
        "SELECT id,source,collector_id,reason,observed_ms,new_ref FROM gaps WHERE reported=1 AND report_seq IS NULL ORDER BY id LIMIT ?1",
        max_records,
    )?;
    let mut released = 0u64;
    for row in legacy {
        let id = row.0;
        match spool_seq(db, &gap_event(&row)?)? {
            Some(seq) => {
                db.execute("UPDATE gaps SET report_seq=?2 WHERE id=?1", params![id, seq])?;
            }
            None => released += db.execute("DELETE FROM gaps WHERE id=?1", [id])? as u64,
        }
    }
    crate::state::bump(db, "gap_rows_released", released)?;
    let rows = gap_rows(
        db,
        "SELECT id,source,collector_id,reason,observed_ms,new_ref FROM gaps WHERE reported=0 ORDER BY id LIMIT ?1",
        max_records,
    )?;
    let mut events = Vec::new();
    let mut ids = Vec::new();
    for row in rows {
        events.push(gap_event(&row)?);
        ids.push(row.0);
    }
    if events.is_empty() {
        return Ok(0);
    }
    sink.admit(&events)?;
    for (id, event) in ids.iter().zip(&events) {
        // 0: the sink was not this spool, so no acknowledgement will ever cover it.
        let seq = spool_seq(db, event)?.unwrap_or(0);
        db.execute("UPDATE gaps SET reported=1,report_seq=?2 WHERE id=?1", params![id, seq])?;
    }
    Ok(ids.len())
}
/// Health sequence never advances when its sink refuses admission.
pub fn heartbeat(db: &Connection, sink: &mut dyn EventSink, now_ms: i64) -> Result<(), AgentError> {
    let sequence = crate::state::sequence(db, "health")?
        .checked_add(1)
        .ok_or_else(|| crate::error::reject("sequence_overflow"))?;
    let latches = crate::state::latches(db)?.into_iter().map(Value::from).collect();
    let data = Map::from([
        ("sequence".into(), uint(sequence)),
        ("latched_conditions".into(), Value::Array(latches)),
        ("budget_measured".into(), Value::Bool(false)),
    ]);
    sink.admit(&[AgentEvent::build(Source::Health, Route::RetainOnly, now_ms, data)?])?;
    crate::state::set_sequence(db, "health", sequence)?;
    Ok(())
}
/// Dedicated retain-only health records. The parent must route this source onto
/// the health transport channel; this crate never creates alerts/AI cases.
/// Enforced encoded budgets: heartbeat <=1 KiB, rich report <=4 KiB.
pub fn runtime_report(
    db: &Connection,
    sink: &mut dyn EventSink,
    now: i64,
    rich: bool,
    config: &str,
) -> Result<(), AgentError> {
    runtime_report_inner(db, sink, now, rich, config, true, None, None, None)
}

/// [`runtime_report`], including local black-box ring summary when configured.
pub fn runtime_report_with_blackbox(
    db: &Connection,
    sink: &mut dyn EventSink,
    now: i64,
    rich: bool,
    config: &str,
    blackbox: Option<&crate::blackbox::BlackboxSummary>,
    projection_failures: Option<(u64, u64)>,
) -> Result<(), AgentError> {
    runtime_report_inner(db, sink, now, rich, config, true, blackbox, projection_failures, None)
}

/// [`runtime_report_with_blackbox`] with the sensor's own load ([`crate::self_load`]):
/// `rss_bytes` (whole bytes) and `cpu_millicores` (whole thousandths of a core), each only
/// when known. Both are whole numbers because the record carries no fractions (the v2 event
/// encoding and the manager's decoder refuse them). They are the newest members and give way
/// first: in the short record `cpu_millicores` then `rss_bytes` before anything else (the
/// box's checkpoint included), coming back only where they fit once the others have given way,
/// so they never cost the record another member; in the rich record before the box's detail.
#[allow(clippy::too_many_arguments)]
pub fn runtime_report_with_load(
    db: &Connection,
    sink: &mut dyn EventSink,
    now: i64,
    rich: bool,
    config: &str,
    blackbox: Option<&crate::blackbox::BlackboxSummary>,
    projection_failures: Option<(u64, u64)>,
    load: Option<&crate::self_load::SelfLoad>,
) -> Result<(), AgentError> {
    runtime_report_inner(db, sink, now, rich, config, true, blackbox, projection_failures, load)
}

/// [`runtime_report`]; `new_members: false` leaves out the newer members
/// (`fault_recovered`, `latch_recovered`, `fim_loss_causes`, `fim_loss_roots`,
/// `fim_loss_last`), so a test can show what they cost the members a manager reads.
#[cfg(test)]
pub(crate) fn runtime_report_with(
    db: &Connection,
    sink: &mut dyn EventSink,
    now: i64,
    rich: bool,
    config: &str,
    new_members: bool,
) -> Result<(), AgentError> {
    runtime_report_inner(db, sink, now, rich, config, new_members, None, None, None)
}

#[allow(clippy::too_many_arguments)]
fn runtime_report_inner(
    db: &Connection,
    sink: &mut dyn EventSink,
    now: i64,
    rich: bool,
    config: &str,
    new_members: bool,
    blackbox: Option<&crate::blackbox::BlackboxSummary>,
    projection_failures: Option<(u64, u64)>,
    load: Option<&crate::self_load::SelfLoad>,
) -> Result<(), AgentError> {
    let sequence = crate::state::sequence(db, "runtime_health")?
        .checked_add(1)
        .ok_or_else(|| crate::error::reject("sequence_overflow"))?;
    let latched = crate::state::latch_rows(db, 256)?;
    // This record's place in the order of faults and evidence: once admitted, it is evidence
    // for a `health_incomplete` latched before it was built ([`crate::recovery`]).
    let built_ord = crate::state::order_now(db)?;
    let mut data = Map::from([
        ("channel".into(), Value::from("health")),
        ("sequence".into(), uint(sequence)),
        ("rich".into(), Value::Bool(rich)),
        ("config_sha256".into(), Value::from(config)),
        ("fault_latched".into(), Value::Bool(!latched.is_empty())),
        // Beside it: how many conditions are latched, when the newest was last seen, and how
        // many have retired (quiet for 24 hours of running). The rich record lists them.
        ("latched_count".into(), Value::from(latched.len())),
        ("latch_last_ms".into(), latched.iter().map(|l| l.last_ms).max().map(Value::from).unwrap_or(Value::Null)),
        ("latches_retired".into(), uint(crate::state::counter(db, "latches_retired")?)),
        ("source_failures".into(), uint(crate::state::counter(db, "source_failures")?)),
        ("health_admission_failures".into(), uint(crate::state::counter(db, "health_admission_failures")?)),
        ("budget_measured".into(), Value::Bool(false)),
    ]);
    // Whether the condition behind every latched fault is over ([`crate::recovery`]): false
    // when one is known not recovered, true only when every one is known recovered, absent
    // otherwise (nothing latched, or one the sensor cannot answer for). It
    // changes nothing about the latches: `fault_latched` and the counts stay as they are.
    if new_members && let Some(all) = crate::recovery::all_recovered(db, &latched)? {
        data.insert("fault_recovered".into(), Value::Bool(all));
    }
    // Backlog and loss on every heartbeat, so an unreachable manager is
    // visible as growth here (once delivery resumes) rather than silence.
    let (count, bytes, oldest): (i64, i64, Option<i64>) =
        db.query_row("SELECT count(*),coalesce(sum(bytes),0),min(admitted_ms) FROM spool", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    let gaps = crate::state::gaps_recorded(db)?;
    data.insert("backlog_records".into(), Value::from(count));
    data.insert("backlog_bytes".into(), Value::from(bytes));
    data.insert("backlog_oldest_ms".into(), oldest.map(Value::from).unwrap_or(Value::Null));
    data.insert("gaps_recorded".into(), uint(gaps));
    data.insert("spool_full_refusals".into(), uint(crate::state::counter(db, "spool_full_refusals")?));
    data.insert("uplink_attempt_failures".into(), uint(crate::state::counter(db, "uplink_attempt_failures")?));
    // Records with a time of their own (native journal, audit): how many were more than five
    // minutes old when collected (a backlog read late), and how many had a time after their
    // collection (a clock stepped back), replaced by the collection time.
    for name in TIME_COUNTERS {
        data.insert(name.into(), uint(crate::state::counter(db, name)?));
    }
    // The native journal reader's losses, summed; the rich record names each.
    let mut native = Map::new();
    let mut native_faults = 0u64;
    for (counter, key, loss) in NATIVE_JOURNAL_COUNTERS {
        let n = crate::state::counter(db, counter)?;
        if loss {
            native_faults = native_faults.saturating_add(n);
        }
        if n > 0 {
            native.insert(key.into(), uint(n));
        }
    }
    data.insert("journal_native_faults".into(), uint(native_faults));
    // Collection backlog (supervisor turns): how many sources are behind, the
    // largest byte backlog and the oldest unread age, plus budget exhaustion.
    let backlog = backlog_rows(db)?;
    let behind = backlog.values().filter(|b| b.0).count();
    let max_bytes = backlog.values().filter_map(|b| b.1).max().map(cap_bytes);
    let max_age = backlog.values().filter_map(|b| b.2).max().map(cap_age);
    data.insert("collect_sources_behind".into(), Value::from(behind));
    data.insert("collect_backlog_max_bytes".into(), max_bytes.map(Value::from).unwrap_or(Value::Null));
    data.insert("collect_oldest_unread_max_s".into(), max_age.map(Value::from).unwrap_or(Value::Null));
    data.insert("turn_budget_exhausted".into(), uint(crate::state::counter(db, "turn_budget_exhausted")?));
    // How long the source longest over its lag bound has been over it (null: none). A
    // source over it for five minutes is failing (`source_lagging`).
    let over = lag_since(db)?.map(|since| cap_age(now.saturating_sub(since)));
    data.insert("collect_lag_over_bound_s".into(), over.map(Value::from).unwrap_or(Value::Null));
    if let Some(bb) = blackbox
        && bb.enabled
    {
        // D4/D6: the box's chain head, fill and state, under 200 bytes.
        data.insert("bb".into(), crate::blackbox::heartbeat_value(bb));
    }
    // The sensor's own memory and processor use, each only when known.
    if let Some(load) = load {
        if let Some(bytes) = load.rss_bytes {
            data.insert("rss_bytes".into(), uint(bytes));
        }
        if let Some(millis) = load.cpu_millicores() {
            data.insert("cpu_millicores".into(), uint(millis));
        }
    }
    if rich {
        if let Some((counter_failures, storage_failures)) = projection_failures {
            let name = crate::audit_exec::BOX_EXEC_DROPPED;
            if let Ok(dropped) = crate::state::counter(db, name)
                && dropped > 0
            {
                data.insert(name.into(), uint(dropped));
            }
            if counter_failures > 0 {
                data.insert("box_exec_accounting_failures".into(), uint(counter_failures));
            }
            if storage_failures > 0 {
                data.insert("box_exec_storage_failures".into(), uint(storage_failures));
            }
        }
        // At most 16 stable IDs, bounded at registration. Compact arrays bound
        // the report even with maximum IDs and 64-bit cumulative counters.
        let mut st = db.prepare("SELECT id,status,progress,binding FROM endpoint_sources ORDER BY id LIMIT 16")?;
        let rows = st.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?))
        })?;
        let details = detail_rows(db)?;
        // Each entry is `(row, is ok)`; see the shape documented in units/spud-agent.service.
        let mut sources: Vec<(Vec<Value>, bool)> = Vec::new();
        for row in rows {
            let (id, status, progress, binding) = row?;
            let offset: Option<i64> = db
                .query_row("SELECT offset FROM tail_cursors WHERE collector_id=?1", [&id], |r| r.get(0))
                .optional()?;
            let gaps: Option<i64> =
                db.query_row("SELECT gaps FROM tail_cursors WHERE collector_id=?1", [&id], |r| r.get(0)).optional()?;
            let cursor: Option<String> =
                db.query_row("SELECT cursor FROM journal_state WHERE stream=?1", [&id], |r| r.get(0)).optional()?;
            let cursor_digest = cursor
                .map(|c| Value::from(spud_proto::digest::sha256_hex(c.as_bytes()).to_string()))
                .unwrap_or(Value::Null);
            // Compact: the age is non-null exactly when the source is behind.
            let (_, behind_bytes, age) = backlog.get(&id).copied().unwrap_or((false, None, None));
            let detail = details.get(&id).filter(|_| !matches!(status.as_str(), "ok" | "new" | "retired")).cloned();
            let is_ok = status == "ok";
            let mut entry = vec![
                Value::from(id),
                Value::from(status),
                Value::from(progress),
                Value::from(offset.unwrap_or(0)),
                Value::from(gaps.unwrap_or(0)),
                cursor_digest,
                behind_bytes.map(cap_bytes).map(Value::from).unwrap_or(Value::Null),
                age.map(cap_age).map(Value::from).unwrap_or(Value::Null),
                Value::from(kind_code(&binding)),
            ];
            // Only a source that is failing and has something to say gets a tenth member.
            if let Some(d) = detail {
                entry.push(Value::from(d));
            }
            sources.push((entry, is_ok));
        }
        let mut omitted = 0u64;
        data.insert("spool_records".into(), Value::from(count));
        data.insert("spool_bytes".into(), Value::from(bytes));
        data.insert("audit_incomplete_groups".into(), uint(crate::state::counter(db, "audit_incomplete_groups")?));
        data.insert("journal_gaps".into(), uint(crate::state::counter(db, "gaps_journal")?));
        // Fixed helper scope. `all` is every retained boot and rotated journal
        // file the account may read, system and users' own (not current-boot-only;
        // `system` was the scope of earlier builds). `agent` means the
        // allowlist is applied here: journalctl is not given per-field matches.
        // Per audit_exec source with `coalesce_seconds` (absent when it was never on):
        // `[id, tracked identities, untracked (table full, sent in full), summaries
        // sent, repeats counted]`.
        let coalesce = crate::audit_coalesce::health_rows(db)?;
        if !coalesce.is_empty() {
            let rows = coalesce
                .into_iter()
                .map(|(id, t, u, s, r)| {
                    Value::Array(vec![Value::from(id), Value::from(t), Value::from(u), Value::from(s), Value::from(r)])
                })
                .collect();
            data.insert("audit_coalesce".into(), Value::Array(rows));
        }
        if !native.is_empty() {
            data.insert("journal_native".into(), Value::Object(native));
        }
        // FIM event losses ("lost and recovered" apart from a fault) and folders without a
        // watch (see units/spud-agent.service, section on the health record).
        fim_keys(db, &mut data)?;
        fim_scan_open(db, &mut data, now)?;
        if !new_members {
            for key in ["fim_loss_causes", "fim_loss_roots", "fim_loss_last", "fim_coverage", "fim_scan_open"] {
                data.remove(key);
            }
        }
        // The holes that lack coverage, by name (added to the record in the loop below,
        // where they are the first to give way).
        let (mut hole_list, mut hole_rest) = hole_list(db)?;
        // The package logs (`dpkg_log`, `pacman_log` sources), when any is configured.
        package_keys(db, &mut data)?;
        let named_holes = !hole_list.is_empty() || hole_rest > 0;
        data.insert("journal_scope".into(), Value::from(crate::journal_helper::PRODUCTION_SCOPE.as_str()));
        data.insert("journal_prefilter".into(), Value::from("agent"));
        // How each native journal reader last started, `[id, mode, since seconds or null]`
        // (modes: cursor, since_last_delivered, max_lookback, now, retained). Absent when no
        // reader has started; dropped before any source entry if the record would not fit.
        let resumes: Vec<Value> = crate::state::journal_resumes(db, MAX_RESUME_ENTRIES)?
            .into_iter()
            .map(|(id, mode, since)| {
                Value::Array(vec![Value::from(id), Value::from(mode), since.map(Value::from).unwrap_or(Value::Null)])
            })
            .collect();
        if !resumes.is_empty() {
            data.insert("journal_resume".into(), Value::Array(resumes));
        }
        // Each latched condition, the most recently seen first: `[code, first seen ms, last
        // seen ms, times seen, running seconds quiet since]`. It retires when the last
        // reaches 86400. Then the retired ones, the most recent first: `[code, first seen ms,
        // last seen ms, times seen, retired ms]`.
        let latch_entry = |l: &crate::state::LatchRow, last: Value| {
            Value::Array(vec![
                Value::from(l.name.as_str()),
                Value::from(l.first_ms),
                Value::from(l.last_ms),
                uint(l.count),
                last,
            ])
        };
        let latch_list: Vec<Value> = latched
            .iter()
            .take(MAX_LATCH_ENTRIES)
            .map(|l| latch_entry(l, Value::from(cap_age(l.mark_ms))))
            .collect();
        data.insert("latches".into(), Value::Array(latch_list));
        // Beside the list (not in its entries, whose five members a manager reads exactly):
        // for each listed condition, whether it recovered, `{code: true|false}`.
        let mut recovered = Map::new();
        // Only the conditions the sensor can answer for ([`crate::recovery`]: recovered, not
        // recovered, or nothing).
        for l in latched.iter().take(MAX_LATCH_ENTRIES) {
            if let Some(answer) = crate::recovery::recovered(db, l)? {
                recovered.insert(l.name.clone(), Value::Bool(answer));
            }
        }
        // Absent when nothing is latched, as `fault_recovered` is.
        let mut recovered = (new_members && !recovered.is_empty()).then_some(recovered);
        let mut history: Vec<Value> = crate::state::latch_history(db, MAX_HISTORY_ENTRIES)?
            .iter()
            .map(|l| latch_entry(l, Value::from(l.mark_ms)))
            .collect();
        if let Some(bb) = blackbox
            && bb.enabled
        {
            let st = &bb.stats;
            let text = |v: &Option<String>| v.as_deref().map_or(Value::Null, Value::from);
            let mut bmap = Map::from([
                ("state".into(), Value::from(bb.state)),
                ("segments".into(), uint(bb.segments)),
                ("bytes".into(), uint(bb.bytes)),
                ("max_bytes".into(), uint(bb.max_bytes)),
                ("report_percent".into(), uint(u64::from(bb.report_percent))),
                ("floor_bytes".into(), uint(bb.floor_bytes)),
                ("records".into(), uint(bb.records)),
                ("buffered_records".into(), uint(bb.buffered_records)),
                ("pause_reason".into(), text(&bb.pause_reason)),
                ("dropped_full".into(), uint(st.dropped_full)),
                ("dropped_paused".into(), uint(st.dropped_paused)),
                ("unflushed_lost".into(), uint(st.unflushed_lost)),
                ("cleared_segments".into(), uint(st.cleared_segments)),
                ("local_cleared_segments".into(), uint(st.local_cleared_segments)),
                ("overwritten_segments".into(), uint(st.overwritten_segments)),
                ("last_removal".into(), text(&st.last_removal)),
                ("clears_refused".into(), uint(st.clears_refused)),
                ("last_clear_refusal".into(), text(&st.last_clear_refusal)),
                ("torn_tails".into(), uint(st.torn_tails)),
                ("vanished_segments".into(), uint(st.vanished_segments)),
                ("altered_segments".into(), uint(st.altered_segments)),
                ("unclean_starts".into(), uint(st.unclean_starts)),
                ("pulls_completed".into(), uint(bb.pulls_completed)),
                ("pulls_refused".into(), uint(bb.pulls_refused)),
                ("pull_active".into(), Value::Bool(bb.pull_active)),
            ]);
            if let Some(oldest) = bb.oldest_ms {
                bmap.insert("oldest_ms".into(), crate::event::int(oldest));
            }
            if let Some(newest) = bb.newest_ms {
                bmap.insert("newest_ms".into(), crate::event::int(newest));
            }
            data.insert("blackbox".into(), Value::Object(bmap));
        }
        // Keep the record inside the gateway's 4096-byte limit whatever the sources hold:
        // first the free-text details go (last source first), then entries of healthy
        // sources, then any entries, last first. Each dropped entry is counted in
        // `sources_omitted`, which is present only when something was dropped.
        loop {
            if named_holes {
                data.insert("fim_watch_hole_list".into(), Value::Array(hole_list.clone()));
                data.insert("fim_watch_hole_list_rest".into(), uint(hole_rest));
            }
            data.insert("latch_history".into(), Value::Array(history.clone()));
            if let Some(r) = &recovered {
                data.insert("latch_recovered".into(), Value::Object(r.clone()));
            }
            data.insert(
                "sources".into(),
                Value::Array(sources.iter().map(|(row, _)| Value::Array(row.clone())).collect()),
            );
            if omitted > 0 {
                data.insert("sources_omitted".into(), uint(omitted));
            }
            if AgentEvent::build(Source::Health, Route::RetainOnly, now, data.clone())?.encoded().len() <= 4096 {
                break;
            }
            // The order in which members give way. The sensor's own load first of all
            // (`cpu_millicores`, then `rss_bytes`: read by no running manager). The newer members go first, before
            // anything an older manager reads (it reads none of them), so they never cost it a
            // named hole, a retired condition or a source: `fim_loss_roots`, `fim_loss_last`,
            // `fim_loss_causes`, `latch_recovered`, `fault_recovered` when it is true, then `fim_coverage` cut to `roots_not_whole`
            // alone, then `fim_scan_open`, then `fim_coverage` removed. A `fault_recovered` that is false never
            // gives way: a manager that reads it takes
            // "absent" as "the sensor does not say" and judges by what it sees now, so shedding
            // a false would turn "not recovered" into "reporting"; sensors are upgraded only after
            // a manager that reads it. Then the older order, unchanged.
            if data.remove("cpu_millicores").is_some() || data.remove("rss_bytes").is_some() {
                // The sensor's own load: the newest members, read by no running manager.
            } else if blackbox.is_some() && data.remove("blackbox").is_some() {
                // Local ring detail gives way before existing rich fields.
            } else if blackbox.is_some() && data.remove("bb").is_some() {
            } else if data.remove("fim_loss_roots").is_some() {
                // Where, before why.
            } else if data.remove("fim_loss_last").is_some() {
                // `fim_loss_causes` still says why.
            } else if data.remove("fim_loss_causes").is_some() {
                // The counters of the same names stay in the state.
            } else if recovered.take().is_some() {
                // `fault_recovered` still says whether all recovered.
                data.remove("latch_recovered");
            } else if data.get("fault_recovered") == Some(&Value::Bool(true)) {
                data.remove("fault_recovered");
            } else if let Some(Value::Object(c)) = data.get_mut("fim_coverage")
                && c.len() > 1
            {
                // Cut to what matters most: how many roots are not whole now.
                c.retain(|k, _| k == "roots_not_whole");
            } else if data.remove("fim_scan_open").is_some() {
                // Small; `fim_coverage`'s count still says how many roots are not whole.
            } else if data.remove("fim_coverage").is_some() {
                // Last of the new members, before anything a manager already reads.
            } else if hole_list.pop().is_some() {
                // The named holes go first, last first, into the rest count: the counts in
                // `fim_watch_holes` still say how many, and no older key gives way for them.
                hole_rest = hole_rest.saturating_add(1);
            } else if history.pop().is_some() {
                // The oldest retired condition goes first: it is history.
            } else if let Some((row, _)) = sources.iter_mut().rev().find(|(row, _)| row.len() > SOURCE_FIELDS) {
                row.truncate(SOURCE_FIELDS);
            } else if data.remove("package_index").is_some() {
                // Context for file changes; the records themselves say what was found.
            } else if data.remove("package_logs").is_some() {
                // Context for file changes; the sources' own entries still say they work.
            } else if data.remove("journal_resume").is_some() {
                // Before any source entry: the entries say more.
            } else if data.remove("fim_reader").is_some() {
                // The holes and the latch still say what the reader leaves uncovered.
            } else if data.remove("fim_watch_holes").is_some() {
                // Before any source entry; the latches still say a watch is missing.
            } else if data.remove("journal_native").is_some() {
                // The sum stays in `journal_native_faults`; the entries say which source fails.
            } else if let Some(i) = sources.iter().rposition(|(_, ok)| *ok).or(sources.len().checked_sub(1)) {
                sources.remove(i);
                omitted += 1;
            } else {
                break;
            }
        }
    }
    let mut e = AgentEvent::build(Source::Health, Route::RetainOnly, now, data.clone())?;
    // The short record over its limit (only with every counter near its largest): the new
    // member first, when it is true; then, as before, `journal_native_faults` (the rich record
    // carries both). A false `fault_recovered` is never shed (see the rich record's order
    // above); if it still does not fit, `budget_measured` goes, which is always false here,
    // is read by no manager, and stays in the rich record.
    // E4: a box's heartbeat value that has no room in the short record goes up as its own
    // small control record in the same turn, so every heartbeat still carries the checkpoint.
    // The sensor's own load goes before all of these: `cpu_millicores`, then `rss_bytes`. It
    // comes back below when the record has room for it once the others have given way, so it
    // never costs the record another member.
    let mut load_shed = Vec::new();
    for member in ["cpu_millicores", "rss_bytes"] {
        if !rich && e.encoded().len() > 1024 && let Some(value) = data.remove(member) {
            load_shed.push((member, value));
            e = AgentEvent::build(Source::Health, Route::RetainOnly, now, data.clone())?;
        }
    }
    let mut bb_alone = None;
    if blackbox.is_some() && !rich && e.encoded().len() > 1024 && let Some(bb) = data.remove("bb") {
        e = AgentEvent::build(Source::Health, Route::RetainOnly, now, data.clone())?;
        // B-1: each occurrence has its own number, taken durably before admission, so a
        // quiet box's next heartbeat never repeats this one's identity (a crash only skips one).
        let n = crate::state::sequence(db, "blackbox_heartbeat")?.checked_add(1).ok_or_else(|| crate::error::reject("sequence_overflow"))?;
        crate::state::set_sequence(db, "blackbox_heartbeat", n)?;
        let alone = Map::from([
            ("kind".into(), Value::from(crate::blackbox::HEARTBEAT_KIND)),
            ("n".into(), uint(n)),
            ("bb".into(), bb),
        ]);
        bb_alone = Some(AgentEvent::build(Source::Blackbox, Route::RetainOnly, now, alone)?);
    }
    if !rich && e.encoded().len() > 1024 && data.get("fault_recovered") == Some(&Value::Bool(true)) {
        data.remove("fault_recovered");
        e = AgentEvent::build(Source::Health, Route::RetainOnly, now, data.clone())?;
    }
    if !rich && e.encoded().len() > 1024 && data.remove("journal_native_faults").is_some() {
        e = AgentEvent::build(Source::Health, Route::RetainOnly, now, data.clone())?;
    }
    if !rich && e.encoded().len() > 1024 && data.remove("budget_measured").is_some() {
        e = AgentEvent::build(Source::Health, Route::RetainOnly, now, data.clone())?;
    }
    // The load that gave way, back in where it now fits (the box's value went up on its own,
    // say): `rss_bytes` first, then `cpu_millicores`.
    for (member, value) in load_shed.into_iter().rev() {
        data.insert(member.into(), value);
        let with = AgentEvent::build(Source::Health, Route::RetainOnly, now, data.clone())?;
        if with.encoded().len() <= 1024 {
            e = with;
        } else {
            data.remove(member);
        }
    }
    if e.encoded().len() > if rich { 4096 } else { 1024 } {
        return Err(crate::error::reject("health_size_limit"));
    }
    match bb_alone {
        Some(bb) => sink.admit(&[e, bb])?,
        None => sink.admit(&[e])?,
    };
    crate::state::set_sequence(db, "runtime_health", sequence)?;
    crate::state::note_evidence(db, "evidence_health", built_ord)?;
    Ok(())
}

/// The counters of records with a time of their own, in every health record.
pub const TIME_COUNTERS: [&str; 4] =
    ["collected_old_journal", "collected_old_audit", "time_clamped_journal", "time_clamped_audit"];

/// The native journal reader's counters in the health record:
/// `(local counter, key in the rich record's `journal_native` object, counted in
/// every record's `journal_native_faults`)`. The object holds only the counters above
/// zero and is absent when all are zero. All are cumulative since the state was made.
///
/// | key | meaning |
/// |---|---|
/// | `files_broken` | journal files left out as damaged (a live file: after its re-checks failed) |
/// | `files_skipped` | journal files that could not be opened or read (counted once per file) |
/// | `files_retried` | re-checks of a live file that looked damaged (not a loss by itself) |
/// | `live_set_aside` | times a live file failed every re-check; the source is failing meanwhile |
/// | `bad_entries` | entries whose item list was unreadable (skipped, as journalctl skips them) |
/// | `bad_fields` | fields whose data object was unreadable (left out of their entry) |
/// | `oversize_lines` | entries (or helper lines) over the 64 KiB line bound: each is a `journal_truncated` gap |
/// | `fallback` | switches from the native reader to journalctl |
/// | `fallback_incompatible_flag`, `fallback_entry_items`, `fallback_layout`, `fallback_too_many_files` | why it switched |
/// | `helper_recycles` | planned restarts of the journalctl helper at the end of its lifetime (10 minutes) or after 4 MiB streamed; up to six an hour is normal, and six an hour with no record read is the silent source's pattern |
/// | `silent` | times a journal source became `journal_source_silent`: the journal was written and the source read nothing for 30 minutes ([`crate::journal_silence`]) |
pub const NATIVE_JOURNAL_COUNTERS: [(&str, &str, bool); 14] = [
    ("journal_native_files_broken", "files_broken", true),
    ("journal_native_files_skipped", "files_skipped", true),
    ("journal_native_files_retried", "files_retried", false),
    ("journal_native_live_set_aside", "live_set_aside", false),
    ("journal_native_bad_entries", "bad_entries", true),
    ("journal_native_bad_fields", "bad_fields", true),
    ("journal_oversize_lines", "oversize_lines", true),
    ("journal_native_fallback", "fallback", true),
    ("journal_native_incompatible_flag", "fallback_incompatible_flag", false),
    ("journal_native_entry_items", "fallback_entry_items", false),
    ("journal_native_layout", "fallback_layout", false),
    ("journal_native_too_many_files", "fallback_too_many_files", false),
    ("journal_helper_recycles", "helper_recycles", false),
    (crate::journal_silence::SILENT, "silent", false),
];

/// Latched conditions listed in a rich record (the most recently seen).
const MAX_LATCH_ENTRIES: usize = 8;
/// Retired conditions listed in a rich record (the most recently retired).
const MAX_HISTORY_ENTRIES: usize = 4;
/// Journal readers whose last start a rich record lists.
const MAX_RESUME_ENTRIES: usize = 4;

/// Members of a rich `sources` entry without the optional detail.
const SOURCE_FIELDS: usize = 9;

/// The wire name of a source kind from its registry binding, which starts with
/// the kind's `Debug` name (`NativeJournal` is `native_journal`).
fn kind_code(binding: &str) -> String {
    let name = binding.split('|').next().unwrap_or("");
    if name.is_empty() || name.len() > 24 || !name.bytes().all(|b| b.is_ascii_alphabetic()) {
        return "unknown".into();
    }
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

/// The rich record's FIM keys. An event loss (`fim_inotify_overflow`,
/// `fim_dirty_overflow`, `fim_watch_invalidated`) latches `fim_loss` only when it is not
/// followed by a completed re-read of every folder it touched ([`crate::fim_watch`]):
///
/// | key | meaning |
/// |---|---|
/// | `fim_loss_recovered` | event losses followed by a completed re-read of every affected folder (cumulative; losses close together count as one) |
/// | `fim_loss_recovered_last_ms` | time of the last such loss (null: none yet) |
/// | `fim_loss_reread_done_ms` | when the re-read that recovered it finished (null: none yet) |
/// | `fim_loss_unrecovered` | event losses latched as `fim_loss` because their re-read ended truncated, took over an hour, or the sensor stopped first (cumulative) |
/// | `fim_loss_open_ms` | time of the first loss whose re-read is still under way (null: none) |
/// | `fim_device_renumbered` | entries seen again under another device number with nothing else changed since the sensor's start (no record sent for them; a restart that renumbers a filesystem shows here as one number); absent when none |
/// | `fim_reader` | the root reader (`spud-rootwatch`, `docs/ROOT-READER.md`), once it was found on this machine: `state` (`ok`, `missing`, `stale`, `refused`), `code` (why refused), `age_s` (how old its state file was at the last check; null: none read), `roots` (roots it covers now), `omitted` (entries it left out or did not hash, by its bounds). Absent when it was never installed |
/// | `fim_watch_hole_list`, `fim_watch_hole_list_rest` | the holes of the reasons that are a real lack of coverage (all but `absent` and `covered_by_reader`), named: up to 32 `[root_id, folder or null, reason]` (a fourth member `true` when the folder text was cut or not UTF-8) and how many were not named; see [`hole_list`]. Absent when there is none. The first to give way when the record would not fit |
/// | `fim_loss_causes`, `fim_loss_roots`, `fim_loss_last` | why `fim_loss` was latched since it last retired: count by reason, the root of the most recent occurrence by reason, the latest reason and its time ([`fim_loss_causes`]); absent when nothing is counted |
/// | `fim_watch_holes` | folders without a watch now, by reason: `absent` (not on this machine; not a fault), `unresolvable`, `failed`, `capacity`, `covered_by_reader` (read through the root reader instead: not a hole in coverage), `reader_missing`, `reader_stale`, `reader_refused` (a folder the reader would cover, denied to this account, while the reader cannot be used); absent when there is none. A folder this account may not read (`unresolvable` or `failed` for want of permission) is listed here at every start, has one gap row in all, and latches nothing: no `fim_loss`, no `source_loss`. A hole ends only when its folder is watched, covered by the reader, or gone (counted in `fim_watch_hole_gone`) |
fn fim_keys(db: &Connection, data: &mut Map) -> Result<(), AgentError> {
    data.insert("fim_loss_recovered".into(), uint(crate::state::counter(db, "fim_loss_recovered")?));
    data.insert("fim_loss_unrecovered".into(), uint(crate::state::counter(db, "fim_loss_unrecovered")?));
    let renumbered = crate::state::counter(db, crate::fim_watch::DEVICE_RENUMBERED)?
        .saturating_sub(crate::state::counter(db, crate::fim_watch::DEVICE_RENUMBERED_AT_START)?);
    if renumbered > 0 {
        data.insert("fim_device_renumbered".into(), uint(renumbered));
    }
    let has = |t: &str| -> Result<bool, AgentError> {
        Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)", [t], |r| r.get(0))?)
    };
    let (open, last, done): (Option<i64>, Option<i64>, Option<i64>) = if has("fim_loss_state")? {
        db.query_row("SELECT open_ms,recovered_last_ms,reread_done_ms FROM fim_loss_state WHERE id=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?
        .unwrap_or((None, None, None))
    } else {
        (None, None, None)
    };
    let or_null = |v: Option<i64>| v.map(Value::from).unwrap_or(Value::Null);
    data.insert("fim_loss_recovered_last_ms".into(), or_null(last));
    data.insert("fim_loss_reread_done_ms".into(), or_null(done));
    data.insert("fim_loss_open_ms".into(), or_null(open));
    if has("fim_watch_holes")? {
        let mut holes = Map::new();
        let mut st = db.prepare("SELECT reason,count(*) FROM fim_watch_holes GROUP BY reason ORDER BY reason LIMIT 16")?;
        for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (reason, n) = row?;
            let key = reason.strip_prefix("fim_watch_").unwrap_or(&reason).to_owned();
            if matches!(
                key.as_str(),
                "absent"
                    | "unresolvable"
                    | "failed"
                    | "capacity"
                    | "covered_by_reader"
                    | "reader_missing"
                    | "reader_stale"
                    | "reader_refused"
            ) {
                holes.insert(key, Value::from(n));
            }
        }
        if !holes.is_empty() {
            data.insert("fim_watch_holes".into(), Value::Object(holes));
        }
    }
    if has("fim_reader_state")? {
        type Row = (String, Option<String>, Option<i64>, i64, i64, i64);
        let row: Option<Row> = db
            .query_row("SELECT status,code,written_ms,checked_ms,roots,omitted FROM fim_reader_state WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
            })
            .optional()?;
        if let Some((status, code, written, checked, roots, omitted)) = row {
            let mut m = Map::new();
            let known = ["ok", "missing", "stale", "refused", "not_installed"];
            let status = known.iter().find(|k| **k == status).copied().unwrap_or("unknown");
            m.insert("state".into(), Value::from(status));
            if let Some(c) = code.filter(|c| c.len() <= 40 && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')) {
                m.insert("code".into(), Value::from(c.as_str()));
            }
            m.insert("age_s".into(), written.map_or(Value::Null, |w| Value::from(checked.saturating_sub(w).max(0) / 1000)));
            m.insert("roots".into(), Value::from(roots.max(0)));
            m.insert("omitted".into(), Value::from(omitted.max(0)));
            data.insert("fim_reader".into(), Value::Object(m));
        }
    }
    if has("fim_loss_causes")? {
        fim_loss_causes(db, data)?;
    }
    fim_coverage(db, data)?;
    Ok(())
}

/// The rich record's `fim_scan_open`: a scan of the file watch open longer
/// than [`crate::fim_watch::SCAN_OPEN_TELL_MS`] (10 minutes), so that coverage does not look
/// whole only because the scan that would say otherwise has not finished:
/// `{"open_s": <seconds>, "root_id": "<the root's own id, or null>"}`. Absent otherwise.
fn fim_scan_open(db: &Connection, data: &mut Map, now: i64) -> Result<(), AgentError> {
    if !crate::state::has_column(db, "fim_watch_now", "scan_started_ms")? {
        return Ok(());
    }
    let row: Option<(Option<String>, Option<i64>)> = db
        .prepare_cached("SELECT scan_root, scan_started_ms FROM fim_watch_now WHERE id=1")?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((root, Some(started))) = row else { return Ok(()) };
    let open = now.saturating_sub(started);
    if open <= crate::fim_watch::SCAN_OPEN_TELL_MS {
        return Ok(());
    }
    let root = root
        .filter(|r| !r.is_empty() && r.len() <= 24 && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        .map_or(Value::Null, |r| Value::from(r.as_str()));
    data.insert(
        "fim_scan_open".into(),
        Value::Object(Map::from([("root_id".into(), root), ("open_s".into(), Value::from(open / 1000))])),
    );
    Ok(())
}

/// Largest file count `fim_coverage` gives (the file watch's own entry bound).
const MAX_COVERAGE_FILES: i64 = crate::fim_watch::MAX_BASELINE_ENTRIES as i64;

/// The rich record's `fim_coverage`: what the file watch does not cover NOW, with
/// or without a latch. Absent when every watched root's newest finished scan was whole (a
/// healthy machine's record does not change by one byte):
/// `{"roots_not_whole": N, "by_cause": {"cut_short": n, "unread": n, "content_unread": n,
/// "reader_deferred": n, "hash_unfinished": n, "walk_unfinished": n}, "content_unread_files": n, "reader_deferred_files": n}`.
/// `roots_not_whole`: roots whose newest finished scan was not whole (`fim_roots.last_scan_whole
/// = 0`), as written by this very run of the sensor (`coverage_run` equal to this run's number,
/// taken at the file watch's start: what an earlier run, an older build or a restored state file
/// left is not known, so not counted until this run's own scan of that root; every root is
/// scanned at a start); a root that left the pack is cleared at start and not counted.
/// `by_cause`: of those, how many had each cause at that scan (a root can count under several;
/// only causes above zero are listed): `cut_short` (a listing or scan cut short by a bound),
/// `unread` (a read that failed), `content_unread` (content that could not be read where a hash
/// is expected), `reader_deferred` (entries the root reader put off), `hash_unfinished` (the scan
/// reached its limit, 30 minutes of step time after it started, with its walk complete but
/// hashes it owned not finished), `walk_unfinished` (the scan reached that limit before its walk
/// was complete: paths it did not reach are not judged, none is called removed). The two file counts
/// are those of the newest scans, summed over the roots, each at most 4,096 (the entry bound).
/// Replaced by each root's next finished scan, so it clears by itself when coverage is back.
fn fim_coverage(db: &Connection, data: &mut Map) -> Result<(), AgentError> {
    if !crate::state::has_column(db, "fim_roots", "coverage_run")? {
        return Ok(());
    }
    let mut st = db.prepare_cached(
        "SELECT coalesce(last_scan_causes,0),coalesce(last_scan_content_unread,0),coalesce(last_scan_reader_deferred,0)
           FROM fim_roots WHERE last_scan_whole = 0
             AND coverage_run = (SELECT run_ord FROM fim_watch_now WHERE id=1) LIMIT 4096",
    )?;
    let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))?;
    let (mut roots, mut causes, mut content, mut deferred) = (0i64, [0i64; 6], 0i64, 0i64);
    for row in rows {
        let (bits, c, d) = row?;
        roots += 1;
        for (i, bit) in [
            crate::fim_watch::COVERAGE_CUT_SHORT,
            crate::fim_watch::COVERAGE_UNREAD,
            crate::fim_watch::COVERAGE_CONTENT_UNREAD,
            crate::fim_watch::COVERAGE_READER_DEFERRED,
            crate::fim_watch::COVERAGE_HASH_UNFINISHED,
            crate::fim_watch::COVERAGE_WALK_UNFINISHED,
        ]
        .iter()
        .enumerate()
        {
            if bits & bit != 0
                && let Some(n) = causes.get_mut(i)
            {
                *n += 1;
            }
        }
        content = content.saturating_add(c.max(0)).min(MAX_COVERAGE_FILES);
        deferred = deferred.saturating_add(d.max(0)).min(MAX_COVERAGE_FILES);
    }
    if roots == 0 {
        return Ok(());
    }
    let mut by_cause = Map::new();
    for (name, n) in ["cut_short", "unread", "content_unread", "reader_deferred", "hash_unfinished", "walk_unfinished"].iter().zip(causes) {
        if n > 0 {
            by_cause.insert((*name).into(), Value::from(n));
        }
    }
    data.insert(
        "fim_coverage".into(),
        Value::Object(Map::from([
            ("roots_not_whole".into(), Value::from(roots)),
            ("by_cause".into(), Value::Object(by_cause)),
            ("content_unread_files".into(), Value::from(content)),
            ("reader_deferred_files".into(), Value::from(deferred)),
        ])),
    );
    Ok(())
}

/// The rich record's `fim_loss_causes`, `fim_loss_roots` and `fim_loss_last`:
/// why `fim_loss` was latched since it last retired. `fim_loss_causes` is `{reason: count}`
/// over the fixed codes of [`crate::fim_watch::FIM_LOSS_REASONS`] (at most 17 members);
/// `fim_loss_roots` is `{reason: root id}` for the reasons whose most recent occurrence was in
/// one root (the root table's own id, or an operator root's `x-` digest: at most 24 of
/// `A-Za-z0-9_-`; never a folder's name); `fim_loss_last` is `[reason, ms on the sensor's
/// clock]` of the most recent. All three absent when nothing is counted. A row of another
/// shape (not written by this build) is left out.
fn fim_loss_causes(db: &Connection, data: &mut Map) -> Result<(), AgentError> {
    let mut st = db.prepare_cached("SELECT reason,count,last_ms,root_id FROM fim_loss_causes ORDER BY seq DESC LIMIT 32")?;
    let rows = st.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, Option<String>>(3)?))
    })?;
    let (mut causes, mut roots, mut last) = (Map::new(), Map::new(), None);
    for row in rows {
        let (reason, count, at, root) = row?;
        let Some(code) = crate::fim_watch::FIM_LOSS_REASONS.iter().copied().find(|c| *c == reason) else { continue };
        causes.insert(code.into(), Value::from(count.max(0)));
        if last.is_none() {
            last = Some(Value::Array(vec![Value::from(code), Value::from(at)]));
        }
        if let Some(root) = root.filter(|r| {
            !r.is_empty() && r.len() <= 24 && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        }) {
            roots.insert(code.into(), Value::from(root.as_str()));
        }
    }
    if let Some(last) = last {
        data.insert("fim_loss_causes".into(), Value::Object(causes));
        data.insert("fim_loss_last".into(), last);
        if !roots.is_empty() {
            data.insert("fim_loss_roots".into(), Value::Object(roots));
        }
    }
    Ok(())
}

/// Package log sources listed in a rich record.
const MAX_PACKAGE_LOGS: usize = 4;

/// The rich record's `package_logs`, present when a `dpkg_log` or `pacman_log`
/// source has run: `sources`, up to 4 `[id, manager, state, origin]` (`state`: `reading`, or
/// `absent` when there is no file at the path: not a fault; `origin`: `root`, `root_file`
/// or `unverified`, see [`crate::package_log::origin`]), and the counts since the state was
/// made: `actions` sent, `records` sent, `other_lines` (known shapes that are not actions,
/// not sent), `undecoded_lines` (any other line, not sent) and `absent_polls`.
///
/// And `package_index`, on a dpkg machine whose file watch ran: the package
/// index ([`crate::package_owner`]): `state` (`building`, `ready`, `refused` with `code`),
/// `entries` and `bytes` kept, `complete` (reached no bound), `fresh` (built from the
/// database as it is now), `builds` and `partial_builds` since the state was made.
fn package_keys(db: &Connection, data: &mut Map) -> Result<(), AgentError> {
    let has: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='package_log_state')",
        [],
        |r| r.get(0),
    )?;
    if !has {
        return Ok(());
    }
    let mut st = db.prepare(&format!(
        "SELECT source,manager,state,origin FROM package_log_state ORDER BY source LIMIT {MAX_PACKAGE_LOGS}"
    ))?;
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)))?;
    let mut sources = Vec::new();
    for row in rows {
        let (id, manager, found, origin) = row?;
        let pick = |v: &str, known: &[&'static str]| known.iter().find(|k| **k == v).copied().unwrap_or("unknown");
        sources.push(Value::Array(vec![
            Value::from(crate::event::bounded_text(&id, 48).0),
            Value::from(pick(&manager, &["dpkg", "pacman"])),
            Value::from(pick(&found, &["reading", "absent"])),
            Value::from(pick(&origin, &["root", "root_file", "unverified"])),
        ]));
    }
    // The package index of the file watch (dpkg machines only).
    let index: Option<(String, Option<String>, i64, i64, bool, bool)> = db
        .query_row("SELECT state,code,entries,bytes,complete,fresh FROM package_index_state WHERE id=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
        })
        .optional()?;
    if let Some((found, code, entries, bytes, complete, fresh)) = index.filter(|i| i.0 != "absent") {
        let mut m = Map::new();
        let found = ["refused", "building", "ready"].iter().find(|k| **k == found).copied().unwrap_or("unknown");
        m.insert("state".into(), Value::from(found));
        if let Some(c) = code.filter(|c| c.len() <= 40 && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')) {
            m.insert("code".into(), Value::from(c.as_str()));
        }
        m.insert("entries".into(), Value::from(entries.max(0)));
        m.insert("bytes".into(), Value::from(bytes.max(0)));
        m.insert("complete".into(), Value::Bool(complete));
        m.insert("fresh".into(), Value::Bool(fresh));
        for (counter, key) in [("package_index_built", "builds"), ("package_index_partial", "partial_builds")] {
            m.insert(key.into(), uint(crate::state::counter(db, counter)?));
        }
        data.insert("package_index".into(), Value::Object(m));
    }
    if sources.is_empty() {
        return Ok(());
    }
    let mut m = Map::new();
    m.insert("sources".into(), Value::Array(sources));
    for (counter, key) in [
        ("package_log_actions", "actions"),
        ("package_log_records", "records"),
        ("package_log_other_lines", "other_lines"),
        ("package_log_undecoded_lines", "undecoded_lines"),
        ("package_log_absent_polls", "absent_polls"),
    ] {
        m.insert(key.into(), uint(crate::state::counter(db, counter)?));
    }
    data.insert("package_logs".into(), Value::Object(m));
    Ok(())
}

/// Hole reasons that are a real lack of coverage, as stored in `fim_watch_holes`, and their
/// key in the record (the same short names `fim_watch_holes` counts by). `absent` (not on
/// this machine) and `covered_by_reader` (read through the root reader) are not.
const LACKING_HOLES: [(&str, &str); 6] = [
    ("fim_watch_capacity", "capacity"),
    ("fim_watch_failed", "failed"),
    ("fim_watch_unresolvable", "unresolvable"),
    ("reader_missing", "reader_missing"),
    ("reader_refused", "reader_refused"),
    ("reader_stale", "reader_stale"),
];
/// Most holes named in a rich record ([`hole_list`]).
pub const MAX_NAMED_HOLES: usize = 32;
/// Most escaped bytes of a named hole's folder.
pub const MAX_HOLE_REL: usize = 64;

/// The rich record's `fim_watch_hole_list` and `fim_watch_hole_list_rest`:
/// up to [`MAX_NAMED_HOLES`] folders without a watch that are a real lack of coverage
/// ([`LACKING_HOLES`]), ordered by root id and folder, each `[root_id, folder, reason]`:
///
/// - `root_id` is the fixed root table's id (`root-ssh`, `cron-spool`, `sudoers-d`,
///   `user0-ssh`, ...), not secret; an operator's extra root is its `x-<16 hex>` id;
/// - `folder` is the folder below the root, or null for the root itself and for every
///   folder of an operator's extra root (listed by its id only). It is UTF-8 text cut to
///   [`MAX_HOLE_REL`] escaped bytes; a name that is not UTF-8 has U+FFFD in place of the
///   bad bytes. A fourth member `true` says the folder was cut or not UTF-8;
/// - `reason` is the key `fim_watch_holes` counts it under.
///
/// The rest count is the holes of those reasons not named: beyond 32, or left out so the
/// record fits its 4,096 bytes. Both keys are absent when there is no such hole.
fn hole_list(db: &Connection) -> Result<(Vec<Value>, u64), AgentError> {
    let has: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='fim_watch_holes')",
        [],
        |r| r.get(0),
    )?;
    if !has {
        return Ok((Vec::new(), 0));
    }
    let reasons = LACKING_HOLES.iter().map(|(r, _)| format!("'{r}'")).collect::<Vec<_>>().join(",");
    let total: i64 =
        db.query_row(&format!("SELECT count(*) FROM fim_watch_holes WHERE reason IN ({reasons})"), [], |r| r.get(0))?;
    let mut st = db.prepare(&format!(
        "SELECT root_id,rel,reason FROM fim_watch_holes WHERE reason IN ({reasons}) ORDER BY root_id,rel LIMIT {MAX_NAMED_HOLES}"
    ))?;
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, String>(2)?)))?;
    let mut out = Vec::new();
    for row in rows {
        let (root, rel, reason) = row?;
        let Some(key) = LACKING_HOLES.iter().find(|(r, _)| *r == reason).map(|(_, k)| *k) else { continue };
        // Root ids are the pack's own (at most 24 of [A-Za-z0-9_-]); anything else is not named.
        if root.is_empty() || root.len() > 24 || !root.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            continue;
        }
        let mut entry = vec![Value::from(root.as_str())];
        let mut altered = false;
        if rel.is_empty() || root.starts_with("x-") {
            entry.push(Value::Null);
        } else {
            let lossy = String::from_utf8_lossy(&rel);
            let (text, cut) = crate::event::bounded_text(&lossy, MAX_HOLE_REL);
            altered = cut || matches!(lossy, std::borrow::Cow::Owned(_));
            entry.push(Value::from(text));
        }
        entry.push(Value::from(key));
        if altered {
            entry.push(Value::Bool(true));
        }
        out.push(Value::Array(entry));
    }
    let rest = u64::try_from(total).unwrap_or(0).saturating_sub(out.len() as u64);
    Ok((out, rest))
}

/// Last words of failing sources (`endpoint_source_detail`), already scrubbed and
/// bounded when stored; bounded again here. Empty without a supervisor.
fn detail_rows(db: &Connection) -> Result<std::collections::BTreeMap<String, String>, AgentError> {
    let mut out = std::collections::BTreeMap::new();
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='endpoint_source_detail')",
        [],
        |r| r.get(0),
    )?;
    if !exists {
        return Ok(out);
    }
    let mut st = db.prepare("SELECT source,detail FROM endpoint_source_detail ORDER BY source LIMIT 16")?;
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    for row in rows {
        let (id, detail) = row?;
        out.insert(id, crate::journal_helper::scrub_tail(detail.as_bytes()));
    }
    Ok(out)
}

/// When the source longest over its lag bound went over it (`endpoint_lag`). None
/// without a supervisor or when no source is over it.
fn lag_since(db: &Connection) -> Result<Option<i64>, AgentError> {
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='endpoint_lag')",
        [],
        |r| r.get(0),
    )?;
    if !exists {
        return Ok(None);
    }
    Ok(db.query_row("SELECT min(since_ms) FROM endpoint_lag", [], |r| r.get(0))?)
}

/// Reported backlog values saturate (1 TiB, about 31 years in seconds) so health
/// records keep their fixed size caps whatever a counter holds.
const BACKLOG_BYTES_CAP: i64 = (1 << 40) - 1;
const BACKLOG_AGE_CAP_S: i64 = 999_999_999;
fn cap_bytes(v: i64) -> i64 {
    v.clamp(0, BACKLOG_BYTES_CAP)
}
/// Milliseconds to whole seconds (the age is only accurate to one turn).
fn cap_age(ms: i64) -> i64 {
    (ms / 1000).clamp(0, BACKLOG_AGE_CAP_S)
}
/// `(behind, bytes behind, oldest unread age ms)` for one source.
pub type SourceBacklog = (bool, Option<i64>, Option<i64>);
/// Per-source backlog written by the supervisor each turn it serves a source:
/// `(behind, bytes behind, oldest unread age ms)`. Empty without a supervisor.
pub fn backlog_rows(db: &Connection) -> Result<std::collections::BTreeMap<String, SourceBacklog>, AgentError> {
    let mut out = std::collections::BTreeMap::new();
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='endpoint_backlog')",
        [],
        |r| r.get(0),
    )?;
    if !exists {
        return Ok(out);
    }
    // Registration bounds sources to 16; the limit is a second guard.
    let mut st = db.prepare("SELECT source,behind,bytes,oldest_age_ms FROM endpoint_backlog ORDER BY source LIMIT 16")?;
    let rows = st.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0, r.get::<_, Option<i64>>(2)?, r.get::<_, Option<i64>>(3)?))
    })?;
    for row in rows {
        let (id, behind, bytes, age) = row?;
        out.insert(id, (behind, bytes, age));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    /// A gap row leaves once the manager has acknowledged the event that reported
    /// it; the count of gaps recorded does not go down.
    #[test]
    fn acknowledged_gap_reports_release_their_rows_and_the_count_stays() {
        use spud_wire::{ids::StreamName, msg::CommitAck};
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        let policy = spud_proto::digest::sha256_hex(b"policy");
        let mut spool = crate::spool::SpoolSink::new(
            &db,
            spud_wire::ids::DeviceId::from_bytes([1; 32]),
            1,
            policy,
            crate::spool::Limits::default(),
        )
        .unwrap();
        let gap = |n: i64| {
            crate::state::record_gap(&db, "tail", "fixture", "rotated", (None, None, None), (None, None), (None, None), n)
                .unwrap()
        };
        let held = || db.query_row("SELECT count(*) FROM gaps", [], |r| r.get::<_, i64>(0)).unwrap();
        for n in 0..3 {
            gap(n);
        }
        assert_eq!(report_gaps(&db, &mut spool, 2).unwrap(), 2);
        assert_eq!(report_gaps(&db, &mut spool, 2).unwrap(), 1);
        let seqs: Vec<i64> = {
            let mut st = db.prepare("SELECT report_seq FROM gaps ORDER BY id").unwrap();
            st.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
        };
        assert_eq!(seqs, [1, 2, 3]);
        // Sent, then acknowledged through the second: two rows go.
        spool.offer(Default::default()).unwrap().unwrap();
        let stream = StreamName::new("telemetry").unwrap();
        let ack = |through| CommitAck { stream: stream.clone(), epoch: 1, committed_through: through, accepted: 0, duplicates: 0 };
        spool.acknowledge(&ack(2)).unwrap();
        assert_eq!(held(), 1);
        assert_eq!(crate::state::gaps_recorded(&db).unwrap(), 3);
        spool.acknowledge(&ack(3)).unwrap();
        assert_eq!(held(), 0);
        assert_eq!(crate::state::counter(&db, "gap_rows_released").unwrap(), 3);
        assert_eq!(crate::state::gaps_recorded(&db).unwrap(), 3);
        // Rows an earlier agent marked reported without a sequence: one whose event the
        // spool no longer holds was acknowledged and goes; one still held gets its sequence.
        gap(10);
        gap(11);
        report_gaps(&db, &mut spool, 2).unwrap();
        spool.offer(Default::default()).unwrap().unwrap();
        spool.acknowledge(&ack(4)).unwrap();
        assert_eq!(held(), 1, "the first of the two is acknowledged, the second is not yet");
        gap(12);
        db.execute_batch("UPDATE gaps SET reported=1,report_seq=NULL").unwrap();
        db.execute("INSERT INTO gaps(source,collector_id,reason,observed_ms,reported) VALUES('tail','fixture','old',1,1)", [])
            .unwrap();
        report_gaps(&db, &mut spool, 8).unwrap();
        let left: Vec<(String, Option<i64>)> = {
            let mut st = db.prepare("SELECT reason,report_seq FROM gaps ORDER BY id").unwrap();
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
        };
        // Row 5 is still in the spool (sequence 5); row 6 never reached it under this
        // agent and the one inserted as an old agent's row is not in the spool: both
        // are taken as acknowledged.
        assert_eq!(left, [("rotated".to_owned(), Some(5))]);
        assert_eq!(crate::state::gaps_recorded(&db).unwrap(), 7);
    }
    struct Refuse;
    impl EventSink for Refuse {
        fn admit(&mut self, _: &[AgentEvent]) -> Result<crate::event::Admission, crate::event::SinkError> {
            Err(crate::event::SinkError::Full)
        }
    }
    #[test]
    fn failed_gap_report_preserves_evidence_and_sequence() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        crate::state::record_gap(&db, "tail", "fixture", "rotated", (None, None, None), (None, None), (None, None), 1)
            .unwrap();
        assert!(report_gaps(&db, &mut Refuse, 10).is_err());
        let unreported: i64 = db.query_row("SELECT count(*) FROM gaps WHERE reported=0", [], |r| r.get(0)).unwrap();
        assert_eq!(unreported, 1);
        assert!(heartbeat(&db, &mut Refuse, 2).is_err());
        assert_eq!(crate::state::sequence(&db, "health").unwrap(), 0);
    }

    struct Take(Option<Vec<u8>>);
    impl EventSink for Take {
        fn admit(&mut self, batch: &[AgentEvent]) -> Result<crate::event::Admission, crate::event::SinkError> {
            self.0 = batch.first().map(|e| e.encoded().to_vec());
            Ok(crate::event::Admission { accepted: batch.len(), duplicates: 0 })
        }
    }
    /// Each latched condition is listed with its code, when it was first and last seen and
    /// how often; `fault_latched` keeps its meaning (some condition is latched) and goes
    /// false once every one has retired. Both records stay inside their size limits with
    /// every condition latched, every counter at its largest and a full history.
    #[test]
    fn health_lists_latched_and_retired_conditions_within_its_limits() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        db.execute_batch(
            "CREATE TABLE endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,next_ms INTEGER NOT NULL DEFAULT 0,\
backoff_ms INTEGER NOT NULL DEFAULT 1000,status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0)",
        )
        .unwrap();
        let body = |rich: bool| -> spud_proto::Value {
            let mut sink = Take(None);
            runtime_report(&db, &mut sink, 9_000, rich, &"03".repeat(32)).unwrap();
            let bytes = sink.0.unwrap();
            assert!(bytes.len() <= if rich { 4096 } else { 1024 }, "{rich}: {}", bytes.len());
            spud_proto::from_slice::<spud_proto::Value>(&bytes, &spud_proto::strict::Limits::EVENT)
                .unwrap()
                .get("data")
                .unwrap()
                .clone()
        };
        let small = body(false);
        assert_eq!(small.get("fault_latched"), Some(&Value::Bool(false)));
        assert_eq!(small.get("latched_count").and_then(Value::as_u64), Some(0));
        assert_eq!(small.get("latch_last_ms"), Some(&Value::Null));
        crate::state::latch(&db, "source_loss", 1_000).unwrap();
        crate::state::latch(&db, "source_loss", 5_000).unwrap();
        crate::state::latch(&db, "uplink_incomplete", 3_000).unwrap();
        let small = body(false);
        assert_eq!(small.get("fault_latched"), Some(&Value::Bool(true)));
        assert_eq!(small.get("latched_count").and_then(Value::as_u64), Some(2));
        assert_eq!(small.get("latch_last_ms").and_then(Value::as_i64), Some(5_000));
        crate::state::add_run_time(&db, 1_000).unwrap();
        let rich = body(true);
        let text = spud_proto::canonical::to_string(rich.get("latches").unwrap());
        assert_eq!(text, r#"[["source_loss",1000,5000,2,1],["uplink_incomplete",3000,3000,1,1]]"#);
        // A day of running later, both retire: the flag clears, the history says what it was.
        crate::state::add_run_time(&db, crate::state::LATCH_QUIET_RUN_MS as u64).unwrap();
        crate::state::retire_quiet_latches(&db, 8_000).unwrap();
        let small = body(false);
        assert_eq!(small.get("fault_latched"), Some(&Value::Bool(false)));
        assert_eq!(small.get("latches_retired").and_then(Value::as_u64), Some(2));
        let rich = body(true);
        assert_eq!(spud_proto::canonical::to_string(rich.get("latches").unwrap()), "[]");
        let text = spud_proto::canonical::to_string(rich.get("latch_history").unwrap());
        assert_eq!(text, r#"[["uplink_incomplete",3000,3000,1,8000],["source_loss",1000,5000,2,8000]]"#);
        // The largest: every condition the agent latches (long names too), a full history,
        // every counter at its largest.
        for i in 0..12 {
            crate::state::latch(&db, &format!("audit_retirement_incomplete_{i:02}"), i64::MAX - i).unwrap();
        }
        crate::state::add_run_time(&db, u64::MAX).unwrap();
        crate::state::retire_quiet_latches(&db, i64::MAX).unwrap();
        for i in 0..12 {
            crate::state::latch(&db, &format!("scheduling_clock_uncertain_{i:02}"), i64::MAX - i).unwrap();
        }
        db.execute("UPDATE latches SET count=9223372036854775807,first_ms=-9223372036854775807", []).unwrap();
        for name in ["latches_retired", "source_failures", "health_admission_failures", "uplink_attempt_failures"]
            .into_iter()
            .chain(TIME_COUNTERS)
            .chain(NATIVE_JOURNAL_COUNTERS.map(|c| c.0))
        {
            crate::state::bump(&db, name, u64::MAX).unwrap();
        }
        // Every reason of a file-watch loss counted, at its largest, each with the longest
        // root id; and two rows of a shape this build never writes, left out.
        for (i, r) in crate::fim_watch::FIM_LOSS_REASONS.iter().enumerate() {
            db.execute(
                "INSERT INTO fim_loss_causes VALUES(?1,9223372036854775807,?2,?3,?4)",
                spud_store::rusqlite::params![r, i64::MAX - i as i64, "x-0123456789abcdef012345", i as i64],
            )
            .unwrap();
        }
        db.execute_batch(
            "INSERT INTO fim_loss_causes VALUES('made_up',1,1,'r',100);
             INSERT INTO fim_loss_causes VALUES('fim_watch_failed_x',1,1,'a folder/name',101);",
        )
        .unwrap();
        let small = body(false);
        assert_eq!(small.get("latched_count").and_then(Value::as_u64), Some(12));
        assert_eq!(small.get("fim_loss_causes"), None, "the short record never carries it");
        let rich = body(true);
        if let Some(Value::Object(m)) = rich.get("fim_loss_causes") {
            assert_eq!(m.len(), crate::fim_watch::FIM_LOSS_REASONS.len(), "{m:?}");
        }
        // At this size the new members give way before anything a manager reads.
        assert_eq!(rich.get("fim_loss_roots"), None);
        assert!(!spud_proto::canonical::to_string(&rich).contains("a folder"));
        assert_eq!(rich.get("journal_native_faults").and_then(Value::as_u64), Some(i64::MAX as u64));
        assert_eq!(rich.get("latches").and_then(Value::as_array).map(Vec::len), Some(MAX_LATCH_ENTRIES));
    }

    /// The sensor's own load is in both records as whole numbers when there is room. In a
    /// short record without room for it, `cpu_millicores` gives way first and `rss_bytes`
    /// second, before the box's checkpoint and every older member; it comes back only where
    /// it fits once those have given way. So it never costs the record another member: the
    /// record is the one built without the load, with or without the load beside it.
    #[test]
    fn own_load_is_whole_numbers_and_gives_way_first_in_the_short_record() {
        use crate::self_load::{MAX_CORES, SelfLoad};
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        db.execute_batch(
            "CREATE TABLE endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,next_ms INTEGER NOT NULL DEFAULT 0,\
backoff_ms INTEGER NOT NULL DEFAULT 1000,status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0)",
        )
        .unwrap();
        let bb = crate::blackbox::BlackboxSummary {
            enabled: true,
            state: "recording",
            epoch: "0123456789abcdef".into(),
            first_segment: Some(1),
            last_segment: Some(3),
            chain: crate::blackbox::ChainState { seq: 3, head: "f".repeat(64), prev: "e".repeat(64) },
            ..Default::default()
        };
        struct Built {
            bytes: Vec<u8>,
            data: Value,
            /// The box's value sent on its own, if it was.
            alone: Option<Vec<u8>>,
        }
        // Built on the state as it is and rolled back, so every record reads the same state.
        // The configuration digest is the test's lever on the record's size.
        let report = |rich: bool, config: &str, load: Option<&SelfLoad>| -> Built {
            let mut sink = crate::event::MemorySink::with_capacity(1 << 20);
            db.execute_batch("BEGIN").unwrap();
            runtime_report_with_load(&db, &mut sink, 9_000, rich, config, Some(&bb), None, load).unwrap();
            db.execute_batch("ROLLBACK").unwrap();
            let bytes = sink.events.first().unwrap().encoded().to_vec();
            assert!(bytes.len() <= if rich { 4096 } else { 1024 }, "{rich}: {}", bytes.len());
            let doc = spud_proto::from_slice::<Value>(&bytes, &spud_proto::strict::Limits::EVENT).unwrap();
            let alone = sink.events.get(1).map(|e| e.encoded().to_vec());
            assert!(sink.events.len() <= 2);
            Built { bytes, data: doc.get("data").unwrap().clone(), alone }
        };
        let without_load = |data: &Value| -> Value {
            let Value::Object(mut m) = data.clone() else { panic!("{data:?}") };
            m.remove("rss_bytes");
            m.remove("cpu_millicores");
            Value::Object(m)
        };
        // Whatever the load, the record is the one without it, with or without the load beside it.
        let same_as_without = |config: &str, load: &SelfLoad| -> Built {
            let (with, without) = (report(false, config, Some(load)), report(false, config, None));
            assert_eq!(without_load(&with.data), without.data, "{config:?}");
            assert_eq!(with.alone, without.alone, "{config:?}");
            with
        };
        let usual = SelfLoad { rss_bytes: Some(37_000_000), cpu_cores: Some(0.042) };
        for rich in [false, true] {
            let b = report(rich, "", Some(&usual));
            assert_eq!(b.data.get("rss_bytes").and_then(Value::as_u64), Some(37_000_000), "{rich}");
            assert_eq!(b.data.get("cpu_millicores").and_then(Value::as_u64), Some(42), "{rich}");
            assert_eq!(b.data.get("budget_measured"), Some(&Value::Bool(false)), "{rich}: unchanged");
            assert!(b.data.get("bb").is_some() && b.alone.is_none(), "{rich}");
            let unknown = report(rich, "", Some(&SelfLoad::default())).data;
            assert_eq!((unknown.get("rss_bytes"), unknown.get("cpu_millicores")), (None, None), "{rich}");
        }
        // The largest load, and the room it takes in the short record.
        let max = SelfLoad { rss_bytes: Some(u64::MAX), cpu_cores: Some(MAX_CORES) };
        let rss_only = SelfLoad { rss_bytes: Some(u64::MAX), cpu_cores: None };
        let bare = report(false, "", None).bytes.len();
        let with_rss = report(false, "", Some(&rss_only));
        assert_eq!(with_rss.data.get("rss_bytes").and_then(Value::as_u64), Some(i64::MAX as u64), "saturated");
        let with_both = report(false, "", Some(&max));
        assert_eq!(with_both.data.get("cpu_millicores").and_then(Value::as_u64), Some(4_096_000));
        let (rss_room, cpu_room) = (with_rss.bytes.len() - bare, with_both.bytes.len() - with_rss.bytes.len());
        assert!(rss_room > cpu_room && cpu_room > 0);
        // Padded so that the record without the load has room for `rss_bytes` exactly:
        // `cpu_millicores` alone gives way.
        let pad = 1024 - bare - rss_room;
        let padded = |n: usize| "a".repeat(n);
        let b = same_as_without(&padded(pad), &max);
        assert_eq!(b.bytes.len(), 1024);
        assert_eq!(b.data.get("cpu_millicores"), None);
        assert_eq!(b.data.get("rss_bytes").and_then(Value::as_u64), Some(i64::MAX as u64));
        assert!(b.data.get("bb").is_some() && b.alone.is_none(), "the checkpoint stays inline");
        assert_eq!(b.data.get("budget_measured"), Some(&Value::Bool(false)));
        assert!(b.data.get("journal_native_faults").is_some());
        // Less room: `rss_bytes` gives way too, and nothing else does; the smaller
        // `cpu_millicores` comes back while it fits on its own.
        for extra in [1, rss_room - cpu_room, rss_room - cpu_room + 1, rss_room] {
            let b = same_as_without(&padded(pad + extra), &max);
            let cpu = (extra <= rss_room - cpu_room).then_some(4_096_000);
            assert_eq!(b.data.get("rss_bytes"), None, "extra {extra}");
            assert_eq!(b.data.get("cpu_millicores").and_then(Value::as_u64), cpu, "extra {extra}");
            assert!(b.bytes.len() <= 1024 && b.data.get("bb").is_some() && b.alone.is_none(), "extra {extra}");
        }
        // No room for the box's value even without the load: it goes up on its own exactly as
        // before, and the load is back in the room that leaves.
        let b = same_as_without(&padded(pad + rss_room + 1), &max);
        assert!(b.data.get("bb").is_none() && b.alone.is_some(), "the checkpoint as its own record");
        assert_eq!(b.data.get("rss_bytes").and_then(Value::as_u64), Some(i64::MAX as u64));
        assert_eq!(b.data.get("cpu_millicores").and_then(Value::as_u64), Some(4_096_000));
        // Padded further: room for `cpu_millicores` exactly, then for neither.
        let alone_pad = pad + rss_room + 1;
        let fill = 1024 - cpu_room - (b.bytes.len() - rss_room - cpu_room);
        let b = same_as_without(&padded(alone_pad + fill), &max);
        assert_eq!(b.bytes.len(), 1024);
        assert!(b.alone.is_some());
        assert_eq!(b.data.get("rss_bytes"), None);
        assert_eq!(b.data.get("cpu_millicores").and_then(Value::as_u64), Some(4_096_000));
        let b = same_as_without(&padded(alone_pad + fill + 1), &max);
        assert_eq!((b.data.get("rss_bytes"), b.data.get("cpu_millicores")), (None, None));
        // A rich record with no room for the load: it gives way first, before the box's detail.
        let rich_bare = report(true, "", None).bytes.len();
        let crowded = padded(4096 - rich_bare);
        let (with, without) = (report(true, &crowded, Some(&max)), report(true, &crowded, None));
        assert_eq!(with.bytes, without.bytes, "the same rich record as without the load");
        assert!(with.data.get("bb").is_some(), "the box's value stays");
        // Every counter at its largest and every condition latched: the short record is the
        // one built without the load; the rich one keeps the load.
        for i in 0..12 {
            crate::state::latch(&db, &format!("scheduling_clock_uncertain_{i:02}"), i64::MAX - i).unwrap();
        }
        for name in ["latches_retired", "source_failures", "health_admission_failures", "uplink_attempt_failures"]
            .into_iter()
            .chain(TIME_COUNTERS)
            .chain(NATIVE_JOURNAL_COUNTERS.map(|c| c.0))
        {
            crate::state::bump(&db, name, u64::MAX).unwrap();
        }
        for config in [String::new(), "03".repeat(32)] {
            same_as_without(&config, &max);
        }
        let rich = report(true, &"03".repeat(32), Some(&max)).data;
        assert_eq!(rich.get("rss_bytes").and_then(Value::as_u64), Some(i64::MAX as u64));
        assert_eq!(rich.get("cpu_millicores").and_then(Value::as_u64), Some(4_096_000));
    }

    /// The native reader's fault counters reach the manager. Every record
    /// carries their sum; the rich record names each one above zero.
    #[test]
    fn native_journal_faults_are_in_the_health_record() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,\
next_ms INTEGER NOT NULL DEFAULT 0,backoff_ms INTEGER NOT NULL DEFAULT 1000,\
status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0)",
        )
        .unwrap();
        let report = |rich: bool| -> Value {
            let mut sink = Take(None);
            runtime_report(&db, &mut sink, 1, rich, &"03".repeat(32)).unwrap();
            let bytes = sink.0.unwrap();
            spud_proto::from_slice::<Value>(&bytes, &spud_proto::strict::Limits::EVENT).unwrap().get("data").unwrap().clone()
        };
        assert_eq!(report(false).get("journal_native_faults").and_then(Value::as_u64), Some(0));
        assert_eq!(report(true).get("journal_native"), None);
        crate::state::bump(&db, "journal_native_files_broken", 1).unwrap();
        crate::state::bump(&db, "journal_native_files_retried", 7).unwrap();
        crate::state::bump(&db, "journal_native_fallback", 1).unwrap();
        crate::state::bump(&db, "journal_native_too_many_files", 1).unwrap();
        assert_eq!(report(false).get("journal_native_faults").and_then(Value::as_u64), Some(2));
        let rich = report(true);
        assert_eq!(
            spud_proto::canonical::to_string(rich.get("journal_native").unwrap()),
            r#"{"fallback":1,"fallback_too_many_files":1,"files_broken":1,"files_retried":7}"#
        );
        // The helper's planned restarts and silent sources are named, not summed as losses.
        crate::state::bump(&db, "journal_helper_recycles", 1030).unwrap();
        crate::state::bump(&db, crate::journal_silence::SILENT, 1).unwrap();
        assert_eq!(report(false).get("journal_native_faults").and_then(Value::as_u64), Some(2));
        let native = report(true).get("journal_native").cloned().unwrap();
        assert_eq!(native.get("helper_recycles").and_then(Value::as_u64), Some(1030));
        assert_eq!(native.get("silent").and_then(Value::as_u64), Some(1));
    }

    /// Beside the counts, the rich record names the holes that are a
    /// real lack of coverage (not `absent`, not `covered_by_reader`): root id, the folder
    /// below it (escaped, bounded; none for the root itself or an operator's extra root)
    /// and the reason; at most 32, with a count of the rest.
    /// The members a manager from before these (`agent_watch::parse_health`) reads from a health record's `data`.
    const MANAGER_READS: [&str; 19] = [
        "fault_latched",
        "latched_conditions",
        "rich",
        "sources_omitted",
        "sources",
        "latched_count",
        "latch_last_ms",
        "latches_retired",
        "latches",
        "latch_history",
        "journal_native_faults",
        "journal_native",
        "fim_loss_recovered",
        "fim_loss_recovered_last_ms",
        "fim_loss_unrecovered",
        "fim_loss_open_ms",
        "fim_watch_holes",
        "fim_reader",
        "fim_watch_hole_list",
    ];

    /// A state whose records are at both size limits: the most conditions latched (long
    /// codes), a full history, 32 named holes with long folder names, the most sources with
    /// failing details, every counter at its largest, and every reason of a file-watch loss
    /// counted with the longest root id. `recovered` decides whether every latched condition
    /// has recovered (a later saved turn answers `audit_retirement_incomplete`).
    fn crowded(recovered: bool) -> (tempfile::TempDir, spud_store::Db) {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        db.execute_batch(
            "CREATE TABLE endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,next_ms INTEGER NOT NULL DEFAULT 0,\
backoff_ms INTEGER NOT NULL DEFAULT 1000,status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE endpoint_source_detail(source TEXT PRIMARY KEY,detail TEXT NOT NULL,updated_ms INTEGER NOT NULL);",
        )
        .unwrap();
        for i in 0..16 {
            let id = format!("source-with-a-long-id-{i:02}");
            db.execute(
                "INSERT INTO endpoint_sources(id,binding,status,progress) VALUES(?1,'NativeJournal|x','source_unavailable',9223372036854775807)",
                [&id],
            )
            .unwrap();
            db.execute("INSERT INTO endpoint_source_detail VALUES(?1,?2,1)", [&id, &"w".repeat(240)]).unwrap();
        }
        for i in 0..40 {
            db.execute(
                "INSERT INTO fim_watch_holes VALUES(?1,?2,'fim_watch_failed',1)",
                spud_store::rusqlite::params![format!("root-{i:02}"), "f".repeat(80).into_bytes()],
            )
            .unwrap();
        }
        for i in 0..6 {
            crate::state::latch(&db, &format!("retired_condition_long_code_{i:02}"), 1_000 + i).unwrap();
        }
        crate::state::add_run_time(&db, crate::state::LATCH_QUIET_RUN_MS as u64).unwrap();
        crate::state::retire_quiet_latches(&db, 2_000).unwrap();
        crate::state::latch(&db, "audit_retirement_incomplete", 3_000).unwrap();
        if !recovered {
            crate::state::latch(&db, "health_incomplete", 3_000).unwrap();
        }
        crate::state::note_evidence(&db, "evidence_turn", crate::state::order_now(&db).unwrap()).unwrap();
        for name in ["latches_retired", "source_failures", "health_admission_failures", "uplink_attempt_failures"]
            .into_iter()
            .chain(TIME_COUNTERS)
            .chain(NATIVE_JOURNAL_COUNTERS.map(|c| c.0))
        {
            crate::state::bump(&db, name, u64::MAX).unwrap();
        }
        for (i, r) in crate::fim_watch::FIM_LOSS_REASONS.iter().enumerate() {
            db.execute(
                "INSERT INTO fim_loss_causes VALUES(?1,9223372036854775807,9223372036854775807,'x-0123456789abcdef012345',?2)",
                spud_store::rusqlite::params![r, i as i64],
            )
            .unwrap();
        }
        // Every cause of a scan not whole, on many roots, at the file counts' largest, written by
        // this run (run number 1).
        db.execute("UPDATE fim_watch_now SET run_ord=1", []).unwrap();
        for i in 0..40 {
            db.execute(
                "INSERT INTO fim_roots(root_id,path,last_scan_whole,last_scan_causes,last_scan_content_unread,
                    last_scan_reader_deferred,coverage_run) VALUES(?1,'/r',0,15,4096,4096,1)",
                [format!("cov-{i:02}")],
            )
            .unwrap();
        }
        (dir, db)
    }

    /// Both records of `db`, with and without the new members, each inside its limit.
    fn both(db: &Connection, rich: bool, new_members: bool) -> Value {
        // Rolled back: an admitted record is itself evidence for `health_incomplete`.
        db.execute_batch("BEGIN").unwrap();
        let mut sink = Take(None);
        runtime_report_with(db, &mut sink, 9_000, rich, &"03".repeat(32), new_members).unwrap();
        db.execute_batch("ROLLBACK").unwrap();
        let bytes = sink.0.unwrap();
        assert!(bytes.len() <= if rich { 4096 } else { 1024 }, "{rich} {new_members}: {}", bytes.len());
        spud_proto::from_slice::<Value>(&bytes, &spud_proto::strict::Limits::EVENT).unwrap().get("data").unwrap().clone()
    }

    fn read_by_manager(data: &Value) -> Vec<(String, Option<String>)> {
        MANAGER_READS
            .iter()
            .chain(["fim_watch_hole_list_rest"].iter())
            .map(|k| ((*k).to_owned(), data.get(k).map(spud_proto::canonical::to_string)))
            .collect()
    }

    /// At both size limits, the members the running manager reads are the same in a record
    /// built with the new members as in one built without them: the new ones give way first.
    #[test]
    fn new_members_give_way_before_anything_the_running_manager_reads() {
        let (_dir, db) = crowded(true);
        for rich in [false, true] {
            let with = both(&db, rich, true);
            let without = both(&db, rich, false);
            assert_eq!(read_by_manager(&with), read_by_manager(&without), "rich: {rich}");
            if rich {
                // The crowding is real: the old order had to shed named holes.
                assert!(without.get("fim_watch_hole_list_rest").and_then(Value::as_u64).is_some_and(|n| n > 8));
            }
        }
    }

    /// The one exception: a `fault_recovered` that is false is
    /// never shed, in either record, even when a member the running manager reads gives way
    /// for it.
    /// `fim_coverage` gives way last of the new members: first cut to `roots_not_whole`
    /// alone, then removed, and both before anything the running manager reads.
    #[test]
    fn fim_coverage_is_cut_to_its_count_before_it_goes() {
        let (_dir, db) = crowded(true);
        // Less crowded: no named holes, no failing sources' words, a short history.
        db.execute_batch("DELETE FROM fim_watch_holes; DELETE FROM endpoint_source_detail; DELETE FROM endpoint_sources;")
            .unwrap();
        let with = both(&db, true, true);
        let full = r#"{"by_cause":{"content_unread":40,"cut_short":40,"reader_deferred":40,"unread":40},"content_unread_files":4096,"reader_deferred_files":4096,"roots_not_whole":40}"#;
        assert_eq!(with.get("fim_coverage").map(spud_proto::canonical::to_string).as_deref(), Some(full));
        // More crowded, one failing source at a time: the member goes full, then its count
        // alone, then nothing, while the members the running manager reads stay as they would
        // be without it.
        let mut seen: Vec<String> = Vec::new();
        for i in 0..16 {
            let id = format!("source-with-a-long-id-{i:02}");
            db.execute(
                "INSERT INTO endpoint_sources(id,binding,status,progress) VALUES(?1,'NativeJournal|x','source_unavailable',1)",
                [&id],
            )
            .unwrap();
            db.execute("INSERT INTO endpoint_source_detail VALUES(?1,?2,1)", [&id, &"w".repeat(30)]).unwrap();
            let with = both(&db, true, true);
            let without = both(&db, true, false);
            assert_eq!(read_by_manager(&with), read_by_manager(&without), "source {i}");
            let c = with.get("fim_coverage").map_or("absent".to_owned(), spud_proto::canonical::to_string);
            if seen.last() != Some(&c) {
                seen.push(c);
            }
        }
        assert_eq!(seen, [full.to_owned(), r#"{"roots_not_whole":40}"#.to_owned(), "absent".to_owned()]);
    }

    #[test]
    fn a_false_fault_recovered_is_never_shed() {
        let (_dir, db) = crowded(false);
        for rich in [false, true] {
            let with = both(&db, rich, true);
            assert_eq!(with.get("fault_recovered"), Some(&Value::Bool(false)), "rich: {rich}");
            assert_eq!(with.get("latch_recovered"), None, "rich: {rich}: the other new members gave way");
            assert_eq!(with.get("fim_loss_causes"), None);
            assert_eq!(with.get("fim_coverage"), None);
        }
        // A true one gives way first.
        let (_dir, db) = crowded(true);
        let short = both(&db, false, true);
        assert_eq!(short.get("fault_recovered"), None);
    }

    #[test]
    fn rich_health_names_the_holes_that_lack_coverage() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,\
next_ms INTEGER NOT NULL DEFAULT 0,backoff_ms INTEGER NOT NULL DEFAULT 1000,\
status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0)",
        )
        .unwrap();
        let report = |at: i64| -> Value {
            let mut sink = Take(None);
            runtime_report(&db, &mut sink, at, true, &"03".repeat(32)).unwrap();
            let bytes = sink.0.unwrap();
            assert!(bytes.len() <= 4096);
            spud_proto::from_slice::<Value>(&bytes, &spud_proto::strict::Limits::EVENT).unwrap().get("data").unwrap().clone()
        };
        let text = |v: &Value, k: &str| v.get(k).map(spud_proto::canonical::to_string);
        // Only absent and covered places: counted, not named.
        db.execute_batch(
            "INSERT INTO fim_watch_holes VALUES('root-ssh',x'','covered_by_reader',1),('cron-d',x'','absent',1);",
        )
        .unwrap();
        let r = report(1);
        assert_eq!(text(&r, "fim_watch_holes").as_deref(), Some(r#"{"absent":1,"covered_by_reader":1}"#));
        assert_eq!(r.get("fim_watch_hole_list"), None);
        assert_eq!(r.get("fim_watch_hole_list_rest"), None);
        // Real holes: the root itself, a folder below it (with a quote and a control
        // character), a name that is not UTF-8, an over-long name, and an extra root of the
        // operator's (its folder is not named).
        let long = "d".repeat(200);
        db.execute(
            "INSERT INTO fim_watch_holes VALUES('sudoers-d',x'','fim_watch_failed',1),('user0-ssh',?1,'fim_watch_unresolvable',1),
             ('user0-units',x'ff2f61','reader_stale',1),('user1-units',?2,'fim_watch_capacity',1),
             ('x-0123456789abcdef',CAST('private/folder' AS BLOB),'fim_watch_failed',1)",
            spud_store::rusqlite::params![b"a\"b\x07c".to_vec(), long.as_bytes().to_vec()],
        )
        .unwrap();
        let r = report(2);
        assert_eq!(
            text(&r, "fim_watch_holes").as_deref(),
            Some(r#"{"absent":1,"capacity":1,"covered_by_reader":1,"failed":2,"reader_stale":1,"unresolvable":1}"#)
        );
        let cut = "d".repeat(64);
        assert_eq!(
            text(&r, "fim_watch_hole_list").unwrap(),
            format!(
                r#"[["sudoers-d",null,"failed"],["user0-ssh","a\"b\u0007c","unresolvable"],["user0-units","\ufffd/a","reader_stale",true],["user1-units","{cut}","capacity",true],["x-0123456789abcdef",null,"failed"]]"#
            )
        );
        assert_eq!(r.get("fim_watch_hole_list_rest").and_then(Value::as_u64), Some(0));
        assert!(!text(&r, "fim_watch_hole_list").unwrap().contains("private"));
        // More than 32: the first 32 by root and folder, the rest counted.
        db.execute_batch("DELETE FROM fim_watch_holes").unwrap();
        for i in 0..40 {
            db.execute(
                "INSERT INTO fim_watch_holes VALUES('user0-units',?1,'fim_watch_failed',1)",
                [format!("f{i:02}").into_bytes()],
            )
            .unwrap();
        }
        let r = report(3);
        let list = r.get("fim_watch_hole_list").and_then(Value::as_array).unwrap();
        assert_eq!(list.len(), 32);
        assert_eq!(spud_proto::canonical::to_string(&list[0]), r#"["user0-units","f00","failed"]"#);
        assert_eq!(r.get("fim_watch_hole_list_rest").and_then(Value::as_u64), Some(8));
        // A record that would not fit: the named list gives way first (to the rest count),
        // before any older key.
        db.execute_batch("DELETE FROM fim_watch_holes").unwrap();
        for i in 0..32 {
            db.execute(
                "INSERT INTO fim_watch_holes VALUES('user0-units',?1,'fim_watch_failed',1)",
                [format!("{}{i:02}", "n".repeat(62)).into_bytes()],
            )
            .unwrap();
        }
        for i in 0..4 {
            crate::state::latch(&db, &format!("scheduling_clock_uncertain_{i:02}"), 10 + i).unwrap();
        }
        crate::state::add_run_time(&db, crate::state::LATCH_QUIET_RUN_MS as u64).unwrap();
        crate::state::retire_quiet_latches(&db, 100).unwrap();
        let r = report(4);
        let listed = r.get("fim_watch_hole_list").and_then(Value::as_array).map_or(0, Vec::len);
        let rest = r.get("fim_watch_hole_list_rest").and_then(Value::as_u64).unwrap();
        assert!(listed < 32, "{listed}");
        assert_eq!(listed as u64 + rest, 32);
        assert_eq!(r.get("latch_history").and_then(Value::as_array).map(Vec::len), Some(4), "older keys kept");
        assert_eq!(text(&r, "fim_watch_holes").as_deref(), Some(r#"{"failed":32}"#));
    }

    #[test]
    fn rich_health_names_all_journal_scope_and_in_agent_prefilter() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,\
next_ms INTEGER NOT NULL DEFAULT 0,backoff_ms INTEGER NOT NULL DEFAULT 1000,\
status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0)",
        )
        .unwrap();
        let mut sink = Take(None);
        runtime_report(&db, &mut sink, 1, true, &"03".repeat(32)).unwrap();
        let body = String::from_utf8(sink.0.unwrap()).unwrap();
        assert!(body.contains("\"journal_scope\":\"all\""), "{body}");
        assert!(!body.contains("\"journal_scope\":\"system\""), "{body}");
        assert!(body.contains("\"journal_prefilter\":\"agent\""), "{body}");
        // FIM: nothing lost or recovered yet; no folder without a watch.
        for key in ["\"fim_loss_recovered\":0", "\"fim_loss_unrecovered\":0", "\"fim_loss_recovered_last_ms\":null"] {
            assert!(body.contains(key), "{key} {body}");
        }
        assert!(!body.contains("fim_watch_holes"), "{body}");
        assert!(!body.contains("fim_reader"), "never installed: no key");
        assert!(!body.contains("package_logs"), "no package log source: no key");
        assert!(!body.contains("current_boot"));
        // The root reader in use: its state and the roots it covers.
        db.execute_batch(
            "INSERT INTO fim_watch_holes VALUES('root-ssh',x'','covered_by_reader',1),('cron-spool',x'','covered_by_reader',1),('user0-ssh',x'','reader_stale',1);
             INSERT INTO fim_reader_state(id,status,code,written_ms,checked_ms,roots,omitted)
                 VALUES(1,'refused','reader_file_unsafe',1000,61000,2,3);",
        )
        .unwrap();
        let mut sink = Take(None);
        runtime_report(&db, &mut sink, 2, true, &"03".repeat(32)).unwrap();
        let body = String::from_utf8(sink.0.unwrap()).unwrap();
        assert!(body.contains("\"fim_watch_holes\":{\"covered_by_reader\":2,\"reader_stale\":1}"), "{body}");
        assert!(
            body.contains("\"fim_reader\":{\"age_s\":60,\"code\":\"reader_file_unsafe\",\"omitted\":3,\"roots\":2,\"state\":\"refused\"}"),
            "{body}"
        );
        // Package logs: their state and counts.
        db.execute_batch(
            "INSERT INTO package_log_state VALUES('pkgs','dpkg','reading','root_file',1),('pac','pacman','absent','unverified',1);",
        )
        .unwrap();
        crate::state::bump(&db, "package_log_actions", 9).unwrap();
        let mut sink = Take(None);
        runtime_report(&db, &mut sink, 3, true, &"03".repeat(32)).unwrap();
        let body = String::from_utf8(sink.0.unwrap()).unwrap();
        assert!(!body.contains("package_index"), "{body}");
        db.execute_batch("INSERT INTO package_index_state VALUES(1,'ready',NULL,12,3456,1,0,1);").unwrap();
        let mut sink = Take(None);
        runtime_report(&db, &mut sink, 4, true, &"03".repeat(32)).unwrap();
        let body = String::from_utf8(sink.0.unwrap()).unwrap();
        assert!(
            body.contains(r#""package_index":{"builds":0,"bytes":3456,"complete":true,"entries":12,"fresh":false,"partial_builds":0,"state":"ready"}"#),
            "{body}"
        );
        assert!(
            body.contains(r#""package_logs":{"absent_polls":0,"actions":9,"other_lines":0,"records":0,"sources":[["pac","pacman","absent","unverified"],["pkgs","dpkg","reading","root_file"]],"undecoded_lines":0}"#),
            "{body}"
        );
    }
}
