//! Finite offline replay. Only local private artifacts are writable; no transport is constructed.
use crate::{
    Error, Result,
    detect_state::{DetectState, SavePolicy, StateReport},
    pipeline::{Classifier, Decided, Step, rule_fields},
    runtime::Manager,
    site::SiteConfig,
};
use serde::{Deserialize, Serialize};
use spud_ai::{
    inference::ChatModel,
    profiles::{Config, Qualifications, Registry},
};
use spud_proto::{Value, strict::Limits, types::Timestamp};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Deliberately normalized parity projection, shared with the offline Python oracle.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EventResult {
    pub source_digest: String,
    pub admission: String,
    pub case_created: bool,
    pub routine_retained: bool,
    pub severity: String,
    pub rule_ids: Vec<String>,
    #[serde(default)]
    pub rule_severity: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct Difference {
    pub source_digest: String,
    pub field: String,
    pub rust: serde_json::Value,
    pub python: serde_json::Value,
}
/// Compare all occurrences (including duplicates), never overwrite a digest collision.
pub fn compare(rust: &[EventResult], python: &[EventResult]) -> Vec<Difference> {
    let mut r = BTreeMap::<&str, Vec<&EventResult>>::new();
    let mut p = BTreeMap::<&str, Vec<&EventResult>>::new();
    for e in rust {
        r.entry(&e.source_digest).or_default().push(e);
    }
    for e in python {
        p.entry(&e.source_digest).or_default().push(e);
    }
    let keys: std::collections::BTreeSet<_> = r.keys().chain(p.keys()).copied().collect();
    let mut differences = Vec::new();
    for key in keys {
        let a = r.get(key).cloned().unwrap_or_default();
        let b = p.get(key).cloned().unwrap_or_default();
        if a.len() != b.len() {
            differences.push(Difference {
                source_digest: key.into(),
                field: "occurrences".into(),
                rust: a.len().into(),
                python: b.len().into(),
            });
        }
        for extra in a.iter().skip(b.len()) {
            differences.push(Difference {
                source_digest: key.into(),
                field: "missing_python_event".into(),
                rust: serde_json::to_value(extra).unwrap_or_default(),
                python: serde_json::Value::Null,
            });
        }
        for extra in b.iter().skip(a.len()) {
            differences.push(Difference {
                source_digest: key.into(),
                field: "missing_rust_event".into(),
                rust: serde_json::Value::Null,
                python: serde_json::to_value(extra).unwrap_or_default(),
            });
        }
        for (a, b) in a.iter().zip(b.iter()) {
            let av = serde_json::to_value(a).unwrap_or_default();
            let bv = serde_json::to_value(b).unwrap_or_default();
            for field in ["admission", "case_created", "routine_retained", "severity", "rule_ids", "rule_severity"] {
                if av.get(field) != bv.get(field) {
                    differences.push(Difference {
                        source_digest: key.into(),
                        field: field.into(),
                        rust: av.get(field).cloned().unwrap_or_default(),
                        python: bv.get(field).cloned().unwrap_or_default(),
                    });
                }
            }
        }
    }
    differences
}

/// Symlinks, devices, hardlinks and SQLite inputs are refused. File::open is read-only.
fn read_input(path: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    use std::os::unix::fs::MetadataExt;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() > MAX_BYTES {
        return Err(Error::new("shadow_input_refused"));
    }
    // Linux O_NOFOLLOW | O_NONBLOCK; reject substitution before a blocking read.
    let mut file = OpenOptions::new().read(true).custom_flags(0o400000 | 0o4000).open(path)?;
    let opened = file.metadata()?;
    if opened.ino() != meta.ino() || opened.dev() != meta.dev() {
        return Err(Error::new("shadow_input_changed"));
    }
    let mut bytes = Vec::new();
    file.by_ref().take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES || bytes.starts_with(b"SQLite format 3") {
        return Err(Error::new("shadow_input_refused"));
    }
    Ok(bytes)
}
fn lines(path: &Path) -> Result<Vec<Value>> {
    let bytes = read_input(path)?;
    let mut records = Vec::new();
    for line in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        if records.len() == 1000 {
            return Err(Error::new("shadow_record_limit"));
        }
        records.push(spud_proto::strict::parse(line, &Limits::EVENT).map_err(|e| Error::new(e.code()))?);
    }
    Ok(records)
}
fn save(path: &Path, value: &impl Serialize) -> Result<()> {
    let bytes = spud_proto::canonical::to_vec_serialize(value).map_err(|_| Error::new("shadow_encode"))?;
    use std::io::Write;
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    Ok(())
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub events: Vec<EventResult>,
    pub differences: Vec<Difference>,
    pub parity_checked: bool,
    pub reviewed: usize,
    pub incomplete: usize,
    pub model_quota_refused: usize,
    pub evidence_records: usize,
    pub execution: &'static str,
    pub notification_transport: &'static str,
    pub model_transport: &'static str,
    pub coverage_gaps: u64,
    pub history_evictions: BTreeMap<u32, u64>,
    pub history_bytes: usize,
    pub first_seen_evictions: u64,
    pub input_sha256: String,
    pub recorded_timing: bool,
    pub rejected_lines: Vec<serde_json::Value>,
    pub unmatched_context_records: usize,
    /// Warm-up inputs update detection state only; their events never appear in `events`
    /// and are never compared.
    pub warmup_inputs: usize,
    pub warmup_events: usize,
    pub warmup_rejected_lines: usize,
    pub warmup_rule_errors: usize,
    pub seeded_first_seen: Option<SeedReport>,
    pub state: Option<StateReport>,
}
/// Outcome of importing known first-seen tuples.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct SeedReport {
    pub added: usize,
    pub already_known: usize,
    pub ineligible: usize,
    pub rejected: usize,
    /// Tuples pushed out of the first-seen FIFO by this import (also a coverage gap).
    pub evicted: u64,
}
/// Optional durable state, seeding and warm-up for a shadow run.
#[derive(Clone, Debug, Default)]
pub struct ShadowOptions {
    /// Prior alert directories (same layout as the input: `alerts.json`, optional
    /// `timeline.jsonl`), replayed in order through the detection engine's state only
    /// (first-seen, history, cooldowns). Never compared, never admitted as cases.
    pub warmups: Vec<PathBuf>,
    /// SQLite state file: restored at start, saved in batches, flushed at the end.
    pub state: Option<PathBuf>,
    /// JSON lines of known first-seen tuples (`decoder`, `srcuser`/`extra_data`, `location`).
    pub seed_first_seen: Option<PathBuf>,
    pub save_policy: SavePolicy,
}
/// Most warm-up inputs one run accepts.
pub const MAX_WARMUPS: usize = 256;
/// No injection point for response, quarantine, network clients or outbound notifications.
/// The output must be a NEW directory under an existing private replay parent.
pub fn run(
    input: &Path,
    output: &Path,
    models: Option<&Path>,
    collector: &str,
    site: &SiteConfig,
    now: Timestamp,
) -> Result<Report> {
    run_with_intel(input, output, models, collector, site, now, &spud_intel::NoIntel)
}
/// Optional offline intel dependency. Default CLI uses NoIntel; callers own feed admission.
pub fn run_with_intel(
    input: &Path,
    output: &Path,
    models: Option<&Path>,
    collector: &str,
    site: &SiteConfig,
    now: Timestamp,
    intel: &dyn spud_intel::IntelLookup,
) -> Result<Report> {
    run_with_options(input, output, models, collector, site, now, intel, &ShadowOptions::default())
}
fn first_processing(dir: &Path, now: Timestamp) -> Result<Timestamp> {
    let timeline = dir.join("timeline.jsonl");
    if !timeline.try_exists()? {
        return Ok(now);
    }
    match lines(&timeline)?.first() {
        Some(t) => spud_ingest::intake::timestamp(t.get("processing_seconds")).map_err(|e| Error::new(e.code())),
        None => Ok(now),
    }
}
/// Shadow replay with optional durable state, first-seen seeding and warm-up inputs.
#[allow(clippy::too_many_arguments)]
pub fn run_with_options(
    input: &Path,
    output: &Path,
    models: Option<&Path>,
    collector: &str,
    site: &SiteConfig,
    now: Timestamp,
    intel: &dyn spud_intel::IntelLookup,
    options: &ShadowOptions,
) -> Result<Report> {
    if !input.is_absolute() || !output.is_absolute() {
        return Err(Error::new("offline_absolute_path_required"));
    }
    if options.warmups.len() > MAX_WARMUPS {
        return Err(Error::new("shadow_warmup_limit"));
    }
    let mut warm_dirs = Vec::new();
    for dir in &options.warmups {
        if !dir.is_absolute() {
            return Err(Error::new("offline_absolute_path_required"));
        }
        warm_dirs.push(fs::canonicalize(dir)?);
    }
    if let Some(state) = &options.state {
        if !state.is_absolute() {
            return Err(Error::new("offline_absolute_path_required"));
        }
        crate::runtime::check_replay_path(state.parent().ok_or(Error::new("shadow_output_parent"))?)?;
    }
    if let Some(seed) = &options.seed_first_seen
        && !seed.is_absolute()
    {
        return Err(Error::new("offline_absolute_path_required"));
    }
    let parent = output.parent().ok_or(Error::new("shadow_output_parent"))?;
    crate::runtime::check_replay_path(parent)?;
    let input = fs::canonicalize(input)?;
    let parent = fs::canonicalize(parent)?;
    if parent.starts_with(&input) || warm_dirs.iter().any(|dir| parent.starts_with(dir)) {
        return Err(Error::new("shadow_output_overlaps_input"));
    }
    let name = output.file_name().ok_or(Error::new("shadow_output_parent"))?;
    let output = parent.join(name);
    let alert_bytes = read_input(&input.join("alerts.json"))?;
    let records: Vec<_> = alert_bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()).take(1001).collect();
    if records.len() > 1000 {
        return Err(Error::new("shadow_record_limit"));
    }
    let timeline = input.join("timeline.jsonl");
    let timing = if timeline.try_exists()? { Some(lines(&timeline)?) } else { None };
    if timing.as_ref().is_some_and(|times| times.len() != records.len()) {
        return Err(Error::new("shadow_timeline_count"));
    }
    let input_sha256 = spud_proto::digest::sha256_hex(&alert_bytes).as_str().to_owned();
    let mut context = Vec::new();
    for (name, protocol) in [("flows.jsonl", false), ("protocol.jsonl", true)] {
        let path = input.join(name);
        if path.try_exists()? {
            for envelope in lines(&path)? {
                let digest = envelope
                    .get("source_digest")
                    .and_then(Value::as_str)
                    .ok_or(Error::new("context_digest_required"))?;
                crate::fixture::valid_hash(digest)?;
                let record = envelope.get("record").ok_or(Error::new("context_record_required"))?;
                if protocol {
                    spud_netsensor::projected::parse_projected_record(&spud_proto::canonical::to_vec(record), None)
                        .map_err(|_| Error::new("invalid_projected_record"))?;
                } else {
                    validate_flow(record)?;
                }
                context.push(envelope);
            }
        }
    }
    let config = match models {
        Some(path) => Config::load(path)?,
        None => Config::parse(spud_ai::profiles::DEFAULTS)?,
    };
    let model_hashes: Vec<_> = config.profiles.iter().map(|p| p.hash()).collect::<std::result::Result<_, _>>()?;
    let registry = Registry::new(config, &Qualifications::default(), "shadow-fake-only")?;
    fs::DirBuilder::new().mode(0o700).create(&output)?;
    let state = output.join("offline-manager-shadow");
    fs::DirBuilder::new().mode(0o700).create(&state)?;
    let mut manager = Manager::open(&state)?.with_enrollment(site.enrollment().clone());
    let mut rules = spud_detect::RuleEngine::new(spud_detect::baseline_rules().map_err(|e| Error::new(e.code()))?)
        .map_err(|e| Error::new(e.code()))?;
    // Restore happens at the first processing second this run will use, so entries that
    // expired while the process was down are dropped against the right clock.
    let restore_at = match warm_dirs.first() {
        Some(dir) => first_processing(dir, now)?,
        None => match timing.as_ref().and_then(|times| times.first()) {
            Some(t) => spud_ingest::intake::timestamp(t.get("processing_seconds")).map_err(|e| Error::new(e.code()))?,
            None => now,
        },
    };
    let mut durable = match &options.state {
        Some(path) => {
            let (state, _cold_start) =
                DetectState::open(path, &mut rules, restore_at.as_f64() as u64, options.save_policy)?;
            Some(state)
        }
        None => None,
    };
    let mut seeded = None;
    if let Some(path) = &options.seed_first_seen {
        let mut seed = SeedReport::default();
        for record in lines(path)? {
            let fields: BTreeMap<&str, &str> = match record.as_object() {
                Some(map) => map.iter().filter_map(|(k, v)| v.as_str().map(|v| (k.as_str(), v))).collect(),
                None => {
                    seed.rejected += 1;
                    continue;
                }
            };
            match rules.seed_first_seen(&fields) {
                Ok(spud_detect::SeedOutcome::Added { evicted }) => {
                    seed.added += 1;
                    seed.evicted = seed.evicted.saturating_add(evicted);
                }
                Ok(spud_detect::SeedOutcome::AlreadyKnown) => seed.already_known += 1,
                Ok(spud_detect::SeedOutcome::Ineligible) => seed.ineligible += 1,
                Err(_) => seed.rejected += 1,
            }
        }
        seeded = Some(seed);
    }
    let mut warm = (0usize, 0usize, 0usize); // events, rejected lines, rule errors
    let mut warm_last: Option<Timestamp> = None;
    for dir in &warm_dirs {
        let bytes = read_input(&dir.join("alerts.json"))?;
        let records: Vec<_> = bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()).take(1001).collect();
        if records.len() > 1000 {
            return Err(Error::new("shadow_record_limit"));
        }
        let timeline = dir.join("timeline.jsonl");
        let times = if timeline.try_exists()? { Some(lines(&timeline)?) } else { None };
        if times.as_ref().is_some_and(|times| times.len() != records.len()) {
            return Err(Error::new("shadow_timeline_count"));
        }
        for (index, bytes) in records.into_iter().enumerate() {
            let processing = match times.as_ref().and_then(|times| times.get(index)) {
                Some(t) => {
                    spud_ingest::intake::timestamp(t.get("processing_seconds")).map_err(|e| Error::new(e.code()))?
                }
                None => now,
            };
            if warm_last.is_some_and(|last| processing.as_f64() < last.as_f64()) {
                return Err(Error::new("shadow_timeline_regression"));
            }
            warm_last = Some(processing);
            let Ok(record) = spud_proto::strict::parse(bytes, &Limits::EVENT) else {
                warm.1 += 1;
                continue;
            };
            // Same admission as the main run. Warm-up feeds the detection engine only: routine
            // session/admin classifier state is per-run (not persisted) and starts cold, as
            // the Python reference does.
            if spud_ingest::intake::normalize(&record, "wazuh-alert", collector).is_err() {
                warm.1 += 1;
                continue;
            }
            let seconds = processing.as_f64() as u64;
            let evaluated = rules.evaluate(
                &spud_detect::RuleEvent {
                    asset: record.get("agent").and_then(|v| v.get("id")).and_then(Value::as_str).unwrap_or("unresolved"),
                    fields: rule_fields(&record),
                },
                seconds,
            );
            if evaluated.is_err() {
                rules.coverage_gaps = rules.coverage_gaps.saturating_add(1);
                warm.2 += 1;
            }
            warm.0 += 1;
            if let Some(state) = durable.as_mut() {
                state.note_event(&rules, seconds);
            }
        }
    }
    let mut report = Report {
        schema: "spudguard.shadow.v1",
        events: Vec::new(),
        differences: Vec::new(),
        parity_checked: false,
        reviewed: 0,
        incomplete: 0,
        model_quota_refused: 0,
        evidence_records: context.len(),
        execution: "none",
        notification_transport: "private_file_only",
        model_transport: "fake_only",
        coverage_gaps: 0,
        history_evictions: BTreeMap::new(),
        history_bytes: 0,
        first_seen_evictions: 0,
        input_sha256,
        recorded_timing: timing.is_some(),
        rejected_lines: Vec::new(),
        unmatched_context_records: 0,
        warmup_inputs: warm_dirs.len(),
        warmup_events: warm.0,
        warmup_rejected_lines: warm.1,
        warmup_rule_errors: warm.2,
        seeded_first_seen: seeded,
        state: None,
    };
    let mut evidence = Vec::new();
    // Warm-up above used the engine directly; from here every record takes the shared step.
    let mut classifier = Classifier::new(rules, site.routine(), collector);
    let mut previous = now;
    if let Some(last) = warm_last
        && last.as_f64() > previous.as_f64()
    {
        previous = last;
    }
    for (index, bytes) in records.into_iter().enumerate() {
        let processing = match timing.as_ref().and_then(|times| times.get(index)) {
            Some(t) => spud_ingest::intake::timestamp(t.get("processing_seconds")).map_err(|e| Error::new(e.code()))?,
            None => now,
        };
        if processing.as_f64() < previous.as_f64() {
            return Err(Error::new("shadow_timeline_regression"));
        }
        previous = processing;
        let decided = match classifier.step(bytes, processing, durable.as_mut())? {
            Step::Rejected { code } => {
                report.rejected_lines.push(serde_json::json!({"line":index+1,"sha256":spud_proto::digest::sha256_hex(bytes).as_str(),"code":code}));
                continue;
            }
            Step::Unclassified { record, event, code } => {
                report.events.push(EventResult {
                    source_digest: spud_proto::digest::digest_value(&record).as_str().into(),
                    admission: code.into(),
                    case_created: false,
                    routine_retained: false,
                    severity: event.get("detector_severity").and_then(Value::as_str).unwrap_or("").into(),
                    rule_ids: Vec::new(),
                    rule_severity: None,
                });
                continue;
            }
            Step::Decided(decided) => *decided,
        };
        let Decided { record, event, digest, routine, matched, rule_error } = decided;
        let mut result = EventResult {
            source_digest: digest.clone(),
            admission: if routine { "routine" } else { "pending" }.into(),
            case_created: false,
            routine_retained: routine,
            severity: event.get("detector_severity").and_then(Value::as_str).unwrap_or("low").into(),
            rule_severity: matched
                .filter(|m| m.log)
                .map(|m| {
                    if m.level >= 13 {
                        "critical"
                    } else if m.level >= 10 {
                        "high"
                    } else if m.level >= 5 {
                        "medium"
                    } else {
                        "low"
                    }
                })
                .map(str::to_owned),
            rule_ids: matched.into_iter().filter(|m| m.log).map(|m| m.id.to_string()).collect(),
        };
        let triage = spud_ai::triage::triage(&event, now.as_f64(), None)?;
        let context_count =
            context.iter().filter(|v| v.get("source_digest").and_then(Value::as_str) == Some(digest.as_str())).count();
        let mut item = serde_json::json!({"source_digest":digest,"routine":routine,"event":event,"context_attachment_omitted":context_count.saturating_sub(8),"context":context.iter().filter(|v|v.get("source_digest").and_then(Value::as_str)==Some(digest.as_str())).take(8).collect::<Vec<_>>()});
        let mut hits = Vec::new();
        for key in ["src_ip", "dst_ip"] {
            if let Some(ip) = event.get(key).and_then(Value::as_str).and_then(|s| s.parse().ok()) {
                let obs = spud_intel::Observation::new(
                    if key == "src_ip" {
                        spud_intel::context::AddrRole::Source
                    } else {
                        spud_intel::context::AddrRole::Destination
                    },
                    ip,
                    now.as_f64() as i64,
                    now.as_f64() as i64,
                    "shadow",
                    None,
                )
                .map_err(|_| Error::new("intel_observation"))?;
                hits.extend(intel.match_ip(&obs, now.as_f64() as i64));
            }
        }
        for envelope in
            context.iter().filter(|v| v.get("source_digest").and_then(Value::as_str) == Some(digest.as_str()))
        {
            if let Some(record) = envelope.get("record") {
                for (key, role) in [
                    ("src_addr", spud_intel::context::AddrRole::Source),
                    ("dst_addr", spud_intel::context::AddrRole::Destination),
                    ("orig_h", spud_intel::context::AddrRole::Source),
                    ("resp_h", spud_intel::context::AddrRole::Destination),
                ] {
                    if let Some(ip) = record.get(key).and_then(Value::as_str).and_then(|s| s.parse().ok()) {
                        let at = record.get("ts").and_then(Value::as_i64).unwrap_or(now.as_f64() as i64);
                        let obs = spud_intel::Observation::new(role, ip, at, at, "shadow-context", None)
                            .map_err(|_| Error::new("intel_observation"))?;
                        hits.extend(intel.match_ip(&obs, now.as_f64() as i64));
                    }
                }
            }
        }
        let object = item.as_object_mut().ok_or(Error::new("shadow_encode"))?;
        object.insert("rule_error".into(), serde_json::json!(rule_error));
        object.insert("triage".into(), serde_json::to_value(triage).map_err(|_| Error::new("shadow_encode"))?);
        object.insert("intel_context".into(), serde_json::to_value(hits).map_err(|_| Error::new("shadow_encode"))?);
        if !routine {
            match crate::pipeline::admit(&mut manager, collector, record, processing) {
                Ok(ack) => {
                    result.case_created = ack.accepted > 0;
                    result.admission = if ack.accepted > 0 { "accepted" } else { "duplicate" }.into();
                }
                Err(e) => {
                    result.admission = e.code().into();
                }
            }
        }
        evidence.push(item);
        report.events.push(result);
    }
    let now = previous;
    // Existing WorkQueue provides urgent reserve, byte quotas, leases and case state.
    for _ in 0..1000 {
        let Some(claim) = manager.queue.0.claim(now, 120)? else { break };
        if report.reviewed + report.incomplete >= 10 {
            let result = crate::object([
                ("status", "incomplete".into()),
                ("reason", "shadow_model_quota".into()),
                ("source_alert_retained", true.into()),
                ("execution", "none".into()),
            ]);
            manager.queue.0.finish(&claim, &result, now)?;
            report.model_quota_refused += 1;
            continue;
        }
        let seed = claim.event.get("event_id").and_then(Value::as_str).ok_or(Error::new("invalid_event"))?;
        let projected = spud_ai::projector::evidence_for(&claim.event, manager.names())?;
        let device = projected.asset_ids().first().copied().ok_or(Error::new("invalid_event"))?.to_owned();
        let mut data = projected.data().clone();
        let digest = claim.event.get("source_digest").and_then(Value::as_str).unwrap_or("");
        let attached: Vec<_> = evidence
            .iter()
            .filter(|e| e.get("source_digest").and_then(serde_json::Value::as_str) == Some(digest))
            .take(1)
            .collect();
        let mut context_ids = Vec::new();
        if let Value::Object(ref mut object) = data
            && let Some(Value::Array(events)) = object.get_mut("events")
        {
            for item in attached {
                for (kind, values) in
                    [("sensor_context", item.get("context")), ("intel_context", item.get("intel_context"))]
                {
                    for value in values.and_then(serde_json::Value::as_array).into_iter().flatten().take(8) {
                        let value = Value::try_from(value.clone()).map_err(|_| Error::new("context_encode"))?;
                        let hash = spud_proto::digest::digest_value(&value);
                        let id = format!("ctx-{hash}");
                        context_ids.push(id.clone());
                        let message = spud_proto::canonical::to_string(&value);
                        let message = if message.len() <= 1600 {
                            message
                        } else {
                            format!("Bounded context omitted; sha256={hash}")
                        };
                        events.push(Value::Object(crate::object([
                            ("event_id", id.into()),
                            ("device_id", device.as_str().into()),
                            ("time", (now.as_f64() as i64).into()),
                            ("severity", "low".into()),
                            ("kind", kind.into()),
                            ("message", message.into()),
                        ])));
                    }
                }
            }
        }
        let scoped = spud_ai::evidence::CaseEvidence::new(&data)?;
        let mut audit = spud_ai::audit::MemoryAudit::default();
        // Advisory screening uses the same profile router. It never clears a source case.
        let screening = if claim.event.get("detector_severity").and_then(Value::as_str) == Some("low") {
            registry.screen(|p| Value::try_from(serde_json::json!({"status":"ok","model":p.id,"decision":{"disposition":"needs_review","probabilities":{"routine":0.0,"needs_review":1.0,"suspicious":0.0},"confidence":0.0}})).map_err(|_| spud_ai::error::AiError::rejected("fake_encoding"))).map(|d| d.to_value()).unwrap_or_else(|_| "screen_unavailable".into())
        } else {
            "urgent_bypass".into()
        };
        let mut review = registry.investigate(&scoped, seed, &mut audit, now, |p| {
            Ok(Box::new(FakeModel { id: p.id.clone(), seed: seed.into(), device: device.clone(), queried: false }))
        })?;
        review.insert("audit_kinds".into(), audit.kinds().into_iter().map(Value::from).collect::<Vec<_>>().into());
        review.insert("screening_advisory".into(), screening);
        review.insert("d1_eligible".into(), spud_ai::d1::eligible(&claim.event).into());
        review
            .insert("context_evidence_ids".into(), context_ids.into_iter().map(Value::from).collect::<Vec<_>>().into());
        review.insert("model_transport".into(), "fake_only".into());
        if review.get("status").and_then(Value::as_str) == Some("investigated") {
            report.reviewed += 1;
        } else {
            report.incomplete += 1;
        }
        manager.queue.0.finish(&claim, &review, now)?;
    }
    let reference = input.join("python.jsonl");
    if reference.try_exists()? {
        let reference: Vec<EventResult> = lines(&reference)?
            .into_iter()
            .map(|v| {
                spud_proto::from_slice(&spud_proto::canonical::to_vec(&v), &Limits::EVENT)
                    .map_err(|e| Error::new(e.code()))
            })
            .collect::<Result<_>>()?;
        report.differences = compare(&report.events, &reference);
        report.parity_checked = true;
    }
    if let Some(state) = durable.as_mut() {
        state.flush(&classifier.rules, previous.as_f64() as u64);
        report.state = Some(state.report());
    }
    report.coverage_gaps = classifier.rules.coverage_gaps;
    report.history_evictions = classifier.rules.history_evictions.clone();
    report.history_bytes = classifier.rules.history_bytes();
    report.first_seen_evictions = classifier.rules.first_seen_evictions;
    report.unmatched_context_records = context
        .iter()
        .filter(|v| {
            !report
                .events
                .iter()
                .any(|e| v.get("source_digest").and_then(Value::as_str) == Some(e.source_digest.as_str()))
        })
        .count();
    save(&output.join("context-records.json"), &context)?;
    save(&output.join("evidence.json"), &evidence)?;
    save(&output.join("notifications.json"), &manager.outbox(100)?)?;
    let mut statement = manager
        .queue
        .0
        .db()
        .prepare("SELECT event_id,severity,state FROM notifications ORDER BY created,event_id LIMIT 1001")?;
    let rows = statement
        .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?)))?;
    let mut messages = Vec::new();
    for row in rows {
        let (id, severity, state) = row?;
        let body = spud_notify::message::single_message(&id, &severity, true).map_err(|e| Error::new(e.code()))?;
        messages.push(serde_json::json!({"event_id":id,"state":state,"sink":"file_only","body":String::from_utf8(body).map_err(|_| Error::new("notification_encoding"))?,"real_publication_verified":false}));
    }
    save(&output.join("notification-messages.json"), &messages)?;
    save(&output.join("model-profiles.json"), &model_hashes)?;
    save(&output.join("report.json"), &report)?;
    Ok(report)
}

/// Legacy gate compatibility stays available separately. Shadow never constructs it.
/// Changing aliases or strict verdict admission on the real gate is a protected-host owner change.
pub type LegacyGateAdapter<T> = spud_ai::inference::ssh::GateModel<T>;

struct FakeModel {
    id: String,
    seed: String,
    device: String,
    queried: bool,
}
impl ChatModel for FakeModel {
    fn name(&self) -> &str {
        &self.id
    }
    fn timeout_secs(&self) -> f64 {
        1.0
    }
    fn complete(&mut self, _: &[spud_ai::budget::Message]) -> spud_ai::error::AiResult<Value> {
        if !self.queried {
            self.queried = true;
            return Value::try_from(
                serde_json::json!({"type":"query","tool":"related_events","args":{"device_id":self.device}}),
            )
            .map_err(|_| spud_ai::error::AiError::rejected("fake_encoding"));
        }
        Value::try_from(serde_json::json!({"type":"verdict","disposition":"needs_review","confidence":"low","abstain":false,"primary_evidence":[self.seed],"context_evidence":[],"uncertainty":["Offline fake model; no inference qualification."],"summary":"Offline shadow review fixture.","execution":"none"})).map_err(|_| spud_ai::error::AiError::rejected("fake_encoding"))
    }
}
fn validate_flow(v: &Value) -> Result<()> {
    if spud_proto::canonical::to_vec(v).len() > 4096 {
        return Err(Error::new("flow_record_limit"));
    }
    let map = v.as_object().ok_or(Error::new("invalid_flow"))?;
    let allowed = [
        "src_addr",
        "dst_addr",
        "src_port",
        "dst_port",
        "proto",
        "proto_num",
        "bytes",
        "packets",
        "src_mac",
        "dst_mac",
        "in_if",
        "out_if",
        "tcp_flags",
        "sequence_num",
        "observation_domain_id",
        "sampling_rate",
        "sampling_rate_ie",
        "scoped_sampling_interval",
        "sampler_address",
        "time_received_ns",
        "time_flow_start_ns",
        "time_flow_end_ns",
    ];
    if map.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(Error::new("invalid_flow"));
    }
    if !v.get("src_mac").and_then(Value::as_str).is_some_and(|s| spud_flow::model::parse_mac(s).is_some())
        || !matches!(
            v.get("proto").and_then(Value::as_str),
            Some("TCP" | "UDP" | "ICMP" | "IPv6-ICMP" | "HOPOPT" | "unknown")
        )
    {
        return Err(Error::new("invalid_flow"));
    }

    for key in ["src_addr", "dst_addr"] {
        let ip: std::net::IpAddr = v
            .get(key)
            .and_then(Value::as_str)
            .ok_or(Error::new("invalid_flow"))?
            .parse()
            .map_err(|_| Error::new("invalid_flow"))?;
        if spud_flow::model::normalize_ip(ip).to_string() != v.get(key).and_then(Value::as_str).unwrap_or("") {
            return Err(Error::new("invalid_flow"));
        }
    }
    if !v.get("dst_port").and_then(Value::as_u64).is_some_and(|n| n <= 65535)
        || v.get("bytes").and_then(Value::as_u64).is_none()
    {
        return Err(Error::new("invalid_flow"));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // Synthetic fixture construction and required matches only.
mod projection_tests {
    use super::*;
    use crate::pipeline::predecoded_body;
    fn check(raw: serde_json::Value, expected: u32) {
        let record = Value::try_from(raw).unwrap();
        let mut rules = spud_detect::RuleEngine::new(spud_detect::baseline_rules().unwrap()).unwrap();
        let found = rules
            .evaluate(&spud_detect::RuleEvent { asset: "example.test", fields: rule_fields(&record) }, 100)
            .unwrap()
            .unwrap();
        assert_eq!(found.id, expected);
        assert!(found.log);
    }
    #[test]
    fn decoder_projection_supplies_web_status_and_first_use() {
        check(serde_json::json!({"decoder":{"name":"web-accesslog"},
            "data":{"id":"404","url":"/example","srcip":"192.0.2.1"}}), 31101);
        check(serde_json::json!({"decoder":{"name":"web-accesslog"},
            "data":{"id":"404","url":"/?q=%3Cscript","srcip":"192.0.2.1"}}), 31105);
        check(serde_json::json!({"decoder":{"name":"sudo"},"location":"/example/auth.log",
            "data":{"srcuser":"example"},"full_log":"example ; USER=root ; COMMAND=/usr/bin/true"}), 5403);
        check(serde_json::json!({"decoder":{"name":"ossec"},"location":"example",
            "data":{"extra_data":"example"},"full_log":"ossec: Agent started: 'example'"}), 501);
    }

    #[test]
    fn recorded_failure_counts_and_reusable_summary() {
        let mut engine = spud_detect::RuleEngine::new(spud_detect::baseline_rules().unwrap()).unwrap();
        let failure = Value::try_from(serde_json::json!({"decoder":{"name":"sshd"},
            "data":{"srcip":"192.0.2.1"},"full_log":"Invalid user example from 192.0.2.1"})).unwrap();
        for i in 0..8 {
            let found = engine.evaluate(&spud_detect::RuleEvent {asset:"example", fields:rule_fields(&failure)}, 100+i).unwrap().unwrap();
            assert_eq!(found.id, if i == 7 {5712} else {5710});
        }
        let success = Value::try_from(serde_json::json!({"decoder":{"name":"sshd"},
            "data":{"srcip":"192.0.2.1"},"full_log":"Accepted publickey for example from 192.0.2.1"})).unwrap();
        for now in [108, 109, 110] {
            let found = engine.evaluate(&spud_detect::RuleEvent {asset:"example", fields:rule_fields(&success)}, now).unwrap().unwrap();
            assert_eq!(found.id, 40112);
        }
        let mut engine = spud_detect::RuleEngine::new(spud_detect::baseline_rules().unwrap()).unwrap();
        let denied = Value::try_from(serde_json::json!({"decoder":{"name":"sshd"},
            "full_log":"User example not allowed because example policy"})).unwrap();
        for i in 0..8 {
            let found = engine.evaluate(&spud_detect::RuleEvent {asset:"example",fields:rule_fields(&denied)},100+i).unwrap().unwrap();
            assert_eq!(found.id, if i == 7 {5719} else {5718});
        }
        let mut engine = spud_detect::RuleEngine::new(spud_detect::baseline_rules().unwrap()).unwrap();
        for i in 0..8 {
            let port = (1000+i).to_string();
            let block = Value::try_from(serde_json::json!({"decoder":{"name":"kernel"},
                "data":{"action":"UFW BLOCK","srcip":"192.0.2.1","dstip":"192.0.2.2","dstport":port},
                "full_log":"[UFW BLOCK] PROTO=TCP"})).unwrap();
            let found = engine.evaluate(&spud_detect::RuleEvent {asset:"example",fields:rule_fields(&block)},100+i).unwrap().unwrap();
            assert_eq!(found.id, if i == 7 {100761} else {100760});
        }
    }

    #[test]
    fn syslog_header_is_removed_without_weakening_anchored_rules() {
        for (body, expected) in [
            ("Accepted publickey for example from 192.0.2.1 port 22 ssh2: ED25519 example", 5715),
            ("Failed password for example from 192.0.2.1 port 22 ssh2", 5760),
        ] {
            check(
                serde_json::json!({"decoder":{"name":"sshd"},
                "predecoder":{"timestamp":"Nov 01 12:00:00","hostname":"example.test","program_name":"sshd"},
                "full_log":format!("Nov 01 12:00:00 example.test sshd[123]: {body}")}),
                expected,
            );
        }
        let record = Value::try_from(serde_json::json!({"predecoder":{"timestamp":"Nov 01 12:00:00","hostname":"example.test","program_name":"sshd"}})).unwrap();
        for raw in [
            "Accepted publickey",
            "Nov 01 12:00:00 other.test sshd[123]: Accepted publickey",
            "Nov 01 12:00:00 example.test sshd[bad]: Accepted publickey",
        ] {
            assert_eq!(predecoded_body(&record, raw), None);
        }
    }
    #[test]
    fn nested_audit_fields_reach_all_shell_rule_branches() {
        for (euid, expected) in [("0", 100743), ("33", 100742)] {
            check(
                serde_json::json!({"decoder":{"name":"auditd","parent":"auditd"},
                "data":{"audit":{"key":"defense_exec","type":"SYSCALL","success":"yes",
                    "exe":"/usr/bin/dash","euid":euid,"auid":"4294967295","tty":"(none)",
                    "execve":{"argc":"2","a0":"sh","a1":"/example.test/check.sh"},
                    "file":{"name":"/usr/bin/sh"}}}}),
                expected,
            );
        }
    }
    #[test]
    fn syscheck_decoder_family_reaches_fim_and_service_children() {
        for (decoder, event, path, expected) in [
            ("syscheck_new_entry", "added", "/example.test/file", 554),
            ("syscheck_integrity_changed", "modified", "/example.test/file", 550),
            ("syscheck_deleted", "deleted", "/example.test/file", 553),
            ("syscheck_new_entry", "added", "/etc/systemd/system/example.service", 100766),
            ("syscheck_integrity_changed", "modified", "/etc/systemd/system/example.service", 100766),
        ] {
            check(serde_json::json!({"decoder":{"name":decoder},"syscheck":{"event":event,"path":path}}), expected);
        }
    }
}
