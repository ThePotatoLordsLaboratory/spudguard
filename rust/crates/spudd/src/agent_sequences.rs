//! Operator-only offline ordered-sequence findings over exported `spudd agent-decisions` JSONL.
//! Reads input read-only via [`spud_store::fs::open_regular_reader`], writes a separate private
//! findings report in a new exclusively created directory, and never alters originals, live
//! event timing, stores, cases, models or actions.
use crate::{
    Error, Result,
    agent_decide::{DecisionLine, validate_decision_line},
};
use serde::Serialize;
use spud_proto::{canonical, digest, strict::Limits};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Component, Path, PathBuf},
};

pub const SCHEMA: &str = "spudguard.agent-sequences.v1";
pub const OUTPUT_FILE: &str = "findings.json";
pub const MARKER_FILE: &str = "AGENT-SEQUENCES-ONLY";
const MARKER_BYTES: &[u8] = b"spudguard.agent-sequences.v1\noffline-ordered-findings-only\n";

pub const RULE_ID: &str = "sg-seq-priv-fail-success-file-change-v1";
pub const RULE_DESCRIPTION: &str = "Two distinct su/sudo failure events, then a successful su event, then a watched file change on the same mapped device within 600 seconds.";

pub const WINDOW_SECONDS: i64 = 600;
pub const WINDOW_MS: i64 = WINDOW_SECONDS * 1_000;
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_LINE_BYTES: usize = 16 * 1024;
pub const MAX_LINES: usize = 100_000;
pub const MAX_DEVICES: usize = 256;
pub const MAX_FINDINGS: usize = 1_000;
const MAX_OBSERVED_MS: i64 = 253_402_300_799_999;
const LINE_LIMITS: Limits = Limits::with_max_bytes(MAX_LINE_BYTES).max_depth(8);

/// Verified against `spud-detect/src/corpus.rs` and `spud-detect/src/labels.rs` (fc32e8d):
/// 5301/5302 (su failed / failed to root), 5401/5404 (sudo wrong password / 3 attempts),
/// 5405/100767 (sudo not in sudoers and its escalated child), 5406 (sudo command not allowed).
pub const PRIVILEGE_FAIL_RULES: [u32; 7] = [5301, 5302, 5401, 5404, 5405, 5406, 100767];
/// Verified against `spud-detect/src/corpus.rs` and `spud-detect/src/labels.rs` (fc32e8d):
/// 5303/5304/5305 cover su success to root, to another user and first-time success.
/// A sudo COMMAND field (5402/5407) may also occur on a refusal. This export lacks the log text.
pub const PRIVILEGE_SUCCESS_RULES: [u32; 3] = [5303, 5304, 5305];
/// Verified against `spud-detect/src/corpus.rs` and `spud-detect/src/labels.rs` (fc32e8d):
/// 550 (modified), 553 (deleted), 554 (added), 100766 (systemd service file added/changed).
/// Watched FIM file changes only; DecisionLine carries no path and persistence is not claimed.
pub const WATCHED_FILE_CHANGE_RULES: [u32; 4] = [550, 553, 554, 100766];

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReportScope {
    pub mode: &'static str,
    pub input_source: &'static str,
    pub input_authenticated: bool,
    pub hot_store_only_export_note: &'static str,
    pub coverage: &'static str,
    pub execution: &'static str,
    pub cases_created: bool,
    pub actions_taken: bool,
    pub model_calls: u64,
    pub live_event_timing_changed: bool,
    pub ordering: &'static str,
    pub selection: &'static str,
    pub tie_policy: &'static str,
    pub persistence_claimed: bool,
    pub same_account_or_process_verified: bool,
    pub file_path_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReportBounds {
    pub max_input_bytes: usize,
    pub max_line_bytes: usize,
    pub max_lines: usize,
    pub max_devices: usize,
    pub max_findings: usize,
    pub window_seconds: i64,
    pub window_ms: i64,
    pub findings_truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleSpec {
    pub rule_id: &'static str,
    pub description: &'static str,
    pub window_seconds: i64,
    pub window_ms: i64,
    pub min_failed_privilege_attempts: usize,
    pub privilege_fail_rule_ids: &'static [u32],
    pub privilege_success_rule_ids: &'static [u32],
    pub watched_file_change_rule_ids: &'static [u32],
    pub persistence_claimed: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ExclusionCounts {
    pub unmapped_records: usize,
    pub gap_records: usize,
    pub engine_gap_records: usize,
    pub excluded_at_gap_timestamp: usize,
    pub late_records: usize,
    pub ahead_records: usize,
    pub forced_records: usize,
    pub timing_excluded_records: usize,
    pub ambiguous_timestamp_ties: usize,
    pub devices_with_gaps: usize,
    pub repeated_observations: usize,
    pub step_records_without_identity: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ReportCounts {
    pub input_bytes: usize,
    pub lines_parsed: usize,
    pub mapped_records: usize,
    pub evaluated_records: usize,
    pub relevant_step_records: usize,
    pub devices_evaluated: usize,
    pub observed_min_ms: Option<i64>,
    pub observed_max_ms: Option<i64>,
    pub findings_total: usize,
    pub findings_reported: usize,
    pub findings_omitted: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StepCitation {
    pub step: &'static str,
    pub record: i64,
    pub line_index: usize,
    pub line_sha256: String,
    pub asset: String,
    pub observed_ms: i64,
    pub rule_id: u32,
    pub rule_level: u8,
    pub outcome: String,
    pub routine: bool,
    pub announcement: Option<String>,
    pub fold_case: Option<i64>,
    pub event_id_sha256: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SequenceFinding {
    pub finding_sha256: String,
    pub rule_id: &'static str,
    pub device: String,
    pub asset: String,
    pub first_observed_ms: i64,
    pub last_observed_ms: i64,
    pub span_ms: i64,
    pub device_had_gaps: bool,
    pub window_excluded_timing_records: usize,
    pub steps: [StepCitation; 4],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SequenceReport {
    pub schema: &'static str,
    pub source_sha256: String,
    pub scope: ReportScope,
    pub bounds: ReportBounds,
    pub rule: RuleSpec,
    pub counts: ReportCounts,
    pub exclusions: ExclusionCounts,
    pub findings: Vec<SequenceFinding>,
}

impl SequenceReport {
    /// Static status and counts line safe for stdout; never echoes paths, device IDs,
    /// asset IDs, event IDs or raw input text.
    pub fn status_line(&self) -> String {
        format!(
            "spudd: agent_sequences_written schema={} execution=none cases_created=false actions_taken=false lines={} evaluated={} devices={} findings={} omitted={} truncated={} unmapped={} gaps={} engine_gaps={} late={} ahead={} forced={} ties={}",
            self.schema,
            self.counts.lines_parsed,
            self.counts.evaluated_records,
            self.counts.devices_evaluated,
            self.counts.findings_reported,
            self.counts.findings_omitted,
            self.bounds.findings_truncated,
            self.exclusions.unmapped_records,
            self.exclusions.gap_records,
            self.exclusions.engine_gap_records,
            self.exclusions.late_records,
            self.exclusions.ahead_records,
            self.exclusions.forced_records,
            self.exclusions.ambiguous_timestamp_ties,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StepKind {
    PrivilegeFail,
    PrivilegeSuccess,
    WatchedFileChange,
}

struct CandidateEvent {
    kind: StepKind,
    record: i64,
    line_index: usize,
    line_sha256: String,
    asset: String,
    observed_ms: i64,
    rule_id: u32,
    rule_level: u8,
    outcome: String,
    routine: bool,
    announcement: Option<String>,
    fold_case: Option<i64>,
    event_id_sha256: Option<String>,
}

impl CandidateEvent {
    fn to_citation(&self, step: &'static str) -> StepCitation {
        StepCitation {
            step,
            record: self.record,
            line_index: self.line_index,
            line_sha256: self.line_sha256.clone(),
            asset: self.asset.clone(),
            observed_ms: self.observed_ms,
            rule_id: self.rule_id,
            rule_level: self.rule_level,
            outcome: self.outcome.clone(),
            routine: self.routine,
            announcement: self.announcement.clone(),
            fold_case: self.fold_case,
            event_id_sha256: self.event_id_sha256.clone(),
        }
    }
}

#[derive(Default)]
struct DeviceBucket {
    mapped_asset: Option<String>,
    events: Vec<CandidateEvent>,
    gap_times: BTreeSet<i64>,
    excluded_timing_ms: Vec<i64>,
}

/// Read an exported `spudd agent-decisions` JSONL file read-only and write a separate private
/// ordered-findings report into the new `output` directory.
pub fn run(input: &Path, output: &Path) -> Result<SequenceReport> {
    let (parent, resolved_output) = prepare_output_path(output)?;
    let bytes = read_bounded_regular(input, MAX_INPUT_BYTES)?;
    let report = evaluate_bytes(&bytes)?;
    write_report(&parent, &resolved_output, &report)?;
    Ok(report)
}

/// Pure offline evaluation of exported `agent-decisions` JSONL bytes.
pub fn evaluate_bytes(bytes: &[u8]) -> Result<SequenceReport> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(Error::new("agent_sequences_input_too_large"));
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(Error::new("agent_decision_line_invalid"));
    }
    let source_sha256 = digest::sha256_hex(bytes).as_str().to_owned();
    let mut counts = ReportCounts { input_bytes: bytes.len(), ..ReportCounts::default() };
    let mut exclusions = ExclusionCounts::default();
    let mut seen_records: BTreeSet<i64> = BTreeSet::new();
    let mut devices: BTreeMap<String, DeviceBucket> = BTreeMap::new();
    let mut mapped_assets = BTreeSet::new();

    for (line_index, raw) in bytes.split_inclusive(|b| *b == b'\n').enumerate() {
        if line_index >= MAX_LINES {
            return Err(Error::new("agent_sequences_line_limit"));
        }
        let raw_line = raw.strip_suffix(b"\n").unwrap_or(raw);
        if raw_line.len() > MAX_LINE_BYTES {
            return Err(Error::new("agent_sequences_line_too_large"));
        }
        let value = spud_proto::strict::parse(raw_line, &LINE_LIMITS).map_err(|e| Error::new(e.code()))?;
        let line = validate_decision_line(
            spud_proto::from_value(value).map_err(|_| Error::new("agent_decision_line_invalid"))?,
        )?;
        if line.record <= 0 {
            return Err(Error::new("agent_sequences_invalid_record_id"));
        }
        if !seen_records.insert(line.record) {
            return Err(Error::new("agent_sequences_duplicate_record"));
        }
        spud_wire::ids::DeviceId::parse(&line.device).map_err(|_| Error::new("agent_sequences_invalid_device"))?;
        if !valid_asset(&line.asset, line.mapped) {
            return Err(Error::new("agent_sequences_invalid_asset"));
        }
        if !(0..=MAX_OBSERVED_MS).contains(&line.observed_ms) {
            return Err(Error::new("agent_sequences_invalid_timestamp"));
        }
        counts.lines_parsed += 1;
        if !devices.contains_key(&line.device) && devices.len() >= MAX_DEVICES {
            return Err(Error::new("agent_sequences_device_limit"));
        }
        let step = classify_step(&line);
        let bucket = devices.entry(line.device).or_default();
        if !line.mapped {
            exclusions.unmapped_records += 1;
            bucket.gap_times.insert(line.observed_ms);
            continue;
        }
        counts.mapped_records += 1;
        if bucket.mapped_asset.as_ref().is_some_and(|asset| *asset != line.asset) {
            return Err(Error::new("agent_sequences_device_mapping_changed"));
        }
        if bucket.mapped_asset.is_none() {
            if !mapped_assets.insert(line.asset.clone()) {
                return Err(Error::new("agent_sequences_asset_key_changed"));
            }
            bucket.mapped_asset = Some(line.asset.clone());
        }
        if line.outcome == "evidence_only" && line.code.as_deref() == Some("gap") {
            exclusions.gap_records += 1;
            bucket.gap_times.insert(line.observed_ms);
            continue;
        }
        if line.outcome == "no_match" && line.code.is_some() {
            exclusions.engine_gap_records += 1;
            bucket.gap_times.insert(line.observed_ms);
            continue;
        }
        if line.late || line.ahead || line.forced {
            exclusions.timing_excluded_records += 1;
            if line.late {
                exclusions.late_records += 1;
            }
            if line.ahead {
                exclusions.ahead_records += 1;
            }
            if line.forced {
                exclusions.forced_records += 1;
            }
            bucket.excluded_timing_ms.push(line.observed_ms);
            continue;
        }
        counts.evaluated_records += 1;
        counts.observed_min_ms = Some(counts.observed_min_ms.map_or(line.observed_ms, |m| m.min(line.observed_ms)));
        counts.observed_max_ms = Some(counts.observed_max_ms.map_or(line.observed_ms, |m| m.max(line.observed_ms)));
        if let Some((kind, rule_id, rule_level)) = step {
            let Some(id) = line
                .event_id
                .as_deref()
                .filter(|id| !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_graphic()))
            else {
                exclusions.step_records_without_identity += 1;
                continue;
            };
            let id_hash = digest::sha256_hex(id.as_bytes());
            if line.admission.as_deref() == Some("duplicate") {
                exclusions.repeated_observations += 1;
                continue;
            }
            counts.relevant_step_records += 1;
            let event_id_sha256 = Some(id_hash.as_str().to_owned());
            bucket.events.push(CandidateEvent {
                kind,
                record: line.record,
                line_index,
                line_sha256: digest::sha256_hex(raw_line).as_str().to_owned(),
                asset: line.asset,
                observed_ms: line.observed_ms,
                rule_id,
                rule_level,
                outcome: line.outcome,
                routine: line.routine,
                announcement: line.announcement,
                fold_case: line.fold_case,
                event_id_sha256,
            });
        }
    }

    let mut findings = Vec::new();
    for (device, mut bucket) in devices {
        if bucket.mapped_asset.is_none() {
            continue;
        }
        counts.devices_evaluated += 1;
        let device_had_gaps = !bucket.gap_times.is_empty();
        if device_had_gaps {
            exclusions.devices_with_gaps += 1;
        }
        bucket.events.sort_by_key(|e| (e.observed_ms, e.record));
        // Content-derived event IDs omit observation time. Keep the lowest record
        // for a re-exported observation, regardless of input line order.
        let mut seen_at_time = BTreeMap::new();
        let mut time = None;
        let mut events = Vec::with_capacity(bucket.events.len());
        for event in bucket.events {
            if time != Some(event.observed_ms) {
                seen_at_time.clear();
                time = Some(event.observed_ms);
            }
            if let Some(previous) = seen_at_time.insert(event.event_id_sha256.clone(), event.rule_id) {
                if previous != event.rule_id {
                    return Err(Error::new("agent_sequences_conflicting_observation"));
                }
                exclusions.repeated_observations += 1;
                continue;
            }
            events.push(event);
        }
        bucket.excluded_timing_ms.sort_unstable();
        for segment in split_gap_free(events, &bucket.gap_times, &mut exclusions) {
            scan_segment(
                &device,
                device_had_gaps,
                &bucket.excluded_timing_ms,
                &segment,
                &mut exclusions,
                &mut counts,
                &mut findings,
            )?;
        }
    }
    counts.findings_reported = findings.len();

    Ok(SequenceReport {
        schema: SCHEMA,
        source_sha256,
        scope: ReportScope {
            mode: "offline_operator_only",
            input_source: "exported_agent_decisions_jsonl",
            input_authenticated: false,
            hot_store_only_export_note: "export_decisions_covers_hot_store_not_sealed_parts",
            coverage: "only_gaps_visible_in_supplied_lines",
            execution: "none",
            cases_created: false,
            actions_taken: false,
            model_calls: 0,
            live_event_timing_changed: false,
            ordering: "event_time_observed_ms_strict_between_steps",
            selection: "first_completion_per_chain_consumes_its_prefix",
            tie_policy: "same_ms_allowed_within_step1_cross_step_ties_excluded_and_counted",
            persistence_claimed: false,
            same_account_or_process_verified: false,
            file_path_verified: false,
        },
        bounds: ReportBounds {
            max_input_bytes: MAX_INPUT_BYTES,
            max_line_bytes: MAX_LINE_BYTES,
            max_lines: MAX_LINES,
            max_devices: MAX_DEVICES,
            max_findings: MAX_FINDINGS,
            window_seconds: WINDOW_SECONDS,
            window_ms: WINDOW_MS,
            findings_truncated: counts.findings_omitted > 0,
        },
        rule: RuleSpec {
            rule_id: RULE_ID,
            description: RULE_DESCRIPTION,
            window_seconds: WINDOW_SECONDS,
            window_ms: WINDOW_MS,
            min_failed_privilege_attempts: 2,
            privilege_fail_rule_ids: &PRIVILEGE_FAIL_RULES,
            privilege_success_rule_ids: &PRIVILEGE_SUCCESS_RULES,
            watched_file_change_rule_ids: &WATCHED_FILE_CHANGE_RULES,
            persistence_claimed: false,
        },
        counts,
        exclusions,
        findings,
    })
}

fn valid_asset(asset: &str, mapped: bool) -> bool {
    let digits = (3..=8).contains(&asset.len()) && asset.bytes().all(|b| b.is_ascii_digit());
    let reserved = asset.len() == 8 && asset.starts_with('9');
    digits && (!mapped || !reserved)
}

fn classify_step(line: &DecisionLine) -> Option<(StepKind, u32, u8)> {
    if line.repeat_count.is_some()
        || !matches!(line.outcome.as_str(), "case" | "would_be_case" | "routine" | "unclassified")
    {
        return None;
    }
    if line.named_by.as_deref().is_some_and(|source| source != "typed") {
        return None;
    }
    let rule_id = line.rule_id?;
    let rule_level = line.rule_level.filter(|l| (1..=15).contains(l))?;
    let kind = if PRIVILEGE_FAIL_RULES.contains(&rule_id) {
        StepKind::PrivilegeFail
    } else if PRIVILEGE_SUCCESS_RULES.contains(&rule_id) {
        StepKind::PrivilegeSuccess
    } else if WATCHED_FILE_CHANGE_RULES.contains(&rule_id) {
        StepKind::WatchedFileChange
    } else {
        return None;
    };
    Some((kind, rule_id, rule_level))
}

fn split_gap_free(
    events: Vec<CandidateEvent>,
    gap_times: &BTreeSet<i64>,
    exclusions: &mut ExclusionCounts,
) -> Vec<Vec<CandidateEvent>> {
    if gap_times.is_empty() {
        return if events.is_empty() { Vec::new() } else { vec![events] };
    }
    let mut segments = Vec::new();
    let mut current = Vec::new();
    let mut gaps = gap_times.iter().copied().peekable();
    for ev in events {
        let mut crossed = false;
        while let Some(&g) = gaps.peek() {
            if g < ev.observed_ms {
                gaps.next();
                crossed = true;
            } else {
                break;
            }
        }
        if crossed && !current.is_empty() {
            segments.push(std::mem::take(&mut current));
        }
        if gaps.peek() == Some(&ev.observed_ms) {
            exclusions.excluded_at_gap_timestamp += 1;
            if !current.is_empty() {
                segments.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ev);
    }
    if !current.is_empty() {
        segments.push(current);
    }
    segments
}

fn push_fail<'a>(pair: [Option<&'a CandidateEvent>; 2], fail: &'a CandidateEvent) -> [Option<&'a CandidateEvent>; 2] {
    let [older, newer] = pair;
    if newer.is_some_and(|e| e.event_id_sha256 == fail.event_id_sha256) {
        [older, Some(fail)]
    } else {
        [newer, Some(fail)]
    }
}

fn scan_segment(
    device: &str,
    device_had_gaps: bool,
    excluded_timing_ms: &[i64],
    segment: &[CandidateEvent],
    exclusions: &mut ExclusionCounts,
    counts: &mut ReportCounts,
    findings: &mut Vec<SequenceFinding>,
) -> Result<()> {
    let mut strict_fails: [Option<&CandidateEvent>; 2] = [None, None];
    let mut strict_prefix: Option<(&CandidateEvent, &CandidateEvent, &CandidateEvent)> = None;
    let mut nonstrict_fails: [Option<&CandidateEvent>; 2] = [None, None];
    let mut nonstrict_prefix: Option<(&CandidateEvent, &CandidateEvent, &CandidateEvent)> = None;

    let mut pos = 0usize;
    while let Some(first) = segment.get(pos) {
        let ts = first.observed_ms;
        let mut end = pos + 1;
        while segment.get(end).is_some_and(|e| e.observed_ms == ts) {
            end += 1;
        }
        let Some(group) = segment.get(pos..end) else { break };
        pos = end;

        let first_change = group.iter().find(|e| e.kind == StepKind::WatchedFileChange);
        let first_success = group.iter().find(|e| e.kind == StepKind::PrivilegeSuccess);

        let mut emitted = false;
        if let Some(change) = first_change
            && let Some((f1, f2, succ)) = strict_prefix
            && ts.checked_sub(f1.observed_ms).is_some_and(|span| span <= WINDOW_MS)
        {
            counts.findings_total += 1;
            if findings.len() < MAX_FINDINGS {
                findings.push(build_finding(
                    device,
                    device_had_gaps,
                    count_in_range(excluded_timing_ms, f1.observed_ms, change.observed_ms),
                    [f1, f2, succ, change],
                )?);
            } else {
                counts.findings_omitted += 1;
            }
            // A later failure can precede this change without having been cited.
            let unused = strict_fails.into_iter().flatten().filter(|e| e.record != f1.record && e.record != f2.record);
            strict_fails = unused.fold([None, None], push_fail);
            strict_prefix = None;
            nonstrict_prefix = None;
            nonstrict_fails = strict_fails;
            emitted = true;
        }

        for fail in group.iter().filter(|e| e.kind == StepKind::PrivilegeFail) {
            nonstrict_fails = push_fail(nonstrict_fails, fail);
        }
        if let Some(succ) = first_success
            && let [Some(f1), Some(f2)] = nonstrict_fails
        {
            nonstrict_prefix = Some((f1, f2, succ));
        }
        if !emitted
            && first_change.is_some()
            && let Some((f1, _, _)) = nonstrict_prefix
            && ts.checked_sub(f1.observed_ms).is_some_and(|span| span <= WINDOW_MS)
        {
            exclusions.ambiguous_timestamp_ties += 1;
            nonstrict_prefix = None;
        }

        if let Some(succ) = first_success
            && let [Some(f1), Some(f2)] = strict_fails
            && strict_prefix.is_none_or(|(old1, old2, _)| (f1.record, f2.record) != (old1.record, old2.record))
        {
            strict_prefix = Some((f1, f2, succ));
        }
        for fail in group.iter().filter(|e| e.kind == StepKind::PrivilegeFail) {
            strict_fails = push_fail(strict_fails, fail);
        }
    }
    Ok(())
}

fn count_in_range(sorted_ms: &[i64], lo: i64, hi: i64) -> usize {
    let start = sorted_ms.partition_point(|&t| t < lo);
    let end = sorted_ms.partition_point(|&t| t <= hi);
    end.saturating_sub(start)
}

fn build_finding(
    device: &str,
    device_had_gaps: bool,
    window_excluded_timing_records: usize,
    events: [&CandidateEvent; 4],
) -> Result<SequenceFinding> {
    let [f1, f2, succ, change] = events;
    let span_ms =
        change.observed_ms.checked_sub(f1.observed_ms).ok_or(Error::new("agent_sequences_invalid_timestamp"))?;
    let steps = [
        f1.to_citation("privilege_attempt_failed_1"),
        f2.to_citation("privilege_attempt_failed_2"),
        succ.to_citation("privilege_event_succeeded"),
        change.to_citation("watched_file_change"),
    ];
    #[derive(Serialize)]
    struct FindingKey<'a> {
        rule_id: &'static str,
        device: &'a str,
        records: [i64; 4],
        line_sha256: [&'a str; 4],
    }
    let key = FindingKey {
        rule_id: RULE_ID,
        device,
        records: [f1.record, f2.record, succ.record, change.record],
        line_sha256: [&f1.line_sha256, &f2.line_sha256, &succ.line_sha256, &change.line_sha256],
    };
    let finding_sha256 = digest::digest(&key).map_err(|_| Error::new("agent_sequences_encode"))?.as_str().to_owned();
    Ok(SequenceFinding {
        finding_sha256,
        rule_id: RULE_ID,
        device: device.to_owned(),
        asset: change.asset.clone(),
        first_observed_ms: f1.observed_ms,
        last_observed_ms: change.observed_ms,
        span_ms,
        device_had_gaps,
        window_excluded_timing_records,
        steps,
    })
}

fn require_plain_absolute(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(Error::new("offline_absolute_path_required"));
    }
    Ok(())
}

fn read_bounded_regular(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    require_plain_absolute(path)?;
    let max = max_bytes as u64;
    let mut file = spud_store::fs::open_regular_reader(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(Error::new("agent_sequences_input_refused"));
    }
    if meta.len() > max {
        return Err(Error::new("agent_sequences_input_too_large"));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file).take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(Error::new("agent_sequences_input_too_large"));
    }
    if bytes.starts_with(b"SQLite format 3") {
        return Err(Error::new("agent_sequences_input_refused"));
    }
    Ok(bytes)
}

fn prepare_output_path(output: &Path) -> Result<(PathBuf, PathBuf)> {
    require_plain_absolute(output)?;
    let parent = output.parent().ok_or(Error::new("agent_sequences_output_parent"))?;
    let name = output.file_name().ok_or(Error::new("agent_sequences_output_parent"))?;
    let name_str = name.to_str().ok_or(Error::new("agent_sequences_output_name"))?;
    if name_str.is_empty()
        || name_str.starts_with("offline-manager-")
        || name_str.starts_with("shadow-manager-")
        || name_str == "gateway-store"
        || crate::runtime::REPORT_STATE_MARKERS.contains(&name_str)
    {
        return Err(Error::new("agent_sequences_output_name"));
    }
    let canonical_parent = crate::runtime::report_parent(
        parent,
        "agent_sequences_state_dir_refused",
        "agent_sequences_marker_lookup_failed",
    )?;
    let resolved = canonical_parent.join(name);
    match fs::symlink_metadata(&resolved) {
        Ok(_) => return Err(Error::new("agent_sequences_output_exists")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::new("manager_io_failure")),
    }
    Ok((canonical_parent, resolved))
}

fn write_report(parent: &Path, output: &Path, report: &SequenceReport) -> Result<()> {
    let bytes = canonical::to_vec_serialize(report).map_err(|_| Error::new("agent_sequences_encode"))?;
    fs::DirBuilder::new().mode(0o700).create(output).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            Error::new("agent_sequences_output_exists")
        } else {
            Error::from(e)
        }
    })?;
    // Partial failures after creation are intentionally retained; output is never removed or reused.
    spud_store::fs::check_private_dir(output)?;
    for (file_name, data) in [(MARKER_FILE, MARKER_BYTES), (OUTPUT_FILE, bytes.as_slice())] {
        let mut file = spud_store::fs::create_new_leased(&output.join(file_name))?;
        file.write_all(data)?;
        file.sync_all()?;
    }
    spud_store::fs::sync_dir(output)?;
    spud_store::fs::sync_dir(parent)?;
    Ok(())
}
