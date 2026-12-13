//! Export the cases a running manager holds as an unlabelled evaluation set
//! (`spudd export-review-cases`).
//!
//! Before a model may review cases it is checked against cases with known right answers. This
//! command writes the cases the manager really holds, so that a separate private step can label
//! them and models are judged on what they will actually be shown. It only exports: no label,
//! no model call.
//!
//! **What is read, and how.** Every read goes through the operator console's reader
//! ([`crate::live_console::LiveReader`]): each read opens its own read-only, query-only
//! connection, waits at most a short time for a lock, runs inside one read transaction that a
//! progress handler stops after a short hold, and ends that transaction before it returns.
//! Nothing is held between reads, so the manager's writer (which waits three seconds for a lock)
//! is never made to give up. Large tables are read in chunks of [`CHUNK`] rows, one read each. A
//! busy store is waited out, at most [`BUSY_WAIT`] per read, and then the export stops with
//! `store_busy`. Nothing in the state directory is created, written, renamed or locked for
//! longer than one short read: the sealed index is read through the manager's own side files or
//! in SQLite's immutable mode, as the console reads it.
//!
//! The stores read: the hot queue (open cases and recently finished ones), the archive, the
//! sealed parts, the would-be cases waiting for review, and the closing ledger (how a case
//! ended). A case the ledger names whose seed event no store holds any more is skipped and
//! counted (`seed_not_stored`).
//!
//! **Which cases.** Those of the last `days` days, newest first, at most `per_rule` per rule code
//! and `per_machine` per machine (a case with no machine counts under one shared "none" group),
//! taking an open case and a closed case in turn so that both kinds are in the set. The same
//! stores and options give the same file.
//!
//! **Evidence.** Built by [`crate::runtime::review_evidence`], the function both review paths
//! use, in the contract version the site file asks for: the export holds exactly what the
//! reviewer would be shown. The evidence version is the site's (`[review] evidence_version`)
//! unless `--evidence-version` says otherwise, so cases can be exported in version 2 while live
//! review still shows version 1. In version 2 each case's document is gathered from the same
//! stores the reviewer reads (the record that names it, the closing and action ledgers), read
//! here through the console's reader, and fitted to the gate's default budget (4,096-token
//! context) as the reviewer fits it to its model's: for a model of that size the document is
//! the one the reviewer would send. That includes what may explain a case (`explain_context`: the
//! package manager around a file change, who did a storage event, a gateway block's shape), read
//! as the reviewer reads it ([`crate::review_gather::package_context_in`],
//! [`crate::review_gather::event_context_in`]): one short read with the console's holds, never
//! waited out; a store that is busy or cannot be read, or a value the library refuses, names the
//! layer `not_available` and keeps the case, exactly as in review. The record's number is kept only with an open case (and a
//! would-be case); a closed case's text is named `not_kept`. A case of a kind version 2 does not
//! show yet is skipped and counted as `kind_not_built`.
//!
//! **Cases from our own sensors** (evidence version 2 only). A manager that runs `[feeds.agents]
//! cases = "shadow"` makes no case and, with no reviewer, keeps no would-be row, so its cases are
//! in no store above. They are found from the decision rows instead: every row of
//! `agent_decisions` decided in the window that made a case or would have made one
//! (`would_be_case`, `case`; a routine match is no case and is not exported). The case record is
//! made again as the deciding step made it ([`crate::agent_decide::rebuild_record`]: the same
//! projector, rule member and second opinion, the unreadable-line finding included), folded as
//! the folding step folded it ([`crate::fold::replay`],
//! from `agent_fold_members`), and named as the queue names it, so the same case found in a store
//! too is exported once. A case of several records is exported once, under the row of the record
//! that opened it, with its naming record as the seed; the rows folded into it are counted, not
//! exported. The record that names it is read from the hot evidence store or a kept part; its
//! evidence is gathered by the same gatherer live review uses. Repeats of one shape (the folding
//! step's repeat key: kind, machine, naming rule, address, accounts, command, path) are held to
//! `per_shape`. Only the hot store's decision rows are read: a decision sealed into a part with
//! its record is not looked for. Skipped and counted: `record_not_kept` (a member's record is in
//! no store), `case_still_gathering` (its episode is still open), `kind_not_built`,
//! `evidence_over_budget` and `evidence_refused:<code>`; a decision that cannot be made into its
//! case again is `evidence_refused:case_not_rebuilt.<cause>`, one of
//! [`crate::agent_decide::CASE_NOT_REBUILT`] (`older_build`, `rule_missing`,
//! `finding_not_found`, `not_folded`). The names come from the site as it is now.
//!
//! **Output.** One new owner-only file (`spudguard.review-cases-export.v1`); an existing file is
//! refused. It holds lab data: evidence, log text, names. The terminal gets one line of numbers
//! and fixed codes only.
use crate::live_console::{Budget, LiveReader, ReadFail};
use crate::opt_in_signals::ProvidedSignals;
use crate::site::SiteConfig;
use crate::{Error, Result};
use serde_json::{Value as Json, json};
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, params};
use std::collections::BTreeMap;
use std::path::{Component, Path};
use std::time::{Duration, Instant};

/// The schema name of the export file.
pub const SCHEMA: &str = "spudguard.review-cases-export.v1";
/// Days looked back unless told otherwise.
pub const DEFAULT_DAYS: i64 = 14;
/// Most days looked back: the closing ledger keeps 35.
pub const MAX_DAYS: i64 = 35;
/// Cases per rule code unless told otherwise.
pub const DEFAULT_PER_RULE: u32 = 8;
/// Cases per machine unless told otherwise.
pub const DEFAULT_PER_MACHINE: u32 = 60;
/// Cases from our own sensors per shape (rule, machine, accounts, command) unless told otherwise.
pub const DEFAULT_PER_SHAPE: u32 = 3;
/// Most cases one export holds.
pub const MAX_CASES: u32 = 5000;
/// Rows read per read transaction.
pub const CHUNK: i64 = 500;
/// Longest wait for one busy read before the export stops with `store_busy`.
pub const BUSY_WAIT: Duration = Duration::from_secs(30);
/// Most cases looked at in all (a bound on memory, far above a real manager's holding).
const MAX_CANDIDATES: usize = 1_000_000;

const QUEUE: &str = "shadow-queue.sqlite";
const ARCHIVE: &str = "shadow-archive.sqlite";

/// Reasons a selected case is skipped, in the order printed. `kind_not_built` and
/// `evidence_over_budget` happen only in evidence version 2.
pub const SKIP_REASONS: [&str; 5] = ["seed_not_stored", "seed_unreadable", "evidence_refused", "kind_not_built", "evidence_over_budget"];

/// What to export.
#[derive(Clone, Debug)]
pub struct ExportOptions {
    /// Most cases written (1..=[`MAX_CASES`]).
    pub max: u32,
    /// Days looked back (1..=[`MAX_DAYS`]).
    pub days: i64,
    /// Most cases per rule code (at least 1).
    pub per_rule: u32,
    /// Most cases per machine (at least 1).
    pub per_machine: u32,
    /// Most cases from our own sensors of one shape (at least 1; evidence version 2 only).
    pub per_shape: u32,
    /// The time now, seconds since the epoch.
    pub now: i64,
    /// The evidence version written; `None`: the site's (`[review] evidence_version`).
    pub evidence_version: Option<spud_ai::evidence_v2::EvidenceVersion>,
}

/// What an export did: numbers and fixed codes only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportReport {
    /// Cases of the window found in the stores (or named by the ledger).
    pub candidates: u64,
    /// Cases written.
    pub selected: u64,
    /// Cases chosen but skipped, by reason ([`SKIP_REASONS`]).
    pub skipped: BTreeMap<&'static str, u64>,
    /// Cases left out because their rule code had its share.
    pub held_by_rule: u64,
    /// Cases left out because their machine had its share.
    pub held_by_machine: u64,
    /// Cases written that were open, and that were closed (or would be).
    pub open: u64,
    pub closed: u64,
    /// Evidence version 2: cases from our own sensors and the rest, apart.
    pub split: Option<Split>,
}

/// The counts of an evidence version 2 export, cases from our own sensors apart from imported
/// ones (alerts of the old system).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Split {
    pub sensor_born: Part,
    pub imported: Part,
    /// Cases a closing-ledger row names whose seed is in no store and no decision row: where
    /// they came from is not known.
    pub origin_not_known: u64,
    /// Sensor-born cases left out because their shape had its share.
    pub held_by_shape: u64,
    /// Decision rows folded into another record's case (counted with that case, not exported).
    pub folded_into_a_case: u64,
}

/// The counts of one kind of case.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Part {
    pub candidates: u64,
    pub selected: u64,
    /// By fixed code ([`SENSOR_SKIPS`], or `evidence_refused:<code>`).
    pub skipped: BTreeMap<String, u64>,
}

impl Part {
    fn skip(&mut self, code: &str) {
        *self.skipped.entry(code.to_owned()).or_insert(0) += 1;
    }
    fn json(&self) -> Json {
        let mut skipped: serde_json::Map<String, Json> = SENSOR_SKIPS.iter().map(|r| ((*r).to_owned(), json!(0))).collect();
        for (code, n) in &self.skipped {
            skipped.insert(code.clone(), json!(n));
        }
        json!({"candidates": self.candidates, "selected": self.selected, "skipped": skipped})
    }
}

impl Split {
    fn json(&self) -> serde_json::Map<String, Json> {
        let mut out = serde_json::Map::new();
        out.insert("sensor_born".into(), self.sensor_born.json());
        out.insert("imported".into(), self.imported.json());
        out.insert("origin_not_known".into(), json!(self.origin_not_known));
        out.insert("held_by_shape".into(), json!(self.held_by_shape));
        out.insert("folded_into_a_case".into(), json!(self.folded_into_a_case));
        out
    }
}

/// Reasons a case is skipped, as each part of an evidence version 2 export counts them (always
/// printed); a refused document adds `evidence_refused:<code>`.
pub const SENSOR_SKIPS: [&str; 5] = ["record_not_kept", "case_still_gathering", "seed_not_stored", "kind_not_built", "evidence_over_budget"];

impl ExportReport {
    /// The one terminal line: JSON of numbers and fixed codes.
    pub fn line(&self) -> String {
        let skipped: serde_json::Map<String, Json> =
            SKIP_REASONS.iter().map(|r| ((*r).to_owned(), json!(self.skipped.get(r).copied().unwrap_or(0)))).collect();
        let mut line = json!({
            "export": "written",
            "schema": SCHEMA,
            "candidates": self.candidates,
            "selected": self.selected,
            "open": self.open,
            "closed": self.closed,
            "skipped": skipped,
            "held_by_rule": self.held_by_rule,
            "held_by_machine": self.held_by_machine,
        });
        if let (Some(split), Json::Object(map)) = (&self.split, &mut line) {
            map.extend(split.json());
        }
        line.to_string()
    }
}

/// Where a case was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Stored {
    Hot,
    Archive,
    Sealed,
    WouldBe,
    /// Named by the closing ledger only.
    LedgerOnly,
    /// A case from our own sensors found from its decision rows only.
    Decision,
}

impl Stored {
    fn code(self) -> &'static str {
        match self {
            Stored::Hot => "hot",
            Stored::Archive => "archive",
            Stored::Sealed => "sealed",
            Stored::WouldBe => "would_be",
            Stored::LedgerOnly => "none",
            Stored::Decision => "decision",
        }
    }
}

/// How the closing ledger says a case ended.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Closing {
    class: String,
    /// `closed` or `would_close`.
    outcome: String,
    reopened: bool,
}

/// One case looked at: what the stores say about it, without its body.
#[derive(Clone, Debug)]
struct Candidate {
    id: String,
    stored: Stored,
    /// When the case was stored (or decided, for a case only the ledger names).
    at: f64,
    updated: f64,
    queue_state: Option<String>,
    rule: Option<String>,
    machine: Option<String>,
    repeats: Option<i64>,
    first_ms: Option<i64>,
    last_ms: Option<i64>,
    closing: Option<Closing>,
    /// A case from our own sensors: what its decision rows say.
    sensor: Option<Box<Sensor>>,
    /// The stored event says it is a case from agent records (`None`: no event read).
    agent: Option<bool>,
}

impl Candidate {
    /// From our own sensors (`Some(true)`), imported (`Some(false)`), or not known.
    fn sensor_born(&self) -> Option<bool> {
        if self.sensor.is_some() { Some(true) } else { self.agent }
    }
}

/// A case from our own sensors as its decision rows make it.
#[derive(Clone, Debug)]
struct Sensor {
    /// The queue event of the case, made again.
    event: Map,
    /// The record that names it and the case's record facts.
    kept: crate::review_gather::Kept,
    /// The folding step's repeat key of the case.
    shape: String,
    /// What the manager decided for it (`known.decided`).
    decided: serde_json::Map<String, Json>,
}

/// Export the cases of the live state `state` into the new file `out`.
pub fn export_review_cases(state: &Path, site: &SiteConfig, out: &Path, options: &ExportOptions) -> Result<ExportReport> {
    export_review_cases_with_signals(state, site, out, options, &ProvidedSignals::default())
}

/// [`export_review_cases`] with defense signals provided for some of its cases: an evidence
/// version 2 document of such a case has them in `rules_context.signals`, beside what the
/// detection the owner turned on names itself. With none provided it is the same file, byte for
/// byte.
pub fn export_review_cases_with_signals(
    state: &Path,
    site: &SiteConfig,
    out: &Path,
    options: &ExportOptions,
    signals: &ProvidedSignals,
) -> Result<ExportReport> {
    check_options(options)?;
    let reader = LiveReader::open(state, Budget::default())?;
    check_out(state, out)?;
    let since = (options.now - options.days * 86_400) as f64;
    let evidence_version = options.evidence_version.unwrap_or(site.review().evidence_version());
    let v2 = evidence_version == spud_ai::evidence_v2::EvidenceVersion::V2;
    let (mut candidates, ledger_present) = collect(&reader, since)?;
    let mut split = Split::default();
    let mut scan_skips = 0u64;
    if v2 {
        let mut found: BTreeMap<String, Candidate> = candidates.into_iter().map(|c| (c.id.clone(), c)).collect();
        scan_skips = scan_decisions(&reader, state, site, since, &mut found, &mut split)?;
        candidates = found.into_values().collect();
    }
    let mut report = ExportReport { candidates: candidates.len() as u64 + scan_skips, ..ExportReport::default() };
    if v2 {
        for candidate in &candidates {
            match candidate.sensor_born() {
                Some(true) => split.sensor_born.candidates += 1,
                Some(false) => split.imported.candidates += 1,
                None => split.origin_not_known += 1,
            }
        }
    }
    // What the scan of the decision rows skipped, in the reasons every export prints.
    for (code, n) in &split.sensor_born.skipped {
        let reason = match code.as_str() {
            "kind_not_built" => "kind_not_built",
            "evidence_over_budget" => "evidence_over_budget",
            c if c.starts_with("evidence_refused") => "evidence_refused",
            _ => "seed_not_stored",
        };
        *report.skipped.entry(reason).or_insert(0) += n;
    }
    // Evidence version 2 is only ever asked in verdict version 2.
    let version = match evidence_version {
        spud_ai::evidence_v2::EvidenceVersion::V2 => spud_proto::types::ContractVersion::V2,
        spud_ai::evidence_v2::EvidenceVersion::V1 => site.review().contract_version(),
    };
    let guard = crate::live_review::default_guard();
    let machines = crate::live_review::MachineFacts::from_site(site);
    let names = site.enrollment();
    let mut per_rule: BTreeMap<String, u32> = BTreeMap::new();
    let mut per_machine: BTreeMap<String, u32> = BTreeMap::new();
    let mut per_shape: BTreeMap<String, u32> = BTreeMap::new();
    let mut cases = Vec::new();
    for mut candidate in in_turn(candidates) {
        if cases.len() >= options.max as usize {
            break;
        }
        let rule_key = candidate.rule.clone().unwrap_or_default();
        let machine_key = candidate.machine.clone().unwrap_or_default();
        if per_rule.get(&rule_key).copied().unwrap_or(0) >= options.per_rule {
            report.held_by_rule += 1;
            continue;
        }
        if per_machine.get(&machine_key).copied().unwrap_or(0) >= options.per_machine {
            report.held_by_machine += 1;
            continue;
        }
        let shape_key = candidate.sensor.as_ref().map(|s| s.shape.clone());
        if let Some(shape) = &shape_key
            && per_shape.get(shape).copied().unwrap_or(0) >= options.per_shape
        {
            split.held_by_shape += 1;
            continue;
        }
        // The stored event when a store holds it (exactly what live review reads), else the one
        // the decision rows make.
        let stored = match candidate.stored {
            Stored::Decision => Err("seed_not_stored"),
            _ => seed_event(&reader, &candidate)?,
        };
        let event = match (stored, &candidate.sensor) {
            (Ok(event), _) => event,
            (Err(_), Some(sensor)) => {
                candidate.stored = Stored::Decision;
                sensor.event.clone()
            }
            (Err(reason), None) => {
                *report.skipped.entry(reason).or_insert(0) += 1;
                match candidate.sensor_born() {
                    Some(true) => split.sensor_born.skip(reason),
                    Some(false) => split.imported.skip(reason),
                    // Neither a store nor a decision row holds it: counted as origin_not_known.
                    None => {}
                }
                continue;
            }
        };
        if v2 && candidate.sensor_born().is_none() {
            // A case only the ledger named, found in a store after all: now its origin is known.
            let agent = crate::agent_decide::is_agent_case(&event);
            candidate.agent = Some(agent);
            split.origin_not_known = split.origin_not_known.saturating_sub(1);
            if agent { split.sensor_born.candidates += 1 } else { split.imported.candidates += 1 }
        }
        let part = if candidate.sensor_born() == Some(true) { &mut split.sensor_born } else { &mut split.imported };
        let machine = machines.of(&event, names);
        let shown = match evidence_version {
            spud_ai::evidence_v2::EvidenceVersion::V1 => match crate::runtime::review_evidence(&event, names, version, machine, None) {
                Ok(crate::runtime::Evidence::V1(evidence)) => Ok(evidence.data().clone()),
                _ => Err(("evidence_refused", "evidence_refused".to_owned())),
            },
            spud_ai::evidence_v2::EvidenceVersion::V2 => {
                let mut kept = match candidate.stored {
                    Stored::Decision => crate::review_gather::Kept::NONE,
                    _ => kept_for(&reader, &candidate)?,
                };
                if kept.named.is_none()
                    && let Some(sensor) = &candidate.sensor
                {
                    kept = sensor.kept;
                }
                let mut stores = ExportStores {
                    reader: &reader,
                    state,
                    site,
                    opened_at: candidate.at,
                    now: options.now,
                    part: None,
                    signals: Some(signals),
                };
                let gathering = crate::runtime::Gathering {
                    machines: &machines,
                    kept,
                    stores: &mut stores,
                    guard: &guard,
                    instruction: site.review().instruction_version(),
                };
                match crate::runtime::ReviewRequest::build(&event, names, version, machine, Some(gathering)) {
                    Ok(request) => Ok(request.evidence_data().clone()),
                    Err(e) if e.code() == "store_busy" => return Err(e),
                    Err(e) if e.code() == crate::review_gather::KIND_NOT_BUILT => Err(("kind_not_built", "kind_not_built".to_owned())),
                    Err(e) if e.code() == "evidence_over_budget" => Err(("evidence_over_budget", "evidence_over_budget".to_owned())),
                    Err(e) => Err(("evidence_refused", format!("evidence_refused:{}", e.code()))),
                }
            }
        };
        let evidence = match shown {
            Ok(evidence) => evidence,
            Err((reason, code)) => {
                *report.skipped.entry(reason).or_insert(0) += 1;
                part.skip(&code);
                continue;
            }
        };
        let evidence: Json =
            serde_json::from_slice(&spud_proto::canonical::to_vec(&evidence)).map_err(|_| Error::new("export_encoding"))?;
        *per_rule.entry(rule_key).or_insert(0) += 1;
        *per_machine.entry(machine_key).or_insert(0) += 1;
        if let Some(shape) = shape_key {
            *per_shape.entry(shape).or_insert(0) += 1;
        }
        part.selected += 1;
        if candidate.closing.is_some() {
            report.closed += 1;
        } else {
            report.open += 1;
        }
        cases.push(case_entry(&candidate, evidence, ledger_present));
    }
    report.selected = cases.len() as u64;
    if v2 {
        report.split = Some(split);
    }
    let mut counts = json!({
        "candidates": report.candidates,
        "selected": report.selected,
        "open": report.open,
        "closed": report.closed,
        "skipped": SKIP_REASONS.iter().map(|r| ((*r).to_owned(), json!(report.skipped.get(r).copied().unwrap_or(0))))
            .collect::<serde_json::Map<String, Json>>(),
        "held_by_rule": report.held_by_rule,
        "held_by_machine": report.held_by_machine,
    });
    let mut written_options = json!({
        "max": options.max,
        "days": options.days,
        "per_rule": options.per_rule,
        "per_machine": options.per_machine,
        "now": options.now,
        "since": since,
        // The contract version the evidence is built for, as before: 2 for every evidence
        // version 2 export (whose documents themselves say `evidence_version: 2`).
        "evidence_version": version.number(),
    });
    // Only an evidence version 2 export has the sensor-born counts and the shape share; a
    // version 1 file is what it was.
    if let (Some(split), Json::Object(map), Json::Object(written)) = (&report.split, &mut counts, &mut written_options) {
        map.extend(split.json());
        written.insert("per_shape".into(), json!(options.per_shape));
    }
    let file = json!({
        "schema": SCHEMA,
        "options": written_options,
        "counts": counts,
        "cases": cases,
    });
    let mut bytes = serde_json::to_vec_pretty(&file).map_err(|_| Error::new("export_encoding"))?;
    bytes.push(b'\n');
    write_new_private(out, &bytes)?;
    Ok(report)
}

fn check_options(options: &ExportOptions) -> Result<()> {
    if !(1..=MAX_CASES).contains(&options.max) {
        return Err(Error::new("export_max_invalid"));
    }
    if !(1..=MAX_DAYS).contains(&options.days) {
        return Err(Error::new("export_days_invalid"));
    }
    if options.per_rule == 0 || options.per_machine == 0 || options.per_shape == 0 {
        return Err(Error::new("export_share_invalid"));
    }
    if options.now <= 0 {
        return Err(Error::new("export_now_invalid"));
    }
    Ok(())
}

/// The output must be a new file in a private directory outside the state directory.
fn check_out(state: &Path, out: &Path) -> Result<()> {
    if !out.is_absolute() || out.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(Error::new("export_absolute_path_required"));
    }
    let parent = out.parent().ok_or(Error::new("export_absolute_path_required"))?;
    if out.file_name().is_none() {
        return Err(Error::new("export_absolute_path_required"));
    }
    match std::fs::symlink_metadata(out) {
        Ok(_) => return Err(Error::new("export_out_exists")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::new("export_out_unreadable")),
    }
    spud_store::fs::check_private_dir(parent)?;
    let state = std::fs::canonicalize(state)?;
    let parent = std::fs::canonicalize(parent)?;
    if parent.starts_with(&state) {
        return Err(Error::new("export_out_in_state"));
    }
    Ok(())
}

/// Write `bytes` to the new file `out`, owner-only: first to a fresh temporary beside it, then
/// linked into place, which fails if `out` appeared meanwhile. A half-written file is never
/// seen under `out`.
fn write_new_private(out: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let parent = out.parent().ok_or(Error::new("export_absolute_path_required"))?;
    let name = out.file_name().ok_or(Error::new("export_absolute_path_required"))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".tmp-{}", std::process::id()));
    let tmp = parent.join(tmp_name);
    let result = (|| -> Result<()> {
        let mut file = spud_store::fs::create_new_leased(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::hard_link(&tmp, out).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists { Error::new("export_out_exists") } else { Error::from(e) }
        })?;
        Ok(())
    })();
    let _ = std::fs::remove_file(&tmp);
    result?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

// ------------------------------------------------------------------------- reading

/// Run one read, waiting out a busy store for at most [`BUSY_WAIT`].
pub(crate) fn patient<T>(mut read: impl FnMut() -> std::result::Result<T, ReadFail>) -> Result<T> {
    let began = Instant::now();
    let mut pause = Duration::from_millis(50);
    loop {
        match read() {
            Ok(value) => return Ok(value),
            Err(ReadFail::Busy) if began.elapsed() < BUSY_WAIT => {
                std::thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_secs(1));
            }
            Err(ReadFail::Busy) => return Err(Error::new("store_busy")),
            Err(ReadFail::Failed(code)) => return Err(Error::new(code)),
        }
    }
}

/// SQL for one stored-event field, safe on a body that is not valid JSON.
fn field(path: &str) -> String {
    format!("(CASE WHEN json_valid(body) THEN json_extract(body,'{path}') END)")
}

fn has_table(c: &Connection, name: &str) -> spud_store::rusqlite::Result<bool> {
    c.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1", [name], |r| r.get::<_, i64>(0))
        .map(|n| n == 1)
}

fn has_column(c: &Connection, table: &str, column: &str) -> spud_store::rusqlite::Result<bool> {
    let mut statement = c.prepare("SELECT count(*) FROM pragma_table_info(?1) WHERE name=?2")?;
    statement.query_row(params![table, column], |r| r.get::<_, i64>(0)).map(|n| n == 1)
}

/// Every case of the window, by id, and whether a closing ledger exists.
fn collect(reader: &LiveReader, since: f64) -> Result<(Vec<Candidate>, bool)> {
    let mut found: BTreeMap<String, Candidate> = BTreeMap::new();
    scan_events(reader, QUEUE, Stored::Hot, since, &mut found)?;
    scan_events(reader, ARCHIVE, Stored::Archive, since, &mut found)?;
    for part in patient(|| reader.sealed_part_names())? {
        scan_events(reader, &part, Stored::Sealed, since, &mut found)?;
    }
    scan_would_be(reader, since, &mut found)?;
    let ledger_present = scan_ledger(reader, since, &mut found)?;
    Ok((found.into_values().collect(), ledger_present))
}

fn keep(found: &mut BTreeMap<String, Candidate>, candidate: Candidate) -> Result<()> {
    if found.len() >= MAX_CANDIDATES && !found.contains_key(&candidate.id) {
        return Err(Error::new("export_too_many_cases"));
    }
    // The first store that holds a case wins: hot, archive, sealed, would-be.
    found.entry(candidate.id.clone()).or_insert(candidate);
    Ok(())
}

/// The cases of one `events` table (hot queue, archive or sealed part) stored since `since`, read
/// [`CHUNK`] rows at a time in row order.
fn scan_events(reader: &LiveReader, name: &str, stored: Stored, since: f64, found: &mut BTreeMap<String, Candidate>) -> Result<()> {
    let sql = format!(
        "SELECT rowid,id,created,updated,state,{rule},{machine},{records},{first},{last},{input} FROM events \
         WHERE rowid>?1 AND created>=?2 ORDER BY rowid LIMIT ?3",
        rule = field("$.signature_id"),
        machine = field("$.source_metadata.agent_id_claim"),
        records = field(&format!("$.{}.records", crate::fold::FOLD_MEMBER)),
        first = field(&format!("$.{}.first_ms", crate::fold::FOLD_MEMBER)),
        last = field(&format!("$.{}.last_ms", crate::fold::FOLD_MEMBER)),
        input = field(&format!("$.{}", crate::agent_decide::INPUT_MEMBER)),
    );
    let mut after = 0i64;
    loop {
        let chunk = patient(|| {
            reader.read_store(name, |c| {
                if !has_table(c, "events")? {
                    return Ok(Vec::new());
                }
                let mut statement = c.prepare(&sql)?;
                let rows = statement.query_map(params![after, since, CHUNK], |r| {
                    let text = |i: usize| r.get::<_, Option<String>>(i).ok().flatten();
                    let number = |i: usize| r.get::<_, Option<i64>>(i).ok().flatten();
                    Ok((
                        r.get::<_, i64>(0)?,
                        Candidate {
                            id: r.get(1)?,
                            stored,
                            at: r.get(2)?,
                            updated: r.get(3)?,
                            queue_state: text(4),
                            rule: scalar_text(r, 5),
                            machine: text(6),
                            repeats: number(7),
                            first_ms: number(8),
                            last_ms: number(9),
                            closing: None,
                            sensor: None,
                            agent: Some(text(10).as_deref() == Some(crate::agent_decide::INPUT_NAME)),
                        },
                    ))
                })?;
                rows.collect::<spud_store::rusqlite::Result<Vec<_>>>()
            })
        })?;
        let Some(chunk) = chunk else { return Ok(()) };
        let full = chunk.len() as i64 == CHUNK;
        for (rowid, candidate) in chunk {
            after = rowid;
            keep(found, candidate)?;
        }
        if !full {
            return Ok(());
        }
    }
}

/// A rule code stored as text or as a number.
fn scalar_text(r: &spud_store::rusqlite::Row<'_>, i: usize) -> Option<String> {
    use spud_store::rusqlite::types::ValueRef;
    match r.get_ref(i).ok()? {
        ValueRef::Text(t) => std::str::from_utf8(t).ok().map(str::to_owned),
        ValueRef::Integer(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The would-be cases waiting for review (at most a couple of thousand rows, one read).
fn scan_would_be(reader: &LiveReader, since: f64, found: &mut BTreeMap<String, Candidate>) -> Result<()> {
    let rows = patient(|| {
        reader.read_store(QUEUE, |c| {
            if !has_table(c, "manager_review_would_be")? {
                return Ok(Vec::new());
            }
            let mut statement =
                c.prepare("SELECT case_id,at,body FROM manager_review_would_be WHERE at>=?1 ORDER BY case_id LIMIT 4096")?;
            let rows = statement.query_map([since], |r| Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?, r.get::<_, String>(2)?)))?;
            rows.collect::<spud_store::rusqlite::Result<Vec<_>>>()
        })
    })?
    .unwrap_or_default();
    for (id, at, body) in rows {
        let event = crate::review_store::would_be_event(&body, &id).ok();
        let get = |key: &str| event.as_ref().and_then(|e| e.get(key));
        let fold = |key: &str| get(crate::fold::FOLD_MEMBER).and_then(|f| f.get(key)).and_then(Value::as_i64);
        let rule = match get("signature_id") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(other) => other.as_i64().map(|n| n.to_string()),
            None => None,
        };
        let machine = get("source_metadata").and_then(|m| m.get("agent_id_claim")).and_then(Value::as_str).map(str::to_owned);
        keep(
            found,
            Candidate {
                id,
                stored: Stored::WouldBe,
                at,
                updated: at,
                queue_state: None,
                rule,
                machine,
                repeats: fold("records"),
                first_ms: fold("first_ms"),
                last_ms: fold("last_ms"),
                closing: None,
                sensor: None,
                agent: event.as_ref().map(crate::agent_decide::is_agent_case),
            },
        )?;
    }
    Ok(())
}

/// How the closing ledger says the cases decided since `since` ended. A case only the ledger
/// names becomes a candidate of its own (its seed may have aged out). Returns whether there is
/// a ledger.
fn scan_ledger(reader: &LiveReader, since: f64, found: &mut BTreeMap<String, Candidate>) -> Result<bool> {
    type Row = (i64, String, String, String, f64, i64, Option<String>, String, bool);
    let mut after = 0i64;
    let mut present = false;
    loop {
        let chunk = patient(|| {
            reader.read_store(crate::closing::LEDGER_FILE, |c| {
                if !has_table(c, "auto_outcomes")? {
                    return Ok(None);
                }
                let code = if has_column(c, "auto_outcomes", "rule_code")? { "rule_code" } else { "NULL" };
                let mut statement = c.prepare(&format!(
                    "SELECT seq,case_id,class,outcome,decided_at,rule_id,{code},asset_id,reopened_at IS NOT NULL \
                     FROM auto_outcomes WHERE seq>?1 AND decided_at>=?2 ORDER BY seq LIMIT ?3"
                ))?;
                let rows = statement.query_map(params![after, since, CHUNK], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?))
                })?;
                rows.collect::<spud_store::rusqlite::Result<Vec<Row>>>().map(Some)
            })
        })?;
        let Some(Some(chunk)) = chunk else { return Ok(present) };
        present = true;
        let full = chunk.len() as i64 == CHUNK;
        for (seq, id, class, outcome, decided_at, rule_id, rule_code, asset, reopened) in chunk {
            after = seq;
            let closing = Closing { class, outcome, reopened };
            if let Some(candidate) = found.get_mut(&id) {
                // A case closed for real outranks one that only would close.
                if candidate.closing.as_ref().is_none_or(|c| c.outcome != "closed") {
                    candidate.closing = Some(closing);
                }
                continue;
            }
            keep(
                found,
                Candidate {
                    id,
                    stored: Stored::LedgerOnly,
                    at: decided_at,
                    updated: decided_at,
                    queue_state: None,
                    rule: Some(rule_code.unwrap_or_else(|| rule_id.to_string())),
                    machine: Some(asset),
                    repeats: None,
                    first_ms: None,
                    last_ms: None,
                    closing: Some(closing),
                    sensor: None,
                    agent: None,
                },
            )?;
        }
        if !full {
            return Ok(present);
        }
    }
}

// ------------------------------------------------------------------------- decision rows

/// Decision rows read per read (by record number).
const DECISION_SPAN: i64 = 5000;

/// One decision row about a stored record that made or would have made a case, or about a
/// member of one.
#[derive(Clone, Debug)]
struct DecisionRow {
    record: i64,
    device: String,
    asset: String,
    decided: f64,
    mode: String,
    outcome: String,
    rule: Option<(u32, u8)>,
    named_by: Option<String>,
    native: Option<(String, i64)>,
    /// The case record kept with a case admitted to the queue (`cases = "on"`).
    body: Option<Vec<u8>>,
    announcement: Option<String>,
    announcement_mismatch: Option<String>,
    /// Its row of `agent_fold_members`: the case it belongs to, its role and the episode's kind.
    fold: Option<(i64, String, String)>,
}

/// Which optional tables and columns the evidence store has.
#[derive(Clone, Copy, Debug)]
struct DecisionTables {
    last: i64,
    marker: bool,
    mismatch: bool,
    fold: bool,
    fold_open: bool,
}

fn decision_tables(c: &Connection) -> spud_store::rusqlite::Result<Option<DecisionTables>> {
    if !has_table(c, "agent_decisions")? {
        return Ok(None);
    }
    let marker = has_table(c, "agent_announced")?;
    Ok(Some(DecisionTables {
        last: c.query_row("SELECT coalesce(max(record),0) FROM agent_decisions", [], |r| r.get(0))?,
        marker,
        mismatch: marker && has_column(c, "agent_announced", "mismatch")?,
        fold: has_table(c, "agent_fold_members")?,
        fold_open: has_table(c, "agent_fold_open")?,
    }))
}

/// The decision rows that `filter` picks (its parameters `?1`..`?3`).
fn decision_rows(
    c: &Connection,
    tables: DecisionTables,
    filter: &str,
    p: (i64, i64, f64),
) -> spud_store::rusqlite::Result<Vec<DecisionRow>> {
    let sql = format!(
        "SELECT d.record,d.device,d.asset,d.observed_ms,d.decided,d.mode,d.outcome,d.rule_id,d.rule_level,d.named_by,\
         d.native_code,d.native_level,CASE WHEN d.outcome='case' THEN d.body END,{marker},{mismatch},{fold} \
         FROM agent_decisions d {join_marker} {join_fold} WHERE {filter} ORDER BY d.observed_ms,d.record",
        marker = if tables.marker { "a.marker" } else { "NULL" },
        mismatch = if tables.mismatch { "a.mismatch" } else { "NULL" },
        fold = if tables.fold { "f.case_record,f.role,f.kind" } else { "NULL,NULL,NULL" },
        join_marker = if tables.marker { "LEFT JOIN agent_announced a ON a.record=d.record" } else { "" },
        join_fold = if tables.fold { "LEFT JOIN agent_fold_members f ON f.record=d.record" } else { "" },
    );
    let mut statement = c.prepare(&sql)?;
    let rows = statement.query_map(params![p.0, p.1, p.2], |r| {
        let rule = match (r.get::<_, Option<i64>>(7)?, r.get::<_, Option<i64>>(8)?) {
            (Some(id), Some(level)) => u32::try_from(id).ok().zip(u8::try_from(level).ok()),
            _ => None,
        };
        let native = match (r.get::<_, Option<String>>(10)?, r.get::<_, Option<i64>>(11)?) {
            (Some(code), Some(level)) => Some((code, level)),
            _ => None,
        };
        let fold = match (r.get::<_, Option<i64>>(15)?, r.get::<_, Option<String>>(16)?, r.get::<_, Option<String>>(17)?) {
            (Some(case), Some(role), Some(kind)) => Some((case, role, kind)),
            _ => None,
        };
        Ok(DecisionRow {
            record: r.get(0)?,
            device: r.get(1)?,
            asset: r.get(2)?,
            decided: r.get(4)?,
            mode: r.get(5)?,
            outcome: r.get(6)?,
            rule,
            named_by: r.get(9)?,
            native,
            body: r.get(12)?,
            announcement: r.get(13)?,
            announcement_mismatch: r.get(14)?,
            fold,
        })
    })?;
    rows.collect()
}

/// The records of the episodes the folding step still holds open (at most a few hundred).
fn open_members(c: &Connection) -> spud_store::rusqlite::Result<std::collections::BTreeSet<i64>> {
    let mut statement = c.prepare("SELECT body FROM agent_fold_open LIMIT 4096")?;
    let bodies = statement.query_map([], |r| r.get::<_, String>(0))?.collect::<spud_store::rusqlite::Result<Vec<_>>>()?;
    let mut out = std::collections::BTreeSet::new();
    for body in bodies {
        let Ok(episode) = serde_json::from_str::<Json>(&body) else { continue };
        for member in episode.get("members").and_then(Json::as_array).into_iter().flatten() {
            if let Some(record) = member.get("record").and_then(Json::as_i64) {
                out.insert(record);
            }
        }
    }
    Ok(out)
}

/// Every case from our own sensors decided since `since`, from the hot evidence store's decision
/// rows: each made again and added to `found` (or joined to the same case found in a store).
/// Returns how many were skipped (counted by reason in `split.sensor_born`).
fn scan_decisions(
    reader: &LiveReader,
    state: &Path,
    site: &SiteConfig,
    since: f64,
    found: &mut BTreeMap<String, Candidate>,
    split: &mut Split,
) -> Result<u64> {
    let Some(Some(tables)) = patient(|| reader.read_agents(decision_tables))? else { return Ok(0) };
    let still_open = if tables.fold_open {
        patient(|| reader.read_agents(open_members))?.unwrap_or_default()
    } else {
        Default::default()
    };
    let mut stores = ExportStores { reader, state, site, opened_at: 0.0, now: 0, part: None, signals: None };
    let mut skipped = 0u64;
    let mut low = 0i64;
    while low < tables.last {
        let high = low.saturating_add(DECISION_SPAN);
        let rows = patient(|| {
            reader.read_agents(|c| {
                decision_rows(
                    c,
                    tables,
                    "d.record>?1 AND d.record<=?2 AND d.decided>=?3 AND d.outcome IN ('would_be_case','case')",
                    (low, high, since),
                )
            })
        })?
        .unwrap_or_default();
        low = high;
        for row in rows {
            let role = row.fold.as_ref().map(|(_, role, _)| role.as_str());
            if matches!(role, Some("member" | "repeat" | "late")) {
                split.folded_into_a_case += 1;
                continue;
            }
            let made = if role.is_none() && still_open.contains(&row.record) {
                Err("case_still_gathering".to_owned())
            } else {
                sensor_case(reader, &mut stores, site, tables, &row)?
            };
            match made {
                Ok(candidate) => match found.get_mut(&candidate.id) {
                    // The same case in a store: it is exported once, from the store, with what
                    // its decision rows say.
                    Some(existing) => {
                        if existing.stored == Stored::LedgerOnly {
                            existing.stored = Stored::Decision;
                            existing.repeats = candidate.repeats;
                            existing.first_ms = candidate.first_ms;
                            existing.last_ms = candidate.last_ms;
                        }
                        existing.sensor = candidate.sensor;
                    }
                    None => keep(found, candidate)?,
                },
                Err(code) => {
                    split.sensor_born.candidates += 1;
                    split.sensor_born.skip(&code);
                    skipped += 1;
                }
            }
        }
    }
    Ok(skipped)
}

/// The case one decision row opened, made again, or the code it is skipped with.
fn sensor_case(
    reader: &LiveReader,
    stores: &mut ExportStores<'_>,
    site: &SiteConfig,
    tables: DecisionTables,
    row: &DecisionRow,
) -> Result<std::result::Result<Candidate, String>> {
    use crate::review_gather::Stores as _;
    let role = row.fold.as_ref().map(|(_, role, _)| role.clone());
    // The members a case of several records was made from, in the order they joined, and how
    // many records it holds in all (repeats and late members too).
    let (members, records) = if tables.fold && role.is_some() {
        let all = patient(|| {
            reader.read_agents(|c| decision_rows(c, tables, "f.case_record=?1 AND ?2=?2 AND ?3=?3", (row.record, 0, 0.0)))
        })?
        .unwrap_or_default();
        let records = all.len().max(1) as u64;
        let members: Vec<DecisionRow> = all
            .into_iter()
            .filter(|m| matches!(m.fold.as_ref().map(|f| f.1.as_str()), Some("opened" | "member" | "alone" | "late_own")))
            .collect();
        // The opening row first, then the rest in event-time order.
        let (mut first, rest): (Vec<_>, Vec<_>) = members.into_iter().partition(|m| m.record == row.record);
        first.extend(rest);
        (if first.is_empty() { vec![row.clone()] } else { first }, records)
    } else {
        (vec![row.clone()], 1)
    };
    let mut rebuilt = Vec::with_capacity(members.len());
    for member in &members {
        let Some((_, bytes)) = stores.record(member.record)? else { return Ok(Err("record_not_kept".to_owned())) };
        let announced = member.announcement.as_deref() == Some("announced");
        match crate::agent_decide::rebuild_record(
            site,
            &member.device,
            &bytes,
            member.record,
            member.rule,
            member.named_by.as_deref(),
            member.native.as_ref().map(|(code, level)| (code.as_str(), u8::try_from(*level).ok())),
            announced,
        )? {
            Ok(found) => rebuilt.push(found),
            Err("kind_not_built") => return Ok(Err("kind_not_built".to_owned())),
            Err(code) => return Ok(Err(format!("evidence_refused:{code}"))),
        }
    }
    let offers: Vec<crate::fold::Offer<'_>> = members
        .iter()
        .zip(&rebuilt)
        .map(|(m, r)| crate::fold::Offer {
            record: m.record,
            asset: &m.asset,
            observed_ms: r.observed_ms,
            value: &r.value,
            facts: r.facts,
            native: r.native,
            hint: &r.hint,
            on: m.mode == "on",
            login_failure: r.login_failure,
        })
        .collect();
    let Some((mut record, facts, named)) = crate::fold::replay(&offers, role.as_deref() == Some("alone")) else {
        return Ok(Err("evidence_refused:case_not_rebuilt.not_folded".to_owned()));
    };
    // A case admitted to the queue keeps its exact record.
    if let Some(body) = &row.body
        && let Ok(kept) = spud_proto::strict::parse(body, &spud_proto::strict::Limits::EVENT)
    {
        record = kept;
    }
    let event = {
        use spud_core::recovery::Normalizer;
        let fixture = crate::fixture::PinnedFixture {
            collector: site.collector_id().to_owned(),
            sha256: spud_proto::digest::digest_value(&record).as_str().to_owned(),
            records: Vec::new(),
            shadow: true,
            input: Some(crate::agent_decide::INPUT_NAME),
        };
        match crate::adapters::FixtureNormalizer(&fixture).normalize(&record) {
            Ok(event) => event,
            Err(e) => return Ok(Err(format!("evidence_refused:{}", e.code()))),
        }
    };
    let Some(id) = event.get("event_id").and_then(Value::as_str).map(str::to_owned) else {
        return Ok(Err("evidence_refused:case_not_rebuilt.not_folded".to_owned()));
    };
    let Some(naming) = members.iter().zip(&rebuilt).find(|(m, _)| m.record == named).map(|(_, r)| r).or(rebuilt.first()) else {
        return Ok(Err("evidence_refused:case_not_rebuilt.not_folded".to_owned()));
    };
    let shape = crate::fold::shape_key(&row.asset, &naming.value, &naming.hint);
    let rule = match event.get("signature_id") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(other) => other.as_i64().map(|n| n.to_string()),
        None => None,
    };
    let machine = event.get("source_metadata").and_then(|m| m.get("agent_id_claim")).and_then(Value::as_str).map(str::to_owned);
    let first_ms = rebuilt.iter().map(|r| r.observed_ms).min();
    let last_ms = rebuilt.iter().map(|r| r.observed_ms).max();
    let mut decided = serde_json::Map::new();
    decided.insert("decision".into(), json!(if row.outcome == "case" { "made_case" } else { "would_make_case" }));
    decided.insert("mode".into(), json!(row.mode));
    decided.insert("record".into(), json!(row.record));
    decided.insert("named_record".into(), json!(named));
    decided.insert("named_by".into(), json!(row.named_by));
    decided.insert("rule_id".into(), json!(row.rule.map(|r| r.0)));
    decided.insert("rule_level".into(), json!(row.rule.map(|r| r.1)));
    decided.insert("native_code".into(), json!(row.native.as_ref().map(|n| &n.0)));
    decided.insert("native_level".into(), json!(row.native.as_ref().map(|n| n.1)));
    decided.insert("announcement".into(), json!(row.announcement));
    decided.insert("announcement_mismatch".into(), json!(row.announcement_mismatch));
    decided.insert("fold_role".into(), json!(role));
    decided.insert("fold_kind".into(), json!(row.fold.as_ref().map(|f| &f.2)));
    decided.insert("records".into(), json!(records));
    Ok(Ok(Candidate {
        id,
        stored: Stored::Decision,
        at: row.decided,
        updated: row.decided,
        queue_state: None,
        rule,
        machine,
        repeats: Some(i64::try_from(records).unwrap_or(i64::MAX)),
        first_ms,
        last_ms,
        closing: None,
        sensor: Some(Box::new(Sensor { event, kept: crate::review_gather::Kept { named: Some(named), facts }, shape, decided })),
        agent: Some(true),
    }))
}

/// The case's seed event, or why it is skipped.
fn seed_event(reader: &LiveReader, candidate: &Candidate) -> Result<std::result::Result<Map, &'static str>> {
    if candidate.stored == Stored::WouldBe {
        let body = patient(|| {
            reader.read_store(QUEUE, |c| {
                if !has_table(c, "manager_review_would_be")? {
                    return Ok(None);
                }
                let mut statement = c.prepare("SELECT body FROM manager_review_would_be WHERE case_id=?1")?;
                let mut rows = statement.query_map([&candidate.id], |r| r.get::<_, String>(0))?;
                rows.next().transpose()
            })
        })?
        .flatten();
        return Ok(match body {
            None => Err("seed_not_stored"),
            Some(body) => crate::review_store::would_be_event(&body, &candidate.id).map_err(|_| "seed_unreadable"),
        });
    }
    let case = match patient(|| match reader.stored_case(&candidate.id) {
        // An id the stores cannot hold (the sealed index refuses it) is not stored.
        Err(ReadFail::Failed("invalid_event_id")) => Ok(None),
        // A case whose record fails its checks is unreadable, not a reason to stop.
        Err(ReadFail::Failed("case_integrity_failed" | "case_size_limit" | "case_format_rejected")) => Ok(Some(None)),
        other => other.map(|found| found.map(Some)),
    })? {
        None => return Ok(Err("seed_not_stored")),
        Some(None) => return Ok(Err("seed_unreadable")),
        Some(Some(case)) => case,
    };
    match case.event {
        Value::Object(event) if event.get("event_id").and_then(Value::as_str) == Some(candidate.id.as_str()) => Ok(Ok(event)),
        _ => Ok(Err("seed_unreadable")),
    }
}

/// What is kept with a case for its evidence version 2 document: for an open case in the hot
/// queue its record facts and the number of its naming record (`manager_case_facts`); for a
/// would-be case the same from its row; nothing for any other case.
fn kept_for(reader: &LiveReader, candidate: &Candidate) -> Result<crate::review_gather::Kept> {
    use crate::review_gather::Kept;
    match candidate.stored {
        Stored::Hot => {
            let kept = patient(|| {
                reader.read_queue_with_ledgers(|c| crate::closing::kept_with_case(c, &candidate.id))
            })?
            .flatten();
            Ok(kept.map_or(Kept::NONE, |(facts, named)| Kept { named, facts }))
        }
        Stored::WouldBe => {
            let row = patient(|| {
                reader.read_store(QUEUE, |c| {
                    if !has_table(c, "manager_review_would_be")? {
                        return Ok(None);
                    }
                    let named = if has_column(c, "manager_review_would_be", "named")? { "named" } else { "NULL" };
                    let mut statement =
                        c.prepare(&format!("SELECT facts,record,{named},body FROM manager_review_would_be WHERE case_id=?1"))?;
                    let mut rows = statement.query_map([&candidate.id], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, Option<i64>>(2)?, r.get::<_, String>(3)?))
                    })?;
                    rows.next().transpose()
                })
            })?
            .flatten();
            Ok(match row {
                None => Kept::NONE,
                Some((facts, record, named, body)) => {
                    // As the reviewer reads a row an older build wrote: its record names the case
                    // when the case is not folded.
                    let folded = crate::review_store::would_be_event(&body, &candidate.id)
                        .map_or(true, |e| e.contains_key(crate::fold::FOLD_MEMBER));
                    Kept {
                        named: named.or_else(|| record.filter(|_| !folded)),
                        facts: crate::closing::RecordFacts::from_text(&facts),
                    }
                }
            })
        }
        _ => Ok(Kept::NONE),
    }
}

/// The stores of a running manager as the export reads them: every read through the console's
/// reader, short and read-only; a part file read entry by entry (the last one kept in memory, at
/// most one part's records, for the next case).
struct ExportStores<'a> {
    reader: &'a LiveReader,
    state: &'a Path,
    site: &'a SiteConfig,
    opened_at: f64,
    now: i64,
    part: Option<(String, Vec<PartEntry>)>,
    /// Defense signals provided with the export.
    signals: Option<&'a ProvidedSignals>,
}

/// One entry of a part file: its record number, device and record bytes.
type PartEntry = (i64, String, Vec<u8>);

impl crate::review_gather::Stores for ExportStores<'_> {
    fn clock(&self) -> Option<f64> {
        Some(self.now as f64)
    }
    fn provided_signals(&mut self, event_id: &str) -> spud_ai::evidence_v2::signals::DefenseSignals {
        self.signals.map(|s| s.of(event_id)).unwrap_or_default()
    }
    fn second_opinions(&mut self, named: i64) -> Result<Vec<String>> {
        let found = patient(|| self.reader.read_agents(|c| crate::opt_in_signals::second_opinions(c, named)))?;
        Ok(found.unwrap_or_default())
    }
    // What may explain a case: read exactly as live review reads it (one short read with the
    // console's holds, not waited out), so a busy or unreadable store names the layer not
    // available here as there, and never costs the case.
    fn package_context(&mut self, named: i64) -> Result<Option<crate::package_context::PackageContext>> {
        crate::review_gather::package_context_in(self.state, named)
    }
    fn event_context(&mut self, event_id: &str) -> Result<Option<crate::review_gather::EventContext>> {
        crate::review_gather::event_context_in(self.state, event_id)
    }
    fn baseline(&mut self, machine: &str, named: i64) -> Result<crate::baseline::Read> {
        let found = patient(|| self.reader.read_agents(|c| Ok(crate::baseline::read(c, machine, named))))?;
        // No evidence store: nothing is kept for the case.
        found.unwrap_or(Ok(crate::baseline::Read::NotKept))
    }

    fn announced(&mut self, number: i64) -> Result<Option<crate::review_gather::Marked>> {
        let found = patient(|| self.reader.read_agents(|c| crate::review_gather::announced_row(c, number)))?;
        Ok(found.flatten())
    }

    fn announcements(&mut self) -> Vec<crate::announce::Entry> {
        crate::announce::entries(self.state)
    }

    fn shape(&mut self, named: i64) -> Result<Option<i64>> {
        let found = patient(|| self.reader.read_agents(|c| Ok(crate::baseline::shape_of(c, named))))?;
        found.unwrap_or(Ok(None))
    }

    fn history(&mut self, kind: &crate::history::Kind<'_>, case_id: &str) -> Result<crate::history::Read> {
        let today = self.now.div_euclid(86_400);
        let found = patient(|| self.reader.read_queue_with_ledgers(|c| crate::history::read(c, kind, case_id, today)))?;
        Ok(found.unwrap_or(crate::history::Read::NotKept))
    }

    fn case_rows(&mut self, named: i64) -> Result<Option<crate::review_gather::CaseRows>> {
        let found = patient(|| self.reader.read_agents(|c| crate::review_gather::case_rows(c, named)))?;
        Ok(found.flatten())
    }

    fn record(&mut self, number: i64) -> Result<Option<(String, Vec<u8>)>> {
        let found = patient(|| {
            self.reader.read_agents(|c| {
                Ok(match crate::review_gather::hot_record(c, number)? {
                    Some(found) => (Some(found), None),
                    None => (None, crate::review_gather::kept_part(c, number)?),
                })
            })
        })?;
        let Some((hot, part)) = found else { return Ok(None) };
        if let Some(found) = hot {
            return Ok(Some(found));
        }
        let Some(sha) = part else { return Ok(None) };
        if self.part.as_ref().is_none_or(|(kept, _)| *kept != sha) {
            let path = self.state.join(crate::agent_age::PARTS_DIR).join(crate::agent_age::part_file_name(&sha));
            let mut reader = crate::agent_age::PartReader::open(&path)?;
            let mut entries = Vec::new();
            while let Some((entry, record)) = reader.next_entry()? {
                entries.push((entry.id, entry.device, record));
            }
            self.part = Some((sha, entries));
        }
        Ok(self.part.as_ref().and_then(|(_, entries)| {
            entries.iter().find(|(id, _, _)| *id == number).map(|(_, device, record)| (device.clone(), record.clone()))
        }))
    }

    fn nearby(
        &mut self,
        machine: &str,
        named: i64,
        from_ms: i64,
        until_ms: i64,
    ) -> Result<crate::review_around::Found<crate::review_around::NearbyRows>> {
        let found = patient(|| self.reader.read_agents(|c| Ok(crate::review_around::nearby_rows(c, machine, named, from_ms, until_ms))))?;
        // No evidence store: nothing applies.
        found.unwrap_or(Ok(crate::review_around::Found::NotAvailable))
    }

    fn nearby_by_time(
        &mut self,
        machine: &str,
        from_ms: i64,
        until_ms: i64,
    ) -> Result<crate::review_around::Found<crate::review_around::NearbyRows>> {
        let found = patient(|| self.reader.read_agents(|c| Ok(crate::review_around::nearby_rows_by_time(c, machine, from_ms, until_ms))))?;
        found.unwrap_or(Ok(crate::review_around::Found::NotAvailable))
    }

    fn first_seen(&mut self, machine: &str, rule: &str) -> Result<Option<Option<f64>>> {
        let found = patient(|| self.reader.read_queue_with_ledgers(|c| crate::review_around::first_seen(c, machine, rule)))?;
        Ok(found.flatten())
    }

    fn source_first_seen(&mut self, machine: &str, address: &str) -> Result<Option<i64>> {
        let found = patient(|| self.reader.read_agents(|c| Ok(crate::review_around::source_first_seen(c, machine, address))))?;
        found.unwrap_or(Ok(None))
    }

    fn network(&mut self, key: &crate::review_around::NetKey, from: f64, until: f64) -> Result<Option<crate::review_around::NetRows>> {
        let found = patient(|| self.reader.read_agents(|c| Ok(crate::review_around::net_rows(c, key, from, until))))?;
        found.unwrap_or(Ok(None))
    }

    fn peers(&mut self, key: &crate::review_around::NetKey, from: f64, until: f64) -> Result<Vec<crate::net_context::Peer>> {
        let found = patient(|| self.reader.read_agents(|c| Ok(crate::review_around::peers_of(c, key, from, until))))?;
        found.unwrap_or(Ok(Vec::new()))
    }

    fn flow_alerts(&mut self, addresses: &[String], from: f64, until: f64, case_id: &str) -> Result<Option<u64>> {
        let now = self.now as f64;
        let found =
            patient(|| self.reader.read_queue_with_ledgers(|c| crate::review_around::flow_count(c, addresses, from, until, case_id, now)))?;
        Ok(found.flatten())
    }

    fn rules(&mut self, event: &Map, facts: crate::closing::RecordFacts) -> Result<Option<spud_ai::evidence_v2::RulesContext>> {
        use spud_proto::types::Timestamp;
        let now = Timestamp::from_secs(self.now).map_err(|_| Error::new("export_now_invalid"))?;
        let opened = Timestamp::from_secs_f64(self.opened_at).unwrap_or(now);
        let id = event.get("event_id").and_then(Value::as_str).ok_or(Error::new("invalid_event"))?;
        let site = self.site;
        let found = patient(|| {
            self.reader.read_queue_with_ledgers(|c| {
                let Some(view) = crate::closing::rules_view_for_site(site, c, event, facts, opened, now)? else { return Ok(None) };
                Ok(Some(crate::review_gather::rules_context(view, crate::actions::shadow_code(c, id)?)))
            })
        })?;
        Ok(found.flatten())
    }
}

// ------------------------------------------------------------------------- choosing

/// Newest first (ties by id), open and closed cases taken in turn.
fn in_turn(candidates: Vec<Candidate>) -> Vec<Candidate> {
    let newest = |a: &Candidate, b: &Candidate| b.at.total_cmp(&a.at).then_with(|| a.id.cmp(&b.id));
    let (mut closed, mut open): (Vec<_>, Vec<_>) = candidates.into_iter().partition(|c| c.closing.is_some());
    closed.sort_by(newest);
    open.sort_by(newest);
    let mut out = Vec::with_capacity(closed.len() + open.len());
    let (mut open, mut closed) = (open.into_iter(), closed.into_iter());
    loop {
        match (open.next(), closed.next()) {
            (None, None) => return out,
            (a, b) => out.extend(a.into_iter().chain(b)),
        }
    }
}

/// What the rules alone concluded, in the evaluation set's words: a case a rule class closed (or
/// would close) was expected activity; one the rules left open, or that only the model or the
/// day's end closed, was left to a person. Without a ledger the manager holds no conclusion.
fn rules_only(candidate: &Candidate, ledger_present: bool) -> Option<&'static str> {
    if !ledger_present {
        return None;
    }
    match candidate.closing.as_ref().map(|c| c.class.as_str()) {
        Some("site_binding" | "repeat_of_closed") => Some("expected_activity"),
        _ => Some("needs_review"),
    }
}

/// A stable id for the exported case, derived from the case id.
pub fn export_id(case_id: &str) -> String {
    let digest = spud_proto::digest::sha256_hex(format!("{SCHEMA}\n{case_id}").as_bytes());
    format!("live-{}", &digest.as_str()[..24])
}

fn case_entry(candidate: &Candidate, evidence: Json, ledger_present: bool) -> Json {
    let ending = match &candidate.closing {
        Some(closing) => closing.outcome.clone(),
        None if candidate.stored == Stored::WouldBe => "would_be_open".to_owned(),
        None => "open".to_owned(),
    };
    let seconds = |ms: Option<i64>| ms.map(|ms| ms as f64 / 1000.0);
    let mut known = serde_json::Map::new();
    known.insert("rule_code".into(), json!(candidate.rule));
    known.insert("rule_name".into(), json!(candidate.rule.as_deref().map(crate::daily_brief::rule_name)));
    known.insert("machine".into(), json!(candidate.machine));
    known.insert("ending".into(), json!(ending));
    if let Some(closing) = &candidate.closing {
        known.insert("closing_class".into(), json!(closing.class));
        known.insert("reopened".into(), json!(closing.reopened));
    }
    if let Some(state) = &candidate.queue_state {
        known.insert("queue_state".into(), json!(state));
    }
    known.insert("stored".into(), json!(candidate.stored.code()));
    known.insert("repeats".into(), json!(candidate.repeats.unwrap_or(1)));
    known.insert("first_at".into(), json!(seconds(candidate.first_ms).unwrap_or(candidate.at)));
    known.insert("last_at".into(), json!(seconds(candidate.last_ms).unwrap_or(candidate.updated)));
    if let Some(sensor) = &candidate.sensor {
        known.insert("decided".into(), Json::Object(sensor.decided.clone()));
    }
    let mut entry = serde_json::Map::new();
    entry.insert("id".into(), json!(export_id(&candidate.id)));
    entry.insert("seed".into(), json!(candidate.id));
    entry.insert("evidence".into(), evidence);
    if let Some(rules) = rules_only(candidate, ledger_present) {
        entry.insert("rules_only".into(), json!(rules));
    }
    entry.insert("known".into(), Json::Object(known));
    Json::Object(entry)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    fn candidate(id: &str, at: f64, closed: bool) -> Candidate {
        Candidate {
            id: id.to_owned(),
            stored: Stored::Hot,
            at,
            updated: at,
            queue_state: None,
            rule: None,
            machine: None,
            repeats: None,
            first_ms: None,
            last_ms: None,
            closing: closed.then(|| Closing { class: "site_binding".into(), outcome: "would_close".into(), reopened: false }),
            sensor: None,
            agent: None,
        }
    }

    #[test]
    fn open_and_closed_cases_are_taken_in_turn_newest_first() {
        let order: Vec<String> = in_turn(vec![
            candidate("a", 1.0, false),
            candidate("b", 3.0, false),
            candidate("c", 2.0, true),
            candidate("d", 5.0, true),
            candidate("e", 4.0, false),
            candidate("f", 4.0, false),
        ])
        .into_iter()
        .map(|c| c.id)
        .collect();
        assert_eq!(order, ["e", "d", "f", "c", "b", "a"]);
    }

    #[test]
    fn rules_only_follows_the_closing_class() {
        let mut case = candidate("a", 1.0, true);
        assert_eq!(rules_only(&case, true), Some("expected_activity"));
        case.closing.as_mut().unwrap().class = "model_expected".into();
        assert_eq!(rules_only(&case, true), Some("needs_review"));
        assert_eq!(rules_only(&candidate("b", 1.0, false), true), Some("needs_review"));
        assert_eq!(rules_only(&case, false), None);
    }

    #[test]
    fn export_ids_are_stable_and_distinct() {
        assert_eq!(export_id("evt-1"), export_id("evt-1"));
        assert_ne!(export_id("evt-1"), export_id("evt-2"));
        assert!(export_id("evt-1").starts_with("live-") && export_id("evt-1").len() == 29);
    }

    /// A model that answers nothing and keeps the request it was sent.
    struct Recording(Vec<u8>);
    impl spud_ai::inference::transport::InferenceTransport for Recording {
        fn exchange(&mut self, request: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
            self.0 = request.to_vec();
            Err(spud_ai::error::AiError::rejected("test_no_answer"))
        }
    }
    struct NoDetector;
    impl crate::runtime::DetectionReview for NoDetector {
        fn annotation(&mut self, _: &Map) -> Result<Value> {
            Ok(Value::Object(Map::new()))
        }
    }

    /// A normalised alert as the queue stores it (made-up values).
    fn sample_event() -> Map {
        let mut meta = Map::new();
        meta.insert("agent_id_claim".into(), "001".into());
        let mut e = Map::new();
        for (key, value) in [
            ("event_id", Value::from(format!("evt-{}", "ab".repeat(32)))),
            ("collector_id", "collector1".into()),
            ("source_format", "wazuh-alert".into()),
            ("provenance", "test".into()),
            ("identity_assurance", "claimed".into()),
            ("src_ip", "192.0.2.10".into()),
            ("src_port", Value::Null),
            ("dst_ip", Value::Null),
            ("dst_port", Value::Null),
            ("transport", Value::Null),
            ("signature_id", "5712".into()),
            ("signature_revision", Value::Null),
            ("signature", "sshd: multiple authentication failures".into()),
            ("category", "authentication".into()),
            ("detector_severity", "high".into()),
            ("detector_severity_raw", 10.into()),
            ("action", Value::Null),
            ("limitations", "Made-up event for a test.".into()),
            ("observed_at", 1_800_000_000.into()),
            ("source_metadata", Value::Object(meta)),
        ] {
            e.insert(key.into(), value);
        }
        e
    }

    /// The evidence the export writes is the evidence in the request the live reviewer sends,
    /// in both contract versions.
    #[test]
    fn exported_evidence_is_what_the_reviewer_sends() {
        use spud_proto::types::ContractVersion;
        let site = crate::site::testing::site();
        let event = sample_event();
        let names = site.enrollment();
        let machine = crate::runtime::MachineSays { protected: false, containment_eligible: true };
        for version in [ContractVersion::V1, ContractVersion::V2] {
            let mut model = Recording(Vec::new());
            let _ = crate::runtime::review_one_versioned(
                &event,
                names,
                &mut model,
                &mut NoDetector,
                &mut Map::new(),
                version,
                machine,
            );
            let sent: Json = serde_json::from_slice(&model.0).unwrap();
            let Ok(crate::runtime::Evidence::V1(exported)) = crate::runtime::review_evidence(&event, names, version, machine, None) else {
                panic!("version 1 evidence")
            };
            let exported: Json = serde_json::from_slice(&spud_proto::canonical::to_vec(exported.data())).unwrap();
            assert_eq!(sent["evidence"], exported, "version {}", version.number());
        }
    }
}
