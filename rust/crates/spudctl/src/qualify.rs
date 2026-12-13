//! `spudctl release qualify --release ID`: run the staged release's own declared
//! checks, confined and bounded, and record the `qualify` receipt that
//! [`crate::release::release_gates`] requires.
//!
//! The test manifest lives inside the release at `qualify.manifest_path`, so the
//! release ID covers it. Each suite runs through [`Runner::run`] as a transient
//! `systemd-run` service ([`suite_spec`]) as the unprivileged qualification user,
//! with a read-only view of the release, no network and no service state. The
//! tree is re-hashed before the first suite and after every suite.
//!
//! A suite's stdout is exactly a results document ([`parse_results`]); anything
//! else fails that suite. Qualification passes only when every required test ID
//! is reported `pass` (and never anything else) by a suite that exited zero
//! within its time and output cap, and every required suite succeeded. There
//! are no waivers. Captured output is stored as private files named by digest
//! under `state_dir/qualify-output/`; the receipt holds only digests and sizes.

use crate::config::{Config, QualifyCfg};
use crate::error::{Result, ensure, rej};
use crate::inventory::{Inventory, is_valid_rel_path, parse_release_id};
use crate::release::{Ctx, Outcome, fail};
use crate::runner::{CommandOutput, CommandSpec, Mode, Runner, SYSTEMD_RUN};
use serde::Deserialize;
use spud_proto::types::ReceiptResult;
use spud_proto::{Map, Sha256Hex, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Schema tag of the test manifest.
pub const MANIFEST_SCHEMA: &str = "spudguard.qualify-manifest.v1";
/// First line of a suite's results document.
pub const RESULTS_HEADER: &str = "spudguard.qualify-results.v1";
/// Maximum manifest bytes.
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
/// Maximum suites in a manifest.
pub const MAX_SUITES: usize = 32;
/// Maximum argv elements of one suite.
pub const MAX_SUITE_ARGV: usize = 64;
/// Maximum required test IDs.
pub const MAX_REQUIRED: usize = 4096;
/// Maximum bytes of one test ID.
pub const MAX_TEST_ID_BYTES: usize = 128;
/// Maximum result lines across all suites of one qualification.
pub const MAX_REPORTED: usize = 16_384;
/// Longest suite timeout (the command bound adds 30 s and must stay within 4 h).
pub const MAX_SUITE_TIMEOUT_SECS: u64 = 14_000;
/// Failures listed by ID in the receipt (all are counted).
pub const MAX_FAILURES_LISTED: usize = 256;
/// Directory under `state_dir` for captured output.
pub const OUTPUT_DIR: &str = "qualify-output";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    schema: String,
    required_tests: Vec<String>,
    suites: Vec<RawSuite>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSuite {
    id: String,
    argv: Vec<String>,
    timeout_secs: u64,
    required: bool,
}

/// Where a suite's program comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Program {
    /// An executable file of the release, relative to its root.
    Release(String),
    /// One of `qualify.allowed_programs`.
    Allowed(PathBuf),
}

/// One validated suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suite {
    /// Suite ID.
    pub id: String,
    /// Program.
    pub program: Program,
    /// Remaining argv.
    pub args: Vec<String>,
    /// Bound in seconds.
    pub timeout_secs: u64,
    /// Its failure fails qualification.
    pub required: bool,
}

impl Suite {
    /// The declared argv, for receipts and the dry-run plan.
    pub fn declared_argv(&self) -> Vec<String> {
        let mut v = vec![match &self.program {
            Program::Release(p) => p.clone(),
            Program::Allowed(p) => p.to_string_lossy().into_owned(),
        }];
        v.extend(self.args.iter().cloned());
        v
    }
}

/// A validated test manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// Required test IDs.
    pub required: BTreeSet<String>,
    /// Suites, in run order.
    pub suites: Vec<Suite>,
}

/// A test ID: 1..=128 bytes of `[A-Za-z0-9._:/-]`, starting with a letter or digit.
pub fn is_valid_test_id(s: &str) -> bool {
    s.len() <= MAX_TEST_ID_BYTES
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

fn is_valid_suite_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

const MANIFEST_LIMITS: spud_proto::strict::Limits = spud_proto::strict::Limits {
    max_bytes: MAX_MANIFEST_BYTES,
    max_depth: 8,
    max_string_bytes: 4096,
    max_container_items: MAX_REQUIRED,
    max_total_values: 32_768,
    allow_floats: false,
};

/// Parse and validate a test manifest against the release inventory and the
/// program allowlist. Unknown keys, wrong types, out-of-bound sizes, duplicate
/// IDs and zero required IDs are refused.
pub fn parse_manifest(bytes: &[u8], q: &QualifyCfg, inv: &Inventory) -> Result<Manifest> {
    let raw: RawManifest = spud_proto::from_slice(bytes, &MANIFEST_LIMITS).map_err(|_| rej("qualify_manifest_invalid"))?;
    ensure(raw.schema == MANIFEST_SCHEMA, "qualify_manifest_schema")?;
    ensure(!raw.required_tests.is_empty(), "qualify_no_required_ids")?;
    ensure(raw.required_tests.len() <= MAX_REQUIRED, "qualify_manifest_bounds")?;
    ensure(!raw.suites.is_empty() && raw.suites.len() <= MAX_SUITES, "qualify_manifest_bounds")?;
    let mut required = BTreeSet::new();
    for id in raw.required_tests {
        ensure(is_valid_test_id(&id), "qualify_test_id_invalid")?;
        ensure(required.insert(id), "qualify_duplicate_required_id")?;
    }
    let mut ids = BTreeSet::new();
    let mut suites = Vec::with_capacity(raw.suites.len());
    for s in raw.suites {
        ensure(is_valid_suite_id(&s.id), "qualify_suite_id_invalid")?;
        ensure(ids.insert(s.id.clone()), "qualify_duplicate_suite")?;
        ensure((1..=MAX_SUITE_TIMEOUT_SECS).contains(&s.timeout_secs), "qualify_manifest_bounds")?;
        ensure((1..=MAX_SUITE_ARGV).contains(&s.argv.len()), "qualify_manifest_bounds")?;
        ensure(s.argv.iter().all(|a| !a.is_empty() && a.len() <= 4096 && !a.contains('\0')), "qualify_manifest_bounds")?;
        // systemd expands `%` specifiers and `$` variables in command lines.
        ensure(s.argv.iter().all(|a| !a.contains('%') && !a.contains('$')), "qualify_argument_unsupported")?;
        let mut argv = s.argv.into_iter();
        let first = argv.next().ok_or_else(|| rej("qualify_manifest_bounds"))?;
        let program = if first.starts_with('/') {
            let p = PathBuf::from(&first);
            ensure(q.allowed_programs.contains(&p), "qualify_program_not_allowed")?;
            Program::Allowed(p)
        } else {
            ensure(is_valid_rel_path(&first) && inv.is_executable(&first), "qualify_program_not_allowed")?;
            Program::Release(first)
        };
        suites.push(Suite { id: s.id, program, args: argv.collect(), timeout_secs: s.timeout_secs, required: s.required });
    }
    Ok(Manifest { required, suites })
}

/// A reported outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestOutcome {
    /// `pass`.
    Pass,
    /// `fail`.
    Fail,
    /// `skip`.
    Skip,
    /// Reported more than once with different outcomes.
    Conflict,
}

impl TestOutcome {
    /// Receipt code.
    pub fn as_str(self) -> &'static str {
        match self {
            TestOutcome::Pass => "pass",
            TestOutcome::Fail => "fail",
            TestOutcome::Skip => "skip",
            TestOutcome::Conflict => "conflict",
        }
    }
}

fn record(map: &mut BTreeMap<String, TestOutcome>, id: &str, o: TestOutcome) {
    match map.get_mut(id) {
        Some(prev) if *prev != o => *prev = TestOutcome::Conflict,
        Some(_) => {}
        None => {
            map.insert(id.to_owned(), o);
        }
    }
}

/// Parse a results document: UTF-8, every line `\n`-terminated, the first line
/// exactly [`RESULTS_HEADER`], then one `pass ID`, `fail ID` or `skip ID` per
/// line. `budget` is the number of result lines still allowed.
pub fn parse_results(stdout: &[u8], budget: &mut usize) -> Result<BTreeMap<String, TestOutcome>> {
    let text = std::str::from_utf8(stdout).map_err(|_| rej("results_unparseable"))?;
    let body = text.strip_suffix('\n').ok_or_else(|| rej("results_unparseable"))?;
    let mut lines = body.split('\n');
    ensure(lines.next() == Some(RESULTS_HEADER), "results_unparseable")?;
    let mut out = BTreeMap::new();
    for line in lines {
        ensure(*budget > 0, "results_over_budget")?;
        *budget -= 1;
        let (verb, id) = line.split_once(' ').ok_or_else(|| rej("results_unparseable"))?;
        let o = match verb {
            "pass" => TestOutcome::Pass,
            "fail" => TestOutcome::Fail,
            "skip" => TestOutcome::Skip,
            _ => return Err(rej("results_unparseable")),
        };
        ensure(is_valid_test_id(id), "results_unparseable")?;
        record(&mut out, id, o);
    }
    Ok(out)
}

fn plain_path(p: &Path) -> Result<String> {
    let s = p.to_str().ok_or_else(|| rej("qualify_path_unsupported"))?;
    ensure(p.is_absolute() && s.bytes().all(|b| b.is_ascii_graphic() && b != b'\\' && b != b'%'), "qualify_path_unsupported")?;
    Ok(s.to_owned())
}

/// The confined `systemd-run` invocation for one suite. Mirrors the Python
/// qualification sandbox and the smoke-test conventions, and adds the
/// hardening below. Paths must be plain ASCII without spaces, since systemd
/// splits path lists on whitespace.
pub fn suite_spec(cfg: &Config, release_dir: &Path, suite: &Suite) -> Result<CommandSpec> {
    let q = &cfg.qualify;
    let dir = plain_path(release_dir)?;
    let state = plain_path(&cfg.paths.state_dir)?;
    let t = suite.timeout_secs;
    let tmp = format!("rw,size={}M,mode=1777,nosuid,nodev", q.tmpfs_mib);
    let mut args: Vec<String> = vec![
        "--wait".into(),
        "--collect".into(),
        "--pipe".into(),
        "--quiet".into(),
        format!("--property=User={}", q.user),
    ];
    if let Some(g) = &q.group {
        args.push(format!("--property=Group={g}"));
    }
    for p in [
        format!("WorkingDirectory={dir}"),
        "NoNewPrivileges=yes".into(),
        "ProtectSystem=strict".into(),
        "ProtectHome=yes".into(),
        "PrivateTmp=yes".into(),
        format!("TemporaryFileSystem=/tmp:{tmp}"),
        format!("TemporaryFileSystem=/var/tmp:{tmp}"),
        "PrivateNetwork=yes".into(),
        "IPAddressDeny=any".into(),
        "RestrictAddressFamilies=AF_UNIX".into(),
        "PrivateDevices=yes".into(),
        "PrivateIPC=yes".into(),
        "ProtectKernelTunables=yes".into(),
        "ProtectKernelModules=yes".into(),
        "ProtectKernelLogs=yes".into(),
        "ProtectControlGroups=yes".into(),
        "ProtectClock=yes".into(),
        "ProtectHostname=yes".into(),
        "ProtectProc=invisible".into(),
        "RestrictNamespaces=yes".into(),
        "RestrictSUIDSGID=yes".into(),
        "RestrictRealtime=yes".into(),
        "LockPersonality=yes".into(),
        "KeyringMode=private".into(),
        "CapabilityBoundingSet=".into(),
        "AmbientCapabilities=".into(),
        format!("ReadOnlyPaths={dir}"),
        format!("InaccessiblePaths=-{state}"),
        "InaccessiblePaths=-/var/lib".into(),
        "InaccessiblePaths=-/var/log".into(),
        "InaccessiblePaths=-/etc/spudguard".into(),
        "InaccessiblePaths=-/etc/ssh".into(),
        "UMask=0077".into(),
        "LimitCORE=0".into(),
        format!("MemoryMax={}M", q.memory_max_mib),
        "MemorySwapMax=0".into(),
        format!("CPUQuota={}%", q.cpu_quota_percent),
        format!("TasksMax={}", q.tasks_max),
        format!("RuntimeMaxSec={t}"),
        "TimeoutStopSec=10s".into(),
    ] {
        args.push(format!("--property={p}"));
    }
    args.push("--setenv=HOME=/tmp".into());
    args.push("--setenv=TMPDIR=/tmp".into());
    args.push("--".into());
    args.push(match &suite.program {
        Program::Release(rel) => release_dir.join(rel).to_string_lossy().into_owned(),
        Program::Allowed(p) => p.to_string_lossy().into_owned(),
    });
    args.extend(suite.args.iter().cloned());
    let spec = CommandSpec { max_output: q.max_output_bytes, ..CommandSpec::new(SYSTEMD_RUN, args, Duration::from_secs(t.saturating_add(30)))? };
    spec.validate()?;
    Ok(spec)
}

/// Read the manifest from the verified tree and require its bytes to be the
/// ones the inventory (hence the release ID) covers.
fn read_manifest(release_dir: &Path, rel: &str, inv: &Inventory) -> Result<(Vec<u8>, Sha256Hex)> {
    use std::os::unix::fs::OpenOptionsExt;
    let entry = inv.files.get(rel).ok_or_else(|| rej("qualify_manifest_missing"))?;
    ensure(entry.size <= MAX_MANIFEST_BYTES as u64, "qualify_manifest_bounds")?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
        .open(release_dir.join(rel))
        .map_err(|_| rej("qualify_manifest_missing"))?;
    ensure(file.metadata()?.is_file(), "qualify_manifest_missing")?;
    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    let sha = spud_proto::digest::sha256_hex(&bytes);
    ensure(bytes.len() <= MAX_MANIFEST_BYTES && sha == entry.sha256, "release_drift")?;
    Ok((bytes, sha))
}

/// What one suite run produced.
#[derive(Clone, Debug)]
struct SuiteRun {
    suite: Suite,
    out: Option<CommandOutput>,
    /// Failure code; `None` = exited zero in time with a valid results document.
    code: Option<&'static str>,
    results: Option<BTreeMap<String, TestOutcome>>,
}

fn classify(suite: &Suite, out: &CommandOutput, budget: &mut usize) -> (Option<&'static str>, Option<BTreeMap<String, TestOutcome>>) {
    if out.timed_out || (out.status != Some(0) && out.elapsed_ms >= suite.timeout_secs.saturating_mul(1000)) {
        return (Some("timeout"), None);
    }
    if out.truncated {
        return (Some("output_over_cap"), None);
    }
    let parsed = parse_results(&out.stdout, budget);
    match (out.status, parsed) {
        (Some(0), Ok(r)) => (None, Some(r)),
        (Some(0), Err(e)) => (Some(e.code()), None),
        (Some(_), r) => (Some("exit_nonzero"), r.ok()),
        (None, r) => (Some("signal"), r.ok()),
    }
}

fn output_value(bytes: &[u8]) -> Value {
    Value::Object(spud_proto::map_of([
        ("sha256", Value::from(spud_proto::digest::sha256_hex(bytes).as_str())),
        ("bytes", Value::from(bytes.len())),
    ]))
}

fn suite_value(r: &SuiteRun) -> Value {
    let mut m = Map::new();
    m.insert("id".into(), Value::from(r.suite.id.as_str()));
    m.insert("required".into(), Value::from(r.suite.required));
    m.insert("argv".into(), Value::Array(r.suite.declared_argv().into_iter().map(Value::from).collect()));
    m.insert("timeout_secs".into(), Value::from(r.suite.timeout_secs));
    m.insert("ok".into(), Value::from(r.code.is_none()));
    m.insert("code".into(), Value::from(r.code));
    match &r.out {
        Some(o) => {
            m.insert("exit".into(), o.status.map_or(Value::Null, Value::from));
            let unfinished = match r.code {
                Some(c @ ("timeout" | "signal")) => Value::from(c),
                _ => Value::Null,
            };
            m.insert("not_finished".into(), unfinished);
            m.insert("duration_ms".into(), Value::from(o.elapsed_ms));
            m.insert("stdout".into(), output_value(&o.stdout));
            m.insert("stderr".into(), output_value(&o.stderr));
        }
        None => {
            m.insert("exit".into(), Value::Null);
            m.insert("not_finished".into(), Value::from("spawn_failed"));
            m.insert("duration_ms".into(), Value::from(0u64));
        }
    }
    let results = r.results.as_ref().map_or(Value::Null, |res| {
        let mut o = Map::new();
        for (id, outcome) in res {
            o.insert(id.clone(), Value::from(outcome.as_str()));
        }
        Value::Object(o)
    });
    m.insert("results".into(), results);
    Value::Object(m)
}

/// Decide from the runs: the first failing code in a fixed priority order, and
/// every failure by required ID or suite (as `(subject, code)`).
fn decide(manifest: &Manifest, runs: &[SuiteRun]) -> (Option<&'static str>, Vec<(String, &'static str)>, usize) {
    let mut merged: BTreeMap<String, (TestOutcome, bool)> = BTreeMap::new();
    for r in runs {
        let Some(res) = &r.results else { continue };
        for (id, o) in res {
            let entry = merged.entry(id.clone()).or_insert((*o, false));
            if entry.0 != *o {
                entry.0 = TestOutcome::Conflict;
            }
            entry.1 |= r.code.is_none();
        }
    }
    let mut failures = Vec::new();
    for r in runs.iter().filter(|r| r.suite.required && r.code.is_some()) {
        failures.push((format!("suite:{}", r.suite.id), "qualify_suite_failed"));
    }
    let mut passed = 0usize;
    for id in &manifest.required {
        let code = match merged.get(id) {
            None => "qualify_required_missing",
            Some((TestOutcome::Conflict, _)) => "qualify_result_conflict",
            Some((TestOutcome::Fail, _)) => "qualify_required_failed",
            Some((TestOutcome::Skip, _)) => "qualify_required_skipped",
            Some((TestOutcome::Pass, false)) => "qualify_required_unconfirmed",
            Some((TestOutcome::Pass, true)) => {
                passed += 1;
                continue;
            }
        };
        failures.push((id.clone(), code));
    }
    const ORDER: [&str; 6] = [
        "qualify_suite_failed",
        "qualify_result_conflict",
        "qualify_required_failed",
        "qualify_required_skipped",
        "qualify_required_missing",
        "qualify_required_unconfirmed",
    ];
    let first = ORDER.iter().copied().find(|c| failures.iter().any(|(_, f)| f == c));
    (first, failures, passed)
}

fn failures_value(failures: &[(String, &'static str)]) -> (Value, Value) {
    let listed = failures
        .iter()
        .take(MAX_FAILURES_LISTED)
        .map(|(s, c)| Value::Object(spud_proto::map_of([("subject", s.as_str()), ("code", *c)])))
        .collect();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (_, c) in failures {
        *counts.entry(c).or_insert(0) += 1;
    }
    let mut m = Map::new();
    for (c, n) in counts {
        m.insert(c.to_owned(), Value::from(n));
    }
    (Value::Array(listed), Value::Object(m))
}

/// Store captured output privately, named by its digest.
fn store_output(cfg: &Config, bytes: &[u8]) -> Result<()> {
    let dir = cfg.paths.state_dir.join(OUTPUT_DIR);
    spud_store::fs::ensure_private_dir(&dir)?;
    let name = spud_proto::digest::sha256_hex(bytes);
    spud_store::fs::write_private_file_atomic(&dir.join(name.as_str()), bytes)?;
    Ok(())
}

fn tree_intact<R: Runner>(ctx: &mut Ctx<'_, R>, id: &Sha256Hex) -> bool {
    let dir = ctx.release_dir(id);
    ctx.runner.inventory(&dir, true).is_ok_and(|inv| &inv.digest() == id)
}

fn sandbox_value(q: &QualifyCfg) -> Value {
    Value::Object(spud_proto::map_of([
        ("user", Value::from(q.user.as_str())),
        ("group", Value::from(q.group.clone())),
        ("memory_max_mib", Value::from(q.memory_max_mib)),
        ("cpu_quota_percent", Value::from(q.cpu_quota_percent)),
        ("tasks_max", Value::from(q.tasks_max)),
        ("tmpfs_mib", Value::from(q.tmpfs_mib)),
        ("max_output_bytes", Value::from(q.max_output_bytes)),
    ]))
}

/// `spudctl release qualify --release ID`.
pub fn qualify<R: Runner>(ctx: &mut Ctx<'_, R>, release: &str) -> Result<Outcome> {
    let mut d = ctx.draft("qualify", &[("release_id", Value::from(release))]);
    let id = match parse_release_id(release) {
        Ok(i) => i,
        Err(e) => {
            fail(&mut d, ReceiptResult::Refused, e.code());
            return ctx.finish(d);
        }
    };
    d.set("release_id", id.as_str());
    d.manifest_digest = Some(id.clone());
    let release_dir = ctx.release_dir(&id);
    d.set("target", Value::from(release_dir.to_string_lossy().into_owned()));
    d.set("test_manifest_path", ctx.cfg.qualify.manifest_path.as_str());
    d.set("sandbox", sandbox_value(&ctx.cfg.qualify));
    let prepared = (|| -> Result<(Manifest, Vec<CommandSpec>)> {
        ensure(ctx.stage_receipt(&id).is_some(), "release_not_staged")?;
        let inv = ctx.runner.inventory(&release_dir, true)?;
        ensure(inv.digest() == id, "release_drift")?;
        let (bytes, sha) = read_manifest(&release_dir, &ctx.cfg.qualify.manifest_path, &inv)?;
        d.set("test_manifest_sha256", sha.as_str());
        let manifest = parse_manifest(&bytes, &ctx.cfg.qualify, &inv)?;
        let specs = manifest.suites.iter().map(|s| suite_spec(ctx.cfg, &release_dir, s)).collect::<Result<Vec<_>>>()?;
        Ok((manifest, specs))
    })();
    let (manifest, specs) = match prepared {
        Ok(x) => x,
        Err(e) => {
            fail(&mut d, ReceiptResult::Refused, e.code());
            return ctx.finish(d);
        }
    };
    d.set("required_tests", Value::from(manifest.required.len()));
    if ctx.runner.mode() == Mode::DryRun {
        // Proves the manifest and the commands are well formed; runs nothing.
        let plan = manifest
            .suites
            .iter()
            .zip(&specs)
            .map(|(s, spec)| {
                Value::Object(spud_proto::map_of([
                    ("id", Value::from(s.id.as_str())),
                    ("required", Value::from(s.required)),
                    ("argv", Value::Array(spec.argv().into_iter().map(Value::from).collect())),
                ]))
            })
            .collect();
        d.set("plan", Value::Array(plan));
        return ctx.finish(d);
    }
    let mut runs: Vec<SuiteRun> = Vec::with_capacity(specs.len());
    let mut budget = MAX_REPORTED;
    let mut tree_changed_after: Option<String> = None;
    for (suite, spec) in manifest.suites.iter().zip(&specs) {
        let run = match ctx.runner.run(spec) {
            Ok(out) => {
                let (code, results) = classify(suite, &out, &mut budget);
                SuiteRun { suite: suite.clone(), out: Some(out), code, results }
            }
            Err(_) => SuiteRun { suite: suite.clone(), out: None, code: Some("spawn_failed"), results: None },
        };
        runs.push(run);
        if !tree_intact(ctx, &id) {
            tree_changed_after = Some(suite.id.clone());
            break;
        }
    }
    let mut stored = true;
    let mut digests = Vec::new();
    for o in runs.iter().filter_map(|r| r.out.as_ref()) {
        for bytes in [&o.stdout, &o.stderr] {
            digests.push(Value::from(spud_proto::digest::sha256_hex(bytes).as_str()));
            stored &= store_output(ctx.cfg, bytes).is_ok();
        }
    }
    d.captured_output_sha256 = Some(spud_proto::digest::digest_value(&Value::Array(digests)));
    d.set("suites", Value::Array(runs.iter().map(suite_value).collect()));
    d.set("tree_changed_after", Value::from(tree_changed_after.clone()));
    let (first, failures, passed) = decide(&manifest, &runs);
    d.set("required_passed", Value::from(passed));
    let (listed, counts) = failures_value(&failures);
    d.set("failures", listed);
    d.set("failure_counts", counts);
    if tree_changed_after.is_some() {
        fail(&mut d, ReceiptResult::Failed, "qualify_tree_changed");
    } else if !stored {
        fail(&mut d, ReceiptResult::Failed, "qualify_output_store_failed");
    } else if let Some(code) = first {
        fail(&mut d, ReceiptResult::Failed, code);
    }
    d.set("finished_at", Value::from_f64(ctx.runner.now_unix()).unwrap_or(Value::Null));
    ctx.finish(d)
}

#[cfg(test)]
#[path = "qualify_tests.rs"]
mod tests;
