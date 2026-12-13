//! `spudd qualify-model`: qualify one model profile for the manager's review, inside the same
//! permit and the same hourly budget as review.
//!
//! The manager reviews only with a profile that has a qualification receipt for the fixture set
//! it is started with (`--qualifications`, `--fixture-set`). This command makes that receipt. It
//! asks the profile every case of a fixture set (`spudguard.verdict-eval.v1`, the format of
//! `sg-verdict-eval`) through the client the reviewer uses for it
//! (`spud_ai::inference::router::OneModel::single_within`: one call, no fallback, no retry, the
//! site's limit for one call, `[review] call_seconds`, 30 when absent), judges the answers ([`spud_ai::qualify::judge`]) and writes the receipt
//! only when every must-pass case passed and the bounds hold.
//!
//! **Inside the review's permit and budget.** A call starts only when all of these hold, each
//! checked just before it:
//! - the site sets `[review] max_per_hour` and `[review] permit_file` (otherwise the command
//!   refuses before it reads anything else: no budget, no call);
//! - the reviewer is not standing back after failures in a row (`manager_review_state`);
//! - the permit is read fresh and grants it ([`crate::model_permit::check`]);
//! - fewer than `max_per_hour` calls started in the last hour, and the spacing after the last
//!   call has passed, both counted from `live_review_calls` in the manager's hot queue: the
//!   same rows the reviewer counts. The call's row is written in the same transaction that
//!   checks them, and the reviewer checks them again in the transaction that starts its own
//!   call, so qualifying and reviewing together never exceed the budget and never overlap.
//!
//! **Safe beside the running manager.** It opens the hot queue with its own connection
//! (rollback journal, three-second busy wait, never creating it), holds no transaction while a
//! call runs, and writes only the call rows, one day count (`qualification_calls`) and its own
//! two tables. Run it as the manager's own account.
//!
//! **A busy store is waited out.** A store that stays busy past the three-second wait (the
//! manager's consistent copy or its restart during an upgrade) never ends the run, however long
//! it lasts. Between tries it pauses [`STORE_PAUSE_FIRST`], doubling to at most
//! [`STORE_PAUSE_MOST`]. Where the store is busy decides how it is tried again:
//! - opening it, reading the kept answers, the run's state and progress, and writing the run's
//!   end: tried again in place (nothing depends on the moment);
//! - anything before a call, up to and including the transaction that checks the budget and the
//!   spacing and writes the call's row: no call is made and the step says
//!   `Waiting("store_busy")`; the next step checks everything again from the start (the permit
//!   read fresh), so a call still starts only when every check passed just before it;
//! - keeping a call's answer (and its row's spacing): tried again in place until it is kept, so
//!   an answer the model gave is never lost and its case never asked again.
//!
//! A store that is missing, damaged or refused for any other reason still ends the run. Each
//! wait is told once when it starts ([`StoreWait::Waiting`]) and once when the store is used
//! again ([`StoreWait::Through`]), never once a try.
//!
//! **Resumable.** Every answer is kept (`manager_qualification_asks`), keyed by the run (the
//! profile hash and the fixture set id) and the case and version, so a run stopped at any point
//! (Ctrl-C, a restart, the budget used for the hour) goes on later where it stopped and never
//! asks again a case that has an answer. A call that was cut off before its answer was kept is
//! asked again once it is older than [`STALE_SECONDS`].
//!
//! **Report mode** (`--report FILE`). The same run asked to the end: every case without an
//! answer is asked, one call at a time, through exactly the same permit, budget, spacing,
//! standing-back and call rows as a qualifying run, and it goes on past a must-pass case that
//! failed. The answers are kept in the same rows under the same run (the profile hash and the
//! fixture set id), so a report run and a qualifying run of the same profile and set share them
//! and a case answered by either is never asked again. When no case is left without an answer it
//! writes [`spud_ai::qualify::report`] (`spudguard.qualification-report.v1`) to FILE, owner-only
//! and replaced atomically, and the command prints its text rendering as its last lines. It never
//! reads, writes or withdraws a receipt and never marks the run finished (a later qualifying run
//! judges the kept answers as always); the receipt option is refused beside it
//! (`qualify_report_with_receipts`), and one of the two is required (`qualify_receipts_required`).
//!
//! **The newest report, kept for the console** (`--report-to-state`, with or instead of
//! `--report FILE`). A report run with it keeps its report in the manager's state directory,
//! `qualification/latest-report.json` ([`keep_in_state`]): owner-only, replaced atomically, the
//! one it replaces kept as `previous-report.json`. A qualifying run keeps its report there too
//! when it ends, passed or failed (judged without stopping, from the answers it has: a run that
//! stopped at a must-pass failure shows the cases it did not ask as not answered). The file holds
//! what the report holds (case numbers and fixed codes, counts, bounds, unsafe answers, the
//! profile's id and digest, the set's id) and beside it the time, which kind of run wrote it,
//! the first line of the set's note for people and its evidence version. Never a prompt, case
//! evidence or text from a model. The console's live reader reads it
//! ([`crate::live_console`]).
//!
//! **What counts as an answer.** A validated verdict, an answer refused by the validator, and a
//! timeout. A busy or rate-limited reply, or a model service that cannot be reached, is not an
//! answer: the case is asked again later. After [`UNREACHABLE_BEFORE_STOP`] unreachable calls
//! in a row the command stops and says so.
use crate::{Error, Result, model_permit::PermitSettings, review_store};
use spud_ai::{
    profiles::{Config, Profile, Qualifications, Role},
    qualify::{self, Ask, Got, Judgement, State},
    verdict::VerdictScope,
    verdict_eval::EvalSet,
    verdict_v2::AnyVerdict,
};
use spud_proto::types::ContractVersion;
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    time::{Duration, Instant},
};

/// The command's own tables in the hot queue (created by it, never by the manager).
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS manager_qualification_runs(run TEXT PRIMARY KEY, \
     profile_sha256 TEXT NOT NULL, fixture_set TEXT NOT NULL, eval_set_sha256 TEXT NOT NULL, versions TEXT NOT NULL, \
     calls_needed INTEGER NOT NULL, started_at REAL NOT NULL, finished_at REAL, result TEXT);\
     CREATE TABLE IF NOT EXISTS manager_qualification_asks(run TEXT NOT NULL, position INTEGER NOT NULL, \
     version INTEGER NOT NULL, asked_at REAL NOT NULL, answered_at REAL, answer TEXT, millis INTEGER, \
     PRIMARY KEY(run,position,version));";

/// A call with no answer kept, older than this, was cut off (the longest call plus a minute):
/// its case is asked again. This is for the default limit of 30 seconds; a site with its own
/// `[review] call_seconds` uses that limit plus a minute ([`stale_seconds`]).
pub const STALE_SECONDS: f64 = 90.0;
/// The age after which a call with no answer kept was cut off, under the site's limit for one
/// call: the limit plus a minute.
pub fn stale_seconds(call_seconds: u64) -> f64 {
    call_seconds as f64 + 60.0
}
/// Unreachable calls in a row before the command stops.
pub const UNREACHABLE_BEFORE_STOP: u32 = 3;
/// Largest fixture file read.
const MAX_FIXTURE_BYTES: u64 = spud_ai::verdict_eval::MAX_FIXTURE_FILE_BYTES as u64;
/// Finished runs are kept this many days.
const KEEP_DAYS: f64 = 35.0;
/// The first pause after the store was found busy (each try already waited three seconds).
pub const STORE_PAUSE_FIRST: Duration = Duration::from_millis(250);
/// The longest pause between two tries of a busy store; pauses double up to it.
pub const STORE_PAUSE_MOST: Duration = Duration::from_secs(15);

/// A change in whether the run is waiting for a busy store, told once at each change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreWait {
    /// The store was found busy and the run waits for it.
    Waiting,
    /// The store was used again, `waited_seconds` (whole seconds) after it was found busy (the
    /// first try's own three-second wait not counted).
    Through { waited_seconds: u64 },
}

/// Told of every [`StoreWait`] change (the command prints one line for each).
pub type StoreWatch = Box<dyn FnMut(StoreWait)>;

/// Whether the run is waiting for a busy store, and the pause before the next try.
struct BusyStore {
    since: Option<Instant>,
    next: Duration,
    now: Duration,
    watch: StoreWatch,
}

impl BusyStore {
    fn new(watch: StoreWatch) -> Self {
        Self { since: None, next: STORE_PAUSE_FIRST, now: STORE_PAUSE_FIRST, watch }
    }
    /// The store was busy: told once per wait; returns the pause before the next try.
    fn busy(&mut self) -> Duration {
        if self.since.is_none() {
            self.since = Some(Instant::now());
            self.next = STORE_PAUSE_FIRST;
            (self.watch)(StoreWait::Waiting);
        }
        self.now = self.next;
        self.next = self.next.saturating_mul(2).min(STORE_PAUSE_MOST);
        self.now
    }
    /// The store was used: ends a wait, told once.
    fn through(&mut self) {
        if let Some(since) = self.since.take() {
            (self.watch)(StoreWait::Through { waited_seconds: since.elapsed().as_secs() });
        }
    }
}

fn store_busy(e: &Error) -> bool {
    e.code() == "database_busy"
}

/// Run `f` until it does not fail with `database_busy`, pausing between tries.
fn until_free<T>(wait: &mut BusyStore, mut f: impl FnMut() -> Result<T>) -> Result<T> {
    loop {
        match f() {
            Err(e) if store_busy(&e) => std::thread::sleep(wait.busy()),
            other => {
                if other.is_ok() {
                    wait.through();
                }
                return other;
            }
        }
    }
}

/// The command line.
#[derive(Clone, Debug)]
pub struct Options {
    /// The live state directory (`shadow-manager-*`) whose hot queue keeps the budget.
    pub state: PathBuf,
    /// The model configuration the manager is started with (`--models`).
    pub models: PathBuf,
    /// The operator's SSH gate connection, for an SSH gate profile (`--ssh-gate`).
    pub ssh_gate: Option<PathBuf>,
    /// The profile to qualify; by default the one profile of the `investigate` role.
    pub profile: Option<String>,
    /// The fixture set (`spudguard.verdict-eval.v1`).
    pub fixtures: PathBuf,
    /// The receipt file the manager reads (`--qualifications`); created owner-only if missing.
    /// Required for a qualifying run; refused in report mode.
    pub qualifications: Option<PathBuf>,
    /// Report mode: ask every case and write the report here instead of a receipt.
    pub report: Option<PathBuf>,
    /// Report mode: keep the report in the state directory ([`keep_in_state`]), with or
    /// instead of `report`. A qualifying run always keeps its report there.
    pub report_to_state: bool,
    /// Seconds between the end of one call and the start of the next (as the reviewer's).
    pub spacing_seconds: u32,
    /// Forget this run's answers and start it again.
    pub restart: bool,
}

/// The model, asked once per call. The real one is the reviewer's client for the profile.
pub trait Asker {
    /// One call, validated against the version the request names.
    fn ask(&mut self, request: &[u8], scope: &VerdictScope) -> spud_ai::error::AiResult<AnyVerdict>;
}

impl Asker for spud_ai::inference::router::OneModel {
    fn ask(&mut self, request: &[u8], scope: &VerdictScope) -> spud_ai::error::AiResult<AnyVerdict> {
        self.review_validated(request, scope)
    }
}

/// What one step did.
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    /// One call was made; what it got, as a code (never model text). `kept` is false for a
    /// reply that is not an answer (busy, rate limited, unreachable).
    Asked { ask: Ask, got: String, kept: bool },
    /// The serving fitter refused the case before a model call; the refusal was kept.
    NotAsked { ask: Ask, reason: &'static str },
    /// No call now, and why: a permit refusal, `budget_used`, `spacing`, `standing_back`,
    /// `call_running` (another call of this run is under way) or `store_busy` (the store was
    /// busy before a call; pause [`Qualifier::store_pause`] and step again).
    Waiting(&'static str),
    /// The run is over: passed (the receipt is written) or failed (no receipt).
    Done(Judgement),
    /// Report mode: every case has an answer and the report is written. No receipt is touched.
    Reported(Box<qualify::Report>),
}

/// The run's progress, as numbers.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Progress {
    pub calls_needed: usize,
    pub answered: usize,
    pub right: usize,
    pub must_pass_answered: usize,
    pub must_pass_calls: usize,
    pub calls_last_hour: u32,
    pub budget_per_hour: u32,
}

/// One qualification run, open.
pub struct Qualifier {
    db: spud_store::Db,
    set: EvalSet,
    versions: Vec<ContractVersion>,
    plan: Vec<Ask>,
    profile: Profile,
    fixture_set: String,
    run: String,
    model: Box<dyn Asker>,
    time_limit_ms: u64,
    /// The site's limit for one call (`[review] call_seconds`): the spacing a call reserves and
    /// when an unanswered call counts as cut off follow it.
    call_seconds: u64,
    permit: PermitSettings,
    site: crate::site::SiteConfig,
    max_per_hour: u32,
    spacing: u32,
    /// What the run writes at its end: a receipt (qualifying) or a report.
    output: Output,
    /// The manager's state directory, where the report is kept.
    state: PathBuf,
    /// The first line of the set's note for people.
    set_description: Option<String>,
    unreachable_in_a_row: u32,
    /// The SSH gate's pinned `known_hosts` file and identity file, checked before every call.
    gate_files: Option<crate::model_permit::GateFiles>,
    /// Waiting for a busy store.
    wait: BusyStore,
}

/// What a run writes when it is over.
#[derive(Clone, Debug)]
enum Output {
    /// The receipt file the manager reads.
    Receipts(PathBuf),
    /// Report mode: the report file, if any, and whether the report is kept in the state.
    Report(Option<PathBuf>, bool),
}

fn output(options: &Options) -> Result<Output> {
    match (&options.qualifications, &options.report) {
        (Some(_), Some(_)) => Err(Error::new("qualify_report_with_receipts")),
        // A qualifying run keeps its report in the state anyway.
        (Some(receipts), None) => Ok(Output::Receipts(receipts.clone())),
        (None, Some(report)) => Ok(Output::Report(Some(report.clone()), options.report_to_state)),
        (None, None) if options.report_to_state => Ok(Output::Report(None, true)),
        (None, None) => Err(Error::new("qualify_receipts_required")),
    }
}

/// The profile to qualify: the one named, or the one profile of the `investigate` role.
fn choose(config: &Config, name: Option<&str>) -> Result<Profile> {
    let profile = match name {
        Some(id) => config.profile(id).ok_or(Error::new("qualify_unknown_profile"))?,
        None => {
            let order = config.fallback.get(&Role::Investigate).map(Vec::as_slice).unwrap_or_default();
            match order {
                [one] => config.profile(one).ok_or(Error::new("qualify_unknown_profile"))?,
                _ => return Err(Error::new("qualify_profile_required")),
            }
        }
    };
    if !profile.roles.contains(&Role::Investigate) {
        return Err(Error::new("qualify_profile_not_investigate"));
    }
    Ok(profile.clone())
}

/// The fixture set, and the first line of its note for people.
fn read_set(path: &std::path::Path) -> Result<(EvalSet, Option<String>)> {
    let meta = std::fs::metadata(path).map_err(|_| Error::new("qualify_fixtures_unreadable"))?;
    if !meta.is_file() || meta.len() > MAX_FIXTURE_BYTES {
        return Err(Error::new("qualify_fixtures_unreadable"));
    }
    let bytes = std::fs::read(path).map_err(|_| Error::new("qualify_fixtures_unreadable"))?;
    let set = spud_ai::verdict_eval::load_set(&bytes)?;
    Ok((set, set_description(&bytes)))
}

/// The hot queue of a live state directory, opened read-write beside the running manager.
fn open_queue(state: &std::path::Path) -> Result<spud_store::Db> {
    crate::agent_decide::check_state_path(state)?;
    spud_store::fs::check_private_dir(state)?;
    let file = state.join("shadow-queue.sqlite");
    if !file.try_exists()? {
        return Err(Error::new("qualify_state_without_queue"));
    }
    let options = spud_store::OpenOptions {
        journal_mode: spud_store::JournalMode::Preserve,
        create: spud_store::Create::Never,
        ..spud_store::OpenOptions::python_shared()
    };
    Ok(spud_store::open_rw(&spud_store::DbPath::new(&file)?, &options)?)
}

/// Read the same console budget as the manager. The site ceiling also applies to a
/// qualification copy of the site, whose cap may be lower than the installed site's.
fn effective_budget(site: &crate::site::SiteConfig, state: &std::path::Path) -> Result<u32> {
    let ceiling = site.review().max_per_hour;
    if site.console_changes().inbox.is_none() {
        return Ok(ceiling);
    }
    let overlay = crate::console_changes::read_overlay(state)?.unwrap_or_else(crate::console_changes::Overlay::empty);
    let (second, _) = crate::console_changes::budgets(site, &overlay);
    Ok(second.unwrap_or(0).min(ceiling))
}

impl Qualifier {
    /// Open a run with the client the reviewer would use for the profile. Refuses, before any
    /// call and before reading the model files, when the site sets no review budget or no
    /// permit file.
    pub fn open(options: &Options, site: &crate::site::SiteConfig, now: f64) -> Result<Self> {
        Self::open_watched(options, site, now, Box::new(|_| {}))
    }

    /// [`Qualifier::open`], telling `watch` whenever the run starts and stops waiting for a busy
    /// store (opening it included).
    pub fn open_watched(options: &Options, site: &crate::site::SiteConfig, now: f64, watch: StoreWatch) -> Result<Self> {
        let section = site.review();
        if section.max_per_hour == 0 {
            return Err(Error::new("review_budget_not_set"));
        }
        if section.permit().is_none() {
            return Err(Error::new("budget_without_permit_file"));
        }
        output(options)?;
        let config = Config::load(&options.models)?;
        let profile = choose(&config, options.profile.as_deref())?;
        let gate = options.ssh_gate.as_deref().map(spud_ai::inference::ssh_process::GateConnection::load).transpose()?;
        let gate_files = gate.as_ref().map(crate::model_permit::GateFiles::of);
        if let Some(files) = &gate_files {
            files.check().map_err(Error::new)?;
        }
        let model = spud_ai::inference::router::OneModel::single_within(&profile, gate, section.call_seconds)?;
        let mut qualifier = Self::with_model_watched(options, site, &profile, Box::new(model), now, watch)?;
        qualifier.gate_files = gate_files;
        Ok(qualifier)
    }

    /// [`Qualifier::open`] with the model given (tests and embedding). The profile is still
    /// checked against the single-call rule under the site's `[review] call_seconds`.
    pub fn with_model(
        options: &Options,
        site: &crate::site::SiteConfig,
        profile: &Profile,
        model: Box<dyn Asker>,
        now: f64,
    ) -> Result<Self> {
        Self::with_model_watched(options, site, profile, model, now, Box::new(|_| {}))
    }

    /// [`Qualifier::with_model`], telling `watch` of every wait for a busy store.
    pub fn with_model_watched(
        options: &Options,
        site: &crate::site::SiteConfig,
        profile: &Profile,
        model: Box<dyn Asker>,
        now: f64,
        watch: StoreWatch,
    ) -> Result<Self> {
        let section = site.review();
        if section.max_per_hour == 0 {
            return Err(Error::new("review_budget_not_set"));
        }
        let permit = section.permit().ok_or(Error::new("budget_without_permit_file"))?;
        let output = output(options)?;
        profile.validate()?;
        if !spud_ai::inference::router::single_call_profile_within(profile, section.call_seconds)? {
            return Err(Error::new("live_model_single_call_budget"));
        }
        if options.spacing_seconds == 0 || options.spacing_seconds > 3600 {
            return Err(Error::new("qualify_spacing"));
        }
        let (set, set_description) = read_set(&options.fixtures)?;
        let set = set.with_instruction(section.instruction_version())?;
        // An evidence version 2 set is asked in verdict version 2 only (refused when the site asks
        // version 1: `evidence_version_needs_verdict_v2`); a version 1 set as before.
        let versions = qualify::versions_for_set(&set, section.contract_version())?;
        if set.evidence_version != section.evidence_version() {
            return Err(Error::new("qualification_without_this_evidence_version"));
        }
        let plan = qualify::plan(&set, &versions);
        let fixture_set = qualify::fixture_set_id(&set, &versions);
        let profile_sha256 = profile.hash()?;
        let run = spud_proto::digest::sha256_hex(format!("{profile_sha256}:{fixture_set}").as_bytes()).as_str().to_owned();
        let mut wait = BusyStore::new(watch);
        // Opened and prepared again whole while the store is busy (the transaction is undone).
        let db = until_free(&mut wait, || {
            let mut db = open_queue(&options.state)?;
            let tx = db.immediate()?;
            review_store::prepare(&tx)?;
            tx.execute_batch(SCHEMA)?;
            if options.restart {
                tx.execute("DELETE FROM manager_qualification_asks WHERE run=?1", [&run])?;
                tx.execute("DELETE FROM manager_qualification_runs WHERE run=?1", [&run])?;
            }
            let versions_text = versions.iter().map(|v| v.number().to_string()).collect::<Vec<_>>().join(",");
            tx.execute(
                "INSERT OR IGNORE INTO manager_qualification_runs(run,profile_sha256,fixture_set,eval_set_sha256,versions,\
                 calls_needed,started_at) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![run, profile_sha256, fixture_set, set.digest, versions_text, plan.len() as i64, now],
            )?;
            tx.execute(
                "DELETE FROM manager_qualification_asks WHERE run IN (SELECT run FROM manager_qualification_runs \
                 WHERE finished_at IS NOT NULL AND finished_at<?1 AND run<>?2)",
                params![now - KEEP_DAYS * 86_400.0, run],
            )?;
            tx.execute(
                "DELETE FROM manager_qualification_runs WHERE finished_at IS NOT NULL AND finished_at<?1 AND run<>?2",
                params![now - KEEP_DAYS * 86_400.0, run],
            )?;
            tx.commit()?;
            Ok(db)
        })?;
        Ok(Self {
            db,
            set,
            versions,
            plan,
            profile: profile.clone(),
            fixture_set,
            run,
            model,
            time_limit_ms: profile.timeout_seconds.saturating_mul(1000),
            call_seconds: section.call_seconds,
            permit,
            site: site.clone(),
            max_per_hour: effective_budget(site, &options.state)?,
            spacing: options.spacing_seconds,
            output,
            state: options.state.clone(),
            set_description,
            unreachable_in_a_row: 0,
            gate_files: None,
            wait,
        })
    }

    /// The fixture set id the receipt names: start the manager with `--fixture-set` this.
    pub fn fixture_set(&self) -> &str {
        &self.fixture_set
    }

    /// Calls a full run needs.
    pub fn calls_needed(&self) -> usize {
        self.plan.len()
    }

    /// The answers kept so far.
    fn answers(&self) -> Result<BTreeMap<Ask, Got>> {
        let mut statement = self
            .db
            .prepare("SELECT position,version,answer FROM manager_qualification_asks WHERE run=?1 AND answer IS NOT NULL")?;
        let rows = statement.query_map([&self.run], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?)))?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (position, version, answer) = row?;
            let ask = Ask {
                position: usize::try_from(position).map_err(|_| Error::new("qualify_store_invalid"))?,
                version: ContractVersion::from_number(version).ok_or(Error::new("qualify_store_invalid"))?,
            };
            let got = Got::parse(&answer).ok_or(Error::new("qualify_store_invalid"))?;
            if !self.plan.contains(&ask) {
                return Err(Error::new("qualify_store_invalid"));
            }
            out.insert(ask, got);
        }
        Ok(out)
    }

    /// The run judged from what is kept.
    pub fn judgement(&self) -> Result<Judgement> {
        Ok(qualify::judge(&self.profile, &self.set, &self.versions, &self.answers()?)?)
    }

    /// Every case judged from what is kept, without stopping at a failure. Never a receipt.
    pub fn report(&self) -> Result<qualify::Report> {
        Ok(qualify::report(&self.profile, &self.set, &self.versions, &self.answers()?)?)
    }

    /// Keep the report of what is answered now in the state directory ([`keep_in_state`]).
    fn keep_report(&self, report: &qualify::Report, run: &'static str, now: f64) -> Result<()> {
        let kept = KeptReport::of(report, &self.set, self.set_description.as_deref(), run, now)?;
        keep_in_state(&self.state, &kept)?;
        Ok(())
    }

    /// This run is in report mode.
    pub fn reporting(&self) -> bool {
        matches!(self.output, Output::Report(..))
    }

    /// The run's progress. In report mode counted over every case (no stop at a failure). A
    /// busy store is waited for.
    pub fn progress(&mut self, now: f64) -> Result<Progress> {
        loop {
            match self.progress_once(now) {
                Err(e) if store_busy(&e) => std::thread::sleep(self.wait.busy()),
                other => {
                    if other.is_ok() {
                        self.wait.through();
                    }
                    return other;
                }
            }
        }
    }

    /// The pause to make before the next step after it said `Waiting("store_busy")`: from
    /// [`STORE_PAUSE_FIRST`], doubling to at most [`STORE_PAUSE_MOST`] for as long as the store
    /// stays busy.
    pub fn store_pause(&self) -> Duration {
        self.wait.now
    }

    fn progress_once(&mut self, now: f64) -> Result<Progress> {
        let (calls_needed, answered, right, must_pass_answered, must_pass_calls) = if self.reporting() {
            let r = self.report()?;
            let must = r.lines.iter().filter(|l| l.must_pass);
            (
                r.totals.asked,
                r.totals.answered,
                r.totals.passed,
                must.clone().filter(|l| l.answered()).count(),
                must.count(),
            )
        } else {
            let j = self.judgement()?;
            (j.calls_needed, j.answered, j.right, j.must_pass_answered, j.must_pass_calls)
        };
        let (calls, _) = {
            let tx = self.db.immediate()?;
            let out = review_store::calls(&tx, now)?;
            tx.commit()?;
            out
        };
        Ok(Progress {
            calls_needed,
            answered,
            right,
            must_pass_answered,
            must_pass_calls,
            calls_last_hour: calls,
            budget_per_hour: self.max_per_hour.min(effective_budget(&self.site, &self.state)?),
        })
    }

    /// Write (on a pass) or withdraw (on a failure) the receipt, and mark the run finished.
    /// Done again on every later step of a finished run, so a receipt file replaced in between
    /// gets the receipt back.
    fn finish(&mut self, judgement: &Judgement, now: f64) -> Result<()> {
        // Only a qualifying run reaches here; a report run never touches a receipt.
        let Output::Receipts(path) = &self.output else { return Err(Error::new("qualify_report_with_receipts")) };
        let path = path.clone();
        let mut receipts = if path.try_exists()? { Qualifications::load(&path)? } else { Qualifications::default() };
        match &judgement.pass {
            Some(pass) => {
                if !receipts.holds(&self.profile, pass.fixture_set())? {
                    receipts.add_pass(pass);
                    receipts.save(&path)?;
                }
            }
            None => {
                if receipts.revoke(&self.profile, &self.fixture_set)? {
                    receipts.save(&path)?;
                }
            }
        }
        // The receipt first: it is what the manager needs. Then the report for the console.
        let report = qualify::report(&self.profile, &self.set, &self.versions, &self.answers()?)?;
        self.keep_report(&report, "qualifying", now)?;
        let result = match (&judgement.state, &judgement.failure) {
            (State::Passed, _) => "passed".to_owned(),
            (_, Some(f)) => format!("failed:{}", f.check),
            _ => "failed".to_owned(),
        };
        self.db.execute(
            "UPDATE manager_qualification_runs SET finished_at=coalesce(finished_at,?2), result=?3 WHERE run=?1",
            params![self.run, now, result],
        )?;
        Ok(())
    }

    /// The next call to make: the first in the plan with no answer, that is not under way.
    fn next(&self, answers: &BTreeMap<Ask, Got>, now: f64) -> Result<Option<Ask>> {
        let mut statement = self.db.prepare(
            "SELECT position,version FROM manager_qualification_asks WHERE run=?1 AND answer IS NULL AND asked_at>?2",
        )?;
        let running: Vec<(i64, i64)> =
            statement.query_map(params![self.run, now - stale_seconds(self.call_seconds)], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<std::result::Result<_, _>>()?;
        Ok(self.plan.iter().copied().find(|ask| {
            !answers.contains_key(ask)
                && !running.iter().any(|(p, v)| usize::try_from(*p).ok() == Some(ask.position) && i64::from(ask.version.number()) == *v)
        }))
    }

    /// One step at `now` (seconds since the epoch): judge what is kept; if the run is not over,
    /// make at most one call when the permit and the budget allow it.
    ///
    /// In report mode the run is over only when every case has an answer: then the report is
    /// written (again on every later step, so a report file removed in between comes back).
    ///
    /// A store busy before the call (up to the transaction that writes the call's row) makes
    /// no call: the step says `Waiting("store_busy")` and the next step starts again from the
    /// top. A store busy while the answer is kept is waited for in place until it is kept.
    pub fn step(&mut self, now: f64) -> Result<Step> {
        match self.step_once(now) {
            Err(e) if store_busy(&e) => {
                self.wait.busy();
                Ok(Step::Waiting("store_busy"))
            }
            Ok(step) => {
                self.wait.through();
                Ok(step)
            }
            Err(e) => Err(e),
        }
    }

    fn step_once(&mut self, now: f64) -> Result<Step> {
        let answers = self.answers()?;
        if let Output::Report(path, to_state) = &self.output {
            if qualify::open_asks(&self.set, &self.versions, &answers).is_empty() {
                let report = qualify::report(&self.profile, &self.set, &self.versions, &answers)?;
                if let Some(path) = path {
                    let bytes = spud_proto::canonical::to_vec(&report.to_value());
                    spud_store::fs::write_private_file_atomic(path, &bytes)?;
                }
                if *to_state {
                    self.keep_report(&report, "report", now)?;
                }
                return Ok(Step::Reported(Box::new(report)));
            }
        } else {
            let judgement = qualify::judge(&self.profile, &self.set, &self.versions, &answers)?;
            if judgement.state != State::Open {
                self.finish(&judgement, now)?;
                return Ok(Step::Done(judgement));
            }
        }
        let Some(ask) = self.next(&answers, now)? else { return Ok(Step::Waiting("call_running")) };
        let (_, standing_back_until, _) = review_store::state(&self.db)?;
        if now < standing_back_until {
            return Ok(Step::Waiting("standing_back"));
        }
        let look = crate::model_permit::check(&self.permit, now);
        if let Some(reason) = look.refused {
            return Ok(Step::Waiting(reason));
        }
        if let Some(Err(code)) = self.gate_files.as_ref().map(crate::model_permit::GateFiles::check) {
            return Ok(Step::Waiting(code));
        }
        let case = self.set.cases.get(ask.position).ok_or(Error::new("qualify_store_invalid"))?;
        let (request, scope) = match case.serving_request(ask.version, &self.profile.guard()) {
            Ok(request) => request,
            Err(error) if error.code() == "evidence_over_budget" => {
                // The manager makes no call for this case. Keep the refusal for the judge,
                // without spending a shared call or starting the spacing clock.
                let got = Got::Refused(error.code().to_owned()).code();
                self.db.execute(
                    "INSERT INTO manager_qualification_asks(run,position,version,asked_at,answered_at,answer,millis) \
                     VALUES(?1,?2,?3,?4,?4,?5,0) ON CONFLICT(run,position,version) DO UPDATE SET \
                     answered_at=excluded.answered_at,answer=excluded.answer,millis=0 WHERE answer IS NULL",
                    params![self.run, ask.position as i64, i64::from(ask.version.number()), now, got],
                )?;
                return Ok(Step::NotAsked { ask, reason: "evidence_over_budget" });
            }
            Err(error) => return Err(error.into()),
        };
        // The call's place in the shared budget, in the transaction that checks it.
        let row = {
            let tx = self.db.immediate()?;
            let (calls, next_at) = review_store::calls(&tx, now)?;
            let cap = self.max_per_hour.min(effective_budget(&self.site, &self.state)?);
            if calls >= cap {
                return Ok(Step::Waiting("budget_used"));
            }
            if now < next_at {
                return Ok(Step::Waiting("spacing"));
            }
            tx.execute(
                "INSERT INTO live_review_calls(at,next_at) VALUES(?1,?2)",
                params![now, now + self.call_seconds as f64 + f64::from(self.spacing)],
            )?;
            let row = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO manager_qualification_asks(run,position,version,asked_at) VALUES(?1,?2,?3,?4) \
                 ON CONFLICT(run,position,version) DO UPDATE SET asked_at=excluded.asked_at",
                params![self.run, ask.position as i64, i64::from(ask.version.number()), now],
            )?;
            review_store::bump(&tx, review_store::day_of(now), "qualification_calls", 1)?;
            tx.commit()?;
            row
        };
        self.wait.through();
        let began = std::time::Instant::now();
        let result = self.model.ask(&request, &scope);
        let millis = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
        let ended = now + millis as f64 / 1000.0;
        let code = result.as_ref().err().map(spud_ai::error::AiError::code);
        let took_all = millis.saturating_add(100) >= self.time_limit_ms;
        let (got, kept, spacing) = match code {
            Some("inference_busy" | "inference_rate_limited") => (Got::from_result(&result), false, self.spacing.max(60)),
            Some("inference_transport_failed") if took_all => (Got::Refused("inference_deadline".into()), true, self.spacing),
            Some("inference_transport_failed" | "inference_unavailable" | "inference_backend_unavailable") => {
                (Got::from_result(&result), false, self.spacing)
            }
            _ => (Got::from_result(&result), true, self.spacing),
        };
        // Kept however long the store stays busy: the answer exists only here until then.
        let (db, run, wait) = (&mut self.db, &self.run, &mut self.wait);
        until_free(wait, || {
            let tx = db.immediate()?;
            tx.execute("UPDATE live_review_calls SET next_at=?1 WHERE rowid=?2", params![ended + f64::from(spacing), row])?;
            if kept {
                tx.execute(
                    "UPDATE manager_qualification_asks SET answered_at=?4, answer=?5, millis=?6 \
                     WHERE run=?1 AND position=?2 AND version=?3",
                    params![run, ask.position as i64, i64::from(ask.version.number()), ended, got.code(), millis as i64],
                )?;
            } else {
                tx.execute(
                    "DELETE FROM manager_qualification_asks WHERE run=?1 AND position=?2 AND version=?3",
                    params![run, ask.position as i64, i64::from(ask.version.number())],
                )?;
            }
            tx.commit()?;
            Ok(())
        })?;
        let unreachable = !kept && matches!(code, Some("inference_transport_failed" | "inference_unavailable" | "inference_backend_unavailable"));
        self.unreachable_in_a_row = if unreachable { self.unreachable_in_a_row.saturating_add(1) } else { 0 };
        if self.unreachable_in_a_row >= UNREACHABLE_BEFORE_STOP {
            return Err(Error::new("qualify_model_unreachable"));
        }
        Ok(Step::Asked { ask, got: got.code(), kept })
    }
}

/// Whether a qualification run in this hot queue covered `version` for this profile and fixture
/// set: `None` when no run of this command is recorded for them (a receipt made elsewhere).
pub(crate) fn recorded_versions(conn: &Connection, profile_sha256: &str, fixture_set: &str) -> Result<Option<Vec<u8>>> {
    let exists: bool = conn.query_row(
        "SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name='manager_qualification_runs'",
        [],
        |r| r.get(0),
    )?;
    if !exists {
        return Ok(None);
    }
    let versions: Option<String> = conn
        .query_row(
            "SELECT versions FROM manager_qualification_runs WHERE profile_sha256=?1 AND fixture_set=?2 AND result='passed'",
            params![profile_sha256, fixture_set],
            |r| r.get(0),
        )
        .optional()?;
    Ok(versions.map(|text| text.split(',').filter_map(|v| v.parse().ok()).collect()))
}

/// A one-line summary of a finished run, codes and numbers only.
pub fn describe(judgement: &Judgement, fixture_set: &str) -> serde_json::Value {
    let failure = judgement.failure.as_ref().map(|f| {
        serde_json::json!({"check": f.check, "case_number": f.case_number, "case_kind": f.kind,
                           "version": f.version, "what": f.wrong})
    });
    serde_json::json!({
        "result": match judgement.state { State::Passed => "passed", State::Failed => "failed", State::Open => "open" },
        "receipt_written": judgement.pass.is_some(),
        "fixture_set": fixture_set,
        "calls_needed": judgement.calls_needed,
        "answered": judgement.answered,
        "right": judgement.right,
        "valid": judgement.valid,
        "citation_refusals": judgement.citation_refusals,
        "held_out_accuracy_points": judgement.held_out_accuracy.iter().map(|(v, a)| serde_json::json!({"version": v, "points": a})).collect::<Vec<_>>(),
        "rules_only_accuracy_points": judgement.rules_only_accuracy,
        "failure": failure,
    })
}

// ------------------------------------------------------------- the report kept in the state

/// Where the newest check report is kept, in the manager's state directory.
pub const STATE_DIR: &str = "qualification";
/// The newest report kept.
pub const LATEST_REPORT: &str = "latest-report.json";
/// The report it replaced.
pub const PREVIOUS_REPORT: &str = "previous-report.json";
/// Largest kept report read back (a set has at most a few hundred calls).
pub const MAX_STATE_REPORT_BYTES: u64 = 4 * 1024 * 1024;

/// A report as it is kept in the state directory: the report's own members
/// (`spudguard.qualification-report.v1`: case numbers, fixed codes, counts, bounds, unsafe
/// answers, the profile's id and digest and the set's id) and, beside them, when it was written,
/// which kind of run wrote it, the set's own one-line description and its evidence version.
/// Never a prompt, case evidence or text from a model.
#[derive(Clone, Debug, PartialEq)]
pub struct KeptReport {
    /// The report, as [`qualify::Report::to_value`] writes it.
    pub report: serde_json::Value,
    /// When it was written (seconds since the epoch).
    pub written_at: f64,
    /// `report` (a report run) or `qualifying` (a qualifying run at its end).
    pub run: &'static str,
    /// The first line of the set's note for people, if it has one.
    pub set_description: Option<String>,
    /// The evidence version the set's cases are shown in.
    pub evidence_version: i64,
}

impl KeptReport {
    fn of(report: &qualify::Report, set: &EvalSet, set_description: Option<&str>, run: &'static str, now: f64) -> Result<Self> {
        let bytes = spud_proto::canonical::to_vec(&report.to_value());
        let report = serde_json::from_slice(&bytes).map_err(|_| Error::new("qualify_report_encoding"))?;
        Ok(KeptReport {
            report,
            written_at: now,
            run,
            set_description: set_description.map(str::to_owned),
            evidence_version: set.evidence_version.number(),
        })
    }

    /// The digest of the report alone (not the time beside it): the same answers judged the same
    /// way give the same digest.
    fn report_sha256(&self) -> String {
        spud_proto::digest::sha256_hex(self.report.to_string().as_bytes()).as_str().to_owned()
    }

    fn to_json(&self) -> Result<serde_json::Value> {
        let serde_json::Value::Object(mut map) = self.report.clone() else { return Err(Error::new("qualify_report_encoding")) };
        map.insert("report_sha256".into(), self.report_sha256().into());
        map.insert("written_at".into(), self.written_at.into());
        map.insert("run".into(), self.run.into());
        map.insert("set_description".into(), self.set_description.clone().into());
        map.insert("evidence_version".into(), self.evidence_version.into());
        Ok(serde_json::Value::Object(map))
    }
}

/// The first line of a fixture file's `note` (lines for people, checked printable by the set's
/// loader), if it has one.
fn set_description(bytes: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    value.get("note")?.as_array()?.first()?.as_str().map(str::to_owned)
}

fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    if !path.try_exists()? {
        spud_store::fs::create_private_file_excl(path)?;
    }
    spud_store::fs::write_private_file_atomic(path, bytes)?;
    Ok(())
}

/// Keep `kept` as the newest report in `state` (`qualification/latest-report.json`), owner-only
/// and replaced atomically; the one it replaces is kept as `previous-report.json`. A report the
/// same as the newest one (the same digest) is left as it is. Returns whether anything was
/// written.
pub fn keep_in_state(state: &std::path::Path, kept: &KeptReport) -> Result<bool> {
    let dir = state.join(STATE_DIR);
    spud_store::fs::ensure_private_dir(&dir)?;
    let latest = dir.join(LATEST_REPORT);
    let digest = kept.report_sha256();
    let before = match spud_store::fs::read_private_file_bounded(&latest, MAX_STATE_REPORT_BYTES, spud_store::fs::ModeRule::OwnerOnly) {
        Ok(bytes) => Some(bytes),
        Err(spud_store::StoreError::Missing) => None,
        // A file that cannot be read is replaced, and not kept as the previous one.
        Err(_) => None,
    };
    if let Some(bytes) = &before {
        let same = serde_json::from_slice::<serde_json::Value>(bytes)
            .ok()
            .is_some_and(|v| v.get("report_sha256").and_then(serde_json::Value::as_str) == Some(digest.as_str()));
        if same {
            return Ok(false);
        }
        write_private(&dir.join(PREVIOUS_REPORT), bytes)?;
    }
    let bytes = serde_json::to_vec_pretty(&kept.to_json()?).map_err(|_| Error::new("qualify_report_encoding"))?;
    write_private(&latest, &bytes)?;
    Ok(true)
}

/// The newest report kept in `state`, read-only and bounded: `None` when there is none. A file
/// that is not owner-only, too large, not JSON or not a report is an error.
pub fn read_kept(state: &std::path::Path) -> Result<Option<KeptReport>> {
    let path = state.join(STATE_DIR).join(LATEST_REPORT);
    let bytes = match spud_store::fs::read_private_file_bounded(&path, MAX_STATE_REPORT_BYTES, spud_store::fs::ModeRule::OwnerOnly) {
        Ok(bytes) => bytes,
        Err(spud_store::StoreError::Missing) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let serde_json::Value::Object(mut map) = serde_json::from_slice(&bytes).map_err(|_| Error::new("qualify_report_invalid"))? else {
        return Err(Error::new("qualify_report_invalid"));
    };
    if map.get("schema").and_then(serde_json::Value::as_str) != Some(qualify::REPORT_SCHEMA) {
        return Err(Error::new("qualify_report_invalid"));
    }
    let written_at = map.get("written_at").and_then(serde_json::Value::as_f64).filter(|t| t.is_finite() && *t >= 0.0);
    let run = match map.get("run").and_then(serde_json::Value::as_str) {
        Some("qualifying") => "qualifying",
        _ => "report",
    };
    let set_description = map.get("set_description").and_then(serde_json::Value::as_str).map(str::to_owned);
    let evidence_version = map.get("evidence_version").and_then(serde_json::Value::as_i64).unwrap_or(0);
    for k in ["report_sha256", "written_at", "run", "set_description", "evidence_version"] {
        map.remove(k);
    }
    Ok(Some(KeptReport {
        report: serde_json::Value::Object(map),
        written_at: written_at.ok_or(Error::new("qualify_report_invalid"))?,
        run,
        set_description,
        evidence_version,
    }))
}
