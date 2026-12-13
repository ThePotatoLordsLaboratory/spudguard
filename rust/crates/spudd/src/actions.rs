//! Acting without the owner, in shadow only: the manager asks the action library
//! (`spud_response::auto`) what it would do about each case from agent records, and records the
//! answer. Nothing here acts.
//!
//! **Shadow only, by construction.** This module calls exactly two parts of the library: the
//! pure decision (`decide::decide`) and the ledger of outcomes (`ledger`). It never builds,
//! signs or sends a standing authorisation, never writes a dispatch, never queues a
//! notification and has no route to an executor, a firewall or a guest. The board handed to the
//! decision has every class in shadow whatever the ledger's stored modes say, so the answer is
//! "would act", "ask the owner" (a wait, resolved by time alone), "no action" or a card. An
//! "act now" (impossible with that board) is counted in `refused_live` and dropped. No class is
//! ever evaluated for going live; the progress shown in health is computed and never applied.
//!
//! **What runs.** With `[feeds.agents] cases` set to `shadow` or `on`, the live loop prepares the
//! ledger file [`ACTIONS_FILE`] (`ledger::prepare_file`), attaches it to the hot queue's
//! connection as `actions` (`ledger::attach`) and ends any request a crash left dispatching
//! (`ledger::recover_after_restart`; none can exist in this build). Then:
//! - every deciding batch writes the login observations of its records ([`Login`]) and decides
//!   the batch's would-be cases (`cases = "shadow"`), in one queue transaction before the batch
//!   commits ([`on_batch`]);
//! - a case from agent records (`cases = "on"`) is decided by the queue's admission hook, in the
//!   transaction that stores it ([`on_admission`]);
//! - when such a case ends with a reviewer's verdict, a would-act recorded for it is checked
//!   against that verdict, and a model that dissents is recorded as a disagreement for the class
//!   ([`on_case_end`]);
//! - upkeep, outside the pressure pause, resolves due waits by time alone and prunes once a day.
//!
//! **Each step runs in a savepoint.** Its failure rolls back only itself, is counted (`errors`,
//! `last_error`) and never stops the case's own change or the batch.
//!
//! **Facts.** See [`Facts`] and LIVE-ARCHITECTURE.md ("Acting without the owner"). A fact the
//! manager cannot supply is passed as not supplied, which the library treats as the answer that
//! stops the action, and it is counted per class under `not_supplied_today`.
//!
//! **After a crash.** Every decision of a case and class is keyed (`<class>:<case id>`, also the
//! library's request id) and marked in the same savepoint as its ledger rows and counts, so a
//! batch decided again after a restart records nothing twice. Login observations are keyed by the
//! stored record. A wait's facts are kept beside it, so a restart resolves it as if nothing
//! happened.
use crate::{Error, Result, runtime::Manager};
use serde::Deserialize;
use spud_proto::{Map, Value, types::Severity, types::Timestamp};
use spud_response::auto::{
    ActionClass, Fact,
    address::{self, SiteAddresses},
    decide::{
        self, AddressFailures, CapCounts, CaseFacts, Confidence, Decision, Evidence, EvidenceItem, Input, ModelRole,
        OwnerAnswer, Proposal, Reason, Says, SourceKind, Verdict,
    },
    ledger::{self, Loc},
    policy::{self, ClassBoard, ClassMode, ModeChange, Policy, SiteSettings},
    wait::WaitState,
};
use spud_store::{
    DbPath,
    rusqlite::{Connection, OptionalExtension, params},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    path::Path,
    sync::{Arc, Mutex},
};

/// The action ledger's own file in the live state directory.
pub const ACTIONS_FILE: &str = "case-actions.sqlite";
/// Login observations kept (failures for an hour, successes in their own table for a day).
pub const MAX_LOGIN_ROWS: i64 = 20_000;
/// Addresses with a successful login kept for a day (the owner's possible sessions).
pub const MAX_SESSION_ROWS: i64 = 4_096;
/// Seconds a failed login is kept: far more than the ten-minute window.
pub const FAILURE_KEEP_SECS: f64 = 3_600.0;
/// Seconds an address with a successful login counts as a possible owner session.
pub const SESSION_KEEP_SECS: f64 = 86_400.0;
/// Days of day counts and of ledger rows outside a class's current shadow period kept.
pub const KEEP_DAYS: i64 = 35;
/// Limit events (`cap_tripped`) written per class per day. Beyond this each limit that stops a
/// would-act is counted by day and limit code only (`cap_events_not_written`), so a long attack
/// cannot grow the events kept for a class's whole period without bound.
pub const MAX_LIMIT_EVENTS_PER_DAY: u64 = 200;
/// Days a "decided" marker is kept (it only has to outlive a batch decided again after a crash).
const MARKER_DAYS: i64 = 2;
/// "Decided" markers kept at most ([`crate::queue_budget`]): far more than one batch decided
/// again after a crash (at most 1,000 cases, one marker a class), so a marker still needed is
/// never the oldest. Past it the oldest go, counted in `manager_queue_evicted`.
pub const MAX_DECIDED_ROWS: i64 = 32_768;
/// Most entries in one site list.
const MAX_LIST: usize = 256;
/// Most record digests kept as the evidence of one decision.
const MAX_EVIDENCE_RECORDS: usize = 64;
/// The rule of an accepted SSH login (`spud-detect` label: "Someone logged in successfully over
/// SSH."): its source address counts as a session someone, perhaps the owner, has open.
pub const ACCEPTED_LOGIN_RULE: u32 = 5715;
/// The category word every failed-login rule carries (`spud_detect::rule_label`).
const FAILURE_GROUP: &str = "login_failure";
/// Schema of one line of `spudd shadow-actions`.
pub const REPORT_SCHEMA: &str = "spudguard.shadow-action.v1";

/// Tables this module keeps in the hot queue (`shadow-queue.sqlite`, copied by backup v1).
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS manager_action_logins(record INTEGER PRIMARY KEY, \
     asset TEXT NOT NULL, address TEXT NOT NULL, account TEXT, observed REAL NOT NULL, digest TEXT NOT NULL, \
     source TEXT NOT NULL);\
     CREATE INDEX IF NOT EXISTS manager_action_logins_key ON manager_action_logins(asset,address,observed);\
     CREATE INDEX IF NOT EXISTS manager_action_logins_observed ON manager_action_logins(observed);\
     CREATE TABLE IF NOT EXISTS manager_action_sessions(address TEXT PRIMARY KEY, last REAL NOT NULL);\
     CREATE TABLE IF NOT EXISTS manager_action_days(day INTEGER NOT NULL, name TEXT NOT NULL, \
     value INTEGER NOT NULL, PRIMARY KEY(day,name));\
     CREATE TABLE IF NOT EXISTS manager_action_decided(key TEXT PRIMARY KEY, day INTEGER NOT NULL);\
     CREATE TABLE IF NOT EXISTS manager_action_evidence(request_id TEXT PRIMARY KEY, day INTEGER NOT NULL, \
     evidence TEXT NOT NULL);\
     CREATE TABLE IF NOT EXISTS manager_action_waits(request_id TEXT PRIMARY KEY, facts TEXT NOT NULL);";

/// The action step's shadow decision about a case, as one code (evidence version 2's
/// `rules_context.actions`), read-only: `<state>_<class>` for the first class (in the library's
/// order) that holds a request for it (`would_act_block_address`, `waiting_restrict_guest`,
/// ...); `none` when the step decided the case and no class would act; `not_decided` when it
/// has not decided it (its ledger is not attached as `actions`, or the case is not one it
/// decides).
pub(crate) fn shadow_code(conn: &Connection, case_id: &str) -> Result<String> {
    let attached: bool =
        conn.query_row("SELECT count(*)>0 FROM pragma_database_list WHERE name=?1", [ledger::ALIAS], |r| r.get(0))?;
    let markers: bool =
        conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name='manager_action_decided'", [], |r| r.get(0))?;
    if !attached || !markers {
        return Ok("not_decided".to_owned());
    }
    let mut decided = false;
    for class in ActionClass::ALL {
        let key = format!("{}:{case_id}", class.code());
        if let Some(request) = ledger::request(conn, Loc::Attached, &key).map_err(lib)? {
            return Ok(format!("{}_{}", request.state.code(), class.code()));
        }
        decided |= conn.query_row("SELECT count(*)>0 FROM manager_action_decided WHERE key=?1", [&key], |r| r.get::<_, bool>(0))?;
    }
    Ok(if decided { "none" } else { "not_decided" }.to_owned())
}

// ------------------------------------------------------------------------------------- site

/// `[actions]` in the site file: what the manager needs to know before any address may count
/// as "outside", and which machines each class may ever name. Every list is optional; a list
/// that is not given is "not supplied", and the library then refuses every address (or every
/// machine). Unknown keys are refused.
///
/// ```toml
/// [actions]
/// own_networks = ["192.0.2.0/24"]   # the site's own ranges; without it no address is outside
/// gateways = ["192.0.2.1"]
/// name_servers = []
/// time_sources = []
/// notification_route = []
/// management = []                   # networks
/// approved_machines = []            # each named device's own `address` is added
/// owner_addresses = []              # addresses with a successful SSH login in the last day are added
/// off = []                          # classes switched off
/// [actions.eligible]
/// block_address = ["002"]           # agent ids from [feeds.agents.devices]
/// ```
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionsSection {
    #[serde(default)]
    pub own_networks: Option<Vec<String>>,
    #[serde(default)]
    pub gateways: Option<Vec<String>>,
    #[serde(default)]
    pub name_servers: Option<Vec<String>>,
    #[serde(default)]
    pub time_sources: Option<Vec<String>>,
    #[serde(default)]
    pub notification_route: Option<Vec<String>>,
    #[serde(default)]
    pub management: Option<Vec<String>>,
    #[serde(default)]
    pub approved_machines: Option<Vec<String>>,
    #[serde(default)]
    pub owner_addresses: Option<Vec<String>>,
    #[serde(default)]
    pub off: Vec<String>,
    #[serde(default)]
    pub eligible: EligibleSection,
    /// `[actions.block_drill]`: the Stage A3 pipeline drill's paths ([`crate::block_drill`]).
    /// Absent by default; absent, the drill path does not exist.
    #[serde(default)]
    pub block_drill: Option<crate::block_drill::BlockDrillSection>,
}

/// `[actions.eligible]`: per class, the agent ids it may ever name. A class without a list has
/// "eligible: not supplied" for every machine.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EligibleSection {
    #[serde(default)]
    pub block_address: Option<Vec<String>>,
    #[serde(default)]
    pub restrict_guest: Option<Vec<String>>,
    #[serde(default)]
    pub isolate_guest: Option<Vec<String>>,
    #[serde(default)]
    pub collect_evidence: Option<Vec<String>>,
    #[serde(default)]
    pub exact_undo_fix: Option<Vec<String>>,
}

/// The validated `[actions]` section. `Default` supplies nothing: no address is outside and no
/// machine is eligible.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActionSite {
    /// Every list as given (owner sessions: only the static list).
    addresses: SiteAddresses,
    /// Per class (in `ActionClass::ALL` order), the agent ids it may name.
    eligible: [Option<BTreeSet<String>>; 5],
    off: Vec<String>,
    /// `[actions.block_drill]`, when given (never part of any decision).
    drill: Option<crate::block_drill::DrillPaths>,
}

fn ip_list(name: &str, list: &Option<Vec<String>>) -> std::result::Result<Option<Vec<Ipv4Addr>>, String> {
    let Some(list) = list else { return Ok(None) };
    if list.len() > MAX_LIST {
        return Err(format!("actions.{name}: too_many"));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(list.len());
    for text in list {
        let addr = address::parse_strict(text).ok_or(format!("actions.{name}: invalid_address"))?;
        if !seen.insert(addr) {
            return Err(format!("actions.{name}: repeated"));
        }
        out.push(addr);
    }
    Ok(Some(out))
}

/// A network written exactly as it prints: `a.b.c.d/p`, `a.b.c.d` being the network's first
/// address. Checked here; the library's own network type is then parsed from the same text.
fn canonical_net(text: &str) -> bool {
    let Some((addr, prefix)) = text.split_once('/') else { return false };
    let Some(addr) = address::parse_strict(addr) else { return false };
    if prefix.is_empty() || prefix.len() > 2 || (prefix.len() == 2 && prefix.starts_with('0')) {
        return false;
    }
    let Ok(prefix) = prefix.parse::<u32>() else { return false };
    if prefix > 32 {
        return false;
    }
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    u32::from(addr) & mask == u32::from(addr)
}

impl ActionsSection {
    /// Check the section strictly against the site's named devices (agent id to device).
    pub(crate) fn validate(&self, agents: &BTreeSet<String>, device_addresses: &[Ipv4Addr]) -> std::result::Result<ActionSite, String> {
        let mut a = SiteAddresses {
            gateways: ip_list("gateways", &self.gateways)?,
            name_servers: ip_list("name_servers", &self.name_servers)?,
            time_sources: ip_list("time_sources", &self.time_sources)?,
            notification_route: ip_list("notification_route", &self.notification_route)?,
            management: None,
            approved_machines: ip_list("approved_machines", &self.approved_machines)?,
            site_networks: None,
            owner_sessions: ip_list("owner_addresses", &self.owner_addresses)?,
        };
        for (name, list) in [("management", &self.management), ("own_networks", &self.own_networks)] {
            let Some(list) = list else { continue };
            if list.len() > MAX_LIST {
                return Err(format!("actions.{name}: too_many"));
            }
            let mut seen = BTreeSet::new();
            let mut nets = Vec::with_capacity(list.len());
            for text in list {
                if !canonical_net(text) {
                    return Err(format!("actions.{name}: invalid_network"));
                }
                if !seen.insert(text.as_str()) {
                    return Err(format!("actions.{name}: repeated"));
                }
                nets.push(text.parse().map_err(|_| format!("actions.{name}: invalid_network"))?);
            }
            if name == "management" {
                a.management = Some(nets);
            } else {
                a.site_networks = Some(nets);
            }
        }
        // Every named machine's own address is an approved machine's address.
        if let Some(list) = a.approved_machines.as_mut() {
            for addr in device_addresses {
                if !list.contains(addr) {
                    list.push(*addr);
                }
            }
        }
        let mut seen = BTreeSet::new();
        for name in &self.off {
            let class = ActionClass::parse(name).map_err(|_| "actions.off: unknown_class".to_owned())?;
            if !seen.insert(class) {
                return Err("actions.off: repeated".to_owned());
            }
        }
        let e = &self.eligible;
        let lists = [&e.block_address, &e.restrict_guest, &e.isolate_guest, &e.collect_evidence, &e.exact_undo_fix];
        let mut eligible: [Option<BTreeSet<String>>; 5] = Default::default();
        for ((class, list), slot) in ActionClass::ALL.iter().zip(lists).zip(eligible.iter_mut()) {
            let Some(list) = list else { continue };
            let mut ids = BTreeSet::new();
            for id in list {
                if !agents.contains(id) {
                    return Err(format!("actions.eligible.{}: not_a_named_device", class.code()));
                }
                if !ids.insert(id.clone()) {
                    return Err(format!("actions.eligible.{}: repeated", class.code()));
                }
            }
            *slot = Some(ids);
        }
        let drill = self.block_drill.as_ref().map(crate::block_drill::BlockDrillSection::validate).transpose()?;
        Ok(ActionSite { addresses: a, eligible, off: self.off.clone(), drill })
    }
}

impl ActionSite {
    /// The site's own networks (`own_networks`) as (network address, prefix length), when given.
    pub(crate) fn own_networks(&self) -> Option<Vec<(Ipv4Addr, u8)>> {
        self.addresses.site_networks.as_ref().map(|nets| nets.iter().map(|n| (n.network(), n.prefix_len())).collect())
    }
    /// The agent ids a class may name, when the site gives a list for it.
    pub(crate) fn eligible_ids(&self, class: ActionClass) -> Option<&BTreeSet<String>> {
        ActionClass::ALL.iter().position(|c| *c == class).and_then(|i| self.eligible.get(i)).and_then(Option::as_ref)
    }
    fn eligible(&self, class: ActionClass, asset: &str) -> Fact {
        match ActionClass::ALL.iter().position(|c| *c == class).and_then(|i| self.eligible.get(i)) {
            Some(Some(ids)) => Fact::from_bool(ids.contains(asset)),
            _ => Fact::NotSupplied,
        }
    }
    /// The addresses of `[actions]` the quarantine engine never quarantines (Wave 35H): the
    /// gateways, in order, and then every name server, owner address, time source and address on
    /// the notification route. Lists the site does not give are empty.
    pub(crate) fn protected_addresses(&self) -> (Vec<Ipv4Addr>, Vec<Ipv4Addr>) {
        let a = &self.addresses;
        let gateways = a.gateways.clone().unwrap_or_default();
        let others = [&a.name_servers, &a.owner_sessions, &a.time_sources, &a.notification_route]
            .into_iter()
            .flatten()
            .flatten()
            .copied()
            .collect();
        (gateways, others)
    }
    /// Whether `[actions] off` names the class with this code.
    pub(crate) fn is_off_code(&self, code: &str) -> bool {
        self.off.iter().any(|c| c == code)
    }
    /// How many machines `[actions.eligible]` lists for the class with this code, when it gives a list.
    pub(crate) fn eligible_count(&self, code: &str) -> Option<usize> {
        ActionClass::ALL.iter().position(|c| c.code() == code).and_then(|i| self.eligible.get(i)).and_then(Option::as_ref).map(BTreeSet::len)
    }
    /// How many entries the site gives in one of the address lists of `[actions]`, by its key.
    pub(crate) fn list_count(&self, key: &str) -> Option<usize> {
        let a = &self.addresses;
        match key {
            "own_networks" => a.site_networks.as_ref().map(Vec::len),
            "gateways" => a.gateways.as_ref().map(Vec::len),
            "name_servers" => a.name_servers.as_ref().map(Vec::len),
            "time_sources" => a.time_sources.as_ref().map(Vec::len),
            "notification_route" => a.notification_route.as_ref().map(Vec::len),
            "management" => a.management.as_ref().map(Vec::len),
            "approved_machines" => a.approved_machines.as_ref().map(Vec::len),
            "owner_addresses" => a.owner_sessions.as_ref().map(Vec::len),
            _ => None,
        }
    }
    /// Which of the library's address lists the site supplies, by name.
    fn supplied(&self) -> [(&'static str, bool); 8] {
        let a = &self.addresses;
        [
            ("gateways", a.gateways.is_some()),
            ("name_servers", a.name_servers.is_some()),
            ("time_sources", a.time_sources.is_some()),
            ("notification_route", a.notification_route.is_some()),
            ("management", a.management.is_some()),
            ("approved_machines", a.approved_machines.is_some()),
            ("own_networks", a.site_networks.is_some()),
            ("owner_addresses", a.owner_sessions.is_some()),
        ]
    }
}

// ------------------------------------------------------------------------- login observations

/// A failed or accepted login from an address, taken from one decided agent record: the
/// manager's own record of what that machine's logs said. Written in the queue transaction that
/// runs before the batch's decisions commit, keyed by the stored record, so a batch decided
/// again after a crash writes each once.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Login {
    pub record: i64,
    pub asset: String,
    pub address: String,
    pub account: Option<String>,
    /// A failure (a rule of the `login_failure` category); otherwise an accepted login.
    pub failure: bool,
    /// The record's observation time on the machine, in seconds.
    pub observed: f64,
    /// The stored record's digest (`agent_records.digest`).
    pub digest: String,
    pub source: String,
}

/// The login a decided record shows, if any: a matched rule of the `login_failure` category (a
/// failure), or the accepted-login rule (a success), with a source address in its data. Every
/// decided record counts whatever its outcome (a routine login is still a login), late ones
/// too: they are counted at their own observation time. Only a `journal` or `audit` record
/// counts: the sensor reads those from sources an unprivileged local user cannot write, while
/// a tailed log line's program name is only a claim (any local user can write `sshd` lines).
pub(crate) fn login_of(
    record: i64,
    asset: &str,
    rule: Option<(u32, u8)>,
    value: &Value,
    observed_ms: i64,
    digest: &str,
    source: &str,
) -> Option<Login> {
    if !matches!(source, "journal" | "audit") {
        return None;
    }
    let (id, _) = rule?;
    let failure = spud_detect::rule_label(id).is_some_and(|l| l.groups.contains(&FAILURE_GROUP));
    if !failure && id != ACCEPTED_LOGIN_RULE {
        return None;
    }
    let data = value.get("data")?;
    let address = data.get("srcip").and_then(Value::as_str).filter(|a| (1..=64).contains(&a.len()))?;
    let account = ["dstuser", "srcuser", "user"]
        .into_iter()
        .find_map(|k| data.get(k).and_then(Value::as_str))
        .filter(|a| (1..=256).contains(&a.len()))
        .map(str::to_owned);
    Some(Login {
        record,
        asset: asset.to_owned(),
        address: address.to_owned(),
        account,
        failure,
        observed: observed_ms as f64 / 1000.0,
        digest: digest.to_owned(),
        source: source.to_owned(),
    })
}

// ------------------------------------------------------------------------------ shared state

#[derive(Clone, Debug, Default)]
struct Stats {
    errors: u64,
    last_error: Option<&'static str>,
    skipped_paused: u64,
    refused_live: u64,
}

/// What the action step holds between calls. Shared with the queue's admission hook.
pub(crate) struct Shared {
    policy: Policy,
    site: ActionSite,
    /// Agent ids the site names, and whether it marks each protected.
    machines: BTreeMap<String, bool>,
    trial_sources: Option<spud_response::auto::trial_facts::Sources>,
    /// `[review] use_proposals`: a version 2 verdict's proposal given to the decision. Always
    /// false in this build (the setting is refused as `true`).
    use_proposals: bool,
    paused: bool,
    stats: Stats,
    pruned_day: i64,
    /// For a case waiting for the admission hook (`cases = "on"`), by the digest of its case
    /// record: whether its own record is authenticated ([`source_authenticated`]). Bounded; a
    /// case whose entry is lost (a restart) is taken as not authenticated.
    #[cfg(test)]
    staged: BTreeMap<String, bool>,
    /// Line 3 is on (`[review.action]`, [`crate::live_action`]): a case one of whose classes
    /// would act or waits is offered to it ([`crate::action_store::offer`]), in a savepoint of its
    /// own after the case's decisions. False otherwise: nothing is offered, exactly as before.
    offer_line3: bool,
    /// Offers to line 3 that failed (each rolled back alone; the decisions stood).
    line3_offer_errors: u64,
    /// The Stage A3 pipeline drill ([`crate::block_drill`]), only with `[actions.block_drill]`.
    /// It reads a decision after it is recorded and never changes one.
    drill: Option<crate::block_drill::Drill>,
    /// Would-blocks recorded in the savepoint now running ([`guarded`]); moved to
    /// `drill_staged` when it is released, dropped when it rolls back. Empty without the drill.
    drill_step: Vec<crate::block_drill::StagedBlock>,
    /// Would-blocks of released savepoints whose queue transaction has not committed yet: the
    /// drill runs on them only after that commit ([`flush_drill`]); a rollback drops them
    /// ([`discard_drill`]). Empty without the drill.
    drill_staged: Vec<crate::block_drill::StagedBlock>,
}

/// Cases staged for the admission hook at most; the oldest by digest goes first.
#[cfg(test)]
const MAX_STAGED: usize = 1024;

/// Sources whose records a local account cannot forge: the journal (the manager takes only verified
/// journal records as case candidates), the audit log and file integrity. A line from a tailed
/// file is not: the program name in it is only a claim any local account can write.
pub(crate) const AUTHENTICATED_SOURCES: [&str; 3] = ["journal", "audit", "fim"];

/// Whether a stored record's source is one of [`AUTHENTICATED_SOURCES`].
pub(crate) fn source_authenticated(source: &str) -> bool {
    AUTHENTICATED_SOURCES.contains(&source)
}

/// Keep whether a case's own record is authenticated until the admission hook decides the case.
#[cfg(test)]
fn stage(slot: &Slot, digest: &str, authenticated: bool) {
    if let Ok(mut guard) = slot.lock()
        && let Some(shared) = guard.as_mut()
    {
        if shared.staged.len() >= MAX_STAGED
            && let Some(first) = shared.staged.keys().next().cloned()
        {
            shared.staged.remove(&first);
        }
        shared.staged.insert(digest.to_owned(), authenticated);
    }
}

/// Drop a staged case once its admission is settled.
#[cfg(test)]
fn unstage(slot: &Slot, digest: &str) {
    if let Ok(mut guard) = slot.lock()
        && let Some(shared) = guard.as_mut()
    {
        shared.staged.remove(digest);
    }
}

/// The slot the manager and its admission hook share. Empty unless the live loop opened it.
pub(crate) type Slot = Arc<Mutex<Option<Shared>>>;

fn lock(slot: &Slot) -> Result<std::sync::MutexGuard<'_, Option<Shared>>> {
    slot.lock().map_err(|_| Error::new("actions_lock"))
}

fn lib(e: spud_response::ResponseError) -> Error {
    Error::new(e.code())
}

fn day_of(now: Timestamp) -> i64 {
    ledger::day_of(now.as_secs_floor())
}

/// The board handed to the decision: every class in shadow, whatever the ledger stores.
fn shadow_board() -> ClassBoard {
    let mut board = ClassBoard::start();
    for class in ActionClass::ALL {
        board.set(class, ClassMode::Shadow);
    }
    board
}

/// The policy in force: the library's compiled numbers, with the classes the site switched off.
fn policy_for(site: &ActionSite) -> Result<Policy> {
    Policy::for_site(&SiteSettings { off: site.off.clone(), ..Default::default() }).map_err(|_| Error::new("actions_policy"))
}

/// Open (create or migrate) the action ledger at `path` as this build does when it starts, and
/// nothing else: the upgrade rehearsal's check on a copy ([`crate::rehearse`]).
pub(crate) fn open_ledger_as_this_build(path: &std::path::Path, now: Timestamp) -> Result<()> {
    ledger::prepare_file(&DbPath::new(path)?, now.as_secs_floor()).map_err(lib)?;
    Ok(())
}

/// Prepare and attach the ledger, end anything a crash left dispatching and create this module's
/// tables. Called by the live loop once, after the closing step, when `[feeds.agents] cases` is
/// `shadow` or `on`.
pub(crate) fn open(manager: &mut Manager, site: &crate::site::SiteConfig, now: Timestamp) -> Result<()> {
    let Some(agents) = site.feeds().agents.as_ref() else { return Ok(()) };
    if agents.cases == crate::agent_decide::CasesMode::Off {
        return Ok(());
    }
    let path = DbPath::new(manager.state_dir().join(ACTIONS_FILE))?;
    ledger::prepare_file(&path, now.as_secs_floor()).map_err(lib)?;
    let db = manager.queue.0.db_mut();
    ledger::attach(db, &path).map_err(lib)?;
    let tx = db.immediate()?;
    tx.execute_batch(SCHEMA)?;
    // Nothing in this build ever dispatches; this ends any request a crash could have left so.
    ledger::recover_after_restart(&tx, Loc::Attached, now.as_secs_floor()).map_err(lib)?;
    tx.commit()?;
    let machines = agents.devices.values().map(|d| (d.agent_id.clone(), d.protected)).collect();
    let use_proposals = site.review().use_proposals;
    let site = site.actions().clone();
    let drill = site.drill.clone().map(crate::block_drill::Drill::new);
    let shared = Shared {
        policy: policy_for(&site)?,
        site,
        machines,
        trial_sources: read_trial_sources(),
        use_proposals,
        paused: false,
        stats: Stats::default(),
        pruned_day: i64::MIN,
        #[cfg(test)]
        staged: BTreeMap::new(),
        offer_line3: false,
        line3_offer_errors: 0,
        drill,
        drill_step: Vec::new(),
        drill_staged: Vec::new(),
    };
    *lock(manager.actions_slot())? = Some(shared);
    Ok(())
}

/// Line 3 asks the action step to offer it every case one of whose classes would act or waits.
pub(crate) fn set_line3_offers(slot: &Slot, on: bool) {
    with_shared(slot, |shared| shared.offer_line3 = on);
}

/// Offers to line 3 that failed since the manager started.
pub(crate) fn line3_offer_errors(slot: &Slot) -> u64 {
    slot.lock().ok().and_then(|g| g.as_ref().map(|s| s.line3_offer_errors)).unwrap_or(0)
}

/// The live loop says whether the pressure pause is on before upkeep.
pub(crate) fn set_paused(slot: &Slot, paused: bool) {
    if let Ok(mut guard) = slot.lock()
        && let Some(shared) = guard.as_mut()
    {
        shared.paused = paused;
    }
}

fn with_shared(slot: &Slot, work: impl FnOnce(&mut Shared)) {
    if let Ok(mut guard) = slot.lock()
        && let Some(shared) = guard.as_mut()
    {
        work(shared);
    }
}

fn note_error(shared: &mut Shared, code: &'static str) {
    shared.stats.errors = shared.stats.errors.saturating_add(1);
    shared.stats.last_error = Some(code);
}

/// Run `work` inside a savepoint: an error rolls back only the savepoint and is counted.
///
/// A would-block the drill should see is staged only once the savepoint is released; one whose
/// savepoint rolled back is dropped here. (Not nested: `work` never calls `guarded`.)
fn guarded(conn: &Connection, shared: &mut Shared, work: impl FnOnce(&Connection, &mut Shared) -> Result<()>) {
    shared.drill_step.clear();
    if conn.execute_batch("SAVEPOINT actions_step").is_err() {
        note_error(shared, "actions_savepoint");
        return;
    }
    let released = match work(conn, shared) {
        Ok(()) => {
            if conn.execute_batch("RELEASE actions_step").is_err() {
                let _ = conn.execute_batch("ROLLBACK TO actions_step; RELEASE actions_step");
                note_error(shared, "actions_release");
                false
            } else {
                true
            }
        }
        Err(error) => {
            let _ = conn.execute_batch("ROLLBACK TO actions_step; RELEASE actions_step");
            note_error(shared, error.code());
            false
        }
    };
    if released {
        shared.drill_staged.append(&mut shared.drill_step);
    } else {
        shared.drill_step.clear();
    }
}

/// After the queue transaction that recorded them has committed: the drill handles every
/// would-block staged since, outside any savepoint, transaction or database lock. Nothing to do
/// without `[actions.block_drill]`.
pub(crate) fn flush_drill(slot: &Slot) {
    with_shared(slot, |shared| {
        shared.drill_step.clear();
        let staged = std::mem::take(&mut shared.drill_staged);
        if let Some(drill) = shared.drill.as_mut() {
            for block in &staged {
                drill.on_would_block(&block.as_would());
            }
        }
    });
}

/// The queue transaction rolled back (or its commit failed, or was never reached): what it
/// staged for the drill is dropped unsigned, uncounted and unrecorded.
pub(crate) fn discard_drill(slot: &Slot) {
    with_shared(slot, |shared| {
        shared.drill_step.clear();
        shared.drill_staged.clear();
    });
}

fn bump(conn: &Connection, day: i64, name: &str, by: u64) -> Result<()> {
    if by > 0 {
        conn.execute(
            "INSERT INTO manager_action_days(day,name,value) VALUES(?1,?2,?3) \
             ON CONFLICT(day,name) DO UPDATE SET value=value+excluded.value",
            params![day, name, i64::try_from(by).unwrap_or(i64::MAX)],
        )?;
    }
    Ok(())
}

fn day_value(conn: &Connection, day: i64, name: &str) -> Result<u64> {
    let v: Option<i64> = conn
        .query_row("SELECT value FROM manager_action_days WHERE day=?1 AND name=?2", params![day, name], |r| r.get(0))
        .optional()?;
    Ok(u64::try_from(v.unwrap_or(0)).unwrap_or(0))
}

/// Day counts whose name starts with `prefix`, by the rest of the name.
fn day_counts(conn: &Connection, day: i64, prefix: &str) -> Result<serde_json::Map<String, serde_json::Value>> {
    let mut statement =
        conn.prepare("SELECT name,value FROM manager_action_days WHERE day=?1 AND substr(name,1,?2)=?3 ORDER BY name LIMIT 64")?;
    let rows = statement.query_map(params![day, prefix.len() as i64, prefix], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    let mut out = serde_json::Map::new();
    for row in rows {
        let (name, value) = row?;
        if let Some(rest) = name.strip_prefix(prefix) {
            out.insert(rest.to_owned(), value.into());
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------------ writing observations

fn put_logins(conn: &Connection, logins: &[Login], now: Timestamp) -> Result<()> {
    let today = day_of(now);
    for login in logins {
        if login.failure {
            let rows: i64 = conn.query_row("SELECT count(*) FROM manager_action_logins", [], |r| r.get(0))?;
            if rows >= MAX_LOGIN_ROWS {
                // The oldest go first: counts can only get smaller, which never makes an action.
                let n = conn.execute(
                    "DELETE FROM manager_action_logins WHERE record IN (SELECT record FROM manager_action_logins \
                     ORDER BY observed, record LIMIT ?1)",
                    [rows - MAX_LOGIN_ROWS + 1],
                )?;
                bump(conn, today, "logins_evicted", n as u64)?;
            }
            let n = conn.execute(
                "INSERT OR IGNORE INTO manager_action_logins(record,asset,address,account,observed,digest,source) \
                 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![login.record, login.asset, login.address, login.account, login.observed, login.digest, login.source],
            )?;
            bump(conn, today, "failed_logins", n as u64)?;
        } else {
            let known = conn.execute(
                "UPDATE manager_action_sessions SET last=max(last,?2) WHERE address=?1",
                params![login.address, login.observed],
            )?;
            if known > 0 {
                continue;
            }
            let rows: i64 = conn.query_row("SELECT count(*) FROM manager_action_sessions", [], |r| r.get(0))?;
            if rows >= MAX_SESSION_ROWS {
                // A session that cannot be kept would let its address look blockable: from now
                // until a day later the owner's sessions count as not supplied.
                bump(conn, today, "sessions_overflow", 1)?;
                conn.execute(
                    "INSERT INTO manager_action_days(day,name,value) VALUES(-1,'sessions_overflow_until',?1) \
                     ON CONFLICT(day,name) DO UPDATE SET value=max(value,excluded.value)",
                    [(now.as_f64() + SESSION_KEEP_SECS) as i64],
                )?;
                continue;
            }
            conn.execute(
                "INSERT INTO manager_action_sessions(address,last) VALUES(?1,?2)",
                params![login.address, login.observed],
            )?;
            bump(conn, today, "accepted_logins", 1)?;
        }
    }
    Ok(())
}

/// The site's address lists, with the owner's sessions completed from the accepted logins of the
/// last day. Without `owner_addresses` in the site, or while sessions overflowed, the owner's
/// sessions are not supplied.
pub(crate) fn addresses_now(conn: &Connection, site: &ActionSite, now: Timestamp) -> Result<SiteAddresses> {
    let mut a = site.addresses.clone();
    let overflow: Option<i64> = conn
        .query_row("SELECT value FROM manager_action_days WHERE day=-1 AND name='sessions_overflow_until'", [], |r| r.get(0))
        .optional()?;
    if overflow.is_some_and(|until| until as f64 > now.as_f64()) {
        a.owner_sessions = None;
        return Ok(a);
    }
    if let Some(list) = a.owner_sessions.as_mut() {
        let mut statement = conn.prepare("SELECT address FROM manager_action_sessions WHERE last>=?1 LIMIT ?2")?;
        let rows = statement.query_map(params![now.as_f64() - SESSION_KEEP_SECS, MAX_SESSION_ROWS], |r| r.get::<_, String>(0))?;
        for row in rows {
            // An IPv6 session can never equal an IPv4 address; only IPv4 is blocked.
            if let Some(addr) = address::parse_strict(&row?)
                && !list.contains(&addr)
            {
                list.push(addr);
            }
        }
    }
    Ok(a)
}

/// Failed logins from `address` on `asset` in the ten minutes up to `until` (the case record's
/// own time), from the manager's own observations, with the digests of those records.
/// Failures, distinct accounts, first and last time (whole seconds); none when there were none.
type FailureCounts = Option<(u32, u32, i64, i64)>;
/// Stored record and its digest, oldest first.
type EvidenceRecords = Vec<(i64, String)>;

fn failures(conn: &Connection, asset: &str, address: &str, until: f64) -> Result<(FailureCounts, EvidenceRecords)> {
    let from = until - decide::BLOCK_WINDOW_SECS as f64;
    let (n, accounts, first, last): (i64, i64, Option<f64>, Option<f64>) = conn.query_row(
        "SELECT count(*), count(DISTINCT account), min(observed), max(observed) FROM manager_action_logins \
         WHERE asset=?1 AND address=?2 AND observed>=?3 AND observed<=?4",
        params![asset, address, from, until],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let mut statement = conn.prepare(
        "SELECT record,digest FROM manager_action_logins WHERE asset=?1 AND address=?2 AND observed>=?3 AND observed<=?4 \
         ORDER BY observed, record LIMIT ?5",
    )?;
    let rows = statement.query_map(params![asset, address, from, until, MAX_EVIDENCE_RECORDS as i64], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let records = rows.collect::<std::result::Result<Vec<_>, _>>()?;
    let counts = match (u32::try_from(n), u32::try_from(accounts), first, last) {
        (Ok(n), Ok(accounts), Some(first), Some(last)) if n > 0 => Some((n, accounts, first.floor() as i64, last.floor() as i64)),
        _ => None,
    };
    Ok((counts, records))
}

// ---------------------------------------------------------------------------------- deciding

/// One case as the manager knows it when the case is made.
struct CaseView {
    case_id: String,
    asset: String,
    severity: Option<Severity>,
    /// The case record's observation time on the machine (seconds).
    observed: f64,
    src_ip: Option<String>,
    /// Digest of the case as the queue stores it (`digest_map` of the normalised event).
    digest: String,
}

impl CaseView {
    fn from_event(event: &Map) -> std::result::Result<Self, &'static str> {
        let text = |k: &str| event.get(k).and_then(Value::as_str);
        let case_id = text("event_id").filter(|id| spud_proto::types::text::token(id, decide::MAX_ID_LEN).is_ok());
        let Some(case_id) = case_id else { return Err("case_id_invalid") };
        let asset = event.get("source_metadata").and_then(|m| m.get("agent_id_claim")).and_then(Value::as_str);
        let Some(asset) = asset.filter(|a| spud_proto::types::text::token(a, decide::MAX_ID_LEN).is_ok()) else {
            return Err("machine_invalid");
        };
        let observed = event.get("observed_at").and_then(|v| Timestamp::from_value(v).ok()).map(|t| t.as_f64());
        let Some(observed) = observed.filter(|t| t.is_finite() && *t >= 0.0) else {
            return Err("observed_time_invalid");
        };
        Ok(Self {
            case_id: case_id.to_owned(),
            asset: asset.to_owned(),
            // A severity that detection the owner turned on raised is no ground for an action.
            severity: text("detector_severity")
                .filter(|_| !text("signature").is_some_and(crate::opt_in::is_raised))
                .and_then(Severity::parse),
            observed,
            src_ip: text("src_ip").map(str::to_owned),
            digest: spud_proto::digest::digest_map(event).as_str().to_owned(),
        })
    }
}

fn sha(text: &str) -> spud_proto::Sha256Hex {
    spud_proto::digest::sha256_hex(text.as_bytes())
}

/// Whether a would-block of this address on this machine is still "in force" (its fifteen
/// minutes have not ended). Live, such an address would be blocked and its records would stop;
/// in shadow they go on, and are not decided again until the would-block would have ended.
///
/// `except`: a case whose own would-block does not count (line 3's decision about that case).
fn block_in_force(conn: &Connection, machine: &str, address: Ipv4Addr, now: i64, except: Option<&str>) -> Result<bool> {
    let mut statement = conn.prepare(
        "SELECT body FROM actions.action_outcomes WHERE class='block_address' AND target=?1 AND ends_at>?2 \
         AND (?3 IS NULL OR case_id<>?3) LIMIT 64",
    )?;
    let rows = statement.query_map(params![machine, now, except], |r| r.get::<_, String>(0))?;
    for row in rows {
        let body: serde_json::Value = serde_json::from_str(&row?).map_err(|_| Error::new("actions_body_invalid"))?;
        if body.pointer("/action/address").and_then(serde_json::Value::as_str) == Some(address.to_string().as_str()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The facts of a waiting request, kept beside it so a restart resolves it as before.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct WaitFacts {
    case: CaseFacts,
    proposal: Proposal,
    verdicts: Vec<Verdict>,
}

fn fact_text(f: Fact) -> &'static str {
    match f {
        Fact::Yes => "yes",
        Fact::No => "no",
        Fact::NotSupplied => "not_supplied",
    }
}

fn fact_parse(v: Option<&serde_json::Value>) -> Option<Fact> {
    match v?.as_str()? {
        "yes" => Some(Fact::Yes),
        "no" => Some(Fact::No),
        "not_supplied" => Some(Fact::NotSupplied),
        _ => None,
    }
}

fn says_parse(s: &str) -> Option<Says> {
    [Says::Act, Says::DoNotAct, Says::Unsure].into_iter().find(|x| x.code() == s)
}
fn role_parse(s: &str) -> Option<ModelRole> {
    [ModelRole::Small, ModelRole::Large, ModelRole::Decision].into_iter().find(|x| x.code() == s)
}
fn confidence_parse(s: &str) -> Option<Confidence> {
    [Confidence::Low, Confidence::Medium, Confidence::High].into_iter().find(|x| x.code() == s)
}

impl WaitFacts {
    fn to_text(&self) -> Option<String> {
        let c = &self.case;
        let (class, target, seconds) = match &self.proposal {
            Proposal::RestrictGuest { target, seconds } => (ActionClass::RestrictGuest, target, *seconds),
            Proposal::IsolateGuest { target, seconds } => (ActionClass::IsolateGuest, target, *seconds),
            // Only the two guest classes wait for the owner.
            _ => return None,
        };
        let verdicts: Vec<serde_json::Value> = self
            .verdicts
            .iter()
            .map(|v| {
                serde_json::json!({"model": v.model, "version": v.version, "role": v.role.code(), "says": v.says.code(),
                    "confidence": v.confidence.code(), "proposes": v.proposes.map(ActionClass::code), "seen": v.seen_digest.as_str()})
            })
            .collect();
        Some(
            serde_json::json!({
                "case_id": c.case_id, "severity": c.severity.map(|s| s.as_str()), "machine": c.machine,
                "protected": fact_text(c.protected), "eligible": fact_text(c.eligible), "threat": fact_text(c.threat_ongoing),
                "reopened": fact_text(c.reopened_before), "contained": fact_text(c.contained),
                "active_lease": c.active_lease, "evidence": c.evidence_digest.as_str(),
                "class": class.code(), "target": target, "seconds": seconds, "verdicts": verdicts,
            })
            .to_string(),
        )
    }

    fn from_text(text: &str) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_str(text).ok()?;
        let s = |k: &str| v.get(k).and_then(serde_json::Value::as_str);
        let severity = match v.get("severity")? {
            serde_json::Value::Null => None,
            other => Some(Severity::parse(other.as_str()?)?),
        };
        let active_lease = match v.get("active_lease")? {
            serde_json::Value::Null => None,
            other => Some(other.as_str()?.to_owned()),
        };
        let case = CaseFacts {
            case_id: s("case_id")?.to_owned(),
            severity,
            machine: s("machine")?.to_owned(),
            protected: fact_parse(v.get("protected"))?,
            eligible: fact_parse(v.get("eligible"))?,
            threat_ongoing: fact_parse(v.get("threat"))?,
            reopened_before: fact_parse(v.get("reopened"))?,
            contained: fact_parse(v.get("contained"))?,
            active_lease,
            evidence_digest: spud_proto::Sha256Hex::parse(s("evidence")?).ok()?,
        };
        let target = s("target")?.to_owned();
        let seconds = u32::try_from(v.get("seconds")?.as_u64()?).ok()?;
        let proposal = match ActionClass::parse(s("class")?).ok()? {
            ActionClass::RestrictGuest => Proposal::RestrictGuest { target, seconds },
            ActionClass::IsolateGuest => Proposal::IsolateGuest { target, seconds },
            _ => return None,
        };
        let mut verdicts = Vec::new();
        for item in v.get("verdicts")?.as_array()? {
            let t = |k: &str| item.get(k).and_then(serde_json::Value::as_str);
            let proposes = match item.get("proposes")? {
                serde_json::Value::Null => None,
                other => Some(ActionClass::parse(other.as_str()?).ok()?),
            };
            verdicts.push(Verdict {
                model: t("model")?.to_owned(),
                version: t("version")?.to_owned(),
                role: role_parse(t("role")?)?,
                says: says_parse(t("says")?)?,
                confidence: confidence_parse(t("confidence")?)?,
                proposes,
                seen_digest: spud_proto::Sha256Hex::parse(t("seen")?).ok()?,
            });
        }
        Some(Self { case, proposal, verdicts })
    }
}

/// Count the facts of one decision that the manager could not supply.
fn not_supplied(class: ActionClass, case: &CaseFacts, counts: &CapCounts, evidence: &Evidence, addresses: &SiteAddresses, verdicts: &[Verdict]) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut fact = |name: &'static str, f: Fact| {
        if f == Fact::NotSupplied {
            out.push(name);
        }
    };
    fact("protected", case.protected);
    fact("eligible", case.eligible);
    fact("threat_ongoing", case.threat_ongoing);
    fact("reopened_before", case.reopened_before);
    match class {
        ActionClass::BlockAddress => {
            if evidence.items.iter().any(|i| i.authenticated == Fact::NotSupplied) {
                out.push("authenticated_channel");
            }
            for (name, missing) in [
                ("gateways", addresses.gateways.is_none()),
                ("name_servers", addresses.name_servers.is_none()),
                ("time_sources", addresses.time_sources.is_none()),
                ("notification_route", addresses.notification_route.is_none()),
                ("management", addresses.management.is_none()),
                ("approved_machines", addresses.approved_machines.is_none()),
                ("own_networks", addresses.site_networks.is_none()),
                ("owner_sessions", addresses.owner_sessions.is_none()),
            ] {
                if missing {
                    out.push(name);
                }
            }
        }
        ActionClass::RestrictGuest | ActionClass::IsolateGuest => {
            if case.contained == Fact::NotSupplied {
                out.push("contained");
            }
            if counts.leases.is_none() { out.push("executor_lease_counts"); }
            if case.severity.is_none() && class == ActionClass::IsolateGuest {
                out.push("severity");
            }
            if verdicts.is_empty() {
                out.push("model_verdicts");
            }
        }
        ActionClass::CollectEvidence | ActionClass::ExactUndoFix => {}
    }
    out
}

/// Write what the library decided, through its ledger, in the caller's savepoint, with this
/// module's counts. `wait` is kept for a request that waits; `evidence` for one that would act.
#[allow(clippy::too_many_arguments)]
fn record_decision(
    conn: &Connection,
    shared: &mut Shared,
    class: ActionClass,
    key: &str,
    decision: &Decision,
    wait: Option<&WaitFacts>,
    evidence: &serde_json::Value,
    missing: &[&'static str],
    now: Timestamp,
) -> Result<()> {
    let today = day_of(now);
    let c = class.code();
    match decision {
        Decision::ActNow(_) => {
            // Impossible with an all-shadow board; never begun, never applied.
            shared.stats.refused_live = shared.stats.refused_live.saturating_add(1);
            bump(conn, today, &format!("{c}.refused_live"), 1)?;
            return Ok(());
        }
        // A limit that stops one is written as a `cap_tripped` event with the limit's code: it is
        // counted and shown, and is not trouble. Up to [`MAX_LIMIT_EVENTS_PER_DAY`] a class a day
        // are written; beyond that (a long attack) each is only counted by day and code, so the
        // events kept for the class's period stay bounded.
        Decision::Card(card) if card.trips_class && card.class.is_some() => {
            let written = day_value(conn, today, &format!("{c}.limit_events_written"))?;
            if written >= MAX_LIMIT_EVENTS_PER_DAY {
                let code = card.reasons.iter().find(|r| r.trips_class()).or(card.reasons.first()).map_or("card", |r| r.code());
                bump(conn, today, &format!("{c}.cap_events_not_written"), 1)?;
                bump(conn, today, &format!("{c}.cap_events_not_written.{code}"), 1)?;
            } else {
                ledger::begin(conn, Loc::Attached, key, decision, now.as_secs_floor(), None).map_err(lib)?;
                bump(conn, today, &format!("{c}.limit_events_written"), 1)?;
            }
        }
        _ => {
            ledger::begin(conn, Loc::Attached, key, decision, now.as_secs_floor(), None).map_err(lib)?;
        }
    }
    bump(conn, today, &format!("{c}.decided"), 1)?;
    bump(conn, today, &format!("{c}.outcome.{}", decision.code()), 1)?;
    for name in missing {
        bump(conn, today, &format!("{c}.not_supplied.{name}"), 1)?;
    }
    match decision {
        Decision::Card(card) => {
            for reason in &card.reasons {
                bump(conn, today, &format!("{c}.reason.{}", reason.code()), 1)?;
            }
        }
        Decision::NoAction { reason, .. } => bump(conn, today, &format!("{c}.reason.{}", reason.code()), 1)?,
        Decision::WouldAct(_) | Decision::AskOwner { .. } => {
            conn.execute(
                "INSERT OR IGNORE INTO manager_action_evidence(request_id,day,evidence) VALUES(?1,?2,?3)",
                params![key, today, evidence.to_string()],
            )?;
            if let Decision::AskOwner { .. } = decision {
                let text = wait.and_then(WaitFacts::to_text).ok_or(Error::new("actions_wait_facts"))?;
                conn.execute("INSERT OR REPLACE INTO manager_action_waits(request_id,facts) VALUES(?1,?2)", params![key, text])?;
                bump(conn, today, "waits_opened", 1)?;
            }
        }
        Decision::ActNow(_) => {}
    }
    Ok(())
}

/// Decide every class for one case and record the answers. Inside the caller's transaction;
/// each class in its own savepoint. `authenticated`: the case's own record came from a source a
/// local account cannot forge ([`source_authenticated`]); when false no class can act on it.
///
/// `kept`: the case's record facts and the record that names it, when the caller has them (a
/// would-be case); read for line 3's offer only.
fn decide_case(
    conn: &Connection,
    shared: &mut Shared,
    event: &Map,
    verdicts: &[Verdict],
    authenticated: bool,
    kept: Option<(crate::closing::RecordFacts, Option<i64>)>,
    now: Timestamp,
) {
    let today = day_of(now);
    // Detection the owner turned on is evidence only: no class decides about a case it named.
    if event.get("signature_id").and_then(Value::as_str).is_some_and(crate::opt_in::is_opt_in_code) {
        guarded(conn, shared, |conn, _| bump(conn, today, "not_decided.opt_in_evidence_only", 1));
        return;
    }
    let view = match CaseView::from_event(event) {
        Ok(view) => view,
        Err(reason) => {
            guarded(conn, shared, |conn, _| bump(conn, today, &format!("not_decided.{reason}"), 1));
            return;
        }
    };
    let board = shadow_board();
    for class in ActionClass::ALL {
        guarded(conn, shared, |conn, shared| decide_class(conn, shared, &view, class, verdicts, authenticated, &board, now));
    }
    if shared.offer_line3 {
        offer_to_line3(conn, shared, event, &view, authenticated, kept, now);
    }
}

/// Note for line 3 whether the case's record is authenticated, and offer the case when one of its
/// classes would act or waits, in a savepoint of its own: a failure rolls back only these
/// (counted), never a decision.
fn offer_to_line3(
    conn: &Connection,
    shared: &mut Shared,
    event: &Map,
    view: &CaseView,
    authenticated: bool,
    kept: Option<(crate::closing::RecordFacts, Option<i64>)>,
    now: Timestamp,
) {
    let work = || -> Result<()> {
        crate::action_store::note_case(conn, &view.case_id, authenticated, now.as_f64())?;
        if classes_on_table(conn, &view.case_id)?.is_empty() {
            return Ok(());
        }
        let (facts, named) = match kept {
            Some(kept) => kept,
            None => crate::closing::kept_with_case(conn, &view.case_id)?.unwrap_or((crate::closing::RecordFacts::NOT_SUPPLIED, None)),
        };
        let offer = crate::action_store::Offer {
            event,
            facts,
            named,
            authenticated,
            opened: now.as_f64(),
            trigger: crate::action_store::Trigger::Actions,
        };
        crate::action_store::offer(conn, &offer, now.as_f64())
    };
    if conn.execute_batch("SAVEPOINT actions_line3_offer").is_err() {
        shared.line3_offer_errors = shared.line3_offer_errors.saturating_add(1);
        return;
    }
    if work().is_ok() && conn.execute_batch("RELEASE actions_line3_offer").is_ok() {
        return;
    }
    let _ = conn.execute_batch("ROLLBACK TO actions_line3_offer; RELEASE actions_line3_offer");
    shared.line3_offer_errors = shared.line3_offer_errors.saturating_add(1);
}

/// The classes whose shadow decision about the case is a would-act or a wait (the action step's
/// ledger, read-only), in the library's order. Empty when the ledger is not attached.
pub(crate) fn classes_on_table(conn: &Connection, case_id: &str) -> Result<Vec<ActionClass>> {
    let attached: bool =
        conn.query_row("SELECT count(*)>0 FROM pragma_database_list WHERE name=?1", [ledger::ALIAS], |r| r.get(0))?;
    if !attached {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for class in ActionClass::ALL {
        let key = format!("{}:{case_id}", class.code());
        if let Some(request) = ledger::request(conn, Loc::Attached, &key).map_err(lib)?
            && matches!(request.state, WaitState::WouldAct | WaitState::Waiting)
        {
            out.push(class);
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn decide_class(
    conn: &Connection,
    shared: &mut Shared,
    view: &CaseView,
    class: ActionClass,
    verdicts: &[Verdict],
    authenticated: bool,
    board: &ClassBoard,
    now: Timestamp,
) -> Result<()> {
    let today = day_of(now);
    let now_s = now.as_secs_floor();
    let c = class.code();
    let key = format!("{c}:{}", view.case_id);
    let fresh = conn.execute("INSERT OR IGNORE INTO manager_action_decided(key,day) VALUES(?1,?2)", params![key, today])?;
    if fresh == 0 {
        // Decided before (a batch decided again after a crash): nothing twice.
        return Ok(());
    }
    let last = conn.last_insert_rowid();
    crate::queue_budget::trim_rows(conn, "manager_action_decided", "manager_action_decided", last, MAX_DECIDED_ROWS)?;
    let built = match class_facts(conn, shared, view, class, authenticated, now, None)? {
        Ok(built) => built,
        Err(reason) => return bump(conn, today, &format!("{c}.not_proposed.{reason}"), 1),
    };
    let ClassFacts { proposal, case, evidence, addresses, counts, kept } = built;
    let input = Input {
        now: now_s,
        case: &case,
        proposal: &proposal,
        verdicts,
        evidence: &evidence,
        addresses: &addresses,
        board,
        policy: &shared.policy,
        counts: &counts,
        asked_at: None,
        owner: OwnerAnswer::None,
    };
    let decision = decide::decide(&input);
    let missing = not_supplied(class, &case, &counts, &evidence, &addresses, verdicts);
    let wait = WaitFacts { case: case.clone(), proposal: proposal.clone(), verdicts: verdicts.to_vec() };
    record_decision(conn, shared, class, &key, &decision, Some(&wait), &kept, &missing, now)?;
    // Stage A3 pipeline drill (opt-in): a recorded shadow would-block may become one drill line
    // in its own drill queue ([`crate::block_drill`]). Only staged here; the drill reads it after
    // the queue transaction commits ([`flush_drill`]) and never fails or changes this step.
    if shared.drill.is_some()
        && let Decision::WouldAct(plan) = &decision
        && let Some(would) = crate::block_drill::WouldBlock::of_plan(&view.case_id, plan, &case.evidence_digest, now_s)
    {
        shared.drill_step.push(crate::block_drill::StagedBlock::of(&would));
    }
    Ok(())
}

/// Optional, root-provisioned binding. A manager restart loads a changed inventory.
fn read_trial_sources() -> Option<spud_response::auto::trial_facts::Sources> {
    let path = Path::new("/etc/spudguard/trial-fact-sources.json");
    let raw = spud_response::denylist::read_root_file(path, 65_536).ok()?;
    spud_proto::from_slice(&raw, &spud_proto::strict::Limits::MANIFEST).ok()
}

/// Only a separately authenticated publisher may populate each node's fixed slot.
/// The case, the models and the harness cannot choose a path or supply an observation.
fn guest_trial_facts(shared: &Shared, class: ActionClass, machine: &str, now: i64) -> (Fact, Option<decide::LeaseCounts>) {
    use spud_response::auto::trial_facts::MAX_REPORT_BYTES;
    if !matches!(class, ActionClass::RestrictGuest | ActionClass::IsolateGuest) {
        return (Fact::NotSupplied, None);
    }
    let observation = shared.trial_sources.as_ref().and_then(|sources| {
        sources.for_trial(machine, || {
            let wall = Timestamp::now().map(|t| t.as_secs_floor()).unwrap_or(i64::MIN);
            if (0..=spud_response::auto::trial_facts::MAX_AGE_S).contains(&wall.saturating_sub(now)) { wall } else { i64::MIN }
        }, |node, target| {
            let slot = spud_proto::digest(&(node, target)).map_err(|_| spud_proto::Rejected::new("trial_facts_unknown"))?;
            let path = Path::new("/run/spudguard/executor-trial-facts").join(format!("{slot}.json"));
            spud_response::denylist::read_root_file(&path, MAX_REPORT_BYTES)
        }).ok()
    });
    observation.map_or((Fact::NotSupplied, None), |(contained, leases)| (Fact::from_bool(contained), Some(leases)))
}

/// The facts the library is given for one class and case, before its decision.
struct ClassFacts {
    proposal: Proposal,
    case: CaseFacts,
    evidence: Evidence,
    addresses: SiteAddresses,
    counts: CapCounts,
    /// What is kept as the decision's evidence.
    kept: serde_json::Value,
}

/// The proposal and facts of one class for one case, read-only, as the action step decides it;
/// `Err(code)` when the class proposes nothing for it (`<class>.not_proposed.<code>`).
///
/// `except`: line 3's decision about a case the action step decided already
/// ([`decide_with_lines`]): that case's own would-act is neither a block "in force" nor counted
/// in the limits against itself. `None` for the action step: exactly as before.
#[allow(clippy::too_many_arguments)]
fn class_facts(
    conn: &Connection,
    shared: &Shared,
    view: &CaseView,
    class: ActionClass,
    authenticated: bool,
    now: Timestamp,
    except: Option<&str>,
) -> Result<std::result::Result<ClassFacts, &'static str>> {
    let now_s = now.as_secs_floor();
    let c = class.code();
    let rules = shared.policy.rules(class);
    let machine = view.asset.clone();
    let proposal = match class {
        ActionClass::BlockAddress => match view.src_ip.as_deref().map(address::parse_strict) {
            None => Err("no_source_address"),
            Some(None) => Err("source_address_not_ipv4"),
            Some(Some(address)) => Ok(Proposal::BlockAddress { machine: machine.clone(), address }),
        },
        // The library does not read the case's own record for a guest lease, so a record that is
        // not authenticated is stopped here: a forged line never restricts or isolates its machine.
        ActionClass::RestrictGuest | ActionClass::IsolateGuest if !authenticated => Err("record_not_authenticated"),
        ActionClass::RestrictGuest => Ok(Proposal::RestrictGuest { target: machine.clone(), seconds: rules.max_seconds }),
        ActionClass::IsolateGuest => Ok(Proposal::IsolateGuest { target: machine.clone(), seconds: rules.max_seconds }),
        // A probe runs only under a lease the executor placed; the manager knows of none.
        ActionClass::CollectEvidence => Err("no_active_lease_known"),
        // A fix needs a model to name one; no verdict this manager receives can.
        ActionClass::ExactUndoFix => Err("no_fix_proposed"),
    };
    let proposal = match proposal {
        Ok(p) => p,
        Err(reason) => return Ok(Err(reason)),
    };
    let mapped = shared.machines.contains_key(&machine);
    let addresses = addresses_now(conn, &shared.site, now)?;
    let mut evidence = Evidence::default();
    let mut threat = Fact::NotSupplied;
    let mut kept = serde_json::json!({"case_sha256": view.digest});
    let mut digest_parts = serde_json::json!({"class": c, "case": view.digest});
    if let Proposal::BlockAddress { address, .. } = &proposal {
        if block_in_force(conn, &machine, *address, now_s, except)? {
            return Ok(Err("would_block_in_force"));
        }
        let text = address.to_string();
        let (counts, records) = failures(conn, &machine, &text, view.observed)?;
        if let Some((n, accounts, first, last)) = counts {
            evidence.failures =
                Some(AddressFailures { address: *address, failures: n, distinct_accounts: accounts, first_at: first, last_at: last });
            // The threat is going on while its newest failure is within the freshness window.
            if last <= now_s && now_s - last <= decide::BLOCK_FRESH_SECS {
                threat = Fact::Yes;
            }
            kept = serde_json::json!({"case_sha256": view.digest, "address": text, "failures": n, "accounts": accounts,
                "first_at": first, "last_at": last,
                "records": records.iter().map(|(r, d)| serde_json::json!({"record": r, "sha256": d})).collect::<Vec<_>>()});
        }
        // One item: the case's own record. The library's second route (two record sources on
        // the machine) is never offered, so only the failure count can corroborate a block.
        // Authenticated only for a machine the site names and a record from a source a local
        // account cannot forge; a tailed line is `No`, which the library never counts as the
        // machine's own record, so the block cannot act on it.
        evidence.items.push(EvidenceItem {
            kind: SourceKind::HostRecord,
            machine: Some(machine.clone()),
            authenticated: match (mapped, authenticated) {
                (false, _) => Fact::NotSupplied,
                (true, true) => Fact::Yes,
                (true, false) => Fact::No,
            },
            source: "agent_record".to_owned(),
            names_address: Some(*address),
        });
        digest_parts = serde_json::json!({"class": c, "case": view.digest, "address": text,
            "records": records.iter().map(|(_, d)| d.as_str()).collect::<Vec<_>>()});
    }
    let (contained, leases) = guest_trial_facts(shared, class, &machine, now_s);
    let case = CaseFacts {
        case_id: view.case_id.clone(),
        severity: view.severity,
        machine: machine.clone(),
        protected: shared.machines.get(&machine).map_or(Fact::NotSupplied, |p| Fact::from_bool(*p)),
        eligible: shared.site.eligible(class, &machine),
        threat_ongoing: threat,
        // Decided when the case is made: a case just made has never been reopened.
        reopened_before: Fact::No,
        contained,
        active_lease: None,
        evidence_digest: sha(&digest_parts.to_string()),
    };
    let (mut active, mut target_day, mut lab_day) =
        ledger::class_counts(conn, Loc::Attached, class, &machine, now_s, ledger::Counted::WouldAct).map_err(lib)?;
    if let Some(case_id) = except {
        let (a, t, l) = own_would_act_counts(conn, class, &machine, now_s, case_id)?;
        (active, target_day, lab_day) = (active.saturating_sub(a), target_day.saturating_sub(t), lab_day.saturating_sub(l));
    }
    let counts = CapCounts { active_on_target: Some(active), today_on_target: Some(target_day), today_lab: Some(lab_day), leases };
    Ok(Ok(ClassFacts { proposal, case, evidence, addresses, counts, kept }))
}

/// One case's own would-acts of `class`, counted as `ledger::class_counts` counts them (in force
/// on the machine, on the machine in the last day, across the lab in the last day), so a decision
/// made again about that case does not count its first would-act against itself.
fn own_would_act_counts(conn: &Connection, class: ActionClass, target: &str, now: i64, case_id: &str) -> Result<(u32, u32, u32)> {
    let since = now.saturating_sub(86_400);
    let n = |sql: &str, at: i64| -> Result<u32> {
        let n: i64 = conn.query_row(
            &format!("SELECT count(*) FROM actions.action_outcomes WHERE class=?1 AND outcome='would_act' AND case_id=?2 AND {sql}"),
            params![class.code(), case_id, at, target],
            |r| r.get(0),
        )?;
        Ok(u32::try_from(n).unwrap_or(0))
    };
    Ok((
        n("ends_at > ?3 AND result <> 'undone' AND target=?4", now)?,
        n("decided_at > ?3 AND target=?4", since)?,
        n("decided_at > ?3 AND ?4=?4", since)?,
    ))
}

// ------------------------------------------------------------------- where cases are made/end

/// One deciding batch, before its decisions commit: its login observations, then its would-be
/// cases (`cases = "shadow"`), in one queue transaction. A case to be admitted (`cases = "on"`)
/// is decided by the admission hook instead. Never fails the batch: an error is counted.
pub(crate) fn on_batch(manager: &mut Manager, collector: &str, logins: &[Login], would_be: &[crate::closing::WouldBe], now: Timestamp) {
    let slot = manager.actions_slot().clone();
    // Nothing staged before this batch's transaction can be signed by its commit.
    discard_drill(&slot);
    let open = lock(&slot).map(|g| g.as_ref().map(|s| s.paused));
    match open {
        Ok(Some(false)) => {}
        Ok(Some(true)) => {
            with_shared(&slot, |s| s.stats.skipped_paused = s.stats.skipped_paused.saturating_add(1));
            return;
        }
        _ => return,
    }
    let shadow: Vec<&crate::closing::WouldBe> = would_be.iter().filter(|w| !w.case).collect();
    if logins.is_empty() && shadow.is_empty() {
        return;
    }
    let outcome = (|| -> Result<()> {
        let tx = manager.queue.0.db_mut().immediate()?;
        with_shared(&slot, |shared| guarded(&tx, shared, |conn, _| put_logins(conn, logins, now)));
        for item in shadow {
            use spud_core::recovery::Normalizer;
            let fixture = crate::fixture::PinnedFixture {
                collector: collector.to_owned(),
                sha256: spud_proto::digest::digest_value(&item.record).as_str().to_owned(),
                records: Vec::new(),
                shadow: true,
                input: Some(crate::agent_decide::INPUT_NAME),
            };
            // Exactly the event the queue would store for this record (as the closing step does).
            let Ok(event) = crate::adapters::FixtureNormalizer(&fixture).normalize(&item.record) else { continue };
            with_shared(&slot, |shared| decide_case(&tx, shared, &event, &[], item.authenticated, Some((item.facts, item.named)), now));
        }
        tx.commit()?;
        Ok(())
    })();
    match outcome {
        // Committed: only now may the drill sign this batch's would-blocks.
        Ok(()) => flush_drill(&slot),
        Err(error) => {
            discard_drill(&slot);
            with_shared(&slot, |s| note_error(s, error.code()));
        }
    }
}

/// The queue's admission hook, for a newly stored case from agent records (`cases = "on"`):
/// decided in the transaction that stores it. Never fails the admission: an error is counted.
/// A would-block is only staged; the caller of the admission flushes it to the drill after the
/// transaction commits, or discards it ([`flush_drill`], [`discard_drill`]).
pub(crate) fn on_admission(slot: &Slot, conn: &Connection, event: &Map, authenticated: bool, now: Timestamp) {
    if !crate::agent_decide::is_agent_case(event) {
        return;
    }
    with_shared(slot, |shared| {
        if shared.paused {
            shared.stats.skipped_paused = shared.stats.skipped_paused.saturating_add(1);
            return;
        }
        decide_case(conn, shared, event, &[], authenticated, None, now);
    });
}

/// A reviewer's verdict as the library reads one. What the model saw is the case's own record.
///
/// `proposes` is none unless `use_proposals` (the setting `[review] use_proposals`, which this
/// build refuses as `true`): a version 2 verdict's proposal is recorded only. With it on, the
/// proposed class (`spud_ai::verdict_v2::proposes_stored`, checked again against the
/// disposition and abstention beside it) is given to the decision as `proposes`; `none`, a
/// version 1 verdict and anything unreadable give none.
pub(crate) fn verdict_from_result_read(result: &Map, event: &Map, use_proposals: bool) -> Option<Verdict> {
    let verdict = result.get("verdict")?;
    let abstained = verdict.get("abstain").and_then(Value::as_bool)?;
    let says = match verdict.get("disposition").and_then(Value::as_str)? {
        _ if abstained => Says::Unsure,
        "expected_activity" => Says::DoNotAct,
        "suspicious" => Says::Act,
        "needs_review" | "insufficient_evidence" => Says::Unsure,
        _ => return None,
    };
    let confidence = confidence_parse(verdict.get("confidence").and_then(Value::as_str)?)?;
    let model = result.get("model_adapter").and_then(Value::as_str).filter(|m| !m.is_empty())?;
    let version = result.get("model_version").and_then(Value::as_str).unwrap_or("unspecified");
    let seen = spud_proto::Sha256Hex::parse(spud_proto::digest::digest_map(event).as_str()).ok()?;
    let proposes = match spud_ai::verdict_v2::proposes_stored(verdict) {
        spud_ai::verdict_v2::Proposes::Class(class) if use_proposals => Some(ActionClass::parse(class.code()).ok()?),
        _ => None,
    };
    Some(Verdict {
        model: model.to_owned(),
        version: version.to_owned(),
        role: ModelRole::Large,
        says,
        confidence,
        proposes,
        seen_digest: seen,
    })
}

/// A case from agent records ends with a reviewer's verdict: for every class that would have
/// acted on it, the library's own model check is run again with that verdict, and a model that
/// dissents is recorded once as a disagreement for the class (a second model disagreeing after
/// the fact). In the transaction that ends the case; never fails it.
pub(crate) fn on_case_end(slot: &Slot, conn: &Connection, event: &Map, result: &Map, now: Timestamp) {
    if !crate::agent_decide::is_agent_case(event) {
        return;
    }
    let use_proposals = slot.lock().ok().and_then(|g| g.as_ref().map(|s| s.use_proposals)).unwrap_or(false);
    let Some(verdict) = verdict_from_result_read(result, event, use_proposals) else { return };
    with_shared(slot, |shared| {
        if shared.paused {
            shared.stats.skipped_paused = shared.stats.skipped_paused.saturating_add(1);
            return;
        }
        guarded(conn, shared, |conn, shared| check_after_review(conn, shared, event, &[verdict], now));
    });
}

fn check_after_review(conn: &Connection, shared: &mut Shared, event: &Map, verdicts: &[Verdict], now: Timestamp) -> Result<()> {
    let view = CaseView::from_event(event).map_err(Error::new)?;
    let today = day_of(now);
    let rows: Vec<(String, String)> = {
        let mut statement = conn.prepare(
            "SELECT class, body FROM actions.action_outcomes WHERE case_id=?1 AND outcome='would_act' ORDER BY seq LIMIT 5",
        )?;
        let rows = statement.query_map([&view.case_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    let board = shadow_board();
    for (class, body) in rows {
        let class = ActionClass::parse(&class).map_err(|_| Error::new("actions_row_invalid"))?;
        let body: serde_json::Value = serde_json::from_str(&body).map_err(|_| Error::new("actions_body_invalid"))?;
        let text = |p: &str| body.pointer(p).and_then(serde_json::Value::as_str).unwrap_or_default().to_owned();
        let seconds = body.pointer("/action/seconds").and_then(serde_json::Value::as_u64).and_then(|s| u32::try_from(s).ok()).unwrap_or(0);
        let proposal = match class {
            ActionClass::BlockAddress => match address::parse_strict(&text("/action/address")) {
                Some(address) => Proposal::BlockAddress { machine: text("/action/machine"), address },
                None => continue,
            },
            ActionClass::RestrictGuest => Proposal::RestrictGuest { target: text("/action/target"), seconds },
            ActionClass::IsolateGuest => Proposal::IsolateGuest { target: text("/action/target"), seconds },
            _ => continue,
        };
        // Only the model check matters here: every other fact is left not supplied.
        let case = CaseFacts {
            case_id: view.case_id.clone(),
            severity: view.severity,
            machine: view.asset.clone(),
            protected: Fact::NotSupplied,
            eligible: Fact::NotSupplied,
            threat_ongoing: Fact::NotSupplied,
            reopened_before: Fact::NotSupplied,
            contained: Fact::NotSupplied,
            active_lease: None,
            evidence_digest: sha(&view.digest),
        };
        let input = Input {
            now: now.as_secs_floor(),
            case: &case,
            proposal: &proposal,
            verdicts,
            evidence: &Evidence::default(),
            addresses: &SiteAddresses::default(),
            board: &board,
            policy: &shared.policy,
            counts: &CapCounts::default(),
            asked_at: None,
            owner: OwnerAnswer::None,
        };
        let dissent = match decide::decide(&input) {
            Decision::Card(card) => card.reasons.contains(&Reason::ModelDissent),
            _ => false,
        };
        if !dissent {
            let c = class.code();
            // Kept for one build with its old meaning (every review that did not dissent), so a
            // reader of `review_agreed_today` does not break. Replaced by the two below.
            bump(conn, today, &format!("{c}.review_agreed"), 1)?;
            // "Agreed" is a verdict that supported this very action (the library's stance
            // `agrees`: sure, not the small model, proposing exactly this class). Anything else
            // that did not dissent only did not dispute it, counted apart with its stance.
            let stances: Vec<decide::Stance> = verdicts.iter().map(|v| decide::stance(v, class)).collect();
            if stances.contains(&decide::Stance::Agrees) {
                bump(conn, today, &format!("{c}.review.agreed"), 1)?;
            } else {
                bump(conn, today, &format!("{c}.review.not_disputed"), 1)?;
                let stance = stances.iter().find(|s| **s == decide::Stance::Doubts).or(stances.first());
                bump(conn, today, &format!("{c}.review_stance.{}", stance.map_or("none", |s| s.code())), 1)?;
            }
            continue;
        }
        let detail = format!("model_disagreed_after:{}", view.case_id);
        let seen: i64 = conn.query_row(
            "SELECT count(*) FROM actions.action_class_events WHERE class=?1 AND kind='disagreement' AND detail=?2",
            params![class.code(), detail],
            |r| r.get(0),
        )?;
        if seen == 0 {
            ledger::record_event(conn, Loc::Attached, class, ledger::EventKind::Disagreement, now.as_secs_floor(), &detail)
                .map_err(lib)?;
            bump(conn, today, &format!("{}.review_disagreed", class.code()), 1)?;
        }
    }
    Ok(())
}

// ------------------------------------------------------------------- line 3's agreement rule

/// What the action step says about one class of a case when lines 2 and 3 are given to it
/// ([`decide_with_lines`]).
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum LinesDecision {
    /// The action step cannot decide this case (it is not open, or the case is not one it
    /// decides): its code.
    NotDecided(&'static str),
    /// The class proposes nothing for the case: the action step's own code.
    NotProposed(&'static str),
    /// The library's decision, with every class in shadow.
    Decided(Box<Decision>),
}

/// Line 3's agreement rule (`docs/MODEL-LINES.md`, section 3): decide `class` for the case whose
/// event is `event` exactly as the action step decides it, with `verdicts` (line 2 as
/// [`ModelRole::Large`], line 3 as [`ModelRole::Decision`]) and with `fingerprint`, the evidence
/// document both lines were shown, as the case's evidence digest: so a verdict counts towards
/// agreement only when its model saw that very document ([`decide::decide`]'s model check,
/// unchanged: two agreeing models, one of them the decision model; any dissent stops it).
///
/// **Read-only, and shadow by construction.** The board has every class in shadow, so the answer
/// is "would act", "ask the owner", "no action" or a card, never "act now". Nothing is written:
/// no ledger row, no marker, no count, no wait. The case's own earlier would-act is not counted
/// against itself ([`class_facts`] with `except`). The case is taken as never reopened, as when
/// the action step decided it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_with_lines(
    slot: &Slot,
    conn: &Connection,
    event: &Map,
    class: ActionClass,
    verdicts: &[Verdict],
    fingerprint: &spud_proto::Sha256Hex,
    authenticated: bool,
    now: Timestamp,
) -> Result<LinesDecision> {
    let guard = lock(slot)?;
    let Some(shared) = guard.as_ref() else { return Ok(LinesDecision::NotDecided("actions_not_open")) };
    if !crate::agent_decide::is_agent_case(event) {
        return Ok(LinesDecision::NotDecided("not_an_agent_case"));
    }
    let view = match CaseView::from_event(event) {
        Ok(view) => view,
        Err(reason) => return Ok(LinesDecision::NotDecided(reason)),
    };
    let built = match class_facts(conn, shared, &view, class, authenticated, now, Some(&view.case_id))? {
        Ok(built) => built,
        Err(reason) => return Ok(LinesDecision::NotProposed(reason)),
    };
    let ClassFacts { proposal, mut case, evidence, addresses, counts, kept: _ } = built;
    case.evidence_digest = fingerprint.clone();
    let board = shadow_board();
    let input = Input {
        now: now.as_secs_floor(),
        case: &case,
        proposal: &proposal,
        verdicts,
        evidence: &evidence,
        addresses: &addresses,
        board: &board,
        policy: &shared.policy,
        counts: &counts,
        asked_at: None,
        owner: OwnerAnswer::None,
    };
    Ok(LinesDecision::Decided(Box::new(decide::decide(&input))))
}

/// The proposal the action step builds for `class` about the case whose event is `event`, from
/// the manager's own facts, exactly as [`decide_with_lines`] builds it ([`class_facts`] with the
/// case's own would-act not counted against itself): for the harness door, which only compares
/// a driver's claimed target with it and never takes a driver's target. **Read-only**: nothing is
/// written. `Ok(Err(code))` when the class proposes nothing for the case.
pub(crate) fn proposal_for(
    slot: &Slot,
    conn: &Connection,
    event: &Map,
    class: ActionClass,
    authenticated: bool,
    now: Timestamp,
) -> Result<std::result::Result<Proposal, &'static str>> {
    let guard = lock(slot)?;
    let Some(shared) = guard.as_ref() else { return Ok(Err("actions_not_open")) };
    if !crate::agent_decide::is_agent_case(event) {
        return Ok(Err("not_an_agent_case"));
    }
    let view = match CaseView::from_event(event) {
        Ok(view) => view,
        Err(reason) => return Ok(Err(reason)),
    };
    Ok(class_facts(conn, shared, &view, class, authenticated, now, Some(&view.case_id))?.map(|built| built.proposal))
}

// ----------------------------------------------------------------------------------- upkeep

/// Waits resolved in one upkeep (at most this many can be open anyway).
const WAITS_PER_UPKEEP: usize = spud_response::auto::wait::MAX_OPEN_REQUESTS;

/// In upkeep, outside the pressure pause: resolve every wait whose time is up, by time alone
/// (nobody is asked, so the owner's answer is always "none"), each in its own transaction; then
/// once a day prune. A failure is counted and never fails upkeep.
pub(crate) fn upkeep(manager: &mut Manager, now: Timestamp) {
    let slot = manager.actions_slot().clone();
    let run = lock(&slot).map(|g| g.as_ref().is_some_and(|s| !s.paused)).unwrap_or(false);
    if !run {
        return;
    }
    let due: Vec<spud_response::auto::wait::Request> =
        match ledger::open_requests(manager.queue.0.db().conn(), Loc::Attached) {
            Ok(open) => open
                .into_iter()
                .filter(|r| r.state == WaitState::Waiting && now.as_secs_floor() >= r.wait_until)
                .take(WAITS_PER_UPKEEP)
                .collect(),
            Err(error) => {
                with_shared(&slot, |s| note_error(s, error.code()));
                Vec::new()
            }
        };
    for request in due {
        let outcome = (|| -> Result<()> {
            let tx = manager.queue.0.db_mut().immediate()?;
            let mut guard = lock(&slot)?;
            let shared = guard.as_mut().ok_or(Error::new("actions_not_open"))?;
            resolve_wait(&tx, shared, &request, now)?;
            drop(guard);
            tx.commit()?;
            Ok(())
        })();
        if let Err(error) = outcome {
            with_shared(&slot, |s| note_error(s, error.code()));
        }
    }
    let today = day_of(now);
    let due = lock(&slot).map(|g| g.as_ref().is_some_and(|s| s.pruned_day != today)).unwrap_or(false);
    if due {
        match prune(manager, now) {
            Ok(()) => with_shared(&slot, |s| s.pruned_day = today),
            Err(error) => with_shared(&slot, |s| note_error(s, error.code())),
        }
    }
}

fn resolve_wait(conn: &Connection, shared: &mut Shared, request: &spud_response::auto::wait::Request, now: Timestamp) -> Result<()> {
    let today = day_of(now);
    let stored: Option<String> = conn
        .query_row("SELECT facts FROM manager_action_waits WHERE request_id=?1", [&request.request_id], |r| r.get(0))
        .optional()?;
    let facts = stored.as_deref().and_then(WaitFacts::from_text);
    let decision = match facts {
        Some(mut facts) => {
            // The site may have changed across a restart: these two are read again.
            facts.case.protected = shared.machines.get(&facts.case.machine).map_or(Fact::NotSupplied, |p| Fact::from_bool(*p));
            facts.case.eligible = shared.site.eligible(request.class, &facts.case.machine);
            // Containment and caps both expire. Never reuse the saved case's old clearance.
            let (contained, leases) = guest_trial_facts(shared, request.class, &facts.case.machine, now.as_secs_floor());
            facts.case.contained = contained;
            let (active, target_day, lab_day) = ledger::class_counts(
                conn,
                Loc::Attached,
                request.class,
                &request.target,
                now.as_secs_floor(),
                ledger::Counted::WouldAct,
            )
            .map_err(lib)?;
            let counts =
                CapCounts { active_on_target: Some(active), today_on_target: Some(target_day), today_lab: Some(lab_day), leases };
            let addresses = addresses_now(conn, &shared.site, now)?;
            let board = shadow_board();
            let input = Input {
                now: now.as_secs_floor(),
                case: &facts.case,
                proposal: &facts.proposal,
                verdicts: &facts.verdicts,
                evidence: &Evidence::default(),
                addresses: &addresses,
                board: &board,
                policy: &shared.policy,
                counts: &counts,
                asked_at: Some(request.created_at),
                // Nobody is asked in shadow.
                owner: OwnerAnswer::None,
            };
            decide::decide(&input)
        }
        None => {
            bump(conn, today, "waits_facts_lost", 1)?;
            Decision::Card(decide::Card { class: Some(request.class), reasons: vec![Reason::EvidenceMissing], trips_class: false })
        }
    };
    let decision = match decision {
        Decision::ActNow(_) => {
            // Impossible with an all-shadow board; ended as a card, never applied.
            shared.stats.refused_live = shared.stats.refused_live.saturating_add(1);
            Decision::Card(decide::Card {
                class: Some(request.class),
                reasons: vec![Reason::Never(spud_response::auto::NeverAutomatic::Other)],
                trips_class: false,
            })
        }
        other => other,
    };
    let applied = ledger::advance(conn, Loc::Attached, &request.request_id, &decision, now.as_secs_floor(), None).map_err(lib)?;
    let c = request.class.code();
    match applied {
        ledger::Applied::WouldAct { .. } => {
            bump(conn, today, "waits_resolved.would_act", 1)?;
            bump(conn, today, &format!("{c}.outcome.would_act"), 1)?;
        }
        ledger::Applied::Ended { state } => {
            bump(conn, today, &format!("waits_resolved.{}", state.code()), 1)?;
            if let Decision::Card(card) = &decision {
                for reason in &card.reasons {
                    bump(conn, today, &format!("{c}.reason.{}", reason.code()), 1)?;
                }
            }
        }
        _ => return Ok(()),
    }
    conn.execute("DELETE FROM manager_action_waits WHERE request_id=?1", [&request.request_id])?;
    Ok(())
}

/// Once a day. The ledger's own rows go through the library's [`ledger::prune`]: never a row of
/// a class's current period, of an open request, or a pending or unended action; other rows go
/// after [`KEEP_DAYS`] (the library keeps at least its own minimum). Then this module's tables.
fn prune(manager: &mut Manager, now: Timestamp) -> Result<()> {
    let today = day_of(now);
    let tx = manager.queue.0.db_mut().immediate()?;
    let pruned = ledger::prune(&tx, Loc::Attached, now.as_secs_floor(), KEEP_DAYS).map_err(lib)?;
    let old = today.saturating_sub(pruned.keep_days);
    bump(&tx, today, "pruned.outcomes", pruned.outcomes)?;
    bump(&tx, today, "pruned.events", pruned.events)?;
    bump(&tx, today, "pruned.requests", pruned.requests)?;
    tx.execute(
        "DELETE FROM manager_action_evidence WHERE day<?1 AND request_id NOT IN (SELECT request_id FROM actions.action_outcomes) \
         AND request_id NOT IN (SELECT request_id FROM actions.action_requests WHERE state IN ('waiting','dispatching'))",
        [old],
    )?;
    tx.execute(
        "DELETE FROM manager_action_waits WHERE request_id NOT IN \
         (SELECT request_id FROM actions.action_requests WHERE state='waiting')",
        [],
    )?;
    tx.execute("DELETE FROM manager_action_days WHERE day>=0 AND day<?1", [old])?;
    tx.execute("DELETE FROM manager_action_decided WHERE day<?1", [today.saturating_sub(MARKER_DAYS)])?;
    tx.execute("DELETE FROM manager_action_logins WHERE observed<?1", [now.as_f64() - FAILURE_KEEP_SECS])?;
    tx.execute("DELETE FROM manager_action_sessions WHERE last<?1", [now.as_f64() - SESSION_KEEP_SECS])?;
    tx.commit()?;
    Ok(())
}

// ----------------------------------------------------------------------------------- health

/// The `actions` object of the health record. Small and bounded: five classes, at most 64 names
/// per count map.
pub(crate) fn health(manager: &Manager, now: Timestamp) -> serde_json::Value {
    let slot = manager.actions_slot().clone();
    let (stats, policy, site, drill) = match slot.lock() {
        Ok(guard) => match guard.as_ref() {
            Some(shared) => (
                shared.stats.clone(),
                shared.policy.clone(),
                shared.site.clone(),
                shared.drill.as_ref().map(crate::block_drill::Drill::health),
            ),
            None => return serde_json::json!({"mode": "off"}),
        },
        Err(_) => return serde_json::json!({"mode": "shadow", "health_error": "actions_lock"}),
    };
    let conn = manager.queue.0.db().conn();
    let today = day_of(now);
    let read = || -> Result<serde_json::Value> {
        let named = |name: &str| day_value(conn, today, name);
        let mut classes = serde_json::Map::new();
        for class in ActionClass::ALL {
            let c = class.code();
            // The library's own reading of the class: period, counts, limits per code, trouble,
            // and both promotion routes. Read-only.
            let progress = ledger::progress(conn, Loc::Attached, &policy, class, now.as_secs_floor(), false).map_err(lib)?;
            let evidence = &progress.evidence;
            let days = progress.days_in_mode;
            // Computed for the record only; never applied. Evaluated as shadow whatever the
            // stored mode says (the mode in force is always shadow here), and its own tests are
            // not known here, so "every count met" shows as `shadow_tests_not_passed`.
            let standing = policy::evaluate_mode(&policy, class, ClassMode::Shadow, days, evidence, false);
            let code = match standing {
                ModeChange::Stay(r) | ModeChange::GoLive(r) | ModeChange::BackToShadow(r) | ModeChange::RestartShadow(r) => r,
            };
            let stored = match progress.stored_mode {
                ClassMode::Live => "live",
                ClassMode::Shadow => "shadow",
                ClassMode::Off => "off",
            };
            let would_act_today: i64 = conn.query_row(
                "SELECT count(*) FROM actions.action_outcomes WHERE class=?1 AND day=?2 AND outcome='would_act'",
                params![c, today],
                |r| r.get(0),
            )?;
            let limit_stops: serde_json::Map<String, serde_json::Value> =
                progress.limit_stops.iter().map(|(code, n)| (code.clone(), (*n).into())).collect();
            let route = |r: &ledger::Route| serde_json::json!({"days_left": r.days_left, "count_left": r.count_left, "met": r.met()});
            let agreed = named(&format!("{c}.review.agreed"))?;
            let not_disputed = named(&format!("{c}.review.not_disputed"))?;
            classes.insert(
                c.to_owned(),
                serde_json::json!({
                    "stored_mode": stored,
                    "since_day": progress.since_day,
                    "mode_in_force": if policy.is_off(class) { "off" } else { "shadow" },
                    "decided_today": named(&format!("{c}.decided"))?,
                    "would_act_today": would_act_today,
                    "would_act_since_shadow_began": evidence.would_act,
                    "days_in_shadow": days,
                    "outcomes_today": day_counts(conn, today, &format!("{c}.outcome."))?,
                    "would_not_act_today": day_counts(conn, today, &format!("{c}.reason."))?,
                    "not_proposed_today": day_counts(conn, today, &format!("{c}.not_proposed."))?,
                    "not_supplied_today": day_counts(conn, today, &format!("{c}.not_supplied."))?,
                    "review_disagreed_today": named(&format!("{c}.review_disagreed"))?,
                    // A reviewed would-act, by what the reviewer's verdict meant for it.
                    "review_today": {
                        "agreed": agreed,
                        "not_disputed": not_disputed,
                        "not_disputed_by_stance": day_counts(conn, today, &format!("{c}.review_stance."))?,
                        "disagreed": named(&format!("{c}.review_disagreed"))?,
                    },
                    // Old member, kept for one build with its old value: every review that did
                    // not dissent (agreed plus not_disputed). Read `review_today` instead.
                    "review_agreed_today": named(&format!("{c}.review_agreed"))?,
                    // Limit events past the day's cap: counted here, not written as events.
                    "cap_events_not_written_today": named(&format!("{c}.cap_events_not_written"))?,
                    "progress": {
                        "standing": code,
                        "counts_met": code == "shadow_tests_not_passed",
                        "trouble": progress.trouble,
                        "days_needed": policy.go_live_shadow_days,
                        "would_act_needed": policy.go_live_min_would_act,
                        "drill_days_needed": progress.by_drills.days_needed,
                        "clean_drills": evidence.clean_drills_in_a_row,
                        "clean_drills_needed": policy.go_live_min_clean_drills,
                        "by_outcomes": route(&progress.by_outcomes),
                        "by_drills": route(&progress.by_drills),
                        "disagreements": evidence.disagreements,
                        "models_proposed_other": evidence.models_proposed_other,
                        "caps_tripped": evidence.caps_tripped,
                        "limit_stops": limit_stops,
                        "limit_stops_today": progress.limit_stops_today,
                        "cases_reopened": evidence.cases_reopened,
                        "canary_failures": evidence.canary_failures,
                        "undo_failures": evidence.undo_failures,
                        "outside_conditions": evidence.outside_conditions,
                        "ledger_inconsistencies": evidence.ledger_inconsistencies,
                    },
                }),
            );
        }
        let open: i64 =
            conn.query_row("SELECT count(*) FROM actions.action_requests WHERE state='waiting'", [], |r| r.get(0))?;
        let dispatching: i64 =
            conn.query_row("SELECT count(*) FROM actions.action_requests WHERE state='dispatching'", [], |r| r.get(0))?;
        let acted: i64 = conn.query_row("SELECT count(*) FROM actions.action_outcomes WHERE outcome='acted'", [], |r| r.get(0))?;
        let logins: i64 = conn.query_row("SELECT count(*) FROM manager_action_logins", [], |r| r.get(0))?;
        let sessions: i64 = conn.query_row("SELECT count(*) FROM manager_action_sessions", [], |r| r.get(0))?;
        let supplied: serde_json::Map<String, serde_json::Value> =
            site.supplied().iter().map(|(name, yes)| ((*name).to_owned(), serde_json::Value::Bool(*yes))).collect();
        let ledger_bytes = std::fs::metadata(manager.state_dir().join(ACTIONS_FILE)).ok().map(|m| m.len());
        let mut out = serde_json::json!({
            "mode": "shadow",
            "day": today,
            "classes": classes,
            "not_decided_today": day_counts(conn, today, "not_decided.")?,
            // Rows the library's daily prune removed today (outcomes, events, requests).
            "pruned_today": day_counts(conn, today, "pruned.")?,
            "waits": {
                "open": open,
                "opened_today": named("waits_opened")?,
                "resolved_today": day_counts(conn, today, "waits_resolved.")?,
                "facts_lost_today": named("waits_facts_lost")?,
            },
            "logins": {
                "failures_kept": logins,
                "bound": MAX_LOGIN_ROWS,
                "failures_today": named("failed_logins")?,
                "evicted_today": named("logins_evicted")?,
                "session_addresses": sessions,
                "session_bound": MAX_SESSION_ROWS,
                "accepted_today": named("accepted_logins")?,
                "session_overflows_today": named("sessions_overflow")?,
            },
            "site_lists_supplied": supplied,
            "never_acted": {"acted_rows": acted, "dispatching_requests": dispatching},
            "ledger_bytes": ledger_bytes,
            "go_live_min_would_act": policy.go_live_min_would_act,
            "errors": stats.errors,
            "last_error": stats.last_error,
            "skipped_paused": stats.skipped_paused,
            "refused_live": stats.refused_live,
        });
        // Only with `[actions.block_drill]`: without it the record is exactly as before.
        if let (Some(drill), Some(fields)) = (drill, out.as_object_mut()) {
            fields.insert("block_drill".to_owned(), drill);
        }
        Ok(out)
    };
    read().unwrap_or_else(|error| serde_json::json!({"mode": "shadow", "health_error": error.code()}))
}

/// The daily brief's action section for `day`, read from a connection whose main database is
/// the hot queue with the action ledger attached as `actions` (read-only is enough). Day numbers
/// from the ledger and the day counts; "in all" as of `now`. Changes nothing.
pub(crate) fn brief_section(conn: &Connection, site: &ActionSite, day: i64, now: Timestamp) -> Result<serde_json::Value> {
    let policy = policy_for(site)?;
    let mut classes = serde_json::Map::new();
    for class in ActionClass::ALL {
        let c = class.code();
        let progress = ledger::progress(conn, Loc::Attached, &policy, class, now.as_secs_floor(), false).map_err(lib)?;
        let would_act: i64 = conn.query_row(
            "SELECT count(*) FROM actions.action_outcomes WHERE class=?1 AND day=?2 AND outcome='would_act'",
            params![c, day],
            |r| r.get(0),
        )?;
        let limit_events: i64 = conn.query_row(
            "SELECT count(*) FROM actions.action_class_events WHERE class=?1 AND day=?2 AND kind='cap_tripped'",
            params![c, day],
            |r| r.get(0),
        )?;
        classes.insert(
            c.to_owned(),
            serde_json::json!({
                "mode": if policy.is_off(class) { "off" } else { "shadow" },
                "decided_day": day_value(conn, day, &format!("{c}.decided"))?,
                "would_act_day": would_act,
                "would_act_in_all": progress.evidence.would_act,
                "days_in_shadow": progress.days_in_mode,
                "days_required": policy.go_live_shadow_days,
                "would_act_required": policy.go_live_min_would_act,
                "would_act_needed": progress.by_outcomes.count_left,
                "days_needed": progress.by_outcomes.days_left,
                "trouble": progress.trouble,
                "would_not_act": day_counts(conn, day, &format!("{c}.reason."))?,
                "not_proposed": day_counts(conn, day, &format!("{c}.not_proposed."))?,
                "not_supplied": day_counts(conn, day, &format!("{c}.not_supplied."))?,
                "limit_stops_written": limit_events,
                "limit_stops_counted_only": day_value(conn, day, &format!("{c}.cap_events_not_written"))?,
            }),
        );
    }
    let acted: i64 = conn.query_row("SELECT count(*) FROM actions.action_outcomes WHERE outcome='acted'", [], |r| r.get(0))?;
    let dispatching: i64 =
        conn.query_row("SELECT count(*) FROM actions.action_requests WHERE state='dispatching'", [], |r| r.get(0))?;
    Ok(serde_json::json!({
        "classes": classes,
        "waits_opened": day_value(conn, day, "waits_opened")?,
        "waits_resolved": day_counts(conn, day, "waits_resolved.")?,
        "never_acted": {"acted_rows": acted, "dispatching_requests": dispatching},
    }))
}

// ----------------------------------------------------------------------- backup and reporting

/// The action ledger's schema version in `db` (its main database): the number of this build's
/// migrations recorded, each exactly as this build has it. 1 is a ledger an older build wrote
/// (the manager migrates it at start); a newer or edited schema is refused. The action library
/// only checks for exactly its own schema (`ledger::verify`), so this check lives here.
pub(crate) fn known_version(db: &Connection) -> Result<usize> {
    let mut statement = db
        .prepare("SELECT version, name, sha256 FROM schema_version ORDER BY version")
        .map_err(|_| Error::new("actions_not_prepared"))?;
    let rows: Vec<(i64, String, String)> =
        statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<std::result::Result<_, _>>()?;
    if rows.is_empty() || rows.len() > ledger::MIGRATIONS.len() {
        return Err(Error::new("actions_schema_version"));
    }
    for (row, m) in rows.iter().zip(ledger::MIGRATIONS.iter()) {
        if row.0 != i64::from(m.version) || row.1 != m.name || row.2 != m.sha256() {
            return Err(Error::new("actions_schema_mismatch"));
        }
    }
    Ok(rows.len())
}

/// A copy of the action ledger (backup, `verify-backup`): this build's schema or an earlier one, every
/// outcome row's body matching its digest and readable, every request row readable.
pub(crate) fn verify_copy(db: &Connection) -> Result<()> {
    // An earlier version (a backup taken before a later migration of the library) is accepted: its
    // tables are read the same way here, and the manager migrates it when it starts.
    if known_version(db)? == ledger::MIGRATIONS.len() {
        ledger::verify(db, Loc::Main).map_err(lib)?;
    }
    let mut statement = db.prepare("SELECT body, body_sha256, class FROM action_outcomes ORDER BY seq")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let (body, digest, class): (String, String, String) = (row.get(0)?, row.get(1)?, row.get(2)?);
        if sha(&body).as_str() != digest {
            return Err(Error::new("actions_row_integrity"));
        }
        let parsed: serde_json::Value = serde_json::from_str(&body).map_err(|_| Error::new("actions_row_integrity"))?;
        if parsed.get("class").and_then(serde_json::Value::as_str) != Some(class.as_str()) {
            return Err(Error::new("actions_row_integrity"));
        }
    }
    let ids: Vec<String> = {
        let mut statement = db.prepare("SELECT request_id FROM action_requests ORDER BY request_id")?;
        let rows = statement.query_map([], |r| r.get(0))?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    for id in ids {
        ledger::request(db, Loc::Main, &id).map_err(lib)?;
    }
    ledger::modes(db, Loc::Main).map_err(lib)?;
    Ok(())
}

/// seq, request, case, class, outcome, decided at, target, body, ends at, undo handle.
type OutcomeRow = (i64, String, String, String, String, i64, String, String, i64, Option<String>);

fn open_ro(path: &Path) -> Result<spud_store::Db> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| Error::new("actions_ledger_missing"))?;
    if !meta.is_file() {
        return Err(Error::new("actions_ledger_missing"));
    }
    let options = spud_store::OpenOptions { busy_timeout: std::time::Duration::from_millis(500), ..spud_store::OpenOptions::read_only() };
    Ok(spud_store::open_ro(&DbPath::new(path)?, &options)?)
}

/// Write every shadow outcome decided in `[from, to)` (seconds since the epoch) to `out` as JSON
/// lines (`spudguard.shadow-action.v1`), oldest first: what would have been done to what, for
/// how long, on which evidence, which decider, and the undo that would have been scheduled.
/// Read-only; anything refused is refused before a line is written. Returns the lines written.
pub fn export_shadow_actions(state: &Path, from: i64, to: i64, out: &mut dyn std::io::Write) -> Result<u64> {
    crate::agent_decide::check_state_path(state)?;
    if from < 0 || to <= from || to > 253_402_300_799 {
        return Err(Error::new("actions_export_window"));
    }
    let ledger_db = open_ro(&state.join(ACTIONS_FILE))?;
    // Only outcome rows are read, the same in version 1 and 2.
    known_version(ledger_db.conn())?;
    let queue = open_ro(&state.join("shadow-queue.sqlite"))?;
    let rows: Vec<OutcomeRow> = {
        let mut statement = ledger_db.conn().prepare(
            "SELECT seq,request_id,case_id,class,outcome,decided_at,target,body,ends_at,undo_handle FROM action_outcomes \
             WHERE decided_at>=?1 AND decided_at<?2 ORDER BY seq LIMIT ?3",
        )?;
        let rows = statement.query_map(params![from, to, ledger::MAX_READ_ROWS as i64], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?))
        })?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    let mut lines = Vec::with_capacity(rows.len());
    for (seq, request_id, case_id, class, outcome, decided_at, target, body, ends_at, undo_handle) in rows {
        let body: serde_json::Value = serde_json::from_str(&body).map_err(|_| Error::new("actions_body_invalid"))?;
        let evidence: Option<String> = queue
            .conn()
            .query_row("SELECT evidence FROM manager_action_evidence WHERE request_id=?1", [&request_id], |r| r.get(0))
            .optional()
            .unwrap_or(None);
        let evidence = evidence.and_then(|e| serde_json::from_str::<serde_json::Value>(&e).ok());
        let models = body.pointer("/record/models").cloned().unwrap_or(serde_json::Value::Null);
        let decider = if models.as_array().is_some_and(|m| !m.is_empty()) { "rules_and_models" } else { "manager_rules" };
        let undo = match body.pointer("/action/kind").and_then(serde_json::Value::as_str) {
            Some("block_address") => "kernel_timeout",
            Some("guest_lease") => "lease_ends",
            Some("fix") => "exact_undo",
            _ => "none",
        };
        lines.push(serde_json::json!({
            "schema": REPORT_SCHEMA,
            "seq": seq,
            "request_id": request_id,
            "case_id": case_id,
            "class": class,
            "outcome": outcome,
            "mode": body.get("mode"),
            "decided_at": decided_at,
            "target": target,
            "action": body.get("action"),
            "seconds": body.pointer("/limits/seconds"),
            "undo": {"kind": undo, "at": ends_at, "handle": undo_handle},
            "evidence_sha256": body.pointer("/record/evidence_sha256"),
            "evidence": evidence,
            "decider": {"kind": decider, "grounds": body.pointer("/record/grounds"), "models": models, "owner": body.pointer("/record/owner")},
            "limits": body.get("limits"),
        }));
    }
    let mut written = 0u64;
    for line in lines {
        let mut text = serde_json::to_vec(&line).map_err(|_| Error::new("actions_export_encode"))?;
        text.push(b'\n');
        out.write_all(&text)?;
        written += 1;
    }
    out.flush()?;
    Ok(written)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
    const T0: i64 = 1_800_000_000;
    const OUTSIDE: &str = "203.0.113.5";
    const LISTS: &str = "[actions]\nown_networks=[\"198.51.100.0/24\"]\ngateways=[]\nname_servers=[]\ntime_sources=[]\n\
        notification_route=[]\nmanagement=[]\napproved_machines=[]\nowner_addresses=[]\n[actions.eligible]\n\
        block_address=[\"002\"]\nrestrict_guest=[\"002\"]\n";

    fn at(secs: i64) -> Timestamp {
        Timestamp::from_secs(secs).unwrap()
    }

    fn site_text(actions: &str) -> String {
        format!(
            "{}\n[feeds.agents]\npath=\"/srv/example/export.jsonl\"\nack=\"/srv/example/ack/consumer-ack.json\"\n\
             cases=\"shadow\"\n[feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\naddress=\"192.0.2.10\"\n{actions}",
            crate::site::testing::EXAMPLE_TOML
        )
    }

    fn site(actions: &str) -> crate::site::SiteConfig {
        crate::site::SiteConfig::from_toml_str(&site_text(actions)).unwrap()
    }

    fn manager(state: &Path, actions: &str, now: i64) -> Manager {
        let mut manager = Manager::open_shadow_live(state, spud_detect::Config::default()).unwrap();
        open(&mut manager, &site(actions), at(now)).unwrap();
        manager
    }

    fn state(dir: &tempfile::TempDir) -> std::path::PathBuf {
        let state = dir.path().join("shadow-manager-actions");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        state
    }

    /// A would-be case as normalisation makes it.
    fn event(n: u8, address: &str, observed: i64) -> Map {
        let mut meta = Map::new();
        meta.insert("agent_id_claim".into(), "002".into());
        let mut e = Map::new();
        e.insert("event_id".into(), format!("evt-{}", format!("{n:02x}").repeat(32)).into());
        e.insert("signature_id".into(), "5760".into());
        e.insert("detector_severity".into(), "medium".into());
        e.insert("src_ip".into(), address.into());
        e.insert("observed_at".into(), observed.into());
        e.insert("source_metadata".into(), Value::Object(meta));
        e
    }

    /// Twenty failures from two accounts in 190 seconds, ending at `end`.
    fn twenty(end: i64) -> Vec<Login> {
        (0..20)
            .map(|n| Login {
                record: n + 1,
                asset: "002".into(),
                address: OUTSIDE.into(),
                account: Some(if n % 2 == 0 { "user1" } else { "user2" }.into()),
                failure: true,
                observed: (end - 190 + n * 10) as f64,
                digest: format!("{n:064x}"),
                source: "journal".into(),
            })
            .collect()
    }

    fn with_tx(manager: &mut Manager, work: impl FnOnce(&Connection, &mut Shared)) {
        let slot = manager.actions_slot().clone();
        let tx = manager.queue.0.db_mut().immediate().unwrap();
        {
            let mut guard = slot.lock().unwrap();
            work(&tx, guard.as_mut().unwrap());
        }
        tx.commit().unwrap();
    }

    fn outcomes(manager: &Manager) -> Vec<(String, String)> {
        let conn = manager.queue.0.db().conn();
        let mut s = conn.prepare("SELECT class, outcome FROM actions.action_outcomes ORDER BY seq").unwrap();
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(std::result::Result::unwrap).collect()
    }

    fn model(name: &str, role: ModelRole, says: Says, proposes: Option<ActionClass>, seen: &str) -> Verdict {
        Verdict {
            model: name.into(),
            version: "1".into(),
            role,
            says,
            confidence: Confidence::High,
            proposes,
            seen_digest: spud_proto::Sha256Hex::parse(seen).unwrap(),
        }
    }

    #[test]
    fn the_site_section_is_strict() {
        assert!(crate::site::SiteConfig::from_toml_str(&site_text(LISTS)).is_ok());
        for bad in [
            "[actions]\nown_networks=[\"198.51.100.5/24\"]\n",
            "[actions]\nown_networks=[\"198.51.100.0/024\"]\n",
            "[actions]\nown_networks=[\"198.51.100.0/33\"]\n",
            "[actions]\nown_networks=[\"198.51.100.0\"]\n",
            "[actions]\nown_networks=[\"198.51.100.0/24\",\"198.51.100.0/24\"]\n",
            "[actions]\ngateways=[\"192.0.2.01\"]\n",
            "[actions]\ngateways=[\" 192.0.2.1\"]\n",
            "[actions]\ngateways=[\"2001:db8::1\"]\n",
            "[actions]\nname_servers=[\"192.0.2.53\",\"192.0.2.53\"]\n",
            "[actions]\noff=[\"hold\"]\n",
            "[actions]\noff=[\"block_address\",\"block_address\"]\n",
            "[actions]\nown_ranges=[]\n",
            "[actions.eligible]\nblock_address=[\"003\"]\n",
            "[actions.eligible]\nsever=[\"002\"]\n",
        ] {
            let err = crate::site::SiteConfig::from_toml_str(&site_text(bad)).unwrap_err();
            assert!(matches!(err.code, "site_config_invalid" | "site_config_parse"), "{bad}");
        }
        // Without the section nothing is supplied; with it, the device's own address is an
        // approved machine's address.
        let none = site("");
        assert!(none.actions().supplied().iter().all(|(_, yes)| !yes));
        let full = site(LISTS);
        assert!(full.actions().supplied().iter().all(|(_, yes)| *yes));
        assert_eq!(full.actions().addresses.approved_machines, Some(vec![Ipv4Addr::new(192, 0, 2, 10)]));
        assert_eq!(full.actions().eligible(ActionClass::BlockAddress, "002"), Fact::Yes);
        assert_eq!(full.actions().eligible(ActionClass::IsolateGuest, "002"), Fact::NotSupplied);
    }

    /// Detection the owner turned on is evidence only: no class decides about a case it named,
    /// and a severity it raised is not read.
    #[test]
    fn a_case_from_opt_in_detection_grounds_no_action() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&state(&dir), LISTS, T0);
        let now = T0 + 30;
        with_tx(&mut manager, |conn, shared| {
            put_logins(conn, &twenty(T0), at(now)).unwrap();
            for (n, code) in ["sg-internal-canary-v1", "sg-agentic-credential-chain-v1"].into_iter().enumerate() {
                let mut case = event(n as u8 + 1, OUTSIDE, T0);
                case.insert("signature_id".into(), code.into());
                decide_case(conn, shared, &case, &[], true, None, at(now));
            }
        });
        assert!(outcomes(&manager).is_empty());
        let h = health(&manager, at(now));
        assert_eq!(h["not_decided_today"]["opt_in_evidence_only"], 2, "{h}");
        assert!(h["classes"]["block_address"]["would_not_act_today"].as_object().is_none_or(|m| m.is_empty()), "{h}");
        // The same evidence in the typed rule's own case is decided as it always was.
        with_tx(&mut manager, |conn, shared| decide_case(conn, shared, &event(4, OUTSIDE, T0), &[], true, None, at(now)));
        assert_eq!(outcomes(&manager), vec![("block_address".to_owned(), "would_act".to_owned())]);
        // A typed case raised by such a finding keeps its decision and loses the severity.
        let mut raised = event(5, OUTSIDE, T0);
        raised.insert("detector_severity".into(), "high".into());
        assert_eq!(CaseView::from_event(&raised).unwrap().severity, Some(Severity::High));
        let words = format!("{} sshd: authentication failed.", spud_detect::agentic::AGENTIC_RULES[2].label().description);
        raised.insert("signature".into(), words.into());
        assert_eq!(CaseView::from_event(&raised).unwrap().severity, None);
    }

    #[test]
    fn a_model_that_looked_and_disagrees_stops_the_block_and_without_it_the_block_would_act() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&state(&dir), LISTS, T0);
        let now = T0 + 30;
        let seen = "ab".repeat(32);
        with_tx(&mut manager, |conn, shared| {
            put_logins(conn, &twenty(T0), at(now)).unwrap();
            let large = model("model-a", ModelRole::Large, Says::DoNotAct, None, &seen);
            decide_case(conn, shared, &event(1, OUTSIDE, T0), &[large], true, None, at(now));
        });
        assert!(outcomes(&manager).is_empty());
        let h = health(&manager, at(now));
        assert_eq!(h["classes"]["block_address"]["would_not_act_today"]["a_model_disagreed"], 1, "{h}");
        // The small model calling it routine stops it too; unsure or another class likewise.
        with_tx(&mut manager, |conn, shared| {
            let small = model("model-s", ModelRole::Small, Says::DoNotAct, None, &seen);
            decide_case(conn, shared, &event(2, OUTSIDE, T0), &[small], true, None, at(now));
            let other = model("model-d", ModelRole::Decision, Says::Act, Some(ActionClass::RestrictGuest), &seen);
            decide_case(conn, shared, &event(3, OUTSIDE, T0), &[other], true, None, at(now));
        });
        assert!(outcomes(&manager).is_empty());
        // A sure "harmless" and a "do not act" are disagreements; a model that proposed another
        // response is a doubt: it stops this action now and is counted on its own.
        let not_acting = health(&manager, at(now))["classes"]["block_address"]["would_not_act_today"].clone();
        assert_eq!(not_acting["a_model_disagreed"], 2);
        assert_eq!(not_acting["a_model_proposed_another_response"], 1);
        // No model at all: the evidence threshold alone is enough for this class.
        with_tx(&mut manager, |conn, shared| decide_case(conn, shared, &event(4, OUTSIDE, T0), &[], true, None, at(now)));
        assert_eq!(outcomes(&manager), vec![("block_address".to_owned(), "would_act".to_owned())]);
        // Decided again (a batch after a crash): nothing twice.
        with_tx(&mut manager, |conn, shared| decide_case(conn, shared, &event(4, OUTSIDE, T0), &[], true, None, at(now)));
        assert_eq!(outcomes(&manager).len(), 1);
        assert_eq!(health(&manager, at(now))["errors"], 0);
    }

    #[test]
    fn a_case_whose_own_record_is_not_authenticated_never_acts_for_any_class() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&state(&dir), LISTS, T0);
        let now = T0 + 30;
        let seen = "ab".repeat(32);
        // Every model agrees, the failures are there: from a tailed line nothing would act.
        let agree = |n: &str, role| model(n, role, Says::Act, None, &seen);
        let all = [agree("model-a", ModelRole::Large), agree("model-s", ModelRole::Small), agree("model-d", ModelRole::Decision)];
        with_tx(&mut manager, |conn, shared| {
            put_logins(conn, &twenty(T0), at(now)).unwrap();
            let mut case = event(4, OUTSIDE, T0);
            case.insert("detector_severity".into(), "critical".into());
            decide_case(conn, shared, &case, &all, false, None, at(now));
        });
        assert!(outcomes(&manager).is_empty(), "no would-act for any class");
        let h = health(&manager, at(now));
        assert_eq!(h["classes"]["block_address"]["would_not_act_today"]["evidence_missing"], 1, "{h}");
        for class in ["restrict_guest", "isolate_guest"] {
            assert_eq!(h["classes"][class]["not_proposed_today"]["record_not_authenticated"], 1, "{class}: {h}");
        }
        // The same case from a journal record: as before, the block would act.
        with_tx(&mut manager, |conn, shared| decide_case(conn, shared, &event(5, OUTSIDE, T0), &[], true, None, at(now)));
        assert_eq!(outcomes(&manager), vec![("block_address".to_owned(), "would_act".to_owned())]);
        assert_eq!(health(&manager, at(now))["errors"], 0);
        // Only the journal, the audit log and file integrity are sources a local account cannot forge.
        for (source, yes) in [("journal", true), ("audit", true), ("fim", true), ("tail", false), ("health", false), ("", false)] {
            assert_eq!(source_authenticated(source), yes, "{source}");
        }
    }

    #[test]
    fn a_staged_case_is_authenticated_only_as_staged_and_a_lost_one_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&state(&dir), LISTS, T0);
        let now = T0 + 30;
        let slot = manager.actions_slot().clone();
        with_tx(&mut manager, |conn, _| put_logins(conn, &twenty(T0), at(now)).unwrap());
        let mut tailed = event(6, OUTSIDE, T0);
        tailed.insert(crate::agent_decide::INPUT_MEMBER.into(), crate::agent_decide::INPUT_NAME.into());
        tailed.insert("source_digest".into(), "11".repeat(32).into());
        let mut lost = event(7, OUTSIDE, T0);
        lost.insert(crate::agent_decide::INPUT_MEMBER.into(), crate::agent_decide::INPUT_NAME.into());
        lost.insert("source_digest".into(), "22".repeat(32).into());
        let mut journal = event(8, OUTSIDE, T0);
        journal.insert(crate::agent_decide::INPUT_MEMBER.into(), crate::agent_decide::INPUT_NAME.into());
        journal.insert("source_digest".into(), "33".repeat(32).into());
        stage(&slot, &"11".repeat(32), false);
        stage(&slot, &"33".repeat(32), true);
        let staged_authentication = |event: &Map| {
            let digest = event.get("source_digest").and_then(Value::as_str).unwrap();
            slot.lock().unwrap().as_ref().unwrap().staged.get(digest).copied().unwrap_or(false)
        };
        {
            let tx = manager.queue.0.db_mut().immediate().unwrap();
            on_admission(&slot, &tx, &tailed, staged_authentication(&tailed), at(now));
            on_admission(&slot, &tx, &lost, staged_authentication(&lost), at(now));
            tx.commit().unwrap();
        }
        assert!(outcomes(&manager).is_empty());
        {
            let tx = manager.queue.0.db_mut().immediate().unwrap();
            on_admission(&slot, &tx, &journal, staged_authentication(&journal), at(now));
            tx.commit().unwrap();
        }
        assert_eq!(outcomes(&manager).len(), 1);
        unstage(&slot, &"33".repeat(32));
        assert!(!slot.lock().unwrap().as_ref().unwrap().staged.contains_key(&"33".repeat(32)));
        for n in 0..(MAX_STAGED + 5) {
            stage(&slot, &format!("{n:064x}"), true);
        }
        assert_eq!(slot.lock().unwrap().as_ref().unwrap().staged.len(), MAX_STAGED);
    }

    #[test]
    fn a_reviewer_that_dissents_after_the_fact_is_one_disagreement_for_the_class() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&state(&dir), LISTS, T0);
        let now = T0 + 30;
        let mut case = event(1, OUTSIDE, T0);
        case.insert(crate::agent_decide::INPUT_MEMBER.into(), crate::agent_decide::INPUT_NAME.into());
        with_tx(&mut manager, |conn, shared| {
            put_logins(conn, &twenty(T0), at(now)).unwrap();
            decide_case(conn, shared, &case, &[], true, None, at(now));
        });
        assert_eq!(outcomes(&manager).len(), 1);
        let result = |disposition: &str| -> Map {
            let text = format!(
                r#"{{"model_adapter":"model-a","verdict":{{"abstain":false,"confidence":"high","disposition":"{disposition}"}}}}"#
            );
            let parsed = spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
            parsed.as_object().cloned().unwrap()
        };
        let slot = manager.actions_slot().clone();
        for _ in 0..2 {
            let tx = manager.queue.0.db_mut().immediate().unwrap();
            on_case_end(&slot, &tx, &case, &result("expected_activity"), at(now + 60));
            tx.commit().unwrap();
        }
        let h = health(&manager, at(now + 60));
        let b = &h["classes"]["block_address"];
        assert_eq!(b["progress"]["disagreements"], 1, "recorded once: {h}");
        assert_eq!(b["review_disagreed_today"], 1);
        assert_eq!(b["progress"]["standing"], "shadow_disagreement");
        // A case not from agent records, or a result without a verdict, changes nothing.
        let tx = manager.queue.0.db_mut().immediate().unwrap();
        on_case_end(&slot, &tx, &event(1, OUTSIDE, T0), &result("expected_activity"), at(now + 61));
        on_case_end(&slot, &tx, &case, &Map::new(), at(now + 61));
        tx.commit().unwrap();
        assert_eq!(health(&manager, at(now + 61))["classes"]["block_address"]["progress"]["disagreements"], 1);
    }

    #[test]
    fn every_limit_that_stops_one_is_written_counted_by_code_and_is_no_trouble() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&state(&dir), LISTS, T0);
        let card = |reason: Reason| {
            Decision::Card(decide::Card { class: Some(ActionClass::BlockAddress), reasons: vec![reason], trips_class: true })
        };
        with_tx(&mut manager, |conn, shared| {
            for (n, reason) in [Reason::CapTargetDay, Reason::CapTargetDay, Reason::CapLabDay].into_iter().enumerate() {
                let key = format!("block_address:evt-{n}");
                record_decision(conn, shared, ActionClass::BlockAddress, &key, &card(reason), None, &serde_json::json!({}), &[], at(T0))
                    .unwrap();
            }
        });
        let events: i64 = manager
            .queue
            .0
            .db()
            .conn()
            .query_row("SELECT count(*) FROM actions.action_class_events WHERE kind='cap_tripped'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(events, 3, "every one, not one a day");
        let h = health(&manager, at(T0));
        let p = &h["classes"]["block_address"]["progress"];
        assert_eq!(p["caps_tripped"], 3, "{h}");
        assert_eq!(p["limit_stops"][Reason::CapTargetDay.code()], 2, "{h}");
        assert_eq!(p["limit_stops"][Reason::CapLabDay.code()], 1, "{h}");
        assert_eq!(p["limit_stops_today"], 3);
        assert_eq!(p["trouble"], serde_json::Value::Null, "a limit doing its job is no trouble");
        assert_eq!(p["standing"], "shadow_too_short");
        assert_eq!(h["classes"]["block_address"]["cap_events_not_written_today"], 0);
    }

    #[test]
    fn limit_events_are_capped_per_class_and_day_and_the_rest_counted() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&state(&dir), LISTS, T0);
        let card = |reason: Reason| {
            Decision::Card(decide::Card { class: Some(ActionClass::BlockAddress), reasons: vec![reason], trips_class: true })
        };
        let over = 7u64;
        let total = MAX_LIMIT_EVENTS_PER_DAY + over;
        with_tx(&mut manager, |conn, shared| {
            for n in 0..total {
                let reason = if n % 2 == 0 { Reason::CapTargetDay } else { Reason::CapLabDay };
                let key = format!("block_address:evt-{n}");
                record_decision(conn, shared, ActionClass::BlockAddress, &key, &card(reason), None, &serde_json::json!({}), &[], at(T0))
                    .unwrap();
            }
        });
        let events = |manager: &Manager| -> i64 {
            manager
                .queue
                .0
                .db()
                .conn()
                .query_row("SELECT count(*) FROM actions.action_class_events WHERE kind='cap_tripped'", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(u64::try_from(events(&manager)).unwrap(), MAX_LIMIT_EVENTS_PER_DAY, "the cap holds");
        let h = health(&manager, at(T0));
        let b = &h["classes"]["block_address"];
        assert_eq!(b["cap_events_not_written_today"], over, "{h}");
        assert_eq!(b["progress"]["caps_tripped"], MAX_LIMIT_EVENTS_PER_DAY);
        assert_eq!(b["progress"]["trouble"], serde_json::Value::Null, "still no trouble");
        // Counted by limit code too; every one of them is in the brief's day section.
        let conn = manager.queue.0.db().conn();
        let by_code = day_counts(conn, day_of(at(T0)), "block_address.cap_events_not_written.").unwrap();
        let counted: u64 = by_code.values().filter_map(serde_json::Value::as_u64).sum();
        assert_eq!(counted, over);
        let section = brief_section(conn, &ActionSite::default(), day_of(at(T0)), at(T0)).unwrap();
        let block = &section["classes"]["block_address"];
        assert_eq!(block["limit_stops_written"], MAX_LIMIT_EVENTS_PER_DAY);
        assert_eq!(block["limit_stops_counted_only"], over);
        // The next day the cap starts again.
        let next = at(T0 + 86_400);
        with_tx(&mut manager, |conn, shared| {
            record_decision(conn, shared, ActionClass::BlockAddress, "block_address:evt-next", &card(Reason::CapLabDay), None, &serde_json::json!({}), &[], next)
                .unwrap();
        });
        assert_eq!(u64::try_from(events(&manager)).unwrap(), MAX_LIMIT_EVENTS_PER_DAY + 1);
    }

    #[test]
    fn a_review_that_does_not_dispute_is_not_counted_as_agreement() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&state(&dir), LISTS, T0);
        let now = T0 + 30;
        let mut case = event(1, OUTSIDE, T0);
        case.insert(crate::agent_decide::INPUT_MEMBER.into(), crate::agent_decide::INPUT_NAME.into());
        with_tx(&mut manager, |conn, shared| {
            put_logins(conn, &twenty(T0), at(now)).unwrap();
            decide_case(conn, shared, &case, &[], true, None, at(now));
        });
        assert_eq!(outcomes(&manager).len(), 1);
        let result = |disposition: &str, confidence: &str| -> Map {
            let text = format!(
                r#"{{"model_adapter":"model-a","verdict":{{"abstain":false,"confidence":"{confidence}","disposition":"{disposition}"}}}}"#
            );
            spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap().as_object().cloned().unwrap()
        };
        let slot = manager.actions_slot().clone();
        // Suspicious (supports the finding, proposes no action), then a low-confidence
        // "expected": neither is a disagreement, and neither agreed with acting.
        for (disposition, confidence) in [("suspicious", "high"), ("expected_activity", "low")] {
            let tx = manager.queue.0.db_mut().immediate().unwrap();
            on_case_end(&slot, &tx, &case, &result(disposition, confidence), at(now + 60));
            tx.commit().unwrap();
        }
        let h = health(&manager, at(now + 60));
        let b = &h["classes"]["block_address"];
        assert_eq!(b["review_today"]["agreed"], 0, "{h}");
        assert_eq!(b["review_today"]["not_disputed"], 2, "{h}");
        assert_eq!(b["review_today"]["not_disputed_by_stance"], serde_json::json!({"neither": 1, "doubts": 1}), "{h}");
        assert_eq!(b["review_today"]["disagreed"], 0);
        assert_eq!(b["review_agreed_today"], 2, "the old member keeps its old value for one build");
        assert_eq!(b["progress"]["disagreements"], 0);
    }

    /// A reviewer's result in verdict version 2, proposing `proposal`.
    fn result_v2(disposition: &str, proposal: &str) -> Map {
        let text = format!(
            r#"{{"model_adapter":"model-a","verdict":{{"abstain":false,"confidence":"high","contract_version":2,"disposition":"{disposition}","proposed_action":"{proposal}","rule_assessment":"consistent"}}}}"#
        );
        spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap().as_object().cloned().unwrap()
    }

    /// The would-act block of `a_review_that_does_not_dispute_is_not_counted_as_agreement`,
    /// then one review at its end per proposal; the class's health after them.
    fn reviews_of_a_would_act(actions: &str, proposals: &[&str]) -> serde_json::Value {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&state(&dir), actions, T0);
        let now = T0 + 30;
        let mut case = event(1, OUTSIDE, T0);
        case.insert(crate::agent_decide::INPUT_MEMBER.into(), crate::agent_decide::INPUT_NAME.into());
        with_tx(&mut manager, |conn, shared| {
            put_logins(conn, &twenty(T0), at(now)).unwrap();
            decide_case(conn, shared, &case, &[], true, None, at(now));
        });
        assert_eq!(outcomes(&manager).len(), 1);
        let slot = manager.actions_slot().clone();
        for proposal in proposals {
            let tx = manager.queue.0.db_mut().immediate().unwrap();
            on_case_end(&slot, &tx, &case, &result_v2("suspicious", proposal), at(now + 60));
            tx.commit().unwrap();
        }
        health(&manager, at(now + 60))["classes"]["block_address"].clone()
    }

    #[test]
    fn a_version_2_proposal_is_recorded_only_and_is_neither_agreement_nor_disagreement() {
        // Proposing exactly this class, then another class: with the proposal not read, both are
        // a sure "suspicious" that proposes nothing.
        let b = reviews_of_a_would_act(LISTS, &["block_address", "restrict_guest"]);
        assert_eq!(b["review_today"]["agreed"], 0, "{b}");
        assert_eq!(b["review_today"]["not_disputed"], 2, "{b}");
        assert_eq!(b["review_today"]["disagreed"], 0);
        assert_eq!(b["progress"]["disagreements"], 0);
        // The reading itself: off gives no proposal, on gives the class.
        let event = event(1, OUTSIDE, T0);
        let mut with_digest = result_v2("suspicious", "restrict_guest");
        with_digest.insert("model_adapter".into(), "model-a".into());
        assert_eq!(verdict_from_result_read(&with_digest, &event, false).unwrap().proposes, None);
        assert_eq!(verdict_from_result_read(&with_digest, &event, true).unwrap().proposes, Some(ActionClass::RestrictGuest));
        // A class that breaks the proposal rule, or `none`, gives none even when read.
        assert_eq!(verdict_from_result_read(&result_v2("needs_review", "restrict_guest"), &event, true).unwrap().proposes, None);
        assert_eq!(verdict_from_result_read(&result_v2("suspicious", "none"), &event, true).unwrap().proposes, None);
    }

    /// Holds once `[review] use_proposals` may be set: a proposal of exactly this class is
    /// agreement, a proposal of another class a disagreement (the library's rule today;
    /// `docs/VERDICT-CONTRACT-V2.md` section 12 recommends changing it before this is on).
    #[test]
    #[ignore = "[review] use_proposals is refused by this build; un-ignore when the setting is switched on (docs/VERDICT-CONTRACT-V2.md sections 10 and 12)"]
    fn with_use_proposals_a_proposal_of_this_class_agrees_and_another_disagrees() {
        let on = format!("{LISTS}[review]\nuse_proposals = true\n");
        let b = reviews_of_a_would_act(&on, &["block_address"]);
        assert_eq!(b["review_today"]["agreed"], 1, "{b}");
        let b = reviews_of_a_would_act(&on, &["restrict_guest"]);
        assert_eq!(b["review_today"]["disagreed"], 1, "{b}");
        assert_eq!(b["progress"]["disagreements"], 1);
    }

    #[test]
    fn a_wait_is_recorded_kept_across_a_restart_and_resolved_by_time_alone() {
        let dir = tempfile::tempdir().unwrap();
        let state = state(&dir);
        let mut manager = manager(&state, LISTS, T0);
        let now = T0 + 30;
        let evidence = "cd".repeat(32);
        let case = CaseFacts {
            case_id: "evt-wait".into(),
            severity: Some(Severity::High),
            machine: "002".into(),
            protected: Fact::No,
            eligible: Fact::Yes,
            threat_ongoing: Fact::Yes,
            reopened_before: Fact::No,
            contained: Fact::No,
            active_lease: None,
            evidence_digest: spud_proto::Sha256Hex::parse(&evidence).unwrap(),
        };
        let proposal = Proposal::RestrictGuest { target: "002".into(), seconds: 1800 };
        let verdicts = vec![
            model("model-a", ModelRole::Large, Says::Act, Some(ActionClass::RestrictGuest), &evidence),
            model("model-b", ModelRole::Decision, Says::Act, Some(ActionClass::RestrictGuest), &evidence),
        ];
        let leases = decide::LeaseCounts { leased_lab: 0, contained_on_node: 0, target_incidents_today: 0, target_lease_secs_today: 0 };
        let counts = CapCounts { active_on_target: Some(0), today_on_target: Some(0), today_lab: Some(0), leases: Some(leases) };
        let board = shadow_board();
        let decision = {
            let guard = manager.actions_slot().lock().unwrap();
            let shared = guard.as_ref().unwrap();
            decide::decide(&Input {
                now,
                case: &case,
                proposal: &proposal,
                verdicts: &verdicts,
                evidence: &Evidence::default(),
                addresses: &SiteAddresses::empty_supplied(),
                board: &board,
                policy: &shared.policy,
                counts: &counts,
                asked_at: None,
                owner: OwnerAnswer::None,
            })
        };
        assert!(matches!(decision, Decision::AskOwner { until, .. } if until == now + 600), "restrict waits ten minutes: {decision:?}");
        let wait = WaitFacts { case: case.clone(), proposal: proposal.clone(), verdicts: verdicts.clone() };
        assert_eq!(WaitFacts::from_text(&wait.to_text().unwrap()), Some(wait.clone()));
        with_tx(&mut manager, |conn, shared| {
            record_decision(conn, shared, ActionClass::RestrictGuest, "restrict_guest:evt-wait", &decision, Some(&wait), &serde_json::json!({}), &[], at(now)).unwrap();
        });
        let open = |m: &Manager| health(m, at(now))["waits"]["open"].as_i64().unwrap();
        assert_eq!(open(&manager), 1);
        // Before its time nothing happens.
        upkeep(&mut manager, at(now + 599));
        assert_eq!(open(&manager), 1);
        // A restart keeps it.
        drop(manager);
        let mut manager = self::manager(&state, LISTS, now + 600);
        assert_eq!(open(&manager), 1);
        // At its time it is decided again with nobody asked: the executor's lease counts are
        // not something this manager has, so it ends as a card, and nothing is recorded as done.
        upkeep(&mut manager, at(now + 601));
        let h = health(&manager, at(now + 601));
        assert_eq!(h["waits"]["open"], 0, "{h}");
        assert_eq!(h["waits"]["resolved_today"]["card"], 1, "{h}");
        assert_eq!(h["classes"]["restrict_guest"]["would_not_act_today"]["cap_count_not_known"], 1, "{h}");
        let rows: i64 = manager.queue.0.db().conn().query_row("SELECT count(*) FROM manager_action_waits", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 0);
        assert!(outcomes(&manager).is_empty());
        assert_eq!(h["never_acted"], serde_json::json!({"acted_rows": 0, "dispatching_requests": 0}));
    }

    #[test]
    fn pruning_keeps_every_row_of_a_current_shadow_period_and_drops_the_rest_after_35_days() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = manager(&state(&dir), LISTS, T0);
        let today = ledger::day_of(T0);
        let conn = manager.queue.0.db().conn();
        // Block's shadow period began 60 days ago; restrict's today.
        conn.execute("UPDATE actions.action_class_modes SET since_day=?1 WHERE class='block_address'", [today - 60]).unwrap();
        for (class, request) in [("block_address", "b"), ("restrict_guest", "r")] {
            let body = "{}";
            conn.execute(
                "INSERT INTO actions.action_outcomes(request_id,case_id,class,outcome,decided_at,day,target,body,body_sha256,ends_at,result) \
                 VALUES(?1,'evt-x',?2,'would_act',?3,?4,'002',?5,?6,0,'recorded')",
                params![request, class, (today - 50) * 86_400, today - 50, body, sha(body).as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO actions.action_class_events(class,kind,at,day,detail) VALUES(?1,'cap_tripped',?2,?3,'x')",
                params![class, (today - 50) * 86_400, today - 50],
            )
            .unwrap();
        }
        upkeep(&mut manager, at(T0 + 10));
        let conn = manager.queue.0.db().conn();
        let left = |table: &str| -> Vec<String> {
            let mut s = conn.prepare(&format!("SELECT class FROM actions.{table} ORDER BY class")).unwrap();
            s.query_map([], |r| r.get(0)).unwrap().map(std::result::Result::unwrap).collect()
        };
        assert_eq!(left("action_outcomes"), vec!["block_address".to_owned()]);
        assert_eq!(left("action_class_events"), vec!["block_address".to_owned()]);
        assert_eq!(health(&manager, at(T0 + 10))["classes"]["block_address"]["would_act_since_shadow_began"], 1);
    }

    #[test]
    fn a_login_is_a_failure_rule_or_the_accepted_login_with_an_address() {
        let record = |data: &str| spud_proto::strict::parse(format!(r#"{{"data":{data}}}"#).as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
        let fail = login_of(1, "002", Some((5760, 5)), &record(r#"{"srcip":"203.0.113.5","dstuser":"user1"}"#), 1_000, "d", "journal").unwrap();
        assert!(fail.failure);
        assert_eq!((fail.account.as_deref(), fail.observed), (Some("user1"), 1.0));
        let invalid = login_of(2, "002", Some((5710, 5)), &record(r#"{"srcip":"203.0.113.5","srcuser":"x"}"#), 0, "d", "journal").unwrap();
        assert_eq!(invalid.account.as_deref(), Some("x"));
        let accepted = login_of(3, "002", Some((ACCEPTED_LOGIN_RULE, 3)), &record(r#"{"srcip":"203.0.113.5"}"#), 0, "d", "journal").unwrap();
        assert!(!accepted.failure);
        // A disconnect, no rule, or no address: not a login.
        assert!(login_of(4, "002", Some((5721, 0)), &record(r#"{"srcip":"203.0.113.5"}"#), 0, "d", "journal").is_none());
        assert!(login_of(5, "002", None, &record(r#"{"srcip":"203.0.113.5"}"#), 0, "d", "journal").is_none());
        assert!(login_of(6, "002", Some((5760, 5)), &record(r#"{"dstuser":"user1"}"#), 0, "d", "journal").is_none());
        // The same failure from a tailed log file: a claim any local user can write, not a login.
        assert!(login_of(7, "002", Some((5760, 5)), &record(r#"{"srcip":"203.0.113.5","dstuser":"user1"}"#), 0, "d", "tail").is_none());
    }
}

#[cfg(test)]
#[path = "actions_drill_tests.rs"]
mod drill_tests;
