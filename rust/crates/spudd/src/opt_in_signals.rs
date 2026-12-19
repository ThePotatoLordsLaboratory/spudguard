//! What the detection the owner turns on tells the reviewer: `rules_context.signals` of an
//! evidence version 2 document ([`spud_ai::evidence_v2::signals`]).
//!
//! **Off is as before.** With every `[detection]` flag off and nothing provided, no signal is
//! made, the document's `rules_context` is the one it always was, byte for byte, and a canary
//! case is still refused (`kind_not_built`). With one flag on, only what that flag's detector
//! names changes.
//!
//! **Where a signal comes from.**
//! - A case one of the detectors named, raised or stands beside ([`finding`]): read from the case's
//!   event, whose code and words the manager wrote itself, and its decision rows. A canary's facts come from the record that names the
//!   case, projected again; a case whose record is not kept has no seed and is not asked, as before.
//! - A cross-source chain ([`spud_detect::chain`]) is told the same way: a case it named or raised,
//!   and a case something as serious named, whose words it ends ([`crate::opt_in::add_words`]). Its
//!   records are at level 10 or more, so they are never folded into a case that would not say so.
//!   In trial the last kind leaves no trace ([`crate::opt_in`]): there is no case then.
//! - What a caller of the review export provides for a case ([`ProvidedSignals`]): the one way a
//!   flow deviation gets here, because the manager has no input for the collector's deviation
//!   alerts ([`crate::flow_alerts::TYPES`] knows none of them).
//!
//! **A signal's name is never a rule id.** The document holds a rule id to
//! [`RULE_ID_MAX`] characters, and `internal_sweep_on_management_ports` is longer. A flow
//! deviation is named only as a deviation (`signals.flow.deviations`); the case keeps its own
//! rule. A detector's code that is too long is shown without its version.
//!
//! **What it may not become.** The library stamps `authority: none` on every signal and
//! `unauthenticated_network_flow` on everything that is, or may be, from flow records; nothing
//! here asks for more. A correlation finding is always given the lower of the two assurances
//! (see [`Finding::signals`]). With any signal but a benign canary's, line 1 never clears the
//! case; a case that has a signal but no `rules_context` to carry it is not asked at all
//! ([`rules_item`]), so a signal is never lost quietly. No action reads any of this.
use crate::opt_in::{DetectionSection, SHELL_AST_RULES};
use crate::review_gather::KIND_NOT_BUILT;
use crate::{Error, Result};
use spud_ai::evidence_v2::signals::{CanarySignal, DefenseSignals, FlowSignal, ReconKind, ReconSignal};
use spud_ai::evidence_v2::{Context, LogLine, Origin, RuleFacts, RulesContext, SeedFacts};
use spud_detect::agentic::{AGENTIC_RULES, AgenticRule, BURST_SECONDS, CHAIN_SECONDS};
use spud_detect::canary::CANARY_RULE;
use spud_detect::chain::{self, CHAIN_RULES, ChainRule};
use spud_proto::{Map, Value};
use spud_store::rusqlite::Connection;
use std::collections::BTreeMap;
use std::net::IpAddr;

/// The longest rule id a document carries (the library's bound).
pub const RULE_ID_MAX: usize = 32;
/// Most cases signals are provided for.
pub const MAX_PROVIDED: usize = 256;
/// The longest text of a provided signal.
pub const MAX_PROVIDED_TEXT: usize = 256;
/// Most members of any list of a provided signal.
pub const MAX_PROVIDED_ITEMS: usize = 64;
/// The schema of the flow collector's deviation alert.
pub const DEVIATION_SCHEMA: &str = "spud-flow-deviation-v1";

/// Which detector's finding a case is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Found {
    Canary,
    Agentic(AgenticRule),
    Chain(ChainRule),
    ShellAst(&'static str),
}

/// A finding of the detection the owner turned on, as a case's own event tells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Finding {
    found: Found,
    /// It names the case; otherwise it stands beside the typed alert that does, raised or not.
    names: bool,
}

/// The finding the case `event` (a case from agent records) is about, when its detector is on.
/// The event's code and the start of its words are the manager's own fixed text for such a case;
/// `opinions` reads the codes its decision rows recorded ([`second_opinions`]), for a finding that
/// neither named the case nor raised it. It is asked only with correlation or chains on.
pub(crate) fn finding(
    detection: DetectionSection,
    event: &Map,
    opinions: impl FnOnce() -> Result<Vec<String>>,
) -> Result<Option<Finding>> {
    let text = |key: &str| event.get(key).and_then(Value::as_str).unwrap_or_default();
    let (code, words) = (text("signature_id"), text("signature"));
    if detection.enable_internal_canary_alerts && code == CANARY_RULE {
        return Ok(Some(Finding { found: Found::Canary, names: true }));
    }
    if detection.enable_shell_ast
        && let Some(rule) = SHELL_AST_RULES.iter().find(|r| r.code == code)
    {
        return Ok(Some(Finding { found: Found::ShellAst(rule.code), names: true }));
    }
    if !detection.enable_agentic_correlation && !detection.enable_cross_source_chains {
        return Ok(None);
    }
    // Of the detectors that are on: a chain of an intrusion's steps first, which is of more than
    // one kind of record, then the credential chain, as the detectors choose the most serious of
    // several.
    let find = |chain: &dyn Fn(ChainRule) -> bool, agentic: &dyn Fn(AgenticRule) -> bool| {
        let mut chains = CHAIN_RULES.into_iter().filter(|_| detection.enable_cross_source_chains);
        let mut others = AGENTIC_RULES.into_iter().rev().filter(|_| detection.enable_agentic_correlation);
        chains.find(|r| chain(*r)).map(Found::Chain).or_else(|| others.find(|r| agentic(*r)).map(Found::Agentic))
    };
    if let Some(found) = find(&|r| r.code() == code, &|r| r.code() == code) {
        return Ok(Some(Finding { found, names: true }));
    }
    // A chain's words start those of a case it raised, and end those of one it did not outrank.
    let told = find(&|r| words.contains(r.label().description), &|r| words.starts_with(r.label().description));
    let found = match told {
        Some(found) => Some(found),
        None => {
            let codes = opinions()?;
            let has = |code: &str| codes.iter().any(|c| c == code);
            find(&|r| has(r.code()), &|r| has(r.code()))
        }
    };
    Ok(found.map(|found| Finding { found, names: false }))
}

/// The codes the decision rows of a case record as a second opinion, from the evidence store:
/// those of its naming record `named` and, for a case of several records, of the others.
pub(crate) fn second_opinions(evidence: &Connection, named: i64) -> spud_store::rusqlite::Result<Vec<String>> {
    let has = |sql: &str| evidence.query_row(sql, [], |r| r.get::<_, bool>(0));
    if !has("SELECT count(*)>0 FROM pragma_table_info('agent_decisions') WHERE name='native_code'")? {
        return Ok(Vec::new());
    }
    let members = if has("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name='agent_fold_members'")? {
        " OR record IN (SELECT record FROM agent_fold_members WHERE case_record=\
         (SELECT case_record FROM agent_fold_members WHERE record=?1))"
    } else {
        ""
    };
    let mut statement = evidence.prepare(&format!(
        "SELECT DISTINCT native_code FROM agent_decisions WHERE native_code IS NOT NULL AND (record=?1{members}) LIMIT 64"
    ))?;
    statement.query_map([named], |r| r.get(0))?.collect()
}

impl Finding {
    /// The rule as the document shows it, when the finding names the case.
    pub(crate) fn rule(self, level: u8) -> Option<RuleFacts> {
        let code = match self.found {
            Found::Canary => CANARY_RULE,
            Found::Agentic(rule) => rule.code(),
            Found::Chain(rule) => rule.code(),
            Found::ShellAst(code) => code,
        };
        let label = crate::opt_in::recorded(code, level).filter(|_| self.names)?;
        Some(RuleFacts {
            id: rule_id(code).to_owned(),
            says: label.description.to_owned(),
            groups: label.groups.iter().take(3).map(|g| (*g).to_owned()).collect(),
            level,
        })
    }

    /// A canary case's facts, when `read` is the canary's record.
    pub(crate) fn canary(self, read: &crate::review_gather::Read) -> Option<Canary> {
        let facts = read.canary_facts().filter(|_| self.found == Found::Canary)?;
        let signal = CanarySignal::from_facts(facts).ok()?;
        Some(Canary { signal, address: read.field("srcip").and_then(|a| a.parse().ok()) })
    }

    /// The signals of the case. `canary` is what [`Finding::canary`] read.
    ///
    /// A correlation finding keeps its code and level only: its counts, its steps and the records
    /// behind it are gone by the time a case is reviewed. So a reconnaissance signal says no more
    /// than the rule does (its kind and its window), and because the correlator also counts a flow
    /// detector's scans, it is never claimed that every record came from a sensor. Nor of a chain,
    /// whose steps may only claim to be the machine's.
    pub(crate) fn signals(self, canary: Option<Canary>) -> DefenseSignals {
        let recon = match self.found {
            Found::Canary | Found::ShellAst(_) => None,
            Found::Agentic(rule) => {
                let (kind, window) = match rule {
                    AgenticRule::ReconBurst => (ReconKind::MultiSurface, BURST_SECONDS),
                    AgenticRule::ControlPlaneProbe => (ReconKind::ManagementSurface, BURST_SECONDS),
                    AgenticRule::CredentialChain => (ReconKind::LateralChain, CHAIN_SECONDS),
                };
                Some(ReconSignal { window_seconds: Some(window), ..ReconSignal::new(kind) })
            }
            // The library has no kind for steps on one machine; this is its only chain.
            Found::Chain(rule) => {
                let window = match rule {
                    ChainRule::AuthExecPersist | ChainRule::NewAdminPath => chain::CHAIN_SECONDS,
                    ChainRule::PrivilegePersist => chain::PRIVILEGE_SECONDS,
                };
                Some(ReconSignal { window_seconds: Some(window), ..ReconSignal::new(ReconKind::LateralChain) })
            }
        };
        DefenseSignals { canary: canary.map(|c| c.signal), recon, flow: None }
    }
}

/// A rule id the document can carry: the code, or the code without its version.
fn rule_id(code: &str) -> &str {
    if code.len() <= RULE_ID_MAX { code } else { code.strip_suffix("-v1").unwrap_or(code) }
}

/// What the record of a touched canary says.
#[derive(Clone, Debug)]
pub(crate) struct Canary {
    signal: CanarySignal,
    /// What connected to a decoy port.
    address: Option<IpAddr>,
}

impl Canary {
    /// The seed: a record of the canary decoder, with no text (a canary's record has none, and
    /// what it names is shown with the signal).
    pub(crate) fn seed(&self) -> SeedFacts {
        SeedFacts::LogLine(LogLine {
            decoder: spud_detect::canary::CANARY_DECODER.to_owned(),
            address: self.address,
            origin: Origin { source: Some("canary".to_owned()), writer_verified: None },
            ..LogLine::default()
        })
    }
}

/// The `rules_context` item of a case. No signal: exactly the item, or the absence, there was.
/// A signal with no `rules_context` to carry it: the case is not asked, rather than shown to a
/// model (and to line 1, which could then clear it) as if there were none.
pub(crate) fn rules_item(rules: Option<RulesContext>, signals: DefenseSignals) -> Result<Option<Context>> {
    match rules {
        Some(rules) => Ok(Some(rules.with_signals(signals))),
        None if signals.is_empty() => Ok(None),
        None => Err(Error::new(KIND_NOT_BUILT)),
    }
}

/// `found` with each part it does not have taken from `provided`.
pub(crate) fn merged(found: DefenseSignals, provided: DefenseSignals) -> DefenseSignals {
    DefenseSignals {
        canary: found.canary.or(provided.canary),
        recon: found.recon.or(provided.recon),
        flow: found.flow.or(provided.flow),
    }
}

/// The flow signal of the collector's deviation alert (one strictly parsed object). Refused when
/// it is not such an alert, claims any authority, or names none of the deviations the reviewer is
/// shown.
pub fn flow_deviation(alert: &Map) -> Result<FlowSignal> {
    let is = |key: &str, word: &str| alert.get(key).and_then(Value::as_str) == Some(word);
    if !is("schema", DEVIATION_SCHEMA) || !is("authority", "none") {
        return Err(Error::new("flow_deviation_schema"));
    }
    let signal = FlowSignal::from_deviation(alert).ok_or(Error::new("flow_deviation_none"))?;
    let provided = DefenseSignals { flow: Some(signal), ..DefenseSignals::default() };
    check(&provided)?;
    provided.flow.ok_or(Error::new("flow_deviation_none"))
}

/// Signals a caller of the review export provides, by case (event id). Bounded; empty by default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProvidedSignals(BTreeMap<String, DefenseSignals>);

impl ProvidedSignals {
    /// Provide `signals` for the case `event_id`, replacing what was provided for it before.
    /// The manager cannot check where a provided reconnaissance signal comes from, so it is
    /// always shown as unauthenticated.
    pub fn add(&mut self, event_id: &str, mut signals: DefenseSignals) -> Result<()> {
        if !(1..=128).contains(&event_id.len()) || !event_id.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::new("provided_signal_case"));
        }
        if signals.is_empty() {
            return Err(Error::new("provided_signal_empty"));
        }
        check(&signals)?;
        if self.0.len() >= MAX_PROVIDED && !self.0.contains_key(event_id) {
            return Err(Error::new("provided_signal_count"));
        }
        if let Some(recon) = &mut signals.recon {
            recon.endpoint_records = false;
        }
        self.0.insert(event_id.to_owned(), signals);
        Ok(())
    }

    /// What was provided for a case.
    pub(crate) fn of(&self, event_id: &str) -> DefenseSignals {
        self.0.get(event_id).cloned().unwrap_or_default()
    }
}

/// The bounds of a provided signal. The library cleans, masks and cuts what it shows; this keeps
/// what is held, and looked through, small.
fn check(signals: &DefenseSignals) -> Result<()> {
    let mut texts: Vec<&str> = Vec::new();
    let mut lists: Vec<usize> = Vec::new();
    if let Some(c) = &signals.canary {
        texts.extend([&c.id, &c.label, &c.program].into_iter().filter_map(|t| t.as_deref()));
    }
    if let Some(r) = &signals.recon {
        for list in [&r.stages, &r.target_names, &r.service_names] {
            lists.push(list.len());
            texts.extend(list.iter().map(String::as_str));
        }
        texts.extend(r.actor.as_deref());
    }
    if let Some(f) = &signals.flow {
        // The library refuses a flow signal with no deviation; say so before any case is read.
        if f.deviations.is_empty() {
            return Err(Error::new("flow_deviation_none"));
        }
        lists.extend([f.deviations.len(), f.ports.len()]);
        texts.extend(f.device_label.as_deref());
    }
    if texts.iter().any(|t| t.len() > MAX_PROVIDED_TEXT) || lists.iter().any(|n| *n > MAX_PROVIDED_ITEMS) {
        return Err(Error::new("provided_signal_size"));
    }
    Ok(())
}
