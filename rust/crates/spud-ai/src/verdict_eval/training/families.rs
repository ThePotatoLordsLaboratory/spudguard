//! Scenario families: one rule of the catalogue ([`super::catalogue`]) as the seed, the seed's
//! facts as an ordinary system component writes them (one seed builder per situation, in the
//! file of its seed kind), and one [`Story`] of its context: the combination of ordinary facts
//! that makes it usual, worth a person's look, or harmful.
//!
//! Each seed kind has its own file below, with its seed builders and its table of families. A
//! family's parameters (machine, accounts, programs, paths, addresses from the documentation
//! ranges, times, counts, which layers are shown, the wording of the line) come from the case's
//! seeded random source, never from the family's id.

use super::catalogue::{self, RuleEntry};
use super::rules::Signals;
use super::{Built, Ctx};
use crate::error::AiResult;
use crate::evidence_v2::{Machine, MachineRole, NETWORK, Origin, RuleFacts, Seed, SeedFacts, SeedHead, SeedKind};
use spud_proto::types::Severity;
use std::net::{IpAddr, Ipv4Addr};

mod story;

mod file;
mod login;
mod logline;
mod network;
mod other;
mod privilege;
mod program;

pub(crate) use story::Story;

/// Builds a seed's facts for a scene.
pub(crate) type SeedFn = fn(&mut Ctx, &Scene) -> Seeded;

/// What a seed builder made.
pub(crate) struct Seeded {
    /// The facts.
    pub facts: SeedFacts,
    /// What the seed shows, as a short lower-case phrase of trusted facts only (for the summary).
    pub phrase: String,
}

/// The facts a family's seed and story share.
pub(crate) struct Scene {
    /// The seed kind.
    pub kind: SeedKind,
    /// The machine.
    pub machine: Machine,
    /// The seed's time.
    pub time: i64,
    /// The seed's rule.
    pub rule: &'static RuleEntry,
    /// A person's account on the machine.
    pub account: String,
    /// An address inside the site.
    pub inside: IpAddr,
    /// An outside address (the one that attacks, when the story has one).
    pub attacker: IpAddr,
    /// The seed's own source address: the outside one when the seed itself is the outside
    /// activity, otherwise the inside one.
    pub source: IpAddr,
    /// `source` is outside the site.
    pub outside: bool,
    /// The sensor sent no text for the seed.
    pub no_text: bool,
}

/// One scenario family.
#[derive(Clone, Debug)]
pub(crate) struct Family {
    /// Stable id (never shown to a model).
    pub id: &'static str,
    /// Seed kind.
    pub kind: SeedKind,
    /// The seed's rule id (from the catalogue).
    pub rule: u32,
    /// The context story.
    pub story: Story,
    /// The seed shows another event than the rule names.
    pub mismatch: bool,
    /// The machine roles it is drawn on.
    pub roles: &'static [MachineRole],
    /// A response could apply to a machine of this kind at all.
    pub respond: bool,
    /// The right disposition of every case of it.
    pub disposition: &'static str,
    /// A case of it can name a class.
    pub may_propose: bool,
    /// A case of it can be harm with no class (on a machine that allows none).
    pub may_not_propose: bool,
    /// For people: what the situation is and why the answer is right.
    pub note: &'static str,
    seed: SeedFn,
}

impl Family {
    /// A family of `kind`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        kind: SeedKind,
        roles: &'static [MachineRole],
        respond: bool,
        id: &'static str,
        rule: u32,
        seed: SeedFn,
        story: Story,
        note: &'static str,
    ) -> Self {
        let harm = story.harm();
        let guest = roles.contains(&MachineRole::Guest);
        let may_propose = respond
            && match harm {
                Some(super::rules::HarmKind::GuestTraffic) => guest,
                Some(super::rules::HarmKind::NoResponse) | None => false,
                Some(_) => true,
            };
        Family {
            id,
            kind,
            rule,
            story,
            mismatch: false,
            roles,
            respond,
            disposition: story.disposition(),
            may_propose,
            may_not_propose: harm.is_some(),
            note,
            seed,
        }
    }
    /// The seed shows another event than the rule names.
    pub(crate) fn inconsistent(mut self) -> Self {
        self.mismatch = true;
        self
    }
    /// The note for people.
    pub(crate) fn note(&self) -> &'static str {
        self.note
    }
    /// Every catalogue rule a case of it shows: the seed's, then those of nearby cases.
    pub(crate) fn rules(&self) -> Vec<u32> {
        let mut out = vec![self.rule];
        for r in story::nearby_rules(self) {
            if !out.contains(&r) {
                out.push(r);
            }
        }
        out
    }
}

/// Every family, in a fixed order: by seed kind, then as each file lists them.
pub(crate) fn all() -> AiResult<Vec<Family>> {
    let mut out = Vec::new();
    out.extend(login::families());
    out.extend(privilege::families());
    out.extend(program::families());
    out.extend(file::families());
    out.extend(logline::families());
    out.extend(network::flow_families());
    out.extend(network::gateway_families());
    out.extend(other::storage_families());
    out.extend(other::imported_families());
    let mut ids = std::collections::BTreeSet::new();
    for f in &out {
        crate::error::ensure(ids.insert(f.id), "training_family_invalid")?;
        for r in f.rules() {
            catalogue::rule(r)?;
        }
    }
    Ok(out)
}

/// One family as the hand-back lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilyInfo {
    /// Family id.
    pub id: &'static str,
    /// Seed kind code.
    pub kind: &'static str,
    /// The right disposition of its cases.
    pub disposition: &'static str,
    /// The catalogue rule ids it uses, the seed's first.
    pub rules: Vec<u32>,
}

/// Every family: id, seed kind, disposition and rule ids.
pub fn family_list() -> AiResult<Vec<FamilyInfo>> {
    Ok(all()?.iter().map(|f| FamilyInfo { id: f.id, kind: f.kind.code(), disposition: f.disposition, rules: f.rules() }).collect())
}

// ---------------------------------------------------------------------------------------------
// Neutral word lists and values.
// ---------------------------------------------------------------------------------------------

/// People's accounts.
pub(crate) const PEOPLE: [&str; 16] =
    ["alma", "bruno", "celia", "dario", "edda", "femi", "goran", "hana", "ivo", "juno", "kemal", "lotte", "mika", "nadia", "otto", "vera"];
/// Service accounts.
pub(crate) const SERVICES: [&str; 8] = ["svc-sync", "svc-report", "archiver", "metrics", "replica", "mirror", "indexer", "relay"];
/// Application names (folders under `/opt` and `/srv`, service names).
pub(crate) const APPS: [&str; 10] = ["ledger", "atlas", "harbor", "quill", "orbit", "lumen", "cobalt", "fern", "mosaic", "tidal"];

/// 2026-08-03T00:00:00Z.
pub(crate) const BASE: i64 = 1_785_715_200;
/// Seconds in a day.
pub(crate) const DAY: i64 = 86_400;

/// An address inside the site (192.0.2.0/24).
pub(crate) fn inside(ctx: &mut Ctx) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, ctx.rng.range(20, 239) as u8))
}

/// An outside address (198.51.100.0/24 or 203.0.113.0/24).
pub(crate) fn outside(ctx: &mut Ctx) -> IpAddr {
    let third = if ctx.rng.chance(0.5) { (51, 100) } else { (0, 113) };
    let first = if third.0 == 51 { 198 } else { 203 };
    IpAddr::V4(Ipv4Addr::new(first, third.0, third.1, ctx.rng.range(2, 250) as u8))
}

/// A client port.
pub(crate) fn port(ctx: &mut Ctx) -> u16 {
    ctx.rng.range(32_768, 60_999) as u16
}

/// One of `items`.
pub(crate) fn pick(ctx: &mut Ctx, items: &[&'static str]) -> &'static str {
    ctx.rng.pick(items)
}

/// A verified origin of `source`.
pub(crate) fn origin(source: &str) -> Origin {
    Origin { source: Some(source.into()), writer_verified: Some(true) }
}

fn severity(level: u8) -> Severity {
    match level {
        0..=4 => Severity::Low,
        5..=7 => Severity::Medium,
        8..=11 => Severity::High,
        _ => Severity::Critical,
    }
}

fn prefixes(role: MachineRole) -> &'static [&'static str] {
    match role {
        MachineRole::Workstation => &["desk", "pc", "laptop", "studio"],
        MachineRole::Server => &["app", "db", "mail", "ci", "api", "files", "print"],
        MachineRole::Guest => &["vm", "guest", "lab"],
        MachineRole::Hypervisor => &["hv", "host"],
        MachineRole::Storage => &["nas", "archive"],
        MachineRole::Gateway => &["edge", "fw", "router"],
        MachineRole::Manager => &["mgr", "ops"],
    }
}

/// The machine of a case: for a case that names a class one that allows it, for other harm one
/// that allows none, otherwise either.
fn machine(ctx: &mut Ctx, f: &Family, propose: bool) -> Machine {
    if f.kind == SeedKind::FlowAlert {
        return Machine::network();
    }
    let harm = f.story.harm();
    let role = if propose && harm == Some(super::rules::HarmKind::GuestTraffic) {
        MachineRole::Guest
    } else {
        f.roles.get(ctx.rng.below(f.roles.len())).copied().unwrap_or(MachineRole::Server)
    };
    let allow = f.respond && if harm.is_some() { propose } else { ctx.rng.chance(0.5) };
    let (protected, containment_eligible) =
        if allow { (false, true) } else { [(true, false), (false, false), (true, true)].get(ctx.rng.below(3)).copied().unwrap_or((true, false)) };
    let prefix = pick(ctx, prefixes(role));
    let name = format!("{prefix}-{:02}", ctx.rng.range(20, 98));
    Machine { name, role: Some(role), protected, containment_eligible }
}

/// Build one case of `f`: the machine, the scene, the seed, the story and the summary.
pub(crate) fn build(f: &Family, ctx: &mut Ctx, propose: bool) -> AiResult<Built> {
    let rule = catalogue::rule(f.rule)?;
    let machine = machine(ctx, f, propose);
    let time = BASE + ctx.rng.range(0, 84) * DAY + ctx.rng.range(0, 23) * 3600 + ctx.rng.range(0, 59) * 60 + ctx.rng.range(0, 59);
    let (inside, attacker) = (inside(ctx), outside(ctx));
    let account = pick(ctx, &PEOPLE).to_owned();
    let outside_seed = f.story.seed_outside();
    let device_id = if f.kind == SeedKind::FlowAlert { NETWORK.to_owned() } else { format!("asset-{}", ctx.rng.range(200, 989)) };
    let scene = Scene {
        kind: f.kind,
        machine: machine.clone(),
        time,
        rule,
        account,
        inside,
        attacker,
        source: if outside_seed { attacker } else { inside },
        outside: outside_seed,
        no_text: f.story == Story::Unreadable,
    };
    let seeded = (f.seed)(ctx, &scene);
    let told = story::tell(f, ctx, &scene)?;
    let head = SeedHead { event_id: super::seed_id(&ctx.seed_label), device_id, time, severity: severity(rule.level) };
    let rule_facts =
        RuleFacts { id: rule.id.to_string(), says: rule.says.into(), groups: rule.groups.iter().map(|g| (*g).into()).collect(), level: rule.level };
    let seed = Seed { head, rule: rule_facts, facts: seeded.facts };
    let place = if machine.name == NETWORK { "the network".to_owned() } else { machine.name.clone() };
    let summary = if f.story == Story::Unreadable {
        format!("The sensor sent no text for this event on {place}, and nothing else shown describes it.")
    } else if f.mismatch {
        format!("The rule names another event, but the seed shows {} on {place}. {}", seeded.phrase, told.sentence)
    } else {
        let mut phrase = seeded.phrase;
        if let Some(first) = phrase.get_mut(0..1) {
            first.make_ascii_uppercase();
        }
        format!("{phrase} on {place}. {}", told.sentence)
    };
    let signals = Signals {
        readable: f.story != Story::Unreadable,
        concern: f.story.concern(),
        mismatch: f.mismatch,
        harm: f.story.harm().unwrap_or(super::rules::HarmKind::NoResponse),
        outside_shown: told.outside_shown,
        missing: told.missing,
    };
    Ok(Built { machine, seed, items: told.items, not_shown: told.not_shown, signals, summary })
}
