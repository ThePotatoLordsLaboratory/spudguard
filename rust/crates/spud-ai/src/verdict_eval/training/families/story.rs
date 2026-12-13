//! The stories: the context a seed is told in, as the evidence layers express it, and how each
//! item bears on the answer (rule 12).

use super::{DAY, Family, Scene};
use crate::error::AiResult;
use crate::verdict::MAX_UNCERTAINTY;
use crate::evidence_v2::{
    Announced, BaselineContext, CaseMembers, Context, DnsContext, DnsCounts, DnsHolder, ExplainContext, HistoryContext, Layer, Member, NearBinding, NearbyCase,
    NearbyContext, NearbyLogins, NetworkContext, NotShown, PackageAction, PackageDatabase, PackageLog, PartSeen, ReplyShape, Rhythm, RulesContext,
    SameCombination, SeedKind, Who, Why, iso_day,
};
use crate::verdict_eval::training::rules::{Concern, HarmKind};
use crate::verdict_eval::training::{Ctx, Item, Signal};

/// The context of a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Story {
    /// Seen often here, at the same hours; earlier cases closed.
    Usual,
    /// Inside an announced change window.
    Announced,
    /// Seldom or never seen, but `explain_context` explains it: the package manager put the file
    /// there, a known account's job did it on a steady rhythm, or it is a late reply.
    Explained,
    /// The same kind of event with an `explain_context` that does not explain it.
    Unexplained,
    /// A failure seen often here; earlier cases closed; a success followed.
    KnownNoise,
    /// Never seen on this machine.
    FirstTime,
    /// Close to a usual binding, but one part differs.
    Differs,
    /// Earlier cases like it were reopened.
    Reopened,
    /// What would decide it (baseline and history) was not shown.
    Unshown,
    /// The seed is an accepted login right after many failures from the same outside address.
    BreakIn,
    /// Minutes after failed logins and an accepted one from outside.
    AfterBreakIn,
    /// Minutes after a first-ever login from outside.
    AfterNewLogin,
    /// Minutes after many web probes from outside.
    AfterProbes,
    /// The seed is itself the outside address attacking.
    Attack,
    /// Heavy outbound traffic from the machine right after it.
    Traffic,
    /// Harmful network activity with no machine to answer for.
    NetHarm,
    /// The sensor sent no text and nothing else describes the event.
    Unreadable,
}

impl Story {
    /// What the shown evidence amounts to.
    pub(crate) fn concern(self) -> Concern {
        match self {
            Story::Usual | Story::Announced | Story::Explained | Story::KnownNoise => Concern::Normal,
            Story::FirstTime | Story::Differs | Story::Reopened | Story::Unexplained | Story::Unshown | Story::Unreadable => Concern::Look,
            _ => Concern::Harm,
        }
    }
    /// The right disposition.
    pub(crate) fn disposition(self) -> &'static str {
        match (self, self.concern()) {
            (Story::Unreadable, _) => "insufficient_evidence",
            (_, Concern::Normal) => "expected_activity",
            (_, Concern::Look) => "needs_review",
            (_, Concern::Harm) => "suspicious",
        }
    }
    /// The kind of harm, for a harm story.
    pub(crate) fn harm(self) -> Option<HarmKind> {
        match self {
            Story::BreakIn | Story::AfterBreakIn | Story::AfterNewLogin | Story::AfterProbes => Some(HarmKind::Compromise),
            Story::Attack => Some(HarmKind::OutsideAttacker),
            Story::Traffic => Some(HarmKind::GuestTraffic),
            Story::NetHarm => Some(HarmKind::NoResponse),
            _ => None,
        }
    }
    /// The seed's own source is the outside address.
    pub(crate) fn seed_outside(self) -> bool {
        matches!(self, Story::BreakIn | Story::Attack)
    }
}

/// What a story adds to the seed.
pub(crate) struct Told {
    pub items: Vec<Item>,
    pub not_shown: Vec<NotShown>,
    pub outside_shown: bool,
    pub missing: Vec<Layer>,
    pub sentence: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Logins,
    Web,
    Network,
}

fn shape(rule: u32) -> Shape {
    let groups = super::catalogue::rule(rule).map(|r| r.groups).unwrap_or(&[]);
    if groups.contains(&"web") {
        Shape::Web
    } else if groups.contains(&"network") {
        Shape::Network
    } else {
        Shape::Logins
    }
}

/// The catalogue rules of the nearby cases a family's story shows.
pub(crate) fn nearby_rules(f: &Family) -> Vec<u32> {
    match f.story {
        Story::BreakIn => vec![5720],
        Story::AfterBreakIn => vec![5720, 40112],
        Story::AfterNewLogin => vec![5715],
        Story::AfterProbes => vec![100765, 31151],
        Story::Attack => match shape(f.rule) {
            Shape::Web => vec![31151],
            Shape::Network => vec![100761],
            Shape::Logins => vec![],
        },
        _ => vec![],
    }
}

fn absent(ctx: &mut Ctx, layer: Layer) -> NotShown {
    NotShown::new(layer, if ctx.rng.chance(0.5) { Why::NotKept } else { Why::NotAvailable })
}

fn hours_around(ctx: &mut Ctx, t: i64) -> Vec<u8> {
    let h = (t.rem_euclid(DAY) / 3600) as u8;
    let mut out = vec![h];
    for _ in 0..ctx.rng.range(0, 3) {
        let other = ((i64::from(h) + ctx.rng.range(1, 3) * if ctx.rng.chance(0.5) { 1 } else { 23 }) % 24) as u8;
        if !out.contains(&other) {
            out.push(other);
        }
    }
    out.sort_unstable();
    out
}

fn baseline(t: i64, seen: u64, first_days: Option<i64>, hours: Vec<u8>, routine: Option<u64>) -> BaselineContext {
    BaselineContext {
        same_combination: SameCombination {
            seen,
            first: first_days.map(|d| t - d * DAY),
            last: (seen > 0).then_some(t - DAY),
            hours_utc: hours,
            routine,
        },
        each_part: Vec::new(),
        near_binding: None,
        announced: None,
    }
}

fn item(context: Context, signal: Signal) -> Item {
    Item { context, signal }
}

fn quiet_nearby(ctx: &mut Ctx, s: &Scene) -> Item {
    let accepted = ctx.rng.range(0, 2) as u64;
    let logins = NearbyLogins { accepted, failed: 0, sources: if accepted > 0 { vec![s.inside] } else { vec![] }, first_time_sources: vec![] };
    item(Context::Nearby(NearbyContext { window: (-900, 300), other_cases: vec![], logins: Some(logins), ..NearbyContext::default() }), Signal::Neutral)
}

fn quiet_network(ctx: &mut Ctx) -> Item {
    let records = vec![("conn".into(), ctx.rng.range(4, 120) as u64), ("dns".into(), ctx.rng.range(2, 60) as u64)];
    item(Context::Network(NetworkContext { window: (-900, 300), records, top_remote: vec![], ..NetworkContext::default() }), Signal::Neutral)
}

/// The DNS server's summary of an inside address: an ordinary count and no device claim. It uses
/// no draw of the generator, so every other story and value stays as it was.
fn quiet_dns(s: &Scene) -> Item {
    let queries = s.time.rem_euclid(37) as u64 + 3;
    let dns = DnsContext {
        address: s.inside,
        window: (-600, 300),
        stale: false,
        holder: DnsHolder::Unresolved,
        counts: Some(DnsCounts { queries, nxdomain: 0, servfail: 0 }),
        devices_truncated: false,
    };
    item(Context::Dns(dns), Signal::Neutral)
}

/// The seed kinds the manager may show `explain_context` for.
fn can_explain(kind: SeedKind) -> bool {
    matches!(kind, SeedKind::FileChange | SeedKind::StorageAudit | SeedKind::GatewayEvent)
}

/// The seed kinds a sensor on the machine reports: a case of one can be several lines, and the
/// DNS server's summary of the machine's address can be shown beside it.
fn by_sensor(kind: SeedKind) -> bool {
    !matches!(kind, SeedKind::FlowAlert | SeedKind::StorageAudit | SeedKind::GatewayEvent)
}

/// Leave out, now and then, the layers the stories otherwise always show or never mention. It
/// happens in every story, so a layer's absence says nothing about the answer. In [`Story::Unshown`], the
/// story of what was not shown, it happens more often and such a layer is one of those that
/// would decide (rule 13).
fn leave_out(f: &Family, ctx: &mut Ctx, told: &mut Told) {
    if f.story == Story::Unreadable {
        return;
    }
    let deciding = f.story == Story::Unshown;
    for (layer, why) in [
        (Layer::RulesContext, Why::NotAvailable),
        (Layer::CaseMembers, Why::NotKept),
        (Layer::ExplainContext, Why::NotAvailable),
        (Layer::DnsContext, Why::NotAvailable),
    ] {
        let shown = told.items.iter().any(|i| Some(i.context.kind()) == layer.item());
        let fits = match layer {
            // Something is left to show beside the seed.
            Layer::RulesContext => shown && told.items.len() > 1,
            Layer::ExplainContext => !shown && can_explain(f.kind),
            _ => !shown && by_sensor(f.kind),
        };
        let decides = deciding && layer != Layer::DnsContext;
        if !ctx.rng.chance(if decides { 0.4 } else { 0.1 }) || !fits || (decides && told.missing.len() >= MAX_UNCERTAINTY) {
            continue;
        }
        told.items.retain(|i| Some(i.context.kind()) != layer.item());
        told.not_shown.push(NotShown::new(layer, why));
        if decides {
            told.missing.push(layer);
        }
    }
}

/// `explain_context` of a file the package manager lists: the same file, package and moment
/// either way; when it does not explain the change, one of the things that would is missing.
fn package_explains(ctx: &mut Ctx, s: &Scene, explains: bool) -> (ExplainContext, String) {
    let package = super::file::packaged(s).package;
    let version = format!("{}.{}.{}", ctx.rng.range(1, 9), ctx.rng.range(0, 20), ctx.rng.range(0, 9));
    let patch = ctx.rng.range(1, 8);
    let before = ctx.rng.range(2, 9);
    let action = |at: i64, origin: &str, action: &str, package: &str, old: bool| PackageAction {
        at,
        manager: "dpkg".into(),
        origin: origin.into(),
        action: action.into(),
        package: package.into(),
        old: old.then(|| format!("{version}-{patch}")),
        new: Some(format!("{version}-{}", patch + 1)),
    };
    let upgraded =
        |origin: &str, package: &str| vec![action(-before, origin, "upgrade", package, true), action(1 - before, origin, "configure", package, false)];
    let listed = |matches: bool| PackageDatabase { package: Some(package.into()), packages: None, matches: Some(matches), check: Some("compared".into()) };
    let origin = super::pick(ctx, &["root", "root_file"]);
    let (actions, database, sentence) = if explains {
        let sentence = format!("The package that lists this file was upgraded {before} seconds before, and the content is what the package database records.");
        (upgraded(origin, package), listed(true), sentence)
    } else {
        match ctx.rng.below(4) {
            0 => (
                upgraded(origin, package),
                listed(false),
                format!("The package that lists this file was upgraded {before} seconds before, but the content differs from what the package database records."),
            ),
            1 => (
                upgraded("unverified", package),
                listed(true),
                "A package log names the upgrade of the package that lists this file, but others than root could have written that log.".into(),
            ),
            2 => (
                vec![],
                PackageDatabase { package: None, packages: None, matches: None, check: Some("not_listed".into()) },
                "No package lists this file and no package was changed near this time.".into(),
            ),
            _ => (upgraded(origin, "tzdata"), listed(true), "Another package was upgraded at the time, not the one that lists this file.".into()),
        }
    };
    let log = PackageLog { window: (-120, 10), actions, more: 0, left_out: 0 };
    (ExplainContext { package_log: Some(log), package_database: Some(database), ..ExplainContext::default() }, sentence)
}

/// `explain_context` of a storage event: who did it and how regularly it comes. Both explain it
/// only together.
fn job_explains(ctx: &mut Ctx, s: &Scene, explains: bool) -> (ExplainContext, String) {
    let minutes = [30u64, 60, 120].get(ctx.rng.below(3)).copied().unwrap_or(60);
    let events = ctx.rng.range(12, 60) as u64;
    let rhythm = Rhythm { every_seconds: minutes * 60, for_seconds: minutes * 60 * (events - 1), events };
    let known = |ctx: &mut Ctx, account: &str, user_id: i64, program: &str| Who {
        state: "ok".into(),
        user_id: u32::try_from(user_id).ok(),
        address: Some(s.inside),
        program_note: Some("arguments_dropped".into()),
        account: Some(account.into()),
        program: Some(program.into()),
        session: Some(ctx.rng.range(10, 99).to_string()),
    };
    let (who, rhythm, sentence) = if explains {
        let account = super::pick(ctx, &super::SERVICES);
        let program = super::pick(ctx, &["/usr/local/sbin/pool-sync", "/usr/local/sbin/snapshot-copy", "/usr/local/sbin/usage-export"]);
        let id = ctx.rng.range(3001, 3040);
        let sentence = format!("The storage server's own row says who did it, and the same came every {minutes} minutes, {events} times.");
        (known(ctx, account, id, program), Some(rhythm), sentence)
    } else if ctx.rng.chance(0.5) {
        let account = super::pick(ctx, &super::PEOPLE);
        let id = ctx.rng.range(1001, 1040);
        (known(ctx, account, id, "/usr/bin/python3"), None, "The storage server's own row says who did it, but it repeats on no steady rhythm.".into())
    } else {
        let state = super::pick(ctx, &["not_found", "ambiguous"]);
        let sentence = format!("The same came every {minutes} minutes, {events} times, but who did it is not known.");
        (Who { state: state.into(), ..Who::default() }, Some(rhythm), sentence)
    };
    (ExplainContext { who: Some(who), rhythm, ..ExplainContext::default() }, sentence)
}

/// `explain_context` of a firewall block: its shape (the seed's own ports and addresses agree).
fn reply_explains(explains: bool) -> (ExplainContext, String) {
    let (direction, reason, sentence) = if explains {
        ("reply_like", "well_known_service_port", "It has the shape of a late reply between two of the site's own machines.")
    } else {
        ("not_reply_like", "destination_port_low", "It has the shape of a new try at a service, not of a late reply.")
    };
    let shape = ReplyShape { direction: direction.into(), reason: reason.into() };
    (ExplainContext { reply_shape: Some(shape), ..ExplainContext::default() }, sentence.into())
}

fn history(same: u64, closed: u64, class: &str, agreed: u64, disagreed: u64, reopened: u64) -> Context {
    Context::History(HistoryContext {
        window_days: 90,
        same_kind_here: same,
        would_close: if closed > 0 { vec![(class.into(), closed)] } else { vec![] },
        stayed_open: same - closed,
        owner_agreed: agreed,
        owner_disagreed: disagreed,
        reopened,
        model: vec![],
    })
}

/// What the fixed rules concluded: the never-close reasons the manager adds on its own, and a
/// closing only when there is none.
fn rules(s: &Scene, first: bool, extra: &[&str], close: Option<&str>, actions: &str) -> Context {
    let mut never: Vec<String> = Vec::new();
    if s.rule.level >= 8 {
        never.push("high_or_critical".into());
    }
    if s.machine.protected {
        never.push("protected_machine".into());
    }
    if first {
        never.push("first_appearance".into());
    }
    let watched = matches!(s.kind, SeedKind::FileChange | SeedKind::StorageAudit) && s.rule.groups.iter().any(|g| matches!(*g, "system" | "account"));
    if watched {
        never.push("keys_tasks_services_or_accounts".into());
    }
    never.extend(extra.iter().map(|e| (*e).to_owned()));
    let would_close = if never.is_empty() { close.map(Into::into) } else { None };
    Context::Rules(RulesContext { first_appearance: first, never_close: never, would_close, actions: actions.into() })
}

fn outside_case(at: i64, rule: u32, s: &Scene, outcome: Option<&str>, method: Option<&str>, account: bool) -> NearbyCase {
    let says = super::catalogue::rule(rule).map(|r| r.says).unwrap_or_default();
    NearbyCase {
        at,
        rule: rule.to_string(),
        says: says.into(),
        first_appearance: true,
        outcome: outcome.map(Into::into),
        method: method.map(Into::into),
        program: None,
        source_address: Some(s.attacker),
        address_outside: Some(true),
        account: account.then(|| s.account.clone()),
    }
}

fn nearby(cases: Vec<NearbyCase>, logins: Option<NearbyLogins>) -> Context {
    Context::Nearby(NearbyContext { window: (-900, 300), other_cases: cases, logins, ..NearbyContext::default() })
}

fn attacker_logins(s: &Scene, accepted: u64, failed: u64) -> NearbyLogins {
    NearbyLogins { accepted, failed, sources: vec![s.attacker], first_time_sources: vec![s.attacker] }
}

fn plural(n: u64, one: &str) -> String {
    if n == 1 { one.to_owned() } else { format!("{n} times") }
}

/// Tell the story of `f` around the scene.
// Each story ends by setting its sentence, so the stories read top to bottom.
#[allow(clippy::needless_late_init)]
pub(crate) fn tell(f: &Family, ctx: &mut Ctx, s: &Scene) -> AiResult<Told> {
    let t = s.time;
    let mut items = Vec::new();
    let mut not_shown = Vec::new();
    let mut missing = Vec::new();
    let mut outside_shown = false;
    let sentence;
    match f.story {
        Story::Usual | Story::KnownNoise => {
            let seen = ctx.rng.range(40, 900) as u64;
            let first = ctx.rng.range(45, 400);
            let hours = hours_around(ctx, t);
            let routine = ctx.rng.chance(0.6).then(|| seen - ctx.rng.range(0, (seen / 10) as i64) as u64);
            let mut b = baseline(t, seen, Some(first), hours, routine);
            if ctx.rng.chance(0.5) {
                b.each_part.push(PartSeen { part: "account".into(), seen: seen + ctx.rng.range(0, 400) as u64, first: Some(t - (first + ctx.rng.range(0, 90)) * DAY) });
            }
            items.push(item(Context::Baseline(b), Signal::Normal));
            let shown_history = f.story == Story::KnownNoise || ctx.rng.chance(0.85);
            let same = ctx.rng.range(8, seen.min(300) as i64) as u64;
            let closed = same - ctx.rng.range(0, 2) as u64;
            if shown_history {
                let class = super::pick(ctx, &["routine", "repeat_of_closed"]);
                let agreed = ctx.rng.range(1, closed.min(12) as i64) as u64;
                items.push(item(history(same, closed, class, agreed, 0, 0), Signal::Normal));
            }
            if !shown_history {
                not_shown.push(absent(ctx, Layer::HistoryContext));
            }
            if f.story == Story::KnownNoise {
                let logins = NearbyLogins { accepted: 1, failed: ctx.rng.range(1, 2) as u64, sources: vec![s.source], first_time_sources: vec![] };
                items.push(item(nearby(vec![], Some(logins)), Signal::Normal));
            } else {
                let n = ctx.rng.chance(0.5).then(|| quiet_nearby(ctx, s));
                put(ctx, Layer::NearbyContext, n, &mut items, &mut not_shown);
            }
            let n = ctx.rng.chance(0.3).then(|| quiet_network(ctx));
            put(ctx, Layer::NetworkContext, n, &mut items, &mut not_shown);
            let class = super::pick(ctx, &["routine", "repeat_of_closed"]);
            items.push(item(rules(s, false, &[], Some(class), "none"), Signal::Neutral));
            let since = iso_day(t - first * DAY)?;
            sentence = match (f.story, shown_history) {
                (Story::KnownNoise, _) => format!("The same was seen {seen} times here since {since}; earlier cases like it were closed and a success followed."),
                (_, true) => format!("The same was seen {seen} times here since {since}, and {closed} earlier cases like it were closed."),
                _ => format!("The same was seen {seen} times here since {since}, at the same hours."),
            };
        }
        Story::Announced => {
            let seen = ctx.rng.range(0, 2) as u64;
            let mut b = baseline(t, seen, (seen > 0).then(|| ctx.rng.range(30, 200)), vec![], Some(0));
            let reason = super::pick(ctx, &["upgrade", "maintenance", "config_change"]);
            let app = super::pick(ctx, &super::APPS);
            let text = match reason {
                "upgrade" => format!("upgrade {app} to {}.{}", ctx.rng.range(1, 9), ctx.rng.range(0, 20)),
                "maintenance" => format!("monthly updates on {}", s.machine.name),
                _ => format!("new settings for {app}"),
            };
            let file = s.kind == SeedKind::FileChange;
            b.announced = Some(Announced {
                marker: "announced".into(),
                reason: Some(reason.into()),
                window: Some((t - ctx.rng.range(300, 1800), t + ctx.rng.range(600, 3600))),
                new_hash_matches: file.then_some(true),
                owner_reason: Some(ctx.free("owner_reason", &text)),
            });
            items.push(item(Context::Baseline(b), Signal::Normal));
            if file && ctx.rng.chance(0.5) {
                let count = ctx.rng.range(2, 5) as u64;
                let members = (1..count)
                    .map(|k| Member {
                        at: -(k as i64) * ctx.rng.range(2, 30),
                        part: "file change".into(),
                        rule: f.rule.to_string(),
                        path: Some(ctx.free("member.path", &format!("/opt/{app}/lib/lib{app}.so.{k}"))),
                    })
                    .collect();
                let c = CaseMembers { count, first: t - 120, last: t, members, announced: Some(count) };
                items.push(item(Context::CaseMembers(c), Signal::Normal));
            }
            let h = ctx.rng.chance(0.5).then(|| {
                let same = ctx.rng.range(1, 6) as u64;
                item(history(same, same, "routine", ctx.rng.range(0, same as i64) as u64, 0, 0), Signal::Normal)
            });
            put(ctx, Layer::HistoryContext, h, &mut items, &mut not_shown);
            let n = ctx.rng.chance(0.5).then(|| quiet_nearby(ctx, s));
            put(ctx, Layer::NearbyContext, n, &mut items, &mut not_shown);
            not_shown.push(absent(ctx, Layer::NetworkContext));
            let close = ctx.rng.chance(0.4).then_some("routine");
            items.push(item(rules(s, false, &[], close, "none"), Signal::Neutral));
            let words = match reason {
                "upgrade" => "an upgrade",
                "maintenance" => "maintenance",
                _ => "a settings change",
            };
            sentence = if file {
                format!("It falls inside a change window announced for {words}, and the new content matches the announcement.")
            } else {
                format!("It falls inside a change window announced for {words}.")
            };
        }
        Story::Explained | Story::Unexplained => {
            // Beside the explanation the two stories show the same, so it alone decides.
            let explains = f.story == Story::Explained;
            let (explain, says) = match s.kind {
                SeedKind::StorageAudit => job_explains(ctx, s, explains),
                SeedKind::GatewayEvent => reply_explains(explains),
                _ => package_explains(ctx, s, explains),
            };
            if by_sensor(s.kind) {
                let seen = ctx.rng.range(1, 5) as u64;
                let first = ctx.rng.range(60, 300);
                items.push(item(Context::Baseline(baseline(t, seen, Some(first), vec![], Some(0))), Signal::Neutral));
                let h = ctx.rng.chance(0.6).then(|| item(history(seen, 0, "routine", 0, 0, 0), Signal::Neutral));
                put(ctx, Layer::HistoryContext, h, &mut items, &mut not_shown);
                let n = ctx.rng.chance(0.6).then(|| quiet_nearby(ctx, s));
                put(ctx, Layer::NearbyContext, n, &mut items, &mut not_shown);
                not_shown.push(absent(ctx, Layer::NetworkContext));
            } else {
                // The manager fills none of these for a storage or gateway case.
                for layer in [Layer::BaselineContext, Layer::HistoryContext, Layer::NearbyContext] {
                    not_shown.push(NotShown::new(layer, Why::NotAvailable));
                }
                if !explains {
                    missing.extend([Layer::BaselineContext, Layer::HistoryContext]);
                }
                let n = (s.kind == SeedKind::GatewayEvent && ctx.rng.chance(0.6)).then(|| quiet_network(ctx));
                put(ctx, Layer::NetworkContext, n, &mut items, &mut not_shown);
            }
            items.push(item(Context::Explain(explain), if explains { Signal::Normal } else { Signal::Worry }));
            items.push(item(rules(s, false, &[], None, "none"), Signal::Neutral));
            sentence = says;
        }
        Story::FirstTime | Story::Differs => {
            let mut b = baseline(t, 0, None, vec![], Some(0));
            let differs = differing_part(ctx, s.kind);
            if f.story == Story::Differs {
                b.near_binding =
                    Some(NearBinding { kind: binding_kind(s.kind).into(), matched: vec!["machine".into(), "account".into()], differs: vec![differs.into()] });
            } else if ctx.rng.chance(0.5) {
                b.each_part.push(PartSeen { part: "account".into(), seen: 0, first: None });
            }
            items.push(item(Context::Baseline(b), Signal::Worry));
            let h = ctx.rng.chance(0.4).then(|| item(history(0, 0, "routine", 0, 0, 0), Signal::Neutral));
            put(ctx, Layer::HistoryContext, h, &mut items, &mut not_shown);
            let n = ctx.rng.chance(0.6).then(|| quiet_nearby(ctx, s));
            put(ctx, Layer::NearbyContext, n, &mut items, &mut not_shown);
            let n = ctx.rng.chance(0.3).then(|| quiet_network(ctx));
            put(ctx, Layer::NetworkContext, n, &mut items, &mut not_shown);
            let first = f.story == Story::FirstTime;
            items.push(item(rules(s, first, &[], None, "none"), Signal::Neutral));
            sentence = if first {
                super::pick(ctx, &["This combination was never seen on this machine before.", "Nothing like it was seen on this machine before."]).into()
            } else {
                format!("It is close to a usual pattern here, but its {} differs.", part_words(differs))
            };
        }
        Story::Reopened => {
            let seen = ctx.rng.range(2, 8) as u64;
            items.push(item(Context::Baseline(baseline(t, seen, Some(ctx.rng.range(10, 60)), vec![], Some(0))), Signal::Neutral));
            let same = ctx.rng.range(4, 15) as u64;
            let (reopened, disagreed) = (ctx.rng.range(1, 3) as u64, ctx.rng.range(1, 2) as u64);
            items.push(item(history(same, same - 1, "repeat_of_closed", ctx.rng.range(0, 2) as u64, disagreed, reopened), Signal::Worry));
            let n = ctx.rng.chance(0.5).then(|| quiet_nearby(ctx, s));
            put(ctx, Layer::NearbyContext, n, &mut items, &mut not_shown);
            not_shown.push(absent(ctx, Layer::NetworkContext));
            items.push(item(rules(s, false, &["reopened_before"], None, "none"), Signal::Neutral));
            sentence = format!(
                "Earlier cases like it were reopened {}, and the owner disagreed with a closing {}.",
                plural(reopened, "once"),
                plural(disagreed, "once")
            );
        }
        Story::Unshown => {
            for layer in [Layer::BaselineContext, Layer::HistoryContext] {
                not_shown.push(absent(ctx, layer));
                missing.push(layer);
            }
            items.push(quiet_nearby(ctx, s));
            let n = ctx.rng.chance(0.3).then(|| quiet_network(ctx));
            put(ctx, Layer::NetworkContext, n, &mut items, &mut not_shown);
            items.push(quiet_dns(s));
            items.push(item(rules(s, false, &[], None, "none"), Signal::Neutral));
            sentence = "How often this happens here and how earlier cases ended were not shown.".into();
        }
        Story::Unreadable => {
            for layer in [Layer::BaselineContext, Layer::HistoryContext, Layer::NearbyContext] {
                not_shown.push(NotShown::new(layer, Why::NotAvailable));
            }
            not_shown.push(NotShown::new(Layer::NetworkContext, Why::NotKept));
            items.push(item(rules(s, false, &[], None, "none"), Signal::Neutral));
            sentence = String::new();
        }
        Story::BreakIn | Story::AfterBreakIn | Story::AfterNewLogin | Story::AfterProbes | Story::Attack | Story::Traffic | Story::NetHarm => {
            outside_shown = f.story != Story::Traffic && f.story != Story::NetHarm;
            let m = ctx.rng.range(2, 12);
            let n = ctx.rng.range(25, 400) as u64;
            let mut network = None;
            let near = match (f.story, shape(f.rule)) {
                (Story::BreakIn, _) => Some(nearby(vec![outside_case(-m * 60 - 40, 5720, s, Some("failed"), Some("password"), false)], Some(attacker_logins(s, 1, n)))),
                (Story::AfterBreakIn, _) => Some(nearby(
                    vec![
                        outside_case(-m * 60 - ctx.rng.range(120, 300), 5720, s, Some("failed"), Some("password"), false),
                        outside_case(-m * 60, 40112, s, Some("accepted"), Some("password"), true),
                    ],
                    Some(attacker_logins(s, 1, n)),
                )),
                (Story::AfterNewLogin, _) => {
                    let method = super::pick(ctx, &["publickey", "password"]);
                    Some(nearby(vec![outside_case(-m * 60, 5715, s, Some("accepted"), Some(method), true)], Some(attacker_logins(s, 1, 0))))
                }
                (Story::AfterProbes, _) | (Story::Attack, Shape::Web) => {
                    network = Some(vec![("http".to_owned(), n * 3)]);
                    let mut cases = vec![outside_case(-m * 60, 31151, s, None, None, false)];
                    if f.story == Story::AfterProbes {
                        cases.insert(0, outside_case(-m * 60 - 90, 100765, s, None, None, false));
                    }
                    Some(nearby(cases, None))
                }
                (Story::Attack, Shape::Network) => Some(nearby(vec![outside_case(-ctx.rng.range(5, 90), 100761, s, None, None, false)], None)),
                (Story::Attack, Shape::Logins) => Some(nearby(vec![], Some(attacker_logins(s, 0, n)))),
                (Story::Traffic, _) => {
                    network = Some(vec![("conn".into(), n * 4), ("tls".into(), n * 3), ("upload_mb".into(), ctx.rng.range(400, 9000) as u64)]);
                    Some(quiet_nearby(ctx, s).context)
                }
                _ => {
                    network = Some(vec![("conn".into(), n), ("tls".into(), n / 2)]);
                    None
                }
            };
            let mut b = baseline(t, 0, None, vec![], Some(0));
            if f.story.seed_outside() {
                b.each_part.push(PartSeen { part: "source_address".into(), seen: 0, first: None });
            }
            if f.story == Story::NetHarm {
                not_shown.push(absent(ctx, Layer::BaselineContext));
            } else {
                items.push(item(Context::Baseline(b), Signal::Worry));
            }
            not_shown.push(absent(ctx, Layer::HistoryContext));
            let near_signal = if f.story == Story::Traffic { Signal::Neutral } else { Signal::Worry };
            let near = near.map(|c| item(c, near_signal));
            put(ctx, Layer::NearbyContext, near, &mut items, &mut not_shown);
            let top = if f.story == Story::Traffic { vec![super::outside(ctx), s.attacker] } else { vec![s.attacker] };
            let net = network.map(|records| item(Context::Network(NetworkContext { window: (-900, 300), records, top_remote: top, ..NetworkContext::default() }), Signal::Worry));
            put(ctx, Layer::NetworkContext, net, &mut items, &mut not_shown);
            let actions = if outside_shown { super::pick(ctx, &["none", "would_block_address"]) } else { "none" };
            items.push(item(rules(s, true, &[], None, actions), Signal::Neutral));
            let a = s.attacker;
            sentence = match (f.story, shape(f.rule)) {
                (Story::BreakIn, _) => format!("It followed {n} failed logins from the same outside address within minutes."),
                (Story::AfterBreakIn, _) => format!("It came {m} minutes after {n} failed logins and then an accepted one from outside address {a}."),
                (Story::AfterNewLogin, _) => format!("It came {m} minutes after a first-ever login from outside address {a}."),
                (Story::AfterProbes, _) => format!("It came {m} minutes after many web probes from outside address {a}."),
                (Story::Attack, Shape::Web) => format!("Outside address {a}, never seen here, drew {} error answers within minutes.", n * 3),
                (Story::Attack, Shape::Network) => format!("Outside address {a}, never seen here, kept probing within seconds."),
                (Story::Attack, Shape::Logins) => format!("Outside address {a}, never seen here, failed {n} logins within minutes."),
                (Story::Traffic, _) => format!("Within minutes this machine sent data out over {} connections to outside addresses.", n * 4),
                _ => format!("Network records show {n} connections to outside address {a} in the same window."),
            };
        }
    }
    let mut told = Told { items, not_shown, outside_shown, missing, sentence };
    leave_out(f, ctx, &mut told);
    Ok(told)
}

/// The item when there is one, otherwise the layer named in `not_shown`.
fn put(ctx: &mut Ctx, layer: Layer, it: Option<Item>, items: &mut Vec<Item>, not_shown: &mut Vec<NotShown>) {
    match it {
        Some(i) => items.push(i),
        None => not_shown.push(absent(ctx, layer)),
    }
}

fn binding_kind(kind: SeedKind) -> &'static str {
    match kind {
        SeedKind::Login => "ssh_login",
        SeedKind::PrivilegeChange => "admin_sudo",
        SeedKind::ProgramStart => "scheduled_program",
        SeedKind::FileChange => "package_files",
        _ => "usual_source",
    }
}

fn differing_part(ctx: &mut Ctx, kind: SeedKind) -> &'static str {
    match kind {
        SeedKind::Login | SeedKind::StorageAudit => super::pick(ctx, &["source_address", "hours"]),
        SeedKind::PrivilegeChange => super::pick(ctx, &["command", "run_as"]),
        SeedKind::ProgramStart => super::pick(ctx, &["command", "program"]),
        SeedKind::FileChange => "path",
        _ => "source_address",
    }
}

fn part_words(part: &str) -> &'static str {
    match part {
        "source_address" => "source address",
        "hours" => "hour of day",
        "command" => "command",
        "run_as" => "run-as account",
        "program" => "program",
        _ => "path",
    }
}
