//! Independently authored replay/shadow IR. No deployment or response interface.
//!
//! Clock: [`RuleEngine::evaluate`] takes caller-injected manager processing-wall seconds,
//! in admission order. Source timestamps NEVER drive its compatibility windows. Rollback
//! is rejected before mutation (intentional safety difference). The program plan's
//! event-time clock with a bounded reorder window is a separate, opt-in entry point
//! ([`RuleEngine::with_event_time`], [`RuleEngine::submit`]; see `event_time`), never
//! silently substituted for the compatibility path.
use crate::Error;
use regex::bytes::{Regex, RegexBuilder};
use std::borrow::Cow;
use std::collections::BTreeMap;

mod event_time;
mod state;
pub use event_time::*;
pub use state::*;

pub const RULE_EVENT_BYTES: usize = 16 * 1024;
pub const HISTORY_CAP: usize = 192;
/// Keys one rule may hold for ONE machine (asset). A key is the machine plus the rule's
/// "same" field values. At the bound that machine's least useful key of the rule gives way.
pub const HISTORY_KEYS_PER_RULE: usize = 32;
/// Keys one rule may hold over all machines. At the bound the machine holding the most keys
/// of the rule gives one up. Memory is bounded by the record and byte totals, not by this.
pub const HISTORY_KEYS_PER_RULE_ALL_ASSETS: usize = 1024;
pub const HISTORY_TOTAL_CAP: usize = 4096;
/// Conservative charged heap budget; includes map nodes and string allocations.
pub const HISTORY_BYTES: usize = 2 * 1024 * 1024;
pub const HISTORY_KEY_BYTES: usize = 32 * 1024;
/// A `different` value longer than this is kept in history as its digest.
const DIFFERENT_BYTES: usize = 256;
const DIGEST_PREFIX: &str = "sha256:";
pub const FIRST_SEEN_CAP: usize = 192;
pub const FIRST_SEEN_BYTES: usize = 64 * 1024;
pub const CORPUS_CAP: usize = 256;
/// Longest window an [`Predicate::IfMatched`] clause may look back, in seconds.
pub const IF_MATCHED_MAX_SECONDS: u64 = 86_400;

/// Borrowed, normalized input. Asset comes from authenticated admission, not fields.
#[derive(Clone, Debug)]
pub struct RuleEvent<'a> {
    pub asset: &'a str,
    pub fields: BTreeMap<&'a str, &'a str>,
}
impl RuleEvent<'_> {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        let bytes = self
            .fields
            .iter()
            .try_fold(self.asset.len(), |n, (k, v)| n.checked_add(k.len())?.checked_add(v.len()))
            .ok_or(Error::Boundary)?;
        if self.asset.is_empty()
            || self.asset.len() > 128
            || self.fields.len() > 32
            || self.fields.keys().any(|k| k.len() > 128)
            || bytes > RULE_EVENT_BYTES
        {
            return Err(Error::Boundary);
        }
        Ok(())
    }
}
#[derive(Clone, Debug)]
pub enum Predicate {
    Equal(&'static str, &'static str),
    Pattern(&'static str, Regex),
    /// Metadata assigned by the rule author, never by an event field.
    Category(&'static str),
    Group(&'static str),
    CurrentGroup(&'static str),
    GroupFrequency {
        group: &'static str,
        count: usize,
        seconds: u64,
        same: Vec<&'static str>,
    },
    FirstSeen,
    ResolvedUser(Regex),
    /// SpudGuard addition: like [`Predicate::ResolvedUser`] (`dstuser`, else `srcuser`) and,
    /// when neither is present, the member `user`. Used by the failed-switch-to-root rule.
    SwitchedUser(Regex),
    MinBytes(&'static str, usize),
    /// Fires only when rule `rule` was the final selected match of an EARLIER event of the
    /// same asset no more than `seconds` before this one (inclusive), with equal raw values
    /// for every `same` field (each must be present in both). The earlier match is not
    /// consumed: several later events may each rely on it. The earlier event must have been
    /// a positive (level > 0) final terminal, like every history seed. Bounds: `rule` must
    /// be authored before this rule, `1..=IF_MATCHED_MAX_SECONDS`, at most 16 `same` fields,
    /// one such clause per rule, and never together with `frequency` or `GroupFrequency`.
    IfMatched {
        rule: u32,
        seconds: u64,
        same: Vec<&'static str>,
    },
}
impl Predicate {
    /// Only author-controlled patterns enter the IR. Size and DFA budgets are fixed.
    pub fn pattern(field: &'static str, authored: &str) -> Result<Self, Error> {
        if authored.len() > 4096 {
            return Err(Error::InvalidLimits);
        }
        let re = RegexBuilder::new(authored)
            .unicode(false)
            .size_limit(256 * 1024)
            .dfa_size_limit(256 * 1024)
            .build()
            .map_err(|_| Error::InvalidLimits)?;
        Ok(Self::Pattern(field, re))
    }
    fn matches(&self, e: &RuleEvent<'_>) -> bool {
        match self {
            Self::Category(expected) => {
                let category = e.fields.get("category").copied().or_else(|| match e.fields.get("decoder").copied() {
                    Some("firewall") => Some("firewall"),
                    Some("web-log") => Some("web-log"),
                    Some("ossec") => Some("ossec"),
                    Some("su" | "sudo" | "pam" | "sshd" | "auditd" | "unix_chkpwd") => Some("syslog"),
                    _ => None,
                });
                category == Some(*expected)
            }
            Self::Group(_)
            | Self::CurrentGroup(_)
            | Self::GroupFrequency { .. }
            | Self::FirstSeen
            | Self::IfMatched { .. } => true,
            Self::ResolvedUser(re) => {
                e.fields.get("dstuser").or_else(|| e.fields.get("srcuser")).is_some_and(|v| re.is_match(v.as_bytes()))
            }
            Self::SwitchedUser(re) => e
                .fields
                .get("dstuser")
                .or_else(|| e.fields.get("srcuser"))
                .or_else(|| e.fields.get("user"))
                .is_some_and(|v| re.is_match(v.as_bytes())),
            Self::Equal(k, v) => e.fields.get(k).is_some_and(|s| s == v),
            // The exact name first: a member that differs only in case must not shadow it.
            // A name present only in another case still matches.
            Self::Pattern(k, re) => e
                .fields
                .get(k)
                .or_else(|| e.fields.iter().find(|(name, _)| name.eq_ignore_ascii_case(k)).map(|(_, v)| v))
                .is_some_and(|s| re.is_match(s.as_bytes())),
            Self::MinBytes(k, n) => e.fields.get(k).is_some_and(|s| s.len() >= *n),
        }
    }
}
#[derive(Clone, Debug)]
pub struct Frequency {
    pub seed: u32,
    pub count: usize,
    pub seconds: u64,
    pub same: Vec<&'static str>,
    pub different: Vec<&'static str>,
}
#[derive(Clone, Debug)]
pub struct TypedRule {
    pub id: u32,
    pub revision: u16,
    pub level: u8,
    /// OR attachment points, in authored installation order. No arbitrary XML.
    pub parents: Vec<u32>,
    pub predicates: Vec<Predicate>,
    pub frequency: Option<Frequency>,
    pub ignore_seconds: u64,
    pub no_log: bool,
    pub no_alert: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleMatch {
    pub id: u32,
    pub level: u8,
    pub log: bool,
}
/// Keys one consuming rule gave up or refused because a key bound or the history totals
/// were reached. Times are on the clock the engine counts on (processing seconds for
/// [`RuleEngine::evaluate`], event seconds for the event-time path).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistoryKeyLoss {
    /// Keys given up for another key (each of their records is also in `history_evictions`).
    pub given_up: u64,
    /// New keys refused (one record each, also in `history_evictions`).
    pub refused: u64,
    /// Second of the latest loss.
    pub last_second: u64,
    /// Until this second the rule may still be missing what it lost: the latest loss plus the
    /// rule's longest counting window. See [`RuleEngine::rules_losing_keys`].
    pub until: u64,
}
/// One distinct retained key: consuming rule, machine and "same" field values.
struct KeyInfo {
    owner: u32,
    /// Index of its oldest retained record (the key's identity for give-up).
    rep: usize,
    /// Records after the newest one already consumed by a firing of `owner`.
    useful: usize,
    /// Event time of its newest record.
    newest: u64,
}
#[derive(Clone)]
struct History {
    owner: u32,
    expires: u64,
    charge: usize,
    asset: String,
    fields: BTreeMap<String, String>,
    sid: u32,
    time: u64,
    marked: u8,
    /// Event-time stream of the event that made it ([`LANE_UNKNOWN`] when restored).
    lane: u8,
    groups: Vec<&'static str>,
}
const _: () = assert!(std::mem::size_of::<History>() <= 128);
/// The form in which a `different` value is kept and compared: itself, or its digest when it is
/// long. Only whether two are equal matters, and whoever sends the events chooses the value: kept
/// whole, a few long ones filled their key's byte budget and pushed out the records the rule needs,
/// so it never fired. A value that already reads as a digest is digested too, so that no value is
/// kept as another one's digest.
fn different_value(value: &str) -> Cow<'_, str> {
    if value.len() <= DIFFERENT_BYTES && !value.starts_with(DIGEST_PREFIX) {
        return Cow::Borrowed(value);
    }
    Cow::Owned(format!("{DIGEST_PREFIX}{}", spud_proto::digest::sha256_hex(value.as_bytes())))
}
/// The stream of a history record that was restored from a snapshot (not saved).
const LANE_UNKNOWN: u8 = u8::MAX;
impl History {
    #[allow(clippy::too_many_arguments)]
    fn new(
        owner: u32,
        expires: u64,
        asset: String,
        fields: BTreeMap<String, String>,
        sid: u32,
        time: u64,
        marked: u8,
        lane: u8,
        groups: Vec<&'static str>,
    ) -> Self {
        let charge = 512
            + asset.len()
            + fields.iter().map(|(k, v)| 1024 + k.len() + v.len()).sum::<usize>()
            + groups.len() * 16;
        Self { owner, expires, charge, asset, fields, sid, time, marked, lane, groups }
    }
}

pub struct RuleEngine {
    rules: Vec<TypedRule>,
    history: Vec<History>,
    ignored: BTreeMap<u32, u64>,
    now: Option<u64>,
    /// Capacity loss is explicit; caller must retain coverage-degraded evidence.
    pub coverage_gaps: u64,
    /// Loss attributed to the consuming stateful rule, in records (including rejected keys
    /// and every record of a key given up).
    pub history_evictions: BTreeMap<u32, u64>,
    /// Keys given up or refused, per consuming rule (see [`HistoryKeyLoss`]). Not saved:
    /// restarts at zero, while `history_evictions` and `coverage_gaps` carry on.
    pub key_losses: BTreeMap<u32, HistoryKeyLoss>,
    current_mark: u8,
    first_seen: Vec<Vec<Vec<u8>>>,
    first_seen_bytes: usize,
    pub first_seen_evictions: u64,
    current_first: bool,
    legacy_fts: bool,
    /// False while a late event-time event is evaluated: no stateful clause may read or
    /// write counting state (history, first-seen, cooldowns).
    counting: bool,
    /// Present only on an engine built with [`RuleEngine::with_event_time`].
    event: Option<EventClock>,
    /// The stream of the event-time event being evaluated now (counting only).
    lane: Option<u8>,
    /// Event time: the last [`COOLDOWN_STAMPS`] firing times of each cooldown rule, so an
    /// event of a named stream judged out of order still sees a firing near its own time.
    /// Not saved (the snapshot keeps the newest firing per rule, as before).
    stamps: BTreeMap<u32, Vec<u64>>,
}
/// How the history window treats one retained record for the current event.
enum Step {
    Skip,
    Stop,
    Use,
}
impl RuleEngine {
    pub fn new(rules: Vec<TypedRule>) -> Result<Self, Error> {
        if rules.is_empty() || rules.len() > CORPUS_CAP {
            return Err(Error::InvalidLimits);
        }
        let mut ids = Vec::new();
        for r in &rules {
            if r.level > 15
                || r.revision == 0
                || ids.contains(&r.id)
                || r.parents.len() > 16
                || r.predicates.len() > 32
                || r.predicates.iter().any(|p| matches!(p, Predicate::GroupFrequency { count, same, .. } if *count < 2 || *count > 9999 || same.len() > 16))
                || r.parents.iter().any(|p| !ids.contains(p))
                || !if_matched_valid(r, &ids)
                || same_and_different(r)
                || r.frequency.as_ref().is_some_and(|f| {
                    f.count < 2 || f.count > 9999 || f.same.len() + f.different.len() > 16 || !ids.contains(&f.seed)
                })
            {
                return Err(Error::InvalidLimits);
            }
            ids.push(r.id);
        }
        Ok(Self {
            rules,
            history: Vec::with_capacity(HISTORY_TOTAL_CAP),
            ignored: BTreeMap::new(),
            now: None,
            coverage_gaps: 0,
            history_evictions: BTreeMap::new(),
            key_losses: BTreeMap::new(),
            current_mark: 0,
            first_seen: Vec::new(),
            first_seen_bytes: 0,
            first_seen_evictions: 0,
            current_first: false,
            legacy_fts: false,
            counting: true,
            event: None,
            lane: None,
            stamps: BTreeMap::new(),
        })
    }
    /// The longest window of any counting clause: frequency, group frequency, if-matched
    /// and cooldown seconds.
    fn counting_span(&self) -> u64 {
        self.rules
            .iter()
            .flat_map(|r| {
                let clauses = r.predicates.iter().map(|p| match p {
                    Predicate::GroupFrequency { seconds, .. } | Predicate::IfMatched { seconds, .. } => *seconds,
                    _ => 0,
                });
                clauses.chain([r.frequency.as_ref().map_or(0, |f| f.seconds), r.ignore_seconds])
            })
            .max()
            .unwrap_or(0)
    }
    /// True while a named event-time stream's event is being evaluated.
    fn named(&self) -> bool {
        self.lane.is_some_and(|l| l != 0)
    }
    /// Opt-in bounded legacy rendering; TypedV1 (default) preserves tuple boundaries.
    pub fn with_legacy_fts(mut self) -> Self {
        self.legacy_fts = true;
        self
    }
    pub fn first_seen_len(&self) -> usize {
        self.first_seen.len()
    }
    fn fts_key(&self, e: &RuleEvent<'_>) -> Option<Vec<Vec<u8>>> {
        self.fts_key_fields(&e.fields)
    }
    fn fts_key_fields(&self, fields: &BTreeMap<&str, &str>) -> Option<Vec<Vec<u8>>> {
        if fields.get("fts.eligible") != Some(&"true") {
            return None;
        }
        let decoder = *fields.get("decoder")?;
        let keys = match decoder {
            "sudo" | "su" => ["decoder", "srcuser", "location"],
            "ossec" => ["decoder", "location", "extra_data"],
            _ => return None,
        };
        let tuple: Option<Vec<Vec<u8>>> =
            keys.iter().map(|k| fields.get(k).filter(|v| !v.is_empty()).map(|v| v.as_bytes().to_vec())).collect();
        let tuple = tuple?;
        if self.legacy_fts {
            let mut rendered = tuple.join(&b' ');
            rendered.truncate(256);
            Some(vec![rendered])
        } else {
            Some(tuple)
        }
    }
    /// Insert a new first-seen tuple with the FIFO cap and byte budget. Every eviction is
    /// counted as a first-seen eviction and a coverage gap. Returns the number evicted.
    fn admit_first_seen(&mut self, key: Vec<Vec<u8>>) -> u64 {
        let bytes: usize = key.iter().map(Vec::len).sum();
        let mut evicted_count = 0;
        while self.first_seen.len() >= FIRST_SEEN_CAP || self.first_seen_bytes + bytes > FIRST_SEEN_BYTES {
            if self.first_seen.is_empty() {
                break;
            }
            let evicted = self.first_seen.remove(0);
            self.first_seen_bytes -= evicted.iter().map(Vec::len).sum::<usize>();
            self.first_seen_evictions = self.first_seen_evictions.saturating_add(1);
            self.coverage_gaps = self.coverage_gaps.saturating_add(1);
            evicted_count += 1;
        }
        self.first_seen_bytes += bytes;
        self.first_seen.push(key);
        evicted_count
    }
    pub fn rules(&self) -> &[TypedRule] {
        &self.rules
    }
    pub fn history_len(&self) -> usize {
        self.history.len()
    }
    /// Compatibility entry point: processing-wall seconds, never backwards. Refused
    /// (`InvalidLimits`) on an engine built for event time, so the two clocks never mix.
    pub fn evaluate(&mut self, event: &RuleEvent<'_>, processing_seconds: u64) -> Result<Option<RuleMatch>, Error> {
        if self.event.is_some() {
            return Err(Error::InvalidLimits);
        }
        event.validate()?;
        if processing_seconds > i64::MAX as u64 || self.now.is_some_and(|n| processing_seconds < n) {
            return Err(Error::MonotonicRegression);
        }
        self.now = Some(processing_seconds);
        self.history.retain(|h| processing_seconds <= h.expires);
        self.decide(event, processing_seconds, true)
    }
    /// One rule-tree decision at `now`. With `counting` false (a late event-time event)
    /// first-seen, frequency, group frequency, if-matched and cooldowns are neither read
    /// nor written, and the match is not retained; only stateless clauses can match.
    fn decide(&mut self, event: &RuleEvent<'_>, now: u64, counting: bool) -> Result<Option<RuleMatch>, Error> {
        self.current_mark = 0;
        self.current_first = false;
        self.counting = counting;
        if counting {
            let key = self.fts_key(event);
            self.current_first = key.as_ref().is_some_and(|k| !self.first_seen.contains(k));
            if self.current_first
                && let Some(key) = key
            {
                self.admit_first_seen(key);
            }
        }
        let selected = self.walk(None, event, now, 0);
        self.counting = true;
        let selected = selected?;
        if counting && let Some(m) = selected.filter(|m| m.level > 0) {
            self.retain_match(event, m, now);
        }
        Ok(selected)
    }
    /// The compatibility path relies on history being globally time ordered and breaks
    /// at the first expired record before looking at the asset. The event-time path keeps
    /// each asset's records in its own event-time order, so it filters by asset first and
    /// ignores a record stamped after the event being judged.
    fn step(&self, h: &History, asset: &str, now: u64, seconds: u64) -> Step {
        if self.event.is_some() {
            if h.asset != asset || h.time > now {
                return Step::Skip;
            }
            if now - h.time > seconds {
                return Step::Stop;
            }
            return Step::Use;
        }
        if now.saturating_sub(h.time) > seconds {
            return Step::Stop;
        }
        if h.asset != asset {
            return Step::Skip;
        }
        Step::Use
    }
    pub fn history_bytes(&self) -> usize {
        self.history.iter().map(|h| h.charge).sum()
    }
    fn lost(&mut self, owner: u32) {
        let count = self.history_evictions.entry(owner).or_default();
        *count = count.saturating_add(1);
        self.coverage_gaps = self.coverage_gaps.saturating_add(1);
    }
    fn retain_match(&mut self, e: &RuleEvent<'_>, m: RuleMatch, now: u64) {
        let groups: Vec<_> = self
            .rules
            .iter()
            .find(|r| r.id == m.id)
            .into_iter()
            .flat_map(|r| &r.predicates)
            .filter_map(|p| if let Predicate::Group(g) = p { Some(*g) } else { None })
            .collect();
        // Retain only the same/different fields consumed by a correlation.
        for index in 0..self.rules.len() {
            let Some(rule) = self.rules.get(index) else { continue };
            let owner = rule.id;
            let mut same: Vec<&'static str> = Vec::new();
            let mut fields: Vec<&'static str> = Vec::new();
            let mut seconds = None;
            if let Some(f) = &rule.frequency
                && f.seed == m.id
            {
                same.extend(&f.same);
                fields.extend(&f.different);
                seconds = Some(f.seconds);
            }
            for pred in &rule.predicates {
                if let Predicate::GroupFrequency { group, seconds: window, same: keys, .. } = pred
                    && groups.contains(group)
                {
                    same.extend(keys);
                    seconds = Some(seconds.unwrap_or(0).max(*window));
                }
                if let Predicate::IfMatched { rule: earlier, seconds: window, same: keys } = pred
                    && *earlier == m.id
                {
                    same.extend(keys);
                    seconds = Some(seconds.unwrap_or(0).max(*window));
                }
            }
            let Some(seconds) = seconds else { continue };
            if same.iter().any(|k| !e.fields.contains_key(*k)) {
                continue;
            }
            fields.extend(&same);
            fields.sort_unstable();
            fields.dedup();
            let new = History::new(
                owner,
                now.saturating_add(seconds),
                e.asset.to_owned(),
                fields
                    .into_iter()
                    .filter_map(|k| {
                        let value = *e.fields.get(k)?;
                        let kept = if same.contains(&k) { Cow::Borrowed(value) } else { different_value(value) };
                        Some((k.to_string(), kept.into_owned()))
                    })
                    .collect(),
                m.id,
                now,
                self.current_mark,
                self.lane.unwrap_or(0),
                groups.clone(),
            );
            let sorted = self.named();
            self.admit_history(owner, &same, new, sorted);
        }
    }
    /// Count one key given up (`refused` false) or refused for `owner` at `at`.
    fn key_lost(&mut self, owner: u32, at: u64, refused: bool) {
        let window = self.owner_window(owner);
        let loss = self.key_losses.entry(owner).or_default();
        if refused {
            loss.refused = loss.refused.saturating_add(1);
        } else {
            loss.given_up = loss.given_up.saturating_add(1);
        }
        loss.last_second = loss.last_second.max(at);
        loss.until = loss.until.max(at.saturating_add(window));
    }
    /// Rules that gave up or refused a history key recently enough that their counts at
    /// `now` may be missing what was lost ("this rule is not seeing everything"). `now` is on
    /// the clock the engine counts on; see [`HistoryKeyLoss::until`].
    pub fn rules_losing_keys(&self, now: u64) -> Vec<u32> {
        self.key_losses.iter().filter(|(_, l)| l.until >= now).map(|(id, _)| *id).collect()
    }
    /// Longest counting window of a consuming rule (frequency, group frequency, if-matched).
    fn owner_window(&self, owner: u32) -> u64 {
        let Some(rule) = self.rules.iter().find(|r| r.id == owner) else { return 0 };
        let clauses = rule.predicates.iter().map(|p| match p {
            Predicate::GroupFrequency { seconds, .. } | Predicate::IfMatched { seconds, .. } => *seconds,
            _ => 0,
        });
        clauses.chain(rule.frequency.as_ref().map(|f| f.seconds)).max().unwrap_or(0)
    }
    /// Prior records a key of `owner` needs before the rule can fire (at least 1).
    fn owner_need(&self, owner: u32) -> usize {
        let Some(rule) = self.rules.iter().find(|r| r.id == owner) else { return 1 };
        let clauses = rule.predicates.iter().map(|p| match p {
            Predicate::GroupFrequency { count, .. } => count.saturating_sub(1),
            Predicate::IfMatched { .. } => 1,
            _ => 0,
        });
        clauses.chain(rule.frequency.as_ref().map(|f| f.count.saturating_sub(1))).max().unwrap_or(1).max(1)
    }
    /// The distinct keys among the retained records `wanted` selects, in the order their
    /// oldest records appear. Keys are grouped by rule and machine first, so the cost is the
    /// number of records times the keys of one rule on one machine; no field is copied.
    fn key_table(&self, wanted: impl Fn(&History) -> bool) -> Vec<KeyInfo> {
        let mut rule_of: BTreeMap<u32, (Vec<&'static str>, u8)> = BTreeMap::new();
        let mut slots: BTreeMap<(u32, &str), Vec<usize>> = BTreeMap::new();
        let mut keys: Vec<KeyInfo> = Vec::new();
        for (i, h) in self.history.iter().enumerate() {
            if !wanted(h) {
                continue;
            }
            let (same, level) = rule_of.entry(h.owner).or_insert_with(|| {
                let level = self.rules.iter().find(|r| r.id == h.owner).map_or(0, |r| r.level);
                (self.owner_same_keys(h.owner).unwrap_or_default(), level)
            });
            let slot = slots.entry((h.owner, h.asset.as_str())).or_default();
            let found = slot.iter().copied().find(|k| {
                keys.get(*k)
                    .and_then(|k| self.history.get(k.rep))
                    .is_some_and(|r| same.iter().all(|f| r.fields.get(*f) == h.fields.get(*f)))
            });
            let k = found.unwrap_or_else(|| {
                slot.push(keys.len());
                keys.push(KeyInfo { owner: h.owner, rep: i, useful: 0, newest: 0 });
                keys.len() - 1
            });
            if let Some(key) = keys.get_mut(k) {
                key.newest = key.newest.max(h.time);
                // Counting stops at a record a firing of this rule already consumed.
                key.useful = if *level > 0 && h.marked >= *level { 0 } else { key.useful.saturating_add(1) };
            }
        }
        keys
    }
    /// The least useful key: least progress toward its rule's threshold, then the one whose
    /// newest record is oldest, then the one created first. Returns its `rep`.
    fn least_useful<'k>(&self, keys: impl Iterator<Item = &'k KeyInfo>) -> Option<usize> {
        keys.min_by_key(|k| {
            let need = self.owner_need(k.owner);
            (k.useful.min(need).saturating_mul(1024) / need, k.newest, k.rep)
        })
        .map(|k| k.rep)
    }
    /// Give up the key whose oldest record is at `rep`: every record of it is dropped and
    /// counted, and the key loss is counted for its own rule.
    fn give_up(&mut self, rep: usize, at: u64) {
        let Some(r) = self.history.get(rep) else { return };
        let owner = r.owner;
        let same = self.owner_same_keys(owner).unwrap_or_default();
        let asset = r.asset.clone();
        let values: Vec<Option<String>> = same.iter().map(|k| r.fields.get(*k).cloned()).collect();
        let before = self.history.len();
        self.history.retain(|h| {
            !(h.owner == owner
                && h.asset == asset
                && same.iter().zip(&values).all(|(k, v)| h.fields.get(*k) == v.as_ref()))
        });
        for _ in 0..before - self.history.len() {
            self.lost(owner);
        }
        self.key_lost(owner, at, false);
    }
    /// Shared admission for live matches and restored records: one tuple is
    /// `(consumer, asset, same-field values)`; limits and loss accounting are identical.
    /// With `sorted` (an event of a named event-time stream) the record is placed among its
    /// asset's records by event time, after any of equal time, so an asset's history stays
    /// in event-time order when its streams are released in their own orders; otherwise it
    /// is appended, as before.
    ///
    /// Bounds, in order. A key not yet held: at most [`HISTORY_KEYS_PER_RULE`] keys of the
    /// rule on the event's machine (that machine's least useful key of the rule gives way),
    /// then at most [`HISTORY_KEYS_PER_RULE_ALL_ASSETS`] keys of the rule over all machines
    /// (the machine holding the most keys of the rule gives one up; on a tie the event's own
    /// machine). Then, for every record, the per-key bounds (its own oldest record gives way)
    /// and the record and byte totals: the machine holding the most charged bytes (on a tie
    /// the event's own) gives up its least useful key of any rule. The key being admitted is
    /// never the one given up; when it is the only one left on that machine, its own oldest
    /// record makes room, and when it holds nothing the new record is refused. Every key given
    /// up or refused is counted in `key_losses`, every record lost in `history_evictions`
    /// and `coverage_gaps`. Below these bounds nothing is given up, exactly as before.
    fn admit_history(&mut self, owner: u32, same: &[&'static str], new: History, sorted: bool) -> bool {
        let tuple_eq = |a: &History, b: &History| {
            a.asset == b.asset && same.iter().all(|k| a.fields.get(*k) == b.fields.get(*k))
        };
        let charge = new.charge;
        let at = new.time;
        let fresh = !self.history.iter().any(|h| h.owner == owner && tuple_eq(h, &new));
        if charge > HISTORY_KEY_BYTES {
            self.lost(owner);
            if fresh {
                self.key_lost(owner, at, true);
            }
            return false;
        }
        if fresh {
            // This machine's own share of the rule. Records are at least keys: a quick count
            // first, the key table only near the bound.
            while self.history.iter().filter(|h| h.owner == owner && h.asset == new.asset).count()
                >= HISTORY_KEYS_PER_RULE
            {
                let keys = self.key_table(|h| h.owner == owner && h.asset == new.asset);
                if keys.len() < HISTORY_KEYS_PER_RULE {
                    break;
                }
                let Some(victim) = self.least_useful(keys.iter()) else { break };
                self.give_up(victim, at);
            }
            // The rule over all machines: the machine holding the most of its keys gives way.
            while self.history.iter().filter(|h| h.owner == owner).count() >= HISTORY_KEYS_PER_RULE_ALL_ASSETS {
                let keys = self.key_table(|h| h.owner == owner);
                if keys.len() < HISTORY_KEYS_PER_RULE_ALL_ASSETS {
                    break;
                }
                let mut per: BTreeMap<&str, usize> = BTreeMap::new();
                for k in &keys {
                    if let Some(h) = self.history.get(k.rep) {
                        *per.entry(h.asset.as_str()).or_default() += 1;
                    }
                }
                let Some(heavy) = heaviest(per, &new.asset) else { break };
                let candidates = keys.iter().filter(|k| self.history.get(k.rep).is_some_and(|h| h.asset == heavy));
                let Some(victim) = self.least_useful(candidates) else { break };
                self.give_up(victim, at);
            }
        }
        let indices: Vec<_> = self
            .history
            .iter()
            .enumerate()
            .filter(|(_, h)| h.owner == owner && tuple_eq(h, &new))
            .map(|(i, _)| i)
            .collect();
        let mut key_bytes: usize = indices.iter().filter_map(|i| self.history.get(*i)).map(|h| h.charge).sum();
        let mut remaining = indices.len();
        // Only this rule/key can evict its own oldest record.
        for i in indices {
            if remaining < HISTORY_CAP && key_bytes + charge <= HISTORY_KEY_BYTES {
                break;
            }
            let Some(h) = self.history.get_mut(i) else { continue };
            key_bytes -= h.charge;
            remaining -= 1;
            // Defer removals to avoid shifting subsequent indices.
            h.charge = 0;
            self.lost(owner);
        }
        self.history.retain(|h| h.charge != 0);
        while self.history.len() >= HISTORY_TOTAL_CAP || self.history_bytes() + charge > HISTORY_BYTES {
            let mut per: BTreeMap<&str, usize> = BTreeMap::new();
            for h in &self.history {
                *per.entry(h.asset.as_str()).or_default() += h.charge;
            }
            let Some(heavy) = heaviest(per, &new.asset) else { break };
            let keys = self.key_table(|h| h.asset == heavy);
            let candidates = keys.iter().filter(|k| {
                self.history.get(k.rep).is_some_and(|h| !(h.owner == owner && tuple_eq(h, &new)))
            });
            if let Some(victim) = self.least_useful(candidates) {
                self.give_up(victim, at);
                continue;
            }
            // Only the key being admitted is left on that machine: its own oldest record
            // makes room, or, holding nothing, the new record is refused.
            match self.history.iter().position(|h| h.owner == owner && tuple_eq(h, &new)) {
                Some(i) => {
                    self.history.remove(i);
                    self.lost(owner);
                }
                None => {
                    self.lost(owner);
                    if fresh {
                        self.key_lost(owner, at, true);
                    }
                    return false;
                }
            }
        }
        let at = if sorted {
            self.history.iter().position(|h| h.asset == new.asset && h.time > new.time)
        } else {
            None
        };
        match at {
            Some(i) => self.history.insert(i, new),
            None => self.history.push(new),
        }
        true
    }
    fn walk(
        &mut self,
        parent: Option<u32>,
        e: &RuleEvent<'_>,
        now: u64,
        depth: usize,
    ) -> Result<Option<RuleMatch>, Error> {
        if depth > 16 {
            return Err(Error::InvalidLimits);
        }
        let mut candidates: Vec<_> = self
            .rules
            .iter()
            .enumerate()
            .filter(|(_, r)| match parent {
                None => r.parents.is_empty() && !r.predicates.iter().any(|p| matches!(p, Predicate::CurrentGroup(_))),
                Some(p) => {
                    r.parents.contains(&p)
                        || r.predicates.iter().any(|pred| {
                            if let Predicate::CurrentGroup(g) = pred {
                                self.rules.iter().find(|node| node.id == p).is_some_and(|node| {
                                    node.predicates.iter().any(|tag| matches!(tag, Predicate::Group(name) if name == g))
                                })
                            } else {
                                false
                            }
                        })
                }
            })
            .map(|(i, r)| (i, if r.level == 0 { 99 } else { r.level }))
            .collect();
        candidates.sort_by_key(|(_, priority)| std::cmp::Reverse(*priority));
        for (i, _) in candidates {
            let Some(r) = self.rules.get(i) else {
                return Err(Error::InvalidLimits);
            };
            if !r.predicates.iter().all(|p| p.matches(e)) {
                continue;
            }
            let r = r.clone();
            if r.predicates.iter().any(|p| matches!(p, Predicate::FirstSeen)) && !self.current_first {
                continue;
            }
            let mut group_pass = true;
            for pred in &r.predicates {
                if let Predicate::IfMatched { rule: earlier, seconds, same } = pred {
                    let found = self.counting
                        && self.history.iter().rev().any(|h| {
                            h.owner == r.id
                                && h.sid == *earlier
                                && matches!(self.step(h, e.asset, now, *seconds), Step::Use)
                                && same
                                    .iter()
                                    .all(|k| h.fields.get(*k).zip(e.fields.get(k)).is_some_and(|(a, b)| a == b))
                        });
                    if !found {
                        group_pass = false;
                        break;
                    }
                }
                if let Predicate::GroupFrequency { group, count, seconds, same } = pred {
                    if !self.counting {
                        group_pass = false;
                        break;
                    }
                    let mut found = 1;
                    let mut first = None;
                    for (j, h) in self.history.iter().enumerate().rev() {
                        if h.owner != r.id || !h.groups.contains(group) {
                            continue;
                        }
                        match self.step(h, e.asset, now, *seconds) {
                            Step::Stop => break,
                            Step::Skip => continue,
                            Step::Use => {}
                        }
                        if !same.iter().all(|k| h.fields.get(*k).zip(e.fields.get(k)).is_some_and(|(a, b)| a == b)) {
                            continue;
                        }
                        if h.marked >= r.level {
                            break;
                        }
                        first.get_or_insert(j);
                        found += 1;
                        if found >= *count {
                            break;
                        }
                    }
                    if found < *count {
                        group_pass = false;
                        break;
                    }
                    self.current_mark = self.current_mark.max(r.level);
                    // A one-prior group dependency does not consume its producer.
                    // Recorded success alerts can reuse the same failure summary.
                    if *count > 2
                        && let Some(h) = first.and_then(|j| self.history.get_mut(j))
                    {
                        h.marked = r.level;
                    }
                }
            }
            if !group_pass {
                continue;
            }
            if let Some(f) = &r.frequency {
                if !self.counting {
                    continue;
                }
                let mut count = 1;
                let mut first = None;
                let differs: Vec<_> =
                    f.different.iter().filter_map(|k| Some((*k, different_value(e.fields.get(k)?)))).collect();
                for (j, h) in self.history.iter().enumerate().rev() {
                    if h.owner != r.id || h.sid != f.seed {
                        continue;
                    }
                    match self.step(h, e.asset, now, f.seconds) {
                        Step::Stop => break,
                        Step::Skip => continue,
                        Step::Use => {}
                    }
                    if !f.same.iter().all(|k| h.fields.get(*k).zip(e.fields.get(k)).is_some_and(|(a, b)| a == b))
                        || differs.iter().any(|(k, v)| h.fields.get(*k).is_some_and(|kept| *kept == **v))
                    {
                        continue;
                    }
                    if h.marked >= r.level {
                        break;
                    }
                    if first.is_none() {
                        first = Some(j);
                    }
                    count += 1;
                    if count >= f.count {
                        break;
                    }
                }
                if count < f.count {
                    continue;
                }
                self.current_mark = self.current_mark.max(r.level);
                if f.count > 2
                    && let Some(h) = first.and_then(|j| self.history.get_mut(j))
                {
                    h.marked = r.level;
                }
            }
            if r.ignore_seconds > 0 && self.counting {
                if self.event.is_some() {
                    // Event time: rule-wide, like the compatibility path, but a stamp from
                    // an asset whose clock runs ahead suppresses only within the window
                    // on either side, never forever. An event of a named stream is also
                    // held back by any recent firing near its own time, so a stream behind
                    // the others still cools down among its own firings.
                    let near = |at: u64| now.abs_diff(at) < r.ignore_seconds;
                    if self.ignored.get(&r.id).is_some_and(|last| near(*last))
                        || (self.named() && self.stamps.get(&r.id).is_some_and(|s| s.iter().any(|at| near(*at))))
                    {
                        continue;
                    }
                    let last = self.ignored.get(&r.id).copied().unwrap_or(0).max(now);
                    self.ignored.insert(r.id, last);
                    let stamps = self.stamps.entry(r.id).or_default();
                    stamps.push(now);
                    if stamps.len() > COOLDOWN_STAMPS {
                        stamps.remove(0);
                    }
                } else {
                    if self.ignored.get(&r.id).is_some_and(|last| now.saturating_sub(*last) < r.ignore_seconds) {
                        continue;
                    }
                    self.ignored.insert(r.id, now);
                }
            }
            if let Some(child) = self.walk(Some(r.id), e, now, depth + 1)? {
                return Ok(Some(child));
            }
            if !r.no_alert {
                return Ok(Some(RuleMatch { id: r.id, level: r.level, log: r.level > 0 && !r.no_log }));
            }
        }
        Ok(None)
    }
}

/// The machine with the largest value in `per`; on a tie `own`, then the first by name.
fn heaviest<'a>(per: BTreeMap<&'a str, usize>, own: &str) -> Option<&'a str> {
    per.into_iter()
        .max_by(|(a, n), (b, m)| n.cmp(m).then((*a == own).cmp(&(*b == own))).then(b.cmp(a)))
        .map(|(a, _)| a)
}

/// True when a field the rule's frequency clause wants different is also one its records must have
/// the same: no history could meet both, and the two are not kept in the same form.
fn same_and_different(r: &TypedRule) -> bool {
    r.frequency.as_ref().is_some_and(|f| {
        f.different.iter().any(|k| {
            let grouped = |p: &Predicate| matches!(p, Predicate::GroupFrequency { same, .. } if same.contains(k));
            f.same.contains(k) || r.predicates.iter().any(grouped)
        })
    })
}

/// Bounds for the [`Predicate::IfMatched`] clause, in the style of the frequency checks.
fn if_matched_valid(r: &TypedRule, ids: &[u32]) -> bool {
    let clauses: Vec<_> = r
        .predicates
        .iter()
        .filter_map(|p| if let Predicate::IfMatched { rule, seconds, same } = p { Some((*rule, *seconds, same)) } else { None })
        .collect();
    if clauses.is_empty() {
        return true;
    }
    clauses.len() == 1
        && r.frequency.is_none()
        && !r.predicates.iter().any(|p| matches!(p, Predicate::GroupFrequency { .. }))
        && clauses.iter().all(|(rule, seconds, same)| {
            ids.contains(rule) && (1..=IF_MATCHED_MAX_SECONDS).contains(seconds) && same.len() <= 16
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_is_never_kept_as_the_digest_of_another() {
        for long in ["a".repeat(DIFFERENT_BYTES + 1), format!("{DIGEST_PREFIX}{}", "a".repeat(DIFFERENT_BYTES))] {
            let twin = format!("sha256:{}", spud_proto::digest::sha256_hex(long.as_bytes()));
            assert_eq!(different_value(&long), twin, "the form kept");
            assert_ne!(different_value(&long), different_value(&twin));
        }
        for short in ["", "a", "sha256", &"a".repeat(DIFFERENT_BYTES)] {
            assert_eq!(different_value(short), short);
        }
    }
}
