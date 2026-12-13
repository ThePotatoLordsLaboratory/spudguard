//! The facts about one case that the closing decision reads.
//!
//! Every fact is a required field: the caller cannot forget one. A fact the manager does not
//! have yet is passed as [`Fact::NotSupplied`], and the decision treats it as the risky answer
//! (the case stays open). This is deliberate: when in doubt a case stays open.

use crate::error::{CasesError, Result};
use spud_proto::Sha256Hex;
use spud_proto::types::verdict::{ConfidenceBand, Disposition};
use spud_proto::types::{Severity, Timestamp};

/// A yes-or-no fact that the manager may not be able to supply yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Fact {
    /// The fact is known and true.
    Yes,
    /// The fact is known and false.
    No,
    /// The manager does not have this fact. Counted as [`Fact::Yes`] wherever a "yes" would
    /// keep the case open: an unknown fact never helps a case close.
    NotSupplied,
}

impl Fact {
    /// From a known boolean.
    pub fn from_bool(b: bool) -> Self {
        if b { Fact::Yes } else { Fact::No }
    }

    /// True unless the fact is known to be false. Used for every never-list fact.
    pub fn maybe(self) -> bool {
        !matches!(self, Fact::No)
    }

    /// Stable lowercase name for records.
    pub fn as_str(self) -> &'static str {
        match self {
            Fact::Yes => "yes",
            Fact::No => "no",
            Fact::NotSupplied => "not_supplied",
        }
    }
    /// Parse a stable name ([`Fact::as_str`]). Anything else is refused (`invalid_fact`).
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "yes" => Ok(Fact::Yes),
            "no" => Ok(Fact::No),
            "not_supplied" => Ok(Fact::NotSupplied),
            _ => Err(CasesError::rejected("invalid_fact")),
        }
    }
}

/// Longest case id accepted (the queue's own limit).
pub const MAX_CASE_ID_CHARS: usize = 128;
/// Longest machine (asset) id accepted.
pub const MAX_ASSET_ID_CHARS: usize = 128;
/// Most addresses one case may carry for the repeat check.
pub const MAX_ADDRESSES: usize = 16;
/// Longest single address text.
pub const MAX_ADDRESS_CHARS: usize = 64;
/// Most rule category words.
pub const MAX_CATEGORIES: usize = 8;
/// Most model verdicts on one case.
pub const MAX_VERDICTS: usize = 4;
/// Longest verdict id, model name, or site binding id.
pub const MAX_LABEL_CHARS: usize = 128;

fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max && s.chars().all(|c| c.is_ascii_graphic())
}

/// The id of a case in the work queue (normally `evt-` and 64 hex characters).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CaseRef(String);

impl CaseRef {
    /// Accept 1 to 128 printable ASCII characters with no spaces.
    pub fn parse(s: &str) -> Result<Self> {
        if printable(s, MAX_CASE_ID_CHARS) { Ok(CaseRef(s.to_owned())) } else { Err(CasesError::rejected("invalid_case_id")) }
    }
    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn label(s: &str, code: &'static str) -> Result<String> {
    if printable(s, MAX_LABEL_CHARS) { Ok(s.to_owned()) } else { Err(CasesError::rejected(code)) }
}

/// Longest rule code accepted ([`RuleFacts::from_code`]).
pub const MAX_RULE_CODE_CHARS: usize = 64;

/// True for a well-formed rule code: 1 to 64 characters, each a lowercase ASCII letter
/// (`a` to `z`), a digit (`0` to `9`) or a hyphen (`-`); the first is a letter, the last is
/// not a hyphen, and there are no two hyphens in a row. The built-in rule set's codes, such as
/// `sg-account-change-v1`, have this form. Nothing is changed to make a code fit: no case
/// folding, no trimming.
pub fn valid_rule_code(code: &str) -> bool {
    let b = code.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_RULE_CODE_CHARS
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.last() != Some(&b'-')
        && !code.contains("--")
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// The rule that opened the case: either a numbered rule ([`RuleFacts::new`]) or a rule of
/// the built-in rule set named by a text code ([`RuleFacts::from_code`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleFacts {
    id: u32,
    code: Option<String>,
    level: u8,
    categories: Vec<String>,
}

impl RuleFacts {
    /// A rule id, its level (0 to 15) and its category words (from the rule labels table,
    /// `spud_detect::labels`, field `groups`).
    pub fn new(id: u32, level: u8, categories: &[&str]) -> Result<Self> {
        if level > 15 {
            return Err(CasesError::rejected("invalid_rule_level"));
        }
        if categories.len() > MAX_CATEGORIES || categories.iter().any(|c| !printable(c, 64)) {
            return Err(CasesError::rejected("invalid_rule_categories"));
        }
        Ok(RuleFacts { id, code: None, level, categories: categories.iter().map(|c| (*c).to_owned()).collect() })
    }
    /// A rule of the built-in rule set named by its text code (see [`valid_rule_code`] for the
    /// exact form; anything else is refused as `invalid_rule_code`), with its level and
    /// category words, checked as in [`RuleFacts::new`]. Such a rule has no number: [`id`]
    /// gives 0 and [`code`] the code, and two rules are the same rule only when both the
    /// number and the code are equal, so a coded rule never matches a numbered rule 0.
    ///
    /// [`id`]: RuleFacts::id
    /// [`code`]: RuleFacts::code
    pub fn from_code(code: &str, level: u8, categories: &[&str]) -> Result<Self> {
        if !valid_rule_code(code) {
            return Err(CasesError::rejected("invalid_rule_code"));
        }
        let mut r = Self::new(0, level, categories)?;
        r.code = Some(code.to_owned());
        Ok(r)
    }
    /// Rule id (0 for a rule named by a code).
    pub fn id(&self) -> u32 {
        self.id
    }
    /// The rule code, for a rule of the built-in rule set; `None` for a numbered rule.
    pub fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }
    /// True if this is the rule with this number and code (`None` for a numbered rule).
    pub fn is_rule(&self, id: u32, code: Option<&str>) -> bool {
        self.id == id && self.code.as_deref() == code
    }
    /// Rule level, 0 to 15.
    pub fn level(&self) -> u8 {
        self.level
    }
    /// Category words, as given.
    pub fn categories(&self) -> &[String] {
        &self.categories
    }
    /// The severity the level stands for (13 and up critical, 10 high, 5 medium, else low).
    pub fn level_severity(&self) -> Severity {
        Severity::from_wazuh_level(i64::from(self.level)).unwrap_or(Severity::Critical)
    }
}

/// Which machine the case is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Machine {
    /// The machine identity was matched to a known asset.
    Mapped {
        /// The asset id.
        asset_id: String,
        /// Whether the asset is on the protected list.
        protected: Fact,
    },
    /// The identity in the record could not be matched to a known machine
    /// (the manager's `unmapped_asset_id`, counted as `decide_unmapped_records`).
    Unmapped,
}

impl Machine {
    /// A mapped machine.
    pub fn mapped(asset_id: &str, protected: Fact) -> Result<Self> {
        if !printable(asset_id, MAX_ASSET_ID_CHARS) {
            return Err(CasesError::rejected("invalid_asset_id"));
        }
        Ok(Machine::Mapped { asset_id: asset_id.to_owned(), protected })
    }
    /// The asset id, if mapped.
    pub fn asset_id(&self) -> Option<&str> {
        match self {
            Machine::Mapped { asset_id, .. } => Some(asset_id),
            Machine::Unmapped => None,
        }
    }
}

/// The set of network addresses a case is about, in a fixed order. Two cases have "the same
/// addresses" when these sets are equal, including both being empty.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Addresses(Vec<String>);

impl Addresses {
    /// Sort and de-duplicate; at most 16, each 1 to 64 printable characters.
    pub fn new(list: &[&str]) -> Result<Self> {
        if list.len() > MAX_ADDRESSES || list.iter().any(|a| !printable(a, MAX_ADDRESS_CHARS)) {
            return Err(CasesError::rejected("invalid_addresses"));
        }
        let mut v: Vec<String> = list.iter().map(|a| a.to_ascii_lowercase()).collect();
        v.sort();
        v.dedup();
        Ok(Addresses(v))
    }
    /// The sorted list.
    pub fn list(&self) -> &[String] {
        &self.0
    }
    /// sha256 over the canonical JSON list: what the ledger stores to find repeats.
    pub fn key(&self) -> String {
        let v = spud_proto::Value::Array(self.0.iter().map(|a| spud_proto::Value::from(a.as_str())).collect());
        spud_proto::digest::digest_value(&v).as_str().to_owned()
    }
}

/// One model's verdict on the case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelVerdict {
    verdict_id: String,
    model: String,
    /// What the model said the activity was.
    pub disposition: Disposition,
    /// How sure the model said it was.
    pub confidence: ConfidenceBand,
    /// The model declined to decide.
    pub abstained: bool,
    /// The model's account of the evidence contradicts the rule that fired (for example it
    /// says the event is a different one, or cites evidence the rule did not see).
    pub disagrees_with_rule: Fact,
}

impl ModelVerdict {
    /// A verdict with its id and the model's name and version (for example `name@version`).
    pub fn new(
        verdict_id: &str,
        model: &str,
        disposition: Disposition,
        confidence: ConfidenceBand,
        abstained: bool,
        disagrees_with_rule: Fact,
    ) -> Result<Self> {
        Ok(ModelVerdict {
            verdict_id: label(verdict_id, "invalid_verdict_id")?,
            model: label(model, "invalid_model_name")?,
            disposition,
            confidence,
            abstained,
            disagrees_with_rule,
        })
    }
    /// Verdict id.
    pub fn verdict_id(&self) -> &str {
        &self.verdict_id
    }
    /// Model name and version.
    pub fn model(&self) -> &str {
        &self.model
    }
    /// The only verdict that counts as a model being sure the activity is expected:
    /// expected activity, high confidence, not abstained, and known not to disagree with
    /// the rule. Anything else is "unsure, abstained or disagreed".
    pub fn is_sure_expected(&self) -> bool {
        self.disposition == Disposition::ExpectedActivity
            && self.confidence == ConfidenceBand::High
            && !self.abstained
            && self.disagrees_with_rule == Fact::No
    }
}

/// Why an earlier case counts as "the first" of a repeat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchorBasis {
    /// It was closed automatically, live, by this class; or, for an anchor with
    /// [`Anchor::shadow`] set, this class in shadow recorded that it would have closed it.
    ClosedBy(super::ClosingClass),
    /// A model reviewed it (no automatic closing).
    ModelReviewed(ModelVerdict),
}

/// An earlier case the current one may be a repeat of.
#[derive(Clone, Debug, PartialEq)]
pub struct Anchor {
    /// The earlier case.
    pub case_id: CaseRef,
    /// When it was closed or reviewed.
    pub closed_at: Timestamp,
    /// Its machine.
    pub asset_id: String,
    /// Its rule id (0 for a rule named by a code).
    pub rule_id: u32,
    /// Its rule code, for a rule of the built-in rule set ([`RuleFacts::code`]).
    pub rule_code: Option<String>,
    /// Its address key ([`Addresses::key`]).
    pub address_key: String,
    /// Its effective severity.
    pub severity: Severity,
    /// Why it counts.
    pub basis: AnchorBasis,
    /// It was later reopened, or a check disagreed with how it ended.
    pub reopened_or_disagreed: bool,
    /// A shadow anchor: the earlier case was not closed, a class in shadow only recorded that
    /// it would have closed it. Only a repeat class that is itself in shadow may follow one;
    /// [`decide()`](super::decide::decide) refuses it when the repeat class is live.
    pub shadow: bool,
}

/// Everything the decision reads about one case. Build it with [`CaseFacts::new`] and the
/// public fields; every fact must be given.
#[derive(Clone, Debug, PartialEq)]
pub struct CaseFacts {
    /// The case.
    pub case_id: CaseRef,
    /// When the case was opened.
    pub opened_at: Timestamp,
    /// The rule that opened it.
    pub rule: RuleFacts,
    /// The severity stored on the case (never lowered by context).
    pub severity: Severity,
    /// The machine.
    pub machine: Machine,
    /// Addresses in the case.
    pub addresses: Addresses,
    /// sha256 of the evidence the decision is about (for example the stored body digest).
    pub evidence_digest: Sha256Hex,
    /// This is the first time this rule, account, address, unit or key was seen on this
    /// machine (the detection engine's first-seen state).
    pub first_appearance: Fact,
    /// The case is about a change to keys, scheduled tasks, services, or login or account
    /// files, beyond what the rule's category words already say.
    pub persistence_change: Fact,
    /// A login by an account that should never log in (a system or service account).
    pub never_login_account: Fact,
    /// A root shell that belongs to no login session.
    pub root_shell_without_session: Fact,
    /// The case is about the sensors themselves: a gap, a silent device, a failing source.
    pub sensor_problem: Fact,
    /// The log line was too long to read and its text was left out (`message_text_omitted`).
    pub message_too_long: bool,
    /// The case was reopened after an earlier automatic closing.
    pub reopened_before: bool,
    /// The exact site binding that matched, if any (its id).
    pub site_binding: Option<String>,
    /// The earlier case this may be a repeat of, if the caller found one.
    pub anchor: Option<Anchor>,
    /// Model verdicts, if any model reviewed the case (at most four).
    pub verdicts: Vec<ModelVerdict>,
}

impl CaseFacts {
    /// Facts with the riskiest answer for every optional fact: nothing supplied, no binding,
    /// no repeat, no verdicts. Set the fields you know.
    pub fn new(
        case_id: CaseRef,
        opened_at: Timestamp,
        rule: RuleFacts,
        severity: Severity,
        machine: Machine,
        evidence_digest: Sha256Hex,
    ) -> Self {
        CaseFacts {
            case_id,
            opened_at,
            rule,
            severity,
            machine,
            addresses: Addresses::default(),
            evidence_digest,
            first_appearance: Fact::NotSupplied,
            persistence_change: Fact::NotSupplied,
            never_login_account: Fact::NotSupplied,
            root_shell_without_session: Fact::NotSupplied,
            sensor_problem: Fact::NotSupplied,
            message_too_long: false,
            reopened_before: false,
            site_binding: None,
            anchor: None,
            verdicts: Vec::new(),
        }
    }

    /// The higher of the stored severity and the severity the rule level stands for.
    pub fn effective_severity(&self) -> Severity {
        self.severity.max(self.rule.level_severity())
    }

    /// Reject facts that are malformed (too many verdicts, a bad binding id, an anchor whose
    /// rule code is malformed or set beside a rule number). Text that the public fields let a
    /// caller set directly (a machine's asset id, the binding id, the anchor's asset id and
    /// address key) is checked here as the constructors check theirs: printable ASCII, no
    /// spaces, bounded. The decision refuses facts that fail ([`decide()`](super::decide::decide)),
    /// and the ledger stores only decided facts.
    pub fn check(&self) -> Result<()> {
        if self.verdicts.len() > MAX_VERDICTS {
            return Err(CasesError::rejected("too_many_verdicts"));
        }
        if let Some(asset) = self.machine.asset_id()
            && !printable(asset, MAX_ASSET_ID_CHARS)
        {
            return Err(CasesError::rejected("invalid_asset_id"));
        }
        if let Some(b) = &self.site_binding {
            label(b, "invalid_binding_id")?;
        }
        if let Some(a) = &self.anchor
            && (!printable(&a.asset_id, MAX_ASSET_ID_CHARS) || !printable(&a.address_key, MAX_ADDRESS_CHARS))
        {
            return Err(CasesError::rejected("invalid_anchor"));
        }
        if let Some(a) = &self.anchor
            && let Some(code) = &a.rule_code
            && (!valid_rule_code(code) || a.rule_id != 0)
        {
            return Err(CasesError::rejected("invalid_rule_code"));
        }
        Ok(())
    }
}
