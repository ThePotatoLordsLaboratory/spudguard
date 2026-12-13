//! Configuration and qualification boundary. Evaluation receipts are never read from model TOML.
use crate::budget::{CHAR_ESTIMATE, PromptGuard, TokenBudget};
use crate::error::{AiError, AiResult, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// One token per UTF-8 byte. No profile uses it any more ([`Profile::guard`]); kept for callers
/// that want the bluntest bound.
pub struct ByteEstimate;
impl crate::budget::Tokenizer for ByteEstimate {
    fn id(&self) -> &str {
        "utf8_bytes"
    }
    fn count(&self, text: &str) -> usize {
        text.len()
    }
}
pub const DEFAULTS: &str = include_str!("../config/models.toml");
pub const LEGACY_SCREEN: &str = "defense-d1";
pub const LEGACY_INVESTIGATOR: &str = "defense-security";
pub const LEGACY_FAST: &str = "defense-fast";
pub const LEGACY_BUDGET: TokenBudget =
    TokenBudget { context_tokens: 4096, max_completion_tokens: 640, reserve_tokens: 128, message_overhead_tokens: 8 };

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Screen,
    Investigate,
    GroupedReview,
    RemediationRanking,
    /// Line 3, the big model (`docs/MODEL-LINES.md`): a language model asked only when an action
    /// is on the table, answering in verdict version 2 with its reasoning in the contract's
    /// summary and uncertainties. It decides nothing alone. Its profile may have a longer
    /// `timeout_seconds` than the reviewer's (the client allows up to
    /// [`crate::inference::router::MAX_ACTION_CALL_SECONDS`]). A models file without it parses
    /// exactly as before.
    ActionReview,
}
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Shadow,
    Active,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    SshGate,
    Http,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TokenizerMode {
    Conservative,
    Remote,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PromptFormat {
    Chat,
    GateDecision,
}

/// Operator-pinned identities of a served revision. A remote response echoing a logical
/// model name does not attest these bytes. Deployment verifies the assets separately.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRevision {
    pub weights_sha256: spud_proto::Sha256Hex,
    pub serving_bundle_sha256: spud_proto::Sha256Hex,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub weights_catalog: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub serving_catalog: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub id: String,
    /// Absent on historical profiles. Omitting the member preserves their qualification hashes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<ModelRevision>,
    pub roles: Vec<Role>,
    #[serde(default)]
    pub mode: Mode,
    pub transport: Transport,
    pub endpoint: Option<String>,
    #[serde(default)]
    pub allow_external: bool,
    pub key_file: Option<std::path::PathBuf>,
    /// The operator accepts plain `http://` to a private (not loopback) address: no
    /// encryption and no check of the server, on a network the operator trusts. Absent: false,
    /// and plain HTTP is only for loopback (a local server or a pinned tunnel). Never with a
    /// `key_file` (review 2026-11-27, F2).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub plain_http_on_private_network: bool,
    /// For `https://`: a PEM file of the certificates the server's chain must lead to (its own
    /// CA, or its own certificate, with the endpoint's address in it). Owned by root or this
    /// account and writable by no one else. Absent: only the roots the caller supplies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<std::path::PathBuf>,
    pub context_tokens: u32,
    pub output_tokens: u32,
    pub tokenizer: TokenizerMode,
    pub prompt_format: PromptFormat,
    pub constrained_json: bool,
    pub concurrency: usize,
    pub timeout_seconds: u64,
    pub connect_timeout_seconds: u64,
}
impl Profile {
    /// Mode is excluded so promotion does not invalidate qualification. All inference settings are bound.
    pub fn hash(&self) -> AiResult<String> {
        let mut effective = self.clone();
        effective.mode = Mode::Shadow;
        Ok(crate::util::sha256_hex(&spud_proto::canonical::to_vec_serialize(&effective)?))
    }
    pub fn budget(&self) -> TokenBudget {
        TokenBudget { context_tokens: self.context_tokens, max_completion_tokens: self.output_tokens, ..LEGACY_BUDGET }
    }
    /// The guard every prompt for this profile is checked with before it is sent.
    ///
    /// - SSH gate: the character estimate and the gate's own character limits.
    /// - HTTP, `conservative`: the same character estimate as the gate profile, and no gate
    ///   character limits (the gate is not on the way). The byte ceiling for the whole request
    ///   ([`crate::budget::GATE_MAX_REQUEST_BYTES`] over the messages, and the body cap in
    ///   `inference::http`) stays.
    /// - HTTP, `remote`: the server's own count (`/tokenize`, in `inference::http`) is the count
    ///   that decides, as before; the character estimate is only the local admission check, so
    ///   prompt building still has a count to fit to.
    ///
    /// Until 2026-11-13 every HTTP profile counted one token per byte ([`ByteEstimate`]), about
    /// three times the character estimate, so a 4,096-token HTTP profile refused ordinary reviews
    /// once the HTTP path sent the gate's request.
    pub fn guard(&self) -> PromptGuard<'static> {
        if self.transport == Transport::Http {
            PromptGuard::http(&CHAR_ESTIMATE, self.budget())
        } else {
            PromptGuard::new(&CHAR_ESTIMATE, self.budget())
        }
    }
    pub fn validate(&self) -> AiResult<()> {
        ensure(
            !self.id.is_empty()
                && self.id.len() <= 128
                && self.id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                && !self.roles.is_empty()
                && self.roles.len() <= 4
                && self.roles.iter().collect::<BTreeSet<_>>().len() == self.roles.len()
                && (256..=1_048_576).contains(&self.context_tokens)
                && (1..=640).contains(&self.output_tokens)
                && self.budget().prompt_tokens_available() >= 128
                && (1..=32).contains(&self.concurrency)
                && (1..=3600).contains(&self.timeout_seconds)
                && (1..=30).contains(&self.connect_timeout_seconds)
                && self.connect_timeout_seconds <= self.timeout_seconds,
            "invalid_model_profile",
        )?;
        if let Some(rev) = &self.revision {
            ensure(!rev.weights_sha256.is_zero() && !rev.serving_bundle_sha256.is_zero(), "invalid_model_revision")?;
        }
        if let Some(path) = &self.key_file {
            ensure(path.is_absolute() && self.transport == Transport::Http, "invalid_model_key_file")?;
        }
        if let Some(path) = &self.ca_file {
            ensure(path.is_absolute() && self.transport == Transport::Http, "invalid_model_ca_file")?;
        }
        ensure(!self.plain_http_on_private_network || self.transport == Transport::Http, "invalid_model_transport")?;
        match self.transport {
            Transport::Http => {
                let url = super::inference::http::endpoint_with(
                    self.endpoint.as_deref().ok_or(AiError::rejected("invalid_model_endpoint"))?,
                    self.allow_external,
                    self.plain_http_on_private_network,
                )?;
                // A key is never sent in clear text over a network.
                ensure(
                    self.key_file.is_none() || url.scheme() == "https" || super::inference::http::is_loopback(&url),
                    "model_key_needs_protected_link",
                )?;
                ensure(self.ca_file.is_none() || url.scheme() == "https", "invalid_model_ca_file")?;
                ensure(self.prompt_format == PromptFormat::Chat, "invalid_model_prompt_format")?;
            }
            Transport::SshGate => {
                ensure(
                    self.endpoint.is_none() && !self.allow_external && self.tokenizer != TokenizerMode::Remote,
                    "invalid_model_transport",
                )?;
            }
        }
        ensure(self.prompt_format != PromptFormat::GateDecision || self.roles == [Role::Screen], "invalid_model_role")
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub profiles: Vec<Profile>,
    pub fallback: BTreeMap<Role, Vec<String>>,
}
impl Config {
    pub fn parse(text: &str) -> AiResult<Self> {
        ensure(text.len() <= 262_144, "model_config_budget")?;
        let config: Self = toml::from_str(text).map_err(|_| AiError::rejected("invalid_model_config"))?;
        ensure(!config.profiles.is_empty() && config.profiles.len() <= 256, "invalid_model_config")?;
        let mut ids = BTreeSet::new();
        for profile in &config.profiles {
            profile.validate()?;
            ensure(ids.insert(&profile.id), "duplicate_model_profile")?;
        }
        for (role, order) in &config.fallback {
            ensure(
                !order.is_empty()
                    && order.len() <= config.profiles.len()
                    && order.iter().collect::<BTreeSet<_>>().len() == order.len(),
                "invalid_model_fallback",
            )?;
            for id in order {
                ensure(config.profile(id).is_some_and(|p| p.roles.contains(role)), "invalid_model_fallback")?;
            }
        }
        for profile in &config.profiles {
            for role in &profile.roles {
                ensure(
                    config.fallback.get(role).is_some_and(|ids| ids.contains(&profile.id)),
                    "invalid_model_fallback",
                )?;
            }
        }
        Ok(config)
    }
    pub fn load(path: &std::path::Path) -> AiResult<Self> {
        let (bytes, _) = spud_store::fs::read_trusted_config(path, 262_144)?;
        Self::parse(std::str::from_utf8(&bytes).map_err(|_| AiError::rejected("invalid_model_config"))?)
    }
    /// This file with `id` as the only profile of `role`: every other profile loses the role,
    /// and one left without any is gone. `None` when `id` has not the role.
    pub fn with_only(&self, role: Role, id: &str) -> Option<Self> {
        if !self.profile(id)?.roles.contains(&role) {
            return None;
        }
        let mut out = self.clone();
        for p in out.profiles.iter_mut().filter(|p| p.id != id) {
            p.roles.retain(|r| *r != role);
        }
        out.profiles.retain(|p| !p.roles.is_empty());
        out.fallback.insert(role, vec![id.to_owned()]);
        Some(out)
    }
    pub fn profile(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }
    /// Line 3's one profile: the only id in the `action_review` fallback list, which must be a
    /// chat profile. `action_review_not_configured` when the list is absent,
    /// `action_review_needs_one_profile` when it names more than one, and
    /// `action_review_profile_is_investigate` when the same profile also reviews as line 2.
    /// Profiles with different names but matching pinned weights also refuse.
    pub fn action_review_profile(&self) -> AiResult<&Profile> {
        let ids = self.fallback.get(&Role::ActionReview).ok_or(AiError::rejected("action_review_not_configured"))?;
        let [one] = ids.as_slice() else { return Err(AiError::rejected("action_review_needs_one_profile")) };
        let profile = self.profile(one).ok_or(AiError::rejected("action_review_not_configured"))?;
        ensure(profile.prompt_format == PromptFormat::Chat, "invalid_model_prompt_format")?;
        let investigates = self.fallback.get(&Role::Investigate).is_some_and(|ids| ids.contains(one))
            || profile.roles.contains(&Role::Investigate);
        ensure(!investigates, "action_review_profile_is_investigate")?;
        if let Some(revision) = &profile.revision {
            let same_weights = self.fallback.get(&Role::Investigate).into_iter().flatten()
                .filter_map(|id| self.profile(id)?.revision.as_ref())
                .any(|other| other.weights_sha256 == revision.weights_sha256);
            ensure(!same_weights, "action_review_reuses_investigate_weights")?;
        }
        Ok(profile)
    }
}
/// Where a profile's requests go: the SSH gate (one route for every gate profile; the gate maps
/// the name to a model on its side), or an HTTP server by scheme, address and port.
fn route(profile: &Profile) -> String {
    match profile.transport {
        Transport::SshGate => "ssh_gate".into(),
        Transport::Http => match profile.endpoint.as_deref().and_then(|e| reqwest::Url::parse(e).ok()) {
            Some(url) => format!("{}://{}:{}", url.scheme(), url.host_str().unwrap_or_default(), url.port_or_known_default().unwrap_or(0)),
            None => format!("http-unparsed:{}", profile.endpoint.as_deref().unwrap_or_default()),
        },
    }
}

/// Whether answers from `a` and `b` may count as two different models when two agreeing models
/// are needed (line 2 and line 3 for `restrict_guest`, `isolate_guest`, `exact_undo_fix`).
/// Each side is a profile and the model its server named for that answer
/// ([`crate::inference::transport::InferenceTransport::served_model`]), when known.
///
/// Never the same profile. Two pinned revisions decide by their weights. Otherwise the two must
/// go to different routes (an HTTP server, or the gate): one server or the gate can serve both
/// names from one set of weights, and a server may echo whatever name it is asked for. Served
/// names that are known and equal mean the same model on any route (review 2026-11-27, F6).
pub fn distinct_models(a: (&Profile, Option<&str>), b: (&Profile, Option<&str>)) -> bool {
    let ((pa, served_a), (pb, served_b)) = (a, b);
    if pa.id == pb.id {
        return false;
    }
    if let (Some(x), Some(y)) = (served_a, served_b)
        && x.eq_ignore_ascii_case(y)
    {
        return false;
    }
    match (&pa.revision, &pb.revision) {
        (Some(x), Some(y)) => x.weights_sha256 != y.weights_sha256,
        _ => route(pa) != route(pb),
    }
}

// Preserve old pairs on disk as historical evidence. Only a receipt with the running
// contract's fingerprint can satisfy a lookup or qualify an active profile.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
enum Receipt {
    Bound { profile_sha256: String, fixture_set: String, contract_sha256: String },
    Historical(String, String),
}

impl Receipt {
    fn current(profile_sha256: String, fixture_set: &str) -> Self {
        use crate::evidence_v2::EvidenceVersion;
        let version = crate::qualify::set_evidence_version(fixture_set).unwrap_or(EvidenceVersion::V1);
        Self::Bound {
            profile_sha256,
            fixture_set: fixture_set.to_owned(),
            contract_sha256: crate::qualify::receipt_contract(version, crate::qualify::set_instruction(fixture_set).unwrap_or_default()).to_owned(),
        }
    }
}

/// Receipts produced by the fixture runner, stored independently of editable profiles.
#[derive(Default)]
pub struct Qualifications {
    passed: BTreeSet<Receipt>,
}
impl Qualifications {
    pub fn save(&self, path: &std::path::Path) -> AiResult<()> {
        let bytes = spud_proto::canonical::to_vec_serialize(&self.passed)?;
        spud_store::fs::write_private_file_atomic(path, &bytes)?;
        Ok(())
    }
    pub fn load(path: &std::path::Path) -> AiResult<Self> {
        let bytes = spud_store::fs::read_private_file_bounded(path, 262_144, spud_store::fs::ModeRule::OwnerOnly)?;
        let passed = spud_proto::from_slice(&bytes, &spud_proto::strict::Limits::with_max_bytes(262_144))
            .map_err(|_| AiError::rejected("invalid_qualification_receipts"))?;
        Ok(Self { passed })
    }
    /// Add the receipt of a qualification run that passed. Only [`crate::qualify::judge`] makes
    /// a [`crate::qualify::QualificationPass`], so a receipt still comes only from a run.
    pub fn add_pass(&mut self, pass: &crate::qualify::QualificationPass) {
        self.passed.insert(Receipt::current(pass.profile_sha256.clone(), &pass.fixture_set));
    }
    /// Remove the receipt for this profile and fixture set (a run on them failed). True when
    /// there was one.
    pub fn revoke(&mut self, profile: &Profile, fixture_set: &str) -> AiResult<bool> {
        Ok(self.passed.remove(&Receipt::current(profile.hash()?, fixture_set)))
    }
    /// Tests: a receipt for every shipped profile and `fixture_set`, as a passed run would give.
    #[cfg(test)]
    pub(crate) fn shipped_for_tests(fixture_set: &str) -> Self {
        let defaults = Config::parse(DEFAULTS).unwrap_or_else(|_| unreachable!());
        let passed = defaults.profiles.iter().filter_map(|p| p.hash().ok()).map(|h| Receipt::current(h, fixture_set)).collect();
        Self { passed }
    }
    /// Whether this exact profile (every inference setting) has a receipt for this fixture set.
    pub fn holds(&self, profile: &Profile, fixture_set: &str) -> AiResult<bool> {
        Ok(self.passed.contains(&Receipt::current(profile.hash()?, fixture_set)))
    }
}
/// A fixture includes the exact evidence scope and expected disposition. No model content is persisted.
pub struct Fixture {
    pub messages: Vec<crate::budget::Message>,
    pub scope: crate::verdict::VerdictScope,
    pub expected: String,
}
pub fn fixture_hash(fixtures: &[Fixture]) -> AiResult<String> {
    ensure(!fixtures.is_empty() && fixtures.len() <= 1024, "invalid_evaluation_fixtures")?;
    let values: Vec<_> = fixtures
        .iter()
        .map(|f| {
            crate::util::obj([
                ("messages", crate::budget::messages_value(&f.messages)),
                ("seed", spud_proto::Value::from(f.scope.seed_id.as_str())),
                ("observed", crate::util::str_array(f.scope.observed.iter().cloned())),
                ("context", crate::util::str_array(f.scope.context_only.iter().cloned())),
                ("expected", spud_proto::Value::from(f.expected.as_str())),
            ])
        })
        .collect();
    ensure(fixtures.iter().all(|f| f.scope.aliases.is_none()), "evaluation_aliases_unsupported")?;
    Ok(crate::util::digest(&spud_proto::Value::Array(values)))
}
/// Run all fixtures through the same schema/citation validator used in production.
pub fn evaluate(
    profile: &Profile,
    fixtures: &[Fixture],
    model: &mut dyn crate::inference::ChatModel,
    receipts: &mut Qualifications,
) -> AiResult<String> {
    profile.validate()?;
    ensure(model.name() == profile.id, "evaluation_model_mismatch")?;
    evaluate_with(profile, fixtures, |f| model.complete_report(&f.messages), receipts)
}
/// Inject a gate-decision or async-runtime adapter without changing the evaluation checks.
pub fn evaluate_with(
    profile: &Profile,
    fixtures: &[Fixture],
    mut call: impl FnMut(&Fixture) -> AiResult<spud_proto::Value>,
    receipts: &mut Qualifications,
) -> AiResult<String> {
    profile.validate()?;
    let set = fixture_hash(fixtures)?;
    let key = Receipt::current(profile.hash()?, &set);
    receipts.passed.remove(&key);
    for fixture in fixtures {
        profile.guard().check(&fixture.messages)?;
        let reply = call(fixture)?;
        let disposition = if profile.prompt_format == PromptFormat::GateDecision {
            crate::d1::validate_decision_for(&reply, &profile.id)?.disposition
        } else {
            crate::verdict::disposition_str(crate::verdict::validate_model_verdict(&reply, &fixture.scope)?.disposition)
                .into()
        };
        ensure(disposition == fixture.expected, "model_evaluation_failed")?;
    }
    receipts.passed.insert(key);
    Ok(set)
}
/// Validated snapshot. Config cannot supply qualification receipts.
///
/// An active profile needs a receipt for the fixture set, except an exact shipped profile, which
/// is let in for the offline and test paths only (the offline shadow run, fixtures). Such a
/// profile has no receipt ([`Registry::has_receipt`]), and every client whose answers count in
/// live review ([`crate::inference::router::HttpReview`]) refuses it (`model_not_qualified`).
pub struct Registry {
    config: Config,
    fixture_set: String,
    warnings: Vec<String>,
    /// Active profiles (by id) that hold a receipt for `fixture_set`.
    receipted: BTreeSet<String>,
}
impl Registry {
    pub fn new(config: Config, receipts: &Qualifications, fixture_set: &str) -> AiResult<Self> {
        let config = Config::parse(&toml::to_string(&config).map_err(|_| AiError::rejected("invalid_model_config"))?)?;
        let defaults = Config::parse(DEFAULTS)?;
        let mut warnings = Vec::new();
        let mut receipted = BTreeSet::new();
        for profile in &config.profiles {
            profile.validate()?;
            if profile.mode == Mode::Active {
                let hash = profile.hash()?;
                let shipped = defaults.profiles.iter().any(|p| p.hash().ok().as_ref() == Some(&hash));
                let receipt = receipts.passed.contains(&Receipt::current(hash, fixture_set));
                ensure(shipped || receipt, "model_not_qualified")?;
                if receipt {
                    receipted.insert(profile.id.clone());
                }
            }
            if profile.allow_external {
                warnings.push(format!("EXTERNAL MODEL TRANSPORT ENABLED: {}", profile.id));
            }
        }
        Ok(Self { config, fixture_set: fixture_set.into(), warnings, receipted })
    }
    /// Whether the profile `id` is active with a receipt of its own for this registry's fixture
    /// set (an exact shipped profile without one is not).
    pub fn has_receipt(&self, id: &str) -> bool {
        self.receipted.contains(id)
    }
    /// Async HTTP counterpart to review. Callers build the same neutralised case for every profile.
    pub async fn review_async<F, Fut>(
        &self,
        role: Role,
        scope: &crate::verdict::VerdictScope,
        mut call: F,
    ) -> AiResult<crate::verdict::ValidatedVerdict>
    where
        F: FnMut(Profile) -> Fut,
        Fut: std::future::Future<Output = AiResult<spud_proto::Value>>,
    {
        let ordered = self.ordered(role);
        for p in ordered.iter().filter(|p| p.mode == Mode::Shadow) {
            let _ = call((*p).clone()).await;
        }
        for p in ordered.iter().filter(|p| p.mode == Mode::Active) {
            if let Ok(reply) = call((*p).clone()).await
                && let Ok(verdict) = crate::verdict::validate_model_verdict(&reply, scope)
            {
                return Ok(verdict);
            }
        }
        Err(AiError::rejected("inference_unavailable"))
    }
    /// Run the existing neutralised, evidence-budgeted case loop for each selected profile.
    /// Shadow audit bodies are dropped, including summaries and model replies.
    pub fn investigate(
        &self,
        evidence: &crate::evidence::CaseEvidence,
        seed_id: &str,
        ledger: &mut dyn crate::audit::AuditSink,
        now: spud_proto::types::Timestamp,
        mut client: impl FnMut(&Profile) -> AiResult<Box<dyn crate::inference::ChatModel>>,
    ) -> AiResult<spud_proto::Map> {
        struct Discard;
        impl crate::audit::AuditSink for Discard {
            fn add(&mut self, _: &str, _: spud_proto::Value) -> AiResult<()> {
                Ok(())
            }
        }
        let run = |p: &Profile, model: &mut dyn crate::inference::ChatModel, sink: &mut dyn crate::audit::AuditSink| {
            ensure(model.name() == p.id, "inference_model_mismatch")?;
            let guard = p.guard();
            let opts = crate::investigate::InvestigateOptions {
                now,
                advisory: None,
                prefetch: false,
                guard: Some(&guard),
                contract: crate::investigate::ReportContract::Verdict,
            };
            crate::investigate::investigate(model, evidence, seed_id, sink, &opts)
        };
        let ordered = self.ordered(Role::Investigate);
        for p in ordered.iter().filter(|p| p.mode == Mode::Shadow) {
            if let Ok(mut model) = client(p) {
                let _ = run(p, model.as_mut(), &mut Discard);
            }
        }
        for p in ordered.iter().filter(|p| p.mode == Mode::Active) {
            if let Ok(mut model) = client(p) {
                let result = run(p, model.as_mut(), ledger)?;
                if result.get("status").and_then(spud_proto::Value::as_str) == Some("investigated") {
                    return Ok(result);
                }
            }
        }
        Ok(crate::util::map([
            ("status", spud_proto::Value::from("incomplete")),
            ("source_alert_retained", spud_proto::Value::Bool(true)),
            ("execution", spud_proto::Value::from("none")),
        ]))
    }
    /// Screening is advisory only: this API never completes, clears or suppresses a source alert.
    pub fn screen(
        &self,
        mut call: impl FnMut(&Profile) -> AiResult<spud_proto::Value>,
    ) -> AiResult<crate::d1::D1Decision> {
        let ordered = self.ordered(Role::Screen);
        for profile in ordered.iter().filter(|p| p.mode == Mode::Shadow) {
            let _ = call(profile);
        }
        for profile in ordered.iter().filter(|p| p.mode == Mode::Active) {
            if let Ok(reply) = call(profile)
                && let Ok(decision) = crate::d1::validate_decision_for(&reply, &profile.id)
            {
                return Ok(decision);
            }
        }
        Err(AiError::rejected("inference_unavailable"))
    }
    pub fn health_warnings(&self) -> &[String] {
        &self.warnings
    }
    pub fn fixture_set(&self) -> &str {
        &self.fixture_set
    }
    pub fn ordered(&self, role: Role) -> Vec<&Profile> {
        self.config.fallback.get(&role).into_iter().flatten().filter_map(|id| self.config.profile(id)).collect()
    }
    /// Reviews shadow profiles on the same case, discarding their output. Every active reply is validated.
    /// All failures return an error; the caller retains the already-delivered source alert.
    pub fn review(
        &self,
        role: Role,
        scope: &crate::verdict::VerdictScope,
        call: impl FnMut(&Profile) -> AiResult<spud_proto::Value>,
    ) -> AiResult<crate::verdict::ValidatedVerdict> {
        self.review_with(role, call, |reply| crate::verdict::validate_model_verdict(reply, scope))
    }
    /// [`Registry::review`] for the verdict contract version the request asked for: the same
    /// order, shadow handling and pacing stops, and each active reply validated against that
    /// version only. Version 1 gives exactly what [`Registry::review`] gives.
    pub fn review_versioned(
        &self,
        role: Role,
        scope: &crate::verdict::VerdictScope,
        version: spud_proto::types::ContractVersion,
        call: impl FnMut(&Profile) -> AiResult<spud_proto::Value>,
    ) -> AiResult<crate::verdict_v2::AnyVerdict> {
        self.review_with(role, call, |reply| crate::verdict_v2::validate_model_verdict_for(version, reply, scope))
    }
    fn review_with<V>(
        &self,
        role: Role,
        mut call: impl FnMut(&Profile) -> AiResult<spud_proto::Value>,
        validate: impl Fn(&spud_proto::Value) -> AiResult<V>,
    ) -> AiResult<V> {
        let ordered = self.ordered(role);
        for profile in ordered.iter().filter(|p| p.mode == Mode::Shadow) {
            if let Err(error) = call(profile)
                && matches!(error.code(), "inference_busy" | "inference_rate_limited") {
                return Err(error);
            }
        }
        // Keep the last fixed reason code, so a failure can be diagnosed from the case.
        let mut last = AiError::rejected("inference_unavailable");
        for profile in ordered.iter().filter(|p| p.mode == Mode::Active) {
            match call(profile) {
                Ok(reply) => match validate(&reply) {
                    Ok(verdict) => return Ok(verdict),
                    Err(error) => last = error,
                },
                Err(error) if matches!(error.code(), "inference_busy" | "inference_rate_limited") => return Err(error),
                Err(error) => last = error,
            }
        }
        Err(last)
    }
}

#[cfg(test)]
mod tests;
