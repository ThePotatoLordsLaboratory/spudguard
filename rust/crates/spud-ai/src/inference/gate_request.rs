//! The request a verdict review puts to a model, the same over the SSH gate and over HTTP.
//!
//! Over the gate, the manager sends the system line and the user message, and the gate program
//! on the model host adds the rest before it calls its model server: a temperature of 0.1, no
//! streaming, the thinking switch of the chat template turned off, and a `response_format` of
//! type `json_schema` that it builds from the contract and from the event ids it finds in the
//! messages. Over HTTP this crate is the last step before the model server, so it adds the same
//! things itself, built here by the same rules ([`gate_scope`], [`verdict_format`],
//! [`review_payload`]). A model asked over HTTP is then asked exactly what it would be asked
//! behind the gate, and the two can be compared.
//!
//! The schema equals the gate's but for one thing (below): not stricter elsewhere (a local model
//! would look better than the same model behind the gate) and not looser.
//! `tests/vectors/gate_review_vectors.json` holds what the gate's own functions give for a few
//! sample requests (written by `tools/generate_gate_review_vectors.py`, offline), and a test
//! holds the output here equal to it byte for byte, the order of the members included: the model
//! server builds its grammar from the schema, and the order of `properties` is the order in which
//! the model writes them.
//!
//! The one difference (2026-12-10): `primary_evidence` here does not offer the `_context` items
//! of an evidence version 2 review ([`GateScope::primary_ids`]). The recorded gate offers every
//! id there, and the validator then refuses an answer that cites such an item as primary
//! (`context_is_not_independent_confirmation`). Until the gate program does the same, a model
//! behind the gate can still lose a review that way and the same model over HTTP cannot: keep it
//! in mind when the two are compared. Evidence version 1 has no such items in its scope, so its
//! requests are the gate's throughout.
//!
//! One crate-private exception, never sent by a manager: [`thinking_payload`], the request of
//! `sg-verdict-eval report --experiment-thinking`, which switches thinking on.

use crate::budget::{Message, Role, messages_value};
use crate::error::{AiError, AiResult};
use crate::evidence_v2::ContextKind;
use crate::verdict::{CONFIDENCE, DISPOSITIONS, MAX_UNCERTAINTY, MAX_UNCERTAINTY_CHARS};
use crate::verdict_v2::{GATE_SYSTEM_V1, GATE_SYSTEM_V2, RULE_ASSESSMENTS, proposal_codes};
use spud_proto::Value;
use spud_proto::types::verdict::{ContractVersion, MAX_SUMMARY_CHARS};
use std::collections::BTreeSet;

/// The temperature the gate asks its model server for.
pub const GATE_TEMPERATURE: f64 = 0.1;
/// The most event ids the gate lets a request cite.
pub const GATE_MAX_SCOPE_IDS: usize = 20;
/// The most ids the gate's schema lets each citation list hold.
pub const GATE_MAX_CITED: usize = 8;

/// JSON whose objects keep the order they were built in. The crate's [`Value`] keeps object
/// members sorted, and the order of a schema's `properties` matters to the model server.
#[derive(Clone, Debug, PartialEq)]
pub enum Ordered {
    /// A plain value, written in canonical form.
    Plain(Value),
    /// An object, members in this order.
    Object(Vec<(String, Ordered)>),
    /// An array.
    Array(Vec<Ordered>),
}

impl Ordered {
    fn object<const N: usize>(pairs: [(&str, Ordered); N]) -> Self {
        Ordered::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    }
    fn text(s: &str) -> Self {
        Ordered::Plain(Value::from(s))
    }
    fn texts<'a>(items: impl IntoIterator<Item = &'a str>) -> Self {
        Ordered::Array(items.into_iter().map(Ordered::text).collect())
    }
    /// Compact JSON, ASCII only, members in their order.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }
    fn write(&self, out: &mut String) {
        match self {
            Ordered::Plain(value) => out.push_str(&spud_proto::canonical::to_string(value)),
            Ordered::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Ordered::Object(members) => {
                out.push('{');
                for (i, (key, value)) in members.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&spud_proto::canonical::to_string(&Value::from(key.as_str())));
                    out.push(':');
                    value.write(out);
                }
                out.push('}');
            }
        }
    }
    /// The same JSON as a [`Value`] (member order lost).
    pub fn to_value(&self) -> Value {
        match self {
            Ordered::Plain(value) => value.clone(),
            Ordered::Array(items) => Value::Array(items.iter().map(Ordered::to_value).collect()),
            Ordered::Object(members) => Value::Object(members.iter().map(|(k, v)| (k.clone(), v.to_value())).collect()),
        }
    }
}

/// The two messages of a verdict review, the same on every path: the system line of the
/// version, and the user message that holds the seed event and the request
/// ([`super::router::gate_user_message`]).
pub fn review_messages(version: ContractVersion, request: &str, seed_id: &str) -> [Message; 2] {
    let system = match version {
        ContractVersion::V1 => GATE_SYSTEM_V1,
        ContractVersion::V2 => GATE_SYSTEM_V2,
    };
    [Message::system(system), Message::user(super::router::gate_user_message(request, seed_id))]
}

/// The event ids the gate lets a verdict cite, and the device they belong to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateScope {
    /// The seed's device.
    pub device_id: String,
    /// The seed's event id first, then the tool results' events of the same device, in order:
    /// what `context_evidence` may cite.
    pub event_ids: Vec<String>,
    /// What `primary_evidence` may cite: [`GateScope::event_ids`] without the context-only items
    /// ([`ContextKind::kind_is_context_only`], the rule the validators' scope uses). The seed is
    /// always first, whatever its kind: every answer must cite it as primary evidence.
    pub primary_ids: Vec<String>,
}

fn plain_id(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|s| (1..=120).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
}

/// A wrapped event as the gate reads it: exactly the six members, a plain event id and device
/// id, and the device given when one is. Gives the event id and the device id.
fn gate_event<'a>(value: &'a Value, device: Option<&str>) -> Option<(&'a str, &'a str)> {
    const MEMBERS: [&str; 6] = ["event_id", "device_id", "time", "severity", "kind", "message"];
    let members = value.as_object()?;
    if members.len() != MEMBERS.len() || !MEMBERS.iter().all(|k| members.contains_key(*k)) {
        return None;
    }
    let id = plain_id(members.get("event_id"))?;
    let dev = plain_id(members.get("device_id"))?;
    if device.is_some_and(|d| d != dev) {
        return None;
    }
    Some((id, dev))
}

fn parse_message(content: &str) -> Option<Value> {
    // The gate reads at most 48,000 bytes and refuses repeated members.
    let limits = spud_proto::strict::Limits::with_max_bytes(super::transport::MAX_REQUEST_BYTES);
    spud_proto::strict::parse(content.as_bytes(), &limits).ok()
}

/// The gate's `observed_scope`: the ids a verdict may cite, read only from the seed object in
/// the first user message (the second message) and from `untrusted_tool_result` lists in later
/// user messages. `Ok(None)` when there is no seed the gate can read; then the gate refuses a
/// verdict (`verdict_scope_required`). More than [`GATE_MAX_SCOPE_IDS`] ids is refused
/// (`scope_budget`), as the gate does.
pub fn gate_scope(messages: &[Message]) -> AiResult<Option<GateScope>> {
    let Some(first) = messages.get(1).filter(|m| m.role == Role::User) else { return Ok(None) };
    let Some(seed) = parse_message(&first.content).and_then(|v| v.get("untrusted_seed_event").cloned()) else {
        return Ok(None);
    };
    let Some((seed_id, device)) = gate_event(&seed, None) else { return Ok(None) };
    let device = device.to_owned();
    let mut ids = vec![seed_id.to_owned()];
    let mut context_only = BTreeSet::new();
    for message in messages.iter().skip(2).filter(|m| m.role == Role::User) {
        let Some(Value::Array(items)) = parse_message(&message.content).and_then(|v| v.get("untrusted_tool_result").cloned())
        else {
            continue;
        };
        for item in &items {
            let Some((id, _)) = gate_event(item, Some(&device)) else { continue };
            if item.get("kind").and_then(Value::as_str).is_some_and(ContextKind::kind_is_context_only) {
                context_only.insert(id.to_owned());
            }
            if !ids.iter().any(|x| x == id) {
                ids.push(id.to_owned());
            }
        }
    }
    if ids.len() > GATE_MAX_SCOPE_IDS {
        return Err(AiError::rejected("scope_budget"));
    }
    let primary_ids =
        ids.iter().enumerate().filter(|(n, id)| *n == 0 || !context_only.contains(*id)).map(|(_, id)| id.clone()).collect();
    Ok(Some(GateScope { device_id: device, event_ids: ids, primary_ids }))
}

/// The members of a version 1 answer, in the gate's order, with the gate's bounds.
fn verdict_properties(scope: &GateScope) -> Vec<(&'static str, Ordered)> {
    let ids = |offered: &[String], minimum: usize| {
        Ordered::object([
            ("type", Ordered::text("array")),
            ("items", Ordered::object([("enum", Ordered::texts(offered.iter().map(String::as_str)))])),
            ("minItems", Ordered::Plain(Value::from(minimum))),
            ("maxItems", Ordered::Plain(Value::from(GATE_MAX_CITED))),
        ])
    };
    vec![
        ("type", Ordered::object([("const", Ordered::text("verdict"))])),
        ("disposition", Ordered::object([("enum", Ordered::texts(DISPOSITIONS))])),
        ("confidence", Ordered::object([("enum", Ordered::texts(CONFIDENCE))])),
        ("abstain", Ordered::object([("type", Ordered::text("boolean"))])),
        ("primary_evidence", ids(&scope.primary_ids, 1)),
        ("context_evidence", ids(&scope.event_ids, 0)),
        (
            "uncertainty",
            Ordered::object([
                ("type", Ordered::text("array")),
                (
                    "items",
                    Ordered::object([
                        ("type", Ordered::text("string")),
                        ("maxLength", Ordered::Plain(Value::from(MAX_UNCERTAINTY_CHARS))),
                    ]),
                ),
                ("maxItems", Ordered::Plain(Value::from(MAX_UNCERTAINTY))),
            ]),
        ),
        (
            "summary",
            Ordered::object([("type", Ordered::text("string")), ("maxLength", Ordered::Plain(Value::from(MAX_SUMMARY_CHARS)))]),
        ),
        ("execution", Ordered::object([("const", Ordered::text("none"))])),
    ]
}

fn format_of(name: &str, properties: Vec<(&'static str, Ordered)>) -> Ordered {
    let required = Ordered::texts(properties.iter().map(|(k, _)| *k));
    let schema = Ordered::object([
        ("type", Ordered::text("object")),
        ("properties", Ordered::Object(properties.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())),
        ("required", required),
        ("additionalProperties", Ordered::Plain(Value::Bool(false))),
    ]);
    Ordered::object([
        ("type", Ordered::text("json_schema")),
        (
            "json_schema",
            Ordered::object([("name", Ordered::text(name)), ("strict", Ordered::Plain(Value::Bool(true))), ("schema", schema)]),
        ),
    ])
}

/// The gate's `response_format` for a verdict of `version` (its `verdict_format` and
/// `verdict_v2_format`), except that `primary_evidence` offers [`GateScope::primary_ids`] only
/// (see the module's notes). Without a scope the gate refuses (`verdict_scope_required`).
pub fn verdict_format(version: ContractVersion, scope: Option<&GateScope>) -> AiResult<Ordered> {
    let scope = scope.ok_or(AiError::rejected("verdict_scope_required"))?;
    let base = verdict_properties(scope);
    Ok(match version {
        ContractVersion::V1 => format_of(crate::verdict_v2::GATE_CONTRACT_V1, base),
        ContractVersion::V2 => {
            // Version 1's members and bounds, three added, in the gate's order.
            let take = |key: &str| base.iter().find(|(k, _)| *k == key).map(|(_, v)| v.clone());
            let mut properties = Vec::with_capacity(12);
            for key in [
                "type",
                "contract_version",
                "disposition",
                "confidence",
                "abstain",
                "rule_assessment",
                "proposed_action",
                "primary_evidence",
                "context_evidence",
                "uncertainty",
                "summary",
                "execution",
            ] {
                let value = match key {
                    "contract_version" => {
                        Ordered::object([("const", Ordered::Plain(Value::from(crate::verdict_v2::CONTRACT_VERSION_V2)))])
                    }
                    "rule_assessment" => Ordered::object([("enum", Ordered::texts(RULE_ASSESSMENTS))]),
                    "proposed_action" => Ordered::object([("enum", Ordered::texts(proposal_codes()))]),
                    _ => take(key).ok_or(AiError::rejected("invalid_model_config"))?,
                };
                properties.push((key, value));
            }
            format_of(crate::verdict_v2::GATE_CONTRACT_V2, properties)
        }
    })
}

/// The body the gate sends its model server for a verdict review, in the gate's member order:
/// `model`, `messages`, `max_tokens`, `stream` (false), `temperature` (0.1), `response_format`
/// (the verdict schema of `version` for the scope read from `messages`), and
/// `chat_template_kwargs` (`enable_thinking` false).
///
/// `constrained` false leaves out `response_format` (a profile whose server cannot take a
/// grammar, `constrained_json = false`); the gate itself always sends it, so such a profile is
/// not asked as the gate asks.
pub fn review_payload(
    model: &str,
    messages: &[Message],
    max_tokens: u32,
    version: ContractVersion,
    constrained: bool,
) -> AiResult<Ordered> {
    let temperature = Value::from_f64(GATE_TEMPERATURE).ok_or(AiError::rejected("invalid_model_config"))?;
    let mut body = vec![
        ("model".to_owned(), Ordered::text(model)),
        ("messages".to_owned(), Ordered::Plain(messages_value(messages))),
        ("max_tokens".to_owned(), Ordered::Plain(Value::from(max_tokens))),
        ("stream".to_owned(), Ordered::Plain(Value::Bool(false))),
        ("temperature".to_owned(), Ordered::Plain(temperature)),
    ];
    if constrained {
        body.push(("response_format".to_owned(), verdict_format(version, gate_scope(messages)?.as_ref())?));
    }
    body.push((
        "chat_template_kwargs".to_owned(),
        Ordered::object([("enable_thinking", Ordered::Plain(Value::Bool(false)))]),
    ));
    Ok(Ordered::Object(body))
}

/// The body of a verdict review in a thinking experiment (`sg-verdict-eval report
/// --experiment-thinking TOKENS`, [`crate::verdict_eval::experiment`]): [`review_payload`] with
/// `max_tokens` of `output_tokens + thinking_tokens` (one ceiling for the thinking and the answer),
/// `chat_template_kwargs.enable_thinking` true, and one member added at the end,
/// `reasoning_budget_tokens` with `thinking_tokens`. Every other member, and the order, is
/// [`review_payload`]'s.
///
/// `reasoning_budget_tokens` is one server family's setting for how much of the ceiling the
/// thinking may take; a server that does not know it may ignore it or refuse the request.
///
/// Crate-private on purpose: only the thinking experiment calls it. The manager, the gate path
/// and `spudd qualify-model` cannot reach it, so none of them can send a thinking request.
pub(crate) fn thinking_payload(
    model: &str,
    messages: &[Message],
    output_tokens: u32,
    thinking_tokens: u32,
    version: ContractVersion,
    constrained: bool,
) -> AiResult<Ordered> {
    let ceiling = output_tokens.checked_add(thinking_tokens).ok_or(AiError::rejected("invalid_model_config"))?;
    let Ordered::Object(mut body) = review_payload(model, messages, ceiling, version, constrained)? else {
        return Err(AiError::rejected("invalid_model_config"));
    };
    let switch = body.iter_mut().find(|(key, _)| key == "chat_template_kwargs").ok_or(AiError::rejected("invalid_model_config"))?;
    switch.1 = Ordered::object([("enable_thinking", Ordered::Plain(Value::Bool(true)))]);
    body.push(("reasoning_budget_tokens".to_owned(), Ordered::Plain(Value::from(thinking_tokens))));
    Ok(Ordered::Object(body))
}

#[cfg(test)]
pub(super) mod tests;
