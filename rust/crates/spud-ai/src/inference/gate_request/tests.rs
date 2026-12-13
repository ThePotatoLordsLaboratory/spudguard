use super::*;
use crate::budget::Message;

const VECTORS: &[u8] = include_bytes!("../../../tests/vectors/gate_review_vectors.json");

fn samples() -> Vec<serde_json::Value> {
    let file: serde_json::Value = serde_json::from_slice(VECTORS).unwrap();
    file["samples"].as_array().unwrap().clone()
}

fn version_of(contract: &str) -> ContractVersion {
    match contract {
        "verdict" => ContractVersion::V1,
        "verdict_v2" => ContractVersion::V2,
        other => panic!("{other}"),
    }
}

fn messages_of(sample: &serde_json::Value) -> Vec<Message> {
    sample["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            let content = m["content"].as_str().unwrap();
            match m["role"].as_str().unwrap() {
                "system" => Message::system(content),
                "user" => Message::user(content),
                "assistant" => Message::assistant(content),
                other => panic!("{other}"),
            }
        })
        .collect()
}

/// The one sample whose review has `_context` items, where `primary_evidence` offers less here
/// than the recorded gate does.
const NARROWED: &str = "ev2_three_messages";

/// A constrained review body built here, with the recorded gate's own `primary_evidence` list
/// (every id of the scope) in place of the narrower one: what the gate sends. Nothing else is
/// touched, and a body without exactly one such list is a failure.
pub(in crate::inference) fn with_the_gates_primary_list(body: &str, messages: &[Message]) -> String {
    let scope = gate_scope(messages).unwrap().unwrap();
    let list = |ids: &[String]| {
        let ids = Ordered::texts(ids.iter().map(String::as_str)).to_json();
        format!("\"primary_evidence\":{{\"type\":\"array\",\"items\":{{\"enum\":{ids}}}")
    };
    let here = list(&scope.primary_ids);
    assert_eq!(body.matches(&here).count(), 1);
    body.replacen(&here, &list(&scope.event_ids), 1)
}

/// The body built here is, byte for byte and in the same member order, what the gate's own
/// `validate` built for the same messages (`tests/vectors/gate_review_vectors.json`), and a
/// request the gate refuses is refused here with the gate's reason. The one difference is the
/// `primary_evidence` list of [`NARROWED`]; every other sample, every evidence version 1 one
/// among them, is the gate's to the byte.
#[test]
fn the_review_body_is_the_gates_byte_for_byte() {
    let samples = samples();
    assert!(samples.len() >= 8);
    let (mut bodies, mut refusals, mut ev2) = (0, 0, 0);
    for sample in &samples {
        let name = sample["name"].as_str().unwrap();
        let version = version_of(sample["contract"].as_str().unwrap());
        let messages = messages_of(sample);
        // The user messages are the manager's own, the ones both paths send.
        let request = sample["request"].as_str().unwrap();
        let seed = sample["seed_id"].as_str().unwrap();
        if sample.get("layout").and_then(|l| l.as_str()) == Some("ev2") {
            // Evidence version 2: the system line differs (the sample's is a placeholder), every
            // user message is what the manager builds from the request.
            let built = crate::evidence_v2::review_messages_for(request, seed).unwrap();
            assert_eq!(built[1..], messages[1..], "{name}");
            ev2 += 1;
        } else {
            assert_eq!(messages[1].content, crate::inference::router::gate_user_message(request, seed), "{name}");
        }
        let built = review_payload("defense-security", &messages, 640, version, true);
        match (sample.get("body").and_then(|b| b.as_str()), sample.get("refused").and_then(|r| r.as_str())) {
            (Some(body), None) => {
                let built = built.unwrap_or_else(|e| panic!("{name}: {e:?}"));
                if name == NARROWED {
                    assert_ne!(built.to_json(), body, "{name}");
                    assert_eq!(with_the_gates_primary_list(&built.to_json(), &messages), body, "{name}");
                } else {
                    assert_eq!(built.to_json(), body, "{name}");
                    let parsed = spud_proto::strict::parse(body.as_bytes(), &Default::default()).unwrap();
                    assert_eq!(built.to_value(), parsed, "{name}");
                }
                bodies += 1;
            }
            (None, Some(reason)) => {
                assert_eq!(built.unwrap_err().code(), reason, "{name}");
                refusals += 1;
            }
            _ => panic!("{name}"),
        }
    }
    assert!(bodies >= 5 && refusals >= 3 && ev2 >= 2, "{bodies} {refusals} {ev2}");
}

/// The scope read from the messages, as the gate reads it.
#[test]
fn the_scope_is_the_seed_then_tool_results_of_the_same_device() {
    let sample = samples().into_iter().find(|s| s["name"] == "v2_tool_results_widen_the_scope").unwrap();
    let scope = gate_scope(&messages_of(&sample)).unwrap().unwrap();
    assert_eq!(scope.device_id, "guest-01");
    assert_eq!(scope.event_ids, ["evt-seed-1", "evt-tool-0", "evt-tool-1", "evt-tool-2"]);
    // A verdict review has two messages: the seed is the whole scope.
    let messages = review_messages(ContractVersion::V1, "{}", "evt-1");
    assert_eq!(gate_scope(&messages).unwrap().unwrap().event_ids, ["evt-1"]);
    assert_eq!(gate_scope(&messages[..1]).unwrap(), None);
}

/// The three messages of an evidence version 2 review: the gate offers the seed and the items of
/// the third message as citations, and the body here is the gate's.
#[test]
fn the_three_message_layout_is_what_the_gate_takes() {
    let sample = samples().into_iter().find(|s| s["name"] == "ev2_three_messages").unwrap();
    let messages = messages_of(&sample);
    assert_eq!(messages.len(), 3);
    let scope = gate_scope(&messages).unwrap().unwrap();
    assert_eq!(scope.event_ids[1..], ["E2", "E3", "E4", "E5"]);
    assert_eq!(scope.event_ids[0], sample["seed_id"].as_str().unwrap());
    assert_eq!(scope.primary_ids, scope.event_ids[..2], "the seed and case_members");
    let request = sample["request"].as_str().unwrap();
    let doc = crate::evidence_v2::EvidenceV2::from_slice(
        serde_json::to_string(&serde_json::from_str::<serde_json::Value>(request).unwrap()["evidence"]).unwrap().as_bytes(),
    )
    .unwrap();
    assert_eq!(doc.items().len(), 5);
}

/// The two messages are the gate path's: the version's system line and the gate's user message.
#[test]
fn review_messages_are_the_gate_paths() {
    for (version, system) in [(ContractVersion::V1, GATE_SYSTEM_V1), (ContractVersion::V2, GATE_SYSTEM_V2)] {
        let [first, second] = review_messages(version, "request text", "evt-1");
        assert_eq!((first.role, first.content.as_str()), (Role::System, system));
        assert_eq!(second.role, Role::User);
        assert_eq!(second.content, crate::inference::router::gate_user_message("request text", "evt-1"));
    }
}

/// `constrained_json = false` leaves out `response_format` and nothing else, and so needs no
/// scope.
#[test]
fn an_unconstrained_profile_sends_no_response_format() {
    let messages = review_messages(ContractVersion::V2, "{}", "evt.dot");
    assert_eq!(review_payload("m", &messages, 640, ContractVersion::V2, true).unwrap_err().code(), "verdict_scope_required");
    let body = review_payload("m", &messages, 640, ContractVersion::V2, false).unwrap().to_value();
    let keys: Vec<&str> = body.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(keys, ["chat_template_kwargs", "max_tokens", "messages", "model", "stream", "temperature"]);
}

/// The ids a body's schema offers for a citation list.
fn offered(body: &Ordered, list: &str) -> Vec<String> {
    let body: serde_json::Value = serde_json::from_str(&body.to_json()).unwrap();
    let ids = &body["response_format"]["json_schema"]["schema"]["properties"][list]["items"]["enum"];
    ids.as_array().unwrap().iter().map(|id| id.as_str().unwrap().to_owned()).collect()
}

/// The seen failure: with every layer shown, a model cited the seed and E8 (`explain_context`)
/// as primary evidence, because the schema offered it, and the validator refused the answer. The
/// schema now offers as primary evidence only what the validator takes there: the seed and
/// `case_members`. All nine ids stay open as context, in both contracts and with thinking on.
#[test]
fn context_items_are_not_offered_as_primary_evidence() {
    use crate::evidence_v2::{ContextKind, EvidenceScope, EvidenceV2, Seed};
    use crate::testkit::ev2;
    let mut layers = ev2::every_layer();
    let rules = layers.pop().unwrap();
    layers.extend([ev2::dns("198.51.100.7"), ev2::explain_package("root", -4, Some(true)), rules]);
    let seed = Seed {
        head: ev2::head("nine-items", spud_proto::types::Severity::Low),
        rule: ev2::rule("5402", "Sudo was used to run a command as root.", "sudo", 3),
        facts: ev2::sudo("robin", "/usr/bin/apt-get update"),
    };
    let doc = EvidenceV2::build(&ev2::machine(), &seed, &layers, &[]).unwrap();
    let kinds: Vec<&str> = doc.items().iter().map(|i| i.kind.as_str()).collect();
    assert_eq!(kinds[1..], ContextKind::ALL.map(ContextKind::code));
    assert_eq!((doc.items()[7].event_id.as_str(), kinds[7]), ("E8", "explain_context"));
    let all: Vec<String> =
        std::iter::once(doc.seed_id().to_owned()).chain((2..=9).map(|n| format!("E{n}"))).collect();
    let primary = [doc.seed_id().to_owned(), "E2".to_owned()];

    let messages = crate::evidence_v2::review_messages_ev2(&doc);
    let scope = gate_scope(&messages).unwrap().unwrap();
    assert_eq!((scope.primary_ids.as_slice(), &scope.event_ids), (primary.as_slice(), &all));
    for version in [ContractVersion::V1, ContractVersion::V2] {
        for body in [
            review_payload("m", &messages, 640, version, true).unwrap(),
            thinking_payload("m", &messages, 640, 512, version, true).unwrap(),
        ] {
            assert_eq!(offered(&body, "primary_evidence"), primary);
            assert_eq!(offered(&body, "context_evidence"), all);
        }
    }

    // The schema and the validator hold the same rule: an id is offered as primary evidence
    // exactly when the validator takes it there.
    let checked = EvidenceScope::of(&doc);
    for id in &all {
        let mut cited = vec![doc.seed_id()];
        if id != doc.seed_id() {
            cited.push(id);
        }
        let reply = serde_json::json!({"type":"verdict","contract_version":2,"disposition":"needs_review",
            "confidence":"medium","abstain":false,"rule_assessment":"consistent","proposed_action":"none",
            "primary_evidence":cited,"context_evidence":[],"uncertainty":[],"summary":"x","execution":"none"});
        let reply = spud_proto::strict::parse(reply.to_string().as_bytes(), &Default::default()).unwrap();
        match crate::evidence_v2::validate_reply(&reply, &checked) {
            Ok(_) => assert!(primary.contains(id), "{id}"),
            Err(e) => {
                assert_eq!(e.code(), "context_is_not_independent_confirmation", "{id}");
                assert!(!primary.contains(id), "{id}");
            }
        }
    }
}

/// Every evidence version 1 sample: the two lists are the same, so its body did not change.
#[test]
fn evidence_version_1_offers_the_same_ids_in_both_lists() {
    let mut checked = 0;
    for sample in samples().iter().filter(|s| s.get("layout").is_none() && s.get("body").is_some()) {
        let messages = messages_of(sample);
        let scope = gate_scope(&messages).unwrap().unwrap();
        assert_eq!(scope.primary_ids, scope.event_ids);
        assert_eq!(scope.primary_ids[0], sample["seed_id"].as_str().unwrap());
        let version = version_of(sample["contract"].as_str().unwrap());
        let body = review_payload("defense-security", &messages, 640, version, true).unwrap().to_json();
        assert_eq!(body, sample["body"].as_str().unwrap());
        checked += 1;
    }
    assert!(checked >= 5, "{checked}");
}

/// The seed is always the first id offered as primary evidence, even if its own kind ended in
/// `_context` or a later item repeated its id; a later id is dropped when any item that has it
/// is context, and only the known context kinds count.
#[test]
fn the_seed_is_always_offered_as_primary_evidence() {
    let event = |id: &str, kind: serde_json::Value| {
        serde_json::json!({"event_id": id, "device_id": "guest-01", "time": 1, "severity": "low", "kind": kind, "message": "m"})
    };
    let messages = [
        Message::system("s"),
        Message::user(serde_json::json!({"untrusted_seed_event": event("evt-1", "rules_context".into())}).to_string()),
        Message::user(
            serde_json::json!({"untrusted_tool_result": [
                event("evt-1", "explain_context".into()),
                event("E2", "case_members".into()),
                event("E3", "dns_context".into()),
                event("E4", "case_members".into()),
                event("E4", "history_context".into()),
                event("E5", 7.into()),
            ]})
            .to_string(),
        ),
    ];
    let scope = gate_scope(&messages).unwrap().unwrap();
    assert_eq!(scope.event_ids, ["evt-1", "E2", "E3", "E4", "E5"]);
    assert_eq!(scope.primary_ids, ["evt-1", "E2", "E5"]);
    // A seed and nothing but context: the list is the seed, never empty.
    let alone = [
        messages[0].clone(),
        messages[1].clone(),
        Message::user(serde_json::json!({"untrusted_tool_result": [event("E2", "rules_context".into())]}).to_string()),
    ];
    let body = review_payload("m", &alone, 640, ContractVersion::V2, true).unwrap();
    assert_eq!(offered(&body, "primary_evidence"), ["evt-1"]);
    assert_eq!(offered(&body, "context_evidence"), ["evt-1", "E2"]);
}
