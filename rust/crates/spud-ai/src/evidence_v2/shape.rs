//! The shape the running manager gives an evidence version 2 document, as tables another crate
//! can check against.
//!
//! The reviewer's live qualification set (`verdict_eval::ev2_live`) must show documents in the
//! manager's present shape, and the manager (`spudd`) must send nothing the set does not know.
//! Both check against these tables: the set's own test runs [`check_shape`] on every case, and
//! the manager's test runs it on every document its real gathering code makes. When either side
//! changes what it shows, one of the two tests fails until the tables (and the set) are brought
//! along.
//!
//! The tables were first written from a catalogue of 400 real documents (seed kinds, which layers
//! come together, the members of each seed, the fixed words of each layer), then checked against
//! the manager's own gathering code. They hold:
//!
//! - [`KINDS`]: per seed kind, the layer combinations the manager sends (as the item kinds after
//!   the seed, `explain_context` left out), whether it may add `explain_context`, and the members
//!   of the seed's `what` and `untrusted`;
//! - [`CONTEXT_LAYERS`]: the five layers `not_shown` names when they are not shown;
//! - the fixed words of the context layers ([`HISTORY_WINDOW_DAYS`], [`AROUND_WINDOW`],
//!   [`NETWORK_RECORDS`], [`NEVER_CLOSE`], [`RULES_ACTIONS`], [`NEAR_BINDING_KINDS`],
//!   [`ANNOUNCED_MARKERS`], [`MISMATCH_REASONS`], [`EACH_PART`]).
//!
//! **What [`check_shape`] cannot see.** It checks member names, layer combinations and fixed
//! words, not values: not whether a count is plausible, a time is in its window, or a rule
//! sentence is the rule's. It knows nothing of a case's expected answer. A document it passes is
//! still checked strictly by [`super::EvidenceV2::from_value`] (types, bounds, `untrusted`).
use super::{EvidenceV2, SeedKind};
use spud_proto::Value;
use std::collections::BTreeSet;

/// One seed kind's shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KindShape {
    /// The seed item's `kind`.
    pub kind: &'static str,
    /// The context item kinds after the seed, in the document's order, without
    /// `explain_context`: each list is one combination the manager sends.
    pub combinations: &'static [&'static [&'static str]],
    /// The manager may add `explain_context` to any of the combinations (and name it
    /// `not_available` when it could not be read, or `budget` when the prompt budget left it out).
    pub explained: bool,
    /// The members of the seed's `what`.
    pub what: &'static [&'static str],
    /// The members of the seed's `untrusted`.
    pub untrusted: &'static [&'static str],
}

/// The five context layers `not_shown` names, each with a reason, when it is not shown.
pub const CONTEXT_LAYERS: [&str; 5] = ["baseline_context", "history_context", "nearby_context", "network_context", "rules_context"];

/// Every seed kind the manager shows a reviewer today, with its shape.
pub const KINDS: &[KindShape] = &[
    KindShape {
        kind: "gateway_event",
        combinations: &[&[], &["network_context"]],
        explained: true,
        // `transport`: the event's own transport (Wave 39D).
        what: &[
            "action",
            "category",
            "class",
            "name",
            "destination_address",
            "destination_port",
            "source_address",
            "source_port",
            "ips_signature_id",
            "transport",
        ],
        untrusted: &[],
    },
    KindShape { kind: "storage_audit", combinations: &[&[]], explained: true, what: &["endpoint", "event", "service", "success"], untrusted: &[] },
    KindShape {
        kind: "flow_alert",
        combinations: &[&[], &["network_context"]],
        // Wave 39D: the peers' offline location, ports and services in `explain_context`.
        explained: true,
        // `destination_address`, `port`: an alert about a contact (checked against the manager).
        // `transport` .. `out_if`: the triggering record's own facts (Wave 39C/39D).
        what: &[
            "counts",
            "networks",
            "source_address",
            "type",
            "words",
            "destination_address",
            "port",
            "transport",
            "source_port",
            "packets",
            "bytes",
            "direction",
            "tcp_flags",
            "in_if",
            "out_if",
        ],
        untrusted: &[],
    },
    KindShape {
        kind: "login",
        combinations: &[
            &["case_members", "baseline_context", "history_context", "nearby_context", "network_context", "rules_context"],
            &["baseline_context", "history_context", "nearby_context", "rules_context"],
            &["baseline_context", "history_context", "nearby_context", "network_context", "rules_context"],
        ],
        // Wave 39D: the source address's offline location and the machine's peers.
        explained: true,
        what: &["outcome", "method", "source_address", "address_outside", "source", "writer_verified"],
        untrusted: &["account", "line"],
    },
    KindShape {
        kind: "privilege_change",
        combinations: &[
            &["case_members", "baseline_context", "history_context", "nearby_context", "rules_context"],
            &["case_members", "baseline_context", "history_context", "nearby_context", "network_context", "rules_context"],
            // A case of one record (nothing folded into it): checked against the manager.
            &["baseline_context", "history_context", "nearby_context", "rules_context"],
            &["baseline_context", "history_context", "nearby_context", "network_context", "rules_context"],
        ],
        explained: false,
        what: &["outcome", "parts_removed", "program", "source", "writer_verified"],
        // `tty`: a sudo line with a terminal (checked against the manager).
        untrusted: &["account", "command", "cwd", "line", "run_as", "tty"],
    },
    KindShape {
        kind: "file_change",
        combinations: &[
            &["baseline_context", "history_context", "nearby_context", "rules_context"],
            &["baseline_context", "history_context", "nearby_context", "network_context", "rules_context"],
            &["case_members", "baseline_context", "history_context", "nearby_context", "rules_context"],
            &["case_members", "baseline_context", "history_context", "nearby_context", "network_context", "rules_context"],
        ],
        explained: true,
        what: &[
            "change",
            "changed",
            "content_hashed",
            "group",
            "mode_after",
            "mode_before",
            "owner_uid_after",
            "owner_uid_before",
            "size_after",
            "size_before",
            "source",
        ],
        untrusted: &["path", "root"],
    },
    KindShape {
        kind: "program_start",
        combinations: &[
            &["baseline_context", "history_context", "nearby_context", "rules_context"],
            &["case_members", "baseline_context", "history_context", "nearby_context", "rules_context"],
            &["case_members", "baseline_context", "history_context", "nearby_context", "network_context", "rules_context"],
            &["baseline_context", "history_context", "nearby_context", "network_context", "rules_context"],
        ],
        // Wave 39D: the socket address a call connected to, and the machine's peers.
        explained: true,
        // `pid`, `ppid`: the call's process and its parent (checked against the manager).
        what: &[
            "args_complete",
            "args_redacted",
            "auid",
            "euid",
            "exit",
            "key",
            "pid",
            "ppid",
            "record_types",
            "session",
            "source",
            "success",
            "uid",
            "writer_verified",
        ],
        untrusted: &["args", "comm", "cwd", "exe", "tty"],
    },
    // `text_omitted`: the library's form of a line the sensor did not send (not in the 400 real
    // documents, which all had their line). `method`, `status`, `url`: a line the web access log
    // decoder read (checked against the manager).
    KindShape {
        kind: "log_line",
        combinations: &[&["baseline_context", "history_context", "nearby_context", "network_context", "rules_context"]],
        // Wave 39D: a network-watch line's socket, its owner and the machine's peers.
        explained: true,
        what: &["address", "decoder", "source", "writer_verified", "text_omitted", "method", "status"],
        untrusted: &["file", "line", "url"],
    },
];

/// The members a seed's message may have.
pub const SEED_MESSAGE: [&str; 5] = ["rule", "what", "untrusted", "cut", "non_ascii"];
/// `history_context.window_days`.
pub const HISTORY_WINDOW_DAYS: u64 = 90;
/// `window` of `nearby_context` and `network_context`.
pub const AROUND_WINDOW: &str = "-15m..+0s";
/// The members of `network_context.records`, in each form the manager sends: the network
/// sensor's four kinds and the flow alerts; the four kinds alone (no flow input, or its
/// admission history no longer reaches back to the case); the flow alerts alone (the network
/// sensor holds no record of the case's machine or addresses).
pub const NETWORK_RECORDS: [&[&str]; 3] =
    [&["conn", "dns", "flow_alerts", "http", "tls"], &["conn", "dns", "http", "tls"], &["flow_alerts"]];
/// `rules_context.closing`: what the fixed rules alone conclude (`would_close` names its `class`;
/// while closing is in trial it closes nothing).
pub const RULES_CLOSING: [&str; 2] = ["stays_open", "would_close"];
/// `rules_context.actions`.
pub const RULES_ACTIONS: [&str; 2] = ["none", "not_decided"];
/// `rules_context.never_close` reasons: every reason the closing step can give (its codes
/// without `never_`).
pub const NEVER_CLOSE: [&str; 12] = [
    "protected_machine",
    "keys_tasks_services_or_accounts",
    "high_or_critical",
    "root_shell_without_session",
    "first_appearance",
    "login_by_no_login_account",
    "about_the_sensors",
    "self_test",
    "unmapped_machine",
    "model_unsure_or_disagreed",
    "reopened_before",
    "unrecognised_rule",
];
/// `baseline_context.near_binding.kind`: every kind of routine binding the manager can name as
/// near.
pub const NEAR_BINDING_KINDS: [&str; 7] = ["session", "admin_ssh", "admin_sudo", "integration", "audit_host", "package", "service_sudo"];
/// `baseline_context.announced.marker`.
pub const ANNOUNCED_MARKERS: [&str; 2] = ["announced", "announcement_mismatch"];
/// `baseline_context.announced.reason` of a mismatch.
pub const MISMATCH_REASONS: [&str; 5] = ["outside_window", "removed", "no_content_hash", "content_unchanged", "other_content"];
/// The parts `baseline_context.each_part` names.
pub const EACH_PART: [&str; 7] = ["account", "command", "folder", "path", "program", "run_as", "source_address"];

/// The shape of a seed kind, when the tables hold it.
pub fn kind(code: &str) -> Option<&'static KindShape> {
    KINDS.iter().find(|k| k.kind == code)
}

/// The problems that need a person's eye only when the case shows what the manager does not send
/// yet (a role on a sensor's machine, a machine eligible for containment, the owner's answers
/// counted): the live set's "future" cases carry them on purpose.
pub const FUTURE_ONLY: [&str; 3] = ["machine_role_on_sensor", "containment_eligible", "history_owner_counted"];

/// Check a document against the tables: one fixed code per problem, with the member or layer it
/// is about after a colon (`layers_not_known:login:baseline_context+rules_context`). Empty: the
/// document is a form the tables know. The codes:
///
/// - `seed_kind_not_known:<kind>`, `context_kind_not_known:<kind>`;
/// - `layers_not_known:<kind>:<layers joined by +, or ->`, `explain_not_known:<kind>`;
/// - `not_shown_missing:<layer>`, `not_shown_extra:<layer>`, `not_shown_reason:<layer>:<why>`,
///   `line_not_named` / `line_named:sensor_sent_no_text` (a line the sensor did not send is
///   named `sensor_sent_no_text`, and only such a line);
/// - `machine_role:<role>`, `machine_role_on_sensor:<role>`, `containment_eligible`;
/// - `seed_member_not_known:<member>`, `what_member_not_known:<kind>.<member>`,
///   `untrusted_member_not_known:<kind>.<member>`;
/// - `history_not_trial`, `history_would_close`, `history_model`, `history_window`,
///   `history_stayed_open_differs`, `history_member_missing:<member>`, `history_owner_counted`;
/// - `rules_closing` (a closing word not known, or a class without `would_close`),
///   `rules_actions`, `rules_never_close:<reason>`;
/// - `nearby_window`, `nearby_logins_missing`, `network_window`, `network_records:<members>`;
/// - `near_binding_kind:<kind>`, `announced_marker`, `announced_reason`, `each_part:<part>`;
/// - `message_unreadable:<item kind>`.
pub fn check_shape(doc: &EvidenceV2) -> Vec<String> {
    let mut out = Vec::new();
    let items: Vec<(String, Value)> = doc
        .item_values()
        .iter()
        .map(|item| {
            let kind = item.get("kind").and_then(Value::as_str).unwrap_or_default().to_owned();
            let message = item
                .get("message")
                .and_then(Value::as_str)
                .and_then(|text| spud_proto::strict::parse(text.as_bytes(), &Default::default()).ok())
                .unwrap_or(Value::Null);
            (kind, message)
        })
        .collect();
    for (kind, message) in &items {
        if message.as_object().is_none() {
            out.push(format!("message_unreadable:{kind}"));
        }
    }
    let Some(((seed_kind, seed), context)) = items.split_first() else {
        out.push("seed_kind_not_known:-".into());
        return out;
    };
    let Some(shape) = kind(seed_kind) else {
        out.push(format!("seed_kind_not_known:{seed_kind}"));
        return out;
    };
    // The layers, as the manager sends them for this seed kind.
    let shown: Vec<&str> = context.iter().map(|(k, _)| k.as_str()).collect();
    let explained = shown.contains(&"explain_context");
    if explained && !shape.explained {
        out.push(format!("explain_not_known:{seed_kind}"));
    }
    let layers: Vec<&str> = shown.iter().copied().filter(|k| *k != "explain_context").collect();
    if !shape.combinations.contains(&layers.as_slice()) {
        let joined = if layers.is_empty() { "-".to_owned() } else { layers.join("+") };
        out.push(format!("layers_not_known:{seed_kind}:{joined}"));
    }
    // not_shown: exactly the context layers not shown, each not available (the network of a
    // gateway event or a flow alert may be not kept); `explain_context` not available or budget
    // only where the manager adds it; the line only when the sensor did not send it.
    let what = seed.get("what");
    let omitted = what.and_then(|w| w.get("text_omitted")) == Some(&Value::Bool(true));
    let mut line = None;
    let mut named = BTreeSet::new();
    for n in doc.not_shown() {
        let (layer, why) = (n.layer.code(), n.why.code());
        if layer == "line" {
            line = Some(why);
            continue;
        }
        named.insert(layer);
        if layer == "explain_context" {
            if !shape.explained || explained {
                out.push(format!("not_shown_extra:{layer}"));
            } else if !matches!(why, "not_available" | "budget") {
                out.push(format!("not_shown_reason:{layer}:{why}"));
            }
            continue;
        }
        if !CONTEXT_LAYERS.contains(&layer) || shown.contains(&layer) {
            out.push(format!("not_shown_extra:{layer}"));
            continue;
        }
        let not_kept_ok = layer == "network_context" && matches!(seed_kind.as_str(), "gateway_event" | "flow_alert");
        if !(why == "not_available" || (not_kept_ok && why == "not_kept")) {
            out.push(format!("not_shown_reason:{layer}:{why}"));
        }
    }
    for layer in CONTEXT_LAYERS {
        if !shown.contains(&layer) && !named.contains(layer) {
            out.push(format!("not_shown_missing:{layer}"));
        }
    }
    // A line the sensor did not send is named `sensor_sent_no_text`, and only such a line; a line
    // left out for another reason (not kept, withheld, the budget) may be named with it.
    match (line == Some("sensor_sent_no_text"), omitted) {
        (true, false) => out.push("line_named:sensor_sent_no_text".into()),
        (false, true) => out.push("line_not_named".into()),
        _ => {}
    }
    // The machine: the gateway's and the storage machine's roles, none for a sensor's machine;
    // containment never eligible today.
    let machine = doc.data().get("machine");
    let role = machine.and_then(|m| m.get("role")).and_then(Value::as_str);
    match (seed_kind.as_str(), role) {
        ("gateway_event", Some("gateway")) | ("storage_audit", Some("storage")) => {}
        ("gateway_event" | "storage_audit", other) => out.push(format!("machine_role:{}", other.unwrap_or("-"))),
        (_, Some(role)) => out.push(format!("machine_role_on_sensor:{role}")),
        (_, None) => {}
    }
    if machine.and_then(|m| m.get("containment_eligible")) != Some(&Value::Bool(false)) {
        out.push("containment_eligible".into());
    }
    // The seed's members.
    for k in keys(Some(seed)) {
        if !SEED_MESSAGE.contains(&k.as_str()) {
            out.push(format!("seed_member_not_known:{k}"));
        }
    }
    for k in keys(what) {
        if !shape.what.contains(&k.as_str()) {
            out.push(format!("what_member_not_known:{seed_kind}.{k}"));
        }
    }
    for k in keys(seed.get("untrusted")) {
        if !shape.untrusted.contains(&k.as_str()) {
            out.push(format!("untrusted_member_not_known:{seed_kind}.{k}"));
        }
    }
    // Each context layer in the manager's present forms.
    for (k, m) in context {
        match k.as_str() {
            "history_context" => history(m, &mut out),
            "rules_context" => {
                let closing = m.get("closing").and_then(Value::as_str);
                let class = m.get("class").and_then(Value::as_str).is_some_and(|c| !c.is_empty());
                if !closing.is_some_and(|c| RULES_CLOSING.contains(&c)) || class != (closing == Some("would_close")) {
                    out.push("rules_closing".into());
                }
                if !m.get("actions").and_then(Value::as_str).is_some_and(|a| RULES_ACTIONS.contains(&a)) {
                    out.push("rules_actions".into());
                }
                for reason in strs(m.get("never_close")) {
                    if !NEVER_CLOSE.contains(&reason.as_str()) {
                        out.push(format!("rules_never_close:{reason}"));
                    }
                }
            }
            "nearby_context" => {
                if m.get("window").and_then(Value::as_str) != Some(AROUND_WINDOW) {
                    out.push("nearby_window".into());
                }
                if m.get("logins").is_none() {
                    out.push("nearby_logins_missing".into());
                }
            }
            "network_context" => {
                if m.get("window").and_then(Value::as_str) != Some(AROUND_WINDOW) {
                    out.push("network_window".into());
                }
                let records = keys(m.get("records"));
                if !NETWORK_RECORDS.iter().any(|form| records.iter().map(String::as_str).eq(form.iter().copied())) {
                    out.push(format!("network_records:{}", records.into_iter().collect::<Vec<_>>().join("+")));
                }
            }
            "baseline_context" => baseline(m, &mut out),
            "case_members" | "explain_context" => {}
            other => out.push(format!("context_kind_not_known:{other}")),
        }
    }
    out
}

/// `history_context` as the manager sends it while closing is in trial: marked `trial` once
/// anything ended (with nothing counted there is nothing to mark), no `would_close` or `model`
/// counts, the 90-day window, everything that ended still open, and the owner's answers not
/// counted yet.
fn history(m: &Value, out: &mut Vec<String>) {
    let ended = m.get("same_kind_here").and_then(Value::as_u64).is_none_or(|n| n > 0);
    if ended && m.get("trial") != Some(&Value::Bool(true)) {
        out.push("history_not_trial".into());
    }
    if !keys(m.get("would_close")).is_empty() {
        out.push("history_would_close".into());
    }
    if !keys(m.get("model")).is_empty() {
        out.push("history_model".into());
    }
    if m.get("window_days").and_then(Value::as_u64) != Some(HISTORY_WINDOW_DAYS) {
        out.push("history_window".into());
    }
    if m.get("stayed_open") != m.get("same_kind_here") {
        out.push("history_stayed_open_differs".into());
    }
    let mut owner = 0u64;
    for k in ["owner_agreed", "owner_disagreed", "reopened"] {
        match m.get(k).and_then(Value::as_u64) {
            Some(n) => owner = owner.saturating_add(n),
            None => out.push(format!("history_member_missing:{k}")),
        }
    }
    if owner > 0 {
        out.push("history_owner_counted".into());
    }
}

fn baseline(m: &Value, out: &mut Vec<String>) {
    if let Some(b) = m.get("near_binding").filter(|b| !b.is_null()) {
        let kind = b.get("kind").and_then(Value::as_str).unwrap_or("-");
        if !NEAR_BINDING_KINDS.contains(&kind) {
            out.push(format!("near_binding_kind:{kind}"));
        }
    }
    if let Some(a) = m.get("announced").filter(|a| !a.is_null()) {
        let reason = a.get("reason").and_then(Value::as_str);
        match a.get("marker").and_then(Value::as_str) {
            Some("announced") if a.get("reason").is_none() => {}
            Some("announcement_mismatch") if reason.is_some_and(|r| MISMATCH_REASONS.contains(&r)) => {}
            Some(marker) if ANNOUNCED_MARKERS.contains(&marker) => out.push("announced_reason".into()),
            _ => out.push("announced_marker".into()),
        }
    }
    for part in keys(m.get("each_part")) {
        if !EACH_PART.contains(&part.as_str()) {
            out.push(format!("each_part:{part}"));
        }
    }
}

fn keys(v: Option<&Value>) -> BTreeSet<String> {
    v.and_then(Value::as_object).map(|m| m.keys().cloned().collect()).unwrap_or_default()
}

fn strs(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect()).unwrap_or_default()
}

/// Every seed kind the library can build that the tables do not hold (today the old system's
/// imported alert, which the manager does not show).
pub fn kinds_not_held() -> Vec<SeedKind> {
    SeedKind::ALL.into_iter().filter(|k| kind(k.code()).is_none()).collect()
}
