//! Tests of the guided integration inventory: explicit selection only, the link check, the
//! evidence rule for "observed", fail-closed file reading, the sanitized projection and escaping.

use serde_json::{Value, json};

use super::*;

const NOW: u64 = 1_700_100_000;

fn entry(id: &str) -> Value {
    json!({
        "id": id, "name": "DNS hour feed", "kind": "dns_feed", "selection_mode": "explicit",
        "owner": "coordinator", "observed_state": "observed",
        "observed_at_unix": NOW - 600, "receipt": "receipts/dns-hour-0007",
        "permissions": {"access": "read_only", "scope": "Reads the hourly DNS export.", "custody": "Export written by the gateway account; read by the console account."},
        "reference_url": "https://example.org/docs/dns-feed"
    })
}

fn file(entries: Vec<Value>) -> Value {
    json!({"schema": INVENTORY_SCHEMA, "generated_at_unix": NOW - 3600, "authority": "none", "performs_nothing": true, "entries": entries})
}

fn project_value(v: &Value) -> std::result::Result<Projection, &'static str> {
    projection_from_bytes(&serde_json::to_vec(v).unwrap(), NOW).map_err(|e| e.code())
}

fn one(e: Value) -> ProjEntry {
    project_value(&file(vec![e])).unwrap().entries.remove(0)
}

fn set(mut v: Value, key: &str, new: Value) -> Value {
    v[key] = new;
    v
}

fn panel(p: &Projection) -> String {
    render_projection(p).unwrap().into_string()
}

#[test]
fn explicit_entries_are_shown_with_owner_permissions_and_a_checked_link() {
    let p = project_value(&file(vec![entry("dns-hour"), set(entry("flow"), "selection_mode", json!("manual"))])).unwrap();
    assert_eq!(p.entries.len(), 2);
    let s = p.entries[0].shown.as_ref().unwrap();
    assert_eq!((s.shown_state.as_str(), s.state_note.as_deref()), ("observed", None));
    assert_eq!(s.reference, Some(Reference { href: "https://example.org/docs/dns-feed".into(), local: false }));
    let html = panel(&p);
    for want in ["Integration inventory", "DNS hour feed", "coordinator", "Read only", "Explicitly selected by the owner", "Added by hand",
                 "receipts/dns-hour-0007", "href=\"https://example.org/docs/dns-feed\"", "rel=\"noopener noreferrer nofollow\"", DECLARATIVE] {
        assert!(html.contains(want), "{want}");
    }
    assert!(html.contains("2 listed, 2 observed with a receipt, 0 refused"));
}

#[test]
fn automatic_discovery_or_enrollment_is_refused() {
    for mode in ["auto_discovery", "auto-enrolled", "Discovered", "network_scan", "autoenroll", "whatever"] {
        let mut bad = entry("cam");
        bad["selection_mode"] = json!(mode);
        bad["owner"] = json!("SECRET-OWNER-TEXT");
        let e = one(bad);
        assert!(e.shown.is_none(), "{mode}");
        let want = if mode == "whatever" { "unknown_selection_mode" } else { "automatic_selection_refused" };
        assert_eq!(e.refusals, vec![want.to_owned()], "{mode}");
        let html = panel(&Projection { generated_at_unix: 0, checked_at_unix: NOW, redactions: Tally::default(), entries: vec![e] });
        assert!(html.contains("Refused") && html.contains(want) && !html.contains("SECRET-OWNER-TEXT") && !html.contains("example.org"));
    }
}

#[test]
fn unsafe_links_are_hard_refused_and_never_carried() {
    let cases = [
        ("https://user:pass@example.org/x", "url_userinfo"),
        ("https://example.org/x?token=abc", "url_secret_parameter"),
        ("https://example.org/x?api_key=abc", "url_secret_parameter"),
        ("https://example.org/x?X-Amz-Signature=abc", "url_secret_parameter"),
        ("https://example.org/x?sig=abc", "url_secret_parameter"),
        ("https://example.org/x#access_token=abc", "url_secret_parameter"),
        ("https://example.org/x?%74oken=abc", "url_secret_parameter"),
        ("javascript:alert(1)", "url_scheme_refused"),
        ("JaVaScRiPt:alert(1)", "url_scheme_refused"),
        ("data:text/html,hi", "url_scheme_refused"),
        ("file:///etc/passwd", "url_scheme_refused"),
        ("http://example.org/x", "url_scheme_refused"),
        ("ftp://example.org/x", "url_scheme_refused"),
        ("docs/javascript%3Aalert(1)", "url_scheme_refused"),
        ("https://10.0.0.0/x", "url_private_host"),
        ("https://192.168.0.0:8443/", "url_private_host"),
        ("https://169.254.1.1/", "url_private_host"),
        ("https://127.0.0.1/", "url_private_host"),
        ("https://100.64.0.9/", "url_private_host"),
        ("https://[::1]/", "url_private_host"),
        ("https://[fe80::1]/", "url_private_host"),
        ("https://[fd00::1]/", "url_private_host"),
        ("https://localhost/", "url_private_host"),
        ("https://sample-host.lan/", "url_private_host"),
        ("https://intranet/", "url_private_host"),
        ("https://8.8.8.8/", "url_ip_literal"),
        ("https://2130706433/", "url_ip_literal"),
        ("https://0x7f.1/", "url_ip_literal"),
        ("//example.org/x", "url_bad_form"),
        ("docs/../../etc", "url_bad_form"),
        ("https://example.org/a/%2e%2e/b", "url_bad_form"),
        ("https://example.org/%252e", "url_bad_form"),
        ("https://example.org:99999/", "url_bad_form"),
        ("https://example.org/a b", "url_unsafe_character"),
        ("https://example.org/a\nb", "url_unsafe_character"),
        ("https://example.org/\"onmouseover=x", "url_unsafe_character"),
        ("https://exämple.org/", "url_unsafe_character"),
        ("https://example.org/%0a", "url_unsafe_character"),
        ("", "url_unsafe_character"),
        ("https://example.org/contact/owner@example.com", "url_sensitive_content"),
        ("https://example.org/hosts/172.16.0.0", "url_sensitive_content"),
        // Neon Pass 1 #2: credential parameter names, suffixed and bracketed keys.
        ("https://example.org/x?session_id=deadbeef123456", "url_secret_parameter"),
        ("https://example.org/x?jwt=abc123def456", "url_secret_parameter"),
        ("https://example.org/x?bearer=abc123def456", "url_secret_parameter"),
        ("https://example.org/x?sid=abc123", "url_secret_parameter"),
        ("https://example.org/x?api_token_v2=abc123", "url_secret_parameter"),
        ("https://example.org/x?secret_val=abc123", "url_secret_parameter"),
        ("https://example.org/x?token[0]=abc123", "url_secret_parameter"),
        ("https://example.org/x?auth[secret]=abc123", "url_secret_parameter"),
        ("https://example.org/x?page=1&JSESSIONID=abc123", "url_secret_parameter"),
        ("docs/feeds.md?user[pass]=abc123", "url_secret_parameter"),
        // Neon Pass 1 #4: punycode, hyphen and length rules for host names.
        ("https://xn--pple-43d.com/", "url_bad_form"),
        ("https://docs.xn--80ak6aa92e.com/x", "url_bad_form"),
        ("https://--.--/", "url_bad_form"),
        ("https://-bad.example.org/", "url_bad_form"),
        ("https://bad-.example.org/", "url_bad_form"),
        ("https://example.org-/", "url_bad_form"),
    ];
    for (url, code) in cases {
        assert_eq!(check_reference(url), Err(code), "{url:?}");
        let e = one(set(entry("x"), "reference_url", json!(url)));
        assert!(e.shown.is_none() && e.refusals == vec![code.to_owned()], "{url:?}");
        let projected = serde_json::to_string(&e).unwrap();
        assert!(url.is_empty() || !projected.contains(url), "{url:?}");
    }
    assert_eq!(check_reference(&format!("https://example.org/{}", "a".repeat(MAX_URL_BYTES))), Err("url_too_long"));
    // A 64-byte label, and a 254-byte host name made of legal labels, are refused; 63 and 253 pass.
    let label = |n: usize| "a".repeat(n);
    let host_of = |n: usize| {
        let mut h = format!("{}.{}.{}", label(63), label(63), label(63));
        h.push('.');
        h.push_str(&label(n - h.len() - 4));
        h.push_str(".org");
        assert_eq!(h.len(), n);
        h
    };
    assert_eq!(check_reference(&format!("https://{}.example.org/", label(64))), Err("url_bad_form"));
    assert_eq!(check_reference(&format!("https://{}/", host_of(254))), Err("url_bad_form"));
    assert!(check_reference(&format!("https://{}.example.org/", label(63))).is_ok());
    assert!(check_reference(&format!("https://{}/", host_of(253))).is_ok());
    for good in [
        "https://example.org/docs/a.md",
        "https://docs.example.org:443/x?page=2#part",
        "https://example.org/x?page=2&lang=en",
        "https://my-docs.example-site.org/a",
        "/docs/runbook/backup.md",
        "docs/feeds.md",
        "docs/feeds.md?page=2&lang=en",
    ] {
        assert!(check_reference(good).is_ok(), "{good}");
    }
    assert!(check_reference("/docs/x.md").unwrap().local);
}

#[test]
fn observed_needs_a_time_and_a_receipt_and_is_judged_for_freshness() {
    let shown = |e: Value| {
        let s = one(e).shown.unwrap();
        (s.shown_state, s.state_note)
    };
    let mut no_receipt = entry("a");
    no_receipt.as_object_mut().unwrap().remove("receipt");
    assert_eq!(shown(no_receipt), ("unqualified".into(), Some("observed_without_evidence".into())));
    let mut no_time = entry("a");
    no_time.as_object_mut().unwrap().remove("observed_at_unix");
    assert_eq!(shown(no_time), ("unqualified".into(), Some("observed_without_evidence".into())));
    assert_eq!(shown(set(entry("a"), "observed_at_unix", json!(NOW + 3600))), ("unqualified".into(), Some("observed_in_future".into())));
    assert_eq!(shown(set(entry("a"), "observed_at_unix", json!(NOW - 2 * 86_400))), ("stale".into(), Some("observation_older_than_limit".into())));
    assert_eq!(shown(set(set(entry("a"), "observed_at_unix", json!(NOW - 2 * 86_400)), "stale_after_seconds", json!(3 * 86_400))), ("observed".into(), None));
    assert_eq!(shown(set(entry("a"), "receipt", json!("not a <receipt>"))), ("unqualified".into(), Some("receipt_invalid".into())));
    // Other declared states stay as declared, with or without evidence.
    for state in ["stale", "missing", "unconfigured", "unqualified", "disabled"] {
        assert_eq!(shown(set(entry("a"), "observed_state", json!(state))), (state.into(), None));
    }
    let e = one(set(entry("a"), "observed_state", json!("green")));
    assert_eq!(e.refusals, vec!["unknown_state".to_owned()]);
    // A tampered projection claiming "observed" without evidence is refused at drawing time.
    let mut p = project_value(&file(vec![entry("a")])).unwrap();
    p.entries[0].shown.as_mut().unwrap().receipt = None;
    assert!(render_projection(&p).is_err());
    let html = render_member(Some(&json!({"status": "available", "inventory": serde_json::to_value(&p).unwrap()}))).unwrap().into_string();
    assert!(html.contains("could not be validated") && !html.contains("DNS hour feed"));
}

#[test]
fn other_entry_rules_refuse_the_entry_only() {
    let mut missing_custody = entry("b");
    missing_custody["permissions"]["custody"] = json!("  ");
    let mut bad_access = entry("c");
    bad_access["permissions"]["access"] = json!("root");
    let p = project_value(&file(vec![
        entry("a"),
        missing_custody,
        bad_access,
        set(entry("d"), "kind", json!("everything")),
        set(entry("e"), "owner", json!("")),
        set(entry("f"), "stale_after_seconds", json!(1)),
        // Neon Pass 1 #5: hidden characters alone are blank.
        set(entry("g"), "owner", json!("\u{200b}\u{feff}")),
        set(entry("h"), "name", json!(" \u{2060}\t\u{200d} ")),
    ]))
    .unwrap();
    let codes: Vec<Vec<String>> = p.entries.iter().map(|e| e.refusals.clone()).collect();
    assert_eq!(codes, vec![vec![], vec!["custody_missing".to_owned()], vec!["unknown_access".to_owned()], vec!["unknown_kind".to_owned()],
                           vec!["owner_missing".to_owned()], vec!["stale_limit_out_of_range".to_owned()],
                           vec!["owner_missing".to_owned()], vec!["name_missing".to_owned()]]);
    let mut hidden_custody = entry("i");
    hidden_custody["permissions"]["custody"] = json!("\u{200b}");
    assert_eq!(one(hidden_custody).refusals, vec!["custody_missing".to_owned()]);
    // A note of hidden characters only is dropped, not shown as replacement marks.
    let s = one(set(entry("j"), "note", json!("\u{200b}\u{feff}"))).shown.unwrap();
    assert_eq!(s.note, None);
    assert!(panel(&p).contains("Some entries were refused."));
}

#[test]
fn the_whole_file_is_refused_on_structural_faults() {
    let refused = |v: Value| project_value(&v).unwrap_err();
    assert_eq!(refused(set(file(vec![]), "schema", json!("v2"))), "integration_inventory_unsupported");
    assert_eq!(refused(set(file(vec![]), "authority", json!("operator"))), "integration_inventory_claims_authority");
    assert_eq!(refused(set(file(vec![]), "performs_nothing", json!(false))), "integration_inventory_claims_authority");
    assert_eq!(refused(file(vec![entry("a"), entry("a")])), "integration_inventory_duplicate_id");
    assert_eq!(refused(file(vec![entry("Not An Id")])), "integration_inventory_format");
    assert_eq!(refused(file(vec![entry("10.0.0.0")])), "integration_inventory_format");
    assert_eq!(refused(file(vec![set(entry("a"), "auto_enroll", json!(true))])), "integration_inventory_format");
    assert_eq!(refused(set(file(vec![]), "discovered", json!([]))), "integration_inventory_format");
    assert_eq!(refused(file((0..=MAX_ENTRIES).map(|i| entry(&format!("e{i}"))).collect())), "integration_inventory_bound");
    assert_eq!(refused(set(file(vec![]), "generated_at_unix", json!(1.5))), "integration_inventory_bound");
    assert_eq!(projection_from_bytes(&vec![b' '; MAX_INVENTORY_JSON_BYTES + 1], NOW).unwrap_err().code(), "integration_inventory_bound");
    assert_eq!(projection_from_bytes(b"{\"schema\":1,\"schema\":2}", NOW).unwrap_err().code(), "integration_inventory_bound");
}

#[test]
fn free_text_is_redacted_escaped_and_counted() {
    let mut e = entry("a");
    e["name"] = json!("<script>alert(1)</script> feed");
    e["owner"] = json!("ops <b>team</b>");
    e["permissions"]["scope"] = json!("Reads from 172.16.0.0 with password=hunter2");
    e["note"] = json!("ask owner@example.org");
    let p = project_value(&file(vec![e])).unwrap();
    assert_eq!(p.redactions.total(), 3);
    let html = panel(&p);
    assert!(!html.contains("<script>") && !html.contains("<b>") && html.contains("&lt;script&gt;"));
    for leaked in ["172.16.0.0", "hunter2", "owner@example.org"] {
        assert!(!html.contains(leaked), "{leaked}");
        assert!(!serde_json::to_string(&p).unwrap().contains(leaked), "{leaked}");
    }
    assert!(html.contains("data-redactions-applied=\"3\""));
}

#[test]
fn members_fail_closed() {
    let read = |bytes: &[u8]| member(Ok(bytes.to_vec()), NOW as f64);
    let good = read(&serde_json::to_vec(&file(vec![entry("a")])).unwrap());
    assert_eq!(good["status"], "available");
    assert!(render_member(Some(&good)).unwrap().into_string().contains("DNS hour feed"));
    assert_eq!(read(b"{}"), json!({"status": "unavailable", "reason": "snapshot_invalid"}));
    assert_eq!(member(Err(Unavailable::Unreadable), 0.0), json!({"status": "unavailable", "reason": "snapshot_unreadable"}));
    assert!(render_member(None).is_none());
    for (m, want) in [
        (json!({"status": "unavailable", "reason": "snapshot_missing"}), "file is missing"),
        (json!({"status": "unavailable", "reason": "snapshot_unreadable"}), "could not be read as a private file"),
        (json!({"status": "unavailable", "reason": "snapshot_invalid"}), "was refused"),
        (json!({"status": "available"}), "could not be validated"),
        (json!({"status": "available", "inventory": {"entries": []}}), "could not be validated"),
    ] {
        assert!(render_member(Some(&m)).unwrap().into_string().contains(want), "{m}");
    }
}
