//! Tests of [`super`]: synthetic cases only (RFC 5737 addresses, `.example.test` names,
//! placeholder MACs and tokens built at run time).

use super::*;

const SALT: [u8; 32] = [7; 32];
const OTHER_SALT: [u8; 32] = [9; 32];
const CASE_ID: &str = "case-20270115-0042";

fn code(e: &crate::CasesError) -> &'static str {
    e.code()
}

/// A tailnet name, assembled so the source holds none.
fn tailnet(host: &str) -> String {
    [host, ".tail1234", ".ts", ".net"].concat()
}

/// A forge token of the right shape, assembled so the source holds none.
fn forge_token() -> String {
    ["ghp", "_", &"example".repeat(6)].concat()
}

fn rich() -> CommunityShareInput {
    CommunityShareInput {
        export: SanitizedExportInput {
            case_id: CASE_ID.into(),
            state: "closed".into(),
            severity: "high".into(),
            // 2027-01-15T08:00:00Z and a minute later.
            created_utc: Some(1_800_000_000),
            updated_utc: Some(1_800_000_060),
            rule_codes: vec!["100200".into(), "ssh_key_read".into()],
            host_label: Some("web01.example.test".into()),
            source_ips: vec!["192.0.2.44".into()],
            usernames: vec!["alice".into()],
            summary_lines: vec![
                "web01 read /home/alice/.ssh/id_ed25519 for alice from 192.0.2.44".into(),
                format!("NIC aa:bb:cc:dd:ee:11 talked to {}", tailnet("box01")),
                format!("{CASE_ID} opened 2027-01-15T08:00:00Z by labmaster on db02.corp.example.test"),
            ],
            ai_verdict_summary: Some(format!(
                "198.51.100.7 sent Authorization: Bearer exampletoken123 and {} via atlas-gw",
                forge_token()
            )),
            timeline_notes: vec!["Observed: 2027-01-15T07:59:58Z".into(), "Held at 08:01:12, epoch 1800000072".into()],
            evidence_digest: Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into()),
        },
        contribution_kind: CommunityContributionKind::FalsePositive,
        owner_ruling: CommunityOwnerRuling::SafeRoutine,
        spudguard_version: "1.0.0".into(),
        os_family: Some("Linux".into()),
        line1_disposition: Some("routine".into()),
        line2_disposition: Some("needs_look".into()),
        line3_disposition: Some("safe".into()),
        line3_why: Some(
            "Backup job on web01 by svc-backup reads the key nightly; see C:\\Users\\alice\\notes.txt, mail ops@example.test"
                .into(),
        ),
        playbook_outcome: Some("Quarantine of 192.0.2.44 lifted after 2 h; token=hunter2hunter2".into()),
        operator_context: Some("Seen at three sites. MAC aa-bb-cc-dd-ee-12, folder /Users/alice".into()),
        extra_private_terms: vec!["labmaster".into(), "atlas-gw".into(), "svc-backup".into(), ".corp.example.test".into()],
    }
}

/// Everything private in [`rich`].
fn secrets() -> Vec<String> {
    let mut all: Vec<String> = [
        "192.0.2.44",
        "198.51.100.7",
        "aa:bb:cc:dd:ee:11",
        "aa-bb-cc-dd-ee-12",
        "alice",
        "web01",
        "box01",
        ".ts.net",
        "tail1234",
        "labmaster",
        "atlas-gw",
        "svc-backup",
        "corp.example.test",
        "db02",
        "exampletoken123",
        "hunter2",
        "ops@example.test",
        CASE_ID,
        "20270115",
        "0123456789abcdef",
    ]
    .map(str::to_owned)
    .into();
    all.push(forge_token());
    all.push(tailnet("box01"));
    all
}

/// Exact times of [`rich`].
const TIMES: [&str; 7] = ["T08:00", "T07:59", "08:00:00", "07:59:58", "08:01:12", "1800000072", "1800000000"];

#[test]
fn a_rich_case_renders_as_json_and_markdown() {
    let input = rich();
    let json = render_community_case_json(&input, &SALT).unwrap();
    let markdown = render_community_case_markdown(&input, &SALT).unwrap();
    let bundle = build_community_case(&input, &SALT).unwrap();

    let parsed: CommunityCaseBundle = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, bundle);
    assert_eq!(bundle.schema, COMMUNITY_CASE_SCHEMA);
    assert_eq!(bundle.privacy_notice, COMMUNITY_PRIVACY_NOTICE);
    assert_eq!(bundle.review_checklist.len(), 3);
    assert_eq!((bundle.contribution_kind.as_str(), bundle.owner_ruling.as_str()), ("false_positive", "safe_routine"));
    assert_eq!((bundle.severity.as_str(), bundle.state.as_str()), ("high", "closed"));
    assert_eq!(bundle.rule_codes, ["100200", "ssh_key_read"]);
    assert_eq!(bundle.os_family.as_deref(), Some("linux"));
    assert_eq!(bundle.spudguard_version, "1.0.0");
    let lines = [&bundle.line1_disposition, &bundle.line2_disposition, &bundle.line3_disposition];
    assert_eq!(lines.map(|l| l.as_deref()), [Some("routine"), Some("needs_look"), Some("safe")]);

    let host = bundle.host_pseudonym.clone().unwrap();
    assert!(host.starts_with("host-") && host.len() == 13, "{host}");
    let summary = bundle.summary_lines.join("\n");
    assert!(summary.starts_with(&format!("{host} read /home/<user-redacted>/... for user-")), "{summary}");
    assert!(summary.contains("NIC <mac-redacted> talked to <private-domain-redacted>"), "{summary}");
    assert!(summary.contains("<site-term-redacted> opened 2027-01-15 by <site-term-redacted> on <site-term-redacted>"));
    let verdict = bundle.ai_verdict_summary.clone().unwrap();
    assert_eq!(
        verdict,
        "<ip-redacted> sent Authorization: <secret-redacted> and <secret-redacted> via <site-term-redacted>"
    );
    assert_eq!(bundle.timeline_notes, ["Observed: 2027-01-15", "Held at <time-redacted>, epoch <time-redacted>"]);
    assert_eq!(
        bundle.line3_why.as_deref(),
        Some(&*format!(
            "Backup job on {host} by <site-term-redacted> reads the key nightly; see C:\\Users\\<user-redacted>\\..., mail <email-redacted>"
        ))
    );
    let outcome = bundle.playbook_outcome.clone().unwrap();
    assert!(outcome.starts_with("Quarantine of ip-") && outcome.ends_with("token=<secret-redacted>"), "{outcome}");
    assert_eq!(
        bundle.operator_context.as_deref(),
        Some("Seen at three sites. MAC <mac-redacted>, folder /Users/<user-redacted>")
    );

    // The card: table, checklist, and the very JSON in a fenced block.
    assert!(markdown.starts_with(MD_TITLE));
    assert!(markdown.contains(COMMUNITY_PRIVACY_NOTICE) && markdown.contains(COMMUNITY_LIMITATION));
    assert!(markdown.contains(&format!("| Host | `{host}` |")));
    assert!(markdown.contains(&format!("| Case | `{}` |", bundle.case_pseudonym)));
    assert!(markdown.contains("| Date (UTC) | `2027-01-15` |"));
    assert!(markdown.contains("| Contribution | `false_positive` False positive"));
    for item in REVIEW_CHECKLIST {
        assert!(markdown.contains(&format!("- [ ] {item}\n")), "{item}");
    }
    assert!(markdown.contains(&format!("```json\n{json}\n```\n")));
    assert!(markdown.contains(&format!("| Total | {} |", bundle.redaction_counts.total())));
}

#[test]
fn nothing_private_survives_in_either_rendering() {
    let input = rich();
    let json = render_community_case_json(&input, &SALT).unwrap();
    let markdown = render_community_case_markdown(&input, &SALT).unwrap();
    for (what, text) in [("json", &json), ("markdown", &markdown)] {
        let lower = text.to_lowercase();
        for secret in secrets() {
            assert!(!lower.contains(&secret.to_lowercase()), "{what} holds {secret}");
        }
        for time in TIMES {
            assert!(!text.contains(time), "{what} holds {time}");
        }
        for (base, _) in MARKERS {
            assert!(!text.contains(base), "{what} holds an internal marker {base}");
        }
    }
    // Neither the evidence digest nor the address and account lists are part of a bundle.
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    let keys: Vec<&String> = value.as_object().unwrap().keys().collect();
    for absent in ["case_id", "evidence_digest", "source_ips", "usernames", "created_utc", "updated_utc"] {
        assert!(!keys.iter().any(|k| *k == absent), "{absent}");
    }
    for key in keys {
        assert!(JSON_KEYS.contains(&key.as_str()), "{key} is not known to the check");
    }
    for key in value["redaction_counts"].as_object().unwrap().keys() {
        assert!(JSON_KEYS.contains(&key.as_str()), "{key} is not known to the check");
    }
}

#[test]
fn only_a_case_pseudonym_and_a_date_are_kept() {
    let bundle = build_community_case(&rich(), &SALT).unwrap();
    let pseudonym = &bundle.case_pseudonym;
    assert!(
        pseudonym.len() == 13
            && pseudonym.starts_with("case-")
            && pseudonym[5..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "{pseudonym}"
    );
    assert_eq!(bundle.case_date_utc.as_deref(), Some("2027-01-15"));
    let without = CommunityShareInput { export: SanitizedExportInput { created_utc: None, ..rich().export }, ..rich() };
    assert_eq!(build_community_case(&without, &SALT).unwrap().case_date_utc, None);
}

#[test]
fn another_salt_gives_other_pseudonyms_and_the_same_salt_the_same_bundle() {
    let one = build_community_case(&rich(), &SALT).unwrap();
    let again = build_community_case(&rich(), &SALT).unwrap();
    let other = build_community_case(&rich(), &OTHER_SALT).unwrap();
    assert_eq!(one, again);
    assert_ne!(one.case_pseudonym, other.case_pseudonym);
    assert_ne!(one.host_pseudonym, other.host_pseudonym);
    assert_ne!(one.summary_lines, other.summary_lines);
    assert_ne!(one.bundle_sha256, other.bundle_sha256);
    assert_eq!(one.redaction_counts, other.redaction_counts);
    assert_eq!(code(&build_community_case(&rich(), &[0; 32]).unwrap_err()), "sanitized_export_salt");
}

#[test]
fn redaction_counts_count_what_was_removed() {
    let counts = build_community_case(&rich(), &SALT).unwrap().redaction_counts;
    assert_eq!(
        counts,
        RedactionSummary {
            // 192.0.2.44 twice, 198.51.100.7 once.
            ip_addresses: 3,
            // aa:bb:cc:dd:ee:11 and aa-bb-cc-dd-ee-12.
            mac_addresses: 2,
            // Linux, Windows and macOS user folders.
            user_paths: 3,
            // The tailnet name.
            private_domains: 1,
            // ops@example.test.
            email_addresses: 1,
            // The bearer token, the forge token and token=.
            credentials: 3,
            // web01 twice; alice in the summary and in three home folders.
            known_names: 6,
            // The case id, labmaster, db02.corp.example.test, atlas-gw, svc-backup.
            site_terms: 5,
            long_hex: 0,
            // Two date-times cut to a date, one clock time, one epoch.
            timestamps: 4,
            links_defanged: 0,
        }
    );
    assert_eq!(counts.total(), 28);
    // A case with nothing to remove counts nothing.
    let plain = CommunityShareInput {
        export: SanitizedExportInput {
            case_id: "c1".into(),
            state: "open".into(),
            severity: "low".into(),
            summary_lines: vec!["Nightly package update ran".into()],
            ..SanitizedExportInput::default()
        },
        spudguard_version: "1.0.0".into(),
        ..CommunityShareInput::default()
    };
    assert_eq!(build_community_case(&plain, &SALT).unwrap().redaction_counts, RedactionSummary::default());
}

#[test]
fn the_check_refuses_a_survivor() {
    let input = rich();
    let json = render_community_case_json(&input, &SALT).unwrap();
    let markdown = render_community_case_markdown(&input, &SALT).unwrap();
    verify_community_case(&json, &input, &SALT).unwrap();
    verify_community_case(&markdown, &input, &SALT).unwrap();
    for survivor in [
        "192.0.2.44".to_owned(),
        "2001:db8::44".to_owned(),
        "aa:bb:cc:dd:ee:13".to_owned(),
        "ALICE".to_owned(),
        "WEB01".to_owned(),
        "LabMaster".to_owned(),
        CASE_ID.to_owned(),
        tailnet("box02"),
        "nas.example.intranet".to_owned(),
        "printer.localdomain".to_owned(),
        "bob@example.test".to_owned(),
        forge_token(),
        ["xoxb-", "0000-example-example"].concat(),
        "Bearer abc".to_owned(),
        "password=hunter2".to_owned(),
        ["/home/", "bob/.ssh"].concat(),
        "C:\\\\Users\\\\bob".to_owned(),
        ["/home/", "<user-redacted>", "/.ssh/id_ed25519"].concat(),
        ["/Users/", "<user-redacted>", "/Documents/plans.txt"].concat(),
        "2027-01-15T08:00:00Z".to_owned(),
        "08:01:12".to_owned(),
        "1800000072".to_owned(),
        "host01.site-redacted".to_owned(),
        "<script>".to_owned(),
    ] {
        for rendered in [&json, &markdown] {
            let tampered = rendered.replacen("Observed: 2027-01-15", &format!("Observed: {survivor}"), 1);
            assert_ne!(&tampered, rendered);
            let refused = verify_community_case(&tampered, &input, &SALT).unwrap_err();
            assert_eq!(code(&refused), LEAK, "{survivor}");
        }
    }
}

#[test]
fn a_private_name_in_a_kept_field_refuses_the_bundle() {
    for input in [
        CommunityShareInput { line1_disposition: Some("labmaster".into()), ..rich() },
        CommunityShareInput { line3_disposition: Some("web01".into()), ..rich() },
        CommunityShareInput { spudguard_version: "1.0.0-labmaster".into(), ..rich() },
        CommunityShareInput { extra_private_terms: vec!["linux".into()], ..rich() },
    ] {
        assert_eq!(code(&build_community_case(&input, &SALT).unwrap_err()), LEAK);
        assert_eq!(code(&render_community_case_json(&input, &SALT).unwrap_err()), LEAK);
        assert_eq!(code(&render_community_case_markdown(&input, &SALT).unwrap_err()), LEAK);
    }
}

#[test]
fn input_that_is_not_what_it_says_is_refused() {
    for (input, wanted) in [
        (CommunityShareInput { spudguard_version: String::new(), ..rich() }, INPUT),
        (CommunityShareInput { spudguard_version: "1.0 beta".into(), ..rich() }, INPUT),
        (CommunityShareInput { spudguard_version: "1".repeat(MAX_VERSION_CHARS + 1), ..rich() }, INPUT),
        (CommunityShareInput { os_family: Some("web01.example.test".into()), ..rich() }, INPUT),
        (CommunityShareInput { os_family: Some("Linux 6.1.0-21-amd64".into()), ..rich() }, INPUT),
        (CommunityShareInput { line2_disposition: Some("needs look".into()), ..rich() }, INPUT),
        (CommunityShareInput { line3_disposition: Some(String::new()), ..rich() }, INPUT),
        (CommunityShareInput { line1_disposition: Some("x".repeat(MAX_CODE_CHARS + 1)), ..rich() }, INPUT),
        (CommunityShareInput { operator_context: Some("x".repeat(MAX_OPERATOR_NOTE_CHARS + 1)), ..rich() }, LIMIT),
        (CommunityShareInput { line3_why: Some("x".repeat(MAX_FREE_TEXT_CHARS + 1)), ..rich() }, LIMIT),
        (CommunityShareInput { playbook_outcome: Some("x".repeat(MAX_FREE_TEXT_CHARS + 1)), ..rich() }, LIMIT),
        (CommunityShareInput { extra_private_terms: vec!["x".into(); MAX_PRIVATE_TERMS + 1], ..rich() }, LIMIT),
    ] {
        assert_eq!(code(&build_community_case(&input, &SALT).unwrap_err()), wanted);
    }
    // A note of exactly the limit is kept.
    let at_limit = CommunityShareInput { operator_context: Some("n".repeat(MAX_OPERATOR_NOTE_CHARS)), ..rich() };
    let note = build_community_case(&at_limit, &SALT).unwrap().operator_context.unwrap();
    assert_eq!(note.chars().count(), MAX_OPERATOR_NOTE_CHARS);
}

#[test]
fn kinds_and_rulings_have_stable_codes() {
    for kind in CommunityContributionKind::ALL {
        assert_eq!(CommunityContributionKind::parse(kind.code()), Some(kind));
        assert_eq!(serde_json::to_string(&kind).unwrap(), format!("\"{}\"", kind.code()));
        assert!(!kind.label().is_empty());
    }
    for ruling in CommunityOwnerRuling::ALL {
        assert_eq!(CommunityOwnerRuling::parse(ruling.code()), Some(ruling));
        assert_eq!(serde_json::to_string(&ruling).unwrap(), format!("\"{}\"", ruling.code()));
        assert!(!ruling.label().is_empty());
    }
    assert_eq!(CommunityContributionKind::parse("FalsePositive"), None);
    assert_eq!(CommunityOwnerRuling::parse(""), None);
    assert_eq!(CommunityOwnerRuling::default(), CommunityOwnerRuling::Unruled);
}

#[test]
fn markdown_is_inert_whatever_the_case_says() {
    let hostile = "```\n</details><script>alert(1)</script> @octocat | [x](https://example.test) ````";
    let input = CommunityShareInput {
        export: SanitizedExportInput {
            rule_codes: vec!["a|b`c".into()],
            summary_lines: vec![hostile.into()],
            ..rich().export
        },
        operator_context: Some(hostile.into()),
        ..rich()
    };
    let markdown = render_community_case_markdown(&input, &SALT).unwrap();
    let lower = markdown.to_lowercase();
    for bad in ["<script", "</details", "https://", "http://"] {
        assert!(!lower.contains(bad), "{bad}");
    }
    // The fence around the JSON is longer than any run of backticks inside it.
    let fence_line = markdown.lines().find(|l| l.ends_with("json") && l.starts_with('`')).unwrap();
    let fence = fence_line.trim_end_matches("json");
    assert!(fence.len() > 4, "{fence}");
    let (_, after) = markdown.split_once(fence_line).unwrap();
    let (inside, _) = after.split_once(&format!("\n{fence}\n")).unwrap();
    assert!(!inside.contains(fence));
    // A table cell keeps its code span and its column.
    assert!(markdown.contains("| Rules | ``a\\|b`c`` |"), "{markdown}");
    // Angle brackets of the case are shown, never markup.
    assert!(markdown.contains("‹script›"));
}

#[test]
fn debug_shows_nothing_of_the_input_and_the_digest_holds() {
    let input = rich();
    let shown = format!("{input:?}");
    assert_eq!(shown, "CommunityShareInput { .. }");
    let bundle = build_community_case(&input, &SALT).unwrap();
    let without = CommunityCaseBundle { bundle_sha256: String::new(), ..bundle.clone() };
    assert_eq!(spud_proto::digest(&without).unwrap().as_str(), bundle.bundle_sha256);
    assert_eq!(bundle.bundle_sha256.len(), 64);
}

#[test]
fn a_home_folder_loses_its_name_and_the_private_path_below_it() {
    let mut input = rich();
    let who = ["car", "ol"].concat();
    input.export.summary_lines = vec![
        format!("read /home/{who}/projects/merger-plan/notes.md then /Users/{who}/Library/Keychains/login.keychain-db"),
        format!("copied C:\\Users\\{who}\\AppData\\Roaming\\vpn\\profile.ovpn and D:/Users/{who}/Desktop/q3.xlsx"),
        format!("listed /home/{who}/ and /home/{who}"),
    ];
    let json = render_community_case_json(&input, &SALT).unwrap();
    let markdown = render_community_case_markdown(&input, &SALT).unwrap();
    for rendered in [&json, &markdown] {
        for private in [who.as_str(), "projects", "merger-plan", "notes.md", "Keychains", "AppData", "profile.ovpn", "Desktop", "q3.xlsx"] {
            assert!(!rendered.contains(private), "{private} survived in {rendered}");
        }
    }
    let bundle = build_community_case(&input, &SALT).unwrap();
    let summary = bundle.summary_lines.join("\n");
    assert!(summary.contains("read /home/<user-redacted>/... then /Users/<user-redacted>/..."), "{summary}");
    assert!(summary.contains("copied C:\\Users\\<user-redacted>\\... and D:/Users/<user-redacted>/..."), "{summary}");
    assert!(summary.contains("listed /home/<user-redacted>/ and /home/<user-redacted>"), "{summary}");
    // A name the base scrubber already removed still loses the path below it.
    assert!(!json.contains(".ssh") && !json.contains("id_ed25519") && !json.contains("notes.txt"));
}

/// Wave 36D (Astra 6.3 R2 P1 #5): a home path in quotes, whose name or folders hold blanks, loses
/// all of it up to the closing quote, on Linux, macOS and Windows; an unquoted one loses the words
/// that go on below it.
#[test]
fn a_quoted_home_path_with_blanks_loses_everything_inside_its_quotes() {
    let mut input = rich();
    let who = ["car", "ol"].concat();
    input.export.summary_lines = vec![
        format!("opened \"/home/{who}/My Documents/secret key.txt\" for reading"),
        format!("copied '/Users/{who}/Private Notes/cred.json' away"),
        format!("read \"C:\\Users\\{who}\\My Secrets\\token.txt\" twice"),
        format!("then \"/Users/{who} Quill/Desktop/q3 plan.xlsx\" and '/home/{who}'"),
        format!("listed /home/{who}/Work Files/plan.txt then stopped"),
    ];
    let json = render_community_case_json(&input, &SALT).unwrap();
    let markdown = render_community_case_markdown(&input, &SALT).unwrap();
    for rendered in [&json, &markdown] {
        for private in [who.as_str(), "Documents", "secret key", "Private Notes", "cred.json", "My Secrets", "token.txt", "Quill", "Desktop", "q3 plan", "Work Files", "plan.txt"] {
            assert!(!rendered.contains(private), "{private} survived in {rendered}");
        }
        verify_community_case(rendered, &input, &SALT).unwrap();
    }
    let summary = build_community_case(&input, &SALT).unwrap().summary_lines.join("\n");
    for scrubbed in [
        "opened \"/home/<user-redacted>/...\" for reading",
        "copied '/Users/<user-redacted>/...' away",
        "read \"C:\\Users\\<user-redacted>\\...\" twice",
        "then \"/Users/<user-redacted>/...\" and '/home/<user-redacted>'",
        "listed /home/<user-redacted>/... then stopped",
    ] {
        assert!(summary.contains(scrubbed), "{scrubbed} in {summary}");
    }
}

/// Wave 36D (Astra 6.3 R2 P1 #5): the check reads every home folder on its own terms, quoted or
/// not, blanks or not: anything after it but the account marker (and `...` below it) is a leak.
#[test]
fn a_surviving_home_path_with_blanks_or_quotes_is_a_leak() {
    let input = rich();
    let json = render_community_case_json(&input, &SALT).unwrap();
    let markdown = render_community_case_markdown(&input, &SALT).unwrap();
    let who = ["car", "ol"].concat();
    let r = "<user-redacted>";
    for survivor in [
        format!("\"/home/{who}/My Documents/secret key.txt\""),
        format!("'/Users/{who}/Private Notes/cred.json'"),
        format!("\"C:\\Users\\{who}\\My Secrets\\token.txt\""),
        format!("\"/home/{r}/My Documents/secret key.txt\""),
        format!("'/Users/{r}/Private Notes/cred.json'"),
        format!("\"C:\\Users\\{r}\\My Secrets\\token.txt\""),
        format!("\"/Users/{r} Quill/Desktop\""),
        format!("/home/{r}/... Documents/secret.txt"),
        // Only the independent check sees these: the marker, then more of a name.
        format!("/home/{r}x/notes"),
        format!("C:\\Users\\{r}.\\vault"),
        format!("'/Users/{r}.ssh'"),
        format!("/home/{r}/../{who}"),
    ] {
        for rendered in [&json, &markdown] {
            let tampered = rendered.replacen("Observed: 2027-01-15", &format!("Observed: {survivor}"), 1);
            assert_ne!(&tampered, rendered);
            let refused = verify_community_case(&tampered, &input, &SALT).unwrap_err();
            assert_eq!(code(&refused), LEAK, "{survivor}");
        }
    }
    // What the scrubber leaves passes, quoted or not, and at a sentence's end.
    for kept in [format!("\"/home/{r}/...\""), format!("'/Users/{r}'"), format!("C:\\Users\\{r}\\..."), format!("'/home/{r}/...'.")] {
        let line = format!("Observed: {kept} and done");
        let tampered = markdown.replacen("Observed: 2027-01-15", &line, 1);
        verify_community_case(&tampered, &input, &SALT).unwrap_or_else(|e| panic!("{kept}: {e:?}"));
    }
}

#[test]
fn quoted_home_path_with_surviving_space_suffix_is_refused() {
    let input = rich();
    let json = render_community_case_json(&input, &SALT).unwrap();
    let markdown = render_community_case_markdown(&input, &SALT).unwrap();
    for survivor in [
        "\"/home/<user-redacted>/... Private Notes.txt\"",
        "'/home/<user-redacted>/... Private Notes.txt'",
        "\"/Users/<user-redacted>/... Secret Folder/plan.md\"",
        "\"C:\\\\Users\\\\<user-redacted>\\\\... My Secrets\\\\token.txt\"",
    ] {
        // Test both raw (Markdown / unescaped quote) and JSON-escaped quote forms.
        let json_escaped = survivor.replace('"', "\\\"");
        let tampered_json = json.replacen("Observed: 2027-01-15", &format!("Observed: {json_escaped}"), 1);
        assert_ne!(tampered_json, json);
        assert_eq!(code(&verify_community_case(&tampered_json, &input, &SALT).unwrap_err()), LEAK, "json {survivor}");

        let tampered_md = markdown.replacen("Observed: 2027-01-15", &format!("Observed: {survivor}"), 1);
        assert_ne!(tampered_md, markdown);
        assert_eq!(code(&verify_community_case(&tampered_md, &input, &SALT).unwrap_err()), LEAK, "md {survivor}");
    }
}

// ------------------------------------------------------------------- batch

const BATCH_SALT: [u8; 32] = [11; 32];
const OTHER_BATCH_SALT: [u8; 32] = [13; 32];
/// 2027-01-15T08:00:00Z.
const BATCH_NOW: i64 = 1_800_000_000;

/// A documentation address (RFC 5737), assembled so the source holds none.
fn doc_v4(last: u8) -> String {
    format!("{}.{}.{}.{last}", 192, 0, 2)
}

/// A placeholder MAC, assembled so the source holds none.
fn doc_mac(last: u8) -> String {
    ["aa", "bb", "cc", "dd", "ee", &format!("{last:02x}")].join(":")
}

/// A synthetic case of the batch: its own host, account, address, MAC, key, mail and home path.
fn batch_case(i: usize, host: &str) -> CommunityShareInput {
    let ip = doc_v4((i % 200) as u8 + 1);
    let key = ["pass", "word=", "Synthetic", "Batch", &format!("{i:04}")].concat();
    let mail = ["ops", &i.to_string(), "@", "example", ".test"].concat();
    CommunityShareInput {
        export: SanitizedExportInput {
            case_id: format!("evt-{i:064x}"),
            state: "closed".into(),
            severity: if i.is_multiple_of(2) { "high".into() } else { "low".into() },
            created_utc: Some(BATCH_NOW - i as i64 * 60),
            updated_utc: None,
            rule_codes: vec!["100200".into()],
            host_label: Some(host.into()),
            source_ips: vec![ip.clone()],
            usernames: vec!["casey.example".into()],
            summary_lines: vec![
                format!("{host} saw casey.example read {}casey.example/.ssh/id_ed25519 from {ip}", ["/ho", "me/"].concat()),
                format!("NIC {} sent {key} to {mail}", doc_mac((i % 250) as u8)),
                format!("Opened {}", "2027-01-15T08:00:00Z"),
            ],
            ai_verdict_summary: Some(format!("{} via {host}", forge_token())),
            timeline_notes: Vec::new(),
            evidence_digest: None,
        },
        contribution_kind: CommunityContributionKind::RoutinePattern,
        owner_ruling: CommunityOwnerRuling::Unruled,
        spudguard_version: "1.0.0".into(),
        os_family: None,
        line1_disposition: Some("needs_review".into()),
        line2_disposition: None,
        line3_disposition: None,
        line3_why: None,
        playbook_outcome: None,
        operator_context: None,
        extra_private_terms: Vec::new(),
    }
}

/// A case with almost nothing in it, for the batches of thousands.
fn small_case(i: usize) -> CommunityShareInput {
    CommunityShareInput {
        export: SanitizedExportInput {
            case_id: format!("evt-{i:064x}"),
            state: "closed".into(),
            severity: "low".into(),
            host_label: Some("node-small.example.test".into()),
            summary_lines: vec!["Routine check".into()],
            ..SanitizedExportInput::default()
        },
        spudguard_version: "1.0.0".into(),
        ..CommunityShareInput::default()
    }
}

fn lines_of(batch: &CommunityBatchExport) -> Vec<&str> {
    batch.jsonl.lines().collect()
}

#[test]
fn a_batch_is_one_header_and_one_sanitized_case_per_line() {
    let cases: Vec<_> = (0..6).map(|i| batch_case(i, if i.is_multiple_of(2) { "web07.example.test" } else { "db09.example.test" })).collect();
    let terms = vec!["Pat Example".to_owned()];
    let batch = build_community_batch_export(cases.clone(), &terms, "all", BATCH_NOW, &BATCH_SALT).unwrap();
    let lines = lines_of(&batch);
    assert_eq!(lines.len(), 7);
    assert!(batch.jsonl.ends_with('\n') && !batch.jsonl.contains("\n\n"));
    assert_eq!(batch.byte_len, batch.jsonl.len());
    assert_eq!(batch.batch_sha256, hex::encode(Sha256::digest(batch.jsonl.as_bytes())));

    let header: CommunityBatchHeader = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(header, batch.header);
    assert_eq!((header.schema.as_str(), header.case_schema.as_str()), (COMMUNITY_BATCH_SCHEMA, COMMUNITY_CASE_SCHEMA));
    assert_eq!((header.case_count, header.skipped_leak_count, header.skipped_invalid_count, header.omitted_for_size_count), (6, 0, 0, 0));
    assert_eq!((batch.case_count(), batch.skipped_leak_count()), (6, 0));
    assert_eq!((header.filter.as_str(), header.exported_day_utc.as_str()), ("all", "2027-01-15"));
    let t = header.scrub_totals;
    assert!(t.ip_addresses >= 6 && t.mac_addresses >= 6 && t.secrets_and_keys >= 12 && t.home_paths >= 6, "{t:?}");
    assert!(t.email_addresses >= 6 && t.hosts_and_accounts >= 6 && t.exact_times >= 6, "{t:?}");
    assert!(t.total >= t.ip_addresses + t.mac_addresses + t.secrets_and_keys);
    assert!(header.redactions_summary.starts_with(&format!("{} value(s) replaced across 6 case(s)", t.total)));

    for line in &lines[1..] {
        let bundle: CommunityCaseBundle = serde_json::from_str(line).unwrap();
        assert_eq!(bundle.schema, COMMUNITY_CASE_SCHEMA);
        assert_eq!(serde_json::to_string(&bundle).unwrap(), *line, "compact, one line");
        assert!(bundle.case_pseudonym.starts_with("case-"));
        assert_eq!(bundle.case_date_utc.as_deref().map(str::len), Some(10));
    }
    // The preview: the header and the first three cases, as they are in the file.
    assert_eq!(batch.preview_lines.len(), 1 + COMMUNITY_BATCH_PREVIEW_CASES);
    assert_eq!(batch.preview_lines, lines[..4].iter().map(|l| (*l).to_owned()).collect::<Vec<_>>());

    // Nothing private of any case is in it: keys, passwords, tokens, addresses, MACs, mails,
    // home paths, hosts, accounts, case ids, exact times, the extra words.
    let mut private: Vec<String> = vec![
        "web07".into(),
        "db09".into(),
        "example.test".into(),
        "casey".into(),
        ["/ho", "me/casey"].concat(),
        "id_ed25519".into(),
        "Pat Example".into(),
        "Synthetic".into(),
        forge_token(),
        "T08:00".into(),
        "@".into(),
        ":ee:".into(),
        "evt-".into(),
        format!("{}.{}.{}.", 192, 0, 2),
    ];
    private.extend(cases.iter().map(|c| c.export.case_id.clone()));
    for p in &private {
        assert!(!batch.jsonl.contains(p.as_str()), "{p} survived");
    }
}

#[test]
fn one_host_reads_the_same_within_a_batch_and_differently_in_another() {
    let cases: Vec<_> = (0..4).map(|i| batch_case(i, if i < 3 { "web07.example.test" } else { "db09.example.test" })).collect();
    let hosts = |salt: &[u8; 32]| -> Vec<String> {
        let batch = build_community_batch_export(cases.clone(), &[], "all", BATCH_NOW, salt).unwrap();
        lines_of(&batch)[1..].iter().map(|l| serde_json::from_str::<CommunityCaseBundle>(l).unwrap().host_pseudonym.unwrap()).collect()
    };
    let a = hosts(&BATCH_SALT);
    assert!(a.iter().all(|h| h.starts_with("host-")));
    // One machine, one pseudonym across the batch; another machine, another.
    assert_eq!((a[0] == a[1], a[1] == a[2], a[2] == a[3]), (true, true, false));
    // The same salt gives the same batch; another batch cannot be linked to it.
    assert_eq!(hosts(&BATCH_SALT), a);
    let b = hosts(&OTHER_BATCH_SALT);
    assert!(a.iter().all(|h| !b.contains(h)), "{a:?} {b:?}");
    let one = build_community_batch_export(cases.clone(), &[], "all", BATCH_NOW, &BATCH_SALT).unwrap();
    let two = build_community_batch_export(cases, &[], "all", BATCH_NOW, &OTHER_BATCH_SALT).unwrap();
    assert_ne!(one.batch_sha256, two.batch_sha256);
    assert_eq!(code(&build_community_batch_export(vec![small_case(1)], &[], "all", BATCH_NOW, &[0; 32]).unwrap_err()), "community_batch_input");
}

#[test]
fn a_case_that_still_leaks_is_left_out_and_counted_never_included() {
    let mut cases: Vec<_> = (0..5).map(|i| batch_case(i, "web07.example.test")).collect();
    // A private name in a kept field: the single-case check refuses it.
    cases[1].line1_disposition = Some("labsecret".into());
    cases[1].extra_private_terms = vec!["labsecret".into()];
    // A case that names another case's machine its own scrub does not know.
    let mut other = small_case(90);
    other.export.host_label = Some("vault-gw.example.test".into());
    cases.push(other);
    cases[3].export.summary_lines.push("Then talked to vault-gw".into());
    // An unusable one.
    cases[4].spudguard_version = "not a version".into();
    let batch = build_community_batch_export(cases, &[], "suspicious_or_look", BATCH_NOW, &BATCH_SALT).unwrap();
    assert_eq!((batch.header.case_count, batch.header.skipped_leak_count, batch.header.skipped_invalid_count), (3, 2, 1));
    assert_eq!(lines_of(&batch).len(), 4);
    for never in ["labsecret", "vault-gw", "Then talked"] {
        assert!(!batch.jsonl.contains(never), "{never}");
    }
}

#[test]
fn up_to_five_thousand_cases_and_not_one_more() {
    assert_eq!(code(&build_community_batch_export(Vec::new(), &[], "all", BATCH_NOW, &BATCH_SALT).unwrap_err()), "community_batch_empty");
    let too_many: Vec<_> = (0..=MAX_COMMUNITY_BATCH_CASES).map(small_case).collect();
    assert_eq!(code(&build_community_batch_export(too_many, &[], "all", BATCH_NOW, &BATCH_SALT).unwrap_err()), "community_batch_too_many");
    // An iterator that does not say its length is refused at its 5,001st case.
    let unhinted = (0..MAX_COMMUNITY_BATCH_CASES + 10).filter(|_| true).map(|_| CommunityShareInput::default());
    assert_eq!(code(&build_community_batch_export(unhinted, &[], "all", BATCH_NOW, &BATCH_SALT).unwrap_err()), "community_batch_too_many");
    for bad_filter in ["", "All", "high critical", &"x".repeat(33)] {
        assert_eq!(code(&build_community_batch_export(vec![small_case(1)], &[], bad_filter, BATCH_NOW, &BATCH_SALT).unwrap_err()), "community_batch_input");
    }

    let all: Vec<_> = (0..MAX_COMMUNITY_BATCH_CASES).map(small_case).collect();
    let batch = build_community_batch_export(all, &[], "all", BATCH_NOW, &BATCH_SALT).unwrap();
    assert_eq!(batch.header.case_count, MAX_COMMUNITY_BATCH_CASES);
    assert_eq!(lines_of(&batch).len(), MAX_COMMUNITY_BATCH_CASES + 1);
    assert!(batch.byte_len <= MAX_COMMUNITY_BATCH_BYTES);
    assert!(!batch.jsonl.contains("node-small") && !batch.jsonl.contains("evt-"));
    // Every case of one machine under one pseudonym.
    let hosts: std::collections::BTreeSet<String> =
        lines_of(&batch)[1..].iter().map(|l| serde_json::from_str::<CommunityCaseBundle>(l).unwrap().host_pseudonym.unwrap()).collect();
    assert_eq!(hosts.len(), 1);
}

#[test]
fn the_assembled_batch_is_checked_again_as_a_whole() {
    let cases: Vec<_> = (0..3).map(|i| batch_case(i, "web07.example.test")).collect();
    let batch = build_community_batch_export(cases.clone(), &[], "all", BATCH_NOW, &BATCH_SALT).unwrap();
    let guard = pattern_guard(&BATCH_SALT).unwrap();
    let mut names = BatchNames::default();
    cases.iter().for_each(|c| names.add_case(c));
    let matcher = names.matcher().unwrap();
    verify_batch(&batch.jsonl, &batch.header, &guard, matcher.as_ref(), None).unwrap();
    // A line changed after the check, with an address, a MAC, a host of the batch, a key: refused.
    let survivors = [doc_v4(9), doc_mac(9), "web07".into(), ["pass", "word=", "hunter22"].concat()];
    for survivor in survivors {
        let tampered = batch.jsonl.replacen("Opened", &survivor, 1);
        assert_ne!(tampered, batch.jsonl);
        assert_eq!(code(&verify_batch(&tampered, &batch.header, &guard, matcher.as_ref(), None).unwrap_err()), "community_batch_leak", "{survivor}");
        // Every line as it was checked when it was made: the changed one is read in full all
        // the same, as is a line at a place where another was checked.
        let made: Vec<&str> = lines_of(&batch)[1..].to_vec();
        let checked: Vec<Option<&str>> = made.iter().map(|l| Some(*l)).collect();
        assert_eq!(code(&verify_batch(&tampered, &batch.header, &guard, matcher.as_ref(), Some(&checked)).unwrap_err()), "community_batch_leak", "{survivor}");
        let shifted: Vec<Option<&str>> = std::iter::once(None).chain(checked.iter().copied()).collect();
        assert_eq!(code(&verify_batch(&tampered, &batch.header, &guard, matcher.as_ref(), Some(&shifted)).unwrap_err()), "community_batch_leak", "{survivor}");
    }
    let checked: Vec<Option<&str>> = lines_of(&batch)[1..].iter().map(|l| Some(*l)).collect();
    verify_batch(&batch.jsonl, &batch.header, &guard, matcher.as_ref(), Some(&checked)).unwrap();
    // A line taken out or added: the count no longer holds, checked or not.
    let mut fewer: Vec<&str> = lines_of(&batch);
    fewer.pop();
    let fewer = fewer.join("\n") + "\n";
    assert_eq!(code(&verify_batch(&fewer, &batch.header, &guard, matcher.as_ref(), None).unwrap_err()), "community_batch_leak");
    assert_eq!(code(&verify_batch(&fewer, &batch.header, &guard, matcher.as_ref(), Some(&checked)).unwrap_err()), "community_batch_leak");
    let more = format!("{}{}\n", batch.jsonl, lines_of(&batch)[1]);
    assert_eq!(code(&verify_batch(&more, &batch.header, &guard, matcher.as_ref(), Some(&checked)).unwrap_err()), "community_batch_leak");
    // Astra R11 P2: swapping, duplicating, or substituting clean lines fails closed when original
    // assembled lines are known, and a `None` slot (failed pattern check) also fails closed.
    let all_lines = lines_of(&batch);
    assert_eq!(all_lines.len(), batch.header.case_count + 1);
    assert!(all_lines.len() >= 4, "expected header plus 3 cases");
    let mut swapped_lines = all_lines.clone();
    swapped_lines.swap(1, 2);
    let swapped = swapped_lines.join("\n") + "\n";
    assert_eq!(swapped.lines().count(), batch.header.case_count + 1);
    assert_eq!(code(&verify_batch(&swapped, &batch.header, &guard, matcher.as_ref(), Some(&checked)).unwrap_err()), "community_batch_leak");
    let mut dup_lines = all_lines.clone();
    dup_lines[2] = dup_lines[1];
    let duplicated = dup_lines.join("\n") + "\n";
    assert_eq!(duplicated.lines().count(), batch.header.case_count + 1);
    assert_eq!(code(&verify_batch(&duplicated, &batch.header, &guard, matcher.as_ref(), Some(&checked)).unwrap_err()), "community_batch_leak");
    let mut failed_slot = checked.clone();
    failed_slot[0] = None;
    assert_eq!(code(&verify_batch(&batch.jsonl, &batch.header, &guard, matcher.as_ref(), Some(&failed_slot)).unwrap_err()), "community_batch_leak");
}

// ------------------------------------------------- secret command flags

/// A synthetic credential, assembled at run time so the source holds none.
fn cli_value(tag: &str) -> String {
    ["Sample", tag, "Only", "7f3"].concat()
}

/// Lines that give secrets to flags after a blank (Astra R7 P1 #3).
fn cli_lines(v: &str) -> Vec<String> {
    let user = ["ops", ":", v].concat();
    vec![
        format!("curl --header \"Authorization Bearer {v}\" -s"),
        format!("tool --password \"{v}\" --verbose"),
        format!("cli --token {v}"),
        format!("cli --api-key {v}"),
        format!("cli --client-secret {v}"),
        format!("curl -u {user} -s"),
        format!("gpg --passphrase {v}"),
        format!("mysql -u ops -p{v} db"),
    ]
}

#[test]
fn secret_command_flags_are_removed_from_a_case_and_its_renderings() {
    let v = cli_value("Case");
    let mut input = rich();
    input.export.summary_lines.extend(cli_lines(&v));
    input.operator_context = Some(format!("ran tool --secret {v} by hand"));
    let bundle = build_community_case(&input, &SALT).unwrap();
    let json = render_community_case_json(&input, &SALT).unwrap();
    let markdown = render_community_case_markdown(&input, &SALT).unwrap();
    for rendered in [&json, &markdown] {
        assert!(!rendered.contains(&v), "{rendered}");
        for kept in ["--password <secret-redacted>", "--token <secret-redacted>", "--api-key <secret-redacted>", "-u <secret-redacted>", "--passphrase <secret-redacted>", "-p<secret-redacted>"] {
            assert!(rendered.contains(kept), "{kept}");
        }
    }
    assert_eq!(bundle.operator_context.as_deref(), Some("ran tool --secret <secret-redacted> by hand"));
    // Ordinary commands keep every word.
    let mut plain = rich();
    plain.export.summary_lines = vec!["systemctl status sshd".into(), "ssh -p 22 backup".into(), "ls -la /etc".into()];
    let bundle = build_community_case(&plain, &SALT).unwrap();
    assert_eq!(bundle.summary_lines, ["systemctl status sshd", "ssh -p 22 backup", "ls -la /etc"]);
}

#[test]
fn a_secret_command_flag_that_survives_refuses_the_bundle() {
    let input = rich();
    let json = render_community_case_json(&input, &SALT).unwrap();
    let markdown = render_community_case_markdown(&input, &SALT).unwrap();
    let v = cli_value("Left");
    let user = ["ops", ":", &v].concat();
    for survivor in [
        format!("--password {v}"),
        format!("--token {v}"),
        format!("--api-key {v}"),
        format!("--secret {v}"),
        format!("-u {user}"),
        format!("--user {user}"),
        format!("X-API-Key {v}"),
    ] {
        for rendered in [&json, &markdown] {
            let tampered = rendered.replacen("Observed: 2027-01-15", &format!("Observed: {survivor}"), 1);
            assert_ne!(&tampered, rendered);
            assert_eq!(code(&verify_community_case(&tampered, &input, &SALT).unwrap_err()), LEAK, "{survivor}");
        }
    }
}

#[test]
fn secret_command_flags_are_removed_from_every_line_of_a_batch() {
    let v = cli_value("Batch");
    let cases: Vec<_> = (0..4)
        .map(|i| {
            let mut case = batch_case(i, "web07.example.test");
            case.export.summary_lines.extend(cli_lines(&v));
            case
        })
        .collect();
    let batch = build_community_batch_export(cases.clone(), &[], "all", BATCH_NOW, &BATCH_SALT).unwrap();
    assert_eq!((batch.header.case_count, batch.header.skipped_leak_count), (4, 0));
    assert!(!batch.jsonl.contains(&v));
    for kept in ["--password <secret-redacted>", "--token <secret-redacted>", "--api-key <secret-redacted>", "--client-secret <secret-redacted>", "-u <secret-redacted>"] {
        assert_eq!(batch.jsonl.matches(kept).count(), 4, "{kept}");
    }
    // A line changed after the check, with a secret flag and its value: refused.
    let guard = pattern_guard(&BATCH_SALT).unwrap();
    let mut names = BatchNames::default();
    cases.iter().for_each(|c| names.add_case(c));
    let matcher = names.matcher().unwrap();
    verify_batch(&batch.jsonl, &batch.header, &guard, matcher.as_ref(), None).unwrap();
    for survivor in [format!("--password {v}"), format!("--token {v}"), format!("-u ops:{v}")] {
        let tampered = batch.jsonl.replacen("Opened", &survivor, 1);
        assert_ne!(tampered, batch.jsonl);
        assert_eq!(code(&verify_batch(&tampered, &batch.header, &guard, matcher.as_ref(), None).unwrap_err()), "community_batch_leak", "{survivor}");
    }
}

// ------------------------------------------------------------ fleet scale

/// Forty synthetic site names, as a real fleet lists its enrolled machines: twenty full names
/// and twenty bare labels.
fn fleet_site_terms() -> Vec<String> {
    let mut terms: Vec<String> = (0..20).map(|n| format!("fleet-node{n:02}.example.test")).collect();
    terms.extend((0..20).map(|n| format!("rack{n:02}-svc")));
    terms
}

/// A case of a 27-machine fleet: its host is one of the site's names, and its texts name another
/// site machine besides its own account, address, MAC, key, mail, home path and token.
fn fleet_case(i: usize, site: &[String]) -> CommunityShareInput {
    let host = site.get(i % 27).cloned().unwrap_or_default();
    let host = if host.contains('.') { host } else { format!("{host}.example.test") };
    let other = site.get((i + 5) % site.len()).cloned().unwrap_or_default();
    let mut case = batch_case(i, &host);
    case.export.usernames.push(format!("svc-acct{}", i % 7));
    case.export.summary_lines.push(format!("Then svc-acct{} copied a file to {other}", i % 7));
    case
}

/// Builds `n` fleet cases with the forty site names once as shared terms, and checks that no site
/// name, case host, account, address, MAC, key or case id survives anywhere in the batch.
fn fleet_batch(n: usize) -> (CommunityBatchExport, std::time::Duration) {
    let site = fleet_site_terms();
    let cases: Vec<_> = (0..n).map(|i| fleet_case(i, &site)).collect();
    let ids: Vec<String> = cases.iter().map(|c| c.export.case_id.clone()).collect();
    let started = std::time::Instant::now();
    let batch = build_community_batch_export(cases, &site, "all", BATCH_NOW, &BATCH_SALT).unwrap();
    let took = started.elapsed();
    assert_eq!((batch.header.case_count, batch.header.skipped_leak_count, batch.header.skipped_invalid_count), (n, 0, 0));
    let lower = batch.jsonl.to_lowercase();
    let mut private: Vec<String> = site.iter().map(|t| t.to_lowercase()).collect();
    private.extend(site.iter().filter_map(|t| t.split_once('.')).map(|(short, _)| short.to_owned()));
    private.extend(["fleet-node", "rack", "svc-acct", "casey", "example.test", "synthetic", "evt-", "@", ":ee:"].map(str::to_owned));
    private.push(format!("{}.{}.{}.", 192, 0, 2));
    private.push(forge_token().to_lowercase());
    private.push(["/ho", "me/casey"].concat());
    for p in &private {
        assert!(!lower.contains(p.as_str()), "{p} survived");
    }
    for id in &ids {
        assert!(!batch.jsonl.contains(id.as_str()), "a case id survived");
    }
    // Every machine is one host pseudonym across the batch, never the site marker.
    let hosts: std::collections::BTreeSet<String> =
        lines_of(&batch)[1..].iter().map(|l| serde_json::from_str::<CommunityCaseBundle>(l).unwrap().host_pseudonym.unwrap()).collect();
    assert_eq!(hosts.len(), n.min(27));
    assert!(hosts.iter().all(|h| h.starts_with("host-")), "{hosts:?}");
    (batch, took)
}

#[test]
fn shared_terms_give_the_same_batch_as_terms_carried_by_every_case() {
    let site = fleet_site_terms();
    let cases: Vec<_> = (0..30).map(|i| fleet_case(i, &site)).collect();
    let shared = build_community_batch_export(cases.clone(), &site, "all", BATCH_NOW, &BATCH_SALT).unwrap();
    let mut carried = cases;
    for case in &mut carried {
        case.extra_private_terms = site.clone();
    }
    let carried = build_community_batch_export(carried, &[], "all", BATCH_NOW, &BATCH_SALT).unwrap();
    assert_eq!(shared.jsonl, carried.jsonl);
}

#[test]
fn a_thousand_fleet_cases_with_forty_site_names_stay_fast_and_clean() {
    let (batch, took) = fleet_batch(1_000);
    eprintln!("community batch: 1000 cases, 40 site names: {took:?} ({} bytes)", batch.byte_len);
    if !cfg!(debug_assertions) {
        assert!(took < std::time::Duration::from_millis(1_500), "{took:?}");
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "a release timing: cargo test --release")]
fn five_thousand_fleet_cases_with_forty_site_names_fit_the_console_timeout() {
    let (batch, took) = fleet_batch(5_000);
    eprintln!("community batch: 5000 cases, 40 site names: {took:?} ({} bytes)", batch.byte_len);
    assert!(took < std::time::Duration::from_secs(6), "{took:?}");
}

// ------------------------------------------------- realistic batch (Wave 39N)

/// Thirty synthetic site names: fifteen full names and fifteen bare labels.
fn thirty_site_terms() -> Vec<String> {
    let mut terms: Vec<String> = (0..15).map(|n| format!("lab-host{n:02}.example.test")).collect();
    terms.extend((0..15).map(|n| format!("svc{n:02}-unit")));
    terms
}

/// A stored case id as the store writes it: `evt-` and 64 lowercase hex digits.
fn evt_id(i: usize) -> String {
    format!("evt-{}", hex::encode(Sha256::digest(format!("case {i}").as_bytes())))
}

/// A case about the size of a real one (about 1.8 KB of compact JSON): a stored case id, four
/// summary lines, two timeline notes, a model verdict and a line-3 reason.
fn realistic_case(i: usize, site: &[String]) -> CommunityShareInput {
    let host = site.get(i % 15).cloned().unwrap_or_default();
    let other = site.get(15 + (i + 3) % 15).cloned().unwrap_or_default();
    let account = format!("svc-acct{}", i % 9);
    let mut case = batch_case(i, &host);
    case.export.case_id = evt_id(i);
    case.export.usernames.push(account.clone());
    case.export.rule_codes = vec!["100200".into(), "5710".into(), "ssh_key_read".into()];
    case.export.summary_lines.extend([
        format!("{account} then copied a 4.2 MB archive to {other}"),
    ]);
    case.export.timeline_notes = vec![
        "Observed: 2027-01-15T07:59:58Z first login".into(),
        format!("Held at 08:01:12 while {account} was logged in"),
    ];
    case.export.ai_verdict_summary = Some(format!(
        "Routine: {account} on {host} reads the deploy key nightly; the copy to {other} matches the backup schedule. {}",
        forge_token()
    ));
    case.line3_why = Some(format!(
        "Nightly backup job of {host}, as on the last thirty nights."
    ));
    case.line2_disposition = Some("routine".into());
    case.line3_disposition = Some("safe".into());
    case
}

/// `n` realistic cases as one batch with thirty shared site terms, and how long it took.
fn realistic_batch(n: usize) -> (CommunityBatchExport, std::time::Duration) {
    let site = thirty_site_terms();
    let cases: Vec<_> = (0..n).map(|i| realistic_case(i, &site)).collect();
    let started = std::time::Instant::now();
    let batch = build_community_batch_export(cases, &site, "all", BATCH_NOW, &BATCH_SALT).unwrap();
    (batch, started.elapsed())
}

#[test]
fn a_realistic_batch_is_clean_and_byte_for_byte_deterministic() {
    let site = thirty_site_terms();
    let (one, _) = realistic_batch(40);
    let (two, _) = realistic_batch(40);
    assert_eq!(one.jsonl, two.jsonl);
    assert_eq!(one.batch_sha256, two.batch_sha256);
    assert_eq!((one.header.case_count, one.header.skipped_leak_count, one.header.skipped_invalid_count), (40, 0, 0));
    let lower = one.jsonl.to_lowercase();
    for p in site.iter().map(|t| t.to_lowercase()).chain(["lab-host", "svc-acct", "evt-", "example.test"].map(str::to_owned)) {
        assert!(!lower.contains(p.as_str()), "{p} survived");
    }
    for i in 0..40 {
        assert!(!lower.contains(&evt_id(i)), "a case id survived");
    }
    let lines = lines_of(&one);
    let average = lines[1..].iter().map(|l| l.len()).sum::<usize>() / (lines.len() - 1);
    assert!((1_600..=2_000).contains(&average), "{average} bytes a line");
}

/// A case whose text names another case of the batch by its stored id.
fn leaking_batch(spelled: impl Fn(&str) -> String) -> CommunityBatchExport {
    let site = thirty_site_terms();
    let mut cases: Vec<_> = (0..6).map(|i| realistic_case(i, &site)).collect();
    let other = cases[4].export.case_id.clone();
    cases[1].export.summary_lines.push(format!("Same pattern as {} last week", spelled(&other)));
    build_community_batch_export(cases, &site, "all", BATCH_NOW, &BATCH_SALT).unwrap()
}

/// One way to write a case id.
type Spelling = fn(&str) -> String;

#[test]
fn a_case_that_names_another_cases_id_never_shows_it() {
    // As stored, in capitals, mixed, and with the hyphen written as a JSON escape.
    let spellings: [(&str, Spelling); 4] = [
        ("plain", |id| id.to_owned()),
        ("upper", |id| id.to_uppercase()),
        ("mixed", |id| id.char_indices().map(|(i, c)| if i % 2 == 0 { c.to_ascii_uppercase() } else { c }).collect()),
        ("escaped", |id| id.replacen('-', "\\u002d", 1)),
    ];
    let site = thirty_site_terms();
    let cases: Vec<_> = (0..6).map(|i| realistic_case(i, &site)).collect();
    let other = cases[4].export.case_id.clone();
    let mut names = BatchNames::default();
    cases.iter().for_each(|c| names.add_case(c));
    let matcher = names.matcher().unwrap();
    let clean = build_community_batch_export(cases, &site, "all", BATCH_NOW, &BATCH_SALT).unwrap();
    let line = lines_of(&clean)[2].to_owned();
    let bundle: CommunityCaseBundle = serde_json::from_str(&line).unwrap();
    assert!(!shows_batch_name(&line, &bundle, matcher.as_ref()).unwrap());
    for (name, spelled) in spellings {
        // Written into a case's text, the scrub removes it (a long hex string) or the cross-case
        // check leaves the case out: it is in the batch in no spelling.
        let batch = leaking_batch(spelled);
        assert_eq!(batch.header.case_count + batch.header.skipped_leak_count, 6, "{name}");
        assert!(!batch.jsonl.to_lowercase().contains(&other[4..]), "{name}");
        // A line that shows it after the scrub is caught by the check against every name of the
        // batch, the check that leaves a case out (`skipped_leak_count`). Not as stored, in
        // lowercase: what a line says of itself is put aside first, every 64-digit lowercase
        // digest with it, so that spelling is the scrub's to remove (a long hex string), as
        // above. It was so before case ids were set apart from the other names.
        let shown = line.replacen("Opened", &format!("Opened {}", spelled(&other)), 1);
        assert_ne!(shown, line);
        assert_eq!(shows_batch_name(&shown, &bundle, matcher.as_ref()).unwrap(), name != "plain", "{name}");
        // Glued to a longer word, it is no name of the batch.
        let glued = line.replacen("Opened", &format!("Opened x{}", spelled(&other)), 1);
        assert!(!shows_batch_name(&glued, &bundle, matcher.as_ref()).unwrap(), "{name}");
    }
}

#[test]
fn the_batch_matcher_finds_a_case_id_as_the_one_expression_did() {
    let ids: Vec<String> = (0..3).map(evt_id).collect();
    let mut names = BatchNames::default();
    for id in &ids {
        names.add(id);
    }
    names.add("vault-gw");
    let fast = names.matcher().unwrap().unwrap();
    // The one expression of every word, as it was made before case ids were set apart.
    let mut words: Vec<String> = ids.clone();
    words.push("vault-gw".into());
    words.sort_by_key(|w| Reverse(w.len()));
    let any: Vec<String> = words.iter().map(|w| regex::escape(w)).collect();
    let slow = Regex::new(&format!(r"(?i)(?:^|[^\p{{L}}\p{{N}}_])(?:{})(?:$|[^\p{{L}}\p{{N}}_])", any.join("|"))).unwrap();
    let id = &ids[1];
    let upper = id.to_uppercase();
    let texts = [
        id.clone(),
        upper.clone(),
        format!("see {id}."),
        format!("({upper})"),
        format!("x{id}"),
        format!("{id}x"),
        format!("_{id}"),
        format!("{id}_"),
        format!("é{id}"),
        format!("{id}é"),
        format!("ⅷ{id}"),
        format!("{id}٣"),
        format!("\u{2028}{id}\u{2028}"),
        format!("\n{id}\n"),
        id[..67].to_owned(),
        format!("{}0", &id[..67]),
        format!("{}g", &id[..67]),
        format!("evt-evt-{}", &id[4..]),
        format!("{}{id}", &id[..10]),
        evt_id(99),
        "vault-gw".into(),
        "VAULT-GW!".into(),
        "xvault-gw".into(),
        String::new(),
    ];
    for text in &texts {
        assert_eq!(fast.is_match(text), slow.is_match(text), "{text:?}");
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "a release timing: cargo test --release -- --nocapture")]
fn realistic_batches_of_500_1000_and_5000_cases_timed() {
    for n in [500, 1_000, 5_000] {
        let (batch, took) = realistic_batch(n);
        assert_eq!((batch.header.case_count, batch.header.skipped_leak_count, batch.header.omitted_for_size_count), (n, 0, 0));
        let per_case = took.as_secs_f64() * 1_000.0 / n as f64;
        eprintln!(
            "realistic community batch: {n} cases, 30 site terms: {took:?} ({per_case:.3} ms/case, {} bytes, {} bytes/line)",
            batch.byte_len,
            batch.byte_len / (n + 1)
        );
    }
}
