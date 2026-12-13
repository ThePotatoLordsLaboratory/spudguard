use super::*;
use CountBucket::*;
use DriftReason::*;

// ----- the pre-filter -----

/// A whole, quiet, low-severity case.
fn quiet() -> PreScreenInput {
    PreScreenInput {
        severity: Some(Severity::Low),
        never_excuse: vec![],
        has_defense_signal: false,
        evidence_complete: true,
        missing_layer_count: 0,
        is_protected_asset: false,
        announced_change_verified: false,
    }
}

fn screen(change: impl FnOnce(&mut PreScreenInput)) -> PreScreenDecision {
    let mut input = quiet();
    change(&mut input);
    pre_screen_for_line1(&input)
}

fn bypass(reason: BypassReason) -> PreScreenDecision {
    PreScreenDecision::MustBypassToLine2 { reason }
}

#[test]
fn a_quiet_case_may_be_screened() {
    for severity in [Severity::Low, Severity::Medium] {
        assert_eq!(screen(|i| i.severity = Some(severity)), PreScreenDecision::EligibleForLine1Screen);
    }
}

#[test]
fn whatever_is_severe_never_excused_or_incomplete_bypasses_line_1_announced_or_not() {
    for announced in [false, true] {
        for severity in [Severity::High, Severity::Critical] {
            let got = screen(|i| (i.severity, i.announced_change_verified) = (Some(severity), announced));
            assert_eq!(got, bypass(BypassReason::HighSeverity));
        }
        for signal in NeverExcuseSignal::ALL {
            let got = screen(|i| (i.never_excuse, i.announced_change_verified) = (vec![signal], announced));
            assert_eq!(got, bypass(BypassReason::NeverExcused(signal)));
        }
        let got = screen(|i| (i.has_defense_signal, i.announced_change_verified) = (true, announced));
        assert_eq!(got, bypass(BypassReason::DefenseSignal));
        let missing: [fn(&mut PreScreenInput); 3] =
            [|i| i.severity = None, |i| i.evidence_complete = false, |i| i.missing_layer_count = 1];
        for change in missing {
            let got = screen(|i| {
                change(i);
                i.announced_change_verified = announced;
            });
            assert_eq!(got, bypass(BypassReason::MissingEvidence));
        }
        let got = screen(|i| (i.is_protected_asset, i.announced_change_verified) = (true, announced));
        assert_eq!(got, bypass(BypassReason::ProtectedAsset));
    }
}

#[test]
fn every_code_that_leads_to_a_scenario_playbook_is_never_excused_but_guessing() {
    use NeverExcuseSignal::*;
    // The response rules' catalogue, scenario by scenario.
    let catalogue: [(Option<NeverExcuseSignal>, &str); 16] = [
        (
            None,
            "ssh_password_failure 5551 5712 5763 40111 sg-product-login-failure-v1 nas-signin-failure 5404 100767 \
             sg-privilege-denied-v1",
        ),
        (Some(OtherNeverExcused), "40112 40101 80722"),
        (Some(RootShell), "100743 80721 sg-seq-priv-fail-success-file-change-v1"),
        (Some(ServiceOrCronPersistence), "100766 sg-service-persistence-v1 sg-net-listener-new-v1"),
        (Some(TrustOrAccountTamper), "sg-trust-change-v1 sg-account-change-v1 80718 80720"),
        (
            Some(CanaryOrSecretDecoy),
            "sg-internal-canary-v1 sg-secret-decoy-read-v1 sg-secret-path-touch-v1 sg-secret-path-unresolved-v1 \
             sg-uid-change-v1",
        ),
        (Some(AgenticBurst), "sg-agentic-credential-chain-v1"),
        (
            Some(CrossSourceChain),
            "sg-chain-auth-exec-persist-v1 sg-chain-priv-persist-v1 sg-chain-new-admin-path-v1 sg-chain-not-yet-made-v9",
        ),
        (
            Some(LateralSweep),
            "internal_peer_fanout management_port_sweep internal_sweep_on_management_ports cross_subnet_lateral \
             admin_sweep horizontal_scan vertical_scan new_admin_path 100701 100702 100705 100708 \
             sg-net-scan-burst-v1 sg-net-watch-port-v1 sg-management-auth-v1 sg-agentic-recon-burst-v1 \
             sg-agentic-control-plane-probe-v1",
        ),
        (
            Some(C2OrExfiltration),
            "threat_intel_contact 100709 gateway_malware_list gateway_reputation suspicious_outbound_port \
             untrusted_outbound_port 100710 100711 dns_nxdomain_dga",
        ),
        (
            Some(C2OrExfiltration),
            "large_upload 100706 upload_ratio_exfil bytes_out_spike dns_tunnel_entropy dns_volume_spike \
             dns_doh_bypass dns-client-outlier",
        ),
        (Some(OtherNeverExcused), "gateway_exploit gateway_response 100742 100763 31106 31168 31169"),
        (
            Some(DefenseToolTamper),
            "sg-defender-failure-v1 sg-source-loss-v1 sg-unreadable-line-v1 sg-blackbox-loss-v1 \
             sg-blackbox-local-clear-v1 80702 80704 80705 506 gw-ips-mode-change",
        ),
        (
            Some(RansomwareOrBackupTamper),
            "nas-delete nas-snapshot-task-gone nas-snapshot-stale nas-free-space-jump nas-admin-change",
        ),
        (Some(OtherNeverExcused), "new_device new_device_sensitive untrusted_admin_attempt 100703 100704 100707"),
        (
            Some(OtherNeverExcused),
            "100721 100722 gw-forward-change gw-upnp-change gw-wan-ipv6-change gw-remote-management-change",
        ),
    ];
    for (signal, codes) in catalogue {
        for code in codes.split_whitespace() {
            assert_eq!(NeverExcuseSignal::from_trigger_code(code), signal, "{code}");
        }
    }
    // Exact codes only.
    for code in ["", "5715", "nas-delete ", "NAS-DELETE", "100743x", "sg-chain", "sg-example-v1"] {
        assert_eq!(NeverExcuseSignal::from_trigger_code(code), None, "{code}");
    }
    let codes: std::collections::BTreeSet<_> = NeverExcuseSignal::ALL.map(NeverExcuseSignal::code).into();
    assert_eq!(codes.len(), NeverExcuseSignal::ALL.len());
}

#[test]
fn only_a_low_case_is_explained_by_an_announced_change() {
    let announced = |severity| screen(|i| (i.severity, i.announced_change_verified) = (Some(severity), true));
    assert_eq!(announced(Severity::Low), PreScreenDecision::DeterministicAnnouncedRoutine);
    assert_eq!(announced(Severity::Medium), PreScreenDecision::EligibleForLine1Screen);
}

#[test]
fn a_decision_is_recorded_in_codes_and_grants_nothing() {
    let all = [
        (quiet(), "eligible_for_line1_screen", None),
        (PreScreenInput { announced_change_verified: true, ..quiet() }, "deterministic_announced_routine", None),
        (
            PreScreenInput { never_excuse: vec![NeverExcuseSignal::RootShell], ..quiet() },
            "must_bypass_to_line2",
            Some("root_shell"),
        ),
    ];
    for (input, code, reason) in all {
        let record = pre_screen_for_line1(&input).to_value();
        assert_eq!(record.get("decision").and_then(Value::as_str), Some(code));
        assert_eq!(record.get("reason").and_then(Value::as_str), reason);
        assert_eq!(record.get("execution_authority").and_then(Value::as_str), Some("none"));
    }
}

// ----- the features -----

/// The least risky case there is.
const SAFE: StructuredFeatures = StructuredFeatures {
    severity_rank: 0,
    source_kind_code: SourceKind::Agent,
    zone_code: ZoneCode::Internal,
    corroborating_item_count: 0,
    missing_layer_count: 0,
    baseline_seen_bucket: Many,
    repeat_count_bucket: One,
    owner_away: false,
    first_appearance: false,
    is_protected_asset: false,
};

#[test]
fn the_features_hold_no_text() {
    // Every field by name and type: a new one, or one that could hold text, stops this compiling.
    let StructuredFeatures {
        severity_rank,
        source_kind_code,
        zone_code,
        corroborating_item_count,
        missing_layer_count,
        baseline_seen_bucket,
        repeat_count_bucket,
        owner_away,
        first_appearance,
        is_protected_asset,
    } = SAFE;
    let _: (u8, SourceKind, ZoneCode, u32, u32) =
        (severity_rank, source_kind_code, zone_code, corroborating_item_count, missing_layer_count);
    let _: (CountBucket, CountBucket, bool, bool, bool) =
        (baseline_seen_bucket, repeat_count_bucket, owner_away, first_appearance, is_protected_asset);
    // No pointer fits: ten numbers of at most four bytes.
    assert!(size_of::<StructuredFeatures>() <= 4 * FEATURE_COUNT);
    assert_eq!(SAFE.vector(), [0, 1, 1, 0, 0, 3, 1, 0, 0, 0]);
    // No severity is above the highest there is.
    assert_eq!(StructuredFeatures { severity_rank: u8::MAX, ..SAFE }.vector()[0], 3);
}

#[test]
fn the_score_stays_in_range_and_every_risk_raises_it() {
    let worst = StructuredFeatures {
        severity_rank: u8::MAX,
        source_kind_code: SourceKind::Unknown,
        zone_code: ZoneCode::Unknown,
        corroborating_item_count: u32::MAX,
        missing_layer_count: u32::MAX,
        baseline_seen_bucket: Zero,
        repeat_count_bucket: Many,
        owner_away: true,
        first_appearance: true,
        is_protected_asset: true,
    };
    assert_eq!((SAFE.shadow_risk_score(), worst.shadow_risk_score()), (8, 100));
    let riskier: [fn(&mut StructuredFeatures); 10] = [
        |f| f.severity_rank = 1,
        |f| f.source_kind_code = SourceKind::Unknown,
        |f| f.zone_code = ZoneCode::Outbound,
        |f| f.corroborating_item_count = 1,
        |f| f.missing_layer_count = 1,
        |f| f.baseline_seen_bucket = Zero,
        |f| f.repeat_count_bucket = Many,
        |f| f.owner_away = true,
        |f| f.first_appearance = true,
        |f| f.is_protected_asset = true,
    ];
    for (i, change) in riskier.iter().enumerate() {
        let mut f = SAFE;
        change(&mut f);
        assert!(f.shadow_risk_score() > SAFE.shadow_risk_score(), "feature {i}");
    }
}

#[test]
fn counts_fall_into_their_buckets() {
    let got: Vec<_> = [0, 1, 2, 9, 10, u64::MAX].into_iter().map(CountBucket::of).collect();
    assert_eq!(got, [Zero, One, Few, Few, Many, Many]);
    assert!(Severity::ALL.map(severity_rank).is_sorted());
}

#[test]
fn the_shadow_check_disagrees_with_a_clear_of_a_high_risk_case_only() {
    assert_eq!(SAFE.cross_check(true), ShadowCheck::Agrees);
    // Severe, or many small things at once.
    let severe = StructuredFeatures { severity_rank: severity_rank(Severity::High), ..SAFE };
    let pattern = StructuredFeatures {
        severity_rank: severity_rank(Severity::Medium),
        baseline_seen_bucket: Zero,
        owner_away: true,
        first_appearance: true,
        is_protected_asset: true,
        ..SAFE
    };
    for f in [severe, pattern] {
        let score = f.shadow_risk_score();
        assert!(score >= HIGH_RISK_SCORE);
        assert_eq!(f.cross_check(true), ShadowCheck::DisagreementWithNeuralClear { score });
        assert_eq!(f.cross_check(false), ShadowCheck::NoNeuralClear);
    }
    // A medium case a storage server raises for the first time is, wherever its ends are.
    for zone_code in [ZoneCode::Unknown, ZoneCode::Internal, ZoneCode::Inbound, ZoneCode::Outbound] {
        for baseline_seen_bucket in [Zero, One] {
            let storage = StructuredFeatures {
                severity_rank: severity_rank(Severity::Medium),
                source_kind_code: SourceKind::Storage,
                zone_code,
                baseline_seen_bucket,
                first_appearance: true,
                ..SAFE
            };
            assert!(matches!(storage.cross_check(true), ShadowCheck::DisagreementWithNeuralClear { .. }));
        }
    }
    // First seen on an ordinary machine is not high risk by itself.
    let new = StructuredFeatures { baseline_seen_bucket: Zero, first_appearance: true, ..SAFE };
    assert_eq!(new.cross_check(true), ShadowCheck::Agrees);
}

// ----- the drift guard -----

const BAD: GroundTruth = GroundTruth::Suspicious { high_or_critical: false };
const SEVERE: GroundTruth = GroundTruth::Suspicious { high_or_critical: true };

fn clear(truth: GroundTruth) -> CalibrationSample {
    CalibrationSample::new(true, 0.98, ShadowCheck::Agrees, truth).unwrap()
}

fn passed_on(expected: f64, truth: GroundTruth) -> CalibrationSample {
    CalibrationSample::new(false, expected, ShadowCheck::NoNeuralClear, truth).unwrap()
}

fn tripped(reason: DriftReason) -> Line1TrustState {
    Line1TrustState::ShadowFallbackRequired { reason }
}

/// A guard given `n` right clears.
fn after(n: usize) -> CalibrationGuard {
    let mut g = CalibrationGuard::new();
    for _ in 0..n {
        assert_eq!(g.record(clear(GroundTruth::Routine)), Line1TrustState::Active);
    }
    g
}

#[test]
fn one_severe_false_clear_trips_at_once() {
    // As the very first sample, and as one among 256.
    for before in [0, 5, 255] {
        let mut g = after(before);
        assert_eq!(g.record(clear(SEVERE)), tripped(HighOrCriticalFalseClear));
        assert_eq!(g.total_trips(), 1);
    }
    // Passing it on was right.
    assert_eq!(after(0).record(passed_on(0.02, SEVERE)), Line1TrustState::Active);
}

#[test]
fn the_false_clear_rate_trips_above_two_percent() {
    // One of fifty is exactly 2%, one of forty-nine is more.
    assert_eq!(after(49).record(clear(BAD)), Line1TrustState::Active);
    assert_eq!(after(48).record(clear(BAD)), tripped(FalseClearRate));
    assert_eq!(after(48).record(passed_on(0.02, BAD)), Line1TrustState::Active, "not a clear");
}

#[test]
fn a_guard_that_has_just_started_is_not_blind() {
    // Every one of the first false clears is caught: never six of six or nineteen of nineteen.
    for before in 0..MIN_EVALUATED as usize {
        let mut g = after(before);
        assert_eq!(g.record(clear(BAD)), tripped(FalseClearRate), "after {before} right ones");
        assert_eq!(g.total_trips(), 1);
    }
    // One disagreement of the shadow check among few clears is not enough, two are.
    let disagreed = ShadowCheck::DisagreementWithNeuralClear { score: 60 };
    let disagreed = CalibrationSample::new(true, 0.98, disagreed, GroundTruth::Routine).unwrap();
    let mut g = after(0);
    assert_eq!(g.record(disagreed), Line1TrustState::Active);
    assert_eq!(g.record(disagreed), tripped(ShadowDisagreementRate));
    // Nor is one wrong probability, however wrong.
    let mut g = after(0);
    for _ in 0..2 {
        assert_eq!(g.record(passed_on(0.0, GroundTruth::Routine)), Line1TrustState::Active);
    }
    assert_eq!(g.record(passed_on(0.0, GroundTruth::Routine)), tripped(CalibrationError));
}

#[test]
fn the_shadow_disagreement_rate_trips_above_five_percent() {
    let disagreed = CalibrationSample::new(
        true,
        0.98,
        ShadowCheck::DisagreementWithNeuralClear { score: 60 },
        GroundTruth::Routine,
    )
    .unwrap();
    assert_eq!(after(19).record(disagreed), Line1TrustState::Active, "exactly 5%");
    let mut g = after(20);
    assert_eq!(g.record(disagreed), Line1TrustState::Active);
    assert_eq!(g.record(disagreed), tripped(ShadowDisagreementRate));
}

#[test]
fn probabilities_far_from_the_truth_trip() {
    // Sure that nothing is routine, and wrong every time: no clear at all, yet miscalibrated.
    let mut g = CalibrationGuard::new();
    for _ in 0..2 {
        assert_eq!(g.record(passed_on(0.30, GroundTruth::Routine)), Line1TrustState::Active);
    }
    assert_eq!(g.record(passed_on(0.30, GroundTruth::Routine)), tripped(CalibrationError));
    // Right three times in ten at 0.30 is well calibrated.
    let mut g = CalibrationGuard::new();
    for i in 0..100 {
        let truth = if [2, 5, 8].contains(&(i % 10)) { GroundTruth::Routine } else { BAD };
        g.record(passed_on(0.30, truth));
    }
    assert_eq!(g.state(), Line1TrustState::Active);
    // Both ends of the scale have a bin.
    let mut g = CalibrationGuard::new();
    for _ in 0..30 {
        g.record(passed_on(0.0, BAD));
        g.record(passed_on(1.0, GroundTruth::Routine));
    }
    assert_eq!(g.state(), Line1TrustState::Active);
}

#[test]
fn the_window_is_bounded_and_rolls() {
    let mut g = after(0);
    g.record(clear(BAD));
    // The guard trips, and stays so when the wrong clear is long out of the window.
    for _ in 0..1_000 {
        g.record(clear(GroundTruth::Routine));
    }
    assert_eq!(g.sample_count(), MAX_SAMPLES);
    assert_eq!((g.state(), g.total_trips()), (tripped(FalseClearRate), 1));
    // Five wrong clears of 256 are under 2%; they leave the window, so five more never add up.
    let mut g = after(256);
    for round in 0..4 {
        for _ in 0..5 {
            assert_eq!(g.record(clear(BAD)), Line1TrustState::Active, "round {round}");
        }
        for _ in 0..256 {
            assert_eq!(g.record(clear(GroundTruth::Routine)), Line1TrustState::Active, "round {round}");
        }
    }
}

#[test]
fn only_a_new_qualification_restores_trust_and_the_count_stays() {
    let mut g = after(30);
    let receipt = |c: &str| c.repeat(64);
    assert_eq!(g.reset_after_requalification(&receipt("a")).unwrap_err().code(), "line1_guard_not_tripped");
    assert_eq!(g.sample_count(), 30, "nothing is forgotten while the guard is active");
    for trips in 1..=3 {
        g.record(clear(SEVERE));
        // A second one while tripped is not a second trip.
        assert_eq!(g.record(clear(SEVERE)), tripped(HighOrCriticalFalseClear));
        for _ in 0..MAX_SAMPLES {
            assert_eq!(g.record(clear(GroundTruth::Routine)), tripped(HighOrCriticalFalseClear));
        }
        for bad in ["", "abc", &receipt("A"), &receipt("g")] {
            assert_eq!(g.reset_after_requalification(bad).unwrap_err().code(), "line1_receipt_invalid");
        }
        assert_eq!((g.state(), g.total_trips()), (tripped(HighOrCriticalFalseClear), trips));
        let used = receipt(["a", "b", "c"][trips as usize - 1]);
        g.reset_after_requalification(&used).unwrap();
        assert_eq!((g.state(), g.total_trips(), g.sample_count()), (Line1TrustState::Active, trips, 0));
    }
    g.record(clear(SEVERE));
    // None of the earlier receipts serves again, not only the last one.
    for used in ["a", "b", "c"] {
        assert_eq!(g.reset_after_requalification(&receipt(used)).unwrap_err().code(), "line1_receipt_reused");
    }
    let record = g.to_value();
    assert_eq!(record.get("state").and_then(Value::as_str), Some("shadow_fallback_required"));
    assert_eq!(record.get("reason").and_then(Value::as_str), Some("high_or_critical_false_clear"));
    assert_eq!(record.get("total_trips").and_then(Value::as_i64), Some(4));
    assert_eq!(record.get("execution_authority").and_then(Value::as_str), Some("none"));
}

#[test]
fn a_sample_that_makes_no_sense_is_refused() {
    for p in [f64::NAN, f64::INFINITY, -0.01, 1.01] {
        let got = CalibrationSample::new(false, p, ShadowCheck::NoNeuralClear, GroundTruth::Routine);
        assert_eq!(got.unwrap_err().code(), "line1_sample_probability");
    }
    for (would_clear, shadow) in [
        (true, ShadowCheck::NoNeuralClear),
        (false, ShadowCheck::Agrees),
        (false, ShadowCheck::DisagreementWithNeuralClear { score: 90 }),
    ] {
        let got = CalibrationSample::new(would_clear, 0.5, shadow, GroundTruth::Routine);
        assert_eq!(got.unwrap_err().code(), "line1_sample_shadow_inconsistent");
    }
}

#[test]
fn a_used_receipt_is_remembered_for_sixteen_resets() {
    let receipt = |n: usize| format!("{n:064x}");
    let mut g = CalibrationGuard::new();
    for n in 0..MAX_USED_RECEIPTS {
        g.record(clear(SEVERE));
        for used in 0..n {
            assert_eq!(g.reset_after_requalification(&receipt(used)).unwrap_err().code(), "line1_receipt_reused");
        }
        g.reset_after_requalification(&receipt(n)).unwrap();
    }
    // The seventeenth takes the place of the first; the rest still count.
    g.record(clear(SEVERE));
    g.reset_after_requalification(&receipt(MAX_USED_RECEIPTS)).unwrap();
    g.record(clear(SEVERE));
    for used in 1..=MAX_USED_RECEIPTS {
        assert_eq!(g.reset_after_requalification(&receipt(used)).unwrap_err().code(), "line1_receipt_reused");
    }
    assert!(size_of::<CalibrationGuard>() <= 4_096);
}

// ----- saving and restoring -----

fn restored(saved: &Value) -> CalibrationGuard {
    CalibrationGuard::restore(Some(saved))
}

/// A snapshot with one member changed.
fn changed(saved: &Value, key: &str, value: Value) -> Value {
    let mut m = saved.as_object().unwrap().clone();
    m.insert(key.into(), value);
    Value::Object(m)
}

#[test]
fn a_restart_does_not_give_trust_back() {
    let mut g = after(3);
    g.record(clear(SEVERE));
    g.reset_after_requalification(&"a".repeat(64)).unwrap();
    g.record(clear(SEVERE));
    let mut again = restored(&g.snapshot());
    assert_eq!((again.state(), again.total_trips()), (tripped(HighOrCriticalFalseClear), 2));
    assert_eq!(again.record(clear(GroundTruth::Routine)), tripped(HighOrCriticalFalseClear));
    assert_eq!(again.total_trips(), 2, "restoring is no trip of its own");
    // Nor does the receipt of before the restart.
    assert_eq!(again.reset_after_requalification(&"a".repeat(64)).unwrap_err().code(), "line1_receipt_reused");
    again.reset_after_requalification(&"b".repeat(64)).unwrap();
    assert_eq!(restored(&again.snapshot()).state(), Line1TrustState::Active);
}

#[test]
fn a_restart_does_not_forget_what_an_active_guard_saw() {
    // One wrong clear of fifty is allowed; a second one is not, before a restart or after it.
    let mut g = after(49);
    g.record(clear(BAD));
    assert_eq!(restored(&g.snapshot()).record(clear(BAD)), tripped(FalseClearRate));
    // Through a window that has rolled, the two go on alike, whatever comes.
    let mut g = after(300);
    g.record(passed_on(0.02, SEVERE));
    let mut again = restored(&g.snapshot());
    assert_eq!(again.snapshot(), g.snapshot());
    assert_eq!(again.sample_count(), MAX_SAMPLES);
    for i in 0..MAX_SAMPLES {
        let sample = if i % 40 == 0 { clear(BAD) } else { clear(GroundTruth::Routine) };
        assert_eq!(again.record(sample), g.record(sample), "{i}");
    }
    assert_eq!(again.snapshot(), g.snapshot());
    assert_eq!(g.total_trips(), 1);
}

#[test]
fn a_saved_state_that_can_not_be_read_is_no_trust() {
    let good = after(30).snapshot();
    assert_eq!(restored(&good).state(), Line1TrustState::Active);
    let mut without = good.as_object().unwrap().clone();
    without.remove("state");
    let receipts = |n: usize| str_array((0..n).map(|i| format!("{i:064x}")));
    let samples = |n: usize| Value::Array(vec![Value::from(9_800); n]);
    let bad = [
        Value::Null,
        Value::from("active"),
        Value::Object(without),
        changed(&good, "extra", Value::Null),
        changed(&good, "schema", Value::from("spudguard.line1-calibration-guard.v2")),
        changed(&good, "state", Value::from("Active")),
        changed(&good, "state", Value::from("shadow_fallback_required")),
        changed(&good, "reason", Value::from("false_clear_rate")),
        changed(&good, "total_trips", Value::from(-1)),
        changed(&good, "total_trips", Value::Null),
        changed(&good, "used_receipts", Value::Null),
        changed(&good, "used_receipts", str_array(["A".repeat(64)])),
        changed(&good, "used_receipts", receipts(MAX_USED_RECEIPTS + 1)),
        changed(&good, "samples", Value::Null),
        changed(&good, "samples", samples(MAX_SAMPLES + 1)),
        changed(&good, "samples", Value::Array(vec![Value::from("9800")])),
        // Too high a probability, a disagreement without a clear, an unknown truth.
        changed(&good, "samples", Value::Array(vec![Value::from(10_001)])),
        changed(&good, "samples", Value::Array(vec![Value::from(1 << 15)])),
        changed(&good, "samples", Value::Array(vec![Value::from(3 << 16)])),
        changed(&good, "samples", Value::Array(vec![Value::from(-1)])),
    ];
    for saved in bad.iter().map(Some).chain([None]) {
        let mut g = CalibrationGuard::restore(saved);
        assert_eq!((g.state(), g.total_trips()), (tripped(SavedStateUnreadable), 1), "{saved:?}");
        assert_eq!(g.record(clear(GroundTruth::Routine)), tripped(SavedStateUnreadable));
        // It is saved as what it is, and only a qualification helps.
        assert_eq!(restored(&g.snapshot()).state(), tripped(SavedStateUnreadable));
        g.reset_after_requalification(&"d".repeat(64)).unwrap();
        assert_eq!(g.state(), Line1TrustState::Active);
    }
}

#[test]
fn a_saved_guard_that_only_says_it_is_active_is_judged_on_its_samples() {
    for (sample, reason) in [(clear(BAD), FalseClearRate), (clear(SEVERE), HighOrCriticalFalseClear)] {
        let mut g = after(5);
        g.record(sample);
        g.record(clear(GroundTruth::Routine));
        let edited = changed(&changed(&g.snapshot(), "state", Value::from("active")), "reason", Value::Null);
        assert_eq!(restored(&edited).state(), tripped(reason));
    }
}

#[test]
fn every_sample_is_saved_whole() {
    let disagreed = ShadowCheck::DisagreementWithNeuralClear { score: 60 };
    for truth in [GroundTruth::Routine, BAD, SEVERE] {
        for p in [0.0, 0.5, 1.0] {
            for (would_clear, shadow) in
                [(false, ShadowCheck::NoNeuralClear), (true, ShadowCheck::Agrees), (true, disagreed)]
            {
                let sample = CalibrationSample::new(would_clear, p, shadow, truth).unwrap();
                assert_eq!(CalibrationSample::unpack(sample.pack()), Some(sample));
            }
        }
    }
    assert!(DriftReason::ALL.into_iter().all(|r| DriftReason::parse(r.code()) == Some(r)));
}

// ----- the gate -----

fn gate(
    input: impl FnOnce(&mut PreScreenInput),
    guard: &CalibrationGuard,
    features: impl FnOnce(&mut StructuredFeatures),
    answer: Option<bool>,
) -> Line1Gate {
    let (mut i, mut f) = (quiet(), SAFE);
    input(&mut i);
    features(&mut f);
    evaluate_line1_gate(&i, guard, &f, answer)
}

fn line2(reason: Line1GateReason) -> Line1Gate {
    Line1Gate::GoToLine2 { reason }
}

#[test]
fn a_clear_stands_only_when_every_guard_agrees() {
    let ok = after(5);
    let mut bad = after(5);
    bad.record(clear(SEVERE));
    assert_eq!(gate(|_| (), &ok, |_| (), Some(true)), Line1Gate::ClearStands);

    assert_eq!(gate(|_| (), &ok, |_| (), None), line2(Line1GateReason::NoAnswer));
    assert_eq!(gate(|_| (), &ok, |_| (), Some(false)), line2(Line1GateReason::NotCleared));
    // A tripped guard, whatever line 1 says; a guard restored from nothing is one.
    for answer in [None, Some(false), Some(true)] {
        let want = line2(Line1GateReason::GuardTripped(HighOrCriticalFalseClear));
        assert_eq!(gate(|_| (), &bad, |_| (), answer), want);
        let want = line2(Line1GateReason::GuardTripped(SavedStateUnreadable));
        assert_eq!(gate(|_| (), &CalibrationGuard::restore(None), |_| (), answer), want);
    }
    // The shadow check, on features that are high risk.
    let risky = |f: &mut StructuredFeatures| {
        f.source_kind_code = SourceKind::Unknown;
        f.zone_code = ZoneCode::Unknown;
        f.baseline_seen_bucket = Zero;
        f.corroborating_item_count = 4;
    };
    assert_eq!(gate(|_| (), &ok, risky, Some(true)), line2(Line1GateReason::ShadowDisagreement { score: 63 }));
    assert_eq!(gate(|_| (), &ok, risky, Some(false)), line2(Line1GateReason::NotCleared));
}

#[test]
fn the_pre_filter_comes_before_every_other_guard() {
    let ok = after(5);
    type Change = fn(&mut PreScreenInput);
    let reasons: [(Change, BypassReason); 5] = [
        (|i| i.severity = Some(Severity::Critical), BypassReason::HighSeverity),
        (
            |i| i.never_excuse.extend(NeverExcuseSignal::from_trigger_code("nas-delete")),
            BypassReason::NeverExcused(NeverExcuseSignal::RansomwareOrBackupTamper),
        ),
        (|i| i.has_defense_signal = true, BypassReason::DefenseSignal),
        (|i| i.evidence_complete = false, BypassReason::MissingEvidence),
        (|i| i.is_protected_asset = true, BypassReason::ProtectedAsset),
    ];
    for (change, reason) in reasons {
        for answer in [None, Some(false), Some(true)] {
            assert_eq!(gate(change, &ok, |_| (), answer), line2(Line1GateReason::Bypass(reason)));
        }
    }
    // An announced change needs no model, so no guard of one; features of another case stop it.
    let announced = |i: &mut PreScreenInput| i.announced_change_verified = true;
    let untrusted = CalibrationGuard::restore(None);
    assert_eq!(gate(announced, &untrusted, |_| (), None), Line1Gate::DeterministicAnnouncedRoutine);
    let others: [fn(&mut StructuredFeatures); 3] =
        [|f| f.severity_rank = 1, |f| f.missing_layer_count = 1, |f| f.is_protected_asset = true];
    for other in others {
        for input in [announced as fn(&mut PreScreenInput), |_| ()] {
            assert_eq!(gate(input, &ok, other, Some(true)), line2(Line1GateReason::FeaturesOfAnotherCase));
        }
    }
}

#[test]
fn a_gate_decision_is_recorded_in_codes_and_grants_nothing() {
    let trip = line2(Line1GateReason::GuardTripped(FalseClearRate));
    let bypassed = line2(Line1GateReason::Bypass(BypassReason::ProtectedAsset));
    for (decision, code, reason) in [
        (Line1Gate::ClearStands, "clear_stands", None),
        (Line1Gate::DeterministicAnnouncedRoutine, "deterministic_announced_routine", None),
        (trip, "go_to_line2", Some("false_clear_rate")),
        (bypassed, "go_to_line2", Some("protected_asset")),
    ] {
        let record = decision.to_value();
        assert_eq!(record.get("decision").and_then(Value::as_str), Some(code));
        assert_eq!(record.get("reason").and_then(Value::as_str), reason);
        assert_eq!(record.get("execution_authority").and_then(Value::as_str), Some("none"));
    }
}
