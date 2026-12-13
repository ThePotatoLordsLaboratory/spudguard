use super::*;
use crate::blackbox::tests::{
    DEV, ev, plenty, proof_fixture_open_mode, proof_json, proof_records, proof_records_with_checkpoint_version,
    proof_turn, spool, spooled, state_db,
};
use spud_wire::clear::{SigningKey, clear_key_id, clear_public_key_hex};
use spud_wire::clear_v2::{
    CLEAR_TICKET_V2_SCHEMA, ClearProofCause, ClearProofState, ClearTicketV2Body, sign_clear_ticket_v2,
};
use std::collections::BTreeMap;

const OLDEST: i64 = 1_780_000_000_000;
const NOW: i64 = OLDEST + 2 * DAY_MS;

struct Case {
    temp: tempfile::TempDir,
    db: spud_store::Db,
    key: SigningKey,
    config: BlackboxConfig,
}

impl Case {
    fn new() -> (Self, Blackbox) {
        Self::new_with_latch(false)
    }

    fn new_with_latch(latched: bool) -> (Self, Blackbox) {
        let temp = crate::state::testutil::tmpdir();
        let db = state_db(temp.path());
        let key = SigningKey::from_bytes(&[11; 32]);
        let public = clear_public_key_hex(&key);
        let config = BlackboxConfig { proof_reports: true, clear_key: Some(public), ..BlackboxConfig::default() };
        let fixture = Self { temp, db, key, config };
        if latched {
            let dir = fixture.temp.path().join(BLACKBOX_DIR);
            ensure_private_dir(&dir).unwrap();
            write_private_file_atomic(&dir.join(FORMAT_LATCH), FORMAT_VERSION).unwrap();
        }
        let mut bb = fixture.open(OLDEST);
        for offset in 0..2 {
            let at = OLDEST + offset;
            bb.append(&[ev(Source::Journal, Route::RetainOnly, at, offset)], at).unwrap();
            bb.flush(at).unwrap();
            bb.seal(offset as usize, at).unwrap();
        }
        bb.manifest.stats.full_since_ms = Some(OLDEST + 1);
        bb.manifest.stats.full_cause = Some("segments".to_owned());
        bb.save_manifest().unwrap();
        proof_turn(&mut bb, &spool(&fixture.db), NOW - 5);
        (fixture, bb)
    }

    fn open(&self, now: i64) -> Blackbox {
        self.open_with_recovery_spool(now, &|| Ok(spool(&self.db)))
    }

    fn open_with_recovery_spool<'a>(
        &'a self,
        now: i64,
        recovery_spool: &'a dyn Fn() -> Result<SpoolSink<'a>, AgentError>,
    ) -> Blackbox {
        proof_fixture_open_mode(
            self.temp.path(),
            self.config.clone(),
            &self.db,
            now,
            |at| Some((1, at, at)),
            OpenMode::Custody { device: DEV, recovery_spool },
        )
        .unwrap()
    }

    fn body(&self, bb: &Blackbox, number: i64, now: i64) -> ClearTicketV2Body {
        let seg = bb.manifest.segments.iter().find(|s| s.closed).unwrap();
        let (state, cause, _) = bb.clear_v2_pressure();
        ClearTicketV2Body {
            schema: CLEAR_TICKET_V2_SCHEMA.to_owned(),
            device: DEV,
            key_id: clear_key_id(self.config.clear_key.as_deref().unwrap()),
            box_epoch: bb.manifest.epoch.clone(),
            proof_head: bb.manifest.chain.head.clone(),
            proof_seq: bb.manifest.chain.seq as i64,
            state: ClearProofState::parse(state).unwrap(),
            cause: cause.and_then(ClearProofCause::parse),
            segment: seg.id as i64,
            through_chain: seg.chain.clone().unwrap(),
            file_sha256: seg.sha256.clone().unwrap(),
            file_bytes: seg.bytes as i64,
            protected_from_ms: seg.min_ms - Policy::default().lookback_ms,
            protected_to_ms: seg.max_ms + Policy::default().lookahead_ms,
            clock_error_ms: 0,
            issued_ms: now - 5,
            expires_ms: now + 5,
            ticket_no: number,
            request_id: format!("{number:032x}"),
        }
    }

    fn sign(&self, body: ClearTicketV2Body) -> Vec<u8> {
        sign_clear_ticket_v2(body, &self.key).unwrap().encode().unwrap()
    }
}

fn snapshot(bb: &Blackbox) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(&bb.dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (entry.file_name().into_string().unwrap(), fs::read(entry.path()).unwrap())
        })
        .collect()
}

fn accept(bb: &mut Blackbox, bytes: &[u8], now: i64) -> Result<Outcome, AgentError> {
    bb.accept_clear_v2(bytes, &DEV, Some(Policy::default()), now)
}

fn settled(result: Outcome, status: Status) -> Receipt {
    let Outcome::Settled(receipt) = result else { panic!("expected settlement, got {result:?}") };
    assert_eq!(receipt.status, status);
    assert_eq!(Receipt::decode(&receipt.encode().unwrap()).unwrap(), receipt);
    receipt
}

fn assert_refused(bb: &mut Blackbox, bytes: &[u8], policy: Option<Policy>, now: i64, expected: Refusal) {
    let before = snapshot(bb);
    let result = bb.accept_clear_v2(bytes, &DEV, policy, now).unwrap();
    let Outcome::Refused(receipt) = result else { panic!("expected {expected:?}, got {result:?}") };
    assert_eq!(receipt.status, Status::Refused);
    assert_eq!(receipt.refusal, Some(expected));
    assert_eq!(receipt.removed, 0);
    assert_eq!(Receipt::decode(&receipt.encode().unwrap()).unwrap(), receipt);
    assert_eq!(snapshot(bb), before);
}

#[test]
fn refusal_live_matrix_keeps_every_file() {
    for code in [
        Refusal::NoKey,
        Refusal::Disabled,
        Refusal::Key,
        Refusal::KeyId,
        Refusal::Signature,
        Refusal::Device,
        Refusal::NotYetValid,
        Refusal::Expired,
        Refusal::ClockUnqualified,
        Refusal::IntentPending,
        Refusal::OperatorHold,
        Refusal::PullActive,
        Refusal::Epoch,
        Refusal::EpochUnclean,
        Refusal::ProofUnready,
        Refusal::Paused,
        Refusal::FloorUnknown,
        Refusal::HeadMismatch,
        Refusal::SeqMismatch,
        Refusal::StateMismatch,
        Refusal::CauseMismatch,
        Refusal::PressureUnproven,
        Refusal::Bounds,
        Refusal::ChainMismatch,
        Refusal::SealUnreadable,
        Refusal::SealDigest,
        Refusal::WindowMismatch,
        Refusal::RetentionWindow,
        Refusal::RateLimit,
    ] {
        let (fixture, mut bb) = Case::new();
        let mut body = fixture.body(&bb, 1, NOW);
        let mut policy = Policy::default();
        match code {
            Refusal::NoKey => bb.config.clear_key = None,
            Refusal::Disabled => bb.config.proof_reports = false,
            Refusal::Key => bb.config.clear_key = Some("00".repeat(32)),
            Refusal::KeyId => body.key_id = "cd".repeat(8),
            Refusal::Signature => {}
            Refusal::Device => body.device = DeviceId::from_bytes([12; 32]),
            Refusal::NotYetValid => body.issued_ms = NOW + 1,
            Refusal::Expired => body.expires_ms = NOW,
            Refusal::ClockUnqualified => body.clock_error_ms = 1,
            Refusal::IntentPending => write_private_file_atomic(&bb.dir.join(CLEAR_INTENT_FILE), b"pending").unwrap(),
            Refusal::OperatorHold => write_private_file_atomic(&bb.dir.join(HOLD), b"hold").unwrap(),
            Refusal::PullActive => write_private_file_atomic(&bb.dir.join(INBOX_PULL_FILE), b"pending").unwrap(),
            Refusal::Epoch => body.box_epoch = "ab".repeat(8),
            Refusal::EpochUnclean => bb.manifest.stats.unclean_starts = 1,
            Refusal::ProofUnready => bb.proof.as_mut().unwrap().manifest_saved(&ChainState::default()),
            Refusal::Paused => bb.manifest.stats.pause_reason = Some("free_space".to_owned()),
            Refusal::FloorUnknown => bb.set_free_space_probe(Box::new(|_| Err(reject("test_floor")))),
            Refusal::HeadMismatch => body.proof_head = "cd".repeat(32),
            Refusal::SeqMismatch => body.proof_seq -= 1,
            Refusal::StateMismatch => body.state = ClearProofState::ClearWanted,
            Refusal::CauseMismatch => body.cause = Some(ClearProofCause::Bytes),
            Refusal::PressureUnproven => {
                bb.manifest.stats.full_cause = None;
                body.cause = None;
            }
            Refusal::Bounds => body.segment = 2,
            Refusal::ChainMismatch => body.through_chain = "de".repeat(32),
            Refusal::SealUnreadable => {
                let file = bb.dir.join(segment_file_name(1));
                let mut raw = fs::read(&file).unwrap();
                raw.push(0);
                fs::write(file, raw).unwrap();
            }
            Refusal::SealDigest => {
                let file = bb.dir.join(segment_file_name(1));
                let mut raw = fs::read(&file).unwrap();
                raw[0] ^= 1;
                fs::write(file, raw).unwrap();
            }
            Refusal::WindowMismatch => body.protected_to_ms -= 1,
            Refusal::RetentionWindow => policy.retain_min_ms = 3 * DAY_MS,
            Refusal::RateLimit => policy.max_per_24h = 0,
            _ => unreachable!(),
        }
        let bytes = if code == Refusal::Signature {
            sign_clear_ticket_v2(body, &SigningKey::from_bytes(&[9; 32])).unwrap().encode().unwrap()
        } else {
            fixture.sign(body)
        };
        assert_refused(&mut bb, &bytes, Some(policy), NOW, code);
    }
}

#[test]
fn strict_decode_and_unqualified_clock_keep_every_file() {
    let (fixture, mut bb) = Case::new();
    let bytes = fixture.sign(fixture.body(&bb, 1, NOW));
    let valid = String::from_utf8(bytes.clone()).unwrap();
    let cases = [
        (Refusal::TooLarge, vec![b' '; 8193]),
        (Refusal::Invalid, b"{}".to_vec()),
        (Refusal::Schema, valid.replace(CLEAR_TICKET_V2_SCHEMA, "invalid").into_bytes()),
        (
            Refusal::KeyId,
            valid
                .replace(fixture.config.clear_key.as_ref().map(|key| clear_key_id(key)).unwrap().as_str(), "x")
                .into_bytes(),
        ),
        (Refusal::RequestId, valid.replace(&format!("{:032x}", 1), "x").into_bytes()),
        (Refusal::TicketNo, valid.replace("\"ticket_no\":1", "\"ticket_no\":0").into_bytes()),
        (Refusal::Lifetime, valid.replace(&format!("\"expires_ms\":{}", NOW + 5), "\"expires_ms\":1").into_bytes()),
        (Refusal::IntegerRange, valid.replace("\"ticket_no\":1", "\"ticket_no\":9223372036854775808").into_bytes()),
        (Refusal::ThroughChain, valid.replace("\"through_chain\":\"", "\"through_chain\":\"x").into_bytes()),
        (Refusal::SealDigest, valid.replace("\"file_sha256\":\"", "\"file_sha256\":\"x").into_bytes()),
        (Refusal::Signature, valid.replace("\"signature\":\"", "\"signature\":\"x").into_bytes()),
    ];
    for (code, input) in cases {
        let before = snapshot(&bb);
        assert!(
            matches!(accept(&mut bb, &input, NOW).unwrap(), Outcome::Diagnostic { code: actual, .. } if actual == code)
        );
        assert_eq!(snapshot(&bb), before);
    }
    bb.proof.as_mut().unwrap().fixture_clock(|_| None);
    assert_refused(&mut bb, &bytes, Some(Policy::default()), NOW, Refusal::ClockUnqualified);
}

#[test]
fn rechecks_lease_and_floor_after_hash_and_bounds_the_read() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SAMPLES: AtomicUsize = AtomicUsize::new(0);
    let (fixture, mut bb) = Case::new();
    let bytes = fixture.sign(fixture.body(&bb, 1, NOW));
    bb.proof.as_mut().unwrap().fixture_clock(|now| {
        let wall = now + if SAMPLES.fetch_add(1, Ordering::Relaxed) == 0 { 0 } else { 5 };
        Some((1, wall, wall))
    });
    assert_refused(&mut bb, &bytes, Some(Policy::default()), NOW, Refusal::Expired);
    assert_eq!(SAMPLES.load(Ordering::Relaxed), 2);

    bb.proof.as_mut().unwrap().fixture_clock(|now| Some((1, now, now)));
    let checks = std::sync::Arc::new(AtomicUsize::new(0));
    let observed = checks.clone();
    bb.set_free_space_probe(Box::new(move |_| {
        let avail = if observed.fetch_add(1, Ordering::Relaxed) == 0 { 1 << 40 } else { 0 };
        Ok(FreeSpace { avail, total: 1 << 41 })
    }));
    assert_refused(&mut bb, &bytes, Some(Policy::default()), NOW, Refusal::Paused);

    assert_eq!(checks.load(Ordering::Relaxed), 2);
    bb.set_free_space_probe(plenty());
    let mut wrong_length = fixture.body(&bb, 1, NOW);
    wrong_length.file_bytes += 1;
    assert_refused(&mut bb, &fixture.sign(wrong_length), Some(Policy::default()), NOW, Refusal::SealDigest);

    bb.set_test_caps(Some(1), None, None);
    assert_refused(&mut bb, &bytes, Some(Policy::default()), NOW, Refusal::Bounds);
}

#[test]
fn settles_exactly_and_repeats_the_receipt_before_live_gates() {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    let first = bb.dir.join(segment_file_name(1));
    let second = bb.dir.join(segment_file_name(2));
    let later_bytes = fs::read(&second).unwrap();
    let applied = settled(accept(&mut bb, &raw, NOW).unwrap(), Status::Applied);
    assert_eq!(applied.accepted_ms, Some(NOW));
    assert_eq!(applied.ticket_digest, Ticket::decode(&raw).unwrap().digest().unwrap());
    assert_eq!(applied.post_head.as_ref(), Some(&bb.manifest.chain.head));
    assert_eq!(applied.post_seq, Some(bb.manifest.chain.seq as i64));
    assert!(!first.exists());
    assert!(!bb.dir.join(INTENT).exists());
    assert_eq!(fs::read(&second).unwrap(), later_bytes);
    assert!(matches!(
        bb.manifest.clear_v2.settlements.back(),
        Some(Settlement::Recorded(RecordedSettlement::Complete { receipt, link: Some(_) })) if receipt == &applied
    ));

    for at in [NOW, NOW + 600_000] {
        let before = snapshot(&bb);
        let again = settled(accept(&mut bb, &raw, at).unwrap(), Status::AlreadyApplied);
        assert_eq!(again, Receipt { status: Status::AlreadyApplied, ..applied.clone() });
        assert_eq!(snapshot(&bb), before);
    }
    proof_turn(&mut bb, &spool(&fixture.db), NOW + 600_000);
    let records: Vec<_> = proof_records(&fixture.db).iter().map(proof_json).collect();
    let link = records
        .iter()
        .filter_map(|note| note["links"].as_array())
        .flatten()
        .find(|link| link["kind"] == "clear")
        .unwrap();
    assert_eq!(link["payload"], applied.ticket_digest);
    assert_eq!(link["segment"], 1);
    assert_eq!(link["seq"], applied.post_seq.unwrap());
    let checkpoint = records.iter().rev().find(|note| note["seq"] == applied.post_seq.unwrap()).unwrap();
    assert_eq!(checkpoint["first_sealed"], 2);
    assert_eq!(checkpoint["sealed_count"], 1);

    write_private_file_atomic(&bb.dir.join(HOLD), b"hold").unwrap();
    bb.config.clear_key = None;
    let before = snapshot(&bb);
    let again = settled(bb.accept_clear_v2(&raw, &DEV, None, NOW + DAY_MS).unwrap(), Status::AlreadyApplied);
    assert_eq!(again, Receipt { status: Status::AlreadyApplied, ..applied });
    assert_eq!(snapshot(&bb), before);
}

#[test]
fn acceptance_crash_boundaries_recover_before_open_reconciliation() {
    for step in [
        Step::BeforeIntent,
        Step::Intent,
        Step::Unlink,
        Step::Directory,
        Step::Manifest,
        Step::Proof,
        Step::Complete,
        Step::RemoveIntent,
        Step::Done,
    ] {
        let (fixture, mut bb) = Case::new();
        let raw = fixture.sign(fixture.body(&bb, 1, NOW));
        // A live legacy manifest can retain diagnostic text larger than the
        // entire recovery intent budget. The prefix must end on a UTF-8 boundary.
        let historical = "界".repeat(MAX_INTENT as usize);
        let prefix = &historical[..historical.floor_char_boundary(MAX_REFUSAL_PREFIX)];
        bb.manifest.stats.last_clear_refusal = Some(historical.clone());
        bb.save_manifest().unwrap();
        assert_eq!(
            load_manifest(&bb.dir).unwrap().unwrap().stats.last_clear_refusal.as_deref(),
            Some(historical.as_str()),
        );
        let before = snapshot(&bb);
        let first = bb.dir.join(segment_file_name(1));
        let second = bb.dir.join(segment_file_name(2));
        let later = fs::read(&second).unwrap();
        bb.clear_v2_fault = Some(step);
        assert_eq!(accept(&mut bb, &raw, NOW).unwrap_err().code(), "test_clear_v2_fault");
        if bb.dir.join(INTENT).exists() {
            let intent_file = fs::read(bb.dir.join(INTENT)).unwrap();
            assert!(intent_file.len() as u64 <= MAX_INTENT);
            assert_eq!(read_intent(&bb).accepted.progress.stats.last_clear_refusal.as_deref(), Some(prefix));
        }
        if matches!(step, Step::Manifest | Step::Proof | Step::Complete) {
            let durable = load_manifest(&bb.dir).unwrap().unwrap();
            let accepted = read_intent(&bb).accepted;
            if step == Step::Complete {
                assert!(matches!(durable.clear_v2.settlements.back(),
                    Some(Settlement::Recorded(RecordedSettlement::Complete { receipt, link }))
                        if *receipt == accepted.receipt && *link == accepted.proof.link && link.is_some()));
            } else {
                assert_eq!(durable.clear_v2.pending_proof(), Some((&accepted.receipt, &accepted.proof)));
            }
            let expected_proof = if step == Step::Manifest { &accepted.proof.images.before } else { &accepted.proof.images.after };
            assert_eq!(&image_digest(&fs::read(bb.dir.join(proof::FILE)).unwrap()), expected_proof);
        }
        if step == Step::BeforeIntent {
            assert_eq!(snapshot(&bb), before);
        }
        bb.clear_v2_publication_uncertain = true;
        drop(bb);
        let mut bb = fixture.open(NOW + 20);
        assert_eq!(fs::read(&second).unwrap(), later);
        assert!(!bb.dir.join(INTENT).exists());
        assert_eq!(bb.manifest.stats.lost_segments, 0);
        if step == Step::BeforeIntent {
            assert!(first.exists());
            assert!(bb.manifest.clear_v2.is_empty());
            assert_eq!(bb.manifest.stats.last_clear_refusal.as_deref(), Some(historical.as_str()));
        } else {
            assert!(!first.exists());
            assert_eq!(bb.manifest.clear_v2.mark, 1);
            assert_eq!(bb.manifest.clear_v2.charges, [NOW]);
            assert_eq!(bb.manifest.clear_v2.settlements.len(), 1);
            assert_eq!(bb.manifest.stats.last_clear_refusal.as_deref(), Some(prefix));
            let before = snapshot(&bb);
            let repeated = settled(accept(&mut bb, &raw, NOW + 20).unwrap(), Status::AlreadyApplied);
            assert_eq!(repeated.accepted_ms, Some(NOW));
            assert_eq!(repeated.post_head.as_ref(), Some(&bb.manifest.chain.head));
            let side: serde_json::Value = serde_json::from_slice(&before[proof::FILE]).unwrap();
            let links: Vec<_> = side["pending"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|note| note["links"]["links"].as_array())
                .flatten()
                .filter(|link| link["kind"] == "clear")
                .collect();
            assert_eq!(links.len(), 1);
            assert_eq!(links[0]["payload"], repeated.ticket_digest);
            assert_eq!(links[0]["head"], repeated.post_head.unwrap());
            assert_eq!(snapshot(&bb), before);
        }
        let next = fixture.sign(fixture.body(&bb, 2, NOW + 20));
        assert_refused(&mut bb, &next, Some(Policy::default()), NOW + 20, Refusal::EpochUnclean);
    }
}

#[test]
fn oversized_draft_returns_diagnostic_without_publication() {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    // This legacy field is replaced on cut, so the resulting manifest fits.
    // Its draft progress still needs to pass the final intent cap.
    bb.manifest.stats.last_removal = Some("x".repeat(MAX_INTENT as usize));
    bb.save_manifest().unwrap();
    let before = snapshot(&bb);
    assert!(matches!(accept(&mut bb, &raw, NOW).unwrap(), Outcome::Diagnostic { code: Refusal::TooLarge, .. }));
    assert_eq!(snapshot(&bb), before);
    assert!(bb.check_clear_v2_custody().is_ok());
}

#[test]
fn staged_manifest_over_value_budget_returns_diagnostic_without_publication() {
    fn values(value: &Value) -> usize {
        1 + match value {
            Value::Object(fields) => fields.values().map(values).sum(),
            Value::Array(items) => items.iter().map(values).sum(),
            _ => 0,
        }
    }

    let (fixture, mut bb) = Case::new();
    for index in 2..12 {
        let at = OLDEST + index as i64;
        bb.append(&[ev(Source::Journal, Route::RetainOnly, at, index as i64)], at).unwrap();
        bb.flush(at).unwrap();
        bb.seal(index, at).unwrap();
    }
    bb.manifest.stats.full_since_ms = Some(OLDEST + 1);
    bb.manifest.stats.full_cause = Some("segments".to_owned());
    proof_turn(&mut bb, &spool(&fixture.db), NOW - 5);
    let limits = Limits::with_max_bytes(MAX_MANIFEST_BYTES as usize);
    let mut remaining = limits.max_total_values - values(&spud_proto::to_value(&bb.manifest).unwrap());
    for segment in &mut bb.manifest.segments[1..] {
        let count = remaining.min(limits.max_container_items - segment.sources.len());
        segment.sources.extend(std::iter::repeat_n("s".to_owned(), count));
        remaining -= count;
    }
    assert_eq!(remaining, 0);
    bb.save_manifest().unwrap();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    let before = snapshot(&bb);
    assert!(before[MANIFEST_FILE].len() + MAX_INTENT as usize <= limits.max_bytes);
    let baseline = decode_manifest(&before[MANIFEST_FILE]).unwrap();
    assert!(matches!(accept(&mut bb, &raw, NOW).unwrap(),
        Outcome::Diagnostic { code: Refusal::TooLarge, correlation }
            if correlation.ticket_digest == Ticket::decode(&raw).ok().and_then(|ticket| ticket.digest().ok())
    ));
    assert_eq!(snapshot(&bb), before);
    assert!(bb.check_clear_v2_custody().is_ok());
    bb.clear_v2_publication_uncertain = true; // Simulate a restart with the existing open marker.
    drop(bb);

    let reopened = fixture.open(NOW + 20);
    assert_eq!(reopened.manifest.epoch, baseline.epoch);
    assert_eq!(reopened.manifest.segments, baseline.segments);
    assert_eq!(reopened.manifest.chain, baseline.chain);
    assert!(reopened.manifest.clear_v2.is_empty());
    assert_eq!(fs::read(reopened.dir.join(segment_file_name(1))).unwrap(), before[&segment_file_name(1)]);
}

#[test]
fn distinct_ticket_recovers_an_older_intent_before_rate_and_replay() {
    let (fixture, mut bb) = Case::new();
    let old = fixture.sign(fixture.body(&bb, 3, NOW));
    let incoming = fixture.sign(fixture.body(&bb, 2, NOW));
    bb.clear_v2_fault = Some(Step::Intent);
    assert!(accept(&mut bb, &old, NOW).is_err());
    bb.clear_v2_fault = None;
    assert!(matches!(accept(&mut bb, &incoming, NOW).unwrap(), Outcome::Diagnostic { code: Refusal::Replayed, .. }));
    let after = snapshot(&bb);
    assert!(!after.contains_key(INTENT));
    assert!(!after.contains_key(&segment_file_name(1)));
    assert_eq!(decode_manifest(&after[MANIFEST_FILE]).unwrap().clear_v2.charges, [NOW]);
    assert!(matches!(accept(&mut bb, &incoming, NOW).unwrap(), Outcome::Diagnostic { code: Refusal::Replayed, .. }));
    assert_eq!(snapshot(&bb), after);
    assert_eq!(bb.check_clear_v2_custody().unwrap_err().code(), "blackbox_clear_custody");
    drop(bb);

    // Test quota precedence on an uninterrupted admission and clean reopen.
    // The interrupted instance above may no longer do ordinary work.
    let (fixture, mut bb) = Case::new();
    let old = fixture.sign(fixture.body(&bb, 3, NOW));
    settled(accept(&mut bb, &old, NOW).unwrap(), Status::Applied);
    bb.manifest.stats.full_since_ms = Some(NOW);
    bb.manifest.stats.full_cause = Some("segments".into());
    bb.save_manifest().unwrap();
    proof_turn(&mut bb, &spool(&fixture.db), NOW + 1);
    let next = fixture.sign(fixture.body(&bb, 4, NOW + 1));
    assert_refused(&mut bb, &next, Some(Policy::default()), NOW + 1, Refusal::RateLimit);
    drop(bb);
    let mut bb = fixture.open(NOW + 2);
    assert_eq!(bb.manifest.clear_v2.charges, [NOW]);
    assert_refused(&mut bb, &next, Some(Policy::default()), NOW + 2, Refusal::RateLimit);
}

#[test]
fn unreadable_and_unverifiable_intents_keep_custody() {
    for unreadable in [false, true] {
        let (fixture, mut bb) = Case::new();
        let raw = fixture.sign(fixture.body(&bb, 1, NOW));
        let other = fixture.sign(fixture.body(&bb, 2, NOW));
        bb.clear_v2_fault = Some(Step::Intent);
        assert!(accept(&mut bb, &raw, NOW).is_err());
        let file = bb.dir.join(segment_file_name(1));
        if unreadable {
            write_private_file_atomic(&bb.dir.join(INTENT), b"invalid").unwrap();
        } else {
            let mut changed = fs::read(&file).unwrap();
            changed.push(0);
            fs::write(&file, changed).unwrap();
        }
        let preserved = fs::read(&file).unwrap();
        drop(bb);
        let mut bb = fixture.open(NOW + 1);
        assert_eq!(fs::read(file).unwrap(), preserved);
        assert_eq!(bb.manifest.stats.intents_unreadable, 1);
        assert!(bb.dir.join(INTENT).exists());
        let before = snapshot(&bb);
        let Outcome::Unresolved { ticket_digest, intent } = accept(&mut bb, &raw, NOW + 1).unwrap() else {
            panic!("the earlier ticket still needs custody");
        };
        assert_eq!(ticket_digest, Ticket::decode(&raw).unwrap().digest().unwrap());
        if unreadable {
            assert!(intent.is_none());
            assert!(matches!(accept(&mut bb, &other, NOW + 1).unwrap(), Outcome::Unresolved { intent: None, .. }));
        } else {
            let intent = intent.unwrap();
            assert_eq!(intent.digest, ticket_digest);
            assert_eq!(intent.ticket_no, 1);
            assert_eq!(intent.segment, 1);
            assert_eq!(intent.accepted_ms, Some(NOW));
            assert_refused(&mut bb, &other, Some(Policy::default()), NOW + 1, Refusal::IntentPending);
        }
        assert_eq!(snapshot(&bb), before);
    }
}

#[test]
fn evicted_settlement_is_diagnostic_and_still_charged() {
    let (fixture, mut bb) = Case::new();
    for idx in 2..10 {
        let time = OLDEST + idx as i64;
        bb.append(&[ev(Source::Journal, Route::RetainOnly, time, idx as i64)], time).unwrap();
        bb.flush(time).unwrap();
        bb.seal(idx, time).unwrap();
    }
    let policy = Policy { max_per_24h: 9, ..Policy::default() };
    let mut tickets = Vec::new();
    let spool = spool(&fixture.db);
    for i in 1..=9 {
        let now = NOW + i;
        bb.manifest.stats.full_since_ms = Some(now);
        bb.manifest.stats.full_cause = Some("segments".into());
        bb.save_manifest().unwrap();
        proof_turn(&mut bb, &spool, now - 1);
        // Acknowledge locally to keep ten segments' proof below the spool cap.
        while let Some(offered) = spool.offer(Default::default()).unwrap() {
            spool.acknowledge(&spud_wire::msg::CommitAck {
                stream: offered.stream.clone(),
                epoch: offered.epoch,
                committed_through: offered.last_seq(),
                accepted: offered.count,
                duplicates: 0,
            }).unwrap();
        }
        if i == 9 {
            let first: i64 = fixture.db.query_row(
                "SELECT min(ticket_no) FROM blackbox_clear_admission",
                [],
                |row| row.get(0),
            ).unwrap();
            assert_eq!(first, 1);
        }
        let raw = fixture.sign(fixture.body(&bb, i, now));
        settled(bb.accept_clear_v2(&raw, &DEV, Some(policy), now).unwrap(), Status::Applied);
        tickets.push(raw);
    }
    assert_eq!(bb.manifest.clear_v2.settlements.len(), 8);
    assert_eq!(bb.manifest.clear_v2.charges.len(), 9);
    let before = snapshot(&bb);
    assert!(matches!(
        accept(&mut bb, &tickets[0], NOW + 10).unwrap(),
        Outcome::Diagnostic { code: Refusal::Replayed, .. }
    ));
    settled(accept(&mut bb, &tickets[1], NOW + 10).unwrap(), Status::AlreadyApplied);
    assert_eq!(snapshot(&bb), before);
    for now in NOW + 11..NOW + 15 {
        proof_turn(&mut bb, &spool, now);
    }
    let mut query = fixture.db.prepare("SELECT ticket_no FROM blackbox_clear_admission ORDER BY ticket_no").unwrap();
    let retained: Vec<i64> = query.query_map([], |row| row.get(0)).unwrap().map(Result::unwrap).collect();
    assert_eq!(retained, (2..=9).collect::<Vec<_>>());
    drop(query);

    let epoch = bb.manifest.epoch.clone();
    let kept: BTreeSet<_> = bb.manifest.clear_v2.retained_keys().map(str::to_owned).collect();
    let second = Ticket::decode(&tickets[1]).unwrap().digest().unwrap();
    fixture.db.execute(
        "UPDATE blackbox_clear_admission SET ticket_no=1 WHERE intent_digest=?1",
        [&second],
    ).unwrap();
    for (key, row_epoch) in [("fc".repeat(32), new_epoch()), ("fd".repeat(32), epoch.clone())] {
        fixture.db.execute(
            "INSERT INTO blackbox_clear_admission VALUES(?1,?2,5,?3)",
            (key, row_epoch, "fe".repeat(32)),
        ).unwrap();
    }
    let dir = bb.dir.clone();
    drop(bb);
    fs::remove_file(dir.join(proof::FILE)).unwrap();

    let mut reopened = fixture.open(NOW + 20);
    let mut query = fixture.db.prepare("SELECT intent_digest,box_epoch FROM blackbox_clear_admission").unwrap();
    let rows: BTreeSet<(String, String)> = query.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap().map(Result::unwrap).collect();
    assert_eq!(rows, kept.into_iter().map(|key| (key, epoch.clone())).collect());
    let stored_number: i64 = fixture.db.query_row(
        "SELECT ticket_no FROM blackbox_clear_admission WHERE intent_digest=?1", [&second], |row| row.get(0),
    ).unwrap();
    assert_eq!(stored_number, 1);
    assert!(reopened.check_clear_v2_custody().is_ok());
    settled(accept(&mut reopened, &tickets[1], NOW + 20).unwrap(), Status::AlreadyApplied);
    drop(reopened);
    let fresh = fixture.open(NOW + 21);
    assert!(fresh.check_clear_v2_custody().is_ok());
    assert!(fresh.proof.is_some());
}

#[test]
fn contended_writer_is_an_error_without_ring_changes() {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    {
        let before = snapshot(&bb);
        let Err(error) = (OpenMode::Custody { device: DEV, recovery_spool: &|| Ok(spool(&fixture.db)) }).lock(&bb.dir) else {
            panic!("a second writer cannot acquire the existing directory lock");
        };
        assert_eq!(error.code(), "blackbox_clear_writer_busy");
        assert_eq!(snapshot(&bb), before);
    }
    bb.clear_v2_fault = Some(Step::Intent);
    assert!(accept(&mut bb, &raw, NOW).is_err());
    write_private_file_atomic(&bb.dir.join(".fixture.tmp-pending"), b"temporary").unwrap();
    let before = snapshot(&bb);
    let Err(error) = Blackbox::open_with_mode(
        fixture.temp.path(),
        fixture.config.clone(),
        &fixture.db,
        None,
        OpenMode::Custody { device: DEV, recovery_spool: &|| Ok(spool(&fixture.db)) },
        |_| {},
    ) else {
        panic!("open cannot recover while another writer holds the lock");
    };
    assert_eq!(error.code(), "blackbox_clear_writer_busy");
    assert_eq!(snapshot(&bb), before);
}

#[test]
fn same_head_database_change_makes_proof_unready() {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    crate::state::bump(&fixture.db, "box_rows_withdrawn", 1).unwrap();
    assert_refused(&mut bb, &raw, Some(Policy::default()), NOW, Refusal::ProofUnready);
}

#[test]
fn bounded_rehash_observes_the_exact_length() {
    let dir = crate::state::testutil::tmpdir();
    let path = dir.path().join("sealed");
    let bytes = MAX_SEGMENT_MAX_BYTES + MAX_MEMBER_RAW;
    write_private_file_atomic(&path, b"").unwrap();
    open_checked(&path, true).unwrap().set_len(bytes).unwrap();
    let file = open_checked(&path, false).unwrap();
    let start = Instant::now();
    assert_eq!(exact_hash(&file, bytes).unwrap(), "d0b43ced371663f1a4ebd3736ba38fe353e33dbb0bb8f20679771150ac8fd724");
    eprintln!("bounded rehash of {bytes} bytes took {:?}", start.elapsed());
    assert!(exact_hash(&file, bytes - 1).is_err());
}

#[test]
fn ordinary_open_ignores_both_v2_names_through_drop() {
    use std::os::unix::fs::symlink;

    let (case, mut custody) = Case::new();
    let raw = case.sign(case.body(&custody, 1, NOW));
    custody.clear_v2_fault = Some(Step::Intent);
    assert!(accept(&mut custody, &raw, NOW).is_err());
    let intent = read_intent(&custody);
    let forged = forge_intent(&case, intent, &raw);
    let framed = encode(&forged).unwrap();
    drop(custody);

    let seed = crate::state::testutil::tmpdir();
    let db = state_db(seed.path());
    let config = BlackboxConfig::default();
    let mut seed_ring = Blackbox::open(seed.path(), config.clone(), &db).unwrap();
    seed_ring.append(&[ev(Source::Journal, Route::RetainOnly, OLDEST, 1)], OLDEST).unwrap();
    seed_ring.flush(OLDEST).unwrap();
    let ring_dir = seed_ring.dir.clone();
    drop(seed_ring);

    for name in [INTENT, HOLD] {
        for shape in ["empty", "garbage", "symlink", "directory", "framed"] {
            let left = crate::state::testutil::tmpdir();
            let right = crate::state::testutil::tmpdir();
            let left_db = state_db(left.path());
            let right_db = state_db(right.path());
            for root in [left.path(), right.path()] {
                let dir = root.join(BLACKBOX_DIR);
                ensure_private_dir(&dir).unwrap();
                for item in fs::read_dir(&ring_dir).unwrap() {
                    let item = item.unwrap();
                    write_private_file_atomic(&dir.join(item.file_name()), &fs::read(item.path()).unwrap()).unwrap();
                }
            }
            let marker = right.path().join(BLACKBOX_DIR).join(name);
            match shape {
                "empty" => write_private_file_atomic(&marker, b"").unwrap(),
                "garbage" => write_private_file_atomic(&marker, b"invalid").unwrap(),
                "symlink" => symlink("missing", &marker).unwrap(),
                "directory" => fs::create_dir(&marker).unwrap(),
                "framed" => write_private_file_atomic(&marker, &framed).unwrap(),
                _ => unreachable!(),
            }
            let mut left_ring = Blackbox::open(left.path(), config.clone(), &left_db).unwrap();
            let mut right_ring = Blackbox::open(right.path(), config.clone(), &right_db).unwrap();
            let assert_twins = || {
                assert_eq!(
                    directory_bytes(&left.path().join(BLACKBOX_DIR), None),
                    directory_bytes(&right.path().join(BLACKBOX_DIR), Some(name)),
                    "{name}/{shape}"
                )
            };
            assert_twins();
            assert_eq!(accept(&mut right_ring, &raw, NOW).unwrap_err().code(), "blackbox_clear_custody_required");
            assert_twins();
            for ring in [&mut left_ring, &mut right_ring] {
                ring.tick(OLDEST + 1).unwrap();
            }
            assert_twins();
            for ring in [&mut left_ring, &mut right_ring] {
                ring.seal(0, OLDEST + 2).unwrap();
            }
            assert_twins();
            for ring in [&mut left_ring, &mut right_ring] {
                ring.append(&[ev(Source::Journal, Route::RetainOnly, OLDEST + 3, 2)], OLDEST + 3).unwrap();
                ring.flush(OLDEST + 3).unwrap();
                ring.tick(OLDEST + 3 + config.segment_max_age_seconds as i64 * 1000).unwrap();
                assert!(ring.manifest.segments.iter().all(|segment| segment.closed));
            }
            assert_twins();
            drop(left_ring);
            drop(right_ring);
            assert_twins();
            match shape {
                "empty" => assert_eq!(fs::read(&marker).unwrap(), b""),
                "garbage" => assert_eq!(fs::read(&marker).unwrap(), b"invalid"),
                "symlink" => assert_eq!(fs::read_link(&marker).unwrap(), Path::new("missing")),
                "directory" => assert_eq!(fs::read_dir(&marker).unwrap().count(), 0),
                "framed" => assert_eq!(fs::read(&marker).unwrap(), framed),
                _ => unreachable!(),
            }
        }
    }
}

fn directory_bytes(dir: &Path, ignored: Option<&str>) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter_map(|entry| {
            let name = entry.file_name().into_string().unwrap();
            (ignored != Some(name.as_str())).then(|| (name, fs::read(entry.path()).unwrap()))
        })
        .collect()
}

fn read_intent(bb: &Blackbox) -> Intent {
    spud_proto::from_slice(&fs::read(bb.dir.join(INTENT)).unwrap(), &Limits::with_max_bytes(MAX_INTENT as usize))
        .unwrap()
}

fn forge_intent(case: &Case, mut intent: Intent, raw: &[u8]) -> Intent {
    let body = Ticket::decode(raw).unwrap().body;
    let forged = sign_clear_ticket_v2(body, &SigningKey::from_bytes(&[9; 32])).unwrap();
    assert!(forged.verify(case.config.clear_key.as_deref().unwrap(), &DEV, NOW).is_err());
    intent.accepted.proof.ticket_hex = hex::encode(forged.encode().unwrap());
    let receipt = &mut intent.accepted.receipt;
    receipt.ticket_digest = forged.digest().unwrap();
    receipt.post_head = Some(chain_link(
        receipt.pre_head.as_deref().unwrap(),
        receipt.post_seq.unwrap() as u64,
        "clear",
        receipt.segment as u64,
        &receipt.ticket_digest,
    ));
    let framed = Intent::new(intent.accepted).unwrap();
    assert!(framed.valid());
    framed
}

#[test]
fn ordinary_open_refuses_a_v2_journal_after_baseline_cleanup() {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    settled(accept(&mut bb, &raw, NOW).unwrap(), Status::Applied);
    let dir = bb.dir.clone();
    drop(bb);
    write_private_file_atomic(&dir.join(".fixture.tmp-pending"), b"temporary").unwrap();
    let before = directory_bytes(&dir, Some(".fixture.tmp-pending"));
    let Err(error) = Blackbox::open(fixture.temp.path(), fixture.config.clone(), &fixture.db) else {
        panic!("ordinary open accepted a v2 journal");
    };
    assert_eq!(error.code(), "blackbox_clear_custody_required");
    assert!(!dir.join(".fixture.tmp-pending").exists());
    assert_eq!(directory_bytes(&dir, None), before);
}

#[test]
fn recovery_authenticates_framed_intents_with_the_current_pin() {
    for change in ["forged", "pin removed", "pin replaced", "proof disabled"] {
        let (mut fixture, mut bb) = Case::new();
        let mut raw = fixture.sign(fixture.body(&bb, 1, NOW));
        // The intent retains the exact wire envelope, including legal padding.
        raw.push(b' ');
        bb.clear_v2_fault = Some(Step::Intent);
        assert!(accept(&mut bb, &raw, NOW).is_err());
        let intent = read_intent(&bb);
        assert_eq!(hex::decode(&intent.accepted.proof.ticket_hex).unwrap(), raw);
        match change {
            "forged" => {
                let framed = forge_intent(&fixture, intent, &raw);
                raw = hex::decode(&framed.accepted.proof.ticket_hex).unwrap();
                write_private_file_atomic(&bb.dir.join(INTENT), &encode(&framed).unwrap()).unwrap();
            }
            "pin removed" => fixture.config.clear_key = None,
            "pin replaced" => fixture.config.clear_key = Some(clear_public_key_hex(&SigningKey::from_bytes(&[12; 32]))),
            "proof disabled" => fixture.config.proof_reports = false,
            _ => unreachable!(),
        }
        let segment = bb.dir.join(segment_file_name(1));
        let bytes = fs::read(&segment).unwrap();
        let intent_bytes = fs::read(bb.dir.join(INTENT)).unwrap();
        drop(bb);
        let mut bb = fixture.open(NOW + 10);
        assert_eq!(fs::read(segment).unwrap(), bytes, "{change}");
        assert_eq!(fs::read(bb.dir.join(INTENT)).unwrap(), intent_bytes);
        assert_eq!(bb.manifest.clear_v2.mark, 0);
        assert_eq!(bb.manifest.stats.intents_unreadable, 1);
        let Outcome::Unresolved { ticket_digest, intent: Some(identity) } = accept(&mut bb, &raw, NOW + 10).unwrap()
        else {
            panic!("expected unresolved custody for {change}")
        };
        assert_eq!(ticket_digest, Ticket::decode(&raw).unwrap().digest().unwrap());
        assert_eq!(identity.digest, ticket_digest);
    }
}

#[test]
fn quarantine_fences_ordinary_mutations_and_drop() {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    bb.enable_projections();
    let projections = bb.projections.as_mut().unwrap();
    projections.dropped = 7;
    projections.checkpoint_failures = 2;
    bb.clear_v2_fault = Some(Step::Intent);
    assert!(accept(&mut bb, &raw, NOW).is_err());
    let before = snapshot(&bb);
    assert_mutations_fenced(&mut bb, &fixture.db);
    assert_eq!(bb.projection_counts(), (0, 0));
    assert_eq!(bb.projections.as_ref().unwrap().dropped, 7);
    assert_eq!(bb.projections.as_ref().unwrap().checkpoint_failures, 2);
    assert_eq!(snapshot(&bb), before);
    let dir = bb.dir.clone();
    drop(bb);
    assert_eq!(directory_bytes(&dir, None), before);
}

fn assert_mutations_fenced(bb: &mut Blackbox, db: &Connection) {
    let spool = spool(db);
    let events = [ev(Source::Journal, Route::RetainOnly, NOW, 1)];
    for result in [
        bb.append(&events, NOW),
        bb.tick(NOW),
        bb.flush(NOW),
        bb.flush_ordinary(NOW),
        bb.report(&spool, NOW),
        bb.seal_if_due(NOW),
        bb.seal(0, NOW),
        bb.create_segment(NOW),
        bb.cut("clear", String::new(), 1, String::new(), 1, 1, NOW).map(|_| ()),
        bb.finish_intent(),
        bb.accept_clear(db, &spool, &DEV, NOW),
        bb.accept_local_clear(NOW),
        bb.refuse_local_clear(),
        bb.reconcile(),
        bb.save_manifest(),
        bb.accept_inbox(db, &spool, NOW),
        bb.step_pull(db, &spool, NOW),
    ] {
        assert_eq!(result.unwrap_err().code(), "blackbox_clear_custody");
    }
    bb.sample_proof_clock(NOW);
    bb.observe_proof_losses();
    bb.report_proof(&spool, NOW, true);
}

#[test]
fn final_guards_recheck_hold_pull_and_database_after_hash() {
    for code in [Refusal::OperatorHold, Refusal::PullActive, Refusal::ProofUnready] {
        let (fixture, mut bb) = Case::new();
        let raw = fixture.sign(fixture.body(&bb, 1, NOW));
        let root = fixture.temp.path().to_owned();
        let ring = bb.dir.clone();
        let mut expected = snapshot(&bb);
        COMMIT_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || match code {
                Refusal::OperatorHold => write_private_file_atomic(&ring.join(HOLD), b"hold").unwrap(),
                Refusal::PullActive => write_private_file_atomic(&ring.join(INBOX_PULL_FILE), b"pending").unwrap(),
                Refusal::ProofUnready => crate::state::bump(&state_db(&root), "box_rows_withdrawn", 1).unwrap(),
                _ => unreachable!(),
            }));
        });
        if code == Refusal::OperatorHold {
            expected.insert(HOLD.into(), b"hold".to_vec());
        } else if code == Refusal::PullActive {
            expected.insert(INBOX_PULL_FILE.into(), b"pending".to_vec());
        }
        let Outcome::Refused(result) = accept(&mut bb, &raw, NOW).unwrap() else { panic!("expected {code:?}") };
        assert_eq!(result.refusal, Some(code));
        assert_eq!(result.removed, 0);
        assert_eq!(snapshot(&bb), expected);
    }
}

#[test]
fn descriptor_checks_reject_same_size_rewrite_and_special_entries() {
    use std::os::unix::fs::symlink;

    for change in ["rewrite", "late rewrite", "symlink", "fifo", "directory"] {
        let (fixture, mut bb) = Case::new();
        let raw = fixture.sign(fixture.body(&bb, 1, NOW));
        let name = segment_file_name(1);
        let path = bb.dir.join(&name);
        let original = fs::read(&path).unwrap();
        let mut rewritten = original.clone();
        let first = rewritten.first_mut().unwrap();
        *first ^= 1;
        let mut expected = directory_bytes(&bb.dir, Some(&name));
        match change {
            "rewrite" | "late rewrite" => {
                let target = path.clone();
                let bytes = rewritten.clone();
                let hook = if change == "rewrite" { &HASH_HOOK } else { &COMMIT_HOOK };
                hook.with(|hook| *hook.borrow_mut() = Some(Box::new(move || fs::write(target, bytes).unwrap())));
            }
            "symlink" | "fifo" | "directory" => {
                let retained = bb.dir.join("retained");
                fs::rename(&path, &retained).unwrap();
                expected.insert("retained".into(), original.clone());
                match change {
                    "symlink" => symlink("retained", &path).unwrap(),
                    "fifo" => nix::unistd::mkfifo(&path, Mode::S_IRUSR | Mode::S_IWUSR).unwrap(),
                    "directory" => fs::create_dir(&path).unwrap(),
                    _ => unreachable!(),
                }
            }
            _ => unreachable!(),
        }
        let before_type = fs::symlink_metadata(&path).unwrap().file_type();
        let Outcome::Refused(result) = accept(&mut bb, &raw, NOW).unwrap() else {
            panic!("expected unsafe seal refusal for {change}");
        };
        assert_eq!(result.refusal, Some(Refusal::SealUnreadable));
        assert_eq!(fs::symlink_metadata(&path).unwrap().file_type(), before_type);
        if matches!(change, "rewrite" | "late rewrite") {
            assert_eq!(fs::read(path).unwrap(), rewritten);
            assert_eq!(rewritten.len(), original.len());
        }
        assert_eq!(directory_bytes(&bb.dir, Some(&name)), expected);
    }
}

#[test]
fn atomic_write_faults_never_cut_ahead_of_the_intent_sync() {
    for name in [INTENT, MANIFEST_FILE, proof::FILE] {
        for point in [SyncPoint::File, SyncPoint::Directory] {
            let (fixture, mut bb) = Case::new();
            let raw = fixture.sign(fixture.body(&bb, 1, NOW));
            let first = bb.dir.join(segment_file_name(1));
            let second = bb.dir.join(segment_file_name(2));
            let later = fs::read(&second).unwrap();
            let before = snapshot(&bb);
            SYNC_FAULT.set(Some((name, point)));
            assert_eq!(accept(&mut bb, &raw, NOW).unwrap_err().code(), "test_clear_v2_sync");
            if name == INTENT && point == SyncPoint::File {
                assert_eq!(snapshot(&bb), before);
                drop(bb);
                SYNC_FAULT.set(None);
                let reopened = fixture.open(NOW + 1);
                assert!(first.exists());
                assert!(reopened.manifest.clear_v2.is_empty());
                continue;
            }
            let accepted = read_intent(&bb).accepted.receipt;
            let pre_retry = snapshot(&bb);
            assert!(matches!(accept(&mut bb, &raw, NOW).unwrap(), Outcome::Unresolved { .. }), "{name}/{point:?}");
            assert_eq!(first.exists(), name == INTENT);
            assert_eq!(snapshot(&bb), pre_retry);
            SYNC_FAULT.set(None);
            let receipt = settled(accept(&mut bb, &raw, NOW).unwrap(), Status::AlreadyApplied);
            assert_eq!(receipt, Receipt { status: Status::AlreadyApplied, ..accepted });
            assert!(!first.exists());
            assert!(!bb.dir.join(INTENT).exists());
            let durable = load_manifest(&bb.dir).unwrap().unwrap();
            assert_eq!(durable.clear_v2.charges, [NOW]);
            assert_eq!(durable.clear_v2.settlements.len(), 1);
            assert_eq!(bb.check_clear_v2_custody().unwrap_err().code(), "blackbox_clear_custody");
            assert_eq!(fs::read(second).unwrap(), later);
        }
    }
}

#[test]
fn reopened_manifest_receipt_waits_for_durable_proof() {
    for lose_intent in [false, true] {
        check_pending_proof_after_reopen(lose_intent);
    }
}

fn check_pending_proof_after_reopen(lose_intent: bool) {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    SYNC_FAULT.set(Some((proof::FILE, SyncPoint::File)));
    assert_eq!(accept(&mut bb, &raw, NOW).unwrap_err().code(), "test_clear_v2_sync");
    let intent = read_intent(&bb).accepted;
    let accepted = intent.receipt;
    assert_eq!(load_manifest(&bb.dir).unwrap().unwrap().clear_v2.pending_proof(), Some((&accepted, &intent.proof)));
    if lose_intent {
        fs::remove_file(bb.dir.join(INTENT)).unwrap();
        sync_dir(&bb.dir).unwrap();
    }
    drop(bb);
    let mut bb = fixture.open(NOW + 20);
    let before = snapshot(&bb);
    assert!(matches!(
        accept(&mut bb, &raw, NOW + 20).unwrap(),
        Outcome::Unresolved { ticket_digest, intent: Some(identity) }
            if ticket_digest == accepted.ticket_digest && identity == IntentIdentity::from_receipt(&accepted)
    ));
    assert_eq!(snapshot(&bb), before);
    assert!(bb.check_clear_v2_custody().is_err());
    SYNC_FAULT.set(None);
    let repeated = settled(accept(&mut bb, &raw, NOW + 20).unwrap(), Status::AlreadyApplied);
    assert_eq!(repeated, Receipt { status: Status::AlreadyApplied, ..accepted.clone() });
    assert!(!bb.dir.join(INTENT).exists());
    let manifest = load_manifest(&bb.dir).unwrap().unwrap();
    assert!(matches!(
        manifest.clear_v2.settlements.back(),
        Some(Settlement::Recorded(RecordedSettlement::Complete { receipt, link }))
            if receipt == &accepted && link == &intent.proof.link && link.is_some()
    ));
    assert!(
        proof_cut::prepare(
            &fs::read(bb.dir.join(proof::FILE)).unwrap(),
            manifest.clear_v2.settlements.back().unwrap().receipt(),
            None,
        )
        .unwrap()
        .bytes
        .is_none()
    );
    assert!(bb.check_clear_v2_custody().is_err());
    drop(bb);
    let mut reopened = fixture.open(NOW + 21);
    assert_eq!(settled(accept(&mut reopened, &raw, NOW + 21).unwrap(), Status::AlreadyApplied), repeated);
}

#[test]
fn missing_intent_with_incompatible_proof_stays_in_custody() {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    bb.clear_v2_fault = Some(Step::Manifest);
    assert_eq!(accept(&mut bb, &raw, NOW).unwrap_err().code(), "test_clear_v2_fault");
    fs::remove_file(bb.dir.join(INTENT)).unwrap();
    let path = bb.dir.join(proof::FILE);
    let mut proof_bytes = fs::read(&path).unwrap();
    proof_bytes.push(b' ');
    write_private_file_atomic(&path, &proof_bytes).unwrap();
    let before = snapshot(&bb);
    drop(bb);

    let mut bb = fixture.open(NOW + 20);
    assert!(bb.check_clear_v2_custody().is_err());
    assert!(matches!(accept(&mut bb, &raw, NOW + 20).unwrap(), Outcome::Unresolved { .. }));
    assert_eq!(snapshot(&bb), before);
    assert!(load_manifest(&bb.dir).unwrap().unwrap().clear_v2.pending_proof().is_some());
}

#[test]
fn unreadable_pending_manifest_survives_open_turn_and_drop() {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    bb.clear_v2_fault = Some(Step::Manifest);
    assert_eq!(accept(&mut bb, &raw, NOW).unwrap_err().code(), "test_clear_v2_fault");
    fs::remove_file(bb.dir.join(INTENT)).unwrap();
    let dir = bb.dir.clone();
    let before = snapshot(&bb);
    drop(bb);

    READ_FAULT.set(Some(MANIFEST_FILE));
    let mut blocked = fixture.open(NOW + 20);
    assert_eq!(READ_FAULT.get(), None);
    assert!(blocked.proof.is_none());
    assert!(blocked.summary().epoch.is_empty());
    assert!(matches!(accept(&mut blocked, &raw, NOW + 20).unwrap(), Outcome::Unresolved { intent: None, .. }));
    assert_mutations_fenced(&mut blocked, &fixture.db);
    assert_eq!(snapshot(&blocked), before);
    drop(blocked);
    assert_eq!(directory_bytes(&dir, None), before);

    let mut reopened = fixture.open(NOW + 21);
    assert_eq!(settled(accept(&mut reopened, &raw, NOW + 21).unwrap(), Status::AlreadyApplied).segment, 1);
    let after = snapshot(&reopened);
    assert_eq!(after[&segment_file_name(2)], before[&segment_file_name(2)]);
    assert!(decode_manifest(&after[MANIFEST_FILE]).unwrap().clear_v2.pending_proof().is_none());
}

#[test]
fn historical_blocked_manifest_stays_in_custody() {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    let digest = Ticket::decode(&raw).unwrap().digest().unwrap();
    let dir = bb.dir.clone();
    let mut manifest = serde_json::to_value(&bb.manifest).unwrap();
    manifest["clear_v2"] = serde_json::json!({
        "settlements": [], "mark": 0, "charges": [], "blocked": {"intent_digest": digest}
    });
    let bytes = encode(&manifest).unwrap();
    assert!(decode_manifest(&bytes).is_err());
    write_private_file_atomic(&dir.join(MANIFEST_FILE), &bytes).unwrap();
    write_private_file_atomic(&dir.join(".fixture.tmp-pending"), b"temporary").unwrap();
    bb.clear_v2_publication_uncertain = true;
    let before = snapshot(&bb);
    drop(bb);

    for now in [NOW + 20, NOW + 21] {
        let mut held = fixture.open(now);
        assert!(held.proof.is_none());
        assert_mutations_fenced(&mut held, &fixture.db);
        assert!(matches!(accept(&mut held, &raw, now).unwrap(),
            Outcome::Unresolved { ticket_digest, intent: None } if ticket_digest == digest
        ));
        drop(held);
        assert_eq!(directory_bytes(&dir, None), before);
    }
}

fn has_spooled_clear(db: &Connection, digest: &str) -> bool {
    proof_records(db).iter().map(proof_json).any(|note| {
        note["links"].as_array().is_some_and(|links| links.iter().any(|link| link["payload"] == digest))
    })
}

#[test]
fn an_admitted_position_cannot_stand_in_for_the_clear_link() {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    let applied = settled(accept(&mut bb, &raw, NOW).unwrap(), Status::Applied);
    let dir = bb.dir.clone();
    let mut manifest: serde_json::Value = serde_json::from_slice(&fs::read(dir.join(MANIFEST_FILE)).unwrap()).unwrap();
    let location = &mut manifest["clear_v2"]["settlements"][0]["link"];
    let generation = location["generation"].as_str().unwrap();
    let admitted = crate::state::sequence(&fixture.db, &format!("blackbox_proof_receipt:{generation}")).unwrap();
    assert!(admitted > 0 && admitted < location["note"].as_u64().unwrap());
    assert!(!has_spooled_clear(&fixture.db, &applied.ticket_digest));
    location["note"] = admitted.into();
    let tampered = encode(&manifest).unwrap();
    assert!(decode_manifest(&tampered).unwrap().clear_v2.valid());
    write_private_file_atomic(&dir.join(MANIFEST_FILE), &tampered).unwrap();
    fs::remove_file(dir.join(proof::FILE)).unwrap();
    bb.clear_v2_publication_uncertain = true;
    let before = snapshot(&bb);
    drop(bb);

    let mut reopened = fixture.open(NOW + 20);
    assert!(reopened.proof.is_none());
    assert_mutations_fenced(&mut reopened, &fixture.db);
    assert!(matches!(accept(&mut reopened, &raw, NOW + 20).unwrap(),
        Outcome::Unresolved { ticket_digest, .. } if ticket_digest == applied.ticket_digest));
    drop(reopened);
    assert_eq!(directory_bytes(&dir, None), before);
}

#[test]
fn missing_complete_proof_requires_prior_admission_before_startup() {
    for admit_link in [false, true] {
        let (fixture, mut bb) = Case::new();
        let raw = fixture.sign(fixture.body(&bb, 1, NOW));
        let applied = settled(accept(&mut bb, &raw, NOW).unwrap(), Status::Applied);
        if admit_link {
            proof_turn(&mut bb, &spool(&fixture.db), NOW + 1);
        }
        assert_eq!(has_spooled_clear(&fixture.db, &applied.ticket_digest), admit_link);
        let side: serde_json::Value = serde_json::from_slice(&fs::read(bb.dir.join(proof::FILE)).unwrap()).unwrap();
        let old_cursor = format!("blackbox_proof_receipt:{}", side["generation"].as_str().unwrap());
        assert!(crate::state::sequence(&fixture.db, &old_cursor).unwrap() > 0);
        fs::remove_file(bb.dir.join(proof::FILE)).unwrap();
        bb.clear_v2_publication_uncertain = true;
        let dir = bb.dir.clone();
        let before = snapshot(&bb);
        assert!(!before.contains_key(INTENT));
        drop(bb);

        let mut reopened = fixture.open(NOW + 20);
        if admit_link {
            let expected = Receipt { status: Status::AlreadyApplied, ..applied };
            assert_eq!(settled(accept(&mut reopened, &raw, NOW + 20).unwrap(), Status::AlreadyApplied), expected);
            proof_turn(&mut reopened, &spool(&fixture.db), NOW + 600_000);
            assert_eq!(crate::state::sequence(&fixture.db, &old_cursor).unwrap(), 0);
            assert!(reopened.check_clear_v2_custody().is_ok());
            assert_eq!(settled(accept(&mut reopened, &raw, NOW + 600_000).unwrap(), Status::AlreadyApplied), expected);
            drop(reopened);

            let mut fresh = fixture.open(NOW + 600_001);
            assert!(fresh.proof.is_some());
            assert!(fresh.check_clear_v2_custody().is_ok());
            assert_eq!(settled(accept(&mut fresh, &raw, NOW + 600_001).unwrap(), Status::AlreadyApplied), expected);

            fixture.db.execute(
                "UPDATE blackbox_clear_admission SET link_digest=?1 WHERE intent_digest=?2",
                ("ff".repeat(32), &expected.ticket_digest),
            ).unwrap();
            assert!(matches!(accept(&mut fresh, &raw, NOW + 600_002).unwrap(),
                Outcome::Unresolved { ticket_digest, .. } if ticket_digest == expected.ticket_digest));
        } else {
            assert!(reopened.proof.is_none());
            assert_mutations_fenced(&mut reopened, &fixture.db);
            assert!(matches!(accept(&mut reopened, &raw, NOW + 20).unwrap(),
                Outcome::Unresolved { ticket_digest, .. } if ticket_digest == applied.ticket_digest));
            drop(reopened);
            assert_eq!(directory_bytes(&dir, None), before);
        }
    }
}

#[test]
fn startup_does_not_replace_an_unadmitted_link_after_reconciliation() {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    let applied = settled(accept(&mut bb, &raw, NOW).unwrap(), Status::Applied);
    let side = fs::read(bb.dir.join(proof::FILE)).unwrap();
    fs::remove_file(bb.dir.join(segment_file_name(2))).unwrap();
    write_private_file_atomic(&bb.dir.join(".fixture.tmp-pending"), b"temporary").unwrap();
    bb.clear_v2_publication_uncertain = true;
    let before = snapshot(&bb);
    let dir = bb.dir.clone();
    drop(bb);

    // Fail the spool transaction after it has inserted both the link and
    // admission evidence. Neither may be visible after rollback.
    let mark = report_mark(&fixture.db).unwrap();
    fixture.db.execute_batch(
        "CREATE TRIGGER reject_proof_report_mark BEFORE INSERT ON blackbox_report_mark
         BEGIN SELECT RAISE(ABORT, 'fixture'); END",
    ).unwrap();
    let mut held = fixture.open(NOW + 20);
    assert_eq!(held.manifest.stats.lost_segments, 0);
    assert!(held.proof.is_none());
    assert!(!has_spooled_clear(&fixture.db, &applied.ticket_digest));
    let admission_table: bool = fixture.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='blackbox_clear_admission')",
        [],
        |row| row.get(0),
    ).unwrap();
    assert!(!admission_table);
    assert_eq!(report_mark(&fixture.db).unwrap(), mark);
    assert_mutations_fenced(&mut held, &fixture.db);
    assert!(matches!(accept(&mut held, &raw, NOW + 20).unwrap(), Outcome::Unresolved { .. }));
    assert_eq!(fs::read(held.dir.join(proof::FILE)).unwrap(), side);
    drop(held);
    assert_eq!(directory_bytes(&dir, None), before);

    fixture.db.execute_batch("DROP TRIGGER reject_proof_report_mark").unwrap();
    let mut reopened = fixture.open(NOW + 21);
    assert_eq!(reopened.manifest.stats.lost_segments, 1);
    assert!(reopened.proof.is_some());
    assert!(reopened.check_clear_v2_custody().is_ok());
    assert!(has_spooled_clear(&fixture.db, &applied.ticket_digest));
    assert!(report_mark(&fixture.db).unwrap() > mark);
    let expected = Receipt { status: Status::AlreadyApplied, ..applied };
    assert_eq!(settled(accept(&mut reopened, &raw, NOW + 21).unwrap(), Status::AlreadyApplied), expected);
    drop(reopened);

    let mut fresh = fixture.open(NOW + 22);
    assert!(fresh.check_clear_v2_custody().is_ok());
    assert_eq!(settled(accept(&mut fresh, &raw, NOW + 22).unwrap(), Status::AlreadyApplied), expected);
}

#[test]
fn reconciliation_spools_older_reports_before_the_clear_proof() {
    for interrupt_after_proof in [false, true] {
        let (fixture, mut bb) = Case::new();
        for index in 2..4 {
            let at = OLDEST + index as i64;
            bb.append(&[ev(Source::Journal, Route::RetainOnly, at, index as i64)], at).unwrap();
            bb.flush(at).unwrap();
            bb.seal(index, at).unwrap();
        }
        bb.manifest.stats.full_since_ms = Some(NOW - 1);
        bb.manifest.stats.full_cause = Some("segments".into());
        bb.save_manifest().unwrap();
        let reports = bb.manifest.unreported.clone();
        assert_eq!(reports.len(), 2);
        assert!(reports.iter().all(|report| report.kind == SEAL_KIND));
        assert!(reports[0].rseq < reports[1].rseq);
        let reject_report = |rseq| {
            fixture.db.execute_batch(&format!(
                "CREATE TRIGGER reject_seal_mark BEFORE INSERT ON blackbox_report_mark
                 WHEN NEW.rseq={rseq} BEGIN SELECT RAISE(ABORT, 'fixture'); END",
            )).unwrap();
        };
        let allow_reports = || fixture.db.execute_batch("DROP TRIGGER reject_seal_mark").unwrap();
        let spool = spool(&fixture.db);
        reject_report(reports[0].rseq);
        assert!(bb.report_critical(&spool, NOW - 1).is_err());
        assert_eq!(bb.manifest.unreported, reports);
        bb.report_proof(&spool, NOW - 1, false);
        allow_reports();

        let raw = fixture.sign(fixture.body(&bb, 1, NOW));
        let applied = settled(accept(&mut bb, &raw, NOW).unwrap(), Status::Applied);
        assert_eq!(load_manifest(&bb.dir).unwrap().unwrap().unreported, reports);
        fs::remove_file(bb.dir.join(segment_file_name(2))).unwrap();
        bb.clear_v2_publication_uncertain = true;
        let dir = bb.dir.clone();
        let before = snapshot(&bb);
        drop(bb);

        let report_position = |rows: &[(String, Map)], report: &Report| {
            rows.iter().position(|(_, data)| {
                data["report_seq"].as_u64() == Some(report.rseq) && data["kind"].as_str() == Some(SEAL_KIND)
            })
        };
        reject_report(reports[1].rseq);
        let held = fixture.open(NOW + 20);
        assert!(held.check_clear_v2_custody().is_err());
        assert_eq!(held.manifest.unreported, reports);
        assert!(!has_spooled_clear(&fixture.db, &applied.ticket_digest));
        let rows = spooled(&fixture.db);
        assert!(report_position(&rows, &reports[0]).is_some());
        assert!(report_position(&rows, &reports[1]).is_none());
        for (index, report) in reports.iter().enumerate() {
            let epoch = &held.manifest.epoch;
            let event = report.event(epoch, report.rseq, NOW).unwrap();
            assert_eq!(report_admitted(&fixture.db, epoch, report.rseq, &event).unwrap(), index == 0);
        }
        assert_eq!(report_mark(&fixture.db).unwrap(), reports[0].rseq);
        drop(held);
        assert_eq!(directory_bytes(&dir, None), before);
        allow_reports();

        PAUSE_AFTER_RECOVERY_ADMISSION.set(interrupt_after_proof);
        let recovered = fixture.open(NOW + 21);
        let rows = spooled(&fixture.db);
        let first = report_position(&rows, &reports[0]).unwrap();
        let second = report_position(&rows, &reports[1]).unwrap();
        let clear = rows.iter().position(|(_, data)| {
            data.contains_key("proof") && proof_json(data)["links"].as_array().is_some_and(|links| {
                links.iter().any(|link| link["payload"] == applied.ticket_digest)
            })
        }).unwrap();
        assert!(first < second && second < clear);
        assert!(report_mark(&fixture.db).unwrap() > reports[1].rseq);
        assert_eq!(recovered.check_clear_v2_custody().is_err(), interrupt_after_proof);
        drop(recovered);
        if interrupt_after_proof {
            assert_eq!(directory_bytes(&dir, None), before);
        }

        let mut fresh = fixture.open(NOW + 22);
        assert!(fresh.check_clear_v2_custody().is_ok());
        let rows = spooled(&fixture.db);
        for report in &reports {
            assert!(report_position(&rows, report).is_some());
            assert_eq!(fresh.manifest.unreported.contains(report), interrupt_after_proof);
        }
        assert_eq!(fresh.manifest.stats.lost_segments, 1);
        settled(accept(&mut fresh, &raw, NOW + 22).unwrap(), Status::AlreadyApplied);
        if interrupt_after_proof {
            // The restart kept the seals queued, so the live drain must also
            // recognize their recovery admissions.
            reject_report(reports[0].rseq);
            assert!(fresh.report_critical(&spool, NOW + 23).unwrap());
            assert!(fresh.manifest.unreported.is_empty());
            allow_reports();
        }
    }
}

#[test]
fn recovery_report_admissions_survive_spool_pressure_and_acknowledgment() {
    for acknowledge_seals in [false, true] {
        let (fixture, mut bb) = Case::new();
        let limited = || SpoolSink::new(
            &fixture.db,
            DEV,
            1,
            spud_proto::digest::sha256_hex(b"p"),
            crate::spool::Limits { records: 4, ..Default::default() },
        );
        let recovery_sink = limited().unwrap();
        let acknowledge = || {
            while let Some(offered) = recovery_sink.offer(Default::default()).unwrap() {
                recovery_sink.acknowledge(&spud_wire::msg::CommitAck {
                    stream: offered.stream.clone(),
                    epoch: offered.epoch,
                    committed_through: offered.last_seq(),
                    accepted: offered.count,
                    duplicates: 0,
                }).unwrap();
            }
        };
        acknowledge();
        assert!(spooled(&fixture.db).is_empty());

        for index in 2..4 {
            let at = OLDEST + index as i64;
            bb.append(&[ev(Source::Journal, Route::RetainOnly, at, index as i64)], at).unwrap();
            bb.flush(at).unwrap();
            bb.seal(index, at).unwrap();
        }
        bb.manifest.stats.full_since_ms = Some(NOW - 1);
        bb.manifest.stats.full_cause = Some("segments".into());
        // Settle the earlier proof notes with the normal capacity so the
        // four-record recovery spool only needs room for the clear link.
        let queued = std::mem::take(&mut bb.manifest.unreported);
        let normal_sink = spool(&fixture.db);
        bb.report_proof(&normal_sink, NOW - 1, true);
        bb.report_proof(&normal_sink, NOW - 1, true);
        bb.manifest.unreported = queued;
        acknowledge();
        assert!(spooled(&fixture.db).is_empty());
        bb.save_manifest().unwrap();
        let reports = bb.manifest.unreported.clone();
        assert_eq!(reports.len(), 2);
        assert!(reports.iter().all(|report| report.kind == SEAL_KIND && report.rseq > 0));
        let raw = fixture.sign(fixture.body(&bb, 1, NOW));
        let applied = settled(accept(&mut bb, &raw, NOW).unwrap(), Status::Applied);
        let side: serde_json::Value = serde_json::from_slice(&fs::read(bb.dir.join(proof::FILE)).unwrap()).unwrap();
        assert_eq!(side["pending"].as_array().unwrap().len(), 1);
        fs::remove_file(bb.dir.join(segment_file_name(2))).unwrap();
        bb.clear_v2_publication_uncertain = true;
        let epoch = bb.manifest.epoch.clone();
        let dir = bb.dir.clone();
        let before = snapshot(&bb);
        drop(bb);

        let held = fixture.open_with_recovery_spool(NOW + 20, &limited);
        assert!(held.check_clear_v2_custody().is_err());
        assert_eq!(held.manifest.unreported, reports);
        assert!(!has_spooled_clear(&fixture.db, &applied.ticket_digest));
        let original_seals = spooled(&fixture.db);
        assert_eq!(original_seals.len(), 2);
        for (report, (_, data)) in reports.iter().zip(&original_seals) {
            assert_eq!(data["report_seq"].as_u64(), Some(report.rseq));
            assert_eq!(data["kind"].as_str(), Some(SEAL_KIND));
            let event = report.event(&epoch, report.rseq, NOW).unwrap();
            assert!(report_admitted(&fixture.db, &epoch, report.rseq, &event).unwrap());
        }
        let last_seal_seq = crate::state::sequence(&fixture.db, "uplink").unwrap();
        drop(held);
        assert_eq!(directory_bytes(&dir, None), before);

        if acknowledge_seals {
            acknowledge();
            assert!(spooled(&fixture.db).is_empty());
        }
        // Even an in-place spool duplicate would still run the checkpoint.
        fixture.db.execute_batch(&format!(
            "CREATE TRIGGER reject_second_seal_offer BEFORE INSERT ON blackbox_report_mark
             WHEN NEW.rseq IN ({},{}) BEGIN SELECT RAISE(ABORT, 'fixture'); END",
            reports[0].rseq, reports[1].rseq,
        )).unwrap();
        let mut reopened = fixture.open_with_recovery_spool(NOW + 21, &limited);
        if acknowledge_seals {
            assert!(reopened.check_clear_v2_custody().is_ok());
            assert_eq!(reopened.manifest.unreported.len(), 1);
            assert_eq!(reopened.manifest.unreported[0].kind, LOSS_KIND);
            assert_eq!(load_manifest(&dir).unwrap().unwrap().unreported, reopened.manifest.unreported);
            assert_eq!(reopened.manifest.stats.lost_segments, 1);
            assert!(has_spooled_clear(&fixture.db, &applied.ticket_digest));
            assert!(spooled(&fixture.db).iter().all(|(_, data)| data["kind"].as_str() != Some(SEAL_KIND)));
            let admissions: i64 = fixture.db.query_row(
                "SELECT count(*) FROM blackbox_report_admission", [], |row| row.get(0),
            ).unwrap();
            assert_eq!(admissions, 0);
            settled(accept(&mut reopened, &raw, NOW + 21).unwrap(), Status::AlreadyApplied);
        } else {
            assert!(reopened.check_clear_v2_custody().is_err());
            assert_eq!(reopened.manifest.unreported, reports);
            assert!(!has_spooled_clear(&fixture.db, &applied.ticket_digest));
            assert_eq!(spooled(&fixture.db), original_seals);
            assert_eq!(crate::state::sequence(&fixture.db, "uplink").unwrap(), last_seal_seq);
            drop(reopened);
            assert_eq!(directory_bytes(&dir, None), before);
        }
    }
}

#[test]
fn replay_checks_signed_receipt_fields_even_with_the_original_link() {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    let applied = settled(accept(&mut bb, &raw, NOW).unwrap(), Status::Applied);
    let mut durable = load_manifest(&bb.dir).unwrap().unwrap();
    let Some(Settlement::Recorded(RecordedSettlement::Complete { receipt, .. })) =
        durable.clear_v2.settlements.back_mut()
    else {
        panic!("expected complete settlement");
    };
    receipt.file_sha256 = "f".repeat(64);
    assert_ne!(receipt.file_sha256, applied.file_sha256);
    assert_eq!(receipt.ticket_digest, applied.ticket_digest);
    assert!(durable.clear_v2.valid());
    write_private_file_atomic(&bb.dir.join(MANIFEST_FILE), &encode_manifest(&durable).unwrap()).unwrap();
    let before = snapshot(&bb);
    assert!(matches!(accept(&mut bb, &raw, NOW).unwrap(),
        Outcome::Unresolved { ticket_digest, .. } if ticket_digest == applied.ticket_digest));
    assert_mutations_fenced(&mut bb, &fixture.db);
    assert_eq!(snapshot(&bb), before);
}

#[test]
fn complete_startup_sync_can_retry_on_the_same_fenced_instance() {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    let applied = settled(accept(&mut bb, &raw, NOW).unwrap(), Status::Applied);
    assert!(!bb.dir.join(INTENT).exists());
    assert!(!bb.dir.join(segment_file_name(1)).exists());
    bb.clear_v2_publication_uncertain = true;
    let before = snapshot(&bb);
    drop(bb);

    SYNC_FAULT.set(Some((MANIFEST_FILE, SyncPoint::Directory)));
    let mut reopened = fixture.open(NOW + 20);
    assert!(reopened.clear_v2_publication_uncertain);
    assert!(reopened.custody().unwrap().intent_may_be_absent);
    assert!(reopened.proof.is_none());
    assert_mutations_fenced(&mut reopened, &fixture.db);
    assert_eq!(snapshot(&reopened), before);
    SYNC_FAULT.set(None);

    assert_eq!(settled(accept(&mut reopened, &raw, NOW + 21).unwrap(), Status::AlreadyApplied),
        Receipt { status: Status::AlreadyApplied, ..applied });
    assert!(!reopened.clear_v2_publication_uncertain);
    assert_mutations_fenced(&mut reopened, &fixture.db);
    assert_eq!(snapshot(&reopened), before);
}

#[test]
fn requalified_forward_wall_step_ages_quota_but_backward_step_does_not() {
    for forward in [false, true] {
        let (fixture, mut bb) = Case::new();
        let raw = fixture.sign(fixture.body(&bb, 1, NOW));
        settled(accept(&mut bb, &raw, NOW).unwrap(), Status::Applied);
        bb.proof.as_mut().unwrap().fixture_clock(if forward {
            |boot| Some((1, NOW + DAY_MS, boot))
        } else {
            |boot| Some((1, NOW - 10_000, boot))
        });
        assert!(bb.proof.as_ref().unwrap().clear_v2_time(NOW + 10).is_none());
        bb.sample_proof_clock(NOW + 10);
        let qualified = bb.proof.as_ref().unwrap().clear_v2_time(NOW + 11).unwrap();
        assert_eq!(qualified, if forward { NOW + DAY_MS } else { NOW - 10_000 });
        assert_eq!(bb.manifest.clear_v2.rate_available(qualified, 1), forward);
        assert_eq!(bb.manifest.clear_v2.charges, [NOW]);
    }
}

#[test]
fn ordinary_open_matches_legacy_manifest_disposition() {
    // Canonical v1 image from the fields written by 1f3945f6, without any v2 field.
    // A prior stop left an open marker. There are no segments and no proof side.
    const EPOCH: &str = "0102030405060708";
    const LEGACY: &str = concat!(
        r#"{"chain":{"head":"","prev":"","seq":0},"epoch":"0102030405060708","last_clear_digest":null,"#,
        r#""last_clear_result":null,"last_clear_ticket":0,"last_cut_id":null,"next_report_seq":9,"next_segment_id":1,"#,
        r#""reported_state":null,"schema":"spudguard.blackbox.manifest.v1","segments":[],"stats":{"altered_segments":0,"#,
        r#""cleared_segments":0,"clears_refused":0,"dropped_full":7,"dropped_paused":0,"full_cause":null,"#,
        r#""full_since_ms":null,"intents_unreadable":0,"last_clear_refusal":null,"last_removal":null,"#,
        r#""last_removal_ms":null,"local_cleared_segments":0,"lost_segments":0,"manifest_rebuilt":0,"#,
        r#""orphans_adopted":0,"overwritten_segments":0,"pause_reason":null,"reports_dropped":0,"torn_tails":0,"#,
        r#""unclean_starts":3,"unflushed_lost":0,"vanished_segments":0},"unreported":[]}"#,
    );
    for journal in [
        None,
        Some(r#"{"charges":[],"mark":0,"settlements":[]}"#),
        Some(r#"{"charges":"invalid","mark":0,"settlements":[]}"#),
        Some(r#"{"blocked":{"authenticated":false},"charges":[],"mark":0,"settlements":[]}"#),
    ] {
        let state = crate::state::testutil::tmpdir();
        let db = state_db(state.path());
        let dir = state.path().join(BLACKBOX_DIR);
        ensure_private_dir(&dir).unwrap();
        let input = journal.map_or_else(|| LEGACY.to_owned(), |field| {
            format!(r#"{},"clear_v2":{field}}}"#, LEGACY.strip_suffix('}').unwrap())
        });
        write_private_file_atomic(&dir.join(MANIFEST_FILE), input.as_bytes()).unwrap();
        write_private_file_atomic(&dir.join(OPEN_MARKER_FILE), b"earlier\n").unwrap();
        write_private_file_atomic(&dir.join(".fixture.tmp-pending"), b"temporary").unwrap();
        let before = directory_bytes(&dir, Some(".fixture.tmp-pending"));
        let mut started = false;
        let opened = Blackbox::open_configured(
            state.path(),
            BlackboxConfig { proof_reports: true, ..BlackboxConfig::default() },
            &db,
            Some(1),
            |ring| {
                started = true;
                ring.proof.as_mut().unwrap().fixture_clock(|now| Some((1, now, now)));
                ring.start_proof(|| Ok(spool(&db)), NOW);
            },
        );
        assert!(!dir.join(".fixture.tmp-pending").exists());
        if journal.is_some_and(|value| value.contains("blocked")) {
            assert_eq!(opened.err().unwrap().code(), "blackbox_clear_custody_required");
            assert!(!started);
            assert_eq!(directory_bytes(&dir, None), before);
            continue;
        }
        let ring = opened.unwrap();
        // 1f3945f6 blackbox.rs:862-865,895-910 and Manifest::empty:
        // accepted v1 retains its epoch and counters, strict attr rejection
        // rebuilds empty, the preexisting marker adds one unclean start to both.
        let legacy = journal.is_none();
        assert_eq!(ring.manifest.epoch == EPOCH, legacy);
        assert_eq!(ring.manifest.epoch.len(), 16);
        assert_eq!(ring.manifest.stats, BlackboxStats {
            dropped_full: if legacy { 7 } else { 0 },
            unclean_starts: if legacy { 4 } else { 1 },
            manifest_rebuilt: u64::from(!legacy),
            ..BlackboxStats::default()
        });
        assert_eq!(ring.manifest.next_report_seq, if legacy { 9 } else { 1 });
        assert_eq!(ring.manifest.chain, ChainState::default());
        assert!(ring.manifest.segments.is_empty());
        let after = snapshot(&ring);
        assert_eq!(after.keys().map(String::as_str).collect::<Vec<_>>(), [MANIFEST_FILE, OPEN_MARKER_FILE, proof::FILE]);
        assert_eq!(after[OPEN_MARKER_FILE], b"open\n");
        assert_eq!(decode_manifest(&after[MANIFEST_FILE]).unwrap(), ring.manifest);
        // Baseline proof.rs:698-705,741-742,785-795 has no agreeing side,
        // takes a non-root baseline and starts with a restart gap.
        assert!(started);
        let side: serde_json::Value = serde_json::from_slice(&after[proof::FILE]).unwrap();
        assert_eq!(side["epoch"], ring.manifest.epoch);
        assert_eq!(side["seq"], 0);
        assert_eq!(side["proof_run"], 1);
        assert!(!side["root_admitted"].as_bool().unwrap_or(false));
        assert!(ring.proof.as_ref().unwrap().clear_v2_has_gap());
        assert!(proof_records(&db).is_empty());
    }
}

#[test]
fn recovery_rejects_out_of_lease_time_and_mismatched_preimages() {
    for change in ["time", "ticket digest", "manifest image", "proof image"] {
        let (fixture, mut bb) = Case::new();
        let raw = fixture.sign(fixture.body(&bb, 1, NOW));
        bb.clear_v2_fault = Some(Step::Intent);
        assert_eq!(accept(&mut bb, &raw, NOW).unwrap_err().code(), "test_clear_v2_fault");
        let segment = bb.dir.join(segment_file_name(1));
        let preserved = fs::read(&segment).unwrap();
        let mut accepted = read_intent(&bb).accepted;
        match change {
            "time" => accepted.receipt.accepted_ms = Some(NOW + 5),
            "ticket digest" => {
                let r = &mut accepted.receipt;
                r.ticket_digest = "ab".repeat(32);
                r.post_head = Some(chain_link(
                    r.pre_head.as_deref().unwrap(), r.post_seq.unwrap() as u64, "clear",
                    r.segment as u64, &r.ticket_digest,
                ));
            }
            "manifest image" | "proof image" => {
                let path = bb.dir.join(if change == "manifest image" { MANIFEST_FILE } else { proof::FILE });
                let mut bytes = fs::read(&path).unwrap();
                bytes.push(b' ');
                write_private_file_atomic(&path, &bytes).unwrap();
            }
            _ => unreachable!(),
        }
        let framed = Intent::new(accepted).unwrap();
        assert!(framed.valid());
        write_private_file_atomic(&bb.dir.join(INTENT), &encode(&framed).unwrap()).unwrap();
        assert!(matches!(accept(&mut bb, &raw, NOW).unwrap(), Outcome::Unresolved { .. }), "{change}");
        let durable = load_manifest(&bb.dir).unwrap().unwrap();
        assert_eq!(durable.clear_v2.mark, 0, "{change}");
        assert!(durable.clear_v2.blocked.is_some(), "{change}");
        assert_eq!(fs::read(segment).unwrap(), preserved, "{change}");
    }
}

#[test]
fn a_transient_intent_read_error_does_not_persist_a_block() {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    bb.clear_v2_fault = Some(Step::Intent);
    assert_eq!(accept(&mut bb, &raw, NOW).unwrap_err().code(), "test_clear_v2_fault");
    let before = snapshot(&bb);
    bb.clear_v2_fault = None;
    READ_FAULT.set(Some(INTENT));
    assert!(matches!(accept(&mut bb, &raw, NOW).unwrap(), Outcome::Unresolved { .. }));
    assert_eq!(snapshot(&bb), before);
    settled(accept(&mut bb, &raw, NOW).unwrap(), Status::AlreadyApplied);
    let after = load_manifest(&bb.dir).unwrap().unwrap();
    assert!(after.clear_v2.blocked.is_none());
    assert_eq!(after.stats.intents_unreadable, 0);
    assert_eq!(after.stats.cleared_segments, 1);
    assert!(!bb.dir.join(INTENT).exists());
}

#[test]
fn recovered_instance_stays_fenced_and_fresh_open_advances_reports() {
    let (fixture, mut bb) = Case::new();
    let spool = spool(&fixture.db);
    let mark = report_mark(&fixture.db).unwrap();
    let durable = load_manifest(&bb.dir).unwrap().unwrap();
    assert!(mark >= durable.next_report_seq);
    assert!(proof_records(&fixture.db).len() >= 2);
    assert_eq!(bb.manifest.next_report_seq, mark + 1);
    bb.manifest.stats.clears_refused += 1;
    let live = bb.manifest.clone();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    bb.clear_v2_fault = Some(Step::Intent);
    assert_eq!(accept(&mut bb, &raw, NOW).unwrap_err().code(), "test_clear_v2_fault");
    bb.clear_v2_fault = None;
    settled(accept(&mut bb, &raw, NOW).unwrap(), Status::AlreadyApplied);
    assert_eq!(bb.manifest, live);
    assert!(!bb.dir.join(INTENT).exists());
    assert!(!bb.dir.join(segment_file_name(1)).exists());
    let after = snapshot(&bb);
    assert_eq!(bb.report(&spool, NOW + 1).unwrap_err().code(), "blackbox_clear_custody");
    bb.report_proof(&spool, NOW + 1, true);
    assert_eq!(report_mark(&fixture.db).unwrap(), mark);
    assert_eq!(snapshot(&bb), after);
    drop(bb);

    let mut reopened = fixture.open(NOW + 20);
    assert_eq!(reopened.manifest.epoch, live.epoch);
    assert_eq!(reopened.manifest.stats, BlackboxStats {
        cleared_segments: live.stats.cleared_segments + 1,
        last_removal: Some("clear".to_owned()),
        last_removal_ms: Some(NOW),
        full_since_ms: None,
        full_cause: None,
        unclean_starts: live.stats.unclean_starts + 1,
        ..live.stats
    });
    let later = NOW + 600_000;
    proof_turn(&mut reopened, &spool, later);
    let seq: Vec<_> = proof_records(&fixture.db).iter().map(|row| row["report_seq"].as_u64().unwrap()).collect();
    assert!(seq.windows(2).all(|pair| pair[0] < pair[1]), "{seq:?}");
    assert!(seq.last().copied().unwrap() > mark);
    assert!(report_mark(&fixture.db).unwrap() > mark);
}

#[test]
fn rename_swap_after_hash_refuses_without_publication() {
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    let segment = bb.dir.join(segment_file_name(1));
    let original = fs::read(&segment).unwrap();
    let mut expected = snapshot(&bb);
    expected.insert("retained".into(), original.clone());
    let retained = bb.dir.join("retained");
    COMMIT_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            fs::rename(&segment, retained).unwrap();
            write_private_file_atomic(&segment, &original).unwrap();
        }));
    });
    let Outcome::Refused(receipt) = accept(&mut bb, &raw, NOW).unwrap() else {
        panic!("expected unreadable seal");
    };
    assert_eq!(receipt.refusal, Some(Refusal::SealUnreadable));
    assert_eq!(snapshot(&bb), expected);
    assert!(bb.check_clear_v2_custody().is_ok());
}

#[test]
fn only_final_sample_crossing_expiry_refuses() {
    thread_local! { static SAMPLES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    bb.proof.as_mut().unwrap().fixture_clock(|at| {
        let count = SAMPLES.get() + 1;
        SAMPLES.set(count);
        let wall = if count >= 3 { at + 5 } else { at };
        Some((1, wall, wall))
    });
    assert_refused(&mut bb, &raw, Some(Policy::default()), NOW, Refusal::Expired);
    assert_eq!(SAMPLES.get(), 3);
}

#[test]
fn publication_can_finish_after_expiry_with_a_valid_final_sample() {
    thread_local! {
        static SAMPLES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static WALL: std::cell::Cell<i64> = const { std::cell::Cell::new(NOW + 4) };
    }
    let (fixture, mut bb) = Case::new();
    let raw = fixture.sign(fixture.body(&bb, 1, NOW));
    bb.proof.as_mut().unwrap().fixture_clock(|_| {
        SAMPLES.set(SAMPLES.get() + 1);
        let wall = WALL.get();
        Some((1, wall, wall))
    });
    let intent = bb.dir.join(INTENT);
    PUBLISH_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            assert_eq!(SAMPLES.get(), 3);
            assert!(!intent.exists());
            WALL.set(NOW + 5);
        }));
    });
    let receipt = settled(accept(&mut bb, &raw, NOW).unwrap(), Status::Applied);
    assert_eq!(receipt.accepted_ms, Some(NOW + 4));
    assert_eq!(WALL.get(), NOW + 5);
    assert_eq!(SAMPLES.get(), 3);
}

#[test]
fn delivery_latch_fences_incompatible_startup_before_writes() {
    use crate::blackbox::tests::box_sensor_config;
    use crate::supervisor::Supervisor;

    let (case, bb) = Case::new_with_latch(true);
    let dir = bb.dir.clone();
    let before = snapshot(&bb);
    let Err(error) = Blackbox::open(case.temp.path(), case.config.clone(), &case.db) else {
        panic!("ordinary opener contended successfully");
    };
    assert_eq!(error.code(), "blackbox_clear_writer_busy");
    assert_eq!(snapshot(&bb), before);
    drop(bb);

    write_private_file_atomic(&dir.join(".fixture.tmp-pending"), b"temporary").unwrap();
    let before = directory_bytes(&dir, None);
    let Err(error) = Blackbox::open(case.temp.path(), case.config.clone(), &case.db) else {
        panic!("ordinary opener accepted the custody format");
    };
    assert_eq!(error.code(), "blackbox_clear_custody_required");
    assert_eq!(directory_bytes(&dir, None), before);

    let starts = crate::state::counter(&case.db, crate::state::SUPERVISOR_STARTS).unwrap();
    let input = crate::state::testutil::tmpdir();
    let config = |blackbox| {
        let mut config = box_sensor_config(case.temp.path(), &input.path().join("audit.log"), false, true);
        config.policy_digest = spud_proto::digest::sha256_hex(b"p").as_str().to_owned();
        config.blackbox = blackbox;
        config
    };
    let Err(error) = Supervisor::open(config(None), NOW, Default::default()) else {
        panic!("a disabled ring bypassed the latch");
    };
    assert_eq!(error.code(), "blackbox_clear_recovery_config");
    assert_eq!(directory_bytes(&dir, None), before);
    assert_eq!(crate::state::counter(&case.db, crate::state::SUPERVISOR_STARTS).unwrap(), starts);

    write_private_file_atomic(&dir.join(FORMAT_LATCH), b"spudguard.blackbox.custody.v2\n").unwrap();
    let before = directory_bytes(&dir, None);
    let Err(error) = Supervisor::open(config(Some(case.config.clone())), NOW, Default::default()) else {
        panic!("supervisor accepted an unknown custody format");
    };
    assert_eq!(error.code(), "blackbox_clear_format_latch");
    assert_eq!(directory_bytes(&dir, None), before);
    assert_eq!(crate::state::counter(&case.db, crate::state::SUPERVISOR_STARTS).unwrap(), starts);

    write_private_file_atomic(&dir.join(FORMAT_LATCH), FORMAT_VERSION).unwrap();
    let mut supervisor = Supervisor::open(config(Some(case.config.clone())), NOW, Default::default()).unwrap();
    assert!(supervisor.blackbox_mut().unwrap().custody_latched());
    assert!(!dir.join(".fixture.tmp-pending").exists());
}

#[test]
fn delivery_result_survives_complete_stop_pressure_withdrawal_and_ack() {
    let (case, mut bb) = Case::new_with_latch(true);
    let raw = case.sign(case.body(&bb, 1, NOW));
    let remaining = fs::read(bb.dir.join(segment_file_name(2))).unwrap();
    bb.clear_v2_fault = Some(Step::Complete);
    assert_eq!(accept(&mut bb, &raw, NOW).unwrap_err().code(), "test_clear_v2_fault");
    let expected = read_intent(&bb).accepted.receipt;
    let durable = load_manifest(&bb.dir).unwrap().unwrap();
    assert_eq!(durable.clear_v2.last_complete(), Some(&expected));
    assert!(durable.clear_v2_result.is_none());
    drop(bb);

    let limited = SpoolSink::new(
        &case.db, DEV, 1, spud_proto::digest::sha256_hex(b"p"),
        crate::spool::Limits { records: 1, ..Default::default() },
    ).unwrap();
    let mut bb = case.open(NOW + 20);
    assert!(!bb.dir.join(INTENT).exists());
    assert!(!bb.dir.join(segment_file_name(1)).exists());
    assert_eq!(fs::read(bb.dir.join(segment_file_name(2))).unwrap(), remaining);
    assert_eq!(bb.manifest.clear_v2.charges, [NOW]);
    assert_eq!(bb.report_clear_v2_result(&limited, NOW + 21).unwrap_err().code(), "queue_full");
    let outbox = load_manifest(&bb.dir).unwrap().unwrap().clear_v2_result.unwrap();
    assert_eq!(outbox.result, expected);
    assert_eq!(outbox.observed_ms, NOW + 21);
    let event = outbox.event().unwrap();
    assert!(!report_admitted(&case.db, &expected.box_epoch, outbox.report_seq, &event).unwrap());
    drop(bb);

    let mut bb = case.open(NOW + 22);
    let spool = spool(&case.db);
    bb.report_clear_v2_result(&spool, NOW + 23).unwrap();
    assert!(report_admitted(&case.db, &expected.box_epoch, outbox.report_seq, &event).unwrap());
    let row: Vec<u8> = case.db.query_row("SELECT body FROM spool WHERE event_id=?1", [event.id().as_str()], |row| row.get(0)).unwrap();
    let record: spud_wire::msg::EventRecord = spud_proto::from_slice(&row, &Limits::EVENT).unwrap();
    assert_eq!(record.source, "blackbox");
    assert_eq!(record.observed_ms, NOW + 21);
    assert_eq!(record.body, event.to_value().unwrap());
    assert_eq!(bb.manifest.clear_v2_result.as_ref(), Some(&outbox));

    proof_turn(&mut bb, &spool, NOW + 24);
    assert!(proof_records_with_checkpoint_version(&case.db, 2).iter().map(proof_json).any(|note| {
        note["links"].as_array().is_some_and(|links| links.iter().any(|link| link["payload"] == expected.ticket_digest))
    }));
    let before = spooled(&case.db);
    let high = crate::state::sequence(&case.db, "uplink").unwrap();
    assert_eq!(spool.withdraw_box_rows().unwrap_err().code(), "blackbox_clear_transport_required");
    assert_eq!(spooled(&case.db), before);
    assert_eq!(crate::state::sequence(&case.db, "uplink").unwrap(), high);
    while let Some(batch) = spool.offer(Default::default()).unwrap() {
        spool.acknowledge(&spud_wire::msg::CommitAck {
            stream: batch.stream.clone(), epoch: batch.epoch, committed_through: batch.last_seq(),
            accepted: batch.count, duplicates: 0,
        }).unwrap();
    }
    drop(bb);

    let mut bb = case.open(NOW + 25);
    bb.report_clear_v2_result(&spool, NOW + 26).unwrap();
    assert_eq!(bb.manifest.clear_v2_result.as_ref(), Some(&outbox));
    assert_eq!(bb.manifest.clear_v2.last_complete(), Some(&expected));
    assert!(report_admitted(&case.db, &expected.box_epoch, outbox.report_seq, &event).unwrap());
    assert_eq!(crate::state::sequence(&case.db, "uplink").unwrap(), high);
    assert!(spooled(&case.db).is_empty());
}

#[test]
fn delivery_checkpoint_witnesses_genesis_hold_and_completed_settlement() {
    let (case, mut bb) = Case::new_with_latch(true);
    let sp = spool(&case.db);
    let checkpoints = || {
        proof_records_with_checkpoint_version(&case.db, 2).iter().map(proof_json)
            .filter(|proof| proof["version"] == 2)
            .collect::<Vec<_>>()
    };
    let root = checkpoints().remove(0);
    assert_eq!(root["seq"], 0);
    assert_eq!(root["clear_accepted_no"], 0);
    assert!(root.as_object().unwrap().contains_key("clear_settlement_digest"));
    assert!(root["clear_settlement_digest"].is_null());
    assert_eq!(root["clear_held"], false);
    assert_eq!(root["clear_key_id"], clear_key_id(case.config.clear_key.as_deref().unwrap()));
    // Drain the older baseline checkpoint before measuring the hold transition.
    proof_turn(&mut bb, &sp, NOW - 5);
    let count = checkpoints().len();

    write_private_file_atomic(&bb.dir.join(HOLD), b"held").unwrap();
    proof_turn(&mut bb, &sp, NOW - 4);
    assert_eq!(checkpoints().len(), count + 1);
    assert_eq!(checkpoints().last().unwrap()["clear_held"], true);
    fs::remove_file(bb.dir.join(HOLD)).unwrap();
    proof_turn(&mut bb, &sp, NOW - 3);
    assert_eq!(checkpoints().len(), count + 2);
    assert_eq!(checkpoints().last().unwrap()["clear_held"], false);

    let raw = case.sign(case.body(&bb, 1, NOW));
    let receipt = settled(accept(&mut bb, &raw, NOW).unwrap(), Status::Applied);
    proof_turn(&mut bb, &sp, NOW + 1);
    let rows = checkpoints();
    let checkpoint = rows.last().unwrap();
    assert_eq!(checkpoint["clear_accepted_no"], 1);
    assert_eq!(checkpoint["clear_settlement_digest"], image_digest(&receipt.encode().unwrap()));
    assert_eq!(checkpoint["head"].as_str(), receipt.post_head.as_deref());
    assert_eq!(checkpoint["seq"].as_i64(), receipt.post_seq);
    assert_eq!(checkpoint["clear_held"], false);
}

#[test]
fn delivery_verified_refusal_uses_the_same_durable_result_slot() {
    let (case, mut bb) = Case::new_with_latch(true);
    write_private_file_atomic(&bb.dir.join(HOLD), b"held").unwrap();
    let raw = case.sign(case.body(&bb, 1, NOW));
    let ticket = Ticket::decode(&raw).unwrap();
    ticket.verify(case.config.clear_key.as_deref().unwrap(), &DEV, NOW).unwrap();
    let before = snapshot(&bb);
    let Outcome::Refused(refusal) = accept(&mut bb, &raw, NOW).unwrap() else {
        panic!("hold did not refuse the verified fixture ticket");
    };
    assert_eq!(refusal.refusal, Some(Refusal::OperatorHold));
    assert_eq!(snapshot(&bb), before);
    bb.persist_clear_v2_result(refusal.clone(), NOW).unwrap();
    let outbox = load_manifest(&bb.dir).unwrap().unwrap().clear_v2_result.unwrap();
    assert_eq!(outbox.result, refusal);
    let mut newer = refusal.clone();
    newer.ticket_no += 1;
    assert_eq!(bb.persist_clear_v2_result(newer, NOW + 1).unwrap_err().code(), "blackbox_clear_result_report");
    drop(bb);

    let mut bb = case.open(NOW + 2);
    let spool = spool(&case.db);
    bb.report_clear_v2_result(&spool, NOW + 2).unwrap();
    assert!(report_admitted(&case.db, &refusal.box_epoch, outbox.report_seq, &outbox.event().unwrap()).unwrap());
    assert_eq!(bb.manifest.clear_v2_result.as_ref(), Some(&outbox));
    assert!(bb.manifest.clear_v2.is_empty());
    assert!(bb.dir.join(segment_file_name(1)).exists());
}

#[test]
fn delivery_failed_supervisor_start_does_not_create_first_ring() {
    use crate::blackbox::tests::box_sensor_config;
    use crate::collectors::{Prepared, SourceFailure};
    use crate::supervisor::{MAX_REGISTERED_SOURCES, Supervisor};

    let input = crate::state::testutil::tmpdir();
    for expected in ["no_source_started", "source_registry_full"] {
        let state = crate::state::testutil::tmpdir();
        let db = state_db(state.path());
        let config = box_sensor_config(state.path(), &input.path().join("audit.log"), false, true);
        assert!(config.blackbox.as_ref().unwrap().enabled);
        let mut prepared = Prepared::default();
        if expected == "source_registry_full" {
            db.execute_batch("CREATE TABLE endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,next_ms INTEGER NOT NULL DEFAULT 0,backoff_ms INTEGER NOT NULL DEFAULT 1000,status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0);").unwrap();
            for id in 0..MAX_REGISTERED_SOURCES {
                db.execute("INSERT INTO endpoint_sources(id,binding) VALUES(?1,'fixture')", [format!("old-{id}")])
                    .unwrap();
            }
        } else {
            prepared.failures.insert(config.sources[0].id.clone(), SourceFailure::config("fixture"));
        }
        let names = || {
            fs::read_dir(state.path()).unwrap().map(|entry| entry.unwrap().file_name())
                .collect::<std::collections::BTreeSet<_>>()
        };
        let before = names();
        let Err(error) = Supervisor::open_prepared(config, NOW, prepared) else {
            panic!("supervisor unexpectedly started");
        };
        assert_eq!(error.code(), expected);
        assert!(!state.path().join(BLACKBOX_DIR).exists());
        assert_eq!(names(), before);
    }
}

#[test]
fn delivery_probe_reads_a_file_at_the_ring_name_as_an_unmarked_store() {
    use crate::blackbox::tests::box_sensor_config;
    use crate::collectors::{Prepared, SourceFailure};
    use crate::supervisor::Supervisor;

    let input = crate::state::testutil::tmpdir();
    let state = crate::state::testutil::tmpdir();
    drop(state_db(state.path()));
    let ring = state.path().join(BLACKBOX_DIR);
    fs::write(&ring, b"not a ring").unwrap();
    // No marker can lie under a file: every opener outside the supervisor goes on as before.
    assert!(!crate::blackbox::protects_box_spool(state.path()).unwrap());
    crate::blackbox::require_ordinary_store(state.path()).unwrap();
    // Box off: no owner and no refusal. Box on: no early owner either, so the start-up steps
    // before the ring run as they always did and the first failure is theirs.
    assert!(Blackbox::prepare_supervisor_owner(state.path(), None).unwrap().is_none());
    let config = box_sensor_config(state.path(), &input.path().join("audit.log"), false, true);
    assert!(Blackbox::prepare_supervisor_owner(state.path(), config.blackbox.as_ref()).unwrap().is_none());
    let mut prepared = Prepared::default();
    prepared.failures.insert(config.sources[0].id.clone(), SourceFailure::config("fixture"));
    let Err(error) = Supervisor::open_prepared(config, NOW, prepared) else {
        panic!("supervisor unexpectedly started");
    };
    assert_eq!(error.code(), "no_source_started");
    assert_eq!(fs::read(&ring).unwrap(), b"not a ring");

    // A link at the ring's name is not a confirmed absence: the probe still fails closed.
    let linked = crate::state::testutil::tmpdir();
    fs::write(linked.path().join("elsewhere"), b"x").unwrap();
    std::os::unix::fs::symlink(linked.path().join("elsewhere"), linked.path().join(BLACKBOX_DIR)).unwrap();
    assert!(crate::blackbox::protects_box_spool(linked.path()).is_err());
    assert!(crate::blackbox::require_ordinary_store(linked.path()).is_err());
    // With the box on, start-up refuses the link itself, by the same answer as always.
    let config = box_sensor_config(linked.path(), &input.path().join("audit.log"), false, true);
    let refused = Blackbox::prepare_supervisor_owner(linked.path(), config.blackbox.as_ref()).map(|owner| owner.is_some());
    assert_eq!(refused.map_err(|error| error.code()), Err("symbolic_path_refused"));
}

#[test]
fn delivery_ring_probe_and_owner_answer_from_the_entry_they_hold() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let ring_at = |root: &Path, name: &str, marked: bool| {
        let dir = root.join(name);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        if marked {
            write_private_file_atomic(&dir.join(FORMAT_LATCH), FORMAT_VERSION).unwrap();
        }
        dir
    };
    // The probe: one opened entry answers both what it is and whether the marker is in it.
    let root = crate::state::testutil::tmpdir();
    let root = root.path();
    assert!(matches!(ring_name(&root.join("nothing")).unwrap(), RingName::Absent));
    let marked = ring_at(root, "marked", true);
    let plain = ring_at(root, "plain", false);
    assert!(matches!(ring_name(&marked).unwrap(), RingName::Directory { marked: true }));
    assert!(matches!(ring_name(&plain).unwrap(), RingName::Directory { marked: false }));
    fs::write(root.join("file"), b"x").unwrap();
    assert!(matches!(ring_name(&root.join("file")).unwrap(), RingName::NotADirectory));
    // A FIFO is not opened for reading, so the probe cannot wait on it.
    nix::unistd::mkfifo(&root.join("fifo"), Mode::from_bits_truncate(0o600)).unwrap();
    assert!(matches!(ring_name(&root.join("fifo")).unwrap(), RingName::NotADirectory));
    assert!(!format_latch_present(&root.join("fifo")).unwrap());
    // A link is named as a link by the one-entry read; the marker probe reads it as it always
    // did, through the name, and a link to a file stays an error there.
    symlink(&marked, root.join("to-marked")).unwrap();
    symlink(root.join("gone"), root.join("dangling")).unwrap();
    symlink(root.join("file"), root.join("to-file")).unwrap();
    for link in ["to-marked", "dangling", "to-file"] {
        assert!(matches!(ring_name(&root.join(link)).unwrap(), RingName::Link));
    }
    assert!(format_latch_present(&root.join("to-marked")).unwrap());
    assert!(!format_latch_present(&root.join("dangling")).unwrap());
    assert!(format_latch_present(&root.join("to-file")).is_err());

    // The owner: once it holds a directory, what the name points at meanwhile can neither
    // hide that directory's marker, nor lend it another marker's content, nor keep the owner.
    #[derive(Clone, Copy)]
    enum Put {
        File,
        Dir(Option<&'static [u8]>),
        Gone,
        LinkToHeld,
    }
    let ring_with = move |root: &Path, marker: Option<&[u8]>| {
        let dir = ring_at(root, "ring", false);
        if let Some(bytes) = marker {
            write_private_file_atomic(&dir.join(FORMAT_LATCH), bytes).unwrap();
        }
        dir
    };
    let swap = |held: Option<&'static [u8]>, put: Put| {
        let case = crate::state::testutil::tmpdir();
        let name = ring_with(case.path(), held);
        let aside = case.path().join("aside");
        let moved = aside.clone();
        AFTER_RING_LOCK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |path: &Path| {
                fs::rename(path, &moved).unwrap();
                match put {
                    Put::File => fs::write(path, b"not a ring").unwrap(),
                    Put::Dir(marker) => {
                        ring_with(path.parent().unwrap(), marker);
                    }
                    Put::Gone => {}
                    Put::LinkToHeld => symlink(&moved, path).unwrap(),
                }
            }));
        });
        let outcome = RingOwner::acquire(&name, false).map(|owner| owner.latched).map_err(|error| error.code());
        // The directory that was held keeps exactly what it had.
        assert_eq!(fs::read(aside.join(FORMAT_LATCH)).ok().as_deref(), held);
        outcome
    };
    const OTHER: &[u8] = b"spudguard.blackbox.custody.v9\n";
    // A held directory with the supported marker: whatever replaces the name, the owner is
    // not the ring's owner any more.
    for put in [Put::File, Put::Dir(None), Put::Dir(Some(FORMAT_VERSION)), Put::Gone, Put::LinkToHeld] {
        assert_eq!(swap(Some(FORMAT_VERSION), put), Err("blackbox_clear_ring_changed"));
    }
    // A held directory whose marker this build does not support is refused for that marker,
    // also while a directory with the supported marker stands at the name: the content read
    // is the held directory's, never the name's.
    assert_eq!(swap(Some(OTHER), Put::Dir(Some(FORMAT_VERSION))), Err("blackbox_clear_format_latch"));
    // An unmarked directory moved aside: nothing proceeds on its "unmarked", whatever stands
    // there now.
    for put in [Put::File, Put::Dir(None), Put::Dir(Some(FORMAT_VERSION)), Put::Gone, Put::LinkToHeld] {
        assert_eq!(swap(None, put), Err("blackbox_clear_ring_changed"));
    }
    // Undisturbed, the answers are what the held directory holds.
    let quiet = crate::state::testutil::tmpdir();
    assert!(RingOwner::acquire(&ring_at(quiet.path(), "a", true), false).unwrap().latched);
    assert!(!RingOwner::acquire(&ring_at(quiet.path(), "b", false), false).unwrap().latched);
    let unsupported = ring_at(quiet.path(), "c", false);
    write_private_file_atomic(&unsupported.join(FORMAT_LATCH), OTHER).unwrap();
    assert_eq!(RingOwner::acquire(&unsupported, false).map(|o| o.latched).map_err(|e| e.code()), Err("blackbox_clear_format_latch"));
}

#[test]
fn trusted_state_path_startup() {
    use std::os::unix::fs::PermissionsExt;

    let root = crate::state::testutil::tmpdir();
    let ancestor = root.path().join("ancestor");
    let state = ancestor.join("state");
    let ring = state.join(BLACKBOX_DIR);
    ensure_private_dir(&ring).unwrap();
    let group_writable = fs::Permissions::from_mode(0o770);
    fs::set_permissions(&ancestor, group_writable).unwrap();

    let enabled = BlackboxConfig { enabled: true, ..BlackboxConfig::default() };
    let disabled = BlackboxConfig { enabled: false, ..BlackboxConfig::default() };
    let startup = |config| {
        Blackbox::prepare_supervisor_owner_with(&state, config, |path| {
            crate::fsutil::state_path_trusted_from(path, root.path())
        })
    };
    let marker = ring.join(FORMAT_LATCH);
    write_private_file_atomic(&marker, FORMAT_VERSION).unwrap();
    for config in [&enabled, &disabled] {
        assert_eq!(startup(Some(config)).err().unwrap().code(), "blackbox_clear_state_path");
    }
    assert_eq!(crate::blackbox::protects_box_spool(&state).unwrap_err().code(), "blackbox_clear_state_path");
    assert_eq!(crate::blackbox::require_ordinary_store(&state).unwrap_err().code(), "blackbox_clear_state_path");
    assert!(!state.join(crate::state::STATE_DB_NAME).exists());

    fs::remove_file(&marker).unwrap();
    let off = Blackbox::prepare_supervisor_owner_with(&state, Some(&disabled), |_| {
        panic!("disabled startup without a marker walked the state path")
    });
    assert!(off.unwrap().is_none());
    assert!(!crate::blackbox::protects_box_spool(&state).unwrap());
    crate::blackbox::require_ordinary_store(&state).unwrap();

    for (mode, expected) in [(0o770, false), (0o700, true)] {
        fs::set_permissions(&ancestor, fs::Permissions::from_mode(mode)).unwrap();
        let owner = startup(Some(&enabled)).unwrap().unwrap();
        assert!(!owner.latched);
        assert_eq!(owner.state_path_trusted, expected);
        assert_eq!(owner.into_custody(DEV).state_path_trusted, expected);
    }
}

#[test]
fn delivery_terminal_state_link_refuses_marked_startup() {
    use crate::blackbox::tests::box_sensor_config;
    use crate::supervisor::Supervisor;
    use std::os::unix::fs::{PermissionsExt, symlink};

    let root = crate::state::testutil::tmpdir();
    let target = root.path().join("target");
    let ring = target.join(BLACKBOX_DIR);
    ensure_private_dir(&ring).unwrap();
    write_private_file_atomic(&ring.join(FORMAT_LATCH), FORMAT_VERSION).unwrap();
    let parent = root.path().join("parent");
    ensure_private_dir(&parent).unwrap();
    let state = parent.join("state");
    symlink(&target, &state).unwrap();

    for mode in [0o700, 0o1777] {
        fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).unwrap();
        assert!(!crate::fsutil::state_path_trusted_from(&state, root.path()).unwrap());
        for enabled in [true, false] {
            let mut config = box_sensor_config(&state, &root.path().join("audit.log"), false, true);
            config.blackbox.as_mut().unwrap().enabled = enabled;
            let Err(error) = Supervisor::open(config, NOW, Default::default()) else {
                panic!("supervisor started through a terminal state link");
            };
            assert_eq!(error.code(), "blackbox_clear_state_path");
        }
        assert_eq!(crate::blackbox::protects_box_spool(&state).unwrap_err().code(), "blackbox_clear_state_path");
        assert_eq!(crate::blackbox::require_ordinary_store(&state).unwrap_err().code(), "blackbox_clear_state_path");
        assert!(!target.join(crate::state::STATE_DB_NAME).exists());
    }
}

#[test]
fn delivery_unsearchable_ring_keeps_probe_and_startup_codes() {
    use crate::runtime::{UplinkConfig, UploadSettings};
    use std::os::unix::fs::PermissionsExt;

    if nix::unistd::geteuid().is_root() {
        return;
    }
    let state = crate::state::testutil::tmpdir();
    let ring = state.path().join(BLACKBOX_DIR);
    ensure_private_dir(&ring).unwrap();
    let enabled = BlackboxConfig::default();
    let disabled = BlackboxConfig { enabled: false, ..enabled.clone() };
    let settings = UploadSettings {
        state_dir: state.path().into(),
        device: DEV.to_string(),
        epoch: 1,
        policy_digest: "02".repeat(32),
        uplink: UplinkConfig {
            address: "127.0.0.1:9".parse().unwrap(),
            server_name: "gateway.example.test".into(),
            ca_file: state.path().join("absent-ca.pem"),
            certificate_file: state.path().join("absent-cert.pem"),
            private_key_file: state.path().join("absent-key.pem"),
            manager_spki_pin: "ab".repeat(32),
            pin_generation: 1,
            boot_id: "fixture".into(),
            batch_wait_ms: 0,
        },
        offer_pull: false,
        cache: Default::default(),
    };
    fs::set_permissions(&ring, fs::Permissions::from_mode(0o000)).unwrap();
    let on = Blackbox::prepare_supervisor_owner(state.path(), Some(&enabled));
    let off = Blackbox::prepare_supervisor_owner(state.path(), Some(&disabled));
    let standalone = crate::blackbox::protects_box_spool(state.path());
    let transport = crate::blackbox::box_spool_marked(state.path());
    let upload = crate::runtime::upload_configured(&settings, NOW, Default::default());
    fs::set_permissions(&ring, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(on.err().unwrap().code(), "directory_permissions");
    assert_eq!(off.err().unwrap().code(), "io_error");
    assert_eq!(standalone.unwrap_err().code(), "io_error");
    assert_eq!(transport.unwrap_err().code(), "io_error");
    assert_eq!(upload.unwrap_err().code(), "uplink_state_io");
    assert!(!state.path().join(crate::state::STATE_DB_NAME).exists());
}

#[test]
fn delivery_failed_ancestry_walk_only_refuses_a_marked_ring() {
    fn failed_walk(_: &Path) -> std::io::Result<bool> {
        Err(std::io::Error::from(ErrorKind::PermissionDenied))
    }

    let state = crate::state::testutil::tmpdir();
    let enabled = BlackboxConfig::default();
    let prepare = || Blackbox::prepare_supervisor_owner_with(state.path(), Some(&enabled), failed_walk);
    assert!(prepare().unwrap().is_none());
    let db_dir = crate::state::testutil::tmpdir();
    let db = state_db(db_dir.path());
    let bb = Blackbox::open_with_mode_and_ancestry(
        state.path(), enabled.clone(), &db, None, OpenMode::Ordinary, |_| {}, failed_walk,
    ).unwrap();
    assert!(!bb._ordinary_owner.as_ref().unwrap().state_path_trusted);
    drop(bb);

    let owner = prepare().unwrap().unwrap();
    assert!(!owner.latched);
    assert!(!owner.state_path_trusted);
    drop(owner);

    let marker = state.path().join(BLACKBOX_DIR).join(FORMAT_LATCH);
    AFTER_RING_LOCK.with(|hook| {
        let marker = marker.clone();
        *hook.borrow_mut() = Some(Box::new(move |_| {
            write_private_file_atomic(&marker, FORMAT_VERSION).unwrap();
        }));
    });
    // The probe sees an unmarked ring, but the locked owner sees the marker.
    assert_eq!(prepare().err().unwrap().code(), "io_error");
    assert!(marker.exists());
    assert!(!state.path().join(crate::state::STATE_DB_NAME).exists());
    // The initial probe now sees it too.
    assert_eq!(prepare().err().unwrap().code(), "io_error");
    assert!(!state.path().join(crate::state::STATE_DB_NAME).exists());
}

#[test]
fn delivery_marker_database_alias_keeps_the_sqlite_writer_lock() {
    use crate::fsutil::independent_writer_blocked;

    let state = crate::state::testutil::tmpdir();
    let path = spud_store::DbPath::new(state.path().join("fixture.sqlite")).unwrap();
    let db = spud_store::open_rw(&path, &spud_store::OpenOptions::python_shared()).unwrap();
    db.execute_batch("CREATE TABLE fixture(x); BEGIN IMMEDIATE").unwrap();
    let ring = state.path().join(BLACKBOX_DIR);
    ensure_private_dir(&ring).unwrap();
    fs::hard_link(path.as_path(), ring.join(FORMAT_LATCH)).unwrap();

    assert!(independent_writer_blocked(path.as_path()));
    assert_eq!(RingOwner::acquire(&ring, true).err().unwrap().code(), "blackbox_clear_format_latch");
    assert!(independent_writer_blocked(path.as_path()));
    db.execute_batch("ROLLBACK").unwrap();
    assert!(!independent_writer_blocked(path.as_path()));
}

fn table_rows(db: &Connection, sql: &str) -> Vec<Vec<spud_store::rusqlite::types::Value>> {
    let mut stmt = db.prepare(sql).unwrap();
    let columns = stmt.column_count();
    stmt.query_map([], |row| (0..columns).map(|index| row.get(index)).collect())
        .unwrap().map(Result::unwrap).collect()
}

#[test]
fn delivery_standalone_entry_points_refuse_marked_store_before_writes() {
    let (case, bb) = Case::new_with_latch(true);
    let dir = bb.dir.clone();
    drop(bb);
    write_private_file_atomic(&dir.join(".fixture.tmp-pending"), b"temporary").unwrap();
    // A writable state open would prune this stale mark before doing any upload.
    case.db.execute("INSERT INTO latch_marks VALUES('fixture',1,0,NULL,1,0)", []).unwrap();
    let state_before = || {
        let schema = table_rows(&case.db, "SELECT * FROM sqlite_schema ORDER BY type,name");
        let mut stmt = case.db.prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name").unwrap();
        let tables: Vec<_> = stmt.query_map([], |row| row.get::<_, String>(0)).unwrap()
            .map(Result::unwrap).map(|name| {
                let quoted = name.replace('"', "\"\"");
                (name, table_rows(&case.db, &format!(r#"SELECT * FROM "{quoted}""#)))
            }).collect();
        (schema, tables)
    };
    let ring = directory_bytes(&dir, None);
    let state = state_before();
    let input = crate::state::testutil::tmpdir();
    let source = input.path().join("fixture.log");
    write_private_file_atomic(&source, b"fixture input\n").unwrap();
    let config = crate::runtime::Config {
        config_sha256: "03".repeat(32),
        uplink: Some(crate::runtime::UplinkConfig {
            address: "127.0.0.1:9".parse().unwrap(),
            server_name: "gateway.example.test".into(),
            ca_file: input.path().join("absent-ca.pem"),
            certificate_file: input.path().join("absent-cert.pem"),
            private_key_file: input.path().join("absent-identity.pem"),
            manager_spki_pin: "ab".repeat(32),
            pin_generation: 1,
            boot_id: "fixture".into(),
            batch_wait_ms: 0,
        }),
        state_dir: case.temp.path().into(),
        source,
        collector_id: "fixture".into(),
        expected_uid: spud_store::fs::current_uid(),
        device: DEV.to_string(),
        epoch: 1,
        policy_digest: spud_proto::digest::sha256_hex(b"p").as_str().into(),
        max_records: 1,
        cpu_budget_percent: 2,
        memory_budget_mib: 64,
    };
    assert_eq!(crate::runtime::collect_once(&config, NOW).unwrap_err().code(), "blackbox_clear_custody_required");
    assert_eq!(directory_bytes(&dir, None), ring);
    assert_eq!(state_before(), state);
    assert_eq!(crate::runtime::upload_once(&config, NOW).unwrap_err().code(), "blackbox_clear_custody_required");
    assert_eq!(directory_bytes(&dir, None), ring);
    assert_eq!(state_before(), state);
}

#[tokio::test]
async fn delivery_incompatible_hello_cannot_ack_an_offered_custody_result() {
    use crate::event::EventSink;
    use futures::{SinkExt, StreamExt};
    use spud_wire::{
        codec::WireCodec,
        ids::AssetId,
        limits::{MAX_EVENT_BYTES, PULL_VERSION, SessionLimits},
        msg::{CommitAck, HelloAck, Message, StreamCommit},
    };
    use tokio_util::codec::Framed;

    let (case, mut bb) = Case::new_with_latch(true);
    let raw = case.sign(case.body(&bb, 1, NOW));
    settled(accept(&mut bb, &raw, NOW).unwrap(), Status::Applied);
    let mut spool = spool(&case.db);
    bb.report_clear_v2_result(&spool, NOW + 1).unwrap();
    spool.admit(&[ev(Source::Tail, Route::RetainOnly, NOW + 2, 1)]).unwrap();
    let outbox = bb.manifest.clear_v2_result.as_ref().unwrap();
    let result_id = outbox.event().unwrap().id().as_str().to_owned();
    let offered = spool.offer(Default::default()).unwrap().unwrap();
    let result = offered.events.iter().find(|e| e.record.cursor.as_deref() == Some(result_id.as_str())).unwrap();
    let hello = spool.hello_with_versions("fixture", 1, Default::default(), true).unwrap();
    assert!(result.seq > hello.streams[0].acked_through);
    assert!(result.seq < offered.last_seq());

    let snapshot = || {
        (
            table_rows(&case.db, "SELECT * FROM uplink_identity"),
            table_rows(&case.db, "SELECT * FROM spool ORDER BY seq"),
            table_rows(&case.db, "SELECT * FROM blackbox_peer"),
            table_rows(&case.db, "SELECT * FROM blackbox_report_admission ORDER BY box_epoch,report_no"),
        )
    };
    let before = snapshot();
    assert!(!before.3.is_empty());
    let ack = |committed_through, blackbox, limits| Message::HelloAck(HelloAck {
        version: PULL_VERSION,
        device: DEV,
        asset_id: AssetId::new("fixture").unwrap(),
        epoch: hello.epoch,
        limits,
        streams: vec![StreamCommit { stream: offered.stream.clone(), committed_through }],
        pull: None,
        clear: None,
        blackbox,
    });

    for (supported, limits) in [
        (false, SessionLimits::default()),
        (true, SessionLimits { max_event_bytes: MAX_EVENT_BYTES as i64 - 1, ..Default::default() }),
        (true, SessionLimits { max_batch_bytes: MAX_EVENT_BYTES as i64 + 1, ..Default::default() }),
    ] {
        let (sensor, manager) = tokio::io::duplex(64 * 1024);
        let serve = async {
            let mut framed = Framed::new(manager, WireCodec::default());
            assert!(matches!(framed.next().await.unwrap().unwrap(), Message::Hello(_)));
            framed.send(ack(offered.last_seq(), supported, limits)).await.unwrap();
            assert!(framed.next().await.is_none());
        };
        let (outcome, ()) = tokio::join!(
            crate::uplink::exchange_with_pull(sensor, &spool, hello.clone(), 1, Some(case.temp.path())),
            serve,
        );
        assert_eq!(outcome.unwrap_err().code(), "blackbox_clear_transport_required");
        assert_eq!(snapshot(), before);
    }

    let (sensor, manager) = tokio::io::duplex(64 * 1024);
    let serve = async {
        let mut framed = Framed::new(manager, WireCodec::default());
        assert!(matches!(framed.next().await.unwrap().unwrap(), Message::Hello(_)));
        framed.send(ack(hello.streams[0].acked_through, true, Default::default())).await.unwrap();
        let Message::Data(data) = framed.next().await.unwrap().unwrap() else { panic!("expected data") };
        assert_eq!(data.events, offered.events);
        framed.send(Message::CommitAck(CommitAck {
            stream: data.stream.clone(),
            epoch: data.epoch,
            committed_through: data.last_seq(),
            accepted: data.count,
            duplicates: 0,
        })).await.unwrap();
        assert!(matches!(framed.next().await.unwrap().unwrap(), Message::GoAway(_)));
    };
    let (outcome, ()) = tokio::join!(
        crate::uplink::exchange_with_pull(sensor, &spool, hello.clone(), 1, Some(case.temp.path())),
        serve,
    );
    assert_eq!(outcome.unwrap(), 1);
    assert!(spool.offer(Default::default()).unwrap().is_none());
    assert_eq!(spool.hello("fixture", 1, Default::default()).unwrap().streams[0].acked_through, offered.last_seq());
    assert_eq!(snapshot().3, before.3);
}
