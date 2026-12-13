//! Local root-terminal observation only. Read the executor's own installed
//! qualification, accepted registry, completed intents and charged reservations
//! under one lock. A missing fact never becomes an all-clear.
use super::*;
use spud_response::auto::trial_facts::{self, Report};
use std::collections::BTreeSet;

fn invalid() -> Rejected {
    Rejected::new("trial_facts_unknown")
}

fn qualified_site(
    profile: &Profile,
    config: &crate::config::LocalConfig,
) -> Result<spud_response::denylist::ResponseSite, Rejected> {
    #[cfg(debug_assertions)]
    if profile.fixture {
        return Ok(spud_response::denylist::site());
    }
    if profile.node != config.node {
        return Err(invalid());
    }
    let (local, digest) = crate::config::trusted(Path::new(crate::config::DEFAULT_CONFIG), 16384)?;
    if digest != config.digest {
        return Err(invalid());
    }
    let local = value(&local)?;
    let (qualification, pin) = crate::config::trusted(Path::new(text(&local, "qualification")?), 16384)?;
    if pin != config.qualification_digest {
        return Err(invalid());
    }
    spud_proto::from_value(value(&qualification)?.get("response_site").cloned().ok_or_else(invalid)?)
        .map_err(|_| invalid())
}

/// An optional trial observation must not monopolize the release/guardian lock
/// by replaying large lifetime journals. This budget never alters those journals.
fn replay_budget(root: &Path) -> Result<(), Rejected> {
    let mut entries = 0;
    let mut bytes = 0_u64;
    for name in ["documents", "intents", "caps"] {
        let path = root.join(name);
        NonceJournal::open(&path)?;
        for entry in std::fs::read_dir(path).map_err(|_| invalid())? {
            entries += 1;
            if entries > 256 {
                return Err(Rejected::new("trial_facts_replay_budget"));
            }
            let entry = entry.map_err(|_| invalid())?;
            let metadata = std::fs::symlink_metadata(entry.path()).map_err(|_| invalid())?;
            if !metadata.is_file() {
                return Err(invalid());
            }
            bytes = bytes.checked_add(metadata.len()).ok_or_else(invalid)?;
            if bytes > 2 * 1024 * 1024 {
                return Err(Rejected::new("trial_facts_replay_budget"));
            }
        }
    }
    Ok(())
}

fn fixed_node(target: &RegistryTarget) -> Result<&str, Rejected> {
    match target.allowed_nodes.as_slice() {
        [node] if node == &target.home_node => Ok(node),
        // A home node alone does not prove where a migratable guest runs.
        _ => Err(invalid()),
    }
}

/// A status reader can only list the fixed qualified table, even if a later
/// change to the verifier accidentally requests a mutation.
struct TableListing<B>(B);

impl<B: crate::cmd::CommandBackend> crate::cmd::CommandBackend for TableListing<B> {
    fn execute(&mut self, spec: &crate::cmd::CommandSpec) -> Result<Vec<u8>, Rejected> {
        if spec.program != crate::cmd::Program::Nft
            || spec.argv != ["-j", "list", "table", "bridge", "spudguard_contain"]
            || !spec.stdin.is_empty()
            || spec.timeout_ms > 2000
            || spec.max_output > 1_048_576
        {
            return Err(invalid());
        }
        self.0.execute(spec)
    }
}

pub(super) fn capture(profile: &Profile, target_id: &str) -> Result<Report, Rejected> {
    capture_with(profile, target_id, crate::process::NftProcess)
}

fn capture_with(
    profile: &Profile,
    target_id: &str,
    backend: impl crate::cmd::CommandBackend,
) -> Result<Report, Rejected> {
    let config = profile.config.as_ref().ok_or_else(invalid)?;
    let lock = WriterLock::observe(&profile.root.join("writer.lock"))?;
    replay_budget(&profile.root)?;
    let clock = profile.clock();
    let now = clock.read_trusted()?.wall_ms / 1000;
    let site = qualified_site(profile, config)?;
    site.validate()?;
    if !site.armable_nodes.contains(&profile.node) {
        return Err(invalid());
    }
    let roster_sha256 = trial_facts::roster_digest(site.armable_nodes.iter())?;
    let document = parse_signed(&profile.document("registry")?).map_err(|_| invalid())?;
    let registry_sha256 = spud_proto::digest::digest_value(&document.body);
    let accepted = serial_prior(&profile.root, "registry")?.ok_or_else(invalid)?;
    let registry: Registry = spud_proto::from_value(document.body).map_err(|_| invalid())?;
    if accepted.digest != registry_sha256 || accepted.serial != registry.serial {
        return Err(invalid());
    }
    registry.validate()?;
    let target = registry.target(target_id).ok_or_else(invalid)?;
    let home_node = fixed_node(target)?.to_owned();
    let target_sha256 = spud_proto::digest(target).map_err(|_| invalid())?;

    let journal = IntentJournal::open(&profile.root.join("intents"))?;
    let current = restore(&profile.root, &journal)?;
    let caps = CapsJournal::open(&profile.root.join("caps"), &lock)?;
    let rows = caps.state().records();
    let from = now.checked_sub(spud_response::caps::WINDOW_SECS).ok_or_else(invalid)?;
    // The cap journal must account for recent intents. A lost suffix may not
    // turn a recorded effect into zero usage.
    for intent in journal.entries()? {
        if intent.created_at > now {
            return Err(invalid());
        }
        if intent.created_at >= from
            && !rows.iter().any(|r| r.lease_id == intent.lease_id && r.target_id == intent.target_id)
        {
            return Err(invalid());
        }
    }
    let mut leased = BTreeSet::new();
    let mut contained = BTreeSet::new();
    let mut incidents = BTreeSet::new();
    let mut seconds = 0_i64;
    for row in rows {
        if row.started_at > now {
            return Err(invalid());
        }
        let end = row.ends_at;
        if end.is_none_or(|t| t > now) {
            // This is what permits distinct-node counts to be added without
            // double counting a shared guest. Ambiguous placement yields no report.
            if row.nodes.as_slice() != [profile.node.as_str()]
                || fixed_node(registry.target(&row.target_id).ok_or_else(invalid)?)? != profile.node
            {
                return Err(invalid());
            }
            contained.insert(row.target_id.as_str());
            if row.mode == LeaseMode::Lease {
                leased.insert(row.target_id.as_str());
            }
        }
        if row.target_id == target_id && row.mode == LeaseMode::Lease {
            let end = end.ok_or_else(invalid)?;
            if end > from {
                if profile.node != home_node || row.nodes.as_slice() != [home_node.as_str()] {
                    return Err(invalid());
                }
                incidents.insert(&row.case_id);
                // Charge the outstanding authorized duration as admission does.
                let charge = end.saturating_sub(row.started_at.max(from)).max(0);
                seconds = seconds.checked_add(charge).ok_or_else(invalid)?;
            }
        }
    }
    if let Some((c, _, _)) = &current {
        // Even past the lease deadline the executor requires verified absence.
        let t = registry.target(&c.target_id).ok_or_else(invalid)?;
        if fixed_node(t)? != profile.node
            || !rows.iter().any(|r| r.lease_id == c.lease_id && r.target_id == c.target_id)
        {
            return Err(invalid());
        }
        leased_target_kept(leased_target(&profile.root, &current)?.as_ref(), &registry)?;
        contained.insert(c.target_id.as_str());
        if c.mode == LeaseMode::Lease {
            leased.insert(c.target_id.as_str());
        }
    }
    // The caps journal charges reservations before dispatch. It cannot certify that
    // any packet filter is in place. Read back the qualified table on the target's node.
    let mut target_contained = false;
    if profile.node == home_node {
        profile.identity().check(target, &profile.node)?;
        let mut runner = crate::nft::Runner::new(TableListing(backend), config.static_pin.clone(), clock.as_ref());
        if let Some((_, deadline, digest)) = current.as_ref().filter(|(c, _, _)| c.target_id == target_id) {
            let plan = SavedPlan::load(&profile.root.join("plans").join(format!("{digest}.bridge")), digest)?;
            runner.restore_readback(deadline)?;
            if !runner.readback(plan.batch())? {
                return Err(invalid());
            }
            target_contained = true;
        } else {
            // Absence is judged by the machine's ports, whatever the level.
            let levels = crate::bridge::LEVELS;
            let level = levels.into_iter().find(|l| target.levels.contains(l)).ok_or_else(invalid)?;
            if !runner.absent(&profile.batch(target, level, Some(1), true)?)? {
                return Err(invalid());
            }
        }
    }
    let finished = clock.read_trusted()?.wall_ms / 1000;
    if !finished.checked_sub(now).is_some_and(|age| (0..=trial_facts::MAX_AGE_S).contains(&age)) {
        return Err(invalid());
    }
    Ok(Report {
        schema: trial_facts::SCHEMA.into(),
        node: profile.node.clone(),
        qualification_sha256: config.qualification_digest.clone(),
        roster_sha256,
        target_id: target_id.into(),
        home_node,
        registry_sha256,
        target_sha256,
        observed_at: now,
        target_contained,
        leased_here: leased.len().try_into().map_err(|_| invalid())?,
        contained_here: contained.len().try_into().map_err(|_| invalid())?,
        target_incidents: incidents.len().try_into().map_err(|_| invalid())?,
        target_reserved_seconds: seconds.try_into().map_err(|_| invalid())?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use spud_response::{
        auto::trial_facts::{Binding, Sources},
        caps::UsageRecord,
    };
    use std::{collections::BTreeMap, os::unix::fs::PermissionsExt};

    fn shadow_decision(
        facts: Result<(bool, spud_response::auto::decide::LeaseCounts), Rejected>,
        now: i64,
        asked_at: Option<i64>,
    ) -> spud_response::auto::decide::Decision {
        use spud_response::auto::{
            ActionClass, Fact,
            address::SiteAddresses,
            decide::*,
            policy::{ClassBoard, Policy},
        };
        let (contained, leases) = facts.map_or((Fact::NotSupplied, None), |(c, l)| (Fact::from_bool(c), Some(l)));
        let class = ActionClass::RestrictGuest;
        let digest = spud_proto::digest::sha256_hex(b"offline evidence");
        let case = CaseFacts {
            machine: "sensor-a".into(),
            case_id: "case-1".into(),
            severity: Some(Severity::High),
            protected: Fact::No,
            eligible: Fact::Yes,
            threat_ongoing: Fact::Yes,
            reopened_before: Fact::No,
            contained,
            active_lease: None,
            evidence_digest: digest.clone(),
        };
        let vote = |model: &str, role| Verdict {
            model: model.into(),
            role,
            version: "1".into(),
            says: Says::Act,
            confidence: Confidence::High,
            proposes: Some(class),
            seen_digest: digest.clone(),
        };
        decide(&Input {
            now,
            case: &case,
            proposal: &Proposal::RestrictGuest { target: case.machine.clone(), seconds: 1800 },
            verdicts: &[vote("fixture-large", ModelRole::Large), vote("fixture-decision", ModelRole::Decision)],
            evidence: &Evidence::default(),
            addresses: &SiteAddresses::empty_supplied(),
            board: &ClassBoard::start(),
            policy: &Policy::compiled(),
            counts: &CapCounts { active_on_target: Some(0), today_on_target: Some(0), today_lab: Some(0), leases },
            asked_at,
            owner: OwnerAnswer::None,
        })
    }

    #[test]
    fn durable_executor_reports_reach_trial_only_as_a_complete_fresh_bound_set() {
        spud_response::denylist::enable_test_site();
        let directory = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let site = spud_response::denylist::site();
        let mut registry = test::docs().0.body;
        let guest = test::target();
        let mut other = guest.clone();
        other.target_id = "peer-guest".into();
        other.name = "peer-guest".into();
        other.vmid += 1;
        other.nics.first_mut().unwrap().mac = "02:00:00:00:01:03".into();
        other.home_node = site.armable_nodes.first().unwrap().clone();
        other.allowed_nodes = vec![other.home_node.clone()];
        registry.targets.push(other.clone());
        let doc = SignedDocument { body: spud_proto::to_value(&registry).unwrap(), signatures: vec![] };
        let registry_pin = spud_proto::digest::digest_value(&doc.body);
        let binding = Binding {
            home_node: guest.home_node.clone(),
            target_id: guest.target_id.clone(),
            target_sha256: spud_proto::digest(&guest).unwrap(),
            registry_sha256: registry_pin.clone(),
        };
        let mut sources = Sources { nodes: BTreeMap::new(), agents: BTreeMap::from([("sensor-a".into(), binding)]) };
        const DUMP: &[u8] = include_bytes!("../../tests/fixtures/live-nft-1.1.7/lease-readback.json");
        struct ReadOnlyDump(bool);
        impl crate::cmd::CommandBackend for ReadOnlyDump {
            fn execute(&mut self, spec: &crate::cmd::CommandSpec) -> Result<Vec<u8>, Rejected> {
                assert_eq!(spec.argv, ["-j", "list", "table", "bridge", "spudguard_contain"]);
                assert!(spec.stdin.is_empty());
                if self.0 {
                    return Ok(DUMP.to_vec());
                }
                // Synthetic absence: retain the captured format and qualified static table;
                // the dynamic members in this fixture instead belong to another tap.
                Ok(std::str::from_utf8(DUMP).unwrap().replace("tap9901i0", "tap9902i0").into_bytes())
            }
        }
        let static_pin = crate::nft::decode(DUMP).unwrap().static_digest;
        let mut profiles = Vec::new();
        let now = crate::clock::Clock::wall_ms(&crate::clock::SystemClock) / 1000;
        for node in &site.armable_nodes {
            let root = directory.path().join(node);
            for d in [&root, &root.join("documents"), &root.join("caps"), &root.join("intents")] {
                std::fs::create_dir(d).unwrap();
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            let lock = WriterLock::acquire(&root.join("writer.lock")).unwrap();
            write(&root.join("registry"), &spud_proto::canonical::to_vec_serialize(&doc).unwrap()).unwrap();
            serial_accept(&root, "registry", 1, &registry_pin, Activation::Active).unwrap();
            let mut journal = CapsJournal::open(&root.join("caps"), &lock).unwrap();
            let mut state = CapsState::default();
            let target = if node == &other.home_node { &other } else { &guest };
            if node == &target.home_node {
                let case_id = CaseId::new_v4();
                for (start, end) in [(now - 200, now - 130), (now - 40, now + 80)] {
                    state.record_activation(UsageRecord {
                        lease_id: LeaseId::new_v4(),
                        target_id: target.target_id.clone(),
                        case_id: case_id.clone(),
                        nodes: vec![node.clone()],
                        mode: LeaseMode::Lease,
                        unifi: false,
                        started_at: start,
                        ends_at: Some(end),
                    });
                }
                journal.append(state, "reserve", &lock).unwrap();
            }
            let qualification_digest = spud_proto::digest::sha256_hex(node.as_bytes());
            sources.nodes.insert(node.clone(), qualification_digest.clone());
            let config = crate::config::LocalConfig {
                node: node.clone(),
                state_root: root.clone(),
                qualification_digest,
                approver: spud_response::approval_methods::ApprovalMethod::CodePerNode,
                gateway_mac: String::new(),
                digest: Sha256Hex::zero(),
                static_pin: static_pin.clone(),
                document_wait_seconds: 0, circuit_breaker: crate::config::BreakerSetting::Off,
            };
            profiles.push(Profile { root, node: node.clone(), config: Some(config), fixture: true });
        }
        let mut raw = BTreeMap::new();
        let mut captured = now;
        for profile in &profiles {
            let report = capture_with(profile, &guest.target_id, ReadOnlyDump(false)).unwrap();
            captured = captured.max(report.observed_at);
            raw.insert(profile.node.clone(), spud_proto::canonical::to_vec_serialize(&report).unwrap());
        }
        let home = profiles.iter().find(|p| p.node == guest.home_node).unwrap();
        assert!(
            capture_with(home, &guest.target_id, ReadOnlyDump(true)).is_err(),
            "unexplained kernel members must hold"
        );
        let read = |node: &str, _: &str| raw.get(node).cloned().ok_or_else(invalid);
        let (busy, counts) = sources.for_trial("sensor-a", || captured, read).unwrap();
        assert!(!busy, "a charged reservation with verified absent table members is not active containment");
        assert_eq!(
            (
                counts.leased_lab,
                counts.contained_on_node,
                counts.target_incidents_today,
                counts.target_lease_secs_today
            ),
            (2, 1, 1, 190)
        );
        use spud_response::auto::decide::{Decision, Reason};
        assert!(
            matches!(shadow_decision(Ok((busy, counts)), captured, None), Decision::Card(c) if c.reasons.contains(&Reason::ExecutorCap))
        );
        assert!(sources.for_trial("sensor-a", || captured + 6, read).is_err());
        assert!(sources.for_trial("unknown", || captured, read).is_err());
        assert!(sources.for_trial("sensor-a", || captured, |_, t| read(&guest.home_node, t)).is_err());
        // End the fixture's home reservation after the readback proved absence.
        let lock = WriterLock::acquire(&home.root.join("writer.lock")).unwrap();
        let mut caps = CapsJournal::open(&home.root.join("caps"), &lock).unwrap();
        let held = caps.state().records().last().unwrap().lease_id;
        caps.ended(&held, now, &lock).unwrap();
        drop(lock);
        let report = capture_with(home, &guest.target_id, ReadOnlyDump(false)).unwrap();
        let captured = captured.max(report.observed_at);
        raw.insert(home.node.clone(), spud_proto::canonical::to_vec_serialize(&report).unwrap());
        let read = |node: &str, _: &str| raw.get(node).cloned().ok_or_else(invalid);
        let fresh = || sources.for_trial("sensor-a", || captured, read);
        assert!(matches!(shadow_decision(fresh(), captured, None), Decision::AskOwner { .. }));
        assert!(matches!(shadow_decision(fresh(), captured, Some(captured - 601)), Decision::WouldAct(_)));
        let stale = sources.for_trial("sensor-a", || captured + 6, read);
        assert!(matches!(shadow_decision(stale, captured+6, Some(captured-601)), Decision::Card(c)
            if c.reasons.contains(&Reason::ContainedNotKnown) && c.reasons.contains(&Reason::CapNotKnown)));
        sources.nodes.remove(&other.home_node);
        assert!(sources.for_trial("sensor-a", || captured, read).is_err());
        let absent_lock = directory.path().join("missing.lock");
        assert!(WriterLock::observe(&absent_lock).is_err());
        assert!(!absent_lock.exists());
        // A torn journal refuses before returning a new timestamp.
        let p = profiles.first().unwrap();
        write(&p.root.join("intents/1.intent"), b"torn").unwrap();
        assert!(capture_with(p, &guest.target_id, ReadOnlyDump(false)).is_err());
    }
}
