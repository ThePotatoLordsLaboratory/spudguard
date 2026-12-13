//! Exact signed file preconditions. These never grant admission or qualification.
use crate::{
    catalogue::TypedAction,
    execution::{Host, Result, Step},
    proposal::Action,
};
use spud_proto::{Rejected, types::remediation::FileBinding};

/// Check correspondence with existing scalar parameters and cited facts.
pub fn check(action: &Action, facts: &crate::facts::FactSet) -> Result<()> {
    let Some(binding) = &action.file_binding else { return Ok(()) };
    let typed = TypedAction::from_params(action.verb, &action.params)?;
    let valid = match (binding, &typed) {
        (FileBinding::DisableUnit {path, before, links}, TypedAction::DisableUnit {name, unit_path, unit_sha256, ..}) => {
            path == unit_path && path.rsplit('/').next() == Some(name.as_str()) && before == unit_sha256 && links.len() <= 128
                && links.iter().all(|l| crate::text::canonical_abs_path(&l.path).is_ok() && l.target.len() <= 4096)
                && links.windows(2).all(|w| w.first().map(|l| &l.path) < w.get(1).map(|l| &l.path))
        }
        (FileBinding::RemoveAuthorizedKey {path, line, mode, ..}, TypedAction::RemoveAuthorizedKey {path: p, fingerprint}) => {
            path == p && *mode <= 0o777 && facts.iter().any(|f| action.evidence.contains(&crate::proposal::EvidenceRef::Fact(f.alias))
                && matches!(&f.body, crate::facts::FactBody::AuthorizedKey(k) if k.path == *path && k.fingerprint == *fingerprint && k.line_sha256 == *line))
        }
        (FileBinding::LockLocalAccount {account, entries}, TypedAction::LockLocalAccount {account: a}) => {
            account == a && entries.len() >= 2 && entries.len() <= 4
                && entries.iter().any(|e| e.path == "/etc/passwd") && entries.iter().any(|e| e.path == "/etc/shadow")
                && entries.iter().all(|e| matches!(e.path.as_str(), "/etc/passwd" | "/etc/shadow" | "/etc/group" | "/etc/gshadow"))
                && entries.iter().enumerate().all(|(i,e)| !entries.iter().take(i).any(|p| p.path == e.path))
        }
        (FileBinding::Config {path, before, content, length, mode, ..}, TypedAction::RevertConfigFromBaseline {path: p, expected_current_sha256, ..}) => {
            path == p && before == expected_current_sha256 && *length <= 65536 && *mode <= 0o777 && baseline(action, facts, path, content)
        }
        (FileBinding::Config {path, content, length, mode, ..}, TypedAction::DeployReviewedConfig {path: p, ..}) => {
            path == p && *length <= 65536 && *mode <= 0o777 && baseline(action, facts, path, content)
        }
        _ => false,
    };
    if valid { Ok(()) } else { Err(Rejected::new("file_binding_mismatch")) }
}
fn baseline(action: &Action, facts: &crate::facts::FactSet, path: &str, digest: &spud_proto::Sha256Hex) -> bool {
    facts.iter().any(|f| action.bindings.get(if action.verb == crate::Verb::DeployReviewedConfig {"artifact_ref"} else {"baseline_ref"}).is_some_and(|b| b.alias == f.alias) && f.assurance.is_outside_guest() && action.evidence.contains(&crate::proposal::EvidenceRef::Fact(f.alias)) && matches!(&f.body, crate::facts::FactBody::BaselineRef(b) if b.path.as_deref() == Some(path) && b.sha256.as_ref() == Some(digest)))
}
/// Prepare an exact replacement. All reads precede the first target effect.
pub fn prepare(host: &mut dyn Host, binding: &FileBinding) -> Result<Step> {
    if matches!(binding, FileBinding::DisableUnit { .. }) {
        return host.unit_prepare(binding);
    }
    if let FileBinding::LockLocalAccount { account, entries } = binding {
        return prepare_account(host, account, entries);
    }
    let (path, before, uid, gid, mode) = match binding {
        FileBinding::RemoveAuthorizedKey { path, before, uid, gid, mode, .. }
        | FileBinding::Config { path, before, uid, gid, mode, .. } => (path, before, uid, gid, mode),
        _ => return Err(Rejected::new("human_task_required")),
    };
    let verb = if matches!(binding, FileBinding::Config { .. }) {
        crate::Verb::DeployReviewedConfig
    } else {
        crate::Verb::RemoveAuthorizedKey
    };
    crate::paths::check_path(verb, path, None)?;
    let object = host.read_for(verb, path)?.ok_or(Rejected::new("precondition_missing"))?;
    crate::execution::require_regular(&object)?;
    if spud_proto::digest::sha256_hex(&object.bytes) != *before
        || object.uid != *uid
        || object.gid != *gid
        || object.mode & 0o7777 != *mode
    {
        return Err(Rejected::new("precondition_changed"));
    }
    let after = match binding {
        FileBinding::Config { content, length, .. } => {
            let bytes = host.artifact(content)?;
            if bytes.len() as u64 != *length || spud_proto::digest::sha256_hex(&bytes) != *content {
                return Err(Rejected::new("artifact_mismatch"));
            }
            bytes
        }
        FileBinding::RemoveAuthorizedKey { line, .. } => {
            let mut count = 0;
            let mut bytes = Vec::new();
            for part in object.bytes.split_inclusive(|b| *b == b'\n') {
                if spud_proto::digest::sha256_hex(part) == *line {
                    count += 1;
                } else {
                    bytes.extend_from_slice(part);
                }
            }
            if count != 1 {
                return Err(Rejected::new("key_line_ambiguous"));
            }
            bytes
        }
        _ => return Err(Rejected::new("human_task_required")),
    };
    Ok(Step { unit: None, path: path.clone(), before: object, after: Some(after), verb: Some(verb) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::{self, Journal, Object, Phase, RecordingHost};
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };
    fn journal(host: &dyn Host, step: Step) -> Journal {
        let (root_device, root_inode) = host.identity().unwrap();
        Journal {
            proposal: spud_proto::Sha256Hex::zero(),
            root_device,
            root_inode,
            steps: vec![step],
            phase: Phase::Prepared,
            cursor: 0,
        }
    }
    #[test]
    fn confined_key_and_config_apply_verify_restart_and_exact_inverse() {
        for verb in
            [crate::Verb::RemoveAuthorizedKey, crate::Verb::DeployReviewedConfig, crate::Verb::RevertConfigFromBaseline]
        {
            let config = verb != crate::Verb::RemoveAuthorizedKey;
            let root = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
            let path = if config { "/etc/fixture.conf" } else { "/home/example/.ssh/authorized_keys" };
            let file = root.path().join(path.trim_start_matches('/'));
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, b"keep\nremove\n").unwrap();
            let m = fs::metadata(&file).unwrap();
            let before = spud_proto::digest::sha256_hex(b"keep\nremove\n");
            let binding = if config {
                let content = spud_proto::digest::sha256_hex(b"reviewed\n");
                let dir = root.path().join(".spud-artifacts");
                fs::create_dir(&dir).unwrap();
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
                fs::write(dir.join(content.as_str()), b"reviewed\n").unwrap();
                fs::set_permissions(dir.join(content.as_str()), fs::Permissions::from_mode(0o600)).unwrap();
                FileBinding::Config {
                    path: path.into(),
                    before,
                    content,
                    length: 9,
                    uid: m.uid(),
                    gid: m.gid(),
                    mode: m.mode() & 0o7777,
                }
            } else {
                FileBinding::RemoveAuthorizedKey {
                    path: path.into(),
                    before,
                    line: spud_proto::digest::sha256_hex(b"remove\n"),
                    uid: m.uid(),
                    gid: m.gid(),
                    mode: m.mode() & 0o7777,
                }
            };
            let mut host = crate::confined::Confined::open(root.path()).unwrap();
            let mut wrong = binding.clone();
            match &mut wrong {
                FileBinding::Config { before, .. } | FileBinding::RemoveAuthorizedKey { before, .. } => {
                    *before = spud_proto::Sha256Hex::zero()
                }
                _ => unreachable!(),
            }
            assert!(prepare(&mut host, &wrong).is_err());
            assert_eq!(fs::read(&file).unwrap(), b"keep\nremove\n");
            assert!(host.load().unwrap().is_none());
            if config {
                let mut wrong = binding.clone();
                if let FileBinding::Config { length, .. } = &mut wrong {
                    *length += 1;
                }
                assert!(prepare(&mut host, &wrong).is_err());
            } else {
                let mut wrong = binding.clone();
                if let FileBinding::RemoveAuthorizedKey { line, .. } = &mut wrong {
                    *line = spud_proto::Sha256Hex::zero();
                }
                assert!(prepare(&mut host, &wrong).is_err());
            }
            let mut step = prepare(&mut host, &binding).unwrap();
            step.verb = Some(verb);
            let original = step.before.clone();
            let mut j = journal(&host, step);
            host.save(&j).unwrap();
            execution::run(&mut host, &mut j).unwrap();
            execution::verify(&mut host).unwrap();
            drop(host);
            let mut host = crate::confined::Confined::open(root.path()).unwrap();
            execution::recover(&mut host).unwrap();
            assert_eq!(fs::read(&file).unwrap(), if config { b"reviewed\n".as_slice() } else { b"keep\n".as_slice() });
            execution::rollback(&mut host).unwrap();
            execution::rollback(&mut host).unwrap();
            assert_eq!(host.read_for(verb, path).unwrap().unwrap(), original);
        }
    }
    #[test]
    fn replacement_every_journal_and_effect_boundary_recovers() {
        let fixture = || {
            let mut host = RecordingHost::default();
            let path = "/home/example/.ssh/authorized_keys";
            let before =
                Object { device: 1, inode: 5, mode: 0o100600, uid: 0, gid: 0, bytes: b"keep\nremove\n".to_vec() };
            host.files.insert(path.into(), before.clone());
            let step = Step {
                unit: None,
                path: path.into(),
                before,
                after: Some(b"keep\n".to_vec()),
                verb: Some(crate::Verb::RemoveAuthorizedKey),
            };
            let j = journal(&host, step);
            (host, j)
        };
        let (mut h, mut j) = fixture();
        h.save(&j).unwrap();
        execution::run(&mut h, &mut j).unwrap();
        let points = h.points;
        for point in 1..=points {
            let (mut h, mut j) = fixture();
            let original = h.files.clone();
            h.fail_at = Some(point);
            assert!(h.save(&j).and_then(|()| execution::run(&mut h, &mut j)).is_err());
            execution::recover(&mut h).unwrap();
            if h.journal.as_ref().is_some_and(|j| j.phase == Phase::Applied) {
                execution::verify(&mut h).unwrap();
                execution::rollback(&mut h).unwrap();
            }
            assert_eq!(h.files, original);
        }
        let (mut h, mut j) = fixture();
        h.save(&j).unwrap();
        execution::run(&mut h, &mut j).unwrap();
        h.points = 0;
        execution::rollback(&mut h).unwrap();
        for point in 1..=h.points {
            let (mut h, mut j) = fixture();
            let original = h.files.clone();
            h.save(&j).unwrap();
            execution::run(&mut h, &mut j).unwrap();
            h.points = 0;
            h.fail_at = Some(point);
            assert!(execution::rollback(&mut h).is_err());
            execution::recover(&mut h).unwrap();
            if h.journal.as_ref().is_some_and(|j| j.phase == Phase::Applied) {
                execution::verify(&mut h).unwrap();
                execution::rollback(&mut h).unwrap();
            }
            assert_eq!(h.files, original);
        }
    }
}

/// The general database-path denial protects identities and authentication state.
/// This sole adapter reads exact signed entries and replaces only one password field.
fn prepare_account(
    host: &mut dyn Host,
    account: &str,
    entries: &[spud_proto::types::remediation::AccountEntry],
) -> Result<Step> {
    crate::text::account_name(account)?;
    if account == "root" || entries.len() < 2 || entries.len() > 4 {
        return Err(Rejected::new("account_binding_required"));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut shadow = None;
    for e in entries {
        if !matches!(e.path.as_str(), "/etc/passwd" | "/etc/shadow" | "/etc/group" | "/etc/gshadow")
            || !seen.insert(e.path.as_str())
        {
            return Err(Rejected::new("account_database_path"));
        }
        let o = host.read_for(crate::Verb::LockLocalAccount, &e.path)?.ok_or(Rejected::new("precondition_missing"))?;
        crate::execution::require_regular(&o)?;
        if spud_proto::digest::sha256_hex(&o.bytes) != e.file_sha256 {
            return Err(Rejected::new("precondition_changed"));
        }
        let matches: Vec<_> = o
            .bytes
            .split_inclusive(|b| *b == b'\n')
            .filter(|line| line.split(|b| *b == b':').next() == Some(account.as_bytes()))
            .collect();
        let [entry] = matches.as_slice() else {
            return Err(Rejected::new("account_entry_changed"));
        };
        if spud_proto::digest::sha256_hex(entry) != e.entry_sha256 {
            return Err(Rejected::new("account_entry_changed"));
        }
        let fields: Vec<_> = entry.split(|b| *b == b':').collect();
        if e.path == "/etc/passwd" {
            let uid = fields
                .get(2)
                .and_then(|s| std::str::from_utf8(s).ok())
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or(Rejected::new("account_entry_changed"))?;
            if uid < 1000 {
                return Err(Rejected::new("protected_account"));
            }
        }
        if e.path == "/etc/shadow" {
            if fields.len() != 9 {
                return Err(Rejected::new("account_entry_changed"));
            }
            let mut after = Vec::new();
            for line in o.bytes.split_inclusive(|b| *b == b'\n') {
                if line == *entry {
                    let pos = line.iter().position(|b| *b == b':').ok_or(Rejected::new("account_entry_changed"))? + 1;
                    after.extend_from_slice(line.get(..pos).ok_or(Rejected::new("account_entry_changed"))?);
                    after.push(b'!');
                    after.extend_from_slice(line.get(pos..).ok_or(Rejected::new("account_entry_changed"))?);
                } else {
                    after.extend_from_slice(line);
                }
            }
            shadow = Some(Step {
                unit: None,
                path: e.path.clone(),
                before: o,
                after: Some(after),
                verb: Some(crate::Verb::LockLocalAccount),
            });
        }
    }
    if !seen.contains("/etc/passwd") {
        return Err(Rejected::new("account_binding_required"));
    }
    shadow.ok_or(Rejected::new("account_binding_required"))
}

#[cfg(test)]
mod account_tests {
    use super::*;
    use crate::{
        confined::Confined,
        execution::{self, Journal, Phase},
    };
    use std::{fs, os::unix::fs::PermissionsExt};
    #[test]
    fn account_exact_field_preserves_other_bytes_metadata_and_inverse() {
        let root = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        fs::create_dir(root.path().join("etc")).unwrap();
        let passwd = b"root:x:0:0::/root:/bin/sh\nfixture:x:1001:1001::/home/example:/bin/sh\n";
        let shadow = b"root:!:1:0:9:7:::\nfixture:synthetic-marker:1:0:9:7:::\nother:!:2:0:9:7:::";
        fs::write(root.path().join("etc/passwd"), passwd).unwrap();
        fs::write(root.path().join("etc/shadow"), shadow).unwrap();
        fs::set_permissions(root.path().join("etc/shadow"), fs::Permissions::from_mode(0o640)).unwrap();
        let mut h = Confined::open(root.path()).unwrap();
        let entries = [("/etc/passwd", passwd.as_slice()), ("/etc/shadow", shadow.as_slice())]
            .into_iter()
            .map(|(path, bytes)| spud_proto::types::remediation::AccountEntry {
                path: path.into(),
                file_sha256: spud_proto::digest::sha256_hex(bytes),
                entry_sha256: spud_proto::digest::sha256_hex(
                    bytes.split_inclusive(|b| *b == b'\n').find(|l| l.starts_with(b"fixture:")).unwrap(),
                ),
            })
            .collect();
        let binding = FileBinding::LockLocalAccount { account: "fixture".into(), entries };
        let mut wrong = binding.clone();
        if let FileBinding::LockLocalAccount { entries, .. } = &mut wrong {
            entries[1].entry_sha256 = spud_proto::Sha256Hex::zero();
        }
        assert!(prepare(&mut h, &wrong).is_err());
        assert_eq!(fs::read(root.path().join("etc/shadow")).unwrap(), shadow);
        let s = prepare(&mut h, &binding).unwrap();
        let before = s.before.clone();
        let (root_device, root_inode) = h.identity().unwrap();
        let mut j = Journal {
            proposal: spud_proto::Sha256Hex::zero(),
            root_device,
            root_inode,
            steps: vec![s],
            phase: Phase::Prepared,
            cursor: 0,
        };
        h.save(&j).unwrap();
        execution::run(&mut h, &mut j).unwrap();
        execution::verify(&mut h).unwrap();
        assert_eq!(
            fs::read(root.path().join("etc/shadow")).unwrap(),
            b"root:!:1:0:9:7:::\nfixture:!synthetic-marker:1:0:9:7:::\nother:!:2:0:9:7:::"
        );
        assert_eq!(fs::read(root.path().join("etc/passwd")).unwrap(), passwd);
        execution::rollback(&mut h).unwrap();
        assert_eq!(h.read_for(crate::Verb::LockLocalAccount, "/etc/shadow").unwrap().unwrap(), before);
        assert!(h.read("/etc/shadow").is_err());
    }
}
