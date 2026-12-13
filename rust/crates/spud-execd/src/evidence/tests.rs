use super::*;
use spud_proto::digest::sha256_hex;

fn request() -> Request {
    Request {
        case_id: CaseId::new_v4(),
        target_id: "fixture".into(),
        containment_id: LeaseId::new_v4(),
        probe_id: "cron".into(),
        files: vec!["etc/cron.d/example".into()],
        source: (1, 2),
        destination: (1, 3),
    }
}

fn metadata(path: &str, size: usize) -> Value {
    Value::Object(map_of([
        ("path", Value::from(path)),
        ("file_sha256", sha256_hex(b"input").as_str().into()),
        ("bytes", size.into()),
        ("uid", 1.into()),
        ("gid", 1.into()),
        ("mode", 0o644.into()),
        ("mtime", 11.into()),
    ]))
}

#[test]
fn signed_scope_is_one_fixed_probe_and_canonical_bounded_members() {
    let r = request();
    let original = r.digest().unwrap();
    for path in [
        "",
        "/etc/cron.d/example",
        "etc/cron.d/.",
        "etc/cron.d/..",
        "etc//cron.d/example",
        "etc/cron.d/../shadow",
        "etc/cron.d/foo/bar",
        "etc/cron.d/foo\0",
        "etc/cron.d/spud-agent",
        "etc/cron.d/sg-test",
        "proc/loadavg",
        "etc/shadow",
    ] {
        let bad = Request { files: vec![path.into()], ..r.clone() };
        assert!(bad.digest().is_err(), "{path:?}");
    }
    let mut varied = r.clone();
    varied.probe_id = "process_list".into();
    assert!(varied.digest().is_err());
    varied.probe_id = "cron".into();
    varied.files.push(r.files[0].clone());
    assert!(varied.digest().is_err());
    varied.files[1] = "etc/cron.d/a".to_owned();
    assert!(varied.digest().is_err());
    varied.files.clear();
    assert!(varied.digest().is_err());
    varied.files = (0..=MAX_FILES).map(|n| format!("etc/cron.d/file-{n:02}")).collect();
    assert_eq!(varied.digest().unwrap_err(), LIMIT);
    for different in [
        Request { target_id: "other".into(), ..r.clone() },
        Request { case_id: CaseId::new_v4(), ..r.clone() },
        Request { containment_id: LeaseId::new_v4(), ..r.clone() },
        Request { files: vec!["etc/cron.d/b".into()], ..r.clone() },
        Request { source: (1, 4), ..r.clone() },
        Request { destination: (1, 5), ..r.clone() },
    ] {
        assert_ne!(original, different.digest().unwrap());
    }
}

#[test]
fn anchored_verification_checks_entries_manifest_receipt_and_scope() {
    let r = request();
    let approval = sha256_hex(b"approved");
    let id = ReceiptId::new_v4();
    let (record, receipt) = seal(&r, &approval, 123, id, vec![metadata(&r.files[0], 5)]).unwrap();
    let anchor = receipt.digest().unwrap();
    assert_eq!(verify(&r, &approval, &anchor, &record).unwrap(), receipt);
    assert_eq!(receipt.inputs_sha256, r.digest().unwrap());
    assert_eq!(receipt.manifest_digest.as_ref(), Some(&approval));
    assert_eq!(receipt.details["result_sealed"], Value::from(true));
    assert_eq!(receipt.kind, "collect_evidence");
    let decoded = strict::parse(&record, &LIMITS).unwrap();
    let bundle = decoded.get("bundle").unwrap();
    assert_eq!(receipt.captured_output_sha256, Some(digest_value(bundle)));
    let item = &bundle.get("entries").unwrap().as_array().unwrap()[0];
    assert_eq!(item.get("entry_sha256").unwrap().as_str(), Some(digest_value(item.get("metadata").unwrap()).as_str()));
    let text = std::str::from_utf8(&record).unwrap();
    let changed = text.replace(r#""bytes":5"#, r#""bytes":6"#);
    assert!(decode(&r, &approval, changed.as_bytes()).is_err());
    for before in [
        item.get("entry_sha256").unwrap().as_str().unwrap().to_owned(),
        receipt.captured_output_sha256.as_ref().unwrap().to_string(),
        anchor.to_string(),
    ] {
        let changed = text.replace(&before, Sha256Hex::zero().as_str());
        assert!(decode(&r, &approval, changed.as_bytes()).is_err());
    }
    assert!(decode(&r, &sha256_hex(b"other"), &record).is_err());
    assert!(decode(&request(), &approval, &record).is_err());
    let (forged, _) = seal(&r, &approval, 123, id, vec![metadata(&r.files[0], 6)]).unwrap();
    assert!(verify(&r, &approval, &anchor, &forged).is_err());
    assert!(decode(&r, &approval, &vec![b' '; MAX_BYTES + 1]).is_err());
}

#[test]
fn source_budgets_are_aggregate_and_per_member() {
    let mut r = request();
    let approval = sha256_hex(b"approved");
    let id = ReceiptId::new_v4();
    let oversized = metadata(&r.files[0], MAX_FILE_BYTES + 1);
    assert_eq!(seal(&r, &approval, 10, id, vec![oversized]).unwrap_err(), LIMIT);
    r.files = (0..MAX_FILES).map(|n| format!("etc/cron.d/file-{n:02}")).collect();
    let mut fields: Vec<_> = r.files.iter().map(|p| metadata(p, MAX_BYTES / MAX_FILES)).collect();
    let (bytes, receipt) = seal(&r, &approval, 10, id, fields.clone()).unwrap();
    assert_eq!(receipt.details["source_bytes"], Value::from(MAX_BYTES));
    assert_eq!(decode(&r, &approval, &bytes).unwrap(), receipt);
    fields[0] = metadata(&r.files[0], MAX_BYTES / MAX_FILES + 1);
    assert_eq!(seal(&r, &approval, 10, id, fields).unwrap_err(), LIMIT);
}

#[cfg(all(feature = "store", target_os = "linux", target_env = "gnu"))]
mod offline {
    use super::*;
    use std::{
        fs::{self, Permissions},
        os::unix::fs::{MetadataExt, PermissionsExt, symlink},
        path::{Path, PathBuf},
    };

    fn mode(path: &Path, bits: u32) {
        fs::set_permissions(path, Permissions::from_mode(bits)).unwrap();
    }

    fn identity(path: &Path) -> (u64, u64) {
        let m = fs::metadata(path).unwrap();
        (m.dev(), m.ino())
    }

    struct Fixture {
        _base: tempfile::TempDir,
        source: PathBuf,
        output: PathBuf,
        request: Request,
        approval: Sha256Hex,
    }

    impl Fixture {
        fn new() -> Self {
            let base = tempfile::tempdir().unwrap();
            let source = base.path().join("snapshot");
            let output = base.path().join("evidence");
            fs::create_dir_all(source.join("etc/cron.d")).unwrap();
            fs::create_dir(&output).unwrap();
            mode(&source, 0o700);
            mode(&output, 0o700);
            let request = Request { source: identity(&source), destination: identity(&output), ..request() };
            fs::write(source.join(&request.files[0]), b"never exported").unwrap();
            Self { _base: base, source, output, request, approval: sha256_hex(b"approval") }
        }

        fn paths(&self) -> Paths<'_> {
            Paths { source_root: &self.source, evidence_dir: &self.output }
        }

        fn file(&self) -> PathBuf {
            self.source.join(&self.request.files[0])
        }

        fn record(&self) -> PathBuf {
            self.output.join(format!("collect-{}.json", self.approval))
        }

        fn run(&self) -> Result<Receipt, Rejected> {
            collect(&self.request, self.paths(), &self.approval, || Ok(100))
        }

        fn empty(&self) {
            assert_eq!(fs::read_dir(&self.output).unwrap().count(), 0);
        }
    }

    #[test]
    fn dry_run_isolated_apply_private_and_retry_never_reprobes() {
        let f = Fixture::new();
        let before = identity(&f.file());
        dry_run(&f.request, f.paths()).unwrap();
        f.empty();
        let receipt = f.run().unwrap();
        assert_eq!(identity(&f.file()), before);
        assert_eq!(fs::read(f.file()).unwrap(), b"never exported");
        let m = fs::metadata(f.record()).unwrap();
        assert_eq!((m.mode() & 0o7777, m.nlink(), m.uid()), (0o600, 1, spud_store::fs::current_uid()));
        let data = fs::read(f.record()).unwrap();
        let text = std::str::from_utf8(&data).unwrap();
        assert!(!text.contains("never exported"));
        assert!(text.contains(sha256_hex(b"never exported").as_str()));
        assert_eq!(verify(&f.request, &f.approval, &receipt.digest().unwrap(), &data).unwrap(), receipt);
        let record_id = identity(&f.record());
        fs::remove_dir_all(&f.source).unwrap();
        let anchor = receipt.digest().unwrap();
        let replay = || read_receipt(&f.request, f.paths(), &f.approval, &anchor);
        assert_eq!(replay().unwrap(), receipt);
        assert_eq!(replay().unwrap(), receipt);
        assert!(read_receipt(&f.request, f.paths(), &f.approval, &sha256_hex(b"wrong anchor")).is_err());
        assert!(f.run().is_err()); // no second writer, even for an intact record
        assert_eq!(identity(&f.record()), record_id);
        assert_eq!(fs::read(f.record()).unwrap(), data);
        assert_eq!(fs::read_dir(&f.output).unwrap().count(), 1);
        mode(&f.record(), 0o644);
        assert!(f.run().is_err());
        assert!(replay().is_err());
        mode(&f.record(), 0o600);
        let (resealed, _) =
            seal(&f.request, &f.approval, 100, receipt.receipt_id, vec![metadata(&f.request.files[0], 2)]).unwrap();
        fs::write(f.record(), resealed).unwrap();
        assert!(replay().is_err());
        assert!(f.run().is_err());
        fs::write(f.record(), b"corrupted").unwrap();
        assert!(replay().is_err());
        assert!(f.run().is_err());
        assert_eq!(fs::read(f.record()).unwrap(), b"corrupted");
    }

    #[test]
    fn missing_or_nonprivate_directory_or_wrong_pin_refuses() {
        let mut f = Fixture::new();
        for path in [&f.source, &f.output] {
            mode(path, 0o755);
            assert!(f.run().is_err());
            mode(path, 0o700);
        }
        f.request.source.1 += 1;
        assert!(f.run().is_err());
        f.request.source = identity(&f.source);
        f.request.destination.1 += 1;
        assert!(f.run().is_err());
        f.request.destination = identity(&f.output);
        f.empty();
        let nested = f.source.join("evidence");
        fs::create_dir(&nested).unwrap();
        mode(&nested, 0o700);
        let request = Request { destination: identity(&nested), ..f.request.clone() };
        assert!(dry_run(&request, Paths { evidence_dir: &nested, ..f.paths() }).is_err());
        fs::remove_dir(&f.output).unwrap();
        assert!(f.run().is_err());
        assert!(!f.output.exists());
    }

    #[test]
    fn no_links_and_no_overwrite_even_when_a_destination_appears_during_staging() {
        let f = Fixture::new();
        let saved = f.source.join("original");
        fs::rename(f.file(), &saved).unwrap();
        symlink(&saved, f.file()).unwrap();
        assert!(f.run().is_err());
        fs::remove_file(f.file()).unwrap();
        fs::hard_link(&saved, f.file()).unwrap();
        assert!(f.run().is_err());
        fs::remove_file(&saved).unwrap();
        f.empty();
        let mut calls = 0;
        let race = collect(&f.request, f.paths(), &f.approval, || {
            calls += 1;
            if calls == 3 {
                fs::write(f.record(), b"retained").unwrap();
            }
            Ok(100)
        });
        assert!(race.is_err());
        assert_eq!(fs::read(f.record()).unwrap(), b"retained");
        assert_eq!(fs::read_dir(&f.output).unwrap().count(), 1);
        fs::remove_file(f.record()).unwrap();
        symlink(f.file(), f.record()).unwrap();
        assert!(f.run().is_err());
        assert_eq!(fs::read(f.file()).unwrap(), b"never exported");
    }

    #[test]
    fn expiry_or_symlink_swap_after_probing_discards_unpublished_file() {
        for stop in 1..=4 {
            let f = Fixture::new();
            let mut calls = 0;
            let result = collect(&f.request, f.paths(), &f.approval, || {
                calls += 1;
                if calls == stop {
                    return Err(Rejected::new("lease_expired"));
                }
                Ok(100)
            });
            assert_eq!(result.unwrap_err().code(), "lease_expired");
            f.empty();
        }
        for stop in [3, 4] {
            for path in [Path::new("etc"), Path::new("etc/cron.d/example")] {
                let f = Fixture::new();
                let member = f.source.join(path);
                let saved = f.source.join("kept");
                let mut calls = 0;
                let result = collect(&f.request, f.paths(), &f.approval, || {
                    calls += 1;
                    if calls == stop {
                        fs::rename(&member, &saved).unwrap();
                        symlink(&saved, &member).unwrap();
                    }
                    Ok(100)
                });
                assert!(result.is_err());
                f.empty();
            }
        }
    }

    #[test]
    fn same_length_staging_corruption_is_never_published() {
        let f = Fixture::new();
        let mut calls = 0;
        let result = collect(&f.request, f.paths(), &f.approval, || {
            calls += 1;
            if calls == 3 {
                let staged = fs::read_dir(&f.output).unwrap().next().unwrap().unwrap().path();
                let mut bytes = fs::read(&staged).unwrap();
                bytes[0] ^= 1;
                fs::write(staged, bytes).unwrap();
            }
            Ok(100)
        });
        assert!(result.is_err());
        f.empty();
    }

    #[test]
    fn output_swap_cannot_redirect_publication() {
        for stop in [3, 4] {
            let f = Fixture::new();
            let kept = f.output.with_file_name("kept");
            let mut calls = 0;
            let result = collect(&f.request, f.paths(), &f.approval, || {
                calls += 1;
                if calls == stop {
                    fs::rename(&f.output, &kept).unwrap();
                    symlink(&kept, &f.output).unwrap();
                }
                Ok(100)
            });
            assert!(result.is_err());
            assert_eq!(fs::read_dir(&kept).unwrap().count(), 0);
        }
    }

    #[test]
    fn over_budget_snapshot_is_refused_before_publication() {
        let mut f = Fixture::new();
        fs::File::create(f.file()).unwrap().set_len(MAX_FILE_BYTES as u64 + 1).unwrap();
        assert_eq!(f.run().unwrap_err(), LIMIT);
        f.request.files.clear();
        for n in 0..=MAX_BYTES / MAX_FILE_BYTES {
            let path = format!("etc/cron.d/file-{n:02}");
            fs::File::create(f.source.join(&path)).unwrap().set_len(MAX_FILE_BYTES as u64).unwrap();
            f.request.files.push(path);
        }
        assert_eq!(dry_run(&f.request, f.paths()).unwrap_err(), LIMIT);
        assert_eq!(f.run().unwrap_err(), LIMIT);
        f.empty();
    }

    #[test]
    fn staged_process_and_socket_counts_include_no_input_text() {
        for (probe, path, sample, expected) in [
            ("processes", "proc/loadavg", "0.02 0.07 0.05 3/123 99999", r#""runnable":3"#),
            ("processes", "proc/stat", "cpu 99999\nprocs_running 2\nprocs_blocked 4\n", r#""blocked":4"#),
            ("listeners", "proc/net/tcp", "sl local remote st\n0: 99999 remote 0A\n1: a b 01\n", r#""listening":1"#),
            ("listeners", "proc/net/udp6", "sl local remote st\n0: 99999 remote 07\n", r#""unconnected":1"#),
        ] {
            let mut f = Fixture::new();
            f.request.probe_id = probe.to_owned();
            f.request.files = vec![path.to_owned()];
            fs::create_dir_all(f.file().parent().unwrap()).unwrap();
            fs::write(f.file(), b"not a snapshot").unwrap();
            assert!(f.run().is_err());
            f.empty();
            fs::write(f.file(), sample).unwrap();
            f.run().unwrap();
            let record = fs::read_to_string(f.record()).unwrap();
            assert!(record.contains(expected));
            assert!(!record.contains(" 99999"));
        }
    }
}
