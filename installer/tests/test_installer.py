"""Synthetic signed packages. No network, real system writes, account or service operations."""
import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import stat
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parents[1]
REPO = HERE.parent
spec = importlib.util.spec_from_file_location("payload", HERE / "install_payload.py")
payload = importlib.util.module_from_spec(spec)
spec.loader.exec_module(payload)


def unit(name):
    if name == payload.UPDATE_CHECK_TIMER:
        return b"[Timer]\nUnit=spudguard-update-check.service\n"
    if name.endswith(".timer"):
        return b"[Timer]\nUnit=spudguard-shadow-backup.service\n"
    user = "spudguard-shadow"
    exe = "/usr/local/libexec/spudguard/spudd follow"
    extra = ""
    if name == "spud-agent.service":
        user = "spudguard-agent"
        exe = "/usr/local/bin/spud-agent --config /etc/spudguard/agent.toml"
    elif name == "spudguard-gateway.service":
        user = "spudguard-gateway"
        exe = "/usr/local/libexec/spudguard/spudd gateway"
    elif name == payload.LIVE:
        exe = "/usr/local/libexec/spudguard/spudd console --config /etc/spudguard-shadow/console.toml"
        extra = "ReadWritePaths=/var/lib/spudguard-shadow\n"
    elif name == payload.UPDATE_CHECK_SERVICE:
        exe = "/usr/local/libexec/spudguard/spudctl update check --config /etc/spudguard/update.toml"
    return (
        "[Unit]\nDescription=SpudGuard operator console (loopback only)\n\n"
        f"[Service]\nUser={user}\nGroup={user}\nExecStart={exe}\n{extra}NoNewPrivileges=yes\n"
    ).encode()


def fixture():
    source = {}
    for role in payload.ROLES:
        for path in payload.mapping(role, payload.ROLE_OPTIONS[role]):
            source[path] = b"fixture\n"
    for binary in payload.ALL_BINS:
        source.setdefault(f"bin/{binary}", b"unused-bin\n")
    source["units/spudguard-execd-net.socket"] = b"unused\n"
    for path in list(source):
        if path.startswith("units/"):
            source[path] = unit(path[6:])
    return source


class Sandbox(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=HERE)
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)


class SignedInstaller(Sandbox):
    def setUp(self):
        super().setUp()
        self.release = self.base / "release files"
        self.release.mkdir(mode=0o700)
        self.name = f"spudguard-v1.1.0-{platform.machine()}-unknown-linux-gnu"
        self.archive = self.release / (self.name + ".tar.gz")
        self.sums = self.release / "SHA256SUMS"
        self.sig = self.release / "SHA256SUMS.sig"
        self.key = self.base / "test"
        self.trust = self.base / "trusted key"
        self.command("ssh-keygen", "-t", "ed25519", "-q", "-N", "", "-C", "fixture", "-f", self.key)
        self.trust.write_text("release " + self.key.with_suffix(".pub").read_text())

    def command(self, *cmd, check=True):
        return subprocess.run(cmd, check=check, text=True, capture_output=True, timeout=20,
                              cwd=self.base, stdin=subprocess.DEVNULL,
                              env={**os.environ, "TMPDIR": str(self.base)})

    def sign(self):
        self.sig.unlink(missing_ok=True)
        h = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.sums.write_text(f"{h}  {self.archive.name}\n")
        self.command("ssh-keygen", "-q", "-Y", "sign", "-n", "spudguard-release", "-f", self.key, self.sums)

    def make(self, extra=None, kind=tarfile.REGTYPE, omit=None):
        with tarfile.open(self.archive, "w:gz", format=tarfile.USTAR_FORMAT) as out:
            for rel, content in fixture().items():
                if rel == omit:
                    continue
                item = tarfile.TarInfo(f"{self.name}/{rel}")
                item.size = len(content)
                out.addfile(item, io.BytesIO(content))
            if extra:
                item = tarfile.TarInfo(extra)
                item.type = kind
                if kind == tarfile.REGTYPE:
                    item.size = 1
                    out.addfile(item, io.BytesIO(b"x"))
                else:
                    item.linkname = "../../other"
                    out.addfile(item)
        self.sign()

    def run_install(self, *opts, ok=False, trusted=None, archive=None):
        # Never run a system installation even if the suite runs under root.
        self.assertTrue("--dry-run" in opts or "--verify-only" in opts)
        result = self.command("bash", HERE / "install-spudguard.sh", "--archive",
                              archive or self.archive, "--allowed-signers", trusted or self.trust,
                              *opts, check=False)
        self.assertEqual(result.returncode == 0, ok, result.stdout + result.stderr)
        self.assertEqual(list(self.base.glob("spudguard-*")), [])
        return result

    def test_three_dry_runs_select_only_required_files_and_accept_all_14_bins(self):
        self.make()
        for role, binary, user in (("sensor", "spud-agent", "spudguard-agent"),
                                   ("manager-gateway", "spudd", "spudguard-gateway"),
                                   ("console", "spud-console", "spudguard-console")):
            with self.subTest(role=role):
                result = self.run_install("--dry-run", "--role", role, ok=True)
                self.assertIn(f"/usr/local/libexec/spudguard/{binary}", result.stdout)
                self.assertIn(user, result.stdout)
                self.assertIn("THIRD-PARTY-LICENSES.txt", result.stdout)
                for forbidden in ("sg-apply", "sg-verify", "sg-guardian", "sg-notify", "spudguard-execd"):
                    self.assertNotIn(forbidden, result.stdout)
                self.assertIn("No system changes", result.stdout)

    def test_manager_dry_run_with_optional_flags(self):
        self.make()
        result = self.run_install(
            "--dry-run", "--role", "manager-gateway",
            "--link-spudctl", "--with-fleet-sensor", "--with-update-check",
            ok=True,
        )
        self.assertIn("link /usr/local/sbin/spudctl -> /usr/local/libexec/spudguard/spudctl", result.stdout)
        self.assertIn("/opt/spudguard/build/spud-agent", result.stdout)
        self.assertIn("/opt/spudguard/build/spud-agent.service", result.stdout)
        self.assertIn("/etc/systemd/system/spudguard-update-check.timer", result.stdout)
        # Console refuses --link-spudctl; sensor refuses --with-fleet-sensor / --with-update-check.
        self.run_install("--dry-run", "--role", "console", "--link-spudctl")
        self.run_install("--dry-run", "--role", "sensor", "--with-fleet-sensor")
        self.run_install("--dry-run", "--role", "sensor", "--with-update-check")

    def test_verify_only_never_unpacks(self):
        self.archive.write_bytes(b"deliberately not tar")
        self.sign()
        result = self.run_install("--verify-only", "--identity", "release", ok=True)
        self.assertIn("No files unpacked", result.stdout)
        self.run_install("--verify-only", "--identity", "wrong")
        self.run_install("--role", "console", "--dry-run")

    def test_checksum_and_signature_before_unpacking(self):
        self.make()
        self.archive.write_bytes(b"invalid")
        result = self.run_install("--dry-run", "--role", "sensor")
        self.assertIn("digest", result.stderr)
        self.sig.write_bytes(b"invalid")
        result = self.run_install("--dry-run", "--role", "sensor")
        self.assertIn("Verification refused", result.stderr)
        self.sig.unlink()
        self.run_install("--dry-run", "--role", "sensor")

    def test_signed_unsafe_member_or_missing_notice_is_refused(self):
        for path, kind in [("/outside", tarfile.REGTYPE), (self.name + "/../../other", tarfile.REGTYPE),
                           (self.name + "/bin/spud-agent", tarfile.REGTYPE),
                           (self.name + "/bin/spud-flowd", tarfile.SYMTYPE),
                           (self.name + "/bin/spud-flowd", tarfile.LNKTYPE)]:
            with self.subTest(path=path, kind=kind):
                self.make(path, kind)
                self.run_install("--dry-run", "--role", "sensor")
                self.assertFalse((self.base / "other").exists())
        self.make(omit="THIRD-PARTY-LICENSES.txt")
        self.run_install("--dry-run", "--role", "sensor")

    def test_wrong_target_unsafe_signers_and_symlink(self):
        self.make()
        nested = self.release / "keys" / "signers"
        nested.parent.mkdir()
        nested.write_bytes(self.trust.read_bytes())
        self.run_install("--verify-only", trusted=nested)
        renamed = self.archive.with_name("wrong.tar.gz")
        self.archive.rename(renamed)
        self.run_install("--verify-only", archive=renamed)
        self.archive.symlink_to(renamed)
        self.run_install("--verify-only")

    def test_removal_preview_and_invalid_flags(self):
        result = self.command("bash", HERE / "uninstall-spudguard.sh", "--dry-run", "--role", "manager-gateway")
        self.assertIn("Retain all evidence and backups", result.stdout)
        result = self.command("bash", HERE / "install-spudguard.sh", "--dry-run", "--uninstall",
                              "--role", "manager-gateway", "--purge-data")
        self.assertIn("/var/lib/spudguard-shadow-backup", result.stdout)
        self.assertNotIn("/etc/spudguard/pki", result.stdout)
        self.run_install("--dry-run", "--role", "sensor", "--purge-data")
        self.run_install("--dry-run", "--role", "bad")
        self.run_install("--dry-run", "--uninstall", "--role", "sensor")

    def test_plain_http_and_bad_release_tag_rejected_without_download(self):
        result = self.command("bash", HERE / "install-spudguard.sh", "--verify-only", "--url",
                              "http://example.invalid/file.tar.gz", "--allowed-signers", self.trust, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("HTTPS", result.stderr)
        for bad_tag in ("../v1.1.0", "1.1.0", "v1.1.0?x=1", "v1.1.0/extra"):
            with self.subTest(bad_tag=bad_tag):
                res = self.command("bash", HERE / "install-spudguard.sh", "--verify-only",
                                   "--release", bad_tag, check=False)
                self.assertNotEqual(res.returncode, 0)

    def test_demo_flags_validation_and_unpack(self):
        self.make()
        # Bad ports and incompatible flags fail fast.
        for extra in (("--demo", "--demo-port", "80"), ("--demo", "--demo-port", "70000"),
                      ("--demo", "--role", "console"), ("--demo", "--link-spudctl")):
            res = self.command("bash", HERE / "install-spudguard.sh", "--archive", self.archive,
                               "--allowed-signers", self.trust, *extra, check=False)
            self.assertNotEqual(res.returncode, 0)
        # Valid unpack_demo extracts only bin/spud-console at mode 0700 and creates 0600 config/token.
        scratch = self.base / "demo-scratch"
        scratch.mkdir(mode=0o700)
        binary = payload.unpack_demo(self.archive, scratch)
        self.assertEqual(stat.S_IMODE(binary.lstat().st_mode), 0o700)
        cfg, tok, bind_val = payload.prepare_demo(binary, scratch, 9123)
        self.assertEqual(bind_val, "127.0.0.1:9123")
        self.assertEqual(stat.S_IMODE(cfg.lstat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(tok.lstat().st_mode), 0o600)
        self.assertEqual(len(tok.read_text().strip()), 64)
        self.assertIn('bind = "127.0.0.1:9123"', cfg.read_text())
        # Root is refused for --demo and --demo-check.
        with mock.patch.object(payload.os, "geteuid", return_value=0), self.assertRaises(payload.Refusal):
            payload.run_demo(payload.parse_args(["--demo", "--archive", str(self.archive)]), scratch)


class FileLifecycle(Sandbox):
    def setUp(self):
        super().setUp()
        root = self.base / "filesystem"
        root.mkdir()
        self.root = root
        self.inputs = {}
        for i, (item, data) in enumerate(fixture().items()):
            path = self.base / f"test-{i}"
            path.write_bytes(data)
            self.inputs[item] = path
        self.check_unit_mock = mock.Mock()
        for key, value in (("ROOT", root), ("ADMIN_UID", os.getuid()),
                           ("account", mock.Mock(return_value=(os.getuid(), os.getgid()))),
                           ("check_unit", self.check_unit_mock)):
            patcher = mock.patch.object(payload, key, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        payload.system_dir(payload.RECEIPTS, 0o700, True)

    def test_sharing_retention_and_explicit_purge(self):
        payload.change(payload.MANAGER, self.inputs, options=("link-spudctl",))
        payload.change("sensor", self.inputs, options=("link-spudctl",))
        binary = self.root / payload.BIN / "spudctl"
        link = self.root / payload.SPUDCTL_LINK_REL
        self.assertTrue(link.is_symlink())
        self.assertEqual(os.readlink(link), payload.SPUDCTL_LINK_TARGET)
        backup = self.root / "var/lib/spudguard-shadow-backup/example"
        backup.write_text("keep")
        state = self.root / "var/lib/spudguard-agent/evidence"
        state.write_text("local")
        key = self.root / "etc/spudguard/pki/device.key"
        key.write_text("fixture")
        payload.change(payload.MANAGER)
        # Both binary and symlink stay because sensor still claims them.
        self.assertTrue(binary.exists())
        self.assertTrue(link.is_symlink())
        self.assertEqual(backup.read_text(), "keep")
        payload.change("sensor", purge=True)
        self.assertFalse(binary.exists())
        self.assertFalse(link.is_symlink())
        self.assertFalse(state.exists())
        self.assertEqual(key.read_text(), "fixture")
        self.assertEqual(backup.read_text(), "keep")

    def test_fleet_sensor_and_update_check_lifecycle(self):
        opts = ("link-spudctl", "with-fleet-sensor", "with-update-check")
        payload.change(payload.MANAGER, self.inputs, options=opts)
        # check_unit must NOT be called for /opt/spudguard/build/spud-agent.service.
        checked_units = [call.args[0] for call in self.check_unit_mock.call_args_list]
        self.assertNotIn("spud-agent.service", checked_units)
        self.assertIn("spudguard-update-check.service", checked_units)
        self.assertIn("spudguard-update-check.timer", checked_units)
        self.assertTrue((self.root / "opt/spudguard/build/spud-agent").is_file())
        self.assertTrue((self.root / "opt/spudguard/build/spud-agent.service").is_file())
        self.assertTrue((self.root / "var/lib/spudguard-shadow-reports").is_dir())
        # Uninstall removes optional files, symlink, and (with purge) reports dir.
        payload.change(payload.MANAGER, purge=True)
        self.assertFalse((self.root / "opt/spudguard/build/spud-agent").exists())
        self.assertFalse((self.root / "opt/spudguard/build/spud-agent.service").exists())
        self.assertFalse((self.root / payload.SPUDCTL_LINK_REL).is_symlink())
        self.assertFalse((self.root / "var/lib/spudguard-shadow-reports").exists())

    def test_refuse_tampered_symlink_or_receipt_options(self):
        payload.change("sensor", self.inputs, options=("link-spudctl",))
        link = self.root / payload.SPUDCTL_LINK_REL
        link.unlink()
        link.symlink_to("/bin/true")
        with self.assertRaises(payload.Refusal):
            payload.change("sensor")
        # Restore valid symlink, then tamper receipt with an arbitrary file path.
        link.unlink()
        link.symlink_to(payload.SPUDCTL_LINK_TARGET)
        rec = payload.receipt_path("sensor")
        data = json.loads(rec.read_text())
        data["files"]["etc/passwd"] = "0" * 64
        rec.write_text(json.dumps(data))
        with self.assertRaises(payload.Refusal):
            payload.change("sensor")

    def test_refuse_existing_path_link_or_edited_binary(self):
        outside = self.base / "outside"
        outside.mkdir()
        link = self.root / "usr"
        link.symlink_to(outside)
        with self.assertRaises(payload.Refusal):
            payload.change("sensor", self.inputs)
        self.assertEqual(list(outside.iterdir()), [])
        link.unlink()
        payload.change("sensor", self.inputs)
        binary = self.root / payload.BIN / "spud-agent"
        binary.write_bytes(b"modified")
        with self.assertRaises(payload.Refusal):
            payload.change("sensor", purge=True)
        self.assertTrue(binary.exists())
        self.assertTrue((self.root / "var/lib/spudguard-agent").is_dir())

    def test_real_repo_unit_files_pass_adapt_unit(self):
        units_dir = REPO / "rust/crates/spudd/units"
        agent_unit = REPO / "rust/crates/spud-agent/units/spud-agent.service"
        for name in ("spudguard-shadow.service", "spudguard-gateway.service", payload.LIVE,
                     "spudguard-shadow-backup.service", "spudguard-shadow-backup.timer",
                     payload.UPDATE_CHECK_SERVICE, payload.UPDATE_CHECK_TIMER):
            raw = (units_dir / name).read_bytes()
            out = payload.adapt_unit(payload.MANAGER, name, raw)
            if name == "spudguard-shadow.service":
                self.assertIn(b"ReadWritePaths=/var/lib/spudguard-shadow-ack\n", out)
            if name == "spudguard-gateway.service":
                self.assertIn(b"ReadWritePaths=/var/lib/spudguard-gateway-export\n", out)
        # Standalone console adapts real spudguard-shadow-console.service cleanly.
        offline = payload.adapt_unit("console", payload.LIVE, (units_dir / payload.LIVE).read_bytes())
        self.assertIn(b"Description=SpudGuard offline snapshot console (loopback only; read-only)", offline)
        self.assertIn(b"User=spudguard-console\nGroup=spudguard-console\n", offline)
        self.assertIn(b"ReadOnlyPaths=/var/lib/spudguard-console", offline)
        self.assertNotIn(b"/var/lib/spudguard-shadow", offline)
        self.assertNotIn(b"/etc/spudguard-shadow", offline)
        # Real sensor unit adapts for sensor role AND stays untouched for fleet staging.
        raw_agent = agent_unit.read_bytes()
        sensor_out = payload.adapt_unit("sensor", "spud-agent.service", raw_agent)
        self.assertIn(b"ExecStart=/usr/local/libexec/spudguard/spud-agent ", sensor_out)
        fleet_out = payload.adapt_unit(
            payload.MANAGER, "spud-agent.service", raw_agent,
            dest_rel="opt/spudguard/build/spud-agent.service",
        )
        self.assertEqual(fleet_out, raw_agent)

    def test_refuse_purging_adopted_or_linked_data(self):
        path = self.root / "var/lib/spudguard-agent"
        path.mkdir(mode=0o700)
        payload.change("sensor", self.inputs)
        with self.assertRaises(payload.Refusal):
            payload.change("sensor", purge=True)
        path.rename(self.base / "preserve")
        path.symlink_to(self.base / "preserve")
        with self.assertRaises(payload.Refusal):
            payload.change("sensor", purge=True)
        self.assertTrue((self.base / "preserve").is_dir())

    def test_purge_preserves_model_keys_and_refuses_ambiguous_shadow_entries(self):
        payload.change(payload.MANAGER, self.inputs)
        shadow = self.root / "var/lib/spudguard-shadow"
        (shadow / "shadow-manager-1/sub").mkdir(parents=True)
        (shadow / "shadow-manager-1/SHADOW-LIVE").write_text("spudguard.shadow-live.v1\n")
        (shadow / "shadow-manager-1/shadow-queue.sqlite").write_text("queue-db")
        (shadow / "shadow-manager-1/shadow-queue.sqlite-wal").write_text("wal")
        (shadow / "shadow-manager-1/shadow-archive.sqlite").write_text("archive-db")
        (shadow / "shadow-manager-1/state.db").write_text("evidence")
        (shadow / "model-keys").mkdir(mode=0o700)
        (shadow / "model-keys/openai.key").write_text("secret-fixture")
        # 1. Ambiguous immediate directory causes refusal before deleting anything.
        (shadow / "custom-vault").mkdir()
        with self.assertRaises(payload.Refusal):
            payload.change(payload.MANAGER, purge=True)
        self.assertTrue((shadow / "shadow-manager-1/state.db").exists())
        (shadow / "custom-vault").rmdir()
        # 2. Non-directory file occupying an allowed shadow subtree name is refused.
        (shadow / "console").write_text("not-a-dir")
        with self.assertRaises(payload.Refusal):
            payload.change(payload.MANAGER, purge=True)
        self.assertTrue((shadow / "shadow-manager-1/state.db").exists())
        (shadow / "console").unlink()
        # 3. Nested credential tree inside an allowed data subtree is refused before any deletion.
        (shadow / "shadow-manager-1/sub/keys").mkdir()
        (shadow / "shadow-manager-1/sub/keys/api.key").write_text("nested-secret")
        with self.assertRaises(payload.Refusal):
            payload.change(payload.MANAGER, purge=True)
        self.assertTrue((shadow / "shadow-manager-1/state.db").exists())
        (shadow / "shadow-manager-1/sub/keys/api.key").unlink()
        (shadow / "shadow-manager-1/sub/keys").rmdir()
        # 4. Nested symlink inside an allowed data subtree is refused before any deletion.
        (shadow / "shadow-manager-1/sub/escape").symlink_to(shadow / "model-keys")
        with self.assertRaises(payload.Refusal):
            payload.change(payload.MANAGER, purge=True)
        self.assertTrue((shadow / "shadow-manager-1/state.db").exists())
        (shadow / "shadow-manager-1/sub/escape").unlink()
        # 4b. Full rootwatch credential conventions (.token, .secret, .hmac, .seed, id_ed25519,
        #     uppercase id_ed25519.PUB, shadow*/gshadow* non-state names, trailing-hyphen backups)
        #     are refused before deletion, while exact lowercase id_ed25519.pub is permitted.
        (shadow / "shadow-manager-1/sub/id_ed25519.pub").write_text("public-key-fixture\n")
        for cred_name in (
            "otlp.token", "api.secret-pending", "box.hmac.tmp", "node.seed",
            "id_ed25519", "id_ed25519.PUB", "shadow.bak", "gshadow.old", "passwd-",
        ):
            cred_file = shadow / "shadow-manager-1/sub" / cred_name
            cred_file.write_text("cred")
            with self.assertRaises(payload.Refusal, msg=cred_name):
                payload.change(payload.MANAGER, purge=True)
            self.assertTrue((shadow / "shadow-manager-1/state.db").exists())
            cred_file.unlink()
        # 4c. Non-directory model-keys protected entry is refused before any deletion.
        (shadow / "model-keys/openai.key").unlink()
        (shadow / "model-keys").rmdir()
        (shadow / "model-keys").write_text("not-a-dir")
        with self.assertRaises(payload.Refusal):
            payload.change(payload.MANAGER, purge=True)
        self.assertTrue((shadow / "shadow-manager-1/state.db").exists())
        (shadow / "model-keys").unlink()
        (shadow / "model-keys").mkdir(mode=0o700)
        (shadow / "model-keys/openai.key").write_text("secret-fixture")
        # 5. Ordinary manager state (SHADOW-LIVE, shadow-queue.sqlite*, shadow-archive.sqlite) purges
        #    cleanly while protected model-keys stays intact.
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            payload.change(payload.MANAGER, purge=True)
        self.assertFalse((shadow / "shadow-manager-1").exists())
        self.assertEqual((shadow / "model-keys/openai.key").read_text(), "secret-fixture")
        self.assertIn("Preserved protected key trees", out.getvalue())

        # 6. Nested credentials (folder + rootwatch filenames incl. shadow*/gshadow*/trailing-hyphen)
        #    inside non-shadow sensor data tree are refused before deletion.
        payload.change("sensor", self.inputs)
        agent_dir = self.root / "var/lib/spudguard-agent"
        (agent_dir / "nested/secrets").mkdir(parents=True)
        (agent_dir / "nested/secrets/tok.json").write_text("tok")
        (agent_dir / "normal.db").write_text("db")
        with self.assertRaises(payload.Refusal):
            payload.change("sensor", purge=True)
        self.assertTrue((agent_dir / "normal.db").exists())
        (agent_dir / "nested/secrets/tok.json").unlink()
        (agent_dir / "nested/secrets").rmdir()
        (agent_dir / "nested/id_ed25519.pub").write_text("public-key-fixture\n")
        for cred_name in ("pull.token", "host.hmac", "id_rsa", "id_ed25519.PUB", "shadow-copy", "gshadow", "backup-"):
            cf = agent_dir / "nested" / cred_name
            cf.write_text("cred")
            with self.assertRaises(payload.Refusal, msg=cred_name):
                payload.change("sensor", purge=True)
            self.assertTrue((agent_dir / "normal.db").exists())
            cf.unlink()
        payload.change("sensor", purge=True)
        self.assertFalse(agent_dir.exists())

    def test_resumable_removal_and_rollback_of_created_empty_dirs(self):
        # 1. Partial removal (receipt marked removing=True with one file already gone) resumes cleanly.
        payload.change("sensor", self.inputs, options=("link-spudctl",))
        rec = payload.receipt_path("sensor")
        data = json.loads(rec.read_text())
        data["removing"] = True
        rec.write_text(json.dumps(data))
        (self.root / payload.BIN / "spud-agent").unlink()
        payload.change("sensor")
        self.assertFalse(rec.exists())
        self.assertFalse((self.root / payload.SPUDCTL_LINK_REL).is_symlink())

        # 2. Mid-install failure AFTER directory creation and first file install rolls back both files and empty dirs.
        real_copy = payload.shutil.copyfileobj
        calls = {"n": 0}
        def fail_on_second_file(src, dst):
            calls["n"] += 1
            if calls["n"] == 2:
                raise OSError("simulated mid-install disk failure")
            return real_copy(src, dst)
        with mock.patch.object(payload.shutil, "copyfileobj", side_effect=fail_on_second_file):
            with self.assertRaises(OSError):
                payload.change("console", self.inputs)
        self.assertFalse(payload.receipt_path("console").exists())
        self.assertFalse((self.root / "var/lib/spudguard-console").exists())
        self.assertFalse((self.root / payload.BIN / "spud-console").exists())

        # 3. Post-publication sync_dir failure unlinks the published receipt and rolls back files consistently.
        real_sync_dir = payload.sync_dir
        def fail_receipt_dir_sync(path):
            if path == payload.receipt_path("console").parent:
                raise OSError("simulated receipt dir sync failure")
            return real_sync_dir(path)
        with mock.patch.object(payload, "sync_dir", side_effect=fail_receipt_dir_sync):
            with self.assertRaises(OSError):
                payload.change("console", self.inputs)
        self.assertFalse(payload.receipt_path("console").exists())
        self.assertFalse((self.root / "var/lib/spudguard-console").exists())
        self.assertFalse((self.root / payload.BIN / "spud-console").exists())

        # 3b. Interruption raised IMMEDIATELY after os.replace (before write_receipt_atomic returns)
        #     reconciles against filesystem receipt state: rolls back cleanly when receipt unlink succeeds.
        real_replace = payload.os.replace
        def interrupt_after_replace(src, dst):
            real_replace(src, dst)
            raise KeyboardInterrupt("simulated async interrupt right after os.replace")
        with mock.patch.object(payload.os, "replace", side_effect=interrupt_after_replace):
            with self.assertRaises(KeyboardInterrupt):
                payload.change("console", self.inputs)
        self.assertFalse(payload.receipt_path("console").exists())
        self.assertFalse((self.root / "var/lib/spudguard-console").exists())
        self.assertFalse((self.root / payload.BIN / "spud-console").exists())

        # 4. BoundedTarInfo rejects oversized raw PAX extended header before tarfile reads it.
        huge_pax_tar = self.base / "huge-pax.tar.gz"
        with gzip.open(huge_pax_tar, "wb") as gz:
            # Synthesize a PAX extended header ('x') claiming > MAX_PAX_RAW_BYTES (even with duplicate keys).
            rec_line = b"24 SCHILY.xattr.a=12345\n"
            pax_body = rec_line * ((payload.MAX_PAX_RAW_BYTES // len(rec_line)) + 16)
            pax_info = tarfile.TarInfo("PaxHeaders.0/test")
            pax_info.type = tarfile.XHDTYPE
            pax_info.size = len(pax_body)
            hdr = pax_info.tobuf(tarfile.PAX_FORMAT)
            pad = (-len(pax_body)) % 512
            gz.write(hdr + pax_body + b"\0" * pad + b"\0" * 1024)
        with self.assertRaisesRegex(payload.Refusal, "unexpected extended tar metadata"):
            with gzip.GzipFile(filename=huge_pax_tar, mode="rb") as gz:
                bounded = payload.BoundedStream(gz, payload.MAX_DECOMPRESSED_BYTES)
                with tarfile.open(fileobj=bounded, mode="r|", tarinfo=payload.BoundedTarInfo) as tar:
                    list(tar)

        # 5. BoundedTarInfo supports permissible GNU longname (<= MAX_GNU_LONG_BYTES) without TypeError
        #    and rejects oversized GNU longname (> MAX_GNU_LONG_BYTES) before reading.
        ok_gnu_tar = self.base / "ok-gnu-long.tar.gz"
        long_name = "spudguard-v1.1.0-linux-x86_64/docs/" + ("a" * 120) + ".txt"
        with tarfile.open(ok_gnu_tar, "w:gz", format=tarfile.GNU_FORMAT) as tar:
            ti = tarfile.TarInfo(long_name)
            data_b = b"hello"
            ti.size = len(data_b)
            tar.addfile(ti, io.BytesIO(data_b))
        with gzip.GzipFile(filename=ok_gnu_tar, mode="rb") as gz:
            bounded = payload.BoundedStream(gz, payload.MAX_DECOMPRESSED_BYTES)
            with tarfile.open(fileobj=bounded, mode="r|", tarinfo=payload.BoundedTarInfo) as tar:
                members = list(tar)
        self.assertEqual([m.name for m in members], [long_name])

        huge_gnu_tar = self.base / "huge-gnu-long.tar.gz"
        with gzip.open(huge_gnu_tar, "wb") as gz:
            gnu_body = (b"a" * (payload.MAX_GNU_LONG_BYTES + 128)) + b"\0"
            gnu_info = tarfile.TarInfo("././@LongLink")
            gnu_info.type = tarfile.GNUTYPE_LONGNAME
            gnu_info.size = len(gnu_body)
            hdr = gnu_info.tobuf(tarfile.GNU_FORMAT)
            pad = (-len(gnu_body)) % 512
            gz.write(hdr + gnu_body + b"\0" * pad + b"\0" * 1024)
        with self.assertRaisesRegex(payload.Refusal, "unexpected extended tar metadata"):
            with gzip.GzipFile(filename=huge_gnu_tar, mode="rb") as gz:
                bounded = payload.BoundedStream(gz, payload.MAX_DECOMPRESSED_BYTES)
                with tarfile.open(fileobj=bounded, mode="r|", tarinfo=payload.BoundedTarInfo) as tar:
                    list(tar)

    def test_sensor_guidance_includes_all_required_control_and_default_sources(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            payload.guidance("sensor")
        text = out.getvalue()
        for src in ("health=medium", "gap=medium", "policy=medium", "quarantine=medium",
                    "canary=medium", "journal=medium", "tail=medium", "net=medium"):
            self.assertIn(src, text)


class HostChecks(Sandbox):
    def test_services_must_be_absent_for_install_and_inactive_for_removal(self):
        def show(load, active, state):
            return subprocess.CompletedProcess([], 0, f"ActiveState={active}\nLoadState={load}\nUnitFileState={state}\n")

        with mock.patch.object(payload.subprocess, "run") as command:
            command.return_value = show("not-found", "inactive", "")
            payload.check_unit("spud-agent.service", False)
            with self.assertRaises(payload.Refusal):
                payload.check_unit("spud-agent.service", True)
            for state in ("static", "disabled"):
                command.return_value = show("loaded", "inactive", state)
                payload.check_unit("spud-agent.service", True)
                with self.assertRaises(payload.Refusal):
                    payload.check_unit("spud-agent.service", False)
            for active, state in (("active", "disabled"), ("inactive", "enabled"), ("failed", "static")):
                command.return_value = show("loaded", active, state)
                with self.assertRaises(payload.Refusal):
                    payload.check_unit("spud-agent.service", True)

    def test_account_refuses_privileged_or_shared_identity(self):
        user = mock.Mock(pw_uid=901, pw_gid=901, pw_shell="/usr/bin/nologin", pw_dir="/nonexistent")
        group = mock.Mock(gr_name="spudguard-shadow", gr_mem=[])
        with mock.patch.object(payload.pwd, "getpwnam", return_value=user), \
             mock.patch.object(payload.grp, "getgrgid", return_value=group), \
             mock.patch.object(payload.os, "getgrouplist", return_value=[901]) as groups:
            self.assertEqual(payload.account("spudguard-shadow"), (901, 901))
            user.pw_uid = 0
            with self.assertRaises(payload.Refusal):
                payload.account("spudguard-shadow")
            user.pw_uid = 901
            group.gr_mem = ["someone"]
            with self.assertRaises(payload.Refusal):
                payload.account("spudguard-shadow")
            group.gr_mem = []
            groups.return_value = [901, 999]
            with self.assertRaises(payload.Refusal):
                payload.account("spudguard-shadow")

    def test_https_fetch_with_release_shortcut_uses_bundled_signers(self):
        args = payload.parse_args(["--verify-only", "--release", "v1.1.0"])
        scratch = self.base / "private"
        scratch.mkdir()
        urls = []
        name = "spudguard-v1.1.0-aarch64-unknown-linux-gnu.tar.gz"
        expected_base = "https://github.com/ThePotatoLordsLaboratory/spudguard/releases/download/v1.1.0/"

        def fake(cmd, **kwargs):
            if cmd[0] == "curl":
                self.assertEqual(cmd[1], "-q")
                self.assertEqual(cmd[cmd.index("--max-redirs") + 1], "5")
                for flag in ("--proto", "--proto-redir"):
                    self.assertEqual(cmd[cmd.index(flag) + 1], "=https")
                urls.append(cmd[-1])
                Path(cmd[cmd.index("--output") + 1]).write_text("fixture")
            else:
                self.assertEqual(cmd[0], "bash")
                self.assertEqual(Path(cmd[1]).name, "verify_release_tarball.sh")
                self.assertIn("--identity", cmd)
                self.assertEqual(cmd[cmd.index("--identity") + 1], "spudguard-release")

        with mock.patch.object(payload.platform, "machine", return_value="aarch64"), \
             mock.patch.object(payload.subprocess, "run", side_effect=fake) as command:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                result = payload.stage_release(args, scratch)
            self.assertEqual(command.call_count, 4)
            self.assertEqual(result, scratch / "release" / name)
        self.assertEqual(urls, [expected_base + f for f in ("SHA256SUMS", "SHA256SUMS.sig", name)])

    def test_guided_prompt_builds_expected_argv_and_rejects_typos(self):
        answers = iter(["2", "1", "v1.1.0", "y", "y", "y", "n", "y"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            argv = payload.prompt_guided(input_fn=lambda _: next(answers), is_root=False)
        self.assertEqual(argv, ["--release", "v1.1.0", "--role", "manager-gateway",
                                "--dry-run", "--link-spudctl", "--with-fleet-sensor"])
        # Root guided mode defaults to manager-gateway (choice 2) and refuses choice 1 (demo).
        answers = iter(["1"])
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(payload.Refusal):
            payload.prompt_guided(input_fn=lambda _: next(answers), is_root=True)
        # Confirm=n cancels cleanly.
        answers = iter(["1", "1", "v1.1.0", "n"])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(payload.prompt_guided(input_fn=lambda _: next(answers), is_root=False))
        # Invalid yes/no answer raises Refusal instead of silently proceeding.
        answers = iter(["2", "1", "v1.1.0", "maybe"])
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(payload.Refusal):
            payload.prompt_guided(input_fn=lambda _: next(answers), is_root=False)

    def test_bounded_stream_rejects_decompressed_overflow(self):
        buf = io.BytesIO(b"A" * 2048)
        bounded = payload.BoundedStream(buf, 1024)
        self.assertEqual(len(bounded.read(512)), 512)
        with self.assertRaises(payload.Refusal):
            bounded.read(1024)

    def test_unescape_mountpoint(self):
        self.assertEqual(payload.unescape_mountpoint(r"/var/lib/my\040dir\134sub"), "/var/lib/my dir\\sub")


if __name__ == "__main__":
    unittest.main()
