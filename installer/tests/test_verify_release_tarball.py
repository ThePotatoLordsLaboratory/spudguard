"""Exercise actual OpenSSH signatures. All key material is temporary and synthetic."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
SCRIPT = HERE / "verify_release_tarball.sh"


class Verification(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=HERE)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.release = self.root / "staged files"
        self.release.mkdir(mode=0o700)
        self.key = self.root / "fixture"
        self.run_cmd("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", self.key)
        self.trust = self.root / "trust"
        self.trust.write_text(
            'spudguard-release namespaces="spudguard-release" ' + self.key.with_suffix(".pub").read_text()
        )
        self.sums = self.release / "SHA256SUMS"
        self.signature = self.release / "SHA256SUMS.sig"
        self.archive = self.release / "spudguard-v1.1.0-x86_64-unknown-linux-gnu.tar.gz"
        self.archive.write_bytes(b"archive bytes only, no unpacking")
        self.line = self.row(self.archive)

    def run_cmd(self, *cmd, check=True):
        return subprocess.run(cmd, check=check, cwd=self.root, capture_output=True, timeout=15,
                              env={**os.environ, "TMPDIR": str(self.root)}, stdin=subprocess.DEVNULL)

    @staticmethod
    def row(path):
        return f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"

    def sign(self, rows, namespace="spudguard-release"):
        self.signature.unlink(missing_ok=True)
        self.sums.write_text(rows)
        self.run_cmd("ssh-keygen", "-q", "-Y", "sign", "-f", self.key, "-n", namespace, self.sums)

    def verify(self, *extra, good=False, archive=None, trust=None):
        path = archive or self.archive
        result = self.run_cmd("bash", SCRIPT, "--archive", path, "--allowed-signers", trust or self.trust,
                              *extra, check=False)
        if good:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn((path.name + ": OK").encode(), result.stdout)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertNotIn(b": OK", result.stdout)

    def test_two_targets_and_unselected_missing_manifest(self):
        arm = self.release / self.archive.name.replace("x86_64", "aarch64")
        arm.write_bytes(b"other bytes")
        self.sign("0" * 64 + "  RELEASE_MANIFEST.json\n" + self.row(arm) + self.line)
        self.verify(good=True)
        self.verify("--identity", "spudguard-release", archive=arm, good=True)
        self.verify("--identity", "other")

    def test_signed_rows_must_match_exactly_once(self):
        for rows in (self.line * 2, self.line.replace("x86_64", "aarch64"),
                     self.line.replace("  ", " *"), self.line.replace("  ", "  ../"),
                     self.line.rstrip() + " extra\n", self.line + "malformed\n",
                     "0" * 64 + self.line[64:], self.line + self.line.replace("  ", " ")):
            with self.subTest(rows=rows):
                self.sign(rows)
                self.verify()

    def test_signature_namespace_and_modified_sums(self):
        self.sign(self.line, "another-namespace")
        self.verify()
        self.sign(self.line)
        self.sums.write_text(self.line + "0" * 64 + "  OTHER\n")
        self.verify()
        self.sums.write_text(self.line)
        self.signature.write_bytes(b"corrupt")
        self.verify()

    def test_unsigned_or_missing_components(self):
        self.sign(self.line)
        for path in (self.archive, self.sums, self.signature, self.trust):
            with self.subTest(name=path.name):
                original = path.read_bytes()
                path.unlink()
                self.verify()
                path.write_bytes(original)

    def test_tampered_archive(self):
        self.sign(self.line)
        self.archive.write_bytes(b"substitution")
        self.verify()

    def test_signers_in_download_directory_and_wildcards(self):
        self.sign(self.line)
        other = self.release / "trust"
        other.write_bytes(self.trust.read_bytes())
        self.verify(trust=other)
        self.trust.write_text(self.trust.read_text().replace("spudguard-release ", "* ", 1))
        self.verify()

    def test_symlinks_and_misleading_names(self):
        self.sign(self.line)
        renamed = self.release / "other.tar.gz"
        self.archive.rename(renamed)
        self.verify(archive=renamed)
        self.archive.symlink_to(renamed)
        self.verify()

    def test_bundled_allowed_signers_has_expected_fingerprint(self):
        bundled = HERE / "allowed_signers"
        fields = bundled.read_text(encoding="utf-8").strip().split()
        self.assertEqual(len(fields), 4)
        self.assertEqual(fields[0], "spudguard-release")
        self.assertEqual(fields[1], 'namespaces="spudguard-release"')
        pub_key = (fields[2] + " " + fields[3] + "\n").encode("utf-8")
        res = subprocess.run(
            ["ssh-keygen", "-lf", "-"], input=pub_key, check=True,
            capture_output=True, timeout=15,
        )
        self.assertIn(b"SHA256:uqQuaZpOU9Es7+fbj4szjeHa8EI5xEqocFLH1wDvLO4", res.stdout)
        self.assertIn(b"(ED25519)", res.stdout)


if __name__ == "__main__":
    unittest.main()
