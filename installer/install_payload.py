"""Guided Linux installation of a verified, signed SpudGuard release."""

import argparse
import fcntl
import grp
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
ROOT = Path("/")
ADMIN_UID = 0
BIN = "usr/local/libexec/spudguard"
UNITS = "etc/systemd/system"
RECEIPTS = "var/lib/spudguard-installer"
SPUDCTL_LINK_REL = "usr/local/sbin/spudctl"
SPUDCTL_LINK_TARGET = f"/{BIN}/spudctl"
OFFICIAL_RELEASE_BASE = "https://github.com/ThePotatoLordsLaboratory/spudguard/releases/download"
OFFICIAL_PRINCIPAL = "spudguard-release"
DEFAULT_RELEASE = "v1.3.0"
DEFAULT_DEMO_PORT = 8611
DOCS = ("README.md", "LICENSE", "CHANGELOG.md", "SECURITY.md",
        "THIRD-PARTY-NOTICES.md", "THIRD-PARTY-LICENSES.txt")
MANAGER = "manager-gateway"
LIVE = "spudguard-shadow-console.service"
UPDATE_CHECK_SERVICE = "spudguard-update-check.service"
UPDATE_CHECK_TIMER = "spudguard-update-check.timer"
ROLES = {
    MANAGER: {
        # The shipped units, spudctl's [manager] account and Getting started use these names.
        "users": ("spudguard-shadow", "spudguard-gateway"),
        "bin": ("spudd", "spudctl"),
        "configs": ("site", "console"),
        "units": ("spudguard-shadow.service", "spudguard-gateway.service", LIVE,
                  "spudguard-shadow-backup.service", "spudguard-shadow-backup.timer"),
        "state": {"spudguard-shadow": "spudguard-shadow", "spudguard-shadow-backup": "spudguard-shadow",
                  "spudguard-gateway": "spudguard-gateway"},
    },
    "sensor": {
        "users": ("spudguard-agent",),
        "bin": ("spud-agent", "spudctl"),
        "configs": ("sensor",),
        "units": ("spud-agent.service",),
        "state": {"spudguard-agent": "spudguard-agent"},
    },
    "console": {
        "users": ("spudguard-console",),
        "bin": ("spud-console",),
        "configs": ("console",),
        "units": (LIVE,),
        "state": {"spudguard-console": "spudguard-console"},
    },
}
ROLE_OPTIONS = {
    MANAGER: frozenset({"link-spudctl", "with-fleet-sensor", "with-update-check"}),
    "sensor": frozenset({"link-spudctl"}),
    "console": frozenset(),
}
# Data-only subtrees allowed under /var/lib/spudguard-shadow during --purge-data.
# Optional console API keys and OAuth tokens live in model-keys/ and are always preserved.
SHADOW_DATA_CHILDREN = frozenset({"shadow-manager-1", "console", "pull-inbox"})
SHADOW_PROTECTED_CHILDREN = frozenset({"model-keys"})
# Exact manager state filenames created by spudd under shadow-manager-1/ (spudd/src/runtime.rs:53-60).
LEGITIMATE_SHADOW_STATE_FILES = frozenset({
    "SHADOW-LIVE",
    "shadow-queue.sqlite", "shadow-queue.sqlite-wal", "shadow-queue.sqlite-shm", "shadow-queue.sqlite-journal",
    "shadow-archive.sqlite", "shadow-archive.sqlite-wal", "shadow-archive.sqlite-shm", "shadow-archive.sqlite-journal",
})
SUSPECT_CREDENTIAL_NAMES = frozenset({
    "model-keys", "keys", "pki", "secrets", "credentials", "oauth", "tokens", "private",
    "key.json", "token.json", "tokens.json", "credentials.json", "oauth.json",
    "identity",
})
SUSPECT_CREDENTIAL_SUFFIXES = (".key", ".pem", ".p12", ".pfx", ".jks", "-identity", "_identity", ".identity")
# Aligned with spud-agent rootwatch_format.rs SECRET_WORDS: word after '.' at end or before '.', '-', '_', '~'.
SECRET_WORD_AFTER_DOT_RE = re.compile(r"\.(?:secret|hmac|token|seed|password|pw)(?:$|[.\-_~])")
# All 14 binaries permitted inside a signed full release tarball.
# Containment binaries (sg-verify, sg-apply, sg-guardian, sg-notify) are never installed.
ALL_BINS = frozenset({
    "spudd", "spudctl", "spud-console", "spud-feedsd", "spud-flowd",
    "spud-agent", "spud-netsensord", "spud-dns-fetch", "spud-network-summary",
    "spud-rootwatch", "sg-verify", "sg-apply", "sg-guardian", "sg-notify",
})
VERSION_RE = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*)?")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
UNIT = re.compile(r"[a-z0-9][a-z0-9-]{0,62}@?\.(?:service|timer|socket|path|target|sysusers\.conf|tmpfiles\.conf)")
MIB = 1 << 20
MAX_DECOMPRESSED_BYTES = 4096 * MIB
MAX_PAX_RAW_BYTES = 64 * 1024
MAX_GNU_LONG_BYTES = 4096


class Refusal(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise Refusal(reason)


class BoundedTarInfo(tarfile.TarInfo):
    """Bound encoded PAX and GNU long headers before tarfile allocates or reads them."""

    def _proc_pax(self, tarfile):
        require(0 <= self.size <= MAX_PAX_RAW_BYTES, "unexpected extended tar metadata")
        return super()._proc_pax(tarfile)

    def _proc_gnulong(self, tarfile, *args):
        require(0 <= self.size <= MAX_GNU_LONG_BYTES, "unexpected extended tar metadata")
        return super()._proc_gnulong(tarfile, *args)


class BoundedStream:
    """Wrap a sequential byte stream so decompressed metadata and payloads stay bounded."""

    def __init__(self, inner, limit):
        self._inner = inner
        self._remaining = limit

    def read(self, size=-1):
        if size is None or size < 0:
            to_read = self._remaining + 1
        else:
            to_read = min(size, self._remaining + 1)
        data = self._inner.read(to_read)
        self._remaining -= len(data)
        require(self._remaining >= 0, "archive exceeded decompressed size limit")
        return data


def default_release_tag():
    version_file = HERE / "VERSION"
    if version_file.is_file() and not version_file.is_symlink():
        candidate = version_file.read_text(encoding="utf-8").strip()
        if len(candidate) <= 64 and VERSION_RE.fullmatch(candidate):
            return candidate
    return DEFAULT_RELEASE


def validate_version(version):
    require(isinstance(version, str) and len(version) <= 64 and VERSION_RE.fullmatch(version) is not None,
            f"use a release tag like {default_release_tag()}")
    return version


def release_url(version, machine):
    validate_version(version)
    require(machine in ("x86_64", "aarch64"), "unsupported Linux target")
    return f"{OFFICIAL_RELEASE_BASE}/{version}/spudguard-{version}-{machine}-unknown-linux-gnu.tar.gz"


def build_parser():
    parser = argparse.ArgumentParser(
        prog="bash install-spudguard.sh", allow_abbrev=False,
        description="Verify and stage signed SpudGuard releases on Linux. Start with --demo or --dry-run.",
        epilog="""For Ubuntu 24.04 or 26.04, Debian 13, Arch or Fedora with glibc >= 2.39,
        Bash, Python >= 3.10, OpenSSH, GNU coreutils and systemd. HTTPS needs curl.
        Authenticate these scripts and the release principal and key independently.
        A real install or removal requires root. --demo requires a non-root user.
        No command enables or starts services.
        manager-gateway includes the live console. console reads offline snapshots.""")
    parser.add_argument("--role", choices=ROLES)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--archive", help="local tar.gz beside SHA256SUMS and SHA256SUMS.sig")
    source.add_argument("--url", help="full HTTPS archive URL, with both checksum files beside it")
    source.add_argument("--release", help=f"official GitHub release tag (for example {default_release_tag()}) matching uname -m")
    parser.add_argument("--allowed-signers",
                        help="separate, trusted OpenSSH allowed-signers file (defaults to bundled allowed_signers)")
    parser.add_argument("--identity", help="optional expected signer principal")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify-only", action="store_true", help="verify signature and hash without unpacking")
    mode.add_argument("--dry-run", action="store_true", help="validate payload and show steps without system changes")
    mode.add_argument("--demo", action="store_true",
                      help="verify release and run the read-only sample dashboard in a temporary folder (non-root only)")
    mode.add_argument("--demo-check", action="store_true",
                      help="verify release and run spud-console --demo --check in a temporary folder, then exit (non-root only)")
    mode.add_argument("--guided", action="store_true",
                      help="interactive terminal walkthrough that prints the exact command before running")
    parser.add_argument("--demo-port", type=int, default=None,
                        help=f"loopback port for --demo / --demo-check (1024-65535, default {DEFAULT_DEMO_PORT})")
    parser.add_argument("--link-spudctl", action="store_true",
                        help="symlink /usr/local/sbin/spudctl to /usr/local/libexec/spudguard/spudctl (receipt-tracked)")
    parser.add_argument("--with-fleet-sensor", action="store_true",
                        help="with manager-gateway: also stage spud-agent and its unit in /opt/spudguard/build/")
    parser.add_argument("--with-update-check", action="store_true",
                        help="with manager-gateway: also stage disabled read-only spudguard-update-check service/timer")
    parser.add_argument("--uninstall", action="store_true", help="remove unchanged managed files for one role")
    parser.add_argument("--purge-data", action="store_true",
                        help="also erase data-only role state and local backups, preserving keys and configuration")
    return parser


def validate_args(parser, a):
    if a.guided:
        forbidden = (a.role or a.archive or a.url or a.release or a.allowed_signers or a.identity
                     or a.demo_port is not None or a.link_spudctl or a.with_fleet_sensor
                     or a.with_update_check or a.uninstall or a.purge_data)
        if forbidden:
            parser.error("--guided cannot be combined with other options")
        return a
    if a.release is not None:
        if len(a.release) > 64 or VERSION_RE.fullmatch(a.release) is None:
            parser.error(f"--release must look like {default_release_tag()}")
    if a.uninstall:
        if not a.role:
            parser.error("--role is required")
        if (a.verify_only or a.demo or a.demo_check or a.archive or a.url or a.release
                or a.allowed_signers or a.identity or a.demo_port is not None
                or a.link_spudctl or a.with_fleet_sensor or a.with_update_check):
            parser.error("removal does not accept release or install options")
        return a
    if a.purge_data:
        parser.error("--purge-data requires --uninstall")
    if a.demo or a.demo_check:
        if a.role or a.link_spudctl or a.with_fleet_sensor or a.with_update_check:
            parser.error("--demo does not accept --role or system install options")
        if not (a.archive or a.url or a.release):
            parser.error("use --release, --archive or --url with --demo")
        if a.demo_port is not None and not (1024 <= a.demo_port <= 65535):
            parser.error("--demo-port must be between 1024 and 65535")
        return a
    if a.demo_port is not None:
        parser.error("--demo-port requires --demo or --demo-check")
    if not (a.archive or a.url or a.release):
        parser.error("use --release, --archive or --url")
    if a.verify_only:
        if a.link_spudctl or a.with_fleet_sensor or a.with_update_check:
            parser.error("--verify-only does not accept install options")
        return a
    if not a.role:
        parser.error("--role is required")
    opts = selected_options(a)
    unsupported = set(opts) - ROLE_OPTIONS[a.role]
    if unsupported:
        names = ", ".join("--" + o for o in sorted(unsupported))
        parser.error(f"{names} not supported for role {a.role}")
    return a


def parse_args(argv=None):
    parser = build_parser()
    return validate_args(parser, parser.parse_args(argv))


def selected_options(args):
    opts = []
    if getattr(args, "link_spudctl", False):
        opts.append("link-spudctl")
    if getattr(args, "with_fleet_sensor", False):
        opts.append("with-fleet-sensor")
    if getattr(args, "with_update_check", False):
        opts.append("with-update-check")
    return tuple(sorted(opts))


def expected_links(role, options=()):
    opts = set(options)
    if "link-spudctl" in opts and "link-spudctl" in ROLE_OPTIONS[role]:
        return {SPUDCTL_LINK_REL: SPUDCTL_LINK_TARGET}
    return {}


def read_regular(path, limit):
    require(not path.is_symlink() and path.is_file(), "expected regular file, no links")
    require(0 < path.stat().st_size <= limit, "empty or oversized file")
    return path


def copy_local(src, dst, limit):
    read_regular(src, limit)
    fd = os.open(src, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as inp, dst.open("xb") as out:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "expected a regular input")
        while chunk := inp.read(MIB):
            limit -= len(chunk)
            require(limit >= 0, "input grew too large")
            out.write(chunk)


def resolve_signers(args):
    if args.allowed_signers:
        return Path(args.allowed_signers), args.identity
    bundled = HERE / "allowed_signers"
    require(not bundled.is_symlink() and bundled.is_file(),
            "pass --allowed-signers PATH (bundled allowed_signers not found)")
    identity = args.identity if args.identity is not None else OFFICIAL_PRINCIPAL
    return bundled, identity


def stage_release(args, scratch):
    machine = platform.machine()
    require(platform.system() == "Linux" and machine in ("x86_64", "aarch64"), "unsupported Linux target")
    url = args.url
    if getattr(args, "release", None):
        url = release_url(args.release, machine)
        print(f"Release URL: {url}")
    if url:
        u = urlsplit(url)
        require(u.scheme == "https" and u.hostname and u.username is None and not u.query
                and not u.fragment and not re.search(r"[\s\\]", url), "use a plain HTTPS release URL")
        name = u.path.split("/")[-1]
    else:
        name = Path(args.archive).name
    require(re.fullmatch(r"spudguard-v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?-"
                         + machine + r"-unknown-linux-gnu\.tar\.gz", name) and len(name) <= 128,
            "wrong archive name or architecture")
    folder = scratch / "release"
    folder.mkdir(mode=0o700)
    signers = scratch / "allowed_signers"
    trusted, identity = resolve_signers(args)
    require(not trusted.is_symlink(), "signer file must not be a link")
    trusted = trusted.resolve(strict=True)
    if args.archive:
        require(not trusted.is_relative_to(Path(args.archive).resolve().parent),
                "keep trusted signers outside the release directory")
    real_system_change = not (args.verify_only or args.dry_run
                              or getattr(args, "demo", False) or getattr(args, "demo_check", False))
    if real_system_change:
        # Require a root-controlled, independently provisioned trust anchor.
        system_dir(trusted.parent.relative_to(ROOT))
        info = trusted.lstat()
        require(info.st_uid == ADMIN_UID and not info.st_mode & 0o022,
                "use a root-owned signer file under a protected directory")
    copy_local(trusted, signers, MIB)
    for filename, limit in [("SHA256SUMS", MIB), ("SHA256SUMS.sig", MIB), (name, 4096 * MIB)]:
        dst = folder / filename
        if url:
            subprocess.run(["curl", "-q", "--fail", "--silent", "--show-error", "--location",
                            "--max-redirs", "5", "--proto", "=https", "--proto-redir", "=https",
                            "--globoff", "--connect-timeout", "20", "--max-time", "1800",
                            "--max-filesize", str(limit), "--output", str(dst), "--",
                            url.rsplit("/", 1)[0] + "/" + filename], check=True)
            read_regular(dst, limit)
        else:
            copy_local(Path(args.archive).with_name(filename), dst, limit)
    command = ["bash", str(HERE / "verify_release_tarball.sh"),
               "--archive", str(folder / name), "--allowed-signers", str(signers)]
    if identity is not None:
        command.extend(["--identity", identity])
    subprocess.run(command, check=True, env={**os.environ, "TMPDIR": str(scratch)})
    return folder / name


def mapping(role, options=()):
    cfg = ROLES[role]
    opts = set(options)
    dest = {f"bin/{n}": (f"{BIN}/{n}", 0o755) for n in cfg["bin"]}
    for n in cfg["configs"]:
        dest[f"config/{n}.example.toml"] = (f"etc/spudguard/examples/{role}/{n}.example.toml", 0o600)
    for n in cfg["units"]:
        unit = "spudguard-console.service" if role == "console" else n
        dest[f"units/{n}"] = (f"{UNITS}/{unit}", 0o644)
    if role == MANAGER and "with-fleet-sensor" in opts:
        dest["bin/spud-agent"] = ("opt/spudguard/build/spud-agent", 0o755)
        dest["units/spud-agent.service"] = ("opt/spudguard/build/spud-agent.service", 0o644)
    if role == MANAGER and "with-update-check" in opts:
        dest[f"units/{UPDATE_CHECK_SERVICE}"] = (f"{UNITS}/{UPDATE_CHECK_SERVICE}", 0o644)
        dest[f"units/{UPDATE_CHECK_TIMER}"] = (f"{UNITS}/{UPDATE_CHECK_TIMER}", 0o644)
    for n in DOCS:
        dest[n] = (f"usr/local/share/doc/spudguard/{role}/{n}", 0o644)
    return dest


def adapt_unit(role, unit, data, dest_rel=None):
    """Retain the release sandbox. Check the shipped service identity. Change only known paths."""
    text = data.decode("utf-8")
    if dest_rel == "opt/spudguard/build/spud-agent.service":
        # Staged untouched for spudctl fleet (which installs /usr/local/bin/spud-agent on endpoints).
        for key in ("User", "Group"):
            require(re.findall(f"^{key}=(.*)$", text, re.M) == ["spudguard-agent"],
                    "unexpected sensor unit account")
        require(text.count("\nExecStart=") == 1 and "NoNewPrivileges=yes" in text
                and "ExecStart=/usr/local/bin/spud-agent " in text,
                "fleet sensor unit does not match the release")
        return data
    if unit.endswith(".timer"):
        expected_target = (f"Unit={UPDATE_CHECK_SERVICE}" if unit == UPDATE_CHECK_TIMER
                           else "Unit=spudguard-shadow-backup.service")
        require(expected_target in text, f"unexpected timer unit {unit}")
        return data
    old = ("spudguard-agent" if role == "sensor" else
           "spudguard-gateway" if unit == "spudguard-gateway.service" else "spudguard-shadow")
    # Manager, gateway and sensor keep the shipped accounts. Only the offline console gets its own.
    new = ROLES[role]["users"][0] if role == "console" else old
    require(new in ROLES[role]["users"], "unexpected service account")
    for key in ("User", "Group"):
        require(re.findall(f"^{key}=(.*)$", text, re.M) == [old], "unexpected service account")
        text = text.replace(f"\n{key}={old}\n", f"\n{key}={new}\n")
    require(text.count("\nExecStart=") == 1 and "NoNewPrivileges=yes" in text,
            "unit does not match the release")
    if role == "sensor":
        text = text.replace("ExecStart=/usr/local/bin/spud-agent ", f"ExecStart=/{BIN}/spud-agent ")
        require(f"ExecStart=/{BIN}/spud-agent " in text, "unexpected sensor executable")
    elif role == "console":
        text = text.replace("/etc/spudguard-shadow/console.toml", "/etc/spudguard-console/console.toml")
        text = re.sub(r"^Description=.*$",
                      "Description=SpudGuard offline snapshot console (loopback only; read-only)",
                      text, count=1, flags=re.M)
        text = re.sub(r"^ExecStart=.*$", f"ExecStart=/{BIN}/spud-console --config /etc/spudguard-console/console.toml",
                      text, flags=re.M)
        text = re.sub(r"^# A reader of the write-ahead-log.*\n# .*\n", "", text, flags=re.M)
        text = text.replace("ReadWritePaths=/var/lib/spudguard-shadow", "ReadOnlyPaths=/var/lib/spudguard-console")
        require("/var/lib/spudguard-shadow" not in text and "/etc/spudguard-shadow" not in text
                and f"ExecStart=/{BIN}/spud-console --config /etc/spudguard-console/console.toml" in text,
                "standalone console unit references live state")
    elif unit == UPDATE_CHECK_SERVICE:
        require(f"ExecStart=/{BIN}/spudctl update check " in text, "unexpected update-check executable")
    else:
        require(f"ExecStart=/{BIN}/spudd " in text, "unexpected manager executable")
        shared = {"spudguard-shadow.service": "spudguard-shadow-ack",
                  "spudguard-gateway.service": "spudguard-gateway-export"}
        if unit in shared:
            require(re.findall(r"^\[Service\]$", text, re.M) == ["[Service]"], "unexpected unit layout")
            text = re.sub(r"^\[Service\]\n", f"[Service]\nReadWritePaths=/var/lib/{shared[unit]}\n",
                          text, count=1, flags=re.M)
    return text.encode("utf-8")


def _extract_validated(archive, want_rels, scratch, transform=None):
    """Validate every member and all decompressed bytes in the signed archive, extracting only `want_rels`."""
    payload = {}
    seen = set()
    total = 0
    root = archive.name.removesuffix(".tar.gz")
    with gzip.GzipFile(filename=archive, mode="rb") as gz:
        bounded = BoundedStream(gz, MAX_DECOMPRESSED_BYTES)
        with tarfile.open(fileobj=bounded, mode="r|", tarinfo=BoundedTarInfo) as tar:
            for item in tar:
                name = item.name
                require(len(seen) < 512 and name not in seen and len(name) <= 256,
                        "duplicate member or archive limit")
                require(len(item.pax_headers) <= 8
                        and sum(len(str(k)) + len(str(v)) for k, v in item.pax_headers.items()) <= 1024,
                        "unexpected extended tar metadata")
                seen.add(name)
                if item.isdir():
                    require(name in {root, root + "/bin", root + "/config", root + "/units"}
                            and item.size == 0, "unexpected directory")
                    continue
                require(name.startswith(root + "/") and item.type == tarfile.REGTYPE
                        and not item.linkname and item.sparse is None, "unsafe archive member")
                rel = name[len(root) + 1:]
                binary = rel.startswith("bin/") and rel[4:] in ALL_BINS
                require(rel in DOCS or binary or rel in {"config/" + n + ".example.toml"
                        for n in ("sensor", "console", "site")} or
                        (rel.startswith("units/") and UNIT.fullmatch(rel[6:])), "unexpected archive member")
                total += item.size
                limit = 512 if binary else 64 if rel == "THIRD-PARTY-LICENSES.txt" else 1
                require(0 < item.size <= limit * MIB and total <= MAX_DECOMPRESSED_BYTES, "invalid member size")
                if rel not in want_rels:
                    continue
                path = scratch / f"payload-{len(payload)}"
                extracted = tar.extractfile(item)
                require(extracted is not None, "unreadable archive member")
                with extracted as src, path.open("xb") as out:
                    if transform is not None:
                        transform(rel, src, out)
                    else:
                        shutil.copyfileobj(src, out)
                payload[rel] = path
    require(set(payload) == set(want_rels), "release lacks required role files, notices or units")
    return payload


def unpack(archive, role, scratch, options=()):
    # Only copy named files to fresh private files. Never restore paths or modes from tar.
    dest = mapping(role, options)

    def write_member(rel, src, out):
        if rel.startswith("units/"):
            out.write(adapt_unit(role, rel[6:], src.read(), dest_rel=dest[rel][0]))
        else:
            shutil.copyfileobj(src, out)

    return _extract_validated(archive, set(dest), scratch, transform=write_member)


def unpack_demo(archive, scratch):
    payload = _extract_validated(archive, {"bin/spud-console"}, scratch)
    binary = payload["bin/spud-console"]
    binary.chmod(0o700)
    return binary


def check_glibc():
    libc = os.confstr("CS_GNU_LIBC_VERSION") or ""
    require(re.fullmatch(r"glibc \d+\.\d+", libc) and
            tuple(map(int, libc.split()[1].split("."))) >= (2, 39), "requires glibc 2.39 or newer")


def prepare_demo(binary, scratch, port=DEFAULT_DEMO_PORT):
    require(isinstance(port, int) and 1024 <= port <= 65535, "invalid demo port")
    demo_dir = scratch / "demo"
    demo_dir.mkdir(mode=0o700)
    token_path = demo_dir / "token"
    config_path = demo_dir / "console.toml"
    with os.fdopen(os.open(token_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as out:
        out.write(secrets.token_hex(32) + "\n")
    bind_val = f"127.0.0.1:{port}"
    with os.fdopen(os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as out:
        out.write(f"bind = {json.dumps(bind_val)}\ntoken_file = {json.dumps(str(token_path))}\n")
    return config_path, token_path, bind_val


def run_demo(args, scratch):
    require(os.geteuid() != 0, "run --demo and --demo-check as an ordinary non-root user")
    archive = stage_release(args, scratch)
    check_glibc()
    binary = unpack_demo(archive, scratch)
    port = args.demo_port if args.demo_port is not None else DEFAULT_DEMO_PORT
    config_path, token_path, bind_val = prepare_demo(binary, scratch, port)
    cmd = [str(binary), "--config", str(config_path), "--demo"]
    if args.demo_check:
        cmd.append("--check")
        subprocess.run(cmd, check=True)
        print("Demo configuration check passed (spud-console --demo --check validated config without binding a socket).")
        return
    print(f"Verified release. Starting SpudGuard sample dashboard on http://{bind_val}/ (built-in sample data only).")
    print("No files were written to your system. Press Ctrl+C to stop and erase the temporary folder.")
    print("In a second terminal, fetch the sample overview:")
    print(f"  printf 'Authorization: Bearer %s\\n' \"$(cat {shlex.quote(str(token_path))})\" "
          f"| curl --fail --header @- http://{bind_val}/")
    try:
        subprocess.run(cmd, check=True)
    except KeyboardInterrupt:
        print("\nStopped SpudGuard sample dashboard and cleaned up temporary files.")


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as src:
        while chunk := src.read(MIB):
            result.update(chunk)
    return result.hexdigest()


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def system_dir(rel, mode=0o755, create=False, created_dirs=None):
    """All ancestors of installer-owned files must be root-controlled."""
    path = ROOT
    for part in Path(rel).parts:
        path = path / part
        wanted = mode if path == ROOT / rel else 0o755
        if not path.is_symlink() and not path.exists():
            if not create:
                return path
            path.mkdir(mode=wanted)
            if created_dirs is not None:
                created_dirs.append(path)
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fchmod(fd, wanted)
            finally:
                os.close(fd)
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == ADMIN_UID and not info.st_mode & 0o022,
                f"unsafe system directory {path}")
        if wanted == 0o700:
            require(stat.S_IMODE(info.st_mode) == wanted, f"expected a private directory at {path}")
    return path


def account(name, create=False):
    try:
        user = pwd.getpwnam(name)
    except KeyError:
        if not create:
            raise Refusal(f"missing service account {name}") from None
        shell = shutil.which("nologin")
        require(shell, "install nologin first")
        subprocess.run(["useradd", "--system", "--user-group", "--no-create-home",
                        "--home-dir", "/nonexistent", "--shell", shell, name], check=True)
        user = pwd.getpwnam(name)
    group = grp.getgrgid(user.pw_gid)
    require(0 < user.pw_uid < 1000 and user.pw_gid > 0 and group.gr_name == name
            and not group.gr_mem and user.pw_dir == "/nonexistent"
            and user.pw_shell in ("/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin")
            and set(os.getgrouplist(name, user.pw_gid)) == {user.pw_gid},
            f"review conflicting service account {name}")
    return user.pw_uid, user.pw_gid


def service_dirs(role, ids, options=()):
    opts = set(options)
    specs = {f"var/lib/{name}": (*ids[user], 0o700)
             for name, user in ROLES[role]["state"].items()}
    if role == MANAGER:
        manager, gw = ids["spudguard-shadow"], ids["spudguard-gateway"]
        # The two one-way handoffs need group read access.
        specs.update({"var/lib/spudguard-shadow-ack": (manager[0], gw[1], 0o2750),
                      "var/lib/spudguard-gateway-export": (gw[0], manager[1], 0o2750),
                      "etc/spudguard-shadow": (*manager, 0o700)})
        if "with-update-check" in opts:
            specs["var/lib/spudguard-shadow-reports"] = (*manager, 0o700)
    if role == "console":
        specs["etc/spudguard-console"] = (*ids["spudguard-console"], 0o700)
    return specs


def check_dir(rel, spec, create, created_dirs=None):
    system_dir(Path(rel).parent, create=create, created_dirs=created_dirs)
    path = ROOT / rel
    if not path.is_symlink() and not path.exists():
        if not create:
            return
        path.mkdir(mode=0o700)
        if created_dirs is not None:
            created_dirs.append(path)
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchown(fd, *spec[:2])
            os.fchmod(fd, spec[2])
        finally:
            os.close(fd)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode)
            and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == spec,
            f"unexpected owner, type or mode at {path}")


def check_unit(name, removing, allow_missing=False):
    proc = subprocess.run(["systemctl", "show", "--property=ActiveState,UnitFileState,LoadState",
                           name], capture_output=True, text=True)
    fields = dict(row.split("=", 1) for row in proc.stdout.splitlines() if "=" in row)
    require(fields.get("ActiveState") == "inactive", f"check systemd and stop {name} before continuing")
    if removing:
        if allow_missing and fields.get("LoadState") == "not-found" and not fields.get("UnitFileState"):
            return
        require(proc.returncode == 0 and fields.get("LoadState") == "loaded"
                and fields.get("UnitFileState") in ("disabled", "static"),
                f"disable {name} before removing it")
    else:
        require(fields.get("LoadState") == "not-found" and not fields.get("UnitFileState"),
                f"review existing service {name} before installing")


def receipt_path(role):
    return ROOT / RECEIPTS / (role + ".json")


def write_receipt_atomic(role, receipt, *, sync_parent=True):
    """Write and atomically replace a role receipt; returns final path once published."""
    final_path = receipt_path(role)
    tmp_path = final_path.with_name(f".{role}.json.tmp")
    tmp_path.unlink(missing_ok=True)
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    published = False
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            os.fchmod(out.fileno(), 0o600)
            json.dump(receipt, out, sort_keys=True)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp_path, final_path)
        published = True
        if sync_parent:
            sync_dir(final_path.parent)
        return final_path
    except BaseException:
        if not published:
            tmp_path.unlink(missing_ok=True)
        raise


def read_receipt(role):
    path = receipt_path(role)
    if not path.exists() and not path.is_symlink():
        return None
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == ADMIN_UID and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_nlink == 1 and info.st_size <= MIB, "unsafe installation receipt")
    data = json.loads(path.read_bytes())
    require(isinstance(data, dict) and data.get("role") == role, "unexpected installation receipt")
    opts = data.get("options", [])
    require(isinstance(opts, list) and all(isinstance(o, str) and o in ROLE_OPTIONS[role] for o in opts)
            and len(set(opts)) == len(opts), "unexpected installation receipt options")
    files = data.get("files")
    require(isinstance(files, dict) and set(files) == {p for p, _ in mapping(role, opts).values()}
            and all(isinstance(h, str) and HEX64_RE.fullmatch(h) for h in files.values()),
            "unexpected installation receipt")
    links = data.get("links", {})
    require(isinstance(links, dict) and links == expected_links(role, opts),
            "unexpected installation receipt links")
    require(isinstance(data.get("uids"), dict) and isinstance(data.get("created"), dict),
            "unexpected installation receipt metadata")
    removing_flag = data.get("removing", False)
    require(isinstance(removing_flag, bool), "unexpected installation receipt state")
    return data


def verify_managed(path, mode, expected):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == ADMIN_UID and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == mode and digest(path) == expected,
            f"changed or unsafe file {path}, preserve and review it")


def verify_managed_link(path, target):
    info = path.lstat()
    require(stat.S_ISLNK(info.st_mode) and info.st_uid == ADMIN_UID and os.readlink(path) == target,
            f"changed or unsafe symlink {path}, preserve and review it")


def unescape_mountpoint(raw):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), raw)


def read_mountpoints():
    mounts = []
    for row in Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="surrogateescape").splitlines():
        parts = row.split()
        if len(parts) >= 5:
            mounts.append(unescape_mountpoint(parts[4]))
    return mounts


def _is_suspect_credential_name(name, *, allow_shadow_state=False):
    """Full parity with spud-agent rootwatch_format.rs secret_name/private_name rules,
    while allowing exact spudd manager state files under shadow-manager-1/."""
    if allow_shadow_state and name in LEGITIMATE_SHADOW_STATE_FILES:
        return False
    lower = name.lower()
    if lower in SUSPECT_CREDENTIAL_NAMES or lower.endswith(SUSPECT_CREDENTIAL_SUFFIXES):
        return True
    if (
        lower.startswith("shadow")
        or lower.startswith("gshadow")
        or lower.endswith("-")
        or (lower.startswith("ssh_host_") and lower.endswith("_key"))
        or (lower.startswith("id_") and not name.endswith(".pub"))
    ):
        return True
    return SECRET_WORD_AFTER_DOT_RE.search(lower) is not None


def _validate_and_collect_data_tree(subtree_root, plan_files, plan_dirs, mounts, *, allow_shadow_state=False):
    """Recursively validate every descendant of a data-only directory without following symlinks."""
    st_root = subtree_root.lstat()
    require(not stat.S_ISLNK(st_root.st_mode) and stat.S_ISDIR(st_root.st_mode),
            f"refusing to purge non-directory entry {subtree_root}")
    require(not any(m == str(subtree_root) or m.startswith(str(subtree_root) + "/") for m in mounts),
            f"refusing to purge a mounted tree at {subtree_root}")
    with os.scandir(subtree_root) as it:
        entries = sorted(it, key=lambda e: e.name)
    for entry in entries:
        epath = Path(entry.path)
        st = entry.stat(follow_symlinks=False)
        require(not stat.S_ISLNK(st.st_mode), f"refusing to purge symlinked entry {epath}")
        is_allowed_state_file = allow_shadow_state and stat.S_ISREG(st.st_mode) and entry.name in LEGITIMATE_SHADOW_STATE_FILES
        require(is_allowed_state_file or not _is_suspect_credential_name(entry.name),
                f"refusing to purge directory containing potential credentials at {epath}")
        require(not any(m == str(epath) or m.startswith(str(epath) + "/") for m in mounts),
                f"refusing to purge a mounted tree at {epath}")
        if stat.S_ISDIR(st.st_mode):
            _validate_and_collect_data_tree(epath, plan_files, plan_dirs, mounts)
        elif stat.S_ISREG(st.st_mode):
            plan_files.append((epath, st.st_dev, st.st_ino))
        else:
            raise Refusal(f"refusing to purge special or ambiguous entry {epath}")
    plan_dirs.append((subtree_root, st_root.st_dev, st_root.st_ino))


def plan_purge_targets(dirs, info, mounts):
    """Build an explicit, depth-validated data-only deletion plan before unlinking anything."""
    plan_files = []
    plan_dirs = []
    rmdir_if_empty = []
    preserved = []
    for rel, spec in dirs.items():
        if not rel.startswith("var/lib/"):
            continue
        check_dir(rel, spec, False)
        path = ROOT / rel
        require(not any(m == str(path) or m.startswith(str(path) + "/") for m in mounts),
                f"refusing to purge a mounted tree at {path}")
        if not path.exists() and not path.is_symlink():
            continue
        meta = path.lstat()
        require(not stat.S_ISLNK(meta.st_mode) and stat.S_ISDIR(meta.st_mode),
                f"refusing to purge non-directory data path {path}")
        require(info["created"].get(rel) == [meta.st_dev, meta.st_ino],
                f"refusing to purge pre-existing or replaced data at {path}")
        if rel == "var/lib/spudguard-shadow":
            with os.scandir(path) as it:
                entries = sorted(it, key=lambda e: e.name)
            has_protected = False
            for entry in entries:
                epath = Path(entry.path)
                st = entry.stat(follow_symlinks=False)
                require(not stat.S_ISLNK(st.st_mode), f"refusing to purge symlinked entry {epath}")
                if entry.name in SHADOW_PROTECTED_CHILDREN:
                    require(stat.S_ISDIR(st.st_mode),
                            f"refusing to purge non-directory protected entry {epath}")
                    has_protected = True
                    preserved.append(epath)
                elif entry.name in SHADOW_DATA_CHILDREN:
                    require(stat.S_ISDIR(st.st_mode),
                            f"refusing to purge non-directory shadow entry {epath}")
                    _validate_and_collect_data_tree(
                        epath, plan_files, plan_dirs, mounts,
                        allow_shadow_state=(entry.name == "shadow-manager-1"),
                    )
                else:
                    raise Refusal(
                        f"refusing to purge ambiguous entry {epath}; move custom files or keys out first"
                    )
            if not has_protected:
                # Never recursively delete var/lib/spudguard-shadow; remove parent only if empty.
                rmdir_if_empty.append((path, meta.st_dev, meta.st_ino))
        else:
            _validate_and_collect_data_tree(path, plan_files, plan_dirs, mounts)
    return {
        "files": plan_files,
        "dirs": plan_dirs,
        "rmdir_if_empty": rmdir_if_empty,
        "preserved": preserved,
    }


def execute_purge_plan(plan):
    """Remove only the pre-validated files and post-order directories, verifying (dev, ino) before removal."""
    for fpath, dev, ino in plan["files"]:
        if not fpath.exists() and not fpath.is_symlink():
            continue
        st = fpath.lstat()
        require(not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode)
                and (st.st_dev, st.st_ino) == (dev, ino),
                f"data file changed during purge at {fpath}")
        fpath.unlink()
    for dpath, dev, ino in plan["dirs"]:
        if not dpath.exists() and not dpath.is_symlink():
            continue
        st = dpath.lstat()
        require(not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode)
                and (st.st_dev, st.st_ino) == (dev, ino),
                f"data directory changed during purge at {dpath}")
        dpath.rmdir()
    for dpath, dev, ino in plan["rmdir_if_empty"]:
        if not dpath.exists() and not dpath.is_symlink():
            continue
        st = dpath.lstat()
        require(not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode)
                and (st.st_dev, st.st_ino) == (dev, ino),
                f"data directory changed during purge at {dpath}")
        if not any(dpath.iterdir()):
            dpath.rmdir()


def change(role, payload=None, purge=False, options=()):
    """Use only constant destinations. Shared spudctl must be byte-identical."""
    removing = payload is None
    info = read_receipt(role)
    require(bool(info) == removing, "role already installed" if not removing else "no receipt for this role")
    resuming_removal = bool(removing and info.get("removing", False))
    active_opts = tuple(sorted(info.get("options", ()))) if removing else tuple(sorted(set(options)))
    require(set(active_opts) <= ROLE_OPTIONS[role], f"unsupported options for {role}")
    shared = {}
    shared_links = {}
    for other in ROLES.keys() - {role}:
        if receipt := read_receipt(other):
            shared.update(receipt["files"])
            shared_links.update(receipt.get("links", {}))
    role_map = mapping(role, active_opts)
    links = expected_links(role, active_opts)
    files = {} if removing else {rel: digest(payload[src]) for src, (rel, _) in role_map.items()}
    for src, (rel, mode) in role_map.items():
        path = ROOT / rel
        system_dir(Path(rel).parent, 0o700 if mode == 0o600 else 0o755)
        if rel in shared:
            require(shared[rel] == (info["files"] if removing else files)[rel], "shared program version differs")
            verify_managed(path, mode, shared[rel])
        elif removing:
            if not (resuming_removal and not path.exists() and not path.is_symlink()):
                verify_managed(path, mode, info["files"][rel])
        else:
            require(not path.is_symlink() and not path.exists(), f"refusing to overwrite {path}")
        if rel.startswith(UNITS + "/"):
            check_unit(path.name, removing, allow_missing=resuming_removal)
    for link_rel, target in links.items():
        link_path = ROOT / link_rel
        system_dir(Path(link_rel).parent, 0o755)
        if link_rel in shared_links:
            require(shared_links[link_rel] == target, "shared symlink target differs")
            verify_managed_link(link_path, target)
        elif removing:
            if not (resuming_removal and not link_path.exists() and not link_path.is_symlink()):
                verify_managed_link(link_path, target)
        else:
            require(not link_path.is_symlink() and not link_path.exists(), f"refusing to overwrite {link_path}")
    ids = {user: account(user, create=not removing) for user in ROLES[role]["users"]}
    dirs = service_dirs(role, ids, active_opts)
    if removing:
        require(info["uids"] == {n: list(pair) for n, pair in ids.items()}, "service identities changed")
        purge_plan = None
        if purge:
            mounts = read_mountpoints()
            purge_plan = plan_purge_targets(dirs, info, mounts)
        # Persist resumable removal state before unlinking so an interrupted removal can be retried.
        if not resuming_removal:
            in_progress = dict(info)
            in_progress["removing"] = True
            write_receipt_atomic(role, in_progress)
        if purge_plan is not None:
            execute_purge_plan(purge_plan)
        for link_rel in links.keys() - shared_links.keys():
            (ROOT / link_rel).unlink(missing_ok=True)
        for rel in info["files"].keys() - shared.keys():
            (ROOT / rel).unlink(missing_ok=True)
        receipt_path(role).unlink()
        sync_dir(receipt_path(role).parent)
        if purge_plan is not None:
            preserved = purge_plan["preserved"]
            if preserved:
                kept = ", ".join(str(p) for p in preserved)
                print(f"Removed managed files and data-only state. Preserved protected key trees ({kept}), "
                      "accounts, configuration and external backups.")
            else:
                print("Removed managed files and installer-created data-only state. "
                      "Accounts, keys, configuration and external backups retained.")
        else:
            print("Removed managed files. Accounts, keys, configuration, local state and external backups retained.")
        return

    created = []
    created_dir_paths = []
    created_dirs = {}
    try:
        for rel, spec in dirs.items():
            path = ROOT / rel
            fresh = not path.exists()
            check_dir(rel, spec, True, created_dirs=created_dir_paths)
            if fresh and rel.startswith("var/lib/"):
                meta = path.lstat()
                created_dirs[rel] = [meta.st_dev, meta.st_ino]
        if role != "console":
            system_dir("etc/spudguard/pki", create=True, created_dirs=created_dir_paths)
        if role == MANAGER:
            system_dir("etc/spudguard/gateway-registry/private", 0o700, True, created_dirs=created_dir_paths)
        synced_parents = set()
        for src, (rel, mode) in role_map.items():
            if rel in shared:
                continue
            system_dir(Path(rel).parent, 0o700 if mode == 0o600 else 0o755, True, created_dirs=created_dir_paths)
            path = ROOT / rel
            with payload[src].open("rb") as inp:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
                created.append(path)
                with os.fdopen(fd, "wb") as dst:
                    shutil.copyfileobj(inp, dst)
                    os.fchmod(dst.fileno(), mode)
                    dst.flush()
                    os.fsync(dst.fileno())
            synced_parents.add(path.parent)
            verify_managed(path, mode, files[rel])
        for link_rel, target in links.items():
            if link_rel in shared_links:
                continue
            system_dir(Path(link_rel).parent, 0o755, True, created_dirs=created_dir_paths)
            link_path = ROOT / link_rel
            os.symlink(target, link_path)
            created.append(link_path)
            synced_parents.add(link_path.parent)
            verify_managed_link(link_path, target)
        for parent in sorted(synced_parents):
            sync_dir(parent)
        receipt = {
            "role": role,
            "files": files,
            "uids": {n: list(pair) for n, pair in ids.items()},
            "created": created_dirs,
        }
        if active_opts:
            receipt["options"] = list(active_opts)
        if links:
            receipt["links"] = links
        final_receipt = write_receipt_atomic(role, receipt, sync_parent=False)
        sync_dir(final_receipt.parent)
    except BaseException:
        # Reconcile against actual filesystem state (the role receipt did not exist before `try`
        # under the exclusive RECEIPTS lock), closing any async-exception window after os.replace.
        rec = receipt_path(role)
        rec.with_name(f".{role}.json.tmp").unlink(missing_ok=True)
        should_rollback = True
        if rec.exists() or rec.is_symlink():
            try:
                rec.unlink()
                try:
                    sync_dir(rec.parent)
                except OSError:
                    pass
            except OSError:
                # Receipt remains published on disk; preserve installed files so receipt and files stay consistent.
                should_rollback = False
        if should_rollback:
            for path in reversed(created):
                path.unlink(missing_ok=True)
            for d in reversed(created_dir_paths):
                try:
                    d.rmdir()
                except OSError:
                    pass
        raise


def apply(role, payload=None, purge=False, options=()):
    require(os.geteuid() == 0, "run as root to change the system")
    directory = system_dir(RECEIPTS, 0o700, True)
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        change(role, payload, purge, options)
        try:
            subprocess.run(["systemctl", "daemon-reload"], check=True)
        except subprocess.CalledProcessError:
            print("File changes completed, but `systemctl daemon-reload` failed. "
                  "Inspect systemd and run `systemctl daemon-reload` manually.", file=sys.stderr)
            raise
    finally:
        os.close(fd)


def guidance(role, options=()):
    opts = set(options)
    print(f"Use the examples in /etc/spudguard/examples/{role}/. Replace all sample values.")
    print("Keep containment off. No services were enabled or started.")
    if role == MANAGER:
        print("""Follow Getting started steps 2–5 in the matching release.
Accounts spudguard-shadow and spudguard-gateway match the shipped units. Keep the paths unchanged.
Skip duplicate accounts, directories and unit copies. Omit sudo in a root shell.""")
        if "link-spudctl" in opts:
            print("spudctl is linked at /usr/local/sbin/spudctl -> /usr/local/libexec/spudguard/spudctl.")
        else:
            print("""spudctl is at /usr/local/libexec/spudguard/spudctl. For bare spudctl commands, link it once:
  ln -s /usr/local/libexec/spudguard/spudctl /usr/local/sbin/spudctl""")
        if "with-fleet-sensor" in opts:
            print("spud-agent and units/spud-agent.service are staged in /opt/spudguard/build/ for spudctl fleet.")
        else:
            print("""This role stages only spudd and spudctl. To add spud-agent for spudctl fleet to an existing install,
extract bin/spud-agent and units/spud-agent.service from the same verified full archive into
/opt/spudguard/build/ (or uninstall this role and reinstall with --with-fleet-sensor).""")
        if "with-update-check" in opts:
            print("Read-only update timer staged (disabled). Configure /etc/spudguard/update.toml before enabling spudguard-update-check.timer.")
        print("""Per endpoint use spudctl fleet or the sensor role, never both.
Configure the manager site and alert source, keys, gateway and private address allowlist.
For live browser sign-in, configure the manager's console and operator_store.
After private PKI and fleet setup, preview enrollment using your machine name.
  /usr/local/libexec/spudguard/spudctl fleet plan --list /etc/spudctl/fleet.toml --machine host1
After review, use the matching release's sensor program and unit for the target architecture.
  /usr/local/libexec/spudguard/spudctl fleet add --list /etc/spudctl/fleet.toml --machine host1 --apply
  /usr/local/libexec/spudguard/spudctl fleet status --list /etc/spudctl/fleet.toml --machine host1
For manual enrollment, compare the request summary with the sensor's copy before confirming.
  /usr/local/libexec/spudguard/spudd gateway-enroll --config /etc/spudguard/gateway.toml --request /root/request.json
  /usr/local/libexec/spudguard/spudd gateway-enroll --config /etc/spudguard/gateway.toml --request /root/request.json --confirm "${DEVICE_ID:?}"
After the first manager backup, run as root from / and require exit 0.
  cd /
  live=/var/lib/spudguard-shadow-backup/live
  latest=$(runuser -u spudguard-shadow -- tail -n 1 "$live/publish-order")
  runuser -u spudguard-shadow -- /usr/local/libexec/spudguard/spudd verify-backup --snapshot "$live/snapshots/${latest:?}" --full
Back up the gateway store and registry separately. Seal enrollment keys separately.
Rehearse a paired restore before migration or rollback.""")
    elif role == "sensor":
        if "link-spudctl" in opts:
            print("spudctl is linked at /usr/local/sbin/spudctl -> /usr/local/libexec/spudguard/spudctl.")
        print(r"""Configure /etc/spudguard/agent.toml, trust pins and this sensor's own keys first.
Run as root from / with the asset name and assigned 32-hex identifiers in the variables below.
Enroll all automatic control sources (health, gap, policy, quarantine, canary) plus every configured
collection source (journal and tail for the default example; add --source net=medium before enabling
[arp_watch] or net_conn, --source audit=medium for auditd, --source fim=medium for FIM):
  runuser -u spudguard-agent -- /usr/local/libexec/spudguard/spud-agent --config /etc/spudguard/agent.toml --supervise --check
  runuser -u spudguard-agent -- /usr/local/libexec/spudguard/spud-agent enroll-request \
    --config /etc/spudguard/agent.toml --out /var/lib/spudguard-agent/request.json \
    --asset "${ASSET:?}" --detector-device "${DETECTOR_DEVICE:?}" --enrollment "${ENROLLMENT:?}" \
    --boot "${BOOT:?}" --target "${TARGET:?}" --vantage "${VANTAGE:?}" \
    --source health=medium --source gap=medium --source policy=medium \
    --source quarantine=medium --source canary=medium \
    --source journal=medium --source tail=medium
Transfer just request.json to the gateway. Compare the printed summary before confirming there.""")
    else:
        print("""This standalone console reads offline snapshots. For live sign-in use manager-gateway.
Set the loopback bind, token_file in /etc/spudguard-console and shadow_dir under
/var/lib/spudguard-console in /etc/spudguard-console/console.toml. Leave operator_store unset.
Use 0600 files owned by spudguard-console. Check as root from / before starting.
  runuser -u spudguard-console -- /usr/local/libexec/spudguard/spud-console --config /etc/spudguard-console/console.toml --check""")


def ask_yes_no(prompt, default, input_fn):
    raw = input_fn(prompt).strip().lower()
    if not raw:
        return default
    require(raw in ("y", "yes", "n", "no"), "enter y or n")
    return raw in ("y", "yes")


def prompt_guided(input_fn=input, is_root=None):
    """Collect a small set of validated choices and return CLI argv for install_payload."""
    if is_root is None:
        is_root = os.geteuid() == 0
    default_choice = "2" if is_root else "1"
    default_ver = default_release_tag()
    print("SpudGuard guided Linux setup (read-only by default; no service is enabled or started).")
    if is_root:
        print("  1) Try the sample web dashboard (unavailable as root; run as a normal user)")
    else:
        print("  1) Try the sample web dashboard now (no root, no system changes)")
    print("  2) Stage Manager + Gateway + live web dashboard (manager-gateway)")
    print("  3) Stage Linux endpoint sensor (sensor)")
    print("  4) Stage offline snapshot console (console)")
    choice = input_fn(f"Choose 1-4 [{default_choice}]: ").strip() or default_choice
    modes = {"1": "demo", "2": MANAGER, "3": "sensor", "4": "console"}
    require(choice in modes, "choose 1, 2, 3 or 4")
    selected = modes[choice]
    if selected == "demo":
        require(not is_root, "run --demo as an ordinary non-root user")

    src_choice = input_fn("Release source: 1) Official GitHub release tag, 2) Local archive [1]: ").strip() or "1"
    require(src_choice in ("1", "2"), "choose 1 or 2")
    argv = []
    if src_choice == "1":
        version = input_fn(f"Release tag [{default_ver}]: ").strip() or default_ver
        validate_version(version)
        argv.extend(["--release", version])
    else:
        archive = input_fn("Path to local spudguard-v*.tar.gz: ").strip()
        require(bool(archive), "archive path is required")
        argv.extend(["--archive", archive])

    if selected == "demo":
        argv.append("--demo")
    else:
        argv.extend(["--role", selected])
        if ask_yes_no("Preview only (--dry-run) first? [Y/n]: ", True, input_fn):
            argv.append("--dry-run")
        if selected in (MANAGER, "sensor"):
            if ask_yes_no("Link /usr/local/sbin/spudctl onto PATH? [Y/n]: ", True, input_fn):
                argv.append("--link-spudctl")
        if selected == MANAGER:
            if ask_yes_no("Also stage spud-agent in /opt/spudguard/build/ for spudctl fleet? [y/N]: ", False, input_fn):
                argv.append("--with-fleet-sensor")
            if ask_yes_no("Also stage disabled read-only spudguard-update-check timer? [y/N]: ", False, input_fn):
                argv.append("--with-update-check")

    rendered = "bash install-spudguard.sh " + " ".join(shlex.quote(a) for a in argv)
    print("\nPlanned command:\n  " + rendered)
    if not ask_yes_no("Continue? [y/N]: ", False, input_fn):
        print("Cancelled. No changes made.")
        return None
    return argv


def main(argv=None):
    os.umask(0o077)
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    args = parse_args(argv)
    if args.guided:
        require(sys.stdin.isatty(), "--guided requires an interactive terminal")
        guided_argv = prompt_guided()
        if guided_argv is None:
            return
        args = parse_args(guided_argv)
    if args.uninstall:
        if args.dry_run:
            try:
                info = read_receipt(args.role) if receipt_path(args.role).exists() else None
            except PermissionError:
                info = None
            active_opts = tuple(sorted(info.get("options", ()))) if info else ()
            print("Removal preview only. Stop and disable units first. Only unchanged receipt files can be removed.")
            for path, _ in mapping(args.role, active_opts).values():
                print("  /" + path)
            for link_rel, target in expected_links(args.role, active_opts).items():
                print(f"  /{link_rel} -> {target}")
            if args.purge_data:
                print("Purge requested for installer-created data-only role directories under /var/lib "
                      "(preserving /var/lib/spudguard-shadow/model-keys if present, keys, and /etc configuration; "
                      "ambiguous directories are refused):")
                for path in service_dirs(args.role, dict.fromkeys(ROLES[args.role]["users"], (0, 0)), active_opts):
                    if path.startswith("var/lib/"):
                        print("  /" + path)
            else:
                print("Retain all evidence and backups.")
        else:
            apply(args.role, purge=args.purge_data)
        return
    if args.demo or args.demo_check:
        require(os.geteuid() != 0, "run --demo and --demo-check as an ordinary non-root user")
        with tempfile.TemporaryDirectory(prefix="spudguard-demo-") as tmp:
            run_demo(args, Path(tmp).resolve())
        return
    options = selected_options(args)
    # Real installs use a private root-controlled directory irrespective of TMPDIR.
    base = None if args.verify_only or args.dry_run else "/var/tmp"
    if base:
        require(os.geteuid() == 0, "use --verify-only, --dry-run or --demo without root")
        for script in (__file__, HERE / "verify_release_tarball.sh"):
            system_dir(Path(script).resolve().parent.relative_to(ROOT))
            info = Path(script).lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == ADMIN_UID and not info.st_mode & 0o022,
                    "keep the authenticated toolkit root-owned under a protected directory")
    with tempfile.TemporaryDirectory(prefix="spudguard-", dir=base) as tmp:
        scratch = Path(tmp).resolve()
        archive = stage_release(args, scratch)
        if args.verify_only:
            print("Signature and archive checksum verified. No files unpacked.")
            return
        check_glibc()
        payload = unpack(archive, args.role, scratch, options)
        if args.dry_run:
            print("Dry run. No system changes. Root will check account ownership, services and destinations.")
            print("System accounts", *ROLES[args.role]["users"])
            for rel, mode in mapping(args.role, options).values():
                print(f"  {mode:04o} /{rel}")
            for link_rel, target in expected_links(args.role, options).items():
                print(f"  link /{link_rel} -> {target}")
        else:
            apply(args.role, payload, options=options)
            print(f"Installed {args.role}. Receipt at {receipt_path(args.role)}")
        guidance(args.role, options)


if __name__ == "__main__":
    try:
        main()
    except (Refusal, OSError, subprocess.CalledProcessError, tarfile.TarError, EOFError,
            ValueError, KeyError, TypeError) as error:
        print(f"SpudGuard stopped. {error}", file=sys.stderr)
        sys.exit(1)
