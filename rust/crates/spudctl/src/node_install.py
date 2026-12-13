"""Rooted, serialized disposable installation transaction; invoked only by Runner.
Payload mirrors fixed destination paths. No shell, account discovery, nft or service
start. Existing evidence/config must match; never overwrite enrollment or journals.
The sibling transaction directory survives an uncommitted CLI exit.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys

# BEGIN bridge-qualification-v2
# Install-time mirror of spud-execd src/qualification.rs and src/config.rs (Stage A4).
# The installer never writes, upgrades or signs a qualification or receipt: it refuses
# to install a pair that spud-execd would refuse at load. spud-execd still checks
# everything again at every load (and the installed package versions, which this does not).
QUALIFICATION_V1 = 'spudguard.bridge-qualification.v1'
QUALIFICATION_V2 = 'spudguard.bridge-qualification.v2'
RECEIPT_SCHEMA = 'spudguard.bridge-qualification-receipt.v1'
RECEIPT_RESULT = 'qualified'
CLEANUP_ABI = 'spudguard.bridge-cleanup.v1'
# The only receipt destination in the inventory.
RECEIPT_PATH = '/etc/spudguard/qualification-receipt.json'
QUALIFICATION_KEYS = ('schema', 'node', 'static_source_sha256', 'static_dump_sha256', 'nft_sha256',
                      'kernel_release', 'cleanup_abi', 'receipt', 'receipt_sha256',
                      'pve_manager_version', 'qemu_server_version', 'systemd_version')
BOUND_VERSIONS = ('pve_manager_version', 'qemu_server_version', 'systemd_version')
RECEIPT_BOUND = ('node', 'static_source_sha256', 'static_dump_sha256', 'nft_sha256', 'kernel_release',
                 'cleanup_abi', 'pve_manager_version', 'qemu_server_version', 'systemd_version')
RECEIPT_OPTIONAL = ('protected_sha256', 'response_site')
RECEIPT_OWN = ('schema', 'result', 'qualified_at', 'reviewer', 'evidence_sha256')
MAX_QUALIFICATION_BYTES = 16384
MAX_RECEIPT_BYTES = 65536
QUALIFIED_AT_MIN, QUALIFIED_AT_MAX = 1_600_000_000, 4_102_444_800

class Refused(Exception):
    """A named refusal; the code matches spud-execd's where one exists."""

def refuse(code):
    raise Refused(code)

def _ascii_only(s, allowed):
    return isinstance(s, str) and s.isascii() and all(c.isalnum() or c in allowed for c in s)

def valid_version(s):
    # 1..=64 bytes, ASCII digit first, only [0-9A-Za-z.+~:-].
    return _ascii_only(s, '.+~:-') and 0 < len(s) <= 64 and s[0] in '0123456789'

def valid_kernel_release(s):
    return _ascii_only(s, '._+~-') and 0 < len(s) <= 128

def valid_token(s):
    return _ascii_only(s, '._-') and 0 < len(s) <= 64

def valid_sha256(s):
    return isinstance(s, str) and len(s) == 64 and all(c in '0123456789abcdef' for c in s)

def valid_receipt_path(s):
    # Raw segments: no empty, '.' or '..' segment, so no trailing or repeated '/'.
    return (isinstance(s, str) and s.isascii() and len(s) <= 1024 and all('!' <= c <= '~' for c in s)
            and s.startswith('/') and all(seg not in ('', '.', '..') for seg in s[1:].split('/')))

def strict_json(raw, limit, code):
    """Bounded UTF-8 JSON object: no BOM, duplicate keys, floats, NaN, surrogates or out-of-range ints."""
    if len(raw) > limit or raw.startswith(b'\xef\xbb\xbf'):
        refuse(code)
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                refuse(code)
            out[k] = v
        return out
    def integer(text):
        n = int(text)
        if not -2**63 <= n < 2**63:
            refuse(code)
        return n
    def no_float(_):
        refuse(code)
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=pairs, parse_int=integer,
                           parse_float=no_float, parse_constant=no_float)
        if not isinstance(value, dict):
            refuse(code)
        canonical(value).encode('utf-8')
    except (UnicodeDecodeError, UnicodeEncodeError, ValueError, RecursionError):
        refuse(code)
    return value

def canonical(value):
    # Type-exact comparison form: true != 1, "1" != 1.
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)

def check_qualification(q):
    """The qualification checks spud-execd config.rs makes without host reads."""
    if not isinstance(q, dict):
        refuse('local_config_invalid')
    # v1 bound no platform versions or receipt: never upgraded, never accepted.
    if q.get('schema') == QUALIFICATION_V1:
        refuse('qualification_requalification_required')
    keys = set(QUALIFICATION_KEYS) | {k for k in RECEIPT_OPTIONAL if k in q}
    if set(q) != keys or not all(isinstance(q[k], str) for k in QUALIFICATION_KEYS):
        refuse('local_config_invalid')
    if q['schema'] != QUALIFICATION_V2 or q['cleanup_abi'] != CLEANUP_ABI:
        refuse('qualification_mismatch')
    for k in ('static_source_sha256', 'static_dump_sha256', 'nft_sha256', 'receipt_sha256'):
        if not valid_sha256(q[k]):
            refuse('local_config_invalid')
    if 'protected_sha256' in q and not valid_sha256(q['protected_sha256']):
        refuse('local_config_invalid')
    if (not all(valid_version(q[k]) for k in BOUND_VERSIONS) or not valid_kernel_release(q['kernel_release'])
            or not valid_receipt_path(q['receipt'])):
        refuse('local_config_invalid')
    # Installer-only: the inventory installs the receipt at one fixed path.
    if q['receipt'] != RECEIPT_PATH:
        refuse('node_install_receipt_path')

def check_receipt(raw, q):
    """Port of spud-execd qualification::check_receipt: digest, strict parse, keys, formats, bound fields."""
    if len(raw) > MAX_RECEIPT_BYTES or hashlib.sha256(raw).hexdigest() != q['receipt_sha256']:
        refuse('qualification_receipt_mismatch')
    r = strict_json(raw, MAX_RECEIPT_BYTES, 'qualification_receipt_invalid')
    keys = set(RECEIPT_OWN) | set(RECEIPT_BOUND) | {k for k in RECEIPT_OPTIONAL if k in q}
    if set(r) != keys:
        refuse('qualification_receipt_invalid')
    at = r['qualified_at']
    if (r['schema'] != RECEIPT_SCHEMA or r['result'] != RECEIPT_RESULT or not valid_token(r['reviewer'])
            or not valid_sha256(r['evidence_sha256'])
            or type(at) is not int or not QUALIFIED_AT_MIN <= at < QUALIFIED_AT_MAX):
        refuse('qualification_receipt_invalid')
    for k in RECEIPT_BOUND:
        if not isinstance(r[k], str):
            refuse('qualification_receipt_invalid')
        if r[k] != q[k]:
            refuse('qualification_receipt_mismatch')
    for k in RECEIPT_OPTIONAL:
        if k in q and canonical(r[k]) != canonical(q[k]):
            refuse('qualification_receipt_mismatch')

def parse_staged_qualification(raw):
    """Parse a staged qualification.json strictly and refuse v1 before any fill-in."""
    q = strict_json(raw, MAX_QUALIFICATION_BYTES, 'local_config_invalid')
    if q.get('schema') == QUALIFICATION_V1:
        refuse('qualification_requalification_required')
    return q

def qualification_bytes(q, receipt_raw):
    """Final installed qualification bytes, refused unless the pair would load in spud-execd."""
    check_qualification(q)
    out = json.dumps(q, sort_keys=True, separators=(',', ':')).encode()
    # The installed bytes themselves must pass spud-execd's strict bounded parse.
    if canonical(strict_json(out, MAX_QUALIFICATION_BYTES, 'local_config_invalid')) != canonical(q):
        refuse('local_config_invalid')
    check_receipt(receipt_raw, q)
    return out
# END bridge-qualification-v2

os.umask(0o077)
root, source = map(Path, sys.argv[1:3])
op = sys.argv[3]
mode = sys.argv[4]
files = json.loads(sys.argv[5])['files']
if mode == 'fresh-real-host-v1':
    # HOST_IMPLEMENTATION
    sys.exit(0)
assert mode == 'rooted'
assert root.is_absolute() and root != Path('/') and root.resolve() == root
assert source.is_absolute() and source.resolve() == source
assert root.is_dir() and not root.is_symlink()
assert not root.is_relative_to(source) and not source.is_relative_to(root)
# Refuse symlinks and special files anywhere before copying or deleting.
def safe_tree(base):
    for p in [base, *base.rglob('*')]:
        m = p.lstat()
        assert stat.S_ISREG(m.st_mode) or stat.S_ISDIR(m.st_mode), 'unsafe entry'
        assert m.st_uid == 0 and not m.st_mode & 0o022, 'untrusted tree'
        if p.is_file():
            assert m.st_nlink == 1, 'hardlinked input'

safe_tree(source)
def payload(relative):
    if relative == 'var/lib/spudguard/writer.lock': return b'spudguard-writer-v1\n'
    raw = (source / relative).read_bytes()
    etc = source / 'etc/spudguard'
    if relative == 'etc/spudguard/qualification.json':
        qualification = parse_staged_qualification(raw)
        protected = (etc / 'protected.json').read_bytes()
        assert 0 < len(protected) <= 4 * 1024 * 1024, 'protected capacity'
        qualification['protected_sha256'] = hashlib.sha256(protected).hexdigest()
        site = etc / 'spudguard-site.toml'
        if site.exists():
            import tomllib
            qualification['response_site'] = tomllib.loads(site.read_text())['response']
        assert qualification['response_site']['armable_nodes'], 'unconfigured response site'
        return qualification_bytes(qualification, (source / RECEIPT_PATH.lstrip('/')).read_bytes())
    if relative == 'etc/spudguard/quarantine.json':
        config = json.loads(raw)
        assert config['qualification'] == '/etc/spudguard/qualification.json'
        config['qualification_sha256'] = hashlib.sha256(payload('etc/spudguard/qualification.json')).hexdigest()
        return json.dumps(config, sort_keys=True, separators=(',', ':')).encode()
    return raw

# sg-exec must already be provisioned in the target; no host NSS/account changes.
accounts = [line.split(':') for line in (root / 'etc/passwd').read_text().splitlines()]
account = [a for a in accounts if a[0] == 'sg-exec']
assert len(account) == 1
uid, gid = map(int, account[0][2:4])
txn = root.parent / (root.name + '.spudguard-transaction')

def sync_tree(base):
    for p in [*base.rglob('*'), base]:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

def fingerprint(base):
    out = {}
    for p in [base, *sorted(base.rglob('*'))]:
        m = p.lstat()
        assert not p.is_symlink()
        out[str(p.relative_to(base))] = [stat.S_IMODE(m.st_mode), m.st_uid, m.st_gid,
            hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None]
    return out

def destination(item):
    path = root / item['path'].lstrip('/')
    for parent in [path, *path.parents]:
        if parent == root.parent:
            break
        assert not parent.is_symlink(), 'symlink target'
    return path

def expected(item):
    return (uid, gid) if item['owner'] == 'sg-exec:sg-exec' else (0, gid if item['owner'] == 'root:sg-exec' else 0)

def verify():
    for item in files:
        path = destination(item)
        m = path.lstat()
        assert not path.is_symlink() and (m.st_uid, m.st_gid) == expected(item), str(path)
        assert stat.S_IMODE(m.st_mode) == int(item['mode'], 8), str(path)
        if item['mode'] == '0700':
            assert path.is_dir()
        else:
            assert path.is_file() and m.st_nlink == 1
            assert path.read_bytes() == payload(item['path'].lstrip('/')), str(path)

if op == 'prepare':
    # No live-state upgrade protocol is qualified. In particular a snapshot
    # restore must never replace the persistent writer.lock inode or journals.
    state = root / 'var/lib/spudguard'
    assert not state.exists() or not any(p.is_file() for p in state.rglob('*')), 'existing state upgrade unqualified'
    safe_tree(root)
    # Refuse a bad payload (e.g. a v1 or unbound qualification) before any snapshot.
    for item in files:
        if item['mode'] != '0700':
            payload(item['path'].lstrip('/'))
    assert not txn.exists(), 'active transaction'
    txn.mkdir(mode=0o700)
    shutil.copytree(root, txn / 'before', copy_function=shutil.copy2)
    (txn / 'fingerprint.json').write_text(json.dumps(fingerprint(root), sort_keys=True))
    sync_tree(txn)
elif op == 'install':
    assert (txn / 'before').is_dir()
    for item in files:
        path = destination(item)
        for parent in reversed(path.parents):
            if parent == root.parent: continue
            if not parent.exists():
                parent.mkdir(mode=0o755)
                parent.chmod(0o755)
        if item['mode'] == '0700':
            path.mkdir(mode=0o700, exist_ok=True)
        else:
            src = source / item['path'].lstrip('/')
            assert src.is_file() or item['path'] == '/var/lib/spudguard/writer.lock'
            if path.exists() and item['retain_on_uninstall']:
                assert path.read_bytes() == payload(item['path'].lstrip('/')), 'existing evidence differs'
            else:
                pending = path.with_name(path.name + '.install-pending')
                with pending.open('xb') as f:
                    f.write(payload(item['path'].lstrip('/')))
                    f.flush()
                    os.fsync(f.fileno())
                pending.replace(path)
        os.chown(path, *expected(item))
        path.chmod(int(item['mode'], 8))
    sync_tree(root)
elif op == 'verify':
    verify()
elif op == 'rollback':
    assert (txn / 'before').is_dir()
    before = json.loads((txn / 'fingerprint.json').read_text())
    shutil.rmtree(root)
    shutil.copytree(txn / 'before', root, copy_function=shutil.copy2)
    for name, (_, owner, group, _) in before.items():
        os.chown(root / name, owner, group)
    sync_tree(root)
    assert fingerprint(root) == before, 'rollback mismatch'
    shutil.rmtree(txn)
elif op == 'commit':
    verify()
    assert (txn / 'before').is_dir()
    shutil.rmtree(txn)
elif op == 'uninstall':
    assert not txn.exists(), 'commit or roll back first'
    retained = {str(destination(i)): fingerprint(destination(i))
                for i in files if i['retain_on_uninstall']}
    for item in files:
        if not item['retain_on_uninstall']:
            destination(item).unlink(missing_ok=True)
    for name, before in retained.items():
        path = Path(name)
        assert fingerprint(path) == before
    sync_tree(root)
else:
    raise ValueError('unknown operation')
print(op + ': verified')
