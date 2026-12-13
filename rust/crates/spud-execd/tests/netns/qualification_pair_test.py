"""Offline, unprivileged check of host-install.py's synthetic v2 qualification + receipt pair.

No namespace, root, network or host files: it runs the installer's own
bridge-qualification-v2 section from spudctl's node_install.py against the pair
from qualification_pair.py, mirroring the host payload() fill-in, and checks
that host-install.py stages that pair. Usage:

    PYTHONDONTWRITEBYTECODE=1 python3 -I -B qualification_pair_test.py [PROJECT_ROOT]
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
project = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else here.parents[4]
spudctl = project / 'rust/crates/spudctl/src'

spec = importlib.util.spec_from_file_location('qualification_pair', here / 'qualification_pair.py')
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)

# The installer's refusal mirror, exactly as embedded in spudctl.
installer_source = (spudctl / 'node_install.py').read_text()
start = installer_source.index('# BEGIN bridge-qualification-v2')
end = installer_source.index('# END bridge-qualification-v2')
installer = {'hashlib': hashlib, 'json': json}
exec(compile(installer_source[start:end], 'node_install.py[bridge-qualification-v2]', 'exec'), installer)
Refused = installer['Refused']

# The fill-in mirrored below must still be the one the fresh-host path (host-install.py's
# CLI half) runs; the rooted path parses and checks the same way.
host_source = (spudctl / 'node_install_host.py').read_text()
for text in ("q = parse_staged_qualification(raw)",
             "q['protected_sha256'] = hashlib.sha256((source/'etc/spudguard/protected.json').read_bytes()).hexdigest()",
             "assert q['response_site']['armable_nodes']",
             "return qualification_bytes(q, (source / RECEIPT_PATH.lstrip('/')).read_bytes())"):
    assert text in host_source, text
for text in ("qualification = parse_staged_qualification(raw)",
             "return qualification_bytes(qualification, (source / RECEIPT_PATH.lstrip('/')).read_bytes())"):
    assert text in installer_source, text


def fill(staged, protected, receipt):
    """Mirror of node_install_host.py payload() for qualification.json (no site.toml staged)."""
    q = installer['parse_staged_qualification'](staged)
    q['protected_sha256'] = hashlib.sha256(protected).hexdigest()
    assert q['response_site']['armable_nodes']
    return installer['qualification_bytes'](q, receipt)


def code(f, *a):
    try:
        f(*a)
    except Refused as e:
        return e.args[0]
    return None


cases = 0


def expect(want, f, *a):
    global cases
    got = code(f, *a)
    assert got == want, (want, got)
    cases += 1


site = {'armable_nodes': ['hv2.example.test']}
protected = b'fixture'
staged, receipt = pair.staged_pair(protected, site)

# Constants agree with the installer's.
assert pair.RECEIPT_PATH == installer['RECEIPT_PATH']
assert pair.SCHEMA_V2 == installer['QUALIFICATION_V2'] and pair.RECEIPT_SCHEMA == installer['RECEIPT_SCHEMA']
assert pair.CLEANUP_ABI == installer['CLEANUP_ABI']
assert pair.RECEIPT_BOUND == installer['RECEIPT_BOUND'] and pair.RECEIPT_OPTIONAL == installer['RECEIPT_OPTIONAL']

# Happy path: the installed bytes parse back, name the receipt, and the receipt verifies.
installed = fill(staged, protected, receipt)
q = json.loads(installed)
assert q['receipt'] == pair.RECEIPT_PATH and q['receipt_sha256'] == hashlib.sha256(receipt).hexdigest()
assert q['protected_sha256'] == hashlib.sha256(protected).hexdigest() and q['response_site'] == site
installer['check_receipt'](receipt, q)
assert installed == pair.encode(q)
cases += 1
print('PASS: synthetic v2 pair installs through spudctl fill-in and receipt check', flush=True)

# The fixture host-install.py staged before Stage A4 is refused at prepare.
expect('local_config_invalid', fill, b'{"response_site":{"armable_nodes":["hv2.example.test"]}}', protected, receipt)
expect('qualification_receipt_mismatch', fill, staged, protected, b'fixture')
# A receipt made for another protected.json no longer matches after fill-in.
other_staged, other_receipt = pair.staged_pair(b'other', site)
expect('qualification_receipt_mismatch', fill, other_staged, protected, other_receipt)
# v1 is refused, never upgraded; another receipt path refuses by name.
expect('qualification_requalification_required', fill,
       pair.encode(dict(json.loads(staged), schema='spudguard.bridge-qualification.v1')), protected, receipt)
expect('node_install_receipt_path', fill,
       pair.encode(dict(json.loads(staged), receipt='/var/lib/qualification-receipt.json')), protected, receipt)
# Truncated or forged receipt bytes.
expect('qualification_receipt_mismatch', fill, staged, protected, receipt[:-1])
expect('qualification_receipt_mismatch', fill, staged, protected, receipt.replace(b'synthetic-test', b'synthetic-tesu'))
print('PASS: pre-A4 fixture, foreign protected.json, v1, foreign receipt path and forged receipt refuse', flush=True)

# host-install.py stages exactly this pair at the inventory path.
harness = (here / 'host-install.py').read_text()
for text in ("qualification_pair.staged_pair(protected, {'armable_nodes': ['hv2.example.test']})",
             "if p.name == 'qualification.json': data = staged_qualification",
             "elif i['path'] == receipt_path: data = staged_receipt",
             "elif p.name == 'protected.json': data = protected",
             "protected = b'fixture'",
             "== ('root:sg-exec', '0640')",
             "stat.S_IMODE(m.st_mode) == 0o640 and (m.st_uid, m.st_gid) == (0, 123)"):
    assert text in harness, text
# spudctl's inventory holds the receipt at that path with qualification.json's custody.
plan = (spudctl / 'node_install.rs').read_text()
assert f'pub const RECEIPT: &str = "{pair.RECEIPT_PATH}";' in plan
assert 'add(RECEIPT.into(), "root:sg-exec", "0640", true);' in plan
cases += 1
print('PASS: host-install.py stages the pair; spudctl inventory carries the receipt root:sg-exec 0640', flush=True)
print(cases, 'cases ok')
