"""Synthetic Stage A4 qualification v2 + receipt pair for the install harnesses.

Pure and unprivileged: example.test names and synthetic digests only. Never
installed on a host and never qualification evidence.

The pair is staged the way `spudctl install-node` reads it: the staged
qualification.json carries `response_site` (the payload has no
spudguard-site.toml) and the installer fills `protected_sha256` from the staged
protected.json. The receipt repeats both, so the installer's fill-in, its
refusal mirror and spud-execd's receipt check all accept the installed pair.
"""
import hashlib
import json

SCHEMA_V2 = 'spudguard.bridge-qualification.v2'
RECEIPT_SCHEMA = 'spudguard.bridge-qualification-receipt.v1'
CLEANUP_ABI = 'spudguard.bridge-cleanup.v1'
# The inventory's only receipt destination (spudctl node_install.rs RECEIPT).
RECEIPT_PATH = '/etc/spudguard/qualification-receipt.json'
RECEIPT_BOUND = ('node', 'static_source_sha256', 'static_dump_sha256', 'nft_sha256', 'kernel_release',
                 'cleanup_abi', 'pve_manager_version', 'qemu_server_version', 'systemd_version')
RECEIPT_OPTIONAL = ('protected_sha256', 'response_site')


def synthetic_sha256(label):
    return hashlib.sha256(b'spudguard synthetic fixture: ' + label.encode()).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def filled_qualification(protected, response_site):
    """The qualification as the installer completes it (before receipt_sha256)."""
    return {
        'schema': SCHEMA_V2,
        'node': 'hv2.example.test',
        'static_source_sha256': synthetic_sha256('static-source'),
        'static_dump_sha256': synthetic_sha256('static-dump'),
        'nft_sha256': synthetic_sha256('nft'),
        'kernel_release': '6.8.12-9-pve',
        'cleanup_abi': CLEANUP_ABI,
        'receipt': RECEIPT_PATH,
        'pve_manager_version': '8.4.1',
        'qemu_server_version': '8.3.12',
        'systemd_version': '252.36-1~deb12u1',
        'protected_sha256': hashlib.sha256(protected).hexdigest(),
        'response_site': response_site,
    }


def receipt_for(q):
    """Receipt fields for qualification `q`: its own fields plus every bound/optional one it has."""
    r = {'schema': RECEIPT_SCHEMA, 'result': 'qualified', 'qualified_at': 1765000000,
         'reviewer': 'synthetic-test', 'evidence_sha256': synthetic_sha256('evidence')}
    r.update({k: q[k] for k in RECEIPT_BOUND + RECEIPT_OPTIONAL if k in q})
    return r


def staged_pair(protected, response_site):
    """(staged qualification.json bytes, receipt bytes) for a payload whose protected.json is `protected`.

    The staged qualification omits `protected_sha256` (the installer fills it) and
    binds the receipt by `receipt_sha256` over the exact receipt bytes.
    """
    q = filled_qualification(protected, response_site)
    receipt = encode(receipt_for(q))
    staged = {k: v for k, v in q.items() if k != 'protected_sha256'}
    staged['receipt_sha256'] = hashlib.sha256(receipt).hexdigest()
    return encode(staged), receipt
