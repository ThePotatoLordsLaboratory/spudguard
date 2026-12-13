"""Release configuration refusal ladder; called only inside run.sh's netns.
Synthetic qualification is disposable test input, never installed on the host.
Only disposable fixtures are enrolled. No host signer or authenticator is used.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from domains import binds, STAGE_A4_DIRS

project, work = map(Path, sys.argv[1:])
real_uid = os.environ.get('SPUDGUARD_REAL_UID') == '1'
service_uid = 123 if real_uid else 0
release = project / 'rust/target/quarantine-ready/release'
root = work / 'release-root'
root.mkdir(mode=0o700)
for name in ('etc', 'state', 'static', 'bin'):
    (root / name).mkdir(mode=0o700)
for name in ('nonces', 'authority', 'caps', 'plans', 'intents', 'documents', *STAGE_A4_DIRS):
    (root / 'state' / name).mkdir(mode=0o700)
for name, source in [('nft', '/usr/sbin/nft'), ('ssh-keygen', '/usr/bin/ssh-keygen')]:
    shutil.copyfile(source, root / 'bin' / name)
    (root / 'bin' / name).chmod(0o755)
static = project / 'rust/crates/spud-execd/src/bridge_assets/static.nft'
shutil.copyfile(static, root / 'static/bridge-static.nft')

def write(name, obj):
    path = root / 'etc' / name
    path.write_text(json.dumps(obj, separators=(',', ':')))
    path.chmod(0o640 if real_uid else 0o600)
    if real_uid: os.chown(path, 0, service_uid)
    return hashlib.sha256(path.read_bytes()).hexdigest()

(root / 'kernel').write_text(Path('/proc/sys/kernel/osrelease').read_text())
(root / 'hostname').write_text('hv2.example.test\n')
# Synthetic dpkg status: the qualification v2 platform versions (Stage A4).
versions = {'pve_manager_version': ('pve-manager', '8.4.1'), 'qemu_server_version': ('qemu-server', '8.3.12'),
            'systemd_version': ('systemd', '252.36-1~deb12u1')}
(root / 'dpkg-status').write_text(''.join(f'Package: {pkg}\nStatus: install ok installed\nVersion: {ver}\n\n'
                                          for pkg, ver in versions.values()))
# Owned namespace root and parent directories, fixed production paths. These
# mounts cannot affect the host. Inherits run.sh's isolated network namespace.
base = ['bwrap', '--unshare-uts', '--hostname', 'hv2.example.test', '--tmpfs', '/',
        '--dir', '/usr', '--dir', '/usr/bin', '--dir', '/usr/sbin',
        '--ro-bind', '/usr/lib', '/usr/lib', '--symlink', 'usr/lib', '/lib',
        '--symlink', 'usr/lib', '/lib64', '--dir', '/usr/local', '--dir', '/usr/local/lib',
        '--ro-bind', str(root / 'static'), '/usr/local/lib/spudguard',
        '--ro-bind', str(root / 'bin/nft'), '/usr/sbin/nft',
        '--ro-bind', str(root / 'bin/ssh-keygen'), '/usr/bin/ssh-keygen',
        '--dir', '/etc', '--ro-bind', str(root / 'etc'), '/etc/spudguard',
        '--dir', '/var', '--dir', '/var/lib', '--bind', str(root / 'state'), '/var/lib/spudguard',
        '--dir', '/var/lib/dpkg', '--ro-bind', str(root / 'dpkg-status'), '/var/lib/dpkg/status',
        '--dir', '/run', '--dir', '/run/sg-verify', '--chmod', '0700', '/run/sg-verify',
        '--dir', '/proc', '--dir', '/proc/sys', '--dir', '/proc/sys/kernel',
        '--ro-bind', str(root / 'kernel'), '/proc/sys/kernel/osrelease',
        '--ro-bind', str(root / 'hostname'), '/proc/sys/kernel/hostname',
        '--dev', '/dev', '--dir', '/app',
        '--ro-bind', str(release), '/app']

def check(label, expected):
    for role, verbs in [('sg-verify', ['admit']), ('sg-apply', ['apply', 'reconcile']), ('sg-guardian', ['cycle'])]:
        for verb in verbs:
            p = subprocess.run(base + [f'/app/{role}', '--lease', verb], input=b'', capture_output=True)
            assert p.returncode == 2 and p.stderr.decode().strip() == expected, (label, role, verb, p.returncode, p.stderr)
            assert not p.stdout, p.stdout
    assert not [p for p in (root / 'state').rglob('*') if p.is_file() and p.name != 'writer.lock'], 'unexpected durable write'
    print(f'PASS: release all roles {label}: exit 2 / {expected}', flush=True)

before = subprocess.check_output(['/usr/sbin/nft', '-j', 'list', 'ruleset'])
check('missing fixed config', 'local_config_missing')
write('quarantine.json', {})
check('invalid fixed config', 'local_config_invalid')
# These profiles keep proving the optional wait, the strictest setting.
config = {'document_wait_seconds': 86400, 'schema': 'spudguard.quarantine-config.v1', 'node': 'hv2.example.test',
          'state_root': '/var/lib/spudguard', 'approver': 'sk', 'qualification': '/etc/spudguard/qualification.json',
          'qualification_sha256': '0' * 64}
write('quarantine.json', config)
check('missing qualification', 'local_config_missing')
# Exercise the loader farther with explicitly synthetic local qualification.
pin_dump = subprocess.check_output(['/usr/sbin/nft', '-j', 'list', 'table', 'bridge', 'spudguard_contain'])
# Any valid SHA256 works for this refusal ladder: runner must never be reached.
qual = {'schema': 'spudguard.bridge-qualification.v2', 'node': 'hv2.example.test',
        'static_source_sha256': hashlib.sha256(static.read_bytes()).hexdigest(),
        'static_dump_sha256': hashlib.sha256(pin_dump).hexdigest(),
        'nft_sha256': hashlib.sha256((root / 'bin/nft').read_bytes()).hexdigest(),
        'kernel_release': Path('/proc/sys/kernel/osrelease').read_text().strip(),
        'cleanup_abi': 'spudguard.bridge-cleanup.v1', 'receipt_sha256': '0' * 64}
qual['response_site'] = {'cluster': 'cluster.example.test', 'cluster_nodes': ['hv1.example.test', 'hv2.example.test', 'hv3.example.test', 'hv4.example.test', 'hv5.example.test', 'hv6.example.test'], 'armable_nodes': ['hv1.example.test', 'hv2.example.test', 'hv4.example.test', 'hv5.example.test', 'hv6.example.test'], 'never_armed_nodes': ['hv3.example.test'], 'range_node': 'hv5.example.test', 'internal_networks': ['192.0.2.0/24', '198.51.100.0/24'], 'telemetry': '192.0.2.89', 'forensic_workstation': '192.0.2.139', 'dhcp_gateway': '192.0.2.1', 'standalone_scopes': {'storage.example.test': []}}
qual['protected_sha256'] = hashlib.sha256((project / 'rust/crates/spud-response/registry/example.json').read_bytes()).hexdigest()
shutil.copyfile(project / 'rust/crates/spud-response/registry/example.json', root / 'etc/protected.json')
qual.update({key: ver for key, (_, ver) in versions.items()})
qual['receipt'] = '/etc/spudguard/qualification-receipt.json'
receipt = {key: qual[key] for key in ('node', 'static_source_sha256', 'static_dump_sha256', 'nft_sha256', 'kernel_release',
                                      'cleanup_abi', 'pve_manager_version', 'qemu_server_version', 'systemd_version',
                                      'protected_sha256', 'response_site')}
receipt.update({'schema': 'spudguard.bridge-qualification-receipt.v1', 'result': 'qualified',
                'qualified_at': 1765000000, 'reviewer': 'synthetic-test', 'evidence_sha256': '0' * 64})
qual['receipt_sha256'] = hashlib.sha256(json.dumps(receipt, separators=(',', ':')).encode()).hexdigest()
config['qualification_sha256'] = write('qualification.json', dict(qual, schema='spudguard.bridge-qualification.v1'))
write('quarantine.json', config)
check('v1 qualification needs re-qualification', 'qualification_requalification_required')
config['qualification_sha256'] = write('qualification.json', qual)
write('quarantine.json', config)
check('missing qualification receipt', 'qualification_receipt_missing')
write('qualification-receipt.json', dict(receipt, reviewer='forged'))
check('forged qualification receipt', 'qualification_receipt_mismatch')
assert write('qualification-receipt.json', receipt) == qual['receipt_sha256']
check('qualification loaded; missing allowed-signers', 'local_config_missing')
(root / 'etc/allowed_signers').write_text('not a signer\n')
check('malformed allowed-signers', 'policy_invalid')
# Public-only dummy SK blobs exercise config parsing, never sign anything.
def ssh_string(raw):
    return len(raw).to_bytes(4, 'big') + raw
keys = []
rows = []
for role, byte in [('act', 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'), ('admin', '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c')]:
    blob = ssh_string(b'sk-ssh-ed25519@openssh.com') + ssh_string(bytes.fromhex(byte)) + ssh_string(b'ssh:')
    rows.append(f'{role} namespaces="manifest@spudguard,registry@spudguard" sk-ssh-ed25519@openssh.com {base64.b64encode(blob).decode()}\n')
    keys.append({'id': role, 'principal': role, 'class': role, 'key_digest': hashlib.sha256(blob).hexdigest()})
(root / 'etc/allowed_signers').write_text(''.join(rows))
check('missing revocation custody', 'local_config_missing')
(root / 'etc/revoked_keys').write_text('')
check('missing role pins', 'local_config_missing')
write('signers.json', {'keys': keys, 'ssh_keygen_sha256': hashlib.sha256((root / 'bin/ssh-keygen').read_bytes()).hexdigest(),
                       'gateway_mac': '02:00:00:00:00:01'})
check('missing signed registry', 'local_config_missing')
fixture = json.loads((project / 'rust/crates/spud-execd/tests/fixtures/target.json').read_text())
write('registry.json', {'body': {'schema': 'spudguard.registry.v1', 'serial': 1, 'signed_at': 0, 'targets': [fixture]}, 'signatures': []})
write('policy.json', {'body': {}, 'signatures': []})
check('unsigned registry', 'registry_cosignature_required')

# Free default: use real release dispatch with isolated fixed production paths.
import hmac
import time
fixture_root = work / 'templates'
fixture_root.mkdir(mode=0o700)
debug = project / 'rust/target/quarantine-ready/debug'
subprocess.run([str(debug / 'sg-verify'), '--netns-test', str(fixture_root), 'init'], check=True)
qual['static_dump_sha256'] = (fixture_root / 'pin').read_text()
# The receipt repeats static_dump_sha256: re-emit it and re-pin its digest, or
# every later load refuses with qualification_receipt_mismatch.
receipt['static_dump_sha256'] = qual['static_dump_sha256']
qual['receipt_sha256'] = write('qualification-receipt.json', receipt)
pin = subprocess.run([str(release/'sg-verify'), '--static-digest'], input=pin_dump, capture_output=True)
assert pin.returncode == 0 and pin.stdout.decode().strip() == qual['static_dump_sha256'], pin.stderr
bad_pin = subprocess.run([str(release/'sg-verify'), '--static-digest'], input=b'{}', capture_output=True)
assert bad_pin.returncode == 2 and not bad_pin.stdout
print('PASS: production no-privilege static-digest matches namespace dump; malformed input refuses', flush=True)
config['qualification_sha256'] = write('qualification.json', qual)
config.pop('approver') # omitted means TOTP
config['gateway_mac'] = '02:00:00:00:00:01'
write('quarantine.json', config)
for name in ('registry', 'policy'):
    doc = json.loads((fixture_root / name).read_text())
    doc['signatures'] = []
    write(name + '.json', doc)
secret = os.urandom(20)
(root / 'etc/totp.secret').write_bytes(secret)
(root / 'etc/totp.secret').chmod(0o600)
(root / 'state/totp').mkdir(mode=0o700)
(root / 'runtime').mkdir(mode=0o700)
(root / 'pve/nodes/hv2.example.test/qemu-server').mkdir(parents=True, mode=0o700)
(root / 'pve/nodes/hv2.example.test/qemu-server/9901.conf').write_text('name: fixture-guest\nsmbios1: uuid=00000000-0000-4000-8000-000000000001\nnet0: virtio=02:00:00:00:01:02,bridge=vmbr0\n')
(root / 'boot-id').write_text(Path('/proc/sys/kernel/random/boot_id').read_text())
base += ['--dir', '/proc/sys/kernel/random', '--ro-bind', str(root / 'boot-id'), '/proc/sys/kernel/random/boot_id',
         '--ro-bind', str(root / 'runtime'), '/run/spudguard', '--ro-bind', str(root / 'pve'), '/etc/pve']
# Install the actual release payload into a separate target, prove rollback,
# reinstall/commit, and run the lifecycle from installer-produced files.
install_source = work / 'install-source'
installed = work / 'installed'
install_source.mkdir(mode=0o700)
installed.mkdir(mode=0o700)
(installed / 'etc').mkdir(mode=0o755)
(installed / 'etc/passwd').write_text(f'root:x:0:0:root:/:/bin/false\nsg-exec:x:{service_uid}:{service_uid}:namespace fixture:/nonexistent:/usr/bin/nologin\n')
(installed / 'etc/group').write_text(f'root:x:0:\nsg-exec:x:{service_uid}:\n')
(installed / 'etc/passwd').chmod(0o644)
ctl = release / 'spudctl'
inv = json.loads(subprocess.check_output([str(ctl), 'install-node']))['files']
units = project / 'rust/crates/spud-execd/units'
for item in inv:
    rel = item['path'].lstrip('/')
    dest = install_source / rel
    if rel.startswith('var/lib/spudguard'): continue
    dest.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    if rel.startswith('usr/local/libexec'):
        # A script, so it ships with the unit files rather than the compiled binaries.
        shutil.copyfile((units if dest.name == 'sg-table-load' else release) / dest.name, dest)
    elif rel.startswith('usr/local/lib/systemd'):
        shutil.copyfile(units / dest.name, dest)
    elif dest.name == 'bridge-static.nft': shutil.copyfile(static, dest)
    elif (root / 'etc' / dest.name).exists(): shutil.copyfile(root / 'etc' / dest.name, dest)
    else: dest.write_text('{}') # unused notification fixture, no outbound request
    dest.chmod(int(item['mode'], 8))
env = dict(os.environ, SPUDGUARD_INSTALL_ROOT=str(installed), SPUDGUARD_INSTALL_SOURCE=str(install_source))
def installation(command, flag):
    subprocess.run(['unshare', '-m', str(project / 'rust/crates/spud-execd/tests/netns/install-fake.sh'), str(ctl), command, flag], env=env, check=True)
def snapshot(path):
    return {str(p.relative_to(path)): (p.stat().st_mode, p.stat().st_uid, p.stat().st_gid, p.read_bytes() if p.is_file() else None)
            for p in [path, *path.rglob('*')]}
prior = snapshot(installed)
blocked = subprocess.run(['unshare', '-m', str(project / 'rust/crates/spud-execd/tests/netns/install-fake.sh'),
    str(ctl), 'install-node', '--execute'], env=dict(env, SG_TEST_LEGACY_ACTIVE='1'), capture_output=True)
assert blocked.returncode != 0 and b'legacy_guardian_not_retired' in blocked.stdout, (blocked.returncode, blocked.stdout, blocked.stderr)
assert snapshot(installed) == prior
assert not installed.with_name(installed.name + '.spudguard-transaction').exists()
print('PASS: active legacy guardian refuses before install mutation', flush=True)
installation('install-node', '--execute')
installation('install-node', '--rollback')
assert snapshot(installed) == prior
installation('install-node', '--execute')
installation('install-node', '--commit')
# spudctl's inventory does not carry the qualification receipt or the Stage A4
# confirmations/ and claims/ directories yet (open spudctl follow-up): supply them
# here, with the same custody as the other fixture files, before the root/etc and
# root/state paths are pointed at the installed tree.
installed_receipt = installed / 'etc/spudguard/qualification-receipt.json'
if not installed_receipt.exists():
    shutil.copyfile(root / 'etc/qualification-receipt.json', installed_receipt)
    installed_receipt.chmod(0o640 if real_uid else 0o600)
    if real_uid: os.chown(installed_receipt, 0, service_uid)
assert hashlib.sha256(installed_receipt.read_bytes()).hexdigest() == qual['receipt_sha256']
for name in STAGE_A4_DIRS:
    (installed / 'var/lib/spudguard' / name).mkdir(mode=0o700, exist_ok=True)
# Secrets are intentionally absent from the payload; supply a local test-only secret.
secret_path = installed / 'etc/spudguard/totp.secret'
secret_path.write_bytes(secret)
secret_path.chmod(0o640 if real_uid else 0o600)
os.chown(secret_path, 0, service_uid)
config = json.loads((installed / 'etc/spudguard/quarantine.json').read_bytes())
# Keep later fixture mutations and mounts pointed at the installed files.
shutil.rmtree(root / 'etc')
shutil.rmtree(root / 'state')
shutil.rmtree(root / 'static')
(root / 'etc').symlink_to(installed / 'etc/spudguard', target_is_directory=True)
(root / 'state').symlink_to(installed / 'var/lib/spudguard', target_is_directory=True)
(root / 'static').symlink_to(installed / 'usr/local/lib/spudguard', target_is_directory=True)
# Use the installed binaries directly (not copies of the build directory).
base[base.index(str(release))] = str(installed / 'usr/local/libexec/spudguard')
# Mount fixed local account files; root enrollment must resolve a non-root group.
base += ['--ro-bind', '/usr/bin/setpriv', '/setpriv', '--ro-bind', str(installed/'etc/passwd'), '/etc/passwd',
         '--ro-bind', str(installed/'etc/group'), '/etc/group']
if not real_uid:
    # Legacy mapped-root profile uses a distinct mapped service identity only for
    # enrollment tests; those tests run separately in real-UID mode below.
    pass
if real_uid:
    for directory in (root/'etc', root/'runtime'):
        directory.chmod(0o750); os.chown(directory, 0, service_uid)
    for directory in [root/'state', *(root/'state').rglob('*')]:
        os.chown(directory, service_uid, service_uid)
    for directory in (root/'pve').rglob('*'):
        if directory.is_dir(): directory.chmod(0o755)
notifier = subprocess.run(base + ['/app/sg-notify', '--cycle'], capture_output=True)
assert notifier.returncode == 0 and b'notify_not_configured' in notifier.stderr
print('PASS: absent notification credentials visibly refuse delivery without failed-service loop', flush=True)
empty = root / 'hidden-secret'
empty.touch(mode=0o000)
for role in ('sg-apply', 'sg-guardian'):
    probe_base = base + ['--ro-bind', str(empty), '/etc/spudguard/totp.secret', '--cap-drop', 'ALL',
                         '--cap-add', 'CAP_NET_ADMIN', '--ro-bind', '/usr/bin/cat', '/read-secret']
    denied = subprocess.run(probe_base + ['/read-secret', '/etc/spudguard/totp.secret'], capture_output=True)
    assert denied.returncode != 0 and b'Permission denied' in denied.stderr, (role, denied.stderr)
    print('PASS: ' + role + ' sandbox real secret read denied', flush=True)
service_base = base
switch = ['/setpriv', '--reuid', str(service_uid), '--regid', str(service_uid), '--clear-groups'] if real_uid else []
verifier_base = service_base + ['--cap-drop', 'ALL', '--unshare-net']
denied = subprocess.run(verifier_base + ['/usr/sbin/nft', 'list', 'tables'], capture_output=True)
assert denied.returncode != 0 and (b'Operation not permitted' in denied.stderr or b'Permission denied' in denied.stderr), denied.stderr
print('PASS: verifier sandbox nft denied without capabilities/network', flush=True)

def call(role, verb, data=b'', expected=0, trusted_time=True):
    now = time.time()
    (root / 'runtime/timesync.json').write_text(json.dumps({'schema':'spudguard.timesync.v1','source':'lan','max_error_us':100,'synced_at_ms':int(now*1000)}))
    if not trusted_time:
        (root / 'runtime/timesync.json').write_text('{}')
    (root / 'runtime/guardian-ready.json').write_text(json.dumps({'checked_at':int(now),'qualification_sha256':config['qualification_sha256']}))
    sandbox = verifier_base if role == 'sg-verify' else service_base + ['--ro-bind', str(empty), '/etc/spudguard/totp.secret', '--cap-drop', 'ALL', '--cap-add', 'CAP_NET_ADMIN']
    if real_uid: sandbox += ['--cap-add', 'CAP_SETUID', '--cap-add', 'CAP_SETGID', '--cap-add', 'CAP_SETPCAP']
    identity = switch + ['--bounding-set', '-all' + (',+net_admin' if role != 'sg-verify' else '')] if real_uid else []
    identity += (['--inh-caps', '+net_admin', '--ambient-caps', '+net_admin'] if role != 'sg-verify' and real_uid else [])
    sandbox = sandbox + binds(role, root / 'state', '/var/lib/spudguard')
    p = subprocess.run(sandbox + identity + [f'/app/{role}', '--lease', verb], input=data, capture_output=True)
    assert p.returncode == expected, (role, verb, p.returncode, p.stderr, p.stdout)
    return p
used = set()
def code():
    while True:
        step = int(time.time()) // 30
        for counter in [step-1, step, step+1]:
            if counter in used: continue
            used.add(counter)
            h = hmac.digest(secret, counter.to_bytes(8,'big'), 'sha1')
            o = h[-1] & 15
            return f'{(int.from_bytes(h[o:o+4], "big") & 0x7fffffff) % 1000000:06d}'
        time.sleep(0.2)
# Confirmation itself uses the real code; the 24h pending is asserted, then a
# disposable custody timestamp is aged to simulate passage of a day, never host state.
# A bad document refuses before any code is read or spent.
good_registry = (root / 'etc/registry.json').read_bytes()
bad_registry = json.loads(good_registry)
bad_registry['body']['targets'][0]['max_lease_s'] = 0
write('registry.json', bad_registry)
refused = call('sg-verify', 'confirm-documents', b'000000', expected=2)
assert refused.stderr.strip() == b'registry_max_lease', refused.stderr
(root / 'etc/registry.json').write_bytes(good_registry)
assert not list((root / 'state').glob('documents-*')) and not list((root / 'state/confirmations').glob('documents-*')), 'refused confirmation left custody'
print('PASS: invalid registry refuses before confirmation; no code spent', flush=True)
call('sg-verify', 'confirm-documents', code().encode())
# Review F2: a waiting document no longer stops the guardian; it works from saved plans.
assert b'guardian idle' in call('sg-guardian', 'cycle').stdout
confirmation = next((root / 'state/confirmations').glob('documents-*'))
confirmation.write_text(str(int(time.time()) - 86401))
confirmation.chmod(0o600)

def manifest(kind):
    raw = subprocess.check_output([str(debug / 'sg-verify'), '--netns-test', str(fixture_root), 'sign', 'activate'])
    v = json.loads(raw)
    m = v['manifest']
    m['kind'] = kind
    if kind == 'release': m['seconds'] = None
    if kind != 'activate':
        m['containment_id'] = lease_id
    # seal() hashes with confirm_code empty, then inserts the first four hex digits.
    m.pop('confirm_code', None)
    m['confirm_code'] = hashlib.sha256(json.dumps(m,sort_keys=True,separators=(',',':')).encode()).hexdigest()[:4]
    return m

if os.environ.get('SPUDGUARD_REQUEST_ONLY') == '1':
    assert real_uid, 'request profile requires real-uid mode'
    from request import exercise
    exercise(base, root, config, write, service_uid, code)
    sys.exit(0)

if os.environ.get('SPUDGUARD_RECOVERY_ONLY') == '1':
    assert real_uid, 'recovery profile requires real-uid mode'
    from printed_recovery import exercise
    exercise(base, root, config, write, service_uid, manifest)
    sys.exit(0)

if os.environ.get('SPUDGUARD_SSH_KEY_ONLY') == '1':
    assert real_uid, 'ssh-key profile requires real-uid mode'
    from ssh_key import exercise
    exercise(base, root, config, write, service_uid, manifest)
    sys.exit(0)

if os.environ.get('SPUDGUARD_TWO_CODES_ONLY') == '1':
    assert real_uid
    from two_codes import exercise
    exercise(base, root, config, write, service_uid, manifest)
    sys.exit(0)

# Fast dedicated one-key profile, still using real installed release binaries
# and the genuine mapped service UID. run.sh owns namespace/host checks.
if os.environ.get('SPUDGUARD_ONE_KEY_ONLY') == '1':
    assert real_uid, 'one-key profile requires real-uid mode'
    from one_key import exercise as one_key_exercise
    one_key_exercise(base, root, config, write, service_uid, manifest)
    sys.exit(0)

def admission(kind):
    global lease_id
    fresh_code = code()
    m = manifest(kind)
    v = {'manifest':m, 'approval':{'type':'totp','code':fresh_code}}
    raw = json.dumps(v).encode()
    ticket = call('sg-verify','admit',raw).stdout
    assert len(ticket) == 40
    assert call('sg-verify','admit',raw,2).stderr.strip() == b'totp_replay'
    other = json.loads(raw)
    other['manifest']['not_after'] -= 1
    other['manifest'].pop('confirm_code')
    other['manifest']['confirm_code'] = hashlib.sha256(json.dumps(other['manifest'],sort_keys=True,separators=(',',':')).encode()).hexdigest()[:4]
    assert call('sg-verify','admit',json.dumps(other).encode(),2).stderr.strip() == b'totp_replay'
    if kind == 'activate': lease_id = m['manifest_id']
    return ticket

# Execute the real supervision entrypoints with fixed-path fake observations in
# the disposable root. This qualifies parsing/publication, not live chrony/systemd.
shutil.copyfile('/usr/bin/bash', root / 'bin/observer-shell')
(root / 'bin/observer-shell').chmod(0o755)
(root / 'etc/lan-time-source').write_text('192.0.2.1\n')
(root / 'etc/lan-time-source').chmod(0o600)
producer_base = base.copy()
# Publication needs a writable runtime bind, only inside this namespace root.
i = producer_base.index(str(root / 'runtime'))
assert producer_base[i-1] == '--ro-bind'
producer_base[i-1] = '--bind'
producer_base += ['--ro-bind', str(root / 'bin/observer-shell'), '/observer-sh']
for name in ('chronyc', 'systemctl'):
    path = root / 'bin' / name
    path.write_text('#!/observer-sh\nexit 1\n')
    path.chmod(0o755)
    producer_base += ['--ro-bind', str(path), f'/usr/bin/{name}']
def producer(mode, expected=0):
    p = subprocess.run(producer_base + ['/app/sg-guardian', mode], capture_output=True)
    assert p.returncode == expected, (mode, p.returncode, p.stdout, p.stderr)
    return p
now = time.time()
(root / 'bin/chronyc').write_text('#!/observer-sh\ncase "$*" in\n' +
    '"-h /run/chrony/chronyd.sock -n -c sources") echo "^,*,192.0.2.1,2,6,377,3,0,0,0.0005";;\n' +
    '"-h /run/chrony/chronyd.sock -n -c tracking") echo "C0000201,192.0.2.1,2,' + str(now) + ',0.0001,0,0,0,0,0,0.001,0.002,64,Normal";;\n' +
    '*) exit 1;;\nesac\n')
producer('--time-sync')
marker = root / 'runtime/timesync.json'
assert json.loads(marker.read_text())['source'] == 'wan'
producer('--lan-time')
assert json.loads(marker.read_text())['source'] == 'lan'
assert marker.stat().st_mode & 0o777 == 0o644 and marker.stat().st_uid == 0
(root / 'bin/chronyc').write_text('#!/observer-sh\nexit 1\n')
producer('--lan-time', 2)
assert not marker.exists(), 'failed observation retained time trust'
boot_us = int(time.clock_gettime(time.CLOCK_BOOTTIME) * 1_000_000)
(root / 'bin/systemctl').write_text('#!/observer-sh\ncase "$*" in\n' +
    '"show spudguard-guardian.timer --property=ActiveState --value") echo active;;\n' +
    '"show spudguard-guardian.service --property=Result --property=ExecMainCode --property=ExecMainStatus --property=ExecMainExitTimestampMonotonic") ' +
    'printf "Result=success\\nExecMainCode=1\\nExecMainStatus=0\\nExecMainExitTimestampMonotonic=' + str(boot_us) + '\\n";;\n' +
    '*) exit 1;;\nesac\n')
producer('--guardian-health')
marker = root / 'runtime/guardian-ready.json'
assert json.loads(marker.read_text())['qualification_sha256'] == config['qualification_sha256']
assert marker.stat().st_mode & 0o777 == 0o644 and marker.stat().st_uid == 0
(root / 'bin/systemctl').write_text('#!/observer-sh\nexit 1\n')
producer('--guardian-health', 2)
assert not marker.exists(), 'failed observation retained guardian readiness'
print('PASS: release supervision entrypoints: fixed observer probes, marker ownership/mode, failure revocation', flush=True)

from probes import probe
probe('guest0'); probe('neighbour0')
ticket = admission('activate')
assert b'readback verified' in call('sg-apply','apply',ticket).stdout
probe('guest0', True); probe('neighbour0')
assert b'active reconciled' in call('sg-apply','reconcile').stdout
assert b'Keep' in call('sg-guardian','cycle').stdout
call('sg-apply','apply',ticket,2)
call('sg-apply','apply',admission('renew'))
# A missing protected list inhibits new effects, but must never fence expiry.
protected_file = root / 'etc/protected.json'
protected_file.rename(root / 'etc/protected-offline.json')
# Kernel expiration and guardian cleanup without re-arming.
time.sleep(24)
assert b'tap9901i0' not in subprocess.check_output(['/usr/sbin/nft','-j','list','map','bridge','spudguard_contain','q_out'])
probe('guest0'); probe('neighbour0')
assert b'Release' in call('sg-guardian','cycle', trusted_time=False).stdout
print('PASS: guardian deadline cleanup with invalid time-trust marker', flush=True)
assert b'guardian idle' in call('sg-guardian','cycle').stdout
(root / 'etc/protected-offline.json').rename(protected_file)
call('sg-apply','apply',admission('activate'))
protected_file.rename(root / 'etc/protected-offline.json')
call('sg-apply','apply',admission('release'))
(root / 'etc/protected-offline.json').rename(protected_file)
print('PASS: missing protected list permits expiry and signed release using saved members', flush=True)
assert b'guardian idle' in call('sg-guardian','cycle').stdout
probe('guest0'); probe('neighbour0')
print('PASS: RELEASE TOTP activate / renew / restart reconcile / guardian / expiry / fresh release; code and ticket replay refused', flush=True)
if real_uid:
    for role in ('sg-verify','sg-apply','sg-guardian'):
        for identity in ([], switch):
            p = subprocess.run(base + identity + ['/app/'+role, '--preflight'], capture_output=True)
            assert p.returncode == 0, (role, p.stderr)
    # Successful root operator cleanup of actual service-created active plans.
    import pty
    import select
    def root_session(args, response=None):
        master, slave = pty.openpty()
        proc = subprocess.Popen(base + ['/app/'+args[0]] + args[1:], stdin=slave, stdout=slave, stderr=subprocess.PIPE)
        os.close(slave)
        output = b''
        deadline = time.monotonic()+12
        try:
            while proc.poll() is None:
                assert time.monotonic() < deadline, 'root operator timeout'
                if select.select([master], [], [], .1)[0]:
                    try: output += os.read(master, 65536)
                    except OSError: pass
                    if response is not None and b'as one JSON line:' in output:
                        os.write(master, response+b'\n'); response = None
            error = proc.stderr.read()
            assert proc.returncode == 0, (args, error)
        finally:
            if proc.poll() is None: proc.kill(); proc.wait()
            os.close(master)
    # Ensure both approval counters are available before starting a 20s lease.
    # Waiting for a fresh counter after activation can outlive that lease.
    while sum(c not in used for c in range(int(time.time())//30-1, int(time.time())//30+2)) < 2:
        time.sleep(.2)
    call('sg-apply','apply',admission('activate'))
    call('sg-apply','apply',admission('renew'))
    root_session(['sg-apply', '--console-release', lease_id])
    probe('guest0'); probe('neighbour0')
    assert b'guardian idle' in call('sg-guardian','cycle').stdout
    call('sg-apply','apply',admission('activate'))
    root_session(['sg-apply', '--console-breakglass-release-all'])
    probe('guest0'); probe('neighbour0')
    fresh_code = code()
    m = manifest('activate')
    m['kind'] = 'unfreeze'
    m.pop('confirm_code')
    m['confirm_code'] = hashlib.sha256(json.dumps(m,sort_keys=True,separators=(',',':')).encode()).hexdigest()[:4]
    now = time.time()
    (root/'runtime/timesync.json').write_text(json.dumps({'schema':'spudguard.timesync.v1','source':'wan','max_error_us':100,'synced_at_ms':int(now*1000)}))
    (root/'runtime/guardian-ready.json').write_text(json.dumps({'checked_at':int(now),'qualification_sha256':config['qualification_sha256']}))
    root_session(['sg-verify','--lease','unfreeze'], json.dumps({'manifest':m,'approval':{'type':'totp','code':fresh_code}}).encode())
    assert not (root/'state/freeze').exists()
    assert b'guardian idle' in call('sg-guardian','cycle').stdout
    for p in [root/'state', *(root/'state').rglob('*')]:
        assert p.stat().st_uid == service_uid, (p.name, p.stat().st_uid)
    print('PASS: real UID lease -> root console release -> service cycle; active breakglass -> authorized root unfreeze -> service cycle; ownership retained', flush=True)

# Leave an active lease for the incomplete-completion recovery proof below.
call('sg-apply','apply',admission('activate'))
probe('guest0', True)
# Every invocation is a new process: failures and lockout must survive restart.
m = manifest('activate')
wrong = '000000'
valid = set()
for step in range(int(time.time())//30-1, int(time.time())//30+2):
    h = hmac.digest(secret,step.to_bytes(8,'big'),'sha1'); o = h[-1]&15
    valid.add(f'{(int.from_bytes(h[o:o+4], "big") & 0x7fffffff) % 1000000:06d}')
while wrong in valid: wrong = f'{int(wrong)+1:06d}'
raw = json.dumps({'manifest':m,'approval':{'type':'totp','code':wrong}}).encode()
for i in range(5):
    reason = call('sg-verify','admit',raw,2).stderr.decode()
    assert ('totp_locked' if i == 4 else 'totp_wrong') in reason
assert call('sg-verify','admit',raw,2).stderr.strip() == b'totp_locked'
assert any(b'totp_lockout' in p.read_bytes() for p in (root/'state/totp').glob('failure-*'))
config['approver'] = 'sk'
write('quarantine.json',config)
assert call('sg-verify','admit',raw,2).stderr.strip() == b'approver_mismatch'
print('PASS: five wrong codes lock out across process restarts; durable lockout notification; SK node refuses TOTP',flush=True)

# Crash after effect submission, before completion evidence reaches disk. This
# must clean immediately, even with all verifier custody unavailable. No missing
# evidence is fabricated to let admission continue.
completion = max((root / 'state').glob('*.done'), key=lambda p: int(p.stem))
completion.unlink()
evidence = {str(p): p.read_bytes() for name in ('caps','authority','plans','intents')
            for p in (root / 'state' / name).iterdir()}
# Verifier files go offline, but authority/ itself stays as an empty directory:
# it is a required verifier directory (its read-only mount has no `-`), so a
# guardian without it refuses before cleanup instead of exercising the fault.
offline_authority = root / 'state/authority-offline'
offline_authority.mkdir(mode=0o700)
for p in list((root / 'state/authority').iterdir()):
    p.rename(offline_authority / p.name)
assert not any((root / 'state/authority').iterdir())
(root / 'state/totp').rename(root / 'state/totp-offline')  # optional directory
for name in ('registry.json', 'policy.json', 'totp.secret'):
    (root / 'etc' / name).rename(root / 'etc' / (name + '-offline'))
# Preserve the mount target after removing the real secret, as systemd's
# InaccessiblePaths mount would have existed before this fault injection.
(root / 'etc/totp.secret').touch(mode=0o000)
for torn in (False, True):
    if torn:
        completion.write_bytes(b'torn')
        completion.chmod(0o600)
    assert b'original members verified absent' in call('sg-guardian','cycle',trusted_time=False).stdout
    probe('guest0'); probe('neighbour0')
    assert completion.exists() == torn
for p in list(offline_authority.iterdir()):
    p.rename(root / 'state/authority' / p.name)
offline_authority.rmdir()
(root / 'state/totp-offline').rename(root / 'state/totp')
(root / 'etc/totp.secret').unlink()
for name in ('registry.json', 'policy.json', 'totp.secret'):
    (root / 'etc' / (name + '-offline')).rename(root / 'etc' / name)
assert all(Path(p).read_bytes() == body for p, body in evidence.items())
config.pop('approver')
write('quarantine.json', config)
assert call('sg-apply','reconcile',expected=2).stderr.strip() == b'effect_completion_uncertain'
print('PASS: release missing/torn completion cleanup with verifier files offline; evidence retained; applier fenced',flush=True)

from operator_session_tests import exercise
if real_uid: exercise(base, root, config, write, service_uid, manifest)
else: print('SKIP: enrollment needs real non-root service identity; use real-uid mode', flush=True)

if real_uid:
    from one_key import exercise as one_key_exercise
    one_key_exercise(base, root, config, write, service_uid, manifest)

retained_secrets = {}
for name in ('totp.secret', 'notify.token', 'notify.hmac'):
    path = root/'etc'/name
    if not path.exists(): path.write_bytes(os.urandom(32)); path.chmod(0o600)
    retained_secrets[name] = path.read_bytes()
installation('uninstall-node', '--execute')
assert all((root/'etc'/name).read_bytes() == value for name,value in retained_secrets.items())
print('PASS: installer uninstall retained declared evidence', flush=True)
