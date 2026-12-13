"""One fresh namespace per cell; invoked ONLY by run.sh crash."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from probes import probe

binary, root, operation, index = sys.argv[1:]
index = int(index)
root = Path(root)

def run(role, verb, data=None, extra=(), trace=False, kill=0):
    env = dict(os.environ)
    env.pop('SPUDGUARD_CRASH_AT', None)
    env.pop('SPUDGUARD_CRASH_TRACE', None)
    if trace:
        env['SPUDGUARD_CRASH_TRACE'] = '1'
        env['SPUDGUARD_CRASH_AT'] = str(kill)
    return subprocess.run([f'{binary}/{role}', '--netns-test', str(root), verb, *extra],
                          input=data, capture_output=True, env=env, timeout=15)

def ok(role, verb, data=None, extra=()):
    p = run(role, verb, data, extra)
    assert p.returncode == 0, (role, verb, p.stderr)
    return p.stdout

def admit(kind):
    return ok('sg-verify', 'admit', ok('sg-verify', 'sign', extra=(kind,)))

def evidence():
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob('*') if p.is_file() and not p.name.endswith('.credential')}

def remaining():
    raw = subprocess.check_output(['/usr/sbin/nft', '-j', 'list', 'table', 'bridge', 'spudguard_contain'])
    def walk(v):
        if isinstance(v, dict):
            for k, x in v.items():
                if k == 'expires':
                    yield x
                else:
                    yield from walk(x)
        elif isinstance(v, list):
            for x in v:
                yield from walk(x)
    return max(walk(json.loads(raw)), default=0)

ok('sg-verify', 'init')
# Warm serial acceptance and writer-lock creation before tracing operation writes.
ok('sg-guardian', 'cycle')
if operation.startswith('recovery-'):
    ok('sg-verify', 'recovery-prepare-'+operation.removeprefix('recovery-'))
if operation.startswith('totp'):
    (root/'totp').mkdir(mode=0o700)
    (root/'totp.secret').write_bytes(bytes([7])*20)
    (root/'totp.secret').chmod(0o600)
    # Retry the same submitted code even across a wall-clock TOTP boundary.
    (root/'totp-counter').write_text(str(int(time.time()) // 30))
    (root/'totp-counter').chmod(0o600)
if operation == 'totp-lockout':
    for _ in range(4):
        assert run('sg-verify', 'totp-bad').returncode == 2
if operation in ('renew', 'release', 'guardian-keep', 'guardian-expire', 'guardian-uncertain'):
    ok('sg-apply', 'apply', admit('activate'))
if operation == 'guardian-expire':
    time.sleep(21)
if operation == 'guardian-uncertain':
    (root/'1.done').unlink()  # independent regression: uncertain completion cleanup can itself crash
if operation in ('admit', 'admit-cold'):
    role, verb, data = 'sg-verify', 'admit', ok('sg-verify', 'sign', extra=('activate',))
elif operation.startswith('recovery-'):
    role, verb, data = 'sg-verify', operation, None
elif operation.startswith('totp'):
    role, verb, data = 'sg-verify', ('totp-bad' if operation == 'totp-lockout' else operation), None
elif operation.startswith('guardian'):
    role, verb, data = 'sg-guardian', 'cycle', None
else:
    role, verb, data = 'sg-apply', 'apply', admit(operation)
if operation == 'admit-cold':
    # Signing uses the same dispatch. Reset only fixture startup custody so
    # first admission also covers persistent lock and serial acceptance writes.
    (root/'writer.lock').unlink()
    for entry in (root/'documents').iterdir():
        entry.unlink()
prior = evidence()
p = run(role, verb, data, trace=True, kill=index)
points = [line.split(' ', 2)[2] for line in p.stderr.decode().splitlines() if line.startswith('CRASH_POINT ')]
if not index:
    assert p.returncode == (2 if operation in ('totp-bad', 'totp-lockout') else 0), p.stderr
    print('TRACE_JSON ' + json.dumps(points))
    sys.exit(0)
assert p.returncode == -9, (index, p.returncode, p.stderr, 'free_bytes', shutil.disk_usage(root).free)
assert len(points) == index
saved = evidence()
if operation == 'recovery-activate':
    assert (root/'active.credential').read_bytes() in (b'old', b'new'), 'torn credential publication'
assert all(saved.get(k) == v for k, v in prior.items()), 'operation lost prior lease evidence'
before = remaining()
# A fresh applier may reconcile or clearly refuse; it must never submit an effect.
r = run('sg-apply', 'reconcile', trace=True)
assert r.returncode in (0, 2), r.stderr
assert not any(x in r.stderr for x in (b'nft-commit-before', b'nft-remove-commit', b'nft-cleanup-commit'))
assert remaining() <= before, 'restart extended kernel expiry'
assert all(evidence().get(k) == v for k, v in saved.items()), 'restart lost or rewrote evidence'
# Replay the exact input. If killed before authority consumption it may complete ONCE.
# Afterwards every ticket/manifest replay must refuse, without another nft submission.
if operation in ('admit', 'admit-cold', 'activate', 'renew', 'release', 'totp-good', 'recovery-consume'):
    retry = run(role, verb, data)
    assert retry.returncode in (0, 2), retry.stderr
    if any('commit-before-readback' in label for label in points):
        assert retry.returncode == 2, 'committed effect was eligible for replay'
    replay = run(role, verb, data, trace=True)
    assert replay.returncode == 2, replay.stderr
    assert b'nft-commit-before' not in replay.stderr and b'nft-remove-commit' not in replay.stderr
# Allow actual kernel timeout with NO surviving actor. Do not call guardian first.
left = remaining()
# nft JSON timeout/expires uses whole seconds; allow its rounding margin.
time.sleep(left + 1.25 if left else 0)
assert remaining() == 0, 'kernel expiry left members'
probe('guest0'); probe('neighbour0')
g = run('sg-guardian', 'cycle')
assert g.returncode in (0, 2), g.stderr
if g.returncode == 2:
    assert g.stderr.strip(), 'uncertain state did not clearly refuse'
assert remaining() == 0, 'guardian recreated isolation'
assert all(evidence().get(k) == v for k, v in saved.items()), 'guardian lost evidence'
# Repeated recovery is idempotent, including empty/torn intent/plan/caps files.
g2 = run('sg-guardian', 'cycle')
assert g2.returncode == g.returncode, (g.stderr, g2.stderr)
assert remaining() == 0
outcome = ('reconciled' if r.returncode == 0 else 'refused: ' + r.stderr.decode().strip())
outcome += '; replay bounded; kernel expired; evidence retained; guardian ' + ('clean' if g.returncode == 0 else 'refused: ' + g.stderr.decode().strip())
print('CELL_JSON ' + json.dumps({'step': operation, 'where': points[-1], 'outcome': outcome, 'pass': True}))
