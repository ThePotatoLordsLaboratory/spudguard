"""Only run from run.sh after its user/network namespace checks."""
import hashlib
import json
from pathlib import Path
import os
import select
import socket
import struct
import subprocess
import sys
import time

binary, root = sys.argv[1:]

def command(role, verb, data=None, extra=(), expected=0):
    p = subprocess.run([f'{binary}/{role}', '--netns-test', root, verb, *extra], input=data, capture_output=True)
    if p.returncode != expected:
        raise RuntimeError(f'{role} {verb}: exit {p.returncode}, expected {expected}: {p.stdout!r} {p.stderr!r}')
    if p.stderr:
        print(p.stderr.decode().strip(), flush=True)
    return p.stdout

def sign(kind):
    return command('sg-verify', 'sign', extra=(kind,))

def admit(kind):
    ticket = command('sg-verify', 'admit', sign(kind))
    assert len(ticket) == 40
    return ticket

from probes import probe

def snapshot():
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for name in ('caps', 'authority', 'plans', 'intents') for p in (Path(root)/name).iterdir()}

def expires():
    dump = json.loads(subprocess.check_output(['/usr/sbin/nft', '-j', 'list', 'map', 'bridge', 'spudguard_contain', 'q_out']))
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
    return min(walk(dump))

def step(label):
    print(f'PASS: {label}', flush=True)

child = None
try:
    print(command('sg-verify', 'init').decode().strip(), flush=True)
    probe('guest0'); probe('neighbour0'); step('baseline guest and neighbour connectivity')
    ticket = admit('activate'); step('signed manifest admitted; 40-byte ticket issued')
    child = subprocess.Popen([f'{binary}/sg-apply', '--netns-test', root, 'serve'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    child.stdin.write(ticket); child.stdin.close()
    ready = child.stdout.readline().decode().strip()
    assert 'readback verified' in ready, (ready, child.stderr.read() if child.poll() is not None else '')
    print(ready, flush=True)
    probe('guest0', True); probe('neighbour0'); step('guest isolated; neighbour unaffected')
    print(command('sg-apply', 'apply', admit('renew')).decode().strip(), flush=True); step('signed renewal')
    refusal = command('sg-apply', 'apply', ticket, expected=2); step('replayed ticket refused')
    command('sg-verify', 'admit', sign('protected'), expected=2); step('protected target refused')
    saved = snapshot(); remaining = expires()
    child.kill(); child.wait(); assert child.returncode == -9; child = None
    print(command('sg-apply', 'reconcile').decode().strip(), flush=True)
    assert saved == snapshot(), 'restart modified durable authority/caps'
    assert expires() <= remaining, 'restart reset the kernel deadline'
    probe('guest0', True); probe('neighbour0'); step('SIGKILL mid-lease; restart reconciled without re-arm; durable caps retained')
    print(command('sg-guardian', 'cycle').decode().strip(), flush=True); step('guardian cycle')
    # Kernel expiry must work without any surviving applier or guardian process.
    until = time.monotonic() + 24
    while True:
        state = subprocess.check_output(['/usr/sbin/nft', '-j', 'list', 'map', 'bridge', 'spudguard_contain', 'q_out'])
        if b'tap9901i0' not in state:
            break
        assert time.monotonic() < until, 'kernel expiry deadline exceeded'
        time.sleep(0.25)
    probe('guest0'); probe('neighbour0'); step('kernel lease expiry restored connectivity')
    # Authority deadline is later than the deliberately shortened kernel timer.
    time.sleep(4)
    print(command('sg-guardian', 'cycle').decode().strip(), flush=True)
    print(command('sg-apply', 'apply', admit('activate')).decode().strip(), flush=True)
    probe('guest0', True); probe('neighbour0'); step('second signed lease activated')
    print(command('sg-apply', 'apply', admit('release')).decode().strip(), flush=True)
    probe('guest0'); probe('neighbour0'); step('signed release; connectivity restored')
    # A durable apply intent with no .done is cleanup-only after restart.
    command('sg-apply', 'apply', admit('activate'))
    probe('guest0', True)
    state = Path(root)
    completion = max(state.glob('*.done'), key=lambda p: int(p.stem))
    completion.unlink()
    evidence = snapshot()
    # Cleanup must not open verifier authorities or signed documents.
    (state / 'authority').rename(state / 'authority-offline')
    (state / 'registry').rename(state / 'registry-offline')
    (state / 'policy').rename(state / 'policy-offline')
    for torn in (False, True):
        if torn:
            completion.write_bytes(b'torn')
            completion.chmod(0o600)
        out = command('sg-guardian', 'cycle')
        assert b'original members verified absent' in out
        probe('guest0'); probe('neighbour0')
        assert completion.exists() == torn
    (state / 'authority-offline').rename(state / 'authority')
    (state / 'registry-offline').rename(state / 'registry')
    (state / 'policy-offline').rename(state / 'policy')
    assert evidence == snapshot(), 'cleanup changed authority/caps/plan/intent evidence'
    command('sg-apply', 'reconcile', expected=2)
    step('missing and torn completion: immediate guardian cleanup; verifier offline; evidence retained; applier fenced')
finally:
    if child is not None:
        child.kill(); child.wait()
