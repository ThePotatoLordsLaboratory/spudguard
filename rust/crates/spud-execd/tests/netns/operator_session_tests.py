"""Real PTY operator checks, only within release.py's disposable namespace/root."""
import base64
import hmac
import hashlib
import json
import os
import pty
import re
import select
import subprocess
import time
from domains import binds


def exercise(base, root, config, write, service_uid, manifest_factory):
    original = dict(config)
    state = root / 'operator-state'
    state.mkdir(mode=0o700)
    for sub in ('totp', 'plans', 'intents', 'caps', 'nonces', 'authority', 'documents', 'confirmations', 'notifications'):
        (state/sub).mkdir(mode=0o700)
    for directory in [state, *state.iterdir()]: os.chown(directory, service_uid, service_uid)
    config.update(state_root='/var/lib/operator', approver='totp')
    write('quarantine.json', config)
    existing = (root/'etc/totp.secret').read_bytes()
    (root/'etc/totp.secret').unlink()
    sandbox = base + ['--bind', str(root/'etc'), '/etc/spudguard',
                      '--bind', str(state), '/var/lib/operator']
    secrets = []
    errors = []

    def code(key, counter=None):
        h = hmac.digest(key, (int(time.time())//30 if counter is None else counter).to_bytes(8, 'big'), 'sha1')
        off = h[-1] & 15
        return f'{(int.from_bytes(h[off:off+4], "big") & 0x7fffffff)%1000000:06d}'

    def session(args, answers=(), uid=0, stdin_pipe=False, redirect=False):
        master, slave = pty.openpty()
        proc = subprocess.Popen(sandbox + (['--unshare-user', '--uid', str(uid)] if uid else []) + ['/app/'+args[0]]+args[1:],
                                stdin=subprocess.PIPE if stdin_pipe else slave,
                                stdout=subprocess.PIPE if redirect else slave, stderr=subprocess.PIPE)
        os.close(slave)
        if stdin_pipe:
            proc.stdin.close()
        output = b''
        pending = list(answers)
        deadline = time.monotonic()+12
        try:
            while proc.poll() is None:
                assert time.monotonic() < deadline, 'operator command hung'
                if select.select([master], [], [], .1)[0]:
                    try:
                        chunk = os.read(master, 65536)
                    except OSError:
                        chunk = b''
                    output += chunk
                    match = re.search(rb'Secret: ([A-Z2-7 ]+)\r?\n', output)
                    if match:
                        key = base64.b32decode(match[1].replace(b' ', b''))
                        if key not in secrets:
                            secrets.append(key)
                    if pending and pending[0][0] in output:
                        marker, answer = pending.pop(0)
                        response = code(secrets[-1]) if answer == 'new-code' else answer
                        os.write(master, response.encode()+b'\n')
                        output = b''
            error = proc.stderr.read()
            errors.append(error)
            return proc.returncode, error
        finally:
            if proc.poll() is None:
                proc.kill(); proc.wait()
            os.close(master)

    enroll = ['sg-verify', '--enroll-totp']
    for options in ({'stdin_pipe': True}, {'redirect': True}, {'uid': 1000}):
        rc, error = session(enroll, **options)
        assert rc == 2 and error.strip() == b'operator_session_required', (rc, error)
    print('PASS: real PTY non-root, pipe and redirected output refused', flush=True)
    rc, _ = session(enroll, [(b'activate enrollment:', '0000000')]*5)
    assert rc == 2 and not (root/'etc/totp.secret').exists()
    print('PASS: five wrong setup codes end enrollment without publishing', flush=True)
    before = len(secrets)
    rc, _ = session(enroll, [(b'activate enrollment:', '0000000'), (b'activate enrollment:', 'new-code')])
    assert rc == 0 and len(secrets) == before+1 and (root/'etc/totp.secret').exists()
    print('PASS: a mistyped setup code retries the same secret', flush=True)
    (root/'etc/totp.secret').unlink()
    rc, _ = session(enroll, [(b'activate enrollment:', 'new-code')])
    assert rc == 0 and (root/'etc/totp.secret').read_bytes() == secrets[-1]
    m = (root/'etc/totp.secret').stat()
    assert (m.st_uid, m.st_gid, m.st_mode & 0o777) == (0, service_uid, 0o640)
    staging = root/'etc/.enrollment'
    assert staging.stat().st_uid == 0 and staging.stat().st_mode & 0o777 == 0o700
    staged_probe = staging/'totp.secret-pending'
    staged_probe.write_bytes(b'private staging probe')
    os.chown(staged_probe, 0, service_uid); staged_probe.chmod(0o640)
    denied = subprocess.run(sandbox + ['--ro-bind','/usr/bin/cat','/read-staging',
                            '/setpriv','--reuid',str(service_uid),'--regid',str(service_uid),'--clear-groups',
                            '--bounding-set','-all', '/read-staging','/etc/spudguard/.enrollment/totp.secret-pending'], capture_output=True)
    assert denied.returncode != 0 and b'Permission denied' in denied.stderr
    staged_probe.unlink()
    print('PASS: real service UID cannot read 0640 staged file through root-only enrollment directory', flush=True)
    first = secrets[-1]
    print('PASS: PTY first enrollment requires app confirmation before persistence', flush=True)
    rc, _ = session(enroll, [(b'CURRENT authenticator', 'invalid')])
    assert rc == 2 and (root/'etc/totp.secret').read_bytes() == first
    rc, _ = session(enroll, [(b'CURRENT authenticator', code(first)), (b'activate enrollment:', 'new-code')])
    assert rc == 0 and (root/'etc/totp.secret').read_bytes() != first
    from printed_recovery import age_pending
    print('PASS: repeated enrollment refuses without current code; a valid current code replaces at once', flush=True)
    before = (root/'etc/totp.secret').read_bytes()
    rc, _ = session(enroll+['--reset'], [(b'without a current code:', 'no')])
    assert rc == 2 and (root/'etc/totp.secret').read_bytes() == before
    rc, _ = session(enroll+['--reset'], [(b'without a current code:', 'RESET SPUDGUARD TOTP'), (b'activate enrollment:', 'new-code')])
    assert rc == 0 and (root/'etc/totp.secret').read_bytes() == before
    rc, error = session(['sg-verify','--lease','recovery-activate'])
    assert rc == 2 and error.strip() == b'recovery_replacement_pending'
    age_pending(state)
    rc, error = session(['sg-verify','--lease','recovery-activate'])
    assert rc == 0 and (root/'etc/totp.secret').read_bytes() != before, error
    assert any(b'totp-reset-authorized' in f.read_bytes() for f in (state/'audit').iterdir())
    print('PASS: explicit reset requires phrase and confirmation; durable audit queues notification', flush=True)
    rc, _ = session(['sg-apply', '--console-breakglass-release-all'])
    assert rc == 0 and (state/'freeze').exists()
    assert any(b'console-cleanup-verified' in f.read_bytes() for f in (state/'audit').iterdir())
    print('PASS: root PTY cleanup succeeds without code and queues audit notification', flush=True)
    # Every call below is sg-verify as the genuine service UID: mount the applier
    # domain read-only exactly as sg-verify@.service does (Stage A4).
    service = sandbox + binds('sg-verify', state, '/var/lib/operator') + ['/setpriv', '--reuid', str(service_uid), '--regid', str(service_uid), '--clear-groups']
    p = subprocess.run(service + ['/app/sg-verify', '--preflight'], capture_output=True)
    assert p.returncode == 0, p.stderr
    # Read the root-enrolled secret through the genuine service identity, using
    # production confirmation and its durable consumption path (no state aging).
    current = int(time.time())//30
    available = next(c for c in (current-1,current,current+1) if not (state/'totp'/f'use-{c}').exists())
    p = subprocess.run(service + ['/app/sg-verify', '--lease', 'confirm-documents'], input=code(secrets[-1], available).encode(), capture_output=True)
    assert p.returncode == 0 and b'documents confirmed' in p.stdout, p.stderr
    confirmation = next((state/'confirmations').glob('documents-*'))
    pending = subprocess.run(service + ['/app/sg-verify', '--lease', 'admit'], input=b'{}', capture_output=True)
    assert pending.returncode == 2 and pending.stderr.strip() == b'document_pending'
    # Test-only aging of disposable custody, after proving the real pending gate.
    confirmation.write_text(str(int(time.time())-86401))
    def fresh():
        while True:
            current = int(time.time())//30
            for c in (current-1,current,current+1):
                if not (state/'totp'/f'use-{c}').exists(): return code(secrets[-1],c)
            time.sleep(.2)
    unfreeze_code = fresh()
    unfreeze = manifest_factory('activate')
    unfreeze['kind'] = 'unfreeze'
    unfreeze.pop('confirm_code')
    unfreeze['confirm_code'] = hashlib.sha256(json.dumps(unfreeze,sort_keys=True,separators=(',',':')).encode()).hexdigest()[:4]
    response = json.dumps({'manifest':unfreeze,'approval':{'type':'totp','code':unfreeze_code}})
    now = time.time()
    (root/'runtime/timesync.json').write_text(json.dumps({'schema':'spudguard.timesync.v1','source':'wan','max_error_us':100,'synced_at_ms':int(now*1000)}))
    (root/'runtime/guardian-ready.json').write_text(json.dumps({'checked_at':int(now),'qualification_sha256':config['qualification_sha256']}))
    rc, error = session(['sg-verify','--lease','unfreeze'], [(b'as one JSON line:', response)])
    assert rc == 0, error
    now = time.time()
    (root/'runtime/timesync.json').write_text(json.dumps({'schema':'spudguard.timesync.v1','source':'wan','max_error_us':100,'synced_at_ms':int(now*1000)}))
    (root/'runtime/guardian-ready.json').write_text(json.dumps({'checked_at':int(now),'qualification_sha256':config['qualification_sha256']}))
    admission_code = fresh()
    now = time.time()
    (root/'runtime/timesync.json').write_text(json.dumps({'schema':'spudguard.timesync.v1','source':'wan','max_error_us':100,'synced_at_ms':int(now*1000)}))
    (root/'runtime/guardian-ready.json').write_text(json.dumps({'checked_at':int(now),'qualification_sha256':config['qualification_sha256']}))
    m = manifest_factory('activate')
    request = json.dumps({'manifest':m,'approval':{'type':'totp','code':admission_code}}).encode()
    p = subprocess.run(service + ['/app/sg-verify','--lease','admit'], input=request, capture_output=True)
    assert p.returncode == 0 and len(p.stdout) == 40, p.stderr
    print('PASS: root-enrolled secret supports genuine sg-exec admission after pending gate, cleanup and authorized unfreeze', flush=True)
    print('PASS: genuine sg-exec UID preflight after root enrollment/reset/cleanup; all state remains service-owned', flush=True)
    rc, error = session(['sg-apply', '--console-release', '00000000-0000-4000-8000-000000000001'])
    assert rc == 2 and error.strip() == b'unknown_lease', (rc, error)
    for f in state.rglob('*'):
        assert f.stat().st_uid == service_uid, (f.name, f.stat().st_uid)
    rc, error = session(['sg-verify', '--lease', 'unfreeze'], stdin_pipe=True)
    assert rc == 2 and error.strip() == b'operator_session_required', (rc, error)
    for f in state.rglob('*'):
        if f.is_file():
            body = f.read_bytes()
            assert b'otpauth://' not in body and b'Secret:' not in body
            for key in secrets:
                assert key not in body and base64.b32encode(key) not in body
    for error in errors:
        for key in secrets:
            assert key not in error and base64.b32encode(key) not in error
        assert b'otpauth://' not in error
    assert not (root/'etc/.enrollment/totp.secret-pending').exists()
    print('PASS: secret absent from audit, notification and consumption records; unfreeze pipe refused', flush=True)
    (root/'etc/totp.secret').write_bytes(existing)
    (root/'etc/totp.secret').chmod(0o640)
    config.clear(); config.update(original)
    write('quarantine.json', config)
