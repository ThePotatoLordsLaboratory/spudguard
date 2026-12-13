"""Local-only software authenticator proof, called in disposable auto-mapped bwrap.
No browser/phone proof. Root installs public pins; executor UID123, frontend UID124.
"""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import time

assert os.getuid() == 0
assert Path('/proof-root').is_file(), 'run only in the fresh proof filesystem'
root = Path('/run/service')
root.mkdir(mode=0o700)
os.chown(root, 123, 123)
for name in ['caps','nonces']:
    p = root/name
    p.mkdir(mode=0o700)
    os.chown(p,123,123)
Path('/etc/spudguard').mkdir()
Path('/etc/spudguard/approval.toml').write_text('origin = "https://example.test"\n')
Path('/etc/passwd').write_text('root:x:0:0::/:/bin/false\nsg-exec:x:123:123::/:/bin/false\nsg-approval:x:124:124::/:/bin/false\n')
Path('/etc/group').write_text('root:x:0:\nsg-exec:x:123:\nsg-approval:x:124:\n')
# Allow initial test socket bind, then close that setup window before starting web.
os.chmod('/run',0o1777)
env = dict(os.environ,SPUDGUARD_PASSKEY_FRONTEND_PROOF='1')
worker = subprocess.Popen(['setpriv','--reuid=123','--regid=123','--clear-groups','/worker','passkey_frontend_worker'],env=env)
frontend = None
try:
    until = time.monotonic()+10
    while not Path('/run/spudguard-passkey-submit.sock').exists():
        assert worker.poll() is None, 'worker failed during setup'
        assert time.monotonic()<until, 'worker readiness timeout'
        time.sleep(.02)
    os.chown('/run/spudguard-passkey-submit.sock',0,124)
    os.chmod('/run',0o755)
    challenge = base64.urlsafe_b64encode(bytes([37])*32).decode().rstrip('=')
    pin = subprocess.run(['/verify','--validate-passkey-registration','example.test','https://example.test',challenge,'device'],input=(root/'registration.json').read_bytes(),capture_output=True,check=True).stdout
    assert json.loads(pin) == json.loads((root/'pin.json').read_bytes())
    Path('/etc/spudguard/passkeys.json').write_bytes(pin)
    Path('/run/spudguard-approval').mkdir(mode=0o755)
    pending = Path('/run/spudguard-approval/pending.json')
    original = json.loads((root/'pending.json').read_bytes())
    pending.write_text(json.dumps(original))
    assert subprocess.run(['setpriv','--reuid=124','--regid=124','--clear-groups','test','-r','/run/service/pin.json']).returncode != 0
    assert subprocess.run(['setpriv','--reuid=124','--regid=124','--clear-groups','test','-w','/etc/spudguard/passkeys.json']).returncode != 0
    frontend = subprocess.Popen(['setpriv','--reuid=124','--regid=124','--clear-groups','/frontend'])
    def request(method,path,body=None,host='example.test',origin='https://example.test'):
        c = http.client.HTTPConnection('127.0.0.1',8788,timeout=5)
        c.request(method,path,body,{'Host':host,'Origin':origin,'Content-Type':'application/json'})
        r = c.getresponse()
        data = r.read()
        assert r.getheader('cache-control') == 'no-store'
        assert "frame-ancestors 'none'" in r.getheader('content-security-policy')
        c.close()
        return r.status,data
    until = time.monotonic()+10
    while True:
        assert frontend.poll() is None, 'frontend failed at startup'
        try:
            code,data = request('GET','/pending')
            assert code == 200 and json.loads(data) == original
            break
        except ConnectionRefusedError:
            assert time.monotonic()<until, 'frontend readiness timeout'
            time.sleep(.02)
    assert request('POST','/assertion',b'{}',host='evil.test')[0] == 403
    assert request('POST','/assertion',b'{}',origin='https://evil.test')[0] == 403
    assert request('POST','/assertion',b'x'*8193)[0] == 413
    assertion = (root/'assertion.json').read_bytes()
    swapped = json.loads(json.dumps(original))
    swapped['manifest']['seconds'] = 60
    def canonical(v): return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
    body = dict(swapped['manifest'])
    del body['confirm_code']
    swapped['manifest']['confirm_code'] = hashlib.sha256(canonical(body)).hexdigest()[:4]
    digest = hashlib.sha256(canonical(swapped['manifest'])).digest()
    swapped['digest'] = digest.hex()
    swapped['challenge'] = base64.urlsafe_b64encode(digest).decode().rstrip('=')
    # Simulate a compromised frontend changing displayed/submitted action while
    # retaining a captured fresh assertion for the original manifest.
    pending.write_bytes(canonical(swapped))
    assert request('POST','/assertion',assertion)[0] == 503
    pending.write_bytes(canonical(original))
    assert request('POST','/assertion',assertion)[0] == 200
    assert request('POST','/assertion',assertion)[0] == 503
    assert worker.wait(timeout=10) == 0
    print('PASS: software registration, root pin, frontend HTTP, executor exact lease, swapped action and replay; UIDs 123/124')
    print((root/'result').read_text())
finally:
    if frontend is not None:
        frontend.terminate()
        frontend.wait(timeout=5)
    if worker.poll() is None:
        worker.terminate()
        worker.wait(timeout=5)
