"""Throwaway plain Ed25519 key inside the disposable real-UID harness."""
import base64
import hashlib
import json
import os
import pty
import select
import subprocess
import time
from domains import binds


def exercise(base, root, config, write, service_uid, manifest_factory):
    original = dict(config)
    state = root/'ssh-key-state'
    state.mkdir(mode=0o700)
    for sub in ('plans', 'intents', 'caps', 'nonces', 'authority', 'documents', 'confirmations'):
        (state/sub).mkdir(mode=0o700)
    for path in [state, *state.iterdir()]: os.chown(path, service_uid, service_uid)
    config.update(state_root='/var/lib/ssh-key', approver='ssh-key')
    write('quarantine.json', config)
    sandbox = base + ['--bind', str(state), '/var/lib/ssh-key']
    work = root/'ssh-key-verify-work'
    work.mkdir(mode=0o700); os.chown(work, service_uid, service_uid)
    def refresh():
        now = time.time()
        (root/'runtime/timesync.json').write_text(json.dumps({'schema':'spudguard.timesync.v1','source':'lan','max_error_us':100,'synced_at_ms':int(now*1000)}))
        (root/'runtime/guardian-ready.json').write_text(json.dumps({'checked_at':int(now),'qualification_sha256':config['qualification_sha256']}))
    def call(role, verb, data=b'', expected=0):
        refresh()
        caps = [] if role == 'sg-verify' else ['--cap-add','CAP_NET_ADMIN']
        identity = ['/setpriv','--reuid',str(service_uid),'--regid',str(service_uid),'--clear-groups',
                    '--bounding-set','-all'+(',+net_admin' if role != 'sg-verify' else '')]
        if role != 'sg-verify': identity += ['--inh-caps','+net_admin','--ambient-caps','+net_admin']
        p = subprocess.run(sandbox+binds(role, state, '/var/lib/ssh-key')+['--bind',str(work),'/run/sg-verify','--cap-drop','ALL','--cap-add','CAP_SETUID','--cap-add','CAP_SETGID','--cap-add','CAP_SETPCAP']+caps+identity+['/app/'+role,'--lease',verb], input=data, capture_output=True)
        assert p.returncode == expected, (role, verb, p.returncode, p.stderr, p.stdout)
        return p
    def terminal(data, expected=0):
        if data is not None: data = base64.b64encode(json.loads(data)["signature"].encode())
        refresh()
        master, slave = pty.openpty()
        p = subprocess.Popen(sandbox+['/app/sg-verify','--lease','confirm-documents'],stdin=slave,stdout=slave,stderr=subprocess.PIPE)
        os.close(slave)
        output = b''
        deadline = time.monotonic()+12
        try:
            while p.poll() is None:
                assert time.monotonic() < deadline, 'ssh-key terminal timeout'
                if select.select([master],[],[],.1)[0]:
                    try: output += os.read(master,65536)
                    except OSError: pass
                    if data is not None and b'then press Enter:' in output:
                        os.write(master,data+b'\n'); data = None
            error = p.stderr.read()
            assert p.returncode == expected, (p.returncode,error,output)
            return error
        finally:
            if p.poll() is None: p.kill(); p.wait()
            os.close(master)
    def string(raw): return len(raw).to_bytes(4,'big')+raw
    # Fresh software Ed25519 seed. No ssh-keygen signing or hardware device access.
    keyfile = root/'software-ed25519.der'
    keyfile.write_bytes(bytes.fromhex('302e020100300506032b657004220420')+os.urandom(32))
    keyfile.chmod(0o600)
    public = subprocess.check_output(['openssl','pkey','-inform','DER','-in',str(keyfile),'-pubout','-outform','DER'])[-32:]
    algorithm = b'ssh-ed25519'
    blob = string(algorithm)+string(public)
    rows = f'act namespaces="manifest@spudguard,documents-ssh-key@spudguard" {algorithm.decode()} {base64.b64encode(blob).decode()}\n'
    signerfile = root/'etc/allowed_signers'
    preserved = {name: (root/'etc'/name).read_bytes() if (root/'etc'/name).exists() else None for name in ('allowed_signers','revoked_keys','signers.json')}
    signerfile.write_text(rows)
    (root/'etc/revoked_keys').write_text('')
    for path in (signerfile, root/'etc/revoked_keys'):
        path.chmod(0o640); os.chown(path,0,service_uid)
    signers = dict(ssh_keygen_sha256=hashlib.sha256((root/'bin/ssh-keygen').read_bytes()).hexdigest(), gateway_mac='02:00:00:00:00:01', keys=[{'id':'one','principal':'act','class':'ssh_key','key_digest':hashlib.sha256(blob).hexdigest()}])
    write('signers.json',signers)
    def signature(namespace, digest):
        signing_blob = blob
        signing_file = keyfile
        ns = namespace.encode()
        t = b'SSHSIG'+string(ns)+string(b'')+string(b'sha512')+string(hashlib.sha512(digest.encode()).digest())
        payload = t
        message = root/'software-message'
        message.write_bytes(payload)
        signed = subprocess.check_output(['openssl','pkeyutl','-sign','-inkey',str(signing_file),'-keyform','DER','-rawin','-in',str(message)])
        wire = b'SSHSIG'+(1).to_bytes(4,'big')+string(signing_blob)+string(ns)+string(b'')+string(b'sha512')+string(string(algorithm)+string(signed))
        b64 = base64.b64encode(wire).decode()
        armor = '-----BEGIN SSH SIGNATURE-----\n'+'\n'.join(b64[i:i+70] for i in range(0,len(b64),70))+'\n-----END SSH SIGNATURE-----\n'
        return {'alg':'sshsig-ed25519','key_id':'one','signature':armor,'authenticator_data':None,'client_data_json':None}
    assert call('sg-verify','confirm-documents',expected=2).stderr.strip() == b'operator_session_required'
    read_only = call('sg-verify','document-signing').stdout.decode()
    digest = read_only.splitlines()[0].removeprefix('digest=')
    assert 'ssh-keygen -Y sign' in read_only
    good_registry = json.loads((root/'etc/registry.json').read_bytes())
    invalid = json.loads(json.dumps(good_registry)); invalid['body']['targets'][0]['max_lease_s'] = 0
    write('registry.json',invalid)
    assert terminal(None,2).strip() == b'registry_max_lease'
    assert not list((state/'confirmations').glob('ssh-key-confirmation-consumed-*'))
    write('registry.json',good_registry)
    # Action signatures cannot authorize documents, even with the same digest.
    assert b'namespace_mismatch' in terminal(json.dumps(signature('manifest@spudguard',digest)).encode(),2)
    document_signature = json.dumps(signature('documents-ssh-key@spudguard',digest)).encode()
    terminal(document_signature)
    assert b'document_confirmation_replay' in terminal(document_signature,2)
    assert any(b'ssh-key-documents-requested' in p.read_bytes() for p in (state/'audit').iterdir())
    # Review F2: a waiting document no longer stops the guardian; it works from saved plans.
    for _ in range(2):
        assert b'guardian idle' in call('sg-guardian','cycle').stdout
    confirmation = next((state/'confirmations').glob('ssh-key-documents-*'))
    # Test-only clock simulation. Production has no bypass or aging command.
    confirmation.write_text(str(int(time.time())-86401)); confirmation.chmod(0o600)
    assert b'guardian idle' in call('sg-guardian','cycle').stdout
    if os.environ.get('SPUDGUARD_SIGNED_REQUEST') == '1':
        # The operator commands through real terminals, sockets and signature checks.
        # A separate run, because each lease here is an incident under the caps.
        import re
        def paste(transcript):
            assert 'ssh-keygen -Y sign' in transcript and 'manifest@spudguard' in transcript
            d = re.findall(r'digest=([0-9a-f]{64})',transcript)[-1]
            return base64.b64encode(signature('manifest@spudguard',d)['signature'].encode())
        from request import exercise as operator
        operator(sandbox, root, config, write, service_uid, paste=paste, patience=35, state=state, work_binds=['--bind',str(work),'/run/sg-verify'])
        return
    if os.environ.get('SPUDGUARD_SIGNED_REQUEST') == 'relay':
        # The relay is method-neutral, so a real signed request proves the passkey hand-off.
        import re
        def paste(transcript):
            d = re.findall(r'digest=([0-9a-f]{64})',transcript)[-1]
            return base64.b64encode(signature('manifest@spudguard',d)['signature'].encode())
        def signed_activate():
            m = manifest_factory('activate')
            exact = lambda v: json.dumps(v,sort_keys=True,separators=(',',':')).encode()
            d = hashlib.sha256(exact(m)).hexdigest()
            return json.dumps({'manifest':m,'approval':{'manifest_digest':d,'received_at':int(time.time()),'envelope':signature('manifest@spudguard',d)}}).encode()
        from request import exercise as operator
        operator(sandbox, root, config, write, service_uid, paste=paste, state=state, work_binds=['--bind',str(work),'/run/sg-verify'], relay=signed_activate)
        return
    lease = None
    for kind in ('activate','renew','release'):
        m = manifest_factory('activate'); m['kind'] = kind
        if kind != 'activate': m['containment_id'] = lease
        if kind == 'release': m['seconds'] = None
        m.pop('confirm_code',None)
        canonical = lambda v: json.dumps(v,sort_keys=True,separators=(',',':')).encode()
        m['confirm_code'] = hashlib.sha256(canonical(m)).hexdigest()[:4]
        d = hashlib.sha256(canonical(m)).hexdigest()
        if kind == 'activate':
            lease = m['manifest_id']
            recovery_case = m['case_id']
        if kind == 'activate':
            bad = {'manifest':m,'approval':{'type':'totp','code':'123456'}}
            assert call('sg-verify','admit',json.dumps(bad).encode(),2).stderr.strip() == b'approver_mismatch'
            bad['approval'] = {'manifest_digest':d,'received_at':int(time.time()),'envelope':signature('documents-ssh-key@spudguard',d)}
            refused = call('sg-verify','admit',json.dumps(bad).encode(),2)
            assert b'namespace_mismatch' in refused.stderr, refused.stderr
        approval = {'manifest':m,'approval':{'manifest_digest':d,'received_at':int(time.time()),'envelope':signature('manifest@spudguard',d)}}
        ticket = call('sg-verify','admit',json.dumps(approval).encode()).stdout
        assert len(ticket) == 40
        call('sg-apply','apply',ticket)
        assert call('sg-verify','admit',json.dumps(approval).encode(),2).stderr.strip() == b'manifest_replayed'
    assert b'guardian idle' in call('sg-guardian','cycle').stdout
    from unfreeze_proof import lifecycle_proof
    def carrier(kind):
        m = manifest_factory('activate'); m['kind'] = kind; m['case_id'] = recovery_case
        m.pop('confirm_code',None)
        m['confirm_code'] = hashlib.sha256(canonical(m)).hexdigest()[:4]
        d = hashlib.sha256(canonical(m)).hexdigest()
        v = {'manifest':m,'approval':{'manifest_digest':d,'received_at':int(time.time()),'envelope':signature('manifest@spudguard',d)}}
        return json.dumps(v).encode()
    lifecycle_proof(sandbox, refresh, state, call, lambda k: carrier(k))
    # An uncertain completion must retain cleanup before document access.
    # Only disposable fixture files are changed; no production reset API exists.
    completion = next(state.glob('*.done'))
    completed = completion.read_bytes()
    registry_path = root/'etc/registry.json'
    registry_bytes = registry_path.read_bytes()
    completion.write_bytes(b'torn\n')
    registry_path.unlink()
    try:
        assert b'guardian uncertain completion' in call('sg-guardian','cycle').stdout
    finally:
        registry_path.write_bytes(registry_bytes)
        registry_path.chmod(0o640); os.chown(registry_path,0,service_uid)
        completion.write_bytes(completed)
    for path in [state,*state.rglob('*')]: assert path.stat().st_uid == service_uid, path
    from printed_recovery import exercise_key
    exercise_key(sandbox,root,state,'ssh-key',signature)
    for name, raw in preserved.items():
        path = root/'etc'/name
        if raw is None: path.unlink()
        else: path.write_bytes(raw)
    config.clear(); config.update(original); write('quarantine.json',config)
    print('PASS: ssh-key real service UID: plain Ed25519/OpenSSH agreement, PTY confirmation, non-PTY refusal, validated docs, namespace separation, notification queue, durable pending across restart, simulated 24h, signed activate/renew/release, nonce replay refusal, Unfreeze and cleanup with documents offline; ownership retained',flush=True)
