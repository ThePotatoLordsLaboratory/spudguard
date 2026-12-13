"""Connected real-binary two-code proof. Only called in run.sh's mapped netns.
Secrets stay on the approver mount. No host provisioning or hardware access.
"""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import time
from domains import binds


def exercise(base, root, config, write, service_uid, manifest_factory):
    assert os.getuid() == 0 and service_uid != 0
    approver_uid = 124
    original = dict(config)
    state = root/'two-code-node'
    state.mkdir(mode=0o700)
    for sub in ('plans','intents','caps','nonces','authority','documents','confirmations'):
        (state/sub).mkdir(mode=0o700)
    for path in [state,*state.iterdir()]: os.chown(path,service_uid,service_uid)
    config.update(state_root='/var/lib/two-code-node',approver='two-codes')
    write('quarantine.json',config)
    node_etc=root/'two-code-node-etc'; node_etc.mkdir(mode=0o750); os.chown(node_etc,0,service_uid)
    sandbox = base+['--bind',str(state),'/var/lib/two-code-node','--ro-bind',str(node_etc),'/etc/spudguard','--ro-bind','/usr/bin/test','/test']
    # The approver and its private mounts never appear in the node sandbox.
    signer_etc = root/'approver-etc'; signer_etc.mkdir(mode=0o755)
    signer_var = root/'approver-var'; signer_var.mkdir(mode=0o755)
    request = root/'approver-request.json'; request.write_text('{}'); request.chmod(0o644)
    accounts = root/'approver-passwd'
    accounts.write_text(f'root:x:0:0::/:/bin/false\nsg-exec:x:{service_uid}:{service_uid}::/:/bin/false\nsg-approver:x:{approver_uid}:{approver_uid}::/:/bin/false\n')
    groups = root/'approver-group'; groups.write_text(f'root:x:0:\nsg-exec:x:{service_uid}:\nsg-approver:x:{approver_uid}:\n')
    # A separate signer filesystem. Only the public validation documents cross.
    # Use a clean filesystem, mounting only public site data from the node.
    public = root/'approver-public-site'; public.mkdir(mode=0o755)
    for name in ('quarantine.json','qualification.json','protected.json'):
        (public/name).write_bytes((root/'etc'/name).read_bytes()); (public/name).chmod(0o644)
    signer = ['bwrap','--tmpfs','/','--dir','/var','--dir','/usr','--ro-bind','/usr/lib','/usr/lib','--symlink','usr/lib','/lib','--symlink','usr/lib','/lib64',
              '--bind',str(signer_etc),'/etc','--bind',str(signer_var),'/var/lib',
              '--ro-bind',str(accounts),'/etc/passwd','--ro-bind',str(groups),'/etc/group',
              '--ro-bind',str(public),'/etc/spudguard','--ro-bind',str(request),'/request.json',
              '--proc','/proc','--dev','/dev']
    # Use the real release signer. It is separate from the node install payload.
    binary = Path(__file__).resolve().parents[4]/'target/quarantine-ready/release/sg-approver'
    signer += ['--ro-bind',str(binary),'/sg-approver']
    secrets = {}
    def otp(role, counter=None):
        secret = secrets[role]
        if counter is None: counter = int(time.time())//30
        value = hmac.new(secret,struct.pack('>Q',counter),hashlib.sha1).digest()
        off = value[-1]&15
        return f'{(int.from_bytes(value[off:off+4],"big")&0x7fffffff)%1000000:06}'
    def wrong_code(role):
        counter=int(time.time())//30
        # Exclude all counters which could enter the accepted window during input.
        valid={otp(role,counter+i) for i in range(-1,3)}
        return next(f'{i:06}' for i in range(5) if f'{i:06}' not in valid)
    def terminal(argv, responder, expected=0, timeout=20):
        master,slave = pty.openpty()
        p = subprocess.Popen(argv,stdin=slave,stdout=slave,stderr=subprocess.PIPE)
        os.close(slave); output=b''; handled=set(); until=time.monotonic()+timeout
        try:
            while p.poll() is None:
                assert time.monotonic()<until, ('PTY timeout',p.stderr.peek() if p.poll() is not None else '')
                if select.select([master],[],[],.05)[0]:
                    try: output += os.read(master,65536)
                    except OSError: pass
                responder(output,master,handled)
            while select.select([master],[],[],0)[0]:
                try:
                    chunk=os.read(master,65536)
                    if not chunk: break
                    output+=chunk
                except OSError: break
            error=p.stderr.read()
            assert p.returncode==expected,(p.returncode,error,output if b'otpauth:' not in output else b'enrollment redacted')
            return output,error
        finally:
            if p.poll() is None: p.kill(); p.wait()
            os.close(master)
    enrollment_counter = {}
    def enrollment(out,fd,handled):
        for role in ('approve','admin'):
            marker=f'Enter {role} code to activate enrollment:'.encode()
            if marker in out and role not in handled:
                if role=='admin' and int(time.time())//30 < enrollment_counter['approve']+2: continue
                enrollment_counter[role]=int(time.time())//30
                shown=out.split(f'SpudGuard / {role} by hand'.encode())[1].split(b'Secret: ')[1].split(b'\r')[0].split(b'\n')[0]
                secrets[role]=base64.b32decode(shown.replace(b' ',b''))
                os.write(fd,otp(role).encode()+b'\n'); handled.add(role)
    terminal(signer+['/sg-approver','--enroll'],enrollment,timeout=95)
    assert enrollment_counter['admin'] >= enrollment_counter['approve']+2
    print('PASS: enrollment retains separate confirmed counters across real TOTP windows',flush=True)
    assert len(secrets)==2 and secrets['approve']!=secrets['admin']
    def respond(text):
        def f(out,fd,handled):
            if b'Enter ' in out and b' code:' in out and not handled:
                os.write(fd,text.encode()+b'\n'); handled.add('sent')
        return f
    def export(out,fd,handled): pass
    out,_=terminal(signer+['/sg-approver','--export-public'],export)
    pins=json.loads(out.strip())
    assert set(pins)=={'approve','admin'} and all(len(v)==64 for v in pins.values())
    write('approver-public.json',pins)
    for name in ('quarantine.json','qualification.json','qualification-receipt.json','protected.json','registry.json','policy.json','approver-public.json'):
        path=node_etc/name; path.write_bytes((root/'etc'/name).read_bytes()); path.chmod(0o640); os.chown(path,0,service_uid)
    def wait_new():
        until=int(time.time())//30
        while int(time.time())//30==until: time.sleep(.1)
    wait_new()  # Enrollment consumes both activation counters.
    def sign(role,body,text=None,expected=0):
        request.write_text(json.dumps(body)); request.chmod(0o644)
        out,error=terminal(signer+['/sg-approver','--sign',role,'/request.json'],respond(text or otp(role)),expected)
        if expected:
            assert not any(line.startswith(b'{') for line in out.splitlines()), 'refusal emitted an envelope'
            return error
        envelopes=[json.loads(line) for line in out.decode().splitlines() if line.startswith('{')]
        assert len(envelopes)==1
        return envelopes[0]
    def refresh():
        now=time.time()
        (root/'runtime/timesync.json').write_text(json.dumps({'schema':'spudguard.timesync.v1','source':'lan','max_error_us':100,'synced_at_ms':int(now*1000)}))
        (root/'runtime/guardian-ready.json').write_text(json.dumps({'checked_at':int(now),'qualification_sha256':config['qualification_sha256']}))
    def call(role,verb,data=b'',expected=0):
        refresh()
        caps=[] if role=='sg-verify' else ['--cap-add','CAP_NET_ADMIN']
        identity=['/setpriv','--reuid',str(service_uid),'--regid',str(service_uid),'--clear-groups','--bounding-set','-all'+(',+net_admin' if role!='sg-verify' else '')]
        if role!='sg-verify': identity+=['--inh-caps','+net_admin','--ambient-caps','+net_admin']
        p=subprocess.run(sandbox+binds(role,state,'/var/lib/two-code-node')+['--cap-drop','ALL','--cap-add','CAP_SETUID','--cap-add','CAP_SETGID','--cap-add','CAP_SETPCAP']+caps+identity+['/app/'+role,'--lease',verb],input=data,capture_output=True)
        assert p.returncode==expected,(role,verb,p.returncode,p.stderr,p.stdout)
        return p
    def confirm(envelope,expected=0):
        refresh()
        def paste(out,fd,handled):
            if b'then press Enter:' in out and not handled:
                os.write(fd,json.dumps(envelope).encode()+b'\n'); handled.add('sent')
        return terminal(sandbox+['/app/sg-verify','--lease','confirm-documents'],paste,expected)[1]
    request_doc=json.loads(call('sg-verify','document-signing').stdout)
    registry_path=node_etc/'registry.json'; good_registry=registry_path.read_bytes()
    invalid=json.loads(good_registry); invalid['body']['targets'][0]['max_lease_s']=0
    registry_path.write_text(json.dumps(invalid))
    assert b'registry_max_lease' in confirm({},2)
    assert not list((state/'confirmations').glob('two-code-documents-*'))
    registry_path.write_bytes(good_registry)
    m=manifest_factory('activate'); m['seconds']=120; m.pop('confirm_code')
    m['confirm_code']=hashlib.sha256(json.dumps(m,sort_keys=True,separators=(',',':')).encode()).hexdigest()[:4]
    assert b'totp_wrong' in sign('approve',m,wrong_code('approve'),2)  # code input is bounded
    recovery_case=m['case_id']
    action=sign('approve',m)
    assert b'totp_replay' in sign('approve',m,expected=2)
    assert b'approver_role_mismatch' in confirm(action,2)
    admin=sign('admin',request_doc)
    confirm(admin)
    assert any(b'two-code-documents-requested' in p.read_bytes() for p in (state/'audit').iterdir())
    # Review F2: a waiting document no longer stops the guardian; it works from saved plans.
    for _ in range(2): assert b'guardian idle' in call('sg-guardian','cycle').stdout
    # Simulated elapsed day in disposable custody; production has no bypass.
    confirmation=next((state/'confirmations').glob('two-code-documents-*'))
    confirmation.write_text(str(int(time.time())-86401)); confirmation.chmod(0o600)
    assert b'guardian idle' in call('sg-guardian','cycle').stdout
    if os.environ.get('SPUDGUARD_SIGNED_REQUEST') == 'recovery':
        from printed_recovery import exercise_two_codes
        exercise_two_codes(sandbox, root, node_etc, state, lambda body: sign('admin',body), wait_new)
        return
    if os.environ.get('SPUDGUARD_SIGNED_REQUEST') == '1':
        # The operator commands through real terminals, sockets and the separate signer.
        # A separate run, because each lease here is an incident under the caps.
        def paste(transcript):
            line=next(l.strip() for l in transcript.splitlines() if l.strip().startswith('{'))
            wait_new()
            return json.dumps(sign('approve',json.loads(line))).encode()
        from request import exercise as operator
        operator(sandbox, root, config, write, service_uid, paste=paste, state=state, hide_secret=False)
        return
    canonical=lambda x: json.dumps(x,sort_keys=True,separators=(',',':')).encode()
    def admission(m,envelope):
        return json.dumps({'manifest':m,'approval':{'manifest_digest':hashlib.sha256(canonical(m)).hexdigest(),'received_at':int(time.time()),'envelope':envelope}}).encode()
    assert b'approver_role_mismatch' in call('sg-verify','admit',admission(m,admin),2).stderr
    swapped=json.loads(json.dumps(m)); swapped['seconds']=21; swapped.pop('confirm_code')
    swapped['confirm_code']=hashlib.sha256(canonical(swapped)).hexdigest()[:4]
    assert b'signature_invalid' in call('sg-verify','admit',admission(swapped,action),2).stderr
    ticket=call('sg-verify','admit',admission(m,action)).stdout
    assert len(ticket)==40
    assert call('sg-verify','admit',admission(m,action),2).stderr
    call('sg-apply','apply',ticket)
    lease=m['manifest_id']
    for kind in ('renew','release'):
        wait_new()
        m=manifest_factory('activate'); m['kind']=kind; m['containment_id']=lease; m['seconds']=120
        if kind=='release': m['seconds']=None
        m.pop('confirm_code'); m['confirm_code']=hashlib.sha256(canonical(m)).hexdigest()[:4]
        envelope=sign('approve',m)
        call('sg-apply','apply',call('sg-verify','admit',admission(m,envelope)).stdout)
    assert b'guardian idle' in call('sg-guardian','cycle').stdout
    from unfreeze_proof import lifecycle_proof
    def carrier(kind):
        wait_new()
        m=manifest_factory('activate'); m['kind']=kind; m['case_id']=recovery_case
        m.pop('confirm_code'); m['confirm_code']=hashlib.sha256(canonical(m)).hexdigest()[:4]
        if kind=='unfreeze':
            assert b'key_class_kind' in sign('approve',m,expected=2)
            return admission(m,sign('admin',m))
        return admission(m,sign('approve',m))
    lifecycle_proof(sandbox,refresh,state,call,carrier)
    # The recovery proof spans real TOTP windows. Lockout needs a fresh request,
    # so expiry cannot preempt the code verification being exercised.
    m=manifest_factory('activate'); m.pop('confirm_code')
    m['confirm_code']=hashlib.sha256(canonical(m)).hexdigest()[:4]
    for attempt in range(4):
        error=sign('approve',m,wrong_code('approve'),2)
        assert (b'totp_locked' if attempt==3 else b'totp_wrong') in error
    assert b'totp_locked' in sign('approve',m,expected=2)  # fresh binary, durable lockout
    # Node tree contains public pins only; signer mount is absent even for node root.
    for path in ('/etc/sg-approver','/var/lib/sg-approver','/etc/spudguard/totp.secret'):
        result=subprocess.run(sandbox+['/test','-e',path],capture_output=True)
        assert result.returncode==1,(path,result.stderr)
    sensitive=[(signer_etc/'sg-approver'/f'{role}.{suffix}').read_bytes() for role in ('approve','admin') for suffix in ('secret','key')]
    for p in [*state.rglob('*'),*node_etc.rglob('*')]:
        if p.is_file():
            raw=p.read_bytes()
            for secret in sensitive: assert secret not in raw and secret.hex().encode() not in raw and base64.b32encode(secret) not in raw
    for p in [state,*state.rglob('*')]: assert p.stat().st_uid==service_uid,p
    config.clear(); config.update(original); write('quarantine.json',config)
    print('PASS: two codes, PTY enrollment/signing/confirmation, separate real UIDs, public-only selected node admission, wrong/replay/restart-lockout, role/domain separation, swapped manifest, real nft activate/renew/release, durable full pending gate (simulated day)',flush=True)
