"""Real terminal recovery in the disposable real-UID release harness only."""
import base64
import hashlib
import hmac
import json
import os
import pty
import re
import select
import subprocess
import time
from domains import binds


def age_pending(state):
    for path in (state/'replacements').iterdir():
        v=json.loads(path.read_bytes())
        if v['body']['event']=='pending':
            v['body']['at']=int(time.time())-86401
            v['digest']=hashlib.sha256(json.dumps(v['body'],sort_keys=True,separators=(',',':')).encode()).hexdigest()
            path.write_text(json.dumps(v,separators=(',',':')))


def exercise(base,root,config,write,service_uid,manifest_factory):
    original=dict(config)
    saved=(root/'etc/totp.secret').read_bytes()
    state=root/'recovery-state';state.mkdir(mode=0o700)
    for name in ('totp','plans','intents','caps','nonces','authority','documents','confirmations'):(state/name).mkdir(mode=0o700)
    for p in [state,*state.iterdir()]:os.chown(p,service_uid,service_uid)
    config.update(state_root='/var/lib/recovery',approver='totp');write('quarantine.json',config)
    sandbox=base+['--bind',str(root/'etc'),'/etc/spudguard','--bind',str(state),'/var/lib/recovery']
    def otp(secret,counter):
        raw=hmac.digest(secret,counter.to_bytes(8,'big'),'sha1');o=raw[-1]&15
        return f'{(int.from_bytes(raw[o:o+4],"big")&0x7fffffff)%1000000:06d}'
    def fresh(secret=saved):
        end=time.monotonic()+35
        while time.monotonic()<end:
            n=int(time.time())//30
            for c in (n-1,n,n+1):
                if not (state/'totp'/f'use-{c}').exists():return otp(secret,c)
            time.sleep(.2)
        raise AssertionError('no unconsumed current TOTP step')
    def call(role,verb,data=b'',expected=0):
        now=time.time()
        (root/'runtime/timesync.json').write_text(json.dumps({'schema':'spudguard.timesync.v1','source':'lan','max_error_us':100,'synced_at_ms':int(now*1000)}))
        (root/'runtime/guardian-ready.json').write_text(json.dumps({'checked_at':int(now),'qualification_sha256':config['qualification_sha256']}))
        identity=['/setpriv','--reuid',str(service_uid),'--regid',str(service_uid),'--clear-groups']
        if role!='sg-verify':identity+=['--inh-caps','+net_admin','--ambient-caps','+net_admin']
        p=subprocess.run(sandbox+binds(role,state,'/var/lib/recovery')+identity+['/app/'+role,'--lease',verb],input=data,capture_output=True)
        assert p.returncode==expected,(role,verb,p.returncode,p.stderr)
        return p
    def terminal(verb,answers=(),expected=0,enroll=False):
        master,slave=pty.openpty()
        args=['--enroll-totp','--reset'] if enroll else (['--repair-totp-enrollment'] if verb=='repair' else (['--enroll-totp'] if verb=='enroll' else ['--lease',verb]))
        p=subprocess.Popen(sandbox+['/app/sg-verify']+args,stdin=slave,stdout=slave,stderr=subprocess.PIPE)
        os.close(slave);out=b'';allout=b'';answers=list(answers);end=time.monotonic()+50
        try:
            while p.poll() is None:
                assert time.monotonic()<end,'recovery terminal timeout'
                if select.select([master],[],[],.1)[0]:
                    try:chunk=os.read(master,65536)
                    except OSError:chunk=b''
                    out+=chunk;allout+=chunk
                    if answers and answers[0][0] in out:
                        _,answer=answers.pop(0)
                        response=answer(allout) if callable(answer) else answer
                        os.write(master,response.encode()+b'\n');out=b''
            err=p.stderr.read();assert p.returncode==expected,(verb,p.returncode,err)
            # Drain printable output after exit; never log codes or new secrets.
            while select.select([master],[],[],0)[0]:
                try:allout+=os.read(master,65536)
                except OSError:break
            return allout,err
        finally:
            if p.poll() is None:p.kill();p.wait()
            os.close(master)
    def new_code(out):
        match=re.search(rb'Secret: ([A-Z2-7 ]+)\r?\n',out);assert match
        return otp(base64.b32decode(match[1].replace(b' ',b'')),int(time.time())//30)
    assert call('sg-verify','recovery-status',expected=2).stderr.strip()==b'operator_session_required'
    out,_=terminal('recovery-generate',[(b'CURRENT authenticator code:',lambda _:fresh())])
    codes=[m.decode() for m in re.findall(rb'\d+\. ([A-Z2-7]{4}(?: [A-Z2-7]{4}){7})',out)];assert len(codes)==10
    terminal('recovery-generate',expected=2)
    # Exact lease selection refuses before reading or spending any printed code.
    before={p.name:p.read_bytes() for p in (state/'printed-recovery').iterdir()}
    terminal('recovery-release',[(b'lease UUID:','00000000-0000-4000-8000-000000000001')],2)
    assert before=={p.name:p.read_bytes() for p in (state/'printed-recovery').iterdir()}
    # A genuine current lease is released through the saved-plan cleanup path.
    call('sg-verify','confirm-documents',fresh().encode())
    confirmation=next((state/'confirmations').glob('documents-*'));confirmation.write_text(str(int(time.time())-86401))
    m=manifest_factory('activate')
    ticket=call('sg-verify','admit',json.dumps({'manifest':m,'approval':{'type':'totp','code':fresh()}}).encode()).stdout
    call('sg-apply','apply',ticket)
    terminal('recovery-release',[(b'lease UUID:',m['manifest_id']),(b'Printed recovery code:',codes[0])])
    terminal('recovery-release',[(b'lease UUID:',m['manifest_id'])],2)
    assert call('sg-verify','admit',json.dumps({'manifest':m,'approval':{'type':'totp','code':'123456'}}).encode(),2).returncode==2
    # Unsupported cross-method request refuses before replacement material or code.
    terminal('recovery-replace',[(b'two-codes):','ssh-key')],2)
    terminal('recovery-replace',[(b'two-codes):','totp'),(b'pending replacement:',new_code),(b'Printed recovery code:',codes[1])])
    assert (root/'etc/totp.secret').read_bytes()==saved
    assert call('sg-verify','admit',b'{}',2).stderr.strip()==b'recovery_pending_cancel_only'
    assert call('sg-verify','confirm-documents',b'123456',2).stderr.strip()==b'recovery_pending_cancel_only'
    assert call('sg-apply','apply',b'',2).stderr.strip()==b'recovery_pending_cancel_only'
    # Neither background actor may accept new documents using the old method.
    registry=root/'etc/registry.json';offline=root/'etc/registry-pending-offline.json'
    registry.rename(offline)
    try:
        assert b'documents fenced' in call('sg-guardian','cycle').stdout
        assert b'documents fenced' in call('sg-apply','reconcile').stdout
    finally:offline.rename(registry)

    terminal('recovery-activate',expected=2)
    terminal('recovery-cancel',[(b'CURRENT authenticator code:',lambda _:fresh())])
    assert (root/'etc/totp.secret').read_bytes()==saved
    # Reset requires no printed list and is pending rather than instantly active.
    terminal('',[(b'without a current code:','RESET SPUDGUARD TOTP'),(b'activate enrollment:',new_code)],enroll=True)
    assert (root/'etc/totp.secret').read_bytes()==saved
    terminal('recovery-activate',expected=2)
    age_pending(state)
    terminal('recovery-activate')
    assert (root/'etc/totp.secret').read_bytes()!=saved
    terminal('recovery-status')
    assert any(b'recovery-replacement-notification' in p.read_bytes() for p in (state/'audit').iterdir())
    assert len(list((state/'replacements').iterdir()))==4
    for p in state.rglob('*'):assert p.stat().st_uid==service_uid,p
    # A missing credential with durable prior-use evidence is not fresh setup.
    active=root/'etc/totp.secret';held=root/'etc/.enrollment/fixture-held-active.secret'
    active.rename(held)
    try:
        out,err=terminal('enroll',expected=2)
        assert err.strip()==b'enrollment_missing_active_secret_owner_review_required'
        assert b'Secret:' not in out
    finally:held.rename(active)
    # Interrupted unpublished material and published hard-link alias repair.
    pending=root/'etc/.enrollment/totp.secret-pending'
    pending.write_bytes(os.urandom(20));pending.chmod(0o600)
    repair=sandbox+['/app/sg-verify','--repair-totp-enrollment']
    # Repair requires a terminal; the nonterminal invocation cannot mutate it.
    p=subprocess.run(repair,capture_output=True);assert p.returncode==2 and pending.exists()
    terminal('repair')
    assert not pending.exists()
    assert list((root/'etc/.enrollment').glob('*.retained-*'))
    os.link(root/'etc/totp.secret',pending)
    terminal('repair')
    assert not pending.exists() and (root/'etc/totp.secret').stat().st_nlink==1
    pending.write_bytes(b'torn');pending.chmod(0o600)
    terminal('repair')
    assert not pending.exists()
    pending.write_bytes(os.urandom(20));pending.chmod(0o640)
    _,err=terminal('repair',expected=2)
    assert err.strip()==b'enrollment_repair_may_have_activated_owner_review_required'
    pending.unlink()
    pending.write_bytes(b'oversized uncertain material');pending.chmod(0o600)
    _,err=terminal('repair',expected=2)
    assert err.strip()==b'enrollment_repair_uncertain_owner_review_required'
    pending.unlink()
    (root/'etc/totp.secret').write_bytes(saved);(root/'etc/totp.secret').chmod(0o640);os.chown(root/'etc/totp.secret',0,service_uid)
    config.clear();config.update(original);write('quarantine.json',config)
    print('PASS: printed recovery real UID/PTY generation, exact-lease and cross-method refusal before spend, pending across processes, cancel-only fencing of verifier/applier, inert new secret, cancellation, reset pending without instant activation, simulated full day activation, durable audit and retained service custody',flush=True)


def key_terminal(sandbox,method,limit=20):
    def terminal(verb,answers=(),expected=0):
        master,slave=pty.openpty();p=subprocess.Popen(sandbox+['/app/sg-verify','--lease',verb],stdin=slave,stdout=slave,stderr=subprocess.PIPE)
        os.close(slave);out=b'';allout=b'';todo=list(answers);end=time.monotonic()+limit
        try:
            while p.poll() is None:
                assert time.monotonic()<end,'key recovery terminal timeout'
                if select.select([master],[],[],.1)[0]:
                    try:chunk=os.read(master,65536)
                    except OSError:chunk=b''
                    out+=chunk;allout+=chunk
                    if todo and todo[0][0] in out:
                        _,answer=todo.pop(0)
                        response=answer(allout) if callable(answer) else answer
                        os.write(master,response.encode()+b'\n');out=b''
            err=p.stderr.read();assert p.returncode==expected,(method,verb,p.returncode,err)
            while select.select([master],[],[],0)[0]:
                try:allout+=os.read(master,65536)
                except OSError:break
            return allout,err
        finally:
            if p.poll() is None:p.kill();p.wait()
            os.close(master)
    return terminal
def exercise_two_codes(sandbox,root,node_etc,state,sign,wait_new):
    """The real approver signs. A software pair stands in for the replacement approver."""
    terminal=key_terminal(sandbox+['--bind',str(node_etc),'/etc/spudguard'],'two-codes',limit=100)
    pinfile=node_etc/'approver-public.json';original=pinfile.read_bytes();last={}
    def approve(out):
        line=next(l.strip() for l in out.decode().splitlines() if l.strip().startswith('{') and '"recovery"' in l)
        wait_new()
        last.update(sign(json.loads(line)))
        return json.dumps(last)
    out,_=terminal('recovery-generate',[(b'then press Enter:',approve)])
    codes=[m.decode() for m in re.findall(rb'\d+\. ([A-Z2-7]{4}(?: [A-Z2-7]{4}){7})',out)];assert len(codes)==10
    def pair(name):
        path=root/('replacement-'+name+'.der');path.write_bytes(bytes.fromhex('302e020100300506032b657004220420')+os.urandom(32));path.chmod(0o600)
        return path,subprocess.check_output(['openssl','pkey','-inform','DER','-in',str(path),'-pubout','-outform','DER'])[-32:].hex()
    (_,approve_pin),(admin_key,admin_pin)=pair('approve'),pair('admin')
    pins=json.dumps({'approve':approve_pin,'admin':admin_pin},separators=(',',':'))
    def replace(code):return terminal('recovery-replace',[(b'two-codes):','two-codes'),(b'export-public:',pins),(b'Printed recovery code:',code)])
    replace(codes[0]);terminal('recovery-activate',expected=2)
    terminal('recovery-cancel',[(b'then press Enter:',approve)])
    assert pinfile.read_bytes()==original
    replace(codes[1]);age_pending(state);terminal('recovery-activate')
    assert pinfile.read_bytes()==pins.encode()
    # The old approver cannot authenticate list regeneration after activation.
    _,error=terminal('recovery-regenerate',[(b'then press Enter:',approve)],2)
    assert b'signature_invalid' in error,error
    def new_approve(out):
        digest=re.search(rb'command digest: ([a-f0-9]{64})',out)[1]
        message=root/'replacement-message';message.write_bytes(b'SPUDGUARD-SIG-V1\ntwo-codes-recovery-v1@spudguard\n'+digest)
        signed=subprocess.check_output(['openssl','pkeyutl','-sign','-inkey',str(admin_key),'-keyform','DER','-rawin','-in',str(message)])
        return json.dumps(dict(last,signature=base64.b64encode(signed).decode()))
    out,_=terminal('recovery-regenerate',[(b'then press Enter:',new_approve)])
    assert len(re.findall(rb'\d+\. ([A-Z2-7]{4}(?: [A-Z2-7]{4}){7})',out))==10
    print('PASS: two-codes real PTY printed generation with the real approver, replacement pending/cancel, full-day activation, old approver refusal, new approver accepted',flush=True)
def exercise_key(sandbox,root,state,method,signature):
    """Reuse the profile's software signer; no hardware or existing host key."""
    namespace='registry@spudguard' if method=='sk' else ('documents-ssh-key@spudguard' if method=='ssh-key' else 'documents-one-key@spudguard')
    sandbox=sandbox+['--bind',str(root/'etc'),'/etc/spudguard']
    terminal=key_terminal(sandbox,method)
    def approve(out):
        digest=re.search(rb'command digest: ([a-f0-9]{64})',out)[1].decode()
        return json.dumps([signature(namespace,digest),signature(namespace,digest,True)] if method=='sk' else signature(namespace,digest))
    out,_=terminal('recovery-regenerate' if (state/'printed-recovery').exists() else 'recovery-generate',[(b'then press Enter:',approve)])
    codes=[m.decode() for m in re.findall(rb'\d+\. ([A-Z2-7]{4}(?: [A-Z2-7]{4}){7})',out)];assert len(codes)==10
    signers=json.loads((root/'etc/signers.json').read_bytes())
    keyfile=root/('replacement-'+method+'.der');keyfile.write_bytes(bytes.fromhex('302e020100300506032b657004220420')+os.urandom(32));keyfile.chmod(0o600)
    public=subprocess.check_output(['openssl','pkey','-inform','DER','-in',str(keyfile),'-pubout','-outform','DER'])[-32:]
    def string(x):return len(x).to_bytes(4,'big')+x
    alg=b'ssh-ed25519' if method=='ssh-key' else b'sk-ssh-ed25519@openssh.com'
    blob=string(alg)+string(public)+(string(b'ssh:') if method!='ssh-key' else b'')
    signers['keys'][0]['key_digest']=hashlib.sha256(blob).hexdigest()
    row=f'act namespaces="manifest@spudguard,{namespace}" {alg.decode()} {base64.b64encode(blob).decode()}\n'
    if method=='sk':
        oldrows=(root/'etc/allowed_signers').read_text().splitlines()
        row+='\n'.join(line for line in oldrows if line.startswith('admin '))+'\n'
    bundle=json.dumps(dict(signers=signers,allowed_signers=row,revoked_keys=''))
    def replace(code):return terminal('recovery-replace',[(b'two-codes):',method),(b'revoked_keys}:',bundle),(b'Printed recovery code:',code)])
    replace(codes[0]);terminal('recovery-activate',expected=2)
    terminal('recovery-cancel',[(b'then press Enter:',approve)])
    assert not (root/'etc/recovery-active.json').exists()
    replace(codes[1]);age_pending(state);terminal('recovery-activate')
    assert json.loads((root/'etc/recovery-active.json').read_bytes())['signers']==signers
    # The old key cannot authenticate list regeneration after activation.
    _,error=terminal('recovery-regenerate',[(b'then press Enter:',approve)],2)
    assert b'signer_key_mismatch' in error,error
    def new_approve(out):
        digest=re.search(rb'command digest: ([a-f0-9]{64})',out)[1].decode()
        payload=b'SSHSIG'+string(namespace.encode())+string(b'')+string(b'sha512')+string(hashlib.sha512(digest.encode()).digest())
        sk=method!='ssh-key'
        message=hashlib.sha256(b'ssh:').digest()+b'\x05'+(1).to_bytes(4,'big')+hashlib.sha256(payload).digest() if sk else payload
        messagefile=root/'replacement-message';messagefile.write_bytes(message)
        signed=subprocess.check_output(['openssl','pkeyutl','-sign','-inkey',str(keyfile),'-keyform','DER','-rawin','-in',str(messagefile)])
        rawsig=string(alg)+string(signed)+(b'\x05'+(1).to_bytes(4,'big') if sk else b'')
        wire=b'SSHSIG'+(1).to_bytes(4,'big')+string(blob)+string(namespace.encode())+string(b'')+string(b'sha512')+string(rawsig)
        encoded=base64.b64encode(wire).decode()
        armor='-----BEGIN SSH SIGNATURE-----\n'+'\n'.join(encoded[i:i+70] for i in range(0,len(encoded),70))+'\n-----END SSH SIGNATURE-----\n'
        envelope={'alg':'sshsig-sk-ed25519' if sk else 'sshsig-ed25519','key_id':signers['keys'][0]['id'],'signature':armor,'authenticator_data':None,'client_data_json':None}
        return json.dumps([envelope,signature(namespace,digest,True)] if method=='sk' else envelope)
    terminal('recovery-regenerate',[(b'then press Enter:',new_approve)])
    # Loss of the activated bundle cannot revive the original, retired key.
    active=root/'etc/recovery-active.json';held=root/'etc/.enrollment'/('fixture-held-'+method+'.json')
    active.rename(held)
    try:
        _,error=terminal('recovery-regenerate',[(b'then press Enter:',approve)],2)
        assert error.strip()==b'recovery_active_credential_missing_owner_review_required'
    finally:held.rename(active)
    assert len(list((state/'replacements').iterdir()))%4==0
    (root/'etc/recovery-active.json').unlink() # fixture cleanup, never executor state
    print('PASS: '+method+' real PTY printed generation, replacement pending/restart/cancel, full-day activation, atomic public bundle and old-key refusal; journals retained',flush=True)
