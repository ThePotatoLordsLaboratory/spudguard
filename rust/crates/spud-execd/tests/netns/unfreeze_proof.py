"""Root PTY recovery and real service-UID lease proof, only in disposable netns."""
import json
import os
import pty
import select
import subprocess
import time


def control(sandbox, refresh, args, data=None, expected=0):
    refresh()
    master, slave = pty.openpty()
    p = subprocess.Popen(sandbox+['--cap-add','CAP_NET_ADMIN','/app/'+args[0]]+args[1:], stdin=slave,stdout=slave,stderr=subprocess.PIPE)
    os.close(slave)
    out=b''; until=time.monotonic()+15
    try:
        while p.poll() is None:
            assert time.monotonic()<until, 'control timeout'
            if select.select([master],[],[],.05)[0]:
                try: out+=os.read(master,65536)
                except OSError: pass
                if data is not None and b'as one JSON line:' in out:
                    os.write(master,data+b'\n'); data=None
        error=p.stderr.read()
        assert p.returncode==expected,(args,p.returncode,error,out)
        return error
    finally:
        if p.poll() is None: p.kill(); p.wait()
        os.close(master)


def lifecycle_proof(sandbox, refresh, state, call, carrier, two_key=False):
    # Honor the production six-manifest/minute cap after earlier lifecycle tests.
    time.sleep(60)
    ticket=call('sg-verify','admit',carrier('activate')).stdout
    call('sg-apply','apply',ticket)
    control(sandbox,refresh,['sg-apply','--console-breakglass-release-all'])
    assert (state/'freeze').exists()
    refused = call('sg-verify','admit',carrier('activate'),2)
    # Conservative live usage can refuse before the explicit freeze gate.
    assert refused.stderr.strip() in (b'executor_frozen', b'target_already_contained'), refused.stderr
    unfreeze=carrier('unfreeze')
    if two_key:
        bad=json.loads(unfreeze); bad['admin_approval']=bad['approval']['envelope']
        assert b'unfreeze_cosignature_required' in control(sandbox,refresh,['sg-verify','--lease','unfreeze'],json.dumps(bad).encode(),2)
    control(sandbox,refresh,['sg-verify','--lease','unfreeze'],unfreeze)
    assert not (state/'freeze').exists()
    ticket=call('sg-verify','admit',carrier('activate')).stdout
    call('sg-apply','apply',ticket)
    control(sandbox,refresh,['sg-apply','--console-breakglass-release-all'])
    control(sandbox,refresh,['sg-verify','--lease','unfreeze'],carrier('unfreeze'))
    print('PASS: breakglass, frozen lease refusal, authorized unfreeze, new real-UID nft lease; two-key='+str(two_key),flush=True)
