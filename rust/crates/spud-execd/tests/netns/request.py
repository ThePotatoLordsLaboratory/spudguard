"""Operator PTYs -> real socket-per-connection services -> namespace nft."""
import json
import os
import pty
import select
import socket
import subprocess
import threading
import time
from domains import binds


def exercise(base, root, config, write, service_uid, code=None, paste=None, patience=0, state=None, work_binds=(), hide_secret=True, relay=None):
    """`paste(transcript)` answers a signed-method prompt instead of `code`."""
    assert service_uid != 0
    state = state or root/'state'
    ipc = root/'request-sockets'
    ipc.mkdir(mode=0o700)
    listeners = []
    threads = []
    stop = threading.Event()
    errors = []
    empty = root/'hidden-secret'
    def markers():
        now = time.time()
        (root/'runtime/timesync.json').write_text(json.dumps({'schema':'spudguard.timesync.v1','source':'lan','max_error_us':100,'synced_at_ms':int(now*1000)}))
        (root/'runtime/guardian-ready.json').write_text(json.dumps({'checked_at':int(now),'qualification_sha256':config['qualification_sha256']}))
    def serve(listener, role):
        try:
            while not stop.is_set():
                try: conn, _ = listener.accept()
                except TimeoutError: continue
                with conn:
                    sandbox = base + ['--cap-drop','ALL','--cap-add','CAP_SETUID','--cap-add','CAP_SETGID','--cap-add','CAP_SETPCAP']
                    sandbox += list(work_binds)  # Both units have RuntimeDirectory=sg-verify.
                    sandbox += binds(role, state, config['state_root'])  # Stage A4 write domains.
                    if role == 'sg-verify': sandbox += ['--unshare-net']
                    else: sandbox += ['--cap-add','CAP_NET_ADMIN']+(['--ro-bind',str(empty),'/etc/spudguard/totp.secret'] if hide_secret else [])
                    identity = ['/setpriv','--reuid',str(service_uid),'--regid',str(service_uid),'--clear-groups', '--bounding-set','-all'+(',+net_admin' if role == 'sg-apply' else '')]
                    if role == 'sg-apply': identity += ['--inh-caps','+net_admin','--ambient-caps','+net_admin']
                    result = subprocess.run(sandbox + identity + ['/app/'+role,'--lease','admit' if role == 'sg-verify' else 'apply'], stdin=conn, stdout=conn, stderr=conn, timeout=18)
                    assert result.returncode in (0,2), (role,result.returncode)
        except BaseException as error: errors.append(error)
    for name, role in [('sg-verify.sock','sg-verify'),('spudguard-execd-net.sock','sg-apply')]:
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(ipc/name)); listener.listen(); listener.settimeout(.2)
        (ipc/name).chmod(0o660); os.chown(ipc/name,0,service_uid)
        listeners.append(listener)
        thread = threading.Thread(target=serve,args=(listener,role)); thread.start(); threads.append(thread)
    sandbox = base.copy()
    for name in ('sg-verify.sock','spudguard-execd-net.sock'):
        sandbox += ['--bind',str(ipc/name),'/run/'+name]
    def terminal(args, answer=False, expected=0, scope=None):
        # A test may exhaust all three admissible steps. Wait before starting
        # the PTY deadline and refresh readiness after that wait; keep codes
        # only in memory and never in assertion/log output.
        response = code().encode() if answer and code else None
        markers()
        master, slave = pty.openpty()
        proc = subprocess.Popen((scope or sandbox)+['/app/sg-verify','--lease']+args,stdin=slave,stdout=slave,stderr=subprocess.PIPE)
        os.close(slave); output=b''; sent=False; end=time.monotonic()+(100 if paste else 25)
        try:
            while proc.poll() is None:
                assert time.monotonic()<end, 'request PTY timeout'
                if select.select([master],[],[],.1)[0]:
                    try: output += os.read(master,65536)
                    except OSError: pass
                    if (b'Enter phone code' in output or b'then press Enter (Ctrl-C' in output) and not sent:
                        assert answer, 'invalid candidate prompted for a code'
                        # Prove a different process can acquire writer.lock at the prompt.
                        import fcntl
                        with (state/'writer.lock').open('r') as lock:
                            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                        if paste:
                            # Slower than the old 30-second limit, to prove a person has the whole window.
                            if patience and args[0]=='request-activate': time.sleep(patience); markers()
                            response=paste(output.decode())
                            markers()  # Production timers keep these fresh during a long signing wait.
                        os.write(master,response+b'\n'); response=None; sent=True
            while select.select([master],[],[],0)[0]:
                try: output += os.read(master,65536)
                except OSError: break
            error=proc.stderr.read()
            assert proc.returncode == expected, (args,proc.returncode,error,output if not sent else b'approval transcript redacted')
            assert sent == answer
            return output,error
        finally:
            if proc.poll() is None: proc.kill();proc.wait()
            os.close(master)
    def custody():
        return {str(p.relative_to(state)):p.read_bytes() for p in state.rglob('*') if p.is_file()}
    try:
        out,_=terminal(['lease-status']); assert b'no active lease' in out
        prior=custody()
        terminal(['request-activate','unknown','120'],expected=2)
        terminal(['request-activate','fixture-guest','1801'],expected=2)
        p=subprocess.run(sandbox+['/app/sg-verify','--lease','request-activate','fixture-guest','120'],capture_output=True)
        assert p.returncode==2 and b'operator_session_required' in p.stderr
        _,err=terminal(['request-activate','fixture-guest','120'],expected=2,scope=base)
        assert b'stage_c_sockets_disabled' in err and b'Stage C sockets are not enabled' in err
        assert prior==custody(), 'refused candidate spent custody'
        from probes import probe
        probe('guest0');probe('neighbour0')
        if relay:
            # The passkey hand-off: one socket call, with the ticket kept inside the node.
            def relayed(payload):
                markers()
                return subprocess.run(sandbox+list(work_binds)+binds('passkey-submit', state, config['state_root'])+['--unshare-net','--cap-drop','ALL','--cap-add','CAP_SETUID','--cap-add','CAP_SETGID','--cap-add','CAP_SETPCAP',
                    '/setpriv','--reuid',str(service_uid),'--regid',str(service_uid),'--clear-groups','--bounding-set','-all','/app/sg-verify','--lease','relay'],input=payload,capture_output=True)
            payload=relay()
            result=relayed(payload)
            assert result.returncode==0 and result.stdout==b'Activate: active_unverified; readback verified\n',result
            result=relayed(payload)
            assert result.returncode==0 and result.stdout==b'manifest_replayed\n',result
            result=relayed(b'{}')
            assert result.returncode==0 and b'Activate' not in result.stdout and len(result.stdout)<100,result
        else:
            out,_=terminal(['request-activate','fixture-guest','120'],True)
            assert b'Activate:' in out and b'readback verified' in out
        probe('guest0',True);probe('neighbour0')
        out,_=terminal(['lease-status']);assert b'lease=' in out and b'target=fixture-guest' in out and b'seconds_left=' in out
        out,_=terminal(['request-renew','120'],True);assert b'Renew:' in out
        probe('guest0',True);probe('neighbour0')
        out,_=terminal(['request-release'],True);assert b'Release:' in out
        out,_=terminal(['lease-status']);assert b'no active lease' in out
        probe('guest0');probe('neighbour0')
        assert not errors, errors
        for p in [state,*state.rglob('*')]: assert p.stat().st_uid==service_uid,(p.name,p.stat().st_uid)
        print('PASS: release root PTYs -> real per-connection sockets -> UID 123 admission/apply; activate/status/renew/release; real nft/probes; lock free at prompt; refusals spend no custody',flush=True)
    finally:
        stop.set()
        for thread in threads:thread.join(timeout=20);assert not thread.is_alive()
        for listener in listeners:listener.close()
