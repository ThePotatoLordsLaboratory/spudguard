"""Run only in an auto-mapped root user namespace; private filesystem via bwrap."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

# Shared synthetic qualification v2 + receipt pair (also checked offline by
# qualification_pair_test.py). Loaded by path; no bytecode is written.
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location('qualification_pair', Path(__file__).resolve().with_name('qualification_pair.py'))
qualification_pair = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(qualification_pair)

assert os.geteuid() == 0
assert '4294967295' not in Path('/proc/self/uid_map').read_text()
project = Path(sys.argv[1])
script = project/'rust/crates/spudctl/src/node_install_host.py'
with tempfile.TemporaryDirectory() as d:
    w = Path(d)
    for name in ('etc', 'varlib', 'local', 'payload'):
        (w/name).mkdir(mode=0o755)
    (w/'etc/passwd').write_text('root:x:0:0::/:/bin/false\nsg-exec:x:123:123::/:/bin/false\n')
    (w/'etc/group').write_text('root:x:0:\nsg-exec:x:123:\n')
    (w/'varlib/unrelated').write_text('retain')
    (w/'local/libexec').mkdir()
    (w/'local/libexec/unrelated').write_text('retain')
    payload = w/'payload/usr/local/libexec/spudguard'
    payload.mkdir(parents=True)
    (payload/'check').write_text('exact bytes')
    inventory = [{'path':'/usr/local/libexec/spudguard/check','owner':'root:root','mode':'0755'},
                 {'path':'/var/lib/spudguard','owner':'sg-exec:sg-exec','mode':'0700'},
                 {'path':'/var/lib/spudguard/writer.lock','owner':'sg-exec:sg-exec','mode':'0600'}]
    base = ['bwrap', '--tmpfs', '/', '--chmod', '0755', '/', '--dir', '/usr', '--chmod', '0755', '/usr', '--ro-bind', '/usr/bin', '/usr/bin', '--ro-bind', '/usr/lib', '/usr/lib', '--dir', '/var', '--chmod', '0755', '/var',
            '--symlink','usr/lib','/lib','--symlink','usr/lib','/lib64',
            '--bind',str(w/'local'),'/usr/local', '--bind',str(w/'etc'),'/etc',
            '--bind',str(w/'varlib'),'/var/lib','--ro-bind',str(w/'payload'),'/payload']
    code = 'import os,sys,json,stat,hashlib; from pathlib import Path\nroot=Path("/"); source=Path("/payload")\nfiles='+repr(inventory)+'\nop=sys.argv[1]\n'+script.read_text()
    def run(op, ok=True):
        p = subprocess.run(base+['/usr/bin/python3','-c',code,op],capture_output=True)
        assert (p.returncode == 0) == ok, (op,p.stderr)
    run('prepare'); run('install'); run('verify')
    (w/'local/libexec/spudguard/sibling').write_text('retain')
    run('rollback', False)
    assert (w/'local/libexec/spudguard/check').read_text() == 'exact bytes'
    assert (w/'local/libexec/spudguard/sibling').read_text() == 'retain'
    (w/'local/libexec/spudguard/sibling').unlink()
    run('rollback')
    assert (w/'local/libexec/unrelated').read_text() == 'retain'
    assert (w/'varlib/unrelated').read_text() == 'retain'
    assert not (w/'varlib/spudguard').exists()
    run('prepare'); run('install')
    (w/'local/libexec/spudguard/check').write_text('changed')
    run('rollback',False)
    assert (w/'local/libexec/spudguard/check').read_text() == 'changed'
    print('PASS: host transaction removes only recorded unchanged paths; siblings and changed files refuse; parents retained')

# Actual CLI composition with local fake systemd; no host service operations.
ctl = project/'rust/target/quarantine-ready/release/spudctl'
with tempfile.TemporaryDirectory() as d:
    w = Path(d)
    for name in ('etc','varlib','local','payload'):
        (w/name).mkdir(mode=0o755)
    (w/'etc/passwd').write_text('root:x:0:0::/:/bin/false\nsg-exec:x:123:123::/:/bin/false\n')
    (w/'etc/group').write_text('root:x:0:\nsg-exec:x:123:\n')
    (w/'varlib/unrelated').write_text('retain')
    inventory = json.loads(subprocess.check_output([str(ctl),'install-node']))['files']
    receipt_path = qualification_pair.RECEIPT_PATH
    # Stage A4: the retained receipt is inventory with qualification.json's root:sg-exec 0640 custody.
    custody = {i['path']: (i['owner'], i['mode']) for i in inventory}
    assert custody[receipt_path] == custody['/etc/spudguard/qualification.json'] == ('root:sg-exec', '0640')
    # Synthetic v2 pair: the installer fills protected_sha256 from protected.json (b'fixture'
    # below) and keeps the staged response_site; the receipt repeats both.
    protected = b'fixture'
    staged_qualification, staged_receipt = qualification_pair.staged_pair(protected, {'armable_nodes': ['hv2.example.test']})
    for i in inventory:
        if i['path'].startswith('/var/lib/spudguard'): continue
        p = w/'payload'/i['path'].lstrip('/')
        p.parent.mkdir(parents=True,exist_ok=True)
        data = b'fixture'
        if p.name == 'qualification.json': data = staged_qualification
        elif i['path'] == receipt_path: data = staged_receipt
        elif p.name == 'protected.json': data = protected
        elif p.name == 'quarantine.json': data = b'{"qualification":"/etc/spudguard/qualification.json"}'
        p.write_bytes(data)
    (w/'systemctl').write_text('#!/usr/bin/bash\ncase "$1" in\nshow) printf "LoadState=loaded\\nActiveState=inactive\\nMainPID=0\\nTasksCurrent=0\\n";;\ndaemon-reload|stop) exit 0;;\n*) exit 1;;\nesac\n')
    (w/'systemd-run').write_text('#!/usr/bin/bash\nprintf "%s\\n" "$@" > /var/lib/deadman-argv\n')
    for p in (w/'systemctl',w/'systemd-run'): p.chmod(0o755)
    base = ['bwrap','--tmpfs','/','--chmod','0755','/','--proc','/proc','--dev','/dev', '--dir','/usr','--chmod','0755','/usr',
            '--ro-bind','/usr/bin','/usr/bin','--ro-bind','/usr/lib','/usr/lib',
            '--symlink','usr/lib','/lib','--symlink','usr/lib','/lib64', '--dir','/var','--chmod','0755','/var',
            '--bind',str(w/'etc'),'/etc','--bind',str(w/'varlib'),'/var/lib',
            '--bind',str(w/'local'),'/usr/local','--ro-bind',str(w/'payload'),'/payload',
            '--ro-bind',str(ctl),'/spudctl','--ro-bind',str(w/'systemctl'),'/usr/bin/systemctl',
            '--ro-bind',str(w/'systemd-run'),'/usr/bin/systemd-run',
            '--setenv','SPUDGUARD_INSTALL_MODE','fresh-real-host-v1',
            '--setenv','SPUDGUARD_INSTALL_ROOT','/','--setenv','SPUDGUARD_INSTALL_SOURCE','/payload']
    def cli(flag, expected=0):
        p = subprocess.run(base+['/spudctl','install-node',flag],capture_output=True)
        assert p.returncode == expected, (flag,p.stdout,p.stderr)
    cli('--execute')
    # Installed pair: receipt bytes unchanged at root:sg-exec 0640; the qualification
    # names that path and digest and carries the filled protected_sha256.
    installed_receipt = w/'etc/spudguard/qualification-receipt.json'
    m = installed_receipt.lstat()
    assert stat.S_ISREG(m.st_mode) and stat.S_IMODE(m.st_mode) == 0o640 and (m.st_uid, m.st_gid) == (0, 123), m
    assert installed_receipt.read_bytes() == staged_receipt
    installed_q = json.loads((w/'etc/spudguard/qualification.json').read_bytes())
    assert installed_q['receipt'] == receipt_path
    assert installed_q['receipt_sha256'] == hashlib.sha256(staged_receipt).hexdigest()
    assert installed_q['protected_sha256'] == hashlib.sha256(protected).hexdigest()
    argv = (w/'varlib/deadman-argv').read_text().splitlines()
    assert 'SPUDGUARD_INSTALL_MODE=fresh-real-host-v1' in argv
    assert '/spudctl' in argv and argv[-1] == '--rollback'
    cli('--rollback')
    assert (w/'varlib/unrelated').read_text() == 'retain'
    assert not (w/'varlib/spudguard').exists()
    cli('--execute'); cli('--commit')
    cli('--execute',2)
    print('PASS: actual fresh-host CLI execute/rollback/reinstall/commit with a synthetic v2 qualification + receipt pair (receipt root:sg-exec 0640); deadman preserves explicit mode; existing inventory refuses')
