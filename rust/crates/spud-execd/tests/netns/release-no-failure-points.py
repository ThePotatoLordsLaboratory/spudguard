"""Prove injection identifiers are absent and hostile injection env cannot kill release."""
import os
from pathlib import Path
import subprocess
import sys

binary, root = sys.argv[1:]
for role in ('sg-verify', 'sg-apply', 'sg-guardian'):
    path = Path(binary)/role
    raw = path.read_bytes()
    for needle in (b'SPUDGUARD_CRASH_TRACE', b'SPUDGUARD_CRASH_AT', b'CRASH_POINT ',
                   b'nft-commit-before-readback', b'nft-readback-before-journal'):
        assert needle not in raw, (role, needle)
    env = dict(os.environ, SPUDGUARD_CRASH_TRACE='1', SPUDGUARD_CRASH_AT='1')
    p = subprocess.run([str(path), '--netns-test', root, 'init'], env=env, capture_output=True)
    assert p.returncode == 2 and p.stderr == b'test_profile_refused\n', (role, p.returncode, p.stderr)
    print(f'PASS: {role} release contains no injection identifiers and refuses hostile test env')
