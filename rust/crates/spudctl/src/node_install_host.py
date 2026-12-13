"""Fresh real-host transaction. No recursive host traversal or deletion.
Unknown changes cause refusal and preserve the transaction for operator review.
"""
import fcntl
assert root == Path('/') and os.geteuid() == 0
assert source.is_absolute() and source.resolve() == source and source != root
# Source is a bounded, separately prepared tree, never the host root.
def trusted(p):
    m = p.lstat()
    assert not p.is_symlink() and m.st_uid == 0 and not m.st_mode & 0o022
    assert stat.S_ISDIR(m.st_mode) or (stat.S_ISREG(m.st_mode) and m.st_nlink == 1)
for p in [source, *source.parents, *source.rglob('*')]:
    trusted(p)
accounts = [s.split(':') for s in Path('/etc/passwd').read_text().splitlines()]
a = [a for a in accounts if a[0] == 'sg-exec']
assert len(a) == 1
uid, gid = map(int, a[0][2:4])
assert uid > 0 and gid > 0
assert sum(int(a[2]) == uid for a in accounts) == 1
groups = [s.split(':') for s in Path('/etc/group').read_text().splitlines()]
assert sum(g[0] == 'sg-exec' for g in groups) == 1
assert sum(int(g[2]) == gid for g in groups) == 1
assert any(g[0] == 'sg-exec' and int(g[2]) == gid for g in groups)
# This path is outside all install destinations. Never remove it recursively.
txn = Path('/var/lib/spudguard-install-transaction')
record = txn / 'created.json'
def sync_dir(p):
    fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
def save(entries):
    pending = txn / 'record-pending'
    with pending.open('x') as f:
        f.write(json.dumps(entries, sort_keys=True)); f.flush(); os.fsync(f.fileno())
    pending.replace(record); sync_dir(txn)
def parent_fd(p):
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for component in p.parent.parts[1:]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd); fd = child
            m = os.fstat(fd)
            assert (m.st_uid == 0 and not m.st_mode & 0o022) or (m.st_uid == uid and m.st_gid == gid and not m.st_mode & 0o077)
        return fd
    except BaseException:
        os.close(fd); raise

def stamp(p):
    parent = parent_fd(p)
    try:
        fd = os.open(p.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            m = os.fstat(fd)
            assert stat.S_ISDIR(m.st_mode) or (stat.S_ISREG(m.st_mode) and m.st_nlink == 1)
            digest = None
            if stat.S_ISREG(m.st_mode):
                h = hashlib.sha256()
                while chunk := os.read(fd, 65536): h.update(chunk)
                digest = h.hexdigest()
            return [m.st_dev, m.st_ino, m.st_uid, m.st_gid, stat.S_IMODE(m.st_mode), digest]
        finally: os.close(fd)
    finally: os.close(parent)
def dest(i):
    p = Path(i['path'])
    assert p.is_absolute() and '..' not in p.parts and p != root
    return p
def parents(p):
    for q in reversed(p.parents):
        if q.exists(): trusted(q)
def payload(i):
    rel = i['path'].lstrip('/')
    if rel == 'var/lib/spudguard/writer.lock': return b'spudguard-writer-v1\n'
    raw = (source / rel).read_bytes()
    if rel == 'etc/spudguard/qualification.json':
        q = parse_staged_qualification(raw)
        q['protected_sha256'] = hashlib.sha256((source/'etc/spudguard/protected.json').read_bytes()).hexdigest()
        site = source/'etc/spudguard/spudguard-site.toml'
        if site.exists():
            import tomllib
            q['response_site'] = tomllib.loads(site.read_text())['response']
        assert q['response_site']['armable_nodes']
        return qualification_bytes(q, (source / RECEIPT_PATH.lstrip('/')).read_bytes())
    if rel == 'etc/spudguard/quarantine.json':
        q = json.loads(raw)
        assert q['qualification'] == '/etc/spudguard/qualification.json'
        q['qualification_sha256'] = hashlib.sha256(payload({'path':'/etc/spudguard/qualification.json'})).hexdigest()
        return json.dumps(q, sort_keys=True, separators=(',', ':')).encode()
    return raw
def finish():
    record.unlink(); txn.rmdir(); sync_dir(txn.parent)
if op == 'prepare':
    assert not txn.exists()
    for i in files:
        p = dest(i); parents(p)
        assert not p.exists() and not p.is_symlink(), 'fresh install only'
        if i['mode'] != '0700': payload(i)
    trusted(txn.parent)
    txn.mkdir(mode=0o700); sync_dir(txn.parent); save([])
else:
    trusted(txn); trusted(record)
    transaction_lock = os.open(txn, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(transaction_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    entries = json.loads(record.read_text())
    # Bound every recorded deletion to inventory or its required ancestor dirs.
    allowed = {str(dest(i)) for i in files}
    ancestors = {str(p) for i in files for p in dest(i).parents if p != root}
    assert all(e['path'] in allowed or e['path'] in ancestors for e in entries)
    if op == 'install':
        assert not entries
        def create(p, data, owner, mode):
            assert not p.exists() and not p.is_symlink()
            e = {'path':str(p), 'stamp':None}; entries.append(e); save(entries)
            parent = parent_fd(p)
            try:
                if data is None:
                    os.mkdir(p.name, mode=0o700, dir_fd=parent)
                    fd = os.open(p.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                else:
                    fd = os.open(p.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
                try:
                    if data is not None:
                        with os.fdopen(os.dup(fd), 'wb') as f: f.write(data); f.flush()
                    os.fchown(fd, *owner); os.fchmod(fd, mode); os.fsync(fd)
                finally: os.close(fd)
                os.fsync(parent)
            finally: os.close(parent)
            e['stamp'] = stamp(p); save(entries)
        for i in files:
            p = dest(i)
            for q in reversed(p.parents):
                if not q.exists(): create(q, None, (0,0), 0o755)
                else: trusted(q) if not str(q).startswith('/var/lib/spudguard') else None
            directory = i['mode'] == '0700'
            owner = (uid,gid) if i['owner'] == 'sg-exec:sg-exec' else (0,gid if i['owner'] == 'root:sg-exec' else 0)
            create(p, None if directory else payload(i), owner, int(i['mode'],8))
    elif op in ('verify', 'commit', 'rollback'):
        for e in entries:
            p = Path(e['path'])
            assert e['stamp'] is not None and stamp(p) == e['stamp'], 'changed or uncertain path; manual review required'
        if op in ('verify', 'commit'):
            assert {str(dest(i)) for i in files}.issubset({e['path'] for e in entries})
        if op == 'rollback':
            # Preflight the WHOLE removal before deleting any file. Siblings refuse.
            recorded = {e['path'] for e in entries}
            for e in entries:
                p = Path(e['path'])
                if p.is_dir(): assert all(str(q) in recorded for q in p.iterdir()), 'unrecorded sibling; rollback refused'
            for e in reversed(entries):
                p = Path(e['path'])
                assert stamp(p) == e['stamp']
                parent = parent_fd(p)
                try:
                    if e['stamp'][-1] is None: os.rmdir(p.name, dir_fd=parent)
                    else: os.unlink(p.name, dir_fd=parent)
                    os.fsync(parent)
                finally: os.close(parent)
            finish()
        elif op == 'commit':
            assert {str(dest(i)) for i in files}.issubset({e['path'] for e in entries})
            finish()
    else:
        raise ValueError('real-host uninstall unsupported; retained evidence requires review')
print(op + ': verified fresh-real-host-v1')
