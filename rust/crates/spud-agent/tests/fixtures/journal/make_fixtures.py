#!/usr/bin/env python3
"""Generate the native journal reader's fixtures (synthetic data only).

Run outside the build sandbox, as any user, on a host with systemd 254 or
later:  python3 -I make_fixtures.py OUTDIR

Every record is made up here: no host's journal is read. Files are written by
systemd's own `systemd-journal-remote` from journal export streams, so they
are in the format journald writes, with the compression and layout chosen by
SYSTEMD_JOURNAL_COMPRESS / SYSTEMD_JOURNAL_COMPACT / SYSTEMD_JOURNAL_KEYED_HASH.
journal-remote puts the writing machine's id in the header: it is replaced by a
fixed made-up id. Files are then cut to their last object (arena size patched),
and gzipped. The expected output of every case is journalctl's own JSON,
recorded at generation; the tests compare the native reader against it.

Layout written:
  format/<name>.journal.gz, format/<name>.json.gz  one file per format variant (and damaged ones)
  merge/root/<mid>/*.journal[~].gz, merge/machine-id  a journal directory
  merge/head.json.gz, merge/cases.json.gz            all its records; start points and journalctl's answers
  follow/*.journal.gz, follow/expected.json.gz      an active file, grown, and its successor
"""
import gzip, json, os, shutil, struct, subprocess, sys, tempfile

REMOTE = "/usr/lib/systemd/systemd-journal-remote"
MID = "5eed0000000000000000000000000001"          # made-up machine id
FAKE_MACHINE = bytes.fromhex(MID)
SEQ_ID = bytes.fromhex("5eed00000000000000000000000000a1")  # shared sequence-number id
OLD_ID = bytes.fromhex("5eed00000000000000000000000000b2")  # an older id
BOOT1 = "5eed0000000000000000000000000b01"
BOOT2 = "5eed0000000000000000000000000b02"
T0 = 1_700_000_000_000_000


def field(name, value):
    if isinstance(value, str):
        value = value.encode()
    if b"\n" in value or any(b < 0x20 and b not in (9,) for b in value) or b"\xff" in value:
        return name.encode() + b"\n" + struct.pack("<Q", len(value)) + value + b"\n"
    return name.encode() + b"=" + value + b"\n"


def entry(rt, mono, boot, fields):
    out = b"__REALTIME_TIMESTAMP=%d\n__MONOTONIC_TIMESTAMP=%d\n" % (rt, mono)
    out += field("_BOOT_ID", boot)
    out += field("_MACHINE_ID", MID)
    for k, v in fields:
        out += field(k, v)
    return out + b"\n"


def ident(kind):
    common = [("_TRANSPORT", "syslog"), ("_HOSTNAME", "fixture-host"), ("PRIORITY", "5")]
    if kind == "sudo":
        return common + [("SYSLOG_IDENTIFIER", "sudo"), ("_COMM", "sudo"), ("_EXE", "/usr/bin/sudo"),
                         ("_UID", "1000"), ("_GID", "1000"), ("_PID", "4242"), ("_SYSTEMD_UNIT", "session-7.scope"),
                         ("_AUDIT_LOGINUID", "1000"), ("_AUDIT_SESSION", "7"),
                         ("MESSAGE", "pam_unix(sudo:auth): authentication failure; logname=alice uid=1000")]
    if kind == "sshd":
        return common + [("SYSLOG_IDENTIFIER", "sshd-session"), ("_COMM", "sshd-session"),
                         ("_EXE", "/usr/lib/ssh/sshd-session"), ("_UID", "0"), ("_GID", "0"), ("_PID", "900"),
                         ("_SYSTEMD_UNIT", "sshd.service"),
                         ("MESSAGE", "Accepted publickey for alice from 192.0.2.10 port 50000 ssh2")]
    if kind == "claim":
        return common + [("SYSLOG_IDENTIFIER", "sudo"), ("_COMM", "python3"), ("_EXE", "/usr/bin/python3"),
                         ("_UID", "1000"), ("_PID", "77"), ("MESSAGE", "pretending to be sudo")]
    return common + [("SYSLOG_IDENTIFIER", "fixture"), ("_COMM", "fixture"), ("_UID", "1000"),
                     ("MESSAGE", "an ordinary line")]


def format_entries():
    """Records that exercise each way a field can be stored and printed."""
    e, rt, mono = [], T0, 1_000_000
    def add(fields, boot=BOOT1, step=1000):
        nonlocal rt, mono
        rt += step
        mono += 1000
        e.append(entry(rt, mono, boot, fields))
    for k in ["sudo", "sshd", "claim", "plain"]:
        add(ident(k))
    add(ident("plain") + [("LONG", "x" * 600)])                       # compressed (above 512)
    add(ident("plain") + [("MESSAGE2", "y" * 4087)])                  # payload 4096: null
    add([("SYSLOG_IDENTIFIER", "sudo"), ("_COMM", "sudo"), ("_EXE", "/usr/bin/sudo"), ("_UID", "0"),
         ("MESSAGE", "m" * 4087)])                                   # MESSAGE payload 4095: string
    add([("SYSLOG_IDENTIFIER", "sudo"), ("_COMM", "sudo"), ("_EXE", "/usr/bin/sudo"), ("_UID", "0"),
         ("MESSAGE", "m" * 4088)])                                   # MESSAGE payload 4096: null
    add(ident("plain") + [("HUGE", ("z" * 31 + "\n") * 400)])         # 12.8 KB, compressed, null
    add(ident("plain") + [("TABS", "a\tb"), ("NEWLINE", "a\nb"), ("DEL", "a\x7fb"),
                          ("NONCHAR", "a￾b"), ("C1", "a\u0085b"), ("UTF8", "grüße"),
                          ("BIN", b"a\x00b\xffc"), ("EMPTY", "")])
    add(ident("plain") + [("MULTI", "one"), ("MULTI", "two"), ("MULTI", "three")])
    add(ident("plain") + [("MULTIBIN", b"\x01\x02"), ("MULTIBIN", "text")])
    add(ident("plain") + [("BIGBIN", bytes(range(256)) * 3)])         # binary, compressed
    add(ident("sudo"), step=-5_000_000)                                # realtime steps back
    for i in range(30):
        add(ident(["sudo", "sshd", "plain"][i % 3]) + [("N", str(i))])
    for i in range(10):
        add(ident("plain") + [("N", str(100 + i))], boot=BOOT2)
    return e


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, **kw)


def write_journal(path, entries, compress="zstd", compact=1, keyed=1):
    env = dict(os.environ, SYSTEMD_JOURNAL_COMPRESS=compress, SYSTEMD_JOURNAL_COMPACT=str(compact),
               SYSTEMD_JOURNAL_KEYED_HASH=str(keyed))
    run([REMOTE, f"--output={path}", "-"], input=b"".join(entries), env=env)


def u64(b, at):
    return struct.unpack_from("<Q", b, at)[0]


def entry_offsets(b):
    compact = struct.unpack_from("<I", b, 12)[0] & 0x10
    isz = 4 if compact else 8
    n, a, out = u64(b, 152), u64(b, 176), []
    while len(out) < n and a:
        size, nxt = u64(b, a + 8), u64(b, a + 16)
        cap = (size - 24) // isz
        for i in range(cap):
            if len(out) >= n:
                break
            at = a + 24 + i * isz
            out.append(struct.unpack_from("<I" if compact else "<Q", b, at)[0])
        a = nxt
    return out


def patch(path, seqnum_id=None, first_seq=None, seqs=None, state=None):
    """Replace the machine id; optionally the sequence-number id and numbers, and the state.
    Then cut the file after its last object."""
    b = bytearray(open(path, "rb").read())
    b[40:56] = FAKE_MACHINE
    if seqnum_id is not None:
        b[72:88] = seqnum_id
    offs = entry_offsets(b)
    if seqs is None and first_seq is not None:
        seqs = list(range(first_seq, first_seq + len(offs)))
    if seqs is not None:
        assert len(seqs) == len(offs)
        for off, s in zip(offs, seqs):
            struct.pack_into("<Q", b, off + 16, s)
        struct.pack_into("<Q", b, 168, seqs[0])
        struct.pack_into("<Q", b, 160, seqs[-1])
    if state is not None:
        b[16] = state
    header, tail = u64(b, 88), u64(b, 136)
    end = tail + ((u64(b, tail + 8) + 7) & ~7)
    struct.pack_into("<Q", b, 96, end - header)
    open(path, "wb").write(bytes(b[:end]))
    return offs


def jctl(files, *args):
    out = run(["journalctl", "--no-pager", "-o", "json", *[f"--file={f}" for f in files], *args]).stdout
    return [json.loads(l) for l in out.decode().splitlines() if l.strip()]


def write_json_gz(path, records):
    with gzip.GzipFile(path, "wb", mtime=0) as o:
        for r in records:
            o.write((json.dumps(r, sort_keys=True) + "\n").encode())


def gz(src, dst):
    with open(src, "rb") as i, gzip.GzipFile(dst, "wb", mtime=0) as o:
        shutil.copyfileobj(i, o)


def main(outdir):
    tmp = tempfile.mkdtemp()
    fmt = os.path.join(outdir, "format")
    os.makedirs(fmt, exist_ok=True)
    entries = format_entries()
    variants = [(c, k, 1) for c in ["no", "lz4", "xz", "zstd"] for k in (0, 1)] + [("no", 0, 0), ("zstd", 1, 0), ("lz4", 0, 0)]
    for c, k, h in variants:
        name = f"{c}-{'compact' if k else 'regular'}-{'keyed' if h else 'jenkins'}"
        p = os.path.join(tmp, name + ".journal")
        write_journal(p, entries, c, k, h)
        patch(p, state=2 if c == "zstd" and k else None)
        records = jctl([p])
        assert len(records) == len(entries), (name, len(records))
        gz(p, os.path.join(fmt, name + ".journal.gz"))
        write_json_gz(os.path.join(fmt, name + ".json.gz"), records)

    # Damaged files, from the zstd compact one: a set-aside file whose last entries were
    # never written back, an entry whose sequence number is zero, a data object of the wrong type.
    for name, damage in [("dirty-tail", "tail"), ("bad-entry", "entry"), ("bad-data", "data")]:
        p = os.path.join(tmp, name + ".journal")
        write_journal(p, entries, "zstd", 1, 1)
        offs = patch(p)
        b = bytearray(open(p, "rb").read())
        if damage == "tail":
            b[16] = 1                                    # online, as after a crash
            for off in offs[-3:]:
                size = u64(b, off + 8)
                b[off:off + size] = bytes(size)
        elif damage == "entry":
            struct.pack_into("<Q", b, offs[5] + 16, 0)
        else:
            # The first item of entry 6 (compact: 32-bit offsets at +64).
            item = struct.unpack_from("<I", b, offs[6] + 64)[0]
            b[item] = 0x07
        open(p, "wb").write(bytes(b))
        records = jctl([p])
        gz(p, os.path.join(fmt, name + ".journal.gz"))
        write_json_gz(os.path.join(fmt, name + ".json.gz"), records)

    # A journal directory: system and user files sharing one sequence-number id,
    # interleaved; an archive of each, a set-aside file, and an older file of another id
    # that holds the first boot too.
    merge = os.path.join(outdir, "merge")
    root = os.path.join(merge, "root", MID)
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(merge, "machine-id"), "w") as f:
        f.write(MID + "\n")
    plan = []  # (file, rt, mono, boot, kind)
    rt, mono = T0 + 10_000_000, 5_000_000
    for i in range(160):
        boot = BOOT1 if i < 100 else BOOT2
        if i == 100:
            mono = 2_000_000
        rt += 1_000_000 if i != 50 else -30_000_000   # one step back
        mono += 1_000_000
        if i < 40:
            f = "sysA" if i % 3 else "usrA"
        elif i < 60:
            f = "aside"
        else:
            f = "sys" if i % 4 else "usr"
        plan.append((f, rt, mono, boot, ["sudo", "sshd", "plain", "claim"][i % 4], i))
    old = [(T0 + 1_000_000 * k, 1_000_000 + 1000 * k, BOOT1 if k >= 5 else "5eed0000000000000000000000000b00", k) for k in range(10)]
    names = {"sysA": None, "usrA": None, "aside": None, "sys": "system.journal", "usr": "user-1000.journal"}
    files = {}
    for key in ["sysA", "usrA", "aside", "sys", "usr"]:
        rows = [(i, p) for i, p in enumerate(plan) if p[0] == key]
        p = os.path.join(tmp, f"m-{key}.journal")
        write_journal(p, [entry(r, m, b, ident(k) + [("N", str(n))]) for _, (_, r, m, b, k, n) in rows],
                      "zstd" if key != "usrA" else "lz4", 1 if key != "usrA" else 0, 1)
        seqs = [i + 100 for i, _ in rows]
        state = {"sysA": 2, "usrA": 2, "aside": 1}.get(key)
        patch(p, seqnum_id=SEQ_ID, seqs=seqs, state=state)
        files[key] = (p, seqs[0], rows[0][1][1])
    po = os.path.join(tmp, "m-old.journal")
    write_journal(po, [entry(r, m, b, ident("plain") + [("N", "old%d" % k)]) for r, m, b, k in old], "xz", 0, 0)
    patch(po, seqnum_id=OLD_ID, first_seq=1, state=2)
    final = []
    for key, (p, s0, r0) in files.items():
        prefix = "system" if key in ("sysA", "aside", "sys") else "user-1000"
        name = names[key] or (f"{prefix}@{SEQ_ID.hex()}-{s0:016x}-{r0:016x}.journal" if key != "aside"
                              else f"{prefix}@{r0:016x}-5eed00000000aaaa.journal~")
        shutil.copy(p, os.path.join(tmp, name))
        final.append(os.path.join(tmp, name))
    oname = f"system@{OLD_ID.hex()}-{1:016x}-{T0 + 1_000_000:016x}.journal"
    shutil.copy(po, os.path.join(tmp, oname))
    final.append(os.path.join(tmp, oname))
    for f in final:
        gz(f, os.path.join(root, os.path.basename(f) + ".gz"))
    everything = jctl(final)
    cursors = [r["__CURSOR"] for r in everything]
    # Records are kept once ("head"); every other case lists the cursors journalctl gave.
    cur = lambda rs: [r["__CURSOR"] for r in rs]
    write_json_gz(os.path.join(merge, "head.json.gz"), everything)
    cases = {"after": {}, "at": {}, "since": {}}
    for k in [0, 1, 9, 10, 39, 40, 59, 60, 61, len(cursors) // 2, len(cursors) - 2, len(cursors) - 1]:
        c = cursors[k]
        cases["after"][c] = cur(jctl(final, f"--after-cursor={c}"))
        cases["at"][c] = cur(jctl(final, f"--cursor={c}"))[:1]
    # A cursor of an entry that no longer exists (its number is free) and one of another id.
    gone = cursors[70].replace(";i=", ";i=").split(";")
    gone = ";".join(p if not p.startswith("x=") else "x=1234" for p in gone)
    for c in [gone, "s=5eed00000000000000000000000000c3;i=5;b=%s;m=7a120;t=%x;x=1" % (BOOT1, T0 + 40_000_000)]:
        cases["at"][c] = cur(jctl(final, f"--cursor={c}"))[:1]
    for s in [(T0 // 1_000_000) + d for d in (0, 5, 12, 45, 80, 140, 400)]:
        cases["since"][str(s)] = cur(jctl(final, f"--since=@{s}"))
    with gzip.GzipFile(os.path.join(merge, "cases.json.gz"), "wb", mtime=0) as f:
        f.write(json.dumps(cases, sort_keys=True).encode())

    # Following: an active file, the same file grown by more records, and the file that
    # replaces it after rotation (same id, numbers continuing).
    fol = os.path.join(outdir, "follow")
    os.makedirs(fol, exist_ok=True)
    first = [entry(T0 + 1000 * i, 1000 * i + 1000, BOOT2, ident(["sudo", "plain"][i % 2]) + [("N", str(i))]) for i in range(20)]
    more = [entry(T0 + 1000 * i, 1000 * i + 1000, BOOT2, ident(["sshd", "plain"][i % 2]) + [("N", str(i))]) for i in range(20, 35)]
    nxt = [entry(T0 + 1000 * i, 1000 * i + 1000, BOOT2, ident("sudo") + [("N", str(i))]) for i in range(35, 50)]
    a = os.path.join(tmp, "f-active.journal")
    write_journal(a, first)
    grown = os.path.join(tmp, "f-grown.journal")
    shutil.copy(a, grown)
    write_journal(grown, more)
    patch(a, seqnum_id=SEQ_ID, first_seq=1)
    patch(grown, seqnum_id=SEQ_ID, first_seq=1)
    b2 = os.path.join(tmp, "f-next.journal")
    write_journal(b2, nxt)
    patch(b2, seqnum_id=SEQ_ID, first_seq=36)
    for p in [a, grown, b2]:
        gz(p, os.path.join(fol, os.path.basename(p) + ".gz"))
    write_json_gz(os.path.join(fol, "expected.json.gz"), jctl([grown, b2]))
    # The grown file must start with the active one's objects (journald appends).
    ab, gb = open(a, "rb").read(), open(grown, "rb").read()
    diff = sum(1 for x, y in zip(ab[272:], gb[272:len(ab)]) if x != y)
    print("follow: grown file differs from the active one in", diff, "bytes before its end")
    shutil.rmtree(tmp)


if __name__ == "__main__":
    main(sys.argv[1])
