"""Offline check of the case worker's route settings. Synthetic data, a stand-in producer.

Run: python3 -I tests/fxbot_route.py   (from the spudd crate directory; no arguments)
"""
import ast
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import stat
import types
from tempfile import TemporaryDirectory

WORKER = Path(__file__).resolve().parents[1]/"src/fxbot/worker.py"
spec = importlib.util.spec_from_file_location("worker", WORKER)
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)

# The binding table exactly as the producer creates it (its WORKER_SOURCE_TABLE).
WORKER_SOURCE_TABLE = """CREATE TABLE IF NOT EXISTS fx_worker_source(request TEXT NOT NULL, case_id TEXT NOT NULL,
        kind TEXT NOT NULL, receipt_id TEXT, revision TEXT, PRIMARY KEY(request, case_id))"""
# sha256 of the line-2 candidate() function's source before the route change (kept for the record:
# L6 moved its cursor update to the caller, so the function itself changed).
CANDIDATE_SHA256 = "9e623c5b679da10569148c73a016b7244c3bb9166d9cb28085628ab2c7459eab"
# sha256 of the query in that function (the one string in it naming manager_front_answers),
# taken from the function above: what line 2 reads is unchanged.
CANDIDATE_QUERY_SHA256 = "fcbd8aaad59a3f6efb64a727b3e5a36ac74fedba6beb3e1889551628a93069e0"
ARCHIVE_COLUMNS = """request,case_id,revision,hash,event,state,result,archived_at,
    source_kind,receipt_id,receipt_revision"""


class Hold(ValueError):
    pass


def make_producer(states, selection=True, bind=None, hold=(), hook=None, fail=()):
    """A stand-in for the installed producer, with its prepare_case signature. It writes the
    binding in the transaction that inserts the fx_dispatch row, submits only a request it
    prepared on the same connection (as the producer's fx_fresh), turns any other prepared
    request ambiguous (lookup only), and counts what it is asked."""
    p = types.SimpleNamespace(native=types.SimpleNamespace(Hold=Hold), prepared=[], selected={},
                              selections=[], submitted=[], lookups={}, attempts={})

    def install(db):
        db.execute("CREATE TABLE IF NOT EXISTS fx_peer(request TEXT PRIMARY KEY,state TEXT NOT NULL)")
        db.execute("""CREATE TABLE IF NOT EXISTS fx_dispatch (
            request TEXT PRIMARY KEY, case_id TEXT NOT NULL, revision TEXT NOT NULL,
            hash TEXT NOT NULL, event TEXT NOT NULL, state TEXT NOT NULL, result TEXT)""")

    def prepare(db, internal, selected):
        p.attempts[internal] = p.attempts.get(internal, 0) + 1
        if selected is not None:
            p.selections.append((internal, dict(selected)))
        if internal in hold:
            raise Hold("stand-in hold")
        if internal in fail:
            raise RuntimeError("stand-in failure")
        rid = "rid-" + internal
        with db:
            db.execute("BEGIN IMMEDIATE")
            install(db)
            if selected is not None:
                db.execute(WORKER_SOURCE_TABLE)
                bound = bind(selected) if bind else selected
                if bound is not None:
                    db.execute("INSERT OR IGNORE INTO fx_worker_source VALUES(?,?,?,?,?)",
                               (rid, internal, bound["kind"], bound["receipt_id"], bound["revision"]))
            inserted = db.execute("INSERT OR IGNORE INTO fx_dispatch VALUES(?,?,'rev','h','{\"e\":1}','prepared',NULL)",
                                  (rid, "case-" + internal))
            db.execute("CREATE TEMP TABLE IF NOT EXISTS fx_fresh(request TEXT PRIMARY KEY)")
            if inserted.rowcount:
                db.execute("INSERT INTO fx_fresh VALUES(?)", (rid,))
        p.prepared.append(internal)
        if selected is not None:
            p.selected[internal] = dict(selected)
        if hook:
            hook("prepared", rid)
        return rid

    if selection:
        def prepare_case(db, internal, config, selected=None):
            return prepare(db, internal, selected)
    else:
        def prepare_case(db, internal, config):
            return prepare(db, internal, None)

    def reconcile(db, rid, config, key):
        p.lookups[rid] = p.lookups.get(rid, 0) + 1
        with db:
            db.execute("BEGIN IMMEDIATE")
            state, = db.execute("SELECT state FROM fx_dispatch WHERE request=?", (rid,)).fetchone()
            if state == "prepared":
                fresh = db.execute("SELECT 1 FROM temp.sqlite_master WHERE name='fx_fresh'").fetchone() and \
                    db.execute("SELECT 1 FROM fx_fresh WHERE request=?", (rid,)).fetchone()
                if fresh:
                    p.submitted.append(rid)
                    state = states.get(rid, "prepared")
                else:
                    state = "ambiguous"
                db.execute("UPDATE fx_dispatch SET state=? WHERE request=?", (state, rid))
        if hook:
            hook("reconciled", rid)
        return state

    p.install, p.prepare_case, p.reconcile = install, prepare_case, reconcile
    return p


def source_db(path):
    with sqlite3.connect(path) as src:
        src.execute("""CREATE TABLE manager_front_answers(case_id, fingerprint, decided_at, outcome, case_receipt,
            playbook_state, playbook_receipt)""")
        rows = [
            ("old-rev", "f1", 1, "passed_on", '{"id":"r-old"}', None, None),      # superseded below
            ("plain", "f1", 2, "passed_on", '{"id":"r-plain"}', None, None),      # a front forward
            ("cleared", "f1", 3, "would_clear", None, None, None),
            ("escalated", "f1", 4, "passed_on", '{"id":"r-esc"}', "answered", '{"outcome":"escalate"}'),
            ("old-rev", "f2", 5, "passed_on", None, None, None),                  # a newer revision
        ]
        src.executemany("INSERT INTO manager_front_answers VALUES(?,?,?,?,?,?,?)", rows)
        src.execute("""CREATE TABLE manager_front_unscreened(seq INTEGER PRIMARY KEY AUTOINCREMENT, case_id, fingerprint,
            decided_at, drop_reason, case_receipt)""")
        src.execute("""INSERT INTO manager_front_unscreened(case_id,fingerprint,decided_at,drop_reason,case_receipt)
            VALUES('dropped','f1',1,'budget','{"id":"r-drop","outcome":"not_screened"}')""")


def clear_receipts(source):
    with sqlite3.connect(source) as src:
        src.execute("UPDATE manager_front_answers SET case_receipt=NULL")
        src.execute("DELETE FROM manager_front_unscreened")


def run(store, producer, config, source, t, intake=True, notes=None):
    db = sqlite3.connect(store)
    try:
        return worker.step(db, producer, config, None, source, intake, t, notes)
    finally:
        db.close()


def prune(store, config, source, t):
    db = sqlite3.connect(store)
    try:
        return worker.prune_ledger(db, worker.retention(config), config, source, t)
    finally:
        db.close()


def fault(call):
    try:
        call()
    except worker.ArchiveFault as error:
        return error.code
    raise AssertionError("no archive fault")


def rows(store, sql, args=()):
    with closing_db(store) as db:
        return db.execute(sql, args).fetchall()


class closing_db:
    def __init__(self, path):
        self.db = sqlite3.connect(path)

    def __enter__(self):
        return self.db

    def __exit__(self, *exc):
        self.db.close()


def config_for(source, store=None, **extra):
    stat_ = source.stat()
    config = dict(sourceDb=str(source), sourceIdentity=[stat_.st_dev, stat_.st_ino], **extra)
    if store is not None:
        config["integrationDb"] = str(store)
    return config


def route_config(tmp, source, store, **extra):
    return config_for(source, store, caseDelivery=worker.RECORD_ONLY, route=worker.FRONT_FORWARD,
                      ledgerKeepDays=1, archivePath=str(Path(tmp)/"ledger-archive.jsonl"), **extra)


def archive_lines(path):
    """Every line of the archive file: complete, parsed, its dispatch hash right."""
    data = path.read_bytes()
    assert data.endswith(b"\n"), data[-40:]
    lines = [json.loads(line) for line in data.split(b"\n")[:-1]]
    for line in lines:
        assert line["schema"] == worker.ARCHIVE_SCHEMA
        assert hashlib.sha256(worker.canonical(line["dispatch"]).encode()).hexdigest() == line["dispatch_sha256"]
    return lines


def default_query_is_unchanged():
    # The line-2 candidate() reads with the query byte for byte as before the route change (the
    # whole function was pinned until L6 moved its cursor update to the caller).
    text = WORKER.read_text()
    node = next(n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef) and n.name == "candidate")
    queries = [c.value for c in ast.walk(node) if isinstance(c, ast.Constant) and isinstance(c.value, str)
               and "manager_front_answers" in c.value]
    assert [hashlib.sha256(q.encode()).hexdigest() for q in queries] == [CANDIDATE_QUERY_SHA256], queries
    with TemporaryDirectory() as tmp:
        source, store = Path(tmp)/"source.sqlite", Path(tmp)/"integration.sqlite"
        source_db(source)
        # Without privacy approval and without record-only delivery there is no intake at all.
        producer = make_producer({})
        assert run(store, producer, config_for(source), source, 0) == worker.IDLE
        assert producer.prepared == []
        # With approval, no route: only the line-2 escalation is a candidate, as before.
        config = config_for(source, privacyApproved=True)
        for t in range(0, 600, 60):
            run(store, producer, config, source, t)
        assert set(producer.prepared) == {"escalated"}, producer.prepared
        assert producer.selected == {}, "the line-2 route calls prepare_case as before"
        with sqlite3.connect(store) as db:
            tables = {n for n, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            assert worker.report(db, None)["binding_holds"] is None
        assert not {t for t in tables if t.startswith("fx_worker_") and t not in ("fx_worker_retry", "fx_worker_scan")}, tables
    with TemporaryDirectory() as tmp:
        source, store = Path(tmp)/"source.sqlite", Path(tmp)/"integration.sqlite"
        source_db(source)
        # Without the route, record-only delivery opens nothing: the old privacyApproved gate.
        producer = make_producer({})
        config = config_for(source, privacyApproved=False, caseDelivery=worker.RECORD_ONLY)
        assert run(store, producer, config, source, 0) == worker.IDLE and producer.prepared == []
        # With the route, privacyApproved alone opens nothing: the route needs record-only delivery.
        config = config_for(source, privacyApproved=True, route=worker.FRONT_FORWARD)
        assert run(store, producer, config, source, 0) == worker.IDLE and producer.prepared == []
        # A retention setting of the wrong type turns off pruning only (main reads it once).
        try:
            worker.retention(dict(ledgerKeepDays="1", archivePath="/x"))
        except ValueError:
            pass
        else:
            raise AssertionError("a bad retention setting was accepted")


def front_forward_and_not_screened_with_record_only():
    with TemporaryDirectory() as tmp:
        source, store = Path(tmp)/"source.sqlite", Path(tmp)/"integration.sqlite"
        source_db(source)
        producer = make_producer({"rid-plain": "applied", "rid-dropped": "applied", "rid-escalated": "applied"})
        config = route_config(tmp, source, store, privacyApproved=False)
        for t in range(0, 1200, 60):
            run(store, producer, config, source, t)
        # Current forwards (no playbook column needed) and the not-screened drop, each once;
        # never the superseded revision or a cleared case.
        assert sorted(producer.prepared) == ["dropped", "escalated", "plain"], producer.prepared
        assert sorted(producer.submitted) == ["rid-dropped", "rid-escalated", "rid-plain"]
        # The producer is told exactly which receipt was selected: kind, id and revision.
        assert producer.selected == {
            "plain": dict(kind="forward", receipt_id="r-plain", revision="f1"),
            "escalated": dict(kind="forward", receipt_id="r-esc", revision="f1"),
            "dropped": dict(kind="not_screened", receipt_id="r-drop", revision="f1"),
        }, producer.selected
        with sqlite3.connect(store) as db:
            kinds = dict(db.execute("SELECT case_id,kind FROM fx_worker_source"))
            assert kinds == {"plain": "forward", "escalated": "forward", "dropped": "not_screened"}, kinds
            # The worker's table and the producer's are one table, of one text.
            ddl, = db.execute("SELECT sql FROM sqlite_master WHERE name='fx_worker_source'").fetchone()
            assert worker.WORKER_SOURCE_TABLE == WORKER_SOURCE_TABLE
            assert ddl == WORKER_SOURCE_TABLE.replace(" IF NOT EXISTS", ""), ddl
            submitted, = db.execute("SELECT at FROM fx_worker_submits").fetchone()
            assert submitted is not None
            report = worker.report(db, None)
            assert report["ledger_used"] == 3 and report["ledger_cap"] == worker.CAPACITY, report
            assert report["binding_holds"] == 0 and report["step_error"] is None, report
            assert set(report) == {"ledger_used", "ledger_cap", "last_submit_at", "archive_error",
                                   "step_error", "binding_holds"}


def ledger_archive_then_prune():
    """K1/K2: the move under one write transaction, the committed-length mark, sync failures,
    a torn line, a short file, a conflicting archive row, a ledger without a named column."""
    with TemporaryDirectory() as tmp:
        source, store = Path(tmp)/"source.sqlite", Path(tmp)/"integration.sqlite"
        source_db(source)
        archive = Path(tmp)/"ledger-archive.jsonl"
        producer = make_producer({"rid-plain": "applied", "rid-dropped": "applied", "rid-escalated": "applied"})
        config = route_config(tmp, source, store)
        for t in range(0, 1200, 60):
            run(store, producer, config, source, t)
        later = 3 * 86400
        # The manager still holds every receipt: nothing is pruned, whatever its age.
        assert prune(store, config, source, later) == 0 and not archive.exists()
        clear_receipts(source)
        db = sqlite3.connect(store)
        # A stop between the synced copy and the delete: the rows stay, the lines are written.
        db.execute("CREATE TEMP TRIGGER stop BEFORE DELETE ON main.fx_dispatch BEGIN SELECT raise(ABORT,'stop'); END")
        try:
            worker.prune_ledger(db, worker.retention(config), config, source, later)
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("the simulated stop did not happen")
        db.close()
        assert rows(store, "SELECT count(*) FROM fx_dispatch") == [(3,)]
        assert rows(store, "SELECT count(*) FROM fx_dispatch_archive") == [(0,)]
        assert len(archive_lines(archive)) == 3
        assert (archive.stat().st_mode & 0o777) == 0o600

        real_sync = worker.sync

        def failing(kind):
            def sync(fd):
                if (kind == "file") == stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OSError(errno.EIO, "injected")
                real_sync(fd)
            return sync
        try:
            # The file sync fails after a complete append, twice: nothing is forgotten, no line twice.
            for _ in range(2):
                worker.sync = failing("file")
                try:
                    prune(store, config, source, later)
                except OSError:
                    pass
                else:
                    raise AssertionError("a failed sync was not raised")
                assert rows(store, "SELECT count(*) FROM fx_dispatch") == [(3,)]
                assert rows(store, "SELECT count(*) FROM fx_dispatch_archive") == [(0,)]
                assert len(archive_lines(archive)) == 3
            # L1: a torn last line in a file with no mark row is not proven to be this batch's:
            # refused, the file left byte for byte, the rows kept. (Before L1 it was cut back here;
            # cutting a torn line after a mark is checked below, once the mark exists.)
            data = archive.read_bytes()
            first, second, third = data.split(b"\n")[:3]
            torn = first + b"\n" + second + b"\n" + third[:len(third)//2]
            with open(archive, "r+b") as f:
                f.truncate(0)
                f.write(torn)
            worker.sync = real_sync
            assert fault(lambda: prune(store, config, source, later)) == "archive_unmarked"
            assert archive.read_bytes() == torn
            assert rows(store, "SELECT count(*) FROM fx_dispatch") == [(3,)]
            with open(archive, "r+b") as f:
                f.truncate(0)
                f.write(data)
            # The folder sync fails this time: the rows still stay, no line twice.
            worker.sync = failing("folder")
            try:
                prune(store, config, source, later)
            except OSError:
                pass
            else:
                raise AssertionError("a failed folder sync was not raised")
            assert rows(store, "SELECT count(*) FROM fx_dispatch") == [(3,)]
            assert len(archive_lines(archive)) == 3
        finally:
            worker.sync = real_sync
        # Sync restored: every row moves exactly once, the lines verified, the mark at the end.
        assert prune(store, config, source, later) == 3
        lines = archive_lines(archive)
        assert sorted(line["request"] for line in lines) == ["rid-dropped", "rid-escalated", "rid-plain"], lines
        assert all(line["dispatch"]["state"] == "applied" for line in lines)
        assert rows(store, "SELECT length FROM fx_worker_archive_mark") == [(archive.stat().st_size,)]
        for table in ("fx_dispatch", "fx_worker_retry", "fx_worker_terminal", "fx_worker_submitted"):
            assert rows(store, f"SELECT count(*) FROM {table}") == [(0,)], table
        # The binding stays for the producer's archived view.
        assert rows(store, "SELECT count(*) FROM fx_worker_source") == [(3,)]
        kept = rows(store, f"SELECT {ARCHIVE_COLUMNS} FROM fx_dispatch_archive ORDER BY request")
        assert kept == [
            ("rid-dropped", "case-dropped", "rev", "h", '{"e":1}', "applied", None, later, "not_screened", "r-drop", "f1"),
            ("rid-escalated", "case-escalated", "rev", "h", '{"e":1}', "applied", None, later, "forward", "r-esc", "f1"),
            ("rid-plain", "case-plain", "rev", "h", '{"e":1}', "applied", None, later, "forward", "r-plain", "f1"),
        ], kept

        def add_done(request, kind="forward"):
            # A done, bound request the manager no longer holds a receipt for (synthetic).
            with sqlite3.connect(store) as db:
                db.execute("INSERT INTO fx_dispatch VALUES(?,?,'rev','h','{}','applied',NULL)", (request, "case-" + request))
                db.execute("INSERT INTO fx_worker_source VALUES(?,?,?,?,'f1')", (request, request, kind, "r-" + request))
                db.execute("INSERT INTO fx_worker_terminal(request,at) VALUES(?,0)", (request,))

        # A file shorter than its mark: a fault, nothing deleted.
        add_done("extra")
        whole = archive.read_bytes()
        with open(archive, "r+b") as f:
            f.truncate(len(whole) - 10)
        assert fault(lambda: prune(store, config, source, later)) == "archive_mark_fault"
        assert rows(store, "SELECT count(*) FROM fx_dispatch") == [(1,)]
        with open(archive, "r+b") as f:
            f.truncate(0)
            f.write(whole)
        # An archive row already there and different: a fault, nothing deleted, no line written.
        with sqlite3.connect(store) as db:
            db.execute(f"""INSERT INTO fx_dispatch_archive({ARCHIVE_COLUMNS})
                VALUES('extra','case-extra','rev','h','{{}}','denied',NULL,1,'forward','r-extra','f1')""")
        assert fault(lambda: prune(store, config, source, later)) == "archive_conflict"
        assert rows(store, "SELECT count(*) FROM fx_dispatch") == [(1,)] and archive.read_bytes() == whole
        # The same row (archived_at aside) is accepted and kept.
        with sqlite3.connect(store) as db:
            db.execute("UPDATE fx_dispatch_archive SET state='applied' WHERE request='extra'")
        assert prune(store, config, source, later) == 1
        assert rows(store, "SELECT state,archived_at FROM fx_dispatch_archive WHERE request='extra'") == [("applied", 1)]
        assert len(archive_lines(archive)) == 4
        # A torn last line after the mark (a stop inside an append): cut back, never ended with a
        # newline, and the row written whole.
        add_done("torn")
        whole = archive.read_bytes()
        with open(archive, "ab") as f:
            f.write(b'{"archived_at":1,"binding":{"case_id":"case-to')
        assert prune(store, config, source, later) == 1
        lines = archive_lines(archive)
        assert archive.read_bytes().startswith(whole) and len(lines) == 5 and lines[-1]["request"] == "torn"
        assert rows(store, "SELECT length FROM fx_worker_archive_mark") == [(archive.stat().st_size,)]

        # The archive path: never a store, a store's sidecar, a link to one, or a file with two links.
        add_done("paths")
        private = Path(tmp)/"private"
        private.mkdir(mode=0o700)
        other = private/"other.jsonl"
        other.write_bytes(b"")
        other.chmod(0o600)
        os.link(other, private/"alias.jsonl")
        os.link(store, private/"ledger-link")
        os.symlink(store, private/"ledger-symlink")
        for path in (str(store), str(store) + "-wal", str(source), str(source) + "-journal",
                     str(private/"alias.jsonl"), str(private/"ledger-link"), str(private/"ledger-symlink")):
            refused = dict(config, archivePath=path)
            assert fault(lambda: prune(store, refused, source, later)) == "archive_path_refused", path
            assert rows(store, "SELECT count(*) FROM fx_dispatch") == [(1,)], path
        assert store.read_bytes()[:16] == b"SQLite format 3\x00"
    # A ledger without one of the named columns is refused before anything moves.
    with TemporaryDirectory() as tmp:
        source, store = Path(tmp)/"source.sqlite", Path(tmp)/"integration.sqlite"
        source_db(source)
        with sqlite3.connect(store) as db:
            db.execute("CREATE TABLE fx_dispatch(request TEXT PRIMARY KEY, case_id, revision, hash, state, result)")
        config = route_config(tmp, source, store)
        assert fault(lambda: prune(store, config, source, 3 * 86400)) == "archive_columns"


def done_ledger(tmp, source, store, archive):
    """Three done, bound requests archived and pruned (the mark set), the manager holding no
    receipt. Returns (config, later, add_done)."""
    producer = make_producer({"rid-plain": "applied", "rid-dropped": "applied", "rid-escalated": "applied"})
    config = route_config(tmp, source, store)
    for t in range(0, 1200, 60):
        run(store, producer, config, source, t)
    clear_receipts(source)
    later = 3 * 86400
    assert prune(store, config, source, later) == 3 and len(archive_lines(archive)) == 3

    def add_done(request, kind="forward"):
        with sqlite3.connect(store) as db:
            db.execute("INSERT INTO fx_dispatch VALUES(?,?,'rev','h','{}','applied',NULL)", (request, "case-" + request))
            db.execute("INSERT INTO fx_worker_source VALUES(?,?,?,?,'f1')", (request, request, kind, "r-" + request))
            db.execute("INSERT INTO fx_worker_terminal(request,at) VALUES(?,0)", (request,))
    return config, later, add_done


def unmarked_archive_is_never_cut():
    """L1: an archive with no mark row (written before marks, or adopted by mistake) holding a
    request already archived and gone from the live ledger. The prune fails with
    archive_unmarked and changes nothing; after the operator moves the file aside, the next
    prune starts a new file. The original bytes survive both."""
    with TemporaryDirectory() as tmp:
        source, store = Path(tmp)/"source.sqlite", Path(tmp)/"integration.sqlite"
        source_db(source)
        archive = Path(tmp)/"ledger-archive.jsonl"
        config, later, add_done = done_ledger(tmp, source, store, archive)
        with sqlite3.connect(store) as db:
            db.execute("DELETE FROM fx_worker_archive_mark")
        assert rows(store, "SELECT count(*) FROM fx_dispatch WHERE request='rid-plain'") == [(0,)]
        original = archive.read_bytes()
        add_done("next")
        # The prune that fails: a fixed fault, no byte changed, the ledger row kept, no mark.
        assert fault(lambda: prune(store, config, source, later)) == "archive_unmarked"
        assert archive.read_bytes() == original
        assert rows(store, "SELECT count(*) FROM fx_dispatch WHERE request='next'") == [(1,)]
        assert rows(store, "SELECT count(*) FROM fx_dispatch_archive WHERE request='next'") == [(0,)]
        assert rows(store, "SELECT count(*) FROM fx_worker_archive_mark") == [(0,)]
        # The same with a torn line after the foreign content: never cut.
        with open(archive, "ab") as f:
            f.write(b'{"archived_at":1')
        assert fault(lambda: prune(store, config, source, later)) == "archive_unmarked"
        assert archive.read_bytes() == original + b'{"archived_at":1'
        with open(archive, "r+b") as f:
            f.truncate(len(original))
        assert archive.read_bytes() == original
        # The operator moves the file aside; the prune that succeeds starts a new file.
        aside = Path(tmp)/"ledger-archive.jsonl.before-mark"
        os.rename(archive, aside)
        assert prune(store, config, source, later) == 1
        assert aside.read_bytes() == original
        lines = archive_lines(archive)
        assert [line["request"] for line in lines] == ["next"]
        assert rows(store, "SELECT length FROM fx_worker_archive_mark") == [(archive.stat().st_size,)]
        assert rows(store, "SELECT count(*) FROM fx_dispatch") == [(0,)]


def a_changed_envelope_faults():
    """L2: a line written by a pass that stopped before its commit, then one envelope field
    differs while the dispatch row (the payload) is unchanged: a fault, the file and the
    ledger row kept. An extra field in a line is a fault too."""
    with TemporaryDirectory() as tmp:
        source, store = Path(tmp)/"source.sqlite", Path(tmp)/"integration.sqlite"
        source_db(source)
        archive = Path(tmp)/"ledger-archive.jsonl"
        config, later, add_done = done_ledger(tmp, source, store, archive)
        add_done("next")
        db = sqlite3.connect(store)
        db.execute("CREATE TEMP TRIGGER stop BEFORE DELETE ON main.fx_dispatch BEGIN SELECT raise(ABORT,'stop'); END")
        try:
            worker.prune_ledger(db, worker.retention(config), config, source, later)
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("the simulated stop did not happen")
        db.close()
        written = archive.read_bytes()
        assert [line["request"] for line in archive_lines(archive)][-1] == "next"
        for change, undo in (("UPDATE fx_worker_terminal SET at=at+1 WHERE request='next'",
                              "UPDATE fx_worker_terminal SET at=at-1 WHERE request='next'"),
                             ("INSERT INTO fx_worker_retry VALUES('next',5,1,1)",
                              "DELETE FROM fx_worker_retry WHERE request='next'")):
            with sqlite3.connect(store) as db:
                db.execute(change)
            assert fault(lambda: prune(store, config, source, later)) == "archive_unexpected", change
            assert archive.read_bytes() == written
            assert rows(store, "SELECT count(*) FROM fx_dispatch WHERE request='next'") == [(1,)]
            with sqlite3.connect(store) as db:
                db.execute(undo)
        # A line with one field more than an archive line has: a fault.
        last = written.rstrip(b"\n").rsplit(b"\n", 1)[1]
        value = json.loads(last)
        value["extra"] = 1
        changed = written[:len(written) - len(last) - 1] + worker.canonical(value).encode() + b"\n"
        archive.write_bytes(changed)
        assert fault(lambda: prune(store, config, source, later)) == "archive_unexpected"
        assert archive.read_bytes() == changed
        archive.write_bytes(written)
        # Unchanged again: the line is proven and the row moves, the file not written twice.
        assert prune(store, config, source, later) == 1
        assert archive.read_bytes() == written


def no_cursor_moves_on_an_error():
    """L6: a preparation that raises moves no scan cursor. The route records the receipt's
    backoff and retries it after it; line 2 retries the same row at its next intake. The step
    reports step_error."""
    def cursors(store):
        return rows(store, "SELECT (SELECT cursor FROM fx_worker_scan),(SELECT unscreened FROM fx_worker_route_scan)")[0]
    with TemporaryDirectory() as tmp:
        source, store = Path(tmp)/"source.sqlite", Path(tmp)/"integration.sqlite"
        source_db(source)
        config = route_config(tmp, source, store)
        fail = {"plain", "escalated", "dropped"}
        producer = make_producer({}, fail=fail)
        for t in range(0, 3):
            notes = {}
            assert run(store, producer, config, source, t, notes=notes) == worker.HELD
            assert notes == {"step_error": "intake_other"}, notes
            assert cursors(store) == (0, 0), (t, cursors(store))
            with closing_db(store) as db:
                assert worker.report(db, None, notes["step_error"])["step_error"] == "intake_other"
        assert producer.attempts == {"plain": 1, "escalated": 1, "dropped": 1}, producer.attempts
        assert rows(store, "SELECT receipt_id,retry_at,attempts,code FROM fx_worker_selection_hold ORDER BY receipt_id") == [
            ("r-drop", 62, 1, "intake_other"), ("r-esc", 61, 1, "intake_other"), ("r-plain", 60, 1, "intake_other")]
        # Not before the backoff; after it, the same receipt again.
        for t in range(3, 60):
            run(store, producer, config, source, t)
        assert producer.attempts == {"plain": 1, "escalated": 1, "dropped": 1}, producer.attempts
        fail.clear()
        run(store, producer, config, source, 60)
        assert producer.attempts["plain"] == 2 and producer.prepared == ["plain"], producer.attempts
        assert cursors(store) != (0, 0)
    with TemporaryDirectory() as tmp:
        source, store = Path(tmp)/"source.sqlite", Path(tmp)/"integration.sqlite"
        source_db(source)
        config = config_for(source, privacyApproved=True)
        fail = {"escalated"}
        producer = make_producer({}, fail=fail)
        for t in (0, 60):
            notes = {}
            assert run(store, producer, config, source, t, notes=notes) == worker.HELD
            assert notes == {"step_error": "intake_other"} and rows(store, "SELECT cursor FROM fx_worker_scan") == [(0,)]
        assert producer.attempts == {"escalated": 2}
        fail.clear()
        run(store, producer, config, source, 120)
        assert producer.prepared == ["escalated"] and rows(store, "SELECT cursor FROM fx_worker_scan") == [(4,)]


def binding_from_the_producer():
    """K3: the worker calls prepare_case only with the selection keyword, then checks the
    producer's binding; a missing or different binding holds the request, never pruned."""
    with TemporaryDirectory() as tmp:
        source, store = Path(tmp)/"source.sqlite", Path(tmp)/"integration.sqlite"
        source_db(source)
        config = route_config(tmp, source, store)
        old = make_producer({}, selection=False)
        notes = {}
        assert run(store, old, config, source, 0, notes=notes) == worker.HELD
        assert notes == {"step_error": "producer_without_selection"} and old.attempts == {}
        assert rows(store, "SELECT cursor FROM fx_worker_scan") == [(0,)]
    for bind, code in ((lambda s: dict(s, receipt_id="r-other"), "binding_mismatch"), (lambda s: None, "binding_missing")):
        with TemporaryDirectory() as tmp:
            source, store = Path(tmp)/"source.sqlite", Path(tmp)/"integration.sqlite"
            source_db(source)
            config = route_config(tmp, source, store)
            producer = make_producer({}, bind=bind)
            notes = {}
            assert run(store, producer, config, source, 0, notes=notes) == worker.HELD
            assert notes == {"step_error": code}, notes
            assert rows(store, "SELECT request,code FROM fx_worker_hold") == [("rid-plain", code)]
            with closing_db(store) as db:
                assert worker.report(db, None, code)["binding_holds"] == 1
            # Never looked up or submitted, and once done (say by a callback) never pruned.
            for t in range(60, 600, 60):
                run(store, producer, config, source, t, intake=False)
            assert "rid-plain" not in producer.lookups and producer.submitted == []
            with sqlite3.connect(store) as db:
                db.execute("UPDATE fx_dispatch SET state='applied' WHERE request='rid-plain'")
            run(store, producer, config, source, 600, intake=False)
            assert rows(store, "SELECT count(*) FROM fx_worker_terminal WHERE request='rid-plain'") == [(1,)]
            clear_receipts(source)
            assert prune(store, config, source, 3 * 86400) == 0
            assert rows(store, "SELECT state FROM fx_dispatch WHERE request='rid-plain'") == [("applied",)]


def restart_recovery():
    """K5: a stop right after preparation, and one right after the producer recorded a done
    state; a restart on the same ledger finds the binding and the done mark, and submits
    nothing twice."""
    with TemporaryDirectory() as tmp:
        source, store = Path(tmp)/"source.sqlite", Path(tmp)/"integration.sqlite"
        source_db(source)
        config = route_config(tmp, source, store)
        stops = {("prepared", "rid-plain"), ("reconciled", "rid-escalated")}

        def hook(stage, rid):
            if (stage, rid) in stops:
                stops.discard((stage, rid))
                raise SystemExit(1)
        producer = make_producer({"rid-plain": "applied", "rid-escalated": "applied", "rid-dropped": "applied"},
                                 hook=hook)
        crashes = []
        for t in range(0, 1800, 60):
            try:
                run(store, producer, config, source, t)
            except SystemExit:
                crashes.append(t)
        assert len(crashes) == 2 and not stops, crashes
        # The binding of the request stopped after preparation is there; it is never submitted
        # after the restart (lookup only), and nothing is submitted twice.
        assert rows(store, "SELECT kind,receipt_id,revision FROM fx_worker_source WHERE request='rid-plain'") == \
            [("forward", "r-plain", "f1")]
        assert "rid-plain" not in producer.submitted
        assert sorted(producer.submitted) == ["rid-dropped", "rid-escalated"], producer.submitted
        assert producer.prepared.count("plain") == 1 and producer.prepared.count("escalated") == 1
        # The done state the worker did not record is found by the next run.
        assert rows(store, "SELECT at FROM fx_worker_terminal WHERE request='rid-escalated'") == [(crashes[1] + 60,)]
        assert producer.lookups["rid-escalated"] == 1
        clear_receipts(source)
        at = crashes[1] + 60
        assert prune(store, config, source, at + 86400) == 0
        assert rows(store, "SELECT count(*) FROM fx_dispatch WHERE request='rid-escalated'") == [(1,)]
        prune(store, config, source, at + 86400 + 1)
        assert rows(store, "SELECT count(*) FROM fx_dispatch WHERE request='rid-escalated'") == [(0,)]
        # The ambiguous request stays.
        assert rows(store, "SELECT state FROM fx_dispatch WHERE request='rid-plain'") == [("ambiguous",)]


def one_rule_for_done():
    """K4: ambiguous and peer_retryable are looked up again (bounded backoff) and never
    pruned; peer_denied is done and pruned."""
    with TemporaryDirectory() as tmp:
        source, store = Path(tmp)/"source.sqlite", Path(tmp)/"integration.sqlite"
        source_db(source)
        config = route_config(tmp, source, store)
        producer = make_producer({"rid-plain": "ambiguous", "rid-escalated": "peer_retryable",
                                  "rid-dropped": "peer_denied"})
        end = 2 * 86400
        for t in range(0, end, 300):
            run(store, producer, config, source, t)
        assert producer.lookups["rid-dropped"] == 1, producer.lookups
        assert producer.lookups["rid-plain"] >= 10 and producer.lookups["rid-escalated"] >= 10, producer.lookups
        retry = dict((r, (due, attempts, done)) for r, due, attempts, done in rows(store, "SELECT * FROM fx_worker_retry"))
        for request in ("rid-plain", "rid-escalated"):
            due, attempts, done_ = retry[request]
            assert done_ == 0 and attempts <= 7 and due <= end + 3600, retry
        assert retry["rid-dropped"][2] == 1
        # A done flag an earlier worker set on an ambiguous request is taken back.
        with sqlite3.connect(store) as db:
            db.execute("UPDATE fx_worker_retry SET done=1 WHERE request='rid-plain'")
        run(store, producer, config, source, end, intake=False)
        assert rows(store, "SELECT done FROM fx_worker_retry WHERE request='rid-plain'") == [(0,)]
        clear_receipts(source)
        assert prune(store, config, source, end + 3 * 86400) == 1
        assert rows(store, "SELECT request FROM fx_dispatch ORDER BY request") == [("rid-escalated",), ("rid-plain",)]
        assert rows(store, "SELECT request,state FROM fx_dispatch_archive") == [("rid-dropped", "peer_denied")]


def one_rule_for_current():
    """K11/L8: discovery is at least as wide as the producer's rule (manager_source.superseded):
    a forward is found unless the case was offered again or answered on another revision (or
    with a receipt) after it; a drop unless answered on another revision (or with a receipt)
    after it. An empty-fingerprint row supersedes nothing. A held selection waits."""
    with TemporaryDirectory() as tmp:
        source, store = Path(tmp)/"source.sqlite", Path(tmp)/"integration.sqlite"
        source_db(source)
        with sqlite3.connect(source) as src:
            src.executemany("INSERT INTO manager_front_answers VALUES(?,?,?,?,?,NULL,NULL)", [
                ("later-drop", "f1", 6, "passed_on", '{"id":"r-later"}'),   # current: the row below is
                ("later-drop", "", 7, "not_asked", None),                   # no revision (L8)
                ("waiting", "f1", 8, "passed_on", '{"id":"r-wait"}'),       # offered again: waiting
                ("stale-drop", "f2", 11, "would_clear", None),              # answered after the drop
            ])
            src.execute("CREATE TABLE manager_front_waiting(case_id TEXT PRIMARY KEY, offered REAL)")
            src.execute("INSERT INTO manager_front_waiting VALUES('waiting', 9)")
            src.execute("""INSERT INTO manager_front_unscreened(case_id,fingerprint,decided_at,drop_reason,case_receipt)
                VALUES('stale-drop','f1',10,'budget','{"id":"r-stale"}')""")
        config = route_config(tmp, source, store)
        hold = {"plain"}
        producer = make_producer({"rid-plain": "applied", "rid-escalated": "applied", "rid-dropped": "applied"},
                                 hold=hold)
        notes = {}
        assert run(store, producer, config, source, 0, notes=notes) == worker.HELD
        assert notes == {"step_error": "producer_hold"} and producer.attempts == {"plain": 1}
        assert rows(store, "SELECT receipt_id,kind,retry_at,attempts,code FROM fx_worker_selection_hold") == \
            [("r-plain", "forward", 60, 1, "producer_hold")]
        for t in range(1, 60):
            run(store, producer, config, source, t)
        assert producer.attempts == {"plain": 1, "escalated": 1, "later-drop": 1, "dropped": 1}, producer.attempts
        run(store, producer, config, source, 61)
        assert producer.attempts["plain"] == 2
        assert rows(store, "SELECT retry_at,attempts FROM fx_worker_selection_hold") == [(181, 2)]
        hold.clear()
        for t in range(62, 181):
            run(store, producer, config, source, t)
        assert producer.attempts["plain"] == 2
        for t in range(181, 240):
            run(store, producer, config, source, t)
        assert producer.attempts["plain"] == 3
        assert rows(store, "SELECT count(*) FROM fx_worker_selection_hold") == [(0,)]
        assert sorted(producer.prepared) == ["dropped", "escalated", "later-drop", "plain"], producer.prepared


def discovery_is_at_least_as_wide_as_the_producer():
    """L8: three rows the producer's rule (manager_source.superseded) may accept or must decide,
    each discovered and offered to it: a forward with a newer answer row whose fingerprint is
    empty, a drop with a later answer row on its own revision (no receipt), and a forward with
    a newer competing drop receipt (the producer then holds it as superseded)."""
    with TemporaryDirectory() as tmp:
        source, store = Path(tmp)/"source.sqlite", Path(tmp)/"integration.sqlite"
        l8_source(source)
        config = route_config(tmp, source, store)
        producer = make_producer({})
        for t in range(0, 10):
            run(store, producer, config, source, t)
        assert sorted(producer.selections, key=repr) == sorted([
            ("empty-fp", dict(kind="forward", receipt_id="r-empty", revision="f1")),
            ("same-rev", dict(kind="not_screened", receipt_id="r-same", revision="f1")),
            ("competing", dict(kind="forward", receipt_id="r-competing", revision="f1")),
            ("competing", dict(kind="not_screened", receipt_id="r-competing-drop", revision="f2")),
        ], key=repr), producer.selections


def l8_source(path):
    """The source rows of the L8 check (also read by the evidence script that records the
    producer's decision on each)."""
    with sqlite3.connect(path) as src:
        src.execute("""CREATE TABLE manager_front_answers(case_id, fingerprint, decided_at, outcome, case_receipt,
            playbook_state, playbook_receipt)""")
        src.executemany("INSERT INTO manager_front_answers VALUES(?,?,?,?,?,NULL,NULL)", [
            ("empty-fp", "f1", 1, "passed_on", '{"id":"r-empty"}'),
            ("empty-fp", "", 2, "not_asked", None),
            ("same-rev", "f1", 4, "would_clear", None),
            ("competing", "f1", 5, "passed_on", '{"id":"r-competing"}'),
        ])
        src.execute("CREATE TABLE manager_front_waiting(case_id TEXT PRIMARY KEY, offered REAL)")
        src.execute("""CREATE TABLE manager_front_unscreened(seq INTEGER PRIMARY KEY AUTOINCREMENT, case_id, fingerprint,
            decided_at, drop_reason, case_receipt)""")
        src.executemany("""INSERT INTO manager_front_unscreened(case_id,fingerprint,decided_at,drop_reason,case_receipt)
            VALUES(?,?,?,'budget',?)""", [("same-rev", "f1", 3, '{"id":"r-same"}'),
                                         ("competing", "f2", 6, '{"id":"r-competing-drop"}')])


if __name__ == "__main__":
    os.umask(0o077)
    default_query_is_unchanged()
    front_forward_and_not_screened_with_record_only()
    ledger_archive_then_prune()
    unmarked_archive_is_never_cut()
    a_changed_envelope_faults()
    no_cursor_moves_on_an_error()
    binding_from_the_producer()
    restart_recovery()
    one_rule_for_done()
    one_rule_for_current()
    discovery_is_at_least_as_wide_as_the_producer()
    print("default query unchanged; front-forward and not-screened with record-only; ledger archive then prune; "
          "unmarked archive never cut; changed envelope faults; no cursor moves on an error; binding from the producer; restart recovery; one rule for done; one rule for current; discovery at least as wide as the producer passed")
