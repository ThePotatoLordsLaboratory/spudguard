"""One manager upkeep operation. Embedded in spudd and run by isolated Python."""
import errno
import fcntl
import hashlib
import inspect
import json
import os
from pathlib import Path
import sqlite3
import stat as stat_mode
import sys
import time
import threading
from contextlib import closing

CAPACITY = 512
IDLE, HELD, LOOKED_UP, FULL = 0, 10, 11, 12
# The one rule for "done". A request in one of these states is no longer looked up, and only
# such a request can be pruned. Every other state is looked up again with the bounded backoff:
# 'ambiguous' (the producer's own lookup-only recovery), 'peer_accepted', 'peer_retryable',
# 'peer_uncertain', 'prepared', 'submitting', 'granted', 'deferred', 'source_hold' and any
# state this list does not name.
DONE = frozenset({"applied", "stale_result", "superseded", "conflict", "denied", "unverifiable",
                  "peer_denied", "peer_conflict", "peer_unverifiable", "revision_collision",
                  "peer_ungranted_completion"})
DONE_SQL = ",".join(f"'{state}'" for state in sorted(DONE))
# An earlier worker stopped looking these up. They are not done, so their lookups start again.
REOPENED_SQL = "'ambiguous','peer_accepted','peer_retryable','peer_uncertain'"
# Producer settings this worker reads (each absent: exactly the behaviour before it).
FRONT_FORWARD = "front-forward-v1"   # route: line 1's forwards and not-screened drops
RECORD_ONLY = "record-only-v1"       # caseDelivery: the route's intake gate (not privacyApproved)
SCAN_BATCH = 32
PRUNE_BATCH = 16
PRUNE_SCAN = 64
# A held selection not tried again for this long is for a receipt the manager no longer offers.
SELECTION_FORGET = 7 * 86400
ARCHIVE_SCHEMA = "spudguard.fx-ledger-archive.v1"
# The ledger columns the archive copies, by name.
DISPATCH_COLUMNS = ("request", "case_id", "revision", "hash", "event", "state", "result")
BINDING_HOLDS = ("binding_missing", "binding_mismatch")


def done(state):
    return state in DONE


def error_class(error):
    """A fixed word for an exception's class. Never its text."""
    for kind, name in ((sqlite3.Error, "sqlite"), (OSError, "os"), (ValueError, "value"),
                       (LookupError, "key"), (TypeError, "type")):
        if isinstance(error, kind):
            return name
    return "other"


def install(db, producer):
    # SQLite also bounds writes made by this process (including verified reply JSON).
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 65536)
    producer.install(db)
    # Refuse admission at capacity. Never evict a grant or an ambiguous request.
    db.execute(f"""CREATE TRIGGER IF NOT EXISTS fx_worker_capacity BEFORE INSERT ON fx_dispatch
        WHEN NOT EXISTS(SELECT 1 FROM fx_dispatch WHERE request=NEW.request)
        AND (SELECT count(*) FROM fx_dispatch)>={CAPACITY}
        BEGIN SELECT raise(ABORT,'case ledger full'); END""")
    # Callback and manual reconciliation connections share the durable limit.
    db.execute("""CREATE TRIGGER IF NOT EXISTS fx_worker_result_bound BEFORE UPDATE OF result ON fx_dispatch
        WHEN length(CAST(NEW.result AS BLOB))>65536
        BEGIN SELECT raise(ABORT,'case result too large'); END""")
    db.execute("""CREATE TABLE IF NOT EXISTS fx_worker_retry(
        request TEXT PRIMARY KEY, due INTEGER NOT NULL, attempts INTEGER NOT NULL, done INTEGER NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS fx_worker_scan(
        singleton INTEGER PRIMARY KEY CHECK(singleton=1), cursor INTEGER NOT NULL, fresh_turn INTEGER NOT NULL)""")
    db.execute("INSERT OR IGNORE INTO fx_worker_scan VALUES(1,0,0)")
    # AFTER INSERT fires only on a new durable ID, including with INSERT OR IGNORE.
    db.execute("CREATE TEMP TABLE IF NOT EXISTS new_request(request TEXT PRIMARY KEY)")
    db.execute("""CREATE TEMP TRIGGER IF NOT EXISTS fx_inserted AFTER INSERT ON main.fx_dispatch
        BEGIN INSERT INTO new_request VALUES(NEW.request); END""")


def routed(config):
    return config.get("route") == FRONT_FORWARD


def retention(config):
    """(keep days, archive path) when both are set, None when neither is. Anything else raises
    ValueError; main() reads this once and then turns off pruning only."""
    days, path = config.get("ledgerKeepDays"), config.get("archivePath")
    if days is None and path is None:
        return None
    if type(days) is not int or not 1 <= days <= 3650 or not isinstance(path, str) or not os.path.isabs(path):
        raise ValueError("ledger retention settings")
    return days, path


def tracking(config):
    # Either retention key set, valid or not: a bad setting stops pruning, not the bookkeeping.
    return routed(config) or config.get("ledgerKeepDays") is not None or config.get("archivePath") is not None


# The binding of a request to the receipt it was prepared from. The producer writes it, in the
# transaction that inserts the fx_dispatch row (its WORKER_SOURCE_TABLE: the same text). This
# worker creates the table before any preparation, reads the binding back and never writes it.
WORKER_SOURCE_TABLE = """CREATE TABLE IF NOT EXISTS fx_worker_source(request TEXT NOT NULL, case_id TEXT NOT NULL,
        kind TEXT NOT NULL, receipt_id TEXT, revision TEXT, PRIMARY KEY(request, case_id))"""


def install_tracking(db):
    # Only with the route or ledger retention set. Which receipt each request came from (so a
    # request is pruned only once the manager no longer holds it), when it became done, where the
    # scans stand, which requests and receipts are held, and when a submission was last seen.
    db.execute(WORKER_SOURCE_TABLE)
    db.execute("CREATE INDEX IF NOT EXISTS fx_worker_source_receipt ON fx_worker_source(receipt_id)")
    db.execute("""CREATE TABLE IF NOT EXISTS fx_worker_terminal(seq INTEGER PRIMARY KEY AUTOINCREMENT,
        request TEXT NOT NULL UNIQUE, at INTEGER NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS fx_worker_route_scan(
        singleton INTEGER PRIMARY KEY CHECK(singleton=1), unscreened INTEGER NOT NULL)""")
    db.execute("INSERT OR IGNORE INTO fx_worker_route_scan VALUES(1,0)")
    db.execute("""CREATE TABLE IF NOT EXISTS fx_worker_submits(
        singleton INTEGER PRIMARY KEY CHECK(singleton=1), at INTEGER NOT NULL)""")
    # One row a request seen leaving preparation (last_submit_at moves once a request).
    db.execute("""CREATE TABLE IF NOT EXISTS fx_worker_submitted(request TEXT PRIMARY KEY, at INTEGER NOT NULL)""")
    # A request whose binding was missing or different: never looked up or pruned by this worker.
    db.execute("""CREATE TABLE IF NOT EXISTS fx_worker_hold(request TEXT PRIMARY KEY, code TEXT NOT NULL,
        at INTEGER NOT NULL)""")
    # A receipt whose preparation held or failed: not selected again before retry_at.
    db.execute("""CREATE TABLE IF NOT EXISTS fx_worker_selection_hold(receipt_id TEXT PRIMARY KEY,
        kind TEXT NOT NULL, retry_at INTEGER NOT NULL, attempts INTEGER NOT NULL, code TEXT NOT NULL)""")
    # Where the prune scan stands (fx_worker_terminal.seq), so a blocked row never stops younger ones.
    db.execute("""CREATE TABLE IF NOT EXISTS fx_worker_prune(
        singleton INTEGER PRIMARY KEY CHECK(singleton=1), cursor INTEGER NOT NULL)""")
    db.execute("INSERT OR IGNORE INTO fx_worker_prune VALUES(1,0)")


def recover(db, now, track):
    """Durable state first: restart the lookups an earlier worker stopped too soon, and (with
    tracking) add the missing done marks of requests the producer finished while no worker
    recorded it."""
    db.execute(f"""UPDATE fx_worker_retry SET done=0 WHERE done=1
        AND request IN (SELECT request FROM fx_dispatch WHERE state IN ({REOPENED_SQL}))""")
    if track:
        db.execute(f"""INSERT OR IGNORE INTO fx_worker_terminal(request,at)
            SELECT request,? FROM fx_dispatch WHERE state IN ({DONE_SQL}) ORDER BY rowid""", (now,))


def source_path(config, source):
    path = Path(config["sourceDb"]).resolve(strict=True)
    stat = path.stat()
    if not path.samefile(source) or [stat.st_dev, stat.st_ino] != config["sourceIdentity"]:
        raise ValueError("source binding")
    return path


def open_source(path):
    return closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True, timeout=.25))


def candidate(db, config, source):
    """Line 2's next row after the scan cursor: (rowid, case id), or None at the end. The query
    is the one before the route change. The cursor is not moved here: the caller moves it once
    preparation succeeded (or to 0 at the end)."""
    path = source_path(config, source)
    cursor, = db.execute("SELECT cursor FROM fx_worker_scan").fetchone()
    with open_source(path) as src:
        # Only a discovery hint. The producer itself verifies the current pair and
        # qualification before preparation and checks it again before a grant.
        row = src.execute("""SELECT rowid,case_id FROM manager_front_answers
            WHERE case_receipt IS NOT NULL AND rowid>? AND outcome='passed_on'
            AND playbook_state='answered' AND json_extract(playbook_receipt,'$.outcome')='escalate'
            ORDER BY rowid LIMIT 1""", (cursor,)).fetchone()
    return row


def has_table(conn, name):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def candidate_route(db, config, source, now):
    """route = front-forward-v1: the next current line-1 forward, then the next current
    not-screened drop, whose receipt is neither bound to a request nor held. No line-2 playbook
    column is read. Only a discovery hint: the producer checks the selection itself.

    Discovery is at least as wide as the producer's own rule (manager_source.superseded), which
    decides: a row it holds stale is only a wasted attempt, a row never found is never offered.
    A forward (passed_on, case_receipt set) is found unless, after its decided_at, the case was
    offered again (manager_front_waiting.offered) or an answer row with a non-empty fingerprint
    was decided on another revision or with a receipt. A drop is found unless, after its
    decided_at, such an answer row was decided on another revision than the drop's or with a
    receipt. Rows with an empty fingerprint (a drop's own not-asked row) and later answers on the
    same revision without a receipt supersede nothing. Not-screened rows are not checked for a
    forward, nor offers for a drop: wider than the producer, which then holds.

    Returns (found, forward cursor, not-screened cursor). found is (case id, kind, receipt id,
    revision) or None; kind is "forward" or "not_screened", and the revision is the row's
    fingerprint. The cursors are not saved here: the caller saves them with the record of its
    attempt. Each cursor wraps when its table is done."""
    path = source_path(config, source)
    forward, = db.execute("SELECT cursor FROM fx_worker_scan").fetchone()
    unscreened, = db.execute("SELECT unscreened FROM fx_worker_route_scan").fetchone()

    def skip(receipt):
        # A row without a receipt id cannot be bound; a bound receipt was handed on already.
        return receipt is None or db.execute(
            """SELECT 1 FROM fx_worker_source WHERE receipt_id=?
               UNION ALL SELECT 1 FROM fx_worker_selection_hold WHERE receipt_id=? AND retry_at>?""",
            (receipt, receipt, now)).fetchone() is not None

    found = None
    with open_source(path) as src:
        waiting = ""
        if has_table(src, "manager_front_waiting"):
            waiting = """AND NOT EXISTS(SELECT 1 FROM manager_front_waiting w WHERE w.case_id=a.case_id
                AND w.offered>a.decided_at)"""
        rows = src.execute(f"""SELECT a.rowid,a.case_id,json_extract(a.case_receipt,'$.id'),a.fingerprint
            FROM manager_front_answers a WHERE a.case_receipt IS NOT NULL AND a.rowid>? AND a.outcome='passed_on'
            AND NOT EXISTS(SELECT 1 FROM manager_front_answers n WHERE n.case_id=a.case_id
                AND n.decided_at>a.decided_at AND n.fingerprint<>''
                AND (n.fingerprint<>a.fingerprint OR n.case_receipt IS NOT NULL))
            {waiting} ORDER BY a.rowid LIMIT ?""", (forward, SCAN_BATCH)).fetchall()
        for rowid, case, receipt, revision in rows:
            forward = rowid
            if not skip(receipt):
                found = (case, "forward", receipt, revision)
                break
        else:
            if len(rows) < SCAN_BATCH:
                forward = 0
        if found is None:
            rows = []
            if has_table(src, "manager_front_unscreened"):
                rows = src.execute("""SELECT u.seq,u.case_id,json_extract(u.case_receipt,'$.id'),u.fingerprint
                    FROM manager_front_unscreened u WHERE u.seq>?
                    AND NOT EXISTS(SELECT 1 FROM manager_front_answers a WHERE a.case_id=u.case_id
                        AND a.decided_at>u.decided_at AND a.fingerprint<>''
                        AND (a.fingerprint<>u.fingerprint OR a.case_receipt IS NOT NULL))
                    ORDER BY u.seq LIMIT ?""", (unscreened, SCAN_BATCH)).fetchall()
            for seq, case, receipt, revision in rows:
                unscreened = seq
                if not skip(receipt):
                    found = (case, "not_screened", receipt, revision)
                    break
            else:
                if len(rows) < SCAN_BATCH:
                    unscreened = 0
    return found, forward, unscreened


def intake_allowed(config):
    # With the route, intake is record-only delivery, which asks no outside model: it is gated
    # by caseDelivery alone (privacyApproved gates only the producer's provider mode). Without
    # the route, the old gate exactly: privacyApproved.
    if routed(config):
        return config.get("caseDelivery") == RECORD_ONLY
    return config.get("privacyApproved") is True


def accepts_selected(prepare):
    """True when prepare_case has an explicit parameter named selected (B2's signature)."""
    try:
        parameter = inspect.signature(prepare).parameters.get("selected")
    except (TypeError, ValueError):
        return False
    return parameter is not None and parameter.kind in (parameter.POSITIONAL_OR_KEYWORD, parameter.KEYWORD_ONLY)


def preparation_error(producer, error):
    if isinstance(error, producer.native.Hold):
        return "producer_hold"
    if isinstance(error, ValueError):
        return "producer_refused"
    return "intake_" + error_class(error)


def binding_check(db, rid, found):
    """None when the producer bound exactly this selection to the request, else a hold code."""
    case, kind, receipt, revision = found
    rows = db.execute("SELECT case_id,kind,receipt_id,revision FROM fx_worker_source WHERE request=?",
                      (rid,)).fetchall()
    if not rows:
        return "binding_missing"
    if rows != [(case, kind, receipt, revision)]:
        return "binding_mismatch"
    return None


def intake_playbook(db, producer, config, source):
    """Line 2 (no route): exactly the call before. It gets no binding, so it is never pruned.
    The scan cursor moves past a row only once its preparation succeeded: a row whose
    preparation raised is tried again at the next intake (line 2 records no hold of its own).
    At the end of the table the cursor wraps to 0, as before. Returns (request or None, error
    code or None)."""
    try:
        found = candidate(db, config, source)
    except Exception as error:
        return None, "intake_" + error_class(error)
    if found is None:
        with db:
            db.execute("UPDATE fx_worker_scan SET cursor=0")
        return None, None
    rowid, case = found
    try:
        rid = producer.prepare_case(db, case, config)
    except Exception as error:
        return None, preparation_error(producer, error)
    with db:
        db.execute("UPDATE fx_worker_scan SET cursor=?", (rowid,))
    return rid, None


def intake_route(db, producer, config, source, now):
    """The route: prepare exactly the selected receipt, then check the producer's binding.
    The attempt is recorded, and the scan cursors move in that same transaction, except after a
    preparation that raised: then only the receipt's own backoff (fx_worker_selection_hold) is
    recorded and both cursors stay where they were. Returns (request or None, error code or
    None)."""
    # Until a producer with the selection keyword is installed, never call one without it.
    if not accepts_selected(producer.prepare_case):
        return None, "producer_without_selection"
    try:
        found, forward, unscreened = candidate_route(db, config, source, now)
    except Exception as error:
        return None, "intake_" + error_class(error)
    rid = code = None
    raised = False
    if found is not None:
        case, kind, receipt, revision = found
        try:
            rid = producer.prepare_case(db, case, config,
                                        selected=dict(kind=kind, receipt_id=receipt, revision=revision))
        except Exception as error:
            code = preparation_error(producer, error)
            raised = True
        else:
            code = binding_check(db, rid, found)
    with db:
        if found is not None:
            if code is None:
                db.execute("DELETE FROM fx_worker_selection_hold WHERE receipt_id=?", (receipt,))
            else:
                db.execute("""INSERT INTO fx_worker_selection_hold VALUES(?,?,?,1,?)
                    ON CONFLICT(receipt_id) DO UPDATE SET kind=excluded.kind, code=excluded.code,
                    retry_at=?+min(3600,60 << min(attempts,6)), attempts=min(attempts+1,7)""",
                           (receipt, kind, now+60, code, now))
            if code in BINDING_HOLDS:
                db.execute("INSERT OR IGNORE INTO fx_worker_hold VALUES(?,?,?)", (rid, code, now))
        db.execute("DELETE FROM fx_worker_selection_hold WHERE retry_at<?", (now - SELECTION_FORGET,))
        if not raised:
            db.execute("UPDATE fx_worker_scan SET cursor=?", (forward,))
            db.execute("UPDATE fx_worker_route_scan SET unscreened=?", (unscreened,))
    return (None, code) if code else (rid, None)


def observe_submission(db, rid, now):
    """last_submit_at: the time a request was first seen to leave preparation (its state after
    the producer's reconcile is no longer 'prepared'). Once a request."""
    row = db.execute("SELECT state FROM fx_dispatch WHERE request=?", (rid,)).fetchone()
    if row is None or row[0] == "prepared":
        return
    with db:
        if db.execute("INSERT OR IGNORE INTO fx_worker_submitted VALUES(?,?)", (rid, now)).rowcount:
            db.execute("""INSERT INTO fx_worker_submits VALUES(1,?)
                ON CONFLICT(singleton) DO UPDATE SET at=excluded.at""", (now,))


def step(db, producer, config, key, source, intake, now, notes=None):
    """One intake or lookup. notes, a dict, gets "step_error": a fixed code when this step's
    intake or lookup failed or held."""
    notes = {} if notes is None else notes
    track = tracking(config)
    # Connections run once. Reset the marker also for callers reusing a connection.
    with db:
        install(db, producer)
        if track:
            install_tracking(db)
        db.execute("DELETE FROM new_request")
        recover(db, now, track)
    held = " AND NOT EXISTS(SELECT 1 FROM fx_worker_hold h WHERE h.request=d.request)" if track else ""
    pending = db.execute(f"""SELECT d.request FROM fx_dispatch d LEFT JOIN fx_worker_retry r USING(request)
        WHERE coalesce(r.done,0)=0 AND coalesce(r.due,0)<=?
        AND d.state NOT IN ({DONE_SQL}){held}
        ORDER BY coalesce(r.due,0), d.rowid LIMIT 1""", (now,)).fetchone()
    fresh_turn, = db.execute("SELECT fresh_turn FROM fx_worker_scan").fetchone()
    fresh = False
    intake = intake and intake_allowed(config)
    if intake and (fresh_turn or not pending):
        with db:
            db.execute("UPDATE fx_worker_scan SET fresh_turn=0")
        if db.execute("SELECT count(*) FROM fx_dispatch").fetchone()[0] >= CAPACITY:
            if not pending:
                return FULL
        else:
            if routed(config):
                rid, code = intake_route(db, producer, config, source, now)
            else:
                rid, code = intake_playbook(db, producer, config, source)
            if code is not None:
                notes["step_error"] = code
                return HELD
            if rid is not None:
                fresh = db.execute("SELECT 1 FROM new_request WHERE request=?", (rid,)).fetchone() is not None
    if not fresh:
        if not pending:
            return IDLE
        rid, = pending
        with db:
            db.execute("UPDATE fx_worker_scan SET fresh_turn=1")
    # Commit the delay before any exchange. A restart can only look up this ID.
    with db:
        db.execute("""INSERT INTO fx_worker_retry VALUES(?,?,1,0)
            ON CONFLICT(request) DO UPDATE SET due=?+min(3600,60 << min(attempts,6)),
            attempts=min(attempts+1,7)""", (rid, now+60, now))
    os.environ.pop("SPUDGUARD_CASES_ENABLED", None)
    if intake:
        os.environ["SPUDGUARD_CASES_ENABLED"] = "1"
    try:
        state = producer.reconcile(db, rid, config, key)
    except Exception as error:
        notes["step_error"] = "lookup_" + error_class(error)
        raise
    finally:
        os.environ.pop("SPUDGUARD_CASES_ENABLED", None)
    if track:
        observe_submission(db, rid, now)
    if not done(state):
        return HELD
    with db:
        db.execute("UPDATE fx_worker_retry SET done=1 WHERE request=?", (rid,))
        if track:
            db.execute("INSERT OR IGNORE INTO fx_worker_terminal(request,at) VALUES(?,?)", (rid, now))
    return LOOKED_UP


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def row_of(db, table, request):
    cur = db.execute(f"SELECT * FROM {table} WHERE request=?", (request,))
    row = cur.fetchone()
    if row is None:
        return None
    return {d[0]: ({"hex": v.hex()} if isinstance(v, bytes) else v) for d, v in zip(cur.description, row)}


class ArchiveFault(Exception):
    """A refused ledger archive step. code is archive_error's fixed value."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def archive_error_of(error):
    if isinstance(error, ArchiveFault):
        return error.code
    return "archive_" + error_class(error)


def sync(fd):
    # Every file and folder sync of the archive goes through here.
    os.fsync(fd)


def sync_parent(path):
    dfd = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        sync(dfd)
    finally:
        os.close(dfd)


def reserved_paths(db, config, source):
    """The integration and source databases and their sidecars, as named and as resolved."""
    bases = {db.execute("PRAGMA database_list").fetchone()[2], str(source)}
    bases.update(config[name] for name in ("integrationDb", "sourceDb") if isinstance(config.get(name), str))
    paths = set()
    for base in filter(None, bases):
        for suffix in ("", "-wal", "-shm", "-journal"):
            paths.update((base + suffix, os.path.realpath(base) + suffix, os.path.realpath(base + suffix)))
    return paths


def check_archive_path(path, reserved):
    """The archive must be a dedicated private file: absolute, in a folder owned by this user
    that no one else can write, and never a store or a store's sidecar (by name, by resolved
    name, or by device and inode). Returns the reserved (device, inode) pairs."""
    def refuse():
        raise ArchiveFault("archive_path_refused")
    if not isinstance(path, str) or not os.path.isabs(path) or path in reserved or os.path.realpath(path) in reserved:
        refuse()
    identities = set()
    for name in reserved:
        try:
            st = os.stat(name)
        except OSError:
            continue
        identities.add((st.st_dev, st.st_ino))
    try:
        st = os.stat(path)
    except FileNotFoundError:
        st = None
    if st is not None and (st.st_dev, st.st_ino) in identities:
        refuse()
    parent = os.stat(os.path.dirname(path))
    if not stat_mode.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
        refuse()
    return identities


def open_archive(path, identities, create):
    """The archive file, checked on its descriptor: regular, owned by this user, mode 0600, one
    link, not a reserved file. A new file (only when create) is made exclusively, set to 0600
    whatever the umask, and its folder synced."""
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        created = False
    except FileNotFoundError:
        if not create:
            raise ArchiveFault("archive_mark_fault")
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        created = True
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ArchiveFault("archive_path_refused")
        raise
    try:
        if created:
            os.fchmod(fd, 0o600)
        st = os.fstat(fd)
        if (not stat_mode.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or stat_mode.S_IMODE(st.st_mode) != 0o600
                or st.st_nlink != 1 or (st.st_dev, st.st_ino) in identities):
            raise ArchiveFault("archive_path_refused")
        if created:
            sync_parent(path)
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_at(fd, size, offset):
    data = b""
    while len(data) < size:
        chunk = os.pread(fd, size - len(data), offset + len(data))
        if not chunk:
            break
        data += chunk
    return data


# The fields of an archive line. All but archived_at (the time the line was written, which a
# retry may change) must match the row being archived exactly.
LINE_FIELDS = frozenset({"schema", "request", "dispatch_sha256", "dispatch", "binding", "retry", "terminal_at",
                         "cases", "archived_at"})
ENVELOPE = ("dispatch_sha256", "dispatch", "binding", "retry", "terminal_at", "cases")


def matching(raw, entries, seen):
    """The request a line archives, when it parses, has exactly the line's fields, and matches a
    row being archived now in every field but archived_at: identity, dispatch hash, embedded
    dispatch row, binding, retry row, done time and cases. Else None."""
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(value, dict) or set(value) != LINE_FIELDS or value.get("schema") != ARCHIVE_SCHEMA:
        return None
    request = value.get("request")
    if not isinstance(request, str) or request in seen or request not in entries:
        return None
    want = entries[request][1]
    if any(value.get(name) != want[name] for name in ENVELOPE):
        return None
    if hashlib.sha256(canonical(value["dispatch"]).encode()).hexdigest() != want["dispatch_sha256"]:
        return None
    return request


def write_archive(fd, path, mark, entries):
    """Make the file hold every entry after the committed mark, synced, reading and writing only
    through fd (one checked file). Bytes before the mark are committed and never read or changed.
    After it, every complete line must match an entry (matching), else archive_unexpected; only
    a torn last line (bytes to the end of the file with no newline) is cut back to the end of
    the last proven line, never ended with a newline.

    mark is None when there is no mark row. The file must then be empty, or hold nothing but
    whole lines of this batch, proven from its first byte (a pass that stopped before its
    commit). Anything else, a torn line included, is archive_unmarked, and nothing in the file
    is changed: adopting an older file is the operator's act (move it aside; the next pass
    starts a new file). The mark returned is the proven lines plus what was appended, never the
    file's own length. Any failure raises."""
    size = os.fstat(fd).st_size
    start = 0 if mark is None else mark
    if size < start:
        raise ArchiveFault("archive_mark_fault")
    foreign = "archive_unmarked" if mark is None else "archive_unexpected"
    # A matching line differs from this run's only in small numbers (times): bounded reads.
    limit = max(len(line) for line, _ in entries.values()) + 1024
    seen, pos = set(), start
    while pos < size:
        chunk = read_at(fd, min(limit, size - pos), pos)
        end = chunk.find(b"\n")
        if end < 0:
            # Torn only when these bytes run to the end of the file; with no mark, never cut.
            if mark is None or pos + len(chunk) != size:
                raise ArchiveFault(foreign)
            break
        request = matching(chunk[:end], entries, seen)
        if request is None:
            raise ArchiveFault(foreign)
        seen.add(request)
        pos += end + 1
    if pos < size:
        os.ftruncate(fd, pos)
        sync(fd)
    data = b"".join(line for request, (line, _) in entries.items() if request not in seen)
    offset = pos
    while offset < pos + len(data):
        offset += os.pwrite(fd, data[offset - pos:], offset)
    sync(fd)
    sync_parent(path)
    return pos + len(data)


# The ledger's archive table: the durable record of a pruned request, read by the case route's
# manager side for an archived view. One row a request id (its primary key), added in the
# transaction that removes the fx_dispatch row, never removed. It keeps the source binding: the
# receipt's kind, id and revision the producer bound at preparation.
ARCHIVE_TABLE = """CREATE TABLE IF NOT EXISTS fx_dispatch_archive(request TEXT PRIMARY KEY,
    case_id TEXT NOT NULL, revision TEXT NOT NULL, hash TEXT NOT NULL, event TEXT NOT NULL,
    state TEXT NOT NULL, result TEXT, archived_at INTEGER NOT NULL,
    source_kind TEXT, receipt_id TEXT, receipt_revision TEXT)"""
# The archive file's length after its last successful sync, written in the transaction that
# forgets the rows it holds.
MARK_TABLE = """CREATE TABLE IF NOT EXISTS fx_worker_archive_mark(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), length INTEGER NOT NULL)"""


def receipt_held(src, case):
    if src.execute("SELECT 1 FROM manager_front_answers WHERE case_id=? AND case_receipt IS NOT NULL",
                   (case,)).fetchone():
        return True
    return has_table(src, "manager_front_unscreened") and src.execute(
        "SELECT 1 FROM manager_front_unscreened WHERE case_id=?", (case,)).fetchone() is not None


def prunable(db, config, source, cutoff):
    """Up to PRUNE_BATCH requests to prune, read inside the caller's write transaction: done,
    done before cutoff, not held, bound to exactly one route receipt, and none of whose cases
    the manager still holds a receipt for. The scan cursor moves past every row it looks at,
    so a blocked row never stops younger ones; it wraps at the end."""
    cursor, = db.execute("SELECT cursor FROM fx_worker_prune").fetchone()
    rows = db.execute(f"""SELECT t.seq,t.request,t.at FROM fx_worker_terminal t
        JOIN fx_dispatch d ON d.request=t.request
        WHERE t.seq>? AND t.at<? AND d.state IN ({DONE_SQL})
        AND NOT EXISTS(SELECT 1 FROM fx_worker_hold h WHERE h.request=t.request)
        AND (SELECT count(*) FROM fx_worker_source s WHERE s.request=t.request)=1
        AND EXISTS(SELECT 1 FROM fx_worker_source s WHERE s.request=t.request
            AND s.kind IN ('forward','not_screened') AND s.receipt_id IS NOT NULL)
        ORDER BY t.seq LIMIT ?""", (cursor, cutoff, PRUNE_SCAN)).fetchall()
    chosen = []
    with open_source(source_path(config, source)) as src:
        for seq, request, at in rows:
            cursor = seq
            binding = db.execute("SELECT case_id,kind,receipt_id,revision FROM fx_worker_source WHERE request=?",
                                 (request,)).fetchone()
            if not receipt_held(src, binding[0]):
                chosen.append((request, at, *binding))
            if len(chosen) >= PRUNE_BATCH:
                break
        else:
            if len(rows) < PRUNE_SCAN:
                cursor = 0
    db.execute("UPDATE fx_worker_prune SET cursor=?", (cursor,))
    return chosen


def prune_ledger(db, keep, config, source, now):
    """keep = (days, archive path) from retention(), or None (no pruning). A done request older
    than the days, whose receipts the manager no longer holds, is moved under one write
    transaction: chosen and read, its line written to the archive file and synced, copied into
    fx_dispatch_archive by named columns, and deleted from fx_dispatch, fx_worker_retry,
    fx_worker_terminal and fx_worker_submitted. Its binding in fx_worker_source stays (the
    producer's archived view reads it). Any failure raises and deletes nothing. Returns rows
    removed."""
    if keep is None:
        return 0
    days, path = keep
    identities = check_archive_path(path, reserved_paths(db, config, source))
    if db.in_transaction:
        db.rollback()
    with db:
        db.execute("BEGIN IMMEDIATE")
        install_tracking(db)
        db.execute(ARCHIVE_TABLE)
        db.execute(MARK_TABLE)
        names = {row[1] for row in db.execute("PRAGMA table_info(fx_dispatch)")}
        if not set(DISPATCH_COLUMNS) <= names:
            raise ArchiveFault("archive_columns")
        # 1. Chosen and read now, under the write lock.
        chosen = prunable(db, config, source, now - days * 86400)
        if not chosen:
            return 0
        entries, rows = {}, []
        for request, at, case, kind, receipt, revision in chosen:
            values = db.execute(f"SELECT {','.join(DISPATCH_COLUMNS)} FROM fx_dispatch WHERE request=?",
                                (request,)).fetchone()
            archived = (*values, kind, receipt, revision)
            existing = db.execute("""SELECT request,case_id,revision,hash,event,state,result,source_kind,
                receipt_id,receipt_revision FROM fx_dispatch_archive WHERE request=?""", (request,)).fetchone()
            # An archive row already there is accepted only when identical (archived_at aside).
            if existing is not None and existing != archived:
                raise ArchiveFault("archive_conflict")
            rows.append((request, archived, existing is None))
            dispatch = row_of(db, "fx_dispatch", request)
            digest = hashlib.sha256(canonical(dispatch).encode()).hexdigest()
            binding = dict(case_id=case, kind=kind, receipt_id=receipt, revision=revision)
            line = dict(schema=ARCHIVE_SCHEMA, request=request, dispatch_sha256=digest, dispatch=dispatch,
                        binding=binding, retry=row_of(db, "fx_worker_retry", request), terminal_at=at,
                        cases=[case], archived_at=now)
            entries[request] = (canonical(line).encode() + b"\n", {name: line[name] for name in ENVELOPE})
        # 2. The file holds every line, synced with its folder.
        row = db.execute("SELECT length FROM fx_worker_archive_mark WHERE singleton=1").fetchone()
        mark = row[0] if row else None
        fd = open_archive(path, identities, create=not mark)
        try:
            length = write_archive(fd, path, mark, entries)
        finally:
            os.close(fd)
        # 3. The archive rows, by named columns. 4. The live rows. 5. The mark, then commit.
        for request, archived, new in rows:
            if new:
                db.execute(f"""INSERT INTO fx_dispatch_archive({','.join(DISPATCH_COLUMNS)},archived_at,
                    source_kind,receipt_id,receipt_revision) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                           (*archived[:7], now, *archived[7:]))
            for table in ("fx_dispatch", "fx_worker_retry", "fx_worker_terminal", "fx_worker_submitted"):
                db.execute(f"DELETE FROM {table} WHERE request=?", (request,))
        db.execute("""INSERT INTO fx_worker_archive_mark VALUES(1,?)
            ON CONFLICT(singleton) DO UPDATE SET length=excluded.length""", (length,))
    return len(chosen)


def report(db, archive_error, step_error=None):
    used, = db.execute("SELECT count(*) FROM fx_dispatch").fetchone()
    at = None
    if has_table(db, "fx_worker_submits"):
        row = db.execute("SELECT at FROM fx_worker_submits WHERE singleton=1").fetchone()
        at = row[0] if row else None
    holds = None
    if has_table(db, "fx_worker_hold"):
        holds, = db.execute("SELECT count(*) FROM fx_worker_hold").fetchone()
    return dict(ledger_used=used, ledger_cap=CAPACITY, last_submit_at=at, archive_error=archive_error,
                step_error=step_error, binding_holds=holds)


def emit(fd, value):
    if fd is None:
        return
    try:
        os.write(fd, canonical(value).encode() + b"\n")
    except OSError:
        pass


def main():
    if os.geteuid() == 0:
        return HELD
    # The report goes to the manager's pipe on a private descriptor; anything else that writes
    # to standard output (and every program started from here) writes to /dev/null.
    try:
        report_fd = os.dup(1)
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, 1)
        os.close(null)
    except OSError:
        report_fd = None
    # spudd owns the only writer of this pipe. Its exit (including a crash)
    # cancels this worker. A previously submitted operation is lookup-only.
    def manager_gone():
        os.read(0, 1)
        os._exit(125)
    threading.Thread(target=manager_gone, daemon=True).start()
    sys.path.insert(0, "/usr/local/libexec/spudguard-case")
    import producer
    import case_transport
    # A legacy producer could resubmit during a deferred worker turn.
    required = "local-reservation-v2"
    if any(getattr(module, "CASE_RELAY_PROTOCOL", None) != required for module in (producer, case_transport)):
        return HELD
    intake = os.environ.pop("SPUDGUARD_CASES_ENABLED", None) == "1"
    config, key = producer.settings(read_only=True)
    if config.get("caseTransport") != "pinned-ssh-v1":
        return HELD
    source = Path(sys.argv[1]).resolve()
    if Path(config["sourceDb"]).resolve() != source:
        return HELD
    # Retention settings are read once. A bad one turns off pruning only.
    try:
        keep, archive_error = retention(config), None
    except ValueError:
        keep, archive_error = None, "ledger_retention_settings"
    # The same private, pre-created integration database is the worker lock;
    # survives manager restarts without overlapping an orphaned live worker.
    with open(config["integrationDb"], "rb") as ledger:
        fcntl.flock(ledger, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with closing(producer.connect(config)) as db:
            opened = db.execute("PRAGMA database_list").fetchone()[2]
            if not os.path.samestat(os.fstat(ledger.fileno()), os.stat(opened)):
                raise ValueError("ledger binding")
            now = int(time.time())
            notes, failure, code = {}, None, HELD
            try:
                code = step(db, producer, config, key, source, intake, now, notes)
            except Exception as error:  # reported, pruned, then raised again (exit status)
                failure = error
                notes.setdefault("step_error", "step_" + error_class(error))
            if db.in_transaction:
                db.rollback()
            try:
                prune_ledger(db, keep, config, source, now)
            except Exception as error:  # visible in health; the step's result stands
                archive_error = archive_error_of(error)
            try:
                value = report(db, archive_error, notes.get("step_error"))
            except Exception:
                value = dict(ledger_used=None, ledger_cap=CAPACITY, last_submit_at=None, archive_error=archive_error,
                             step_error=notes.get("step_error"), binding_holds=None)
            emit(report_fd, value)
            if failure is not None:
                raise failure
            return code


if __name__ == "__main__":
    sys.exit(main())
