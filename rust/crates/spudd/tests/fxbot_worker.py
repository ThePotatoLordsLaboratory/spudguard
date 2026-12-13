"""Offline integration check. Pass the staged adapter directory as the sole argument."""
import importlib.util
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(sys.argv[1]).resolve(strict=True)))
import producer

spec = importlib.util.spec_from_file_location("worker", Path(__file__).parents[1]/"src/fxbot/worker.py")
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)


def check(grant):
    with TemporaryDirectory() as tmp:
        source = Path(tmp)/"source.sqlite"
        store = Path(tmp)/"integration.sqlite"
        with sqlite3.connect(source) as src:
            src.execute("""CREATE TABLE manager_front_answers(case_id, case_receipt, outcome,
                playbook_state,playbook_receipt)""")
            for outcome in ["retain", "pending", "escalate"]:
                src.execute("INSERT INTO manager_front_answers VALUES(?, '{}','passed_on','answered',?)",
                            (outcome, '{"outcome":"'+outcome+'"}'))
        stat = source.stat()
        config = dict(sourceDb=str(source), sourceIdentity=[stat.st_dev,stat.st_ino],
                      destination=producer.DEST, privacyApproved=True)
        rid = "a"*64
        event = dict(request_id=rid, payload_hash="b"*64, payload=dict(case_id="opaque", revision="c"*64))
        def make_event(c, case):
            assert case == "escalate"
            return event

        calls = []
        def exchange(method, path, config, key, body=None):
            calls.append(method)
            if method == "GET":
                return 404, {}
            assert body == event
            if grant:
                with sqlite3.connect(store) as callback:
                    assert producer.claim(callback, rid, event["payload_hash"], config)
            raise TimeoutError()

        def run(t, intake=True):
            # New SQLite connection for every process / restart.
            db = sqlite3.connect(store)
            try:
                return worker.step(db, producer, config, None, source, intake, t)
            finally:
                db.close()

        with patch.object(producer, "exchange", exchange), patch.object(producer, "current", return_value=True):
            with patch.object(producer.native, "pair", return_value={"production_eligible": False}):
                assert run(0) == worker.HELD
                assert calls == []
            with patch.object(producer.native, "make_event", side_effect=make_event):
                assert run(60) == worker.IDLE  # wrap the discovery cursor
                try:
                    run(120)
                except TimeoutError:
                    pass
                else:
                    raise AssertionError("fake transport should have lost the reply")
                assert calls == ["GET", "POST"]
                assert run(121, False) == worker.IDLE
                assert run(180, False) == worker.HELD
                # Intake is enabled again. This same ID is still lookup-only.
                run(301)
                run(600)
                assert calls.count("POST") == 1
                assert calls.count("GET") >= 3
                with sqlite3.connect(store) as db:
                    assert db.execute("SELECT request,state FROM fx_dispatch").fetchall() == [
                        (rid, "granted" if grant else "prepared")]
                    assert db.execute("SELECT request FROM fx_worker_retry").fetchall() == [(rid,)]
                    try:
                        db.execute("UPDATE fx_dispatch SET result=zeroblob(65537)")
                    except sqlite3.IntegrityError:
                        db.rollback()
                    else:
                        raise AssertionError("oversize callback result admitted")
                    if grant:
                        assert not producer.claim(db, rid, event["payload_hash"], config)
                    db.execute("DELETE FROM fx_worker_retry")  # prior producer version had no worker schedule
                run(1000, False)
                assert calls[-1] == "GET" and calls.count("POST") == 1
        assert "SPUDGUARD_CASES_ENABLED" not in os.environ


if __name__ == "__main__":
    # The admission trigger also applies to other producer connections. Keep the
    # prior grant at capacity, including on INSERT OR IGNORE of the same ID.
    with sqlite3.connect(":memory:") as db, patch.object(worker, "CAPACITY", 1):
        worker.install(db, producer)
        insert = "INSERT OR IGNORE INTO fx_dispatch VALUES(?, 'c','r','h','{}','granted',NULL)"
        db.execute(insert, ("first",))
        db.execute(insert, ("first",))
        try:
            db.execute(insert, ("next",))
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("capacity bypass")
        assert db.execute("SELECT request,state FROM fx_dispatch").fetchall() == [("first","granted")]
    check(False)
    check(True)
    print("pre-grant and post-grant uncertainty, restart lookup, hold and backoff passed")
