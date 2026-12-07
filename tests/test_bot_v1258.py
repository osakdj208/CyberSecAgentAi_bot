"""Bot v12.58 — queue-transport split-brain fix (D1 outage).

Proven mechanism (2026-12-01, production): the engine's webhook
endpoint (main.py telegram_hook) writes every incoming Telegram
update into the shared sqlite file at BOT_DB_PATH with raw
sqlite3 — it has no Postgres path. v12.28 routed the bot's queue
functions (enqueue/fetch/mark) through the storage adapter db(),
so the moment DATABASE_URL activated Postgres, the consumer
polled an empty Postgres tg_updates table while the engine kept
filling the file: zero replies, zero errors, total silence.

The fix: the queue transport always uses the queue file via
_queue_db(), in both backends; everything else stays on the
adapter. These tests prove:
  * version pin;
  * THE regression: with the backend selected as Postgres (and
    any adapter connection rigged to explode), a row written
    into the file exactly the way main.py writes it is fetched,
    processed-marked, and persisted in the FILE — while db()
    still routes to Postgres for everything else;
  * the sqlite-backend queue roundtrip is unchanged;
  * the consumer logs pickups and processed updates, survives a
    bad update (error printed with its type, update still
    marked, loop continues), prints queue errors with their
    type, and emits its periodic alive line;
  * _pg_connect caps statements (SET statement_timeout) so a
    stuck Postgres statement becomes a loud error, not silence.
"""
import io
import json
import os
import sqlite3
import sys
import tempfile
import time
import types
import unittest
from contextlib import redirect_stdout
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = \
    "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(
    tempfile.mkdtemp(), "test.db")
os.environ.pop("DATABASE_URL", None)
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

QID1 = 99120001
QID2 = 99120002
QID3 = 99120003


def _engine_write(update):
    """Write an update EXACTLY as main.py's telegram_hook does:
    raw sqlite3 into BOT_DB_PATH (bot.DB_PATH), same DDL, same
    INSERT OR IGNORE. This is the producer side of the queue."""
    conn = sqlite3.connect(bot.DB_PATH, timeout=10)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS tg_updates("
            "update_id INTEGER PRIMARY KEY, payload TEXT, "
            "processed INTEGER DEFAULT 0, received_at REAL)")
        conn.execute(
            "INSERT OR IGNORE INTO tg_updates VALUES (?,?,0,?)",
            (update["update_id"], json.dumps(update), time.time()))
        conn.commit()
    finally:
        conn.close()


def _ensure_queue_table(conn):
    conn.execute(
        "CREATE TABLE IF NOT EXISTS tg_updates("
        "update_id INTEGER PRIMARY KEY, payload TEXT, "
        "processed INTEGER DEFAULT 0, received_at REAL)")


def _queue_row(update_id):
    conn = sqlite3.connect(bot.DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        _ensure_queue_table(conn)
        row = conn.execute(
            "SELECT update_id, processed FROM tg_updates "
            "WHERE update_id=?", (update_id,)).fetchone()
    finally:
        conn.close()
    return dict(row) if row else None


def _queue_delete(update_id):
    conn = sqlite3.connect(bot.DB_PATH, timeout=10)
    try:
        _ensure_queue_table(conn)
        with conn:
            conn.execute("DELETE FROM tg_updates WHERE update_id=?",
                         (update_id,))
    finally:
        conn.close()


class StorageStateGuard(unittest.TestCase):
    """Restore the process-wide storage selection after each
    test so the rest of the suite is unaffected."""

    def setUp(self):
        self._backend = bot._STORAGE_STATE["backend"]
        self._reason = bot._STORAGE_STATE["fallback_reason"]
        self._old_url = bot.DATABASE_URL
        self.addCleanup(self._restore)

    def _restore(self):
        bot._STORAGE_STATE["backend"] = self._backend
        bot._STORAGE_STATE["fallback_reason"] = self._reason
        bot.DATABASE_URL = self._old_url


class VersionTests(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")


class QueueSplitBrainRegressionTests(StorageStateGuard):
    """The D1-outage mechanism, reproduced in miniature."""

    def setUp(self):
        super().setUp()
        for qid in (QID1, QID2, QID3):
            _queue_delete(qid)
        self.addCleanup(lambda: [_queue_delete(q)
                                 for q in (QID1, QID2, QID3)])

    def test_engine_rows_consumed_while_backend_is_postgres(self):
        # The process state of the broken production bot from
        # 20:54 UTC on: backend selected as Postgres.
        bot._STORAGE_STATE["backend"] = "postgres"
        bot.DATABASE_URL = "postgresql://pooler.fake:5432/postgres"
        # The adapter still routes to Postgres for everything
        # else (lazy wrapper; constructing it opens nothing).
        self.assertIsInstance(bot.db(), bot._PgConn)
        # Rig ANY real adapter connection to explode: if the
        # queue touched Postgres, this test fails loudly —
        # exactly the pre-fix behaviour (its rows would never
        # be seen at all).
        with mock.patch.object(
                bot, "_pg_connect",
                side_effect=AssertionError("queue touched Postgres")):
            _engine_write({"update_id": QID1,
                           "message": {"text": "/start"}})
            _engine_write({"update_id": QID2,
                           "message": {"text": "hi"}})
            pending = dict(bot.fetch_unprocessed(50))
            self.assertIn(QID1, pending)
            self.assertIn(QID2, pending)
            self.assertEqual(
                json.loads(pending[QID1])["message"]["text"],
                "/start")
            bot.mark_processed(QID1)
            # The mark landed in the FILE the engine reads/writes.
            self.assertEqual(_queue_row(QID1)["processed"], 1)
            self.assertEqual(_queue_row(QID2)["processed"], 0)
            remaining = dict(bot.fetch_unprocessed(50))
            self.assertNotIn(QID1, remaining)
            self.assertIn(QID2, remaining)

    def test_enqueue_parity_and_dedup_in_file(self):
        bot._STORAGE_STATE["backend"] = "postgres"
        with mock.patch.object(
                bot, "_pg_connect",
                side_effect=AssertionError("queue touched Postgres")):
            bot.enqueue_update({"update_id": QID3,
                                "message": {"text": "yo"}})
            bot.enqueue_update({"update_id": QID3,
                                "message": {"text": "yo"}})
            pending = dict(bot.fetch_unprocessed(50))
            self.assertIn(QID3, pending)
            self.assertEqual(_queue_row(QID3)["processed"], 0)

    def test_queue_roundtrip_sqlite_backend_unchanged(self):
        bot._STORAGE_STATE["backend"] = "sqlite"
        bot.enqueue_update({"update_id": QID1,
                            "message": {"text": "a"}})
        bot.enqueue_update({"update_id": QID2,
                            "message": {"text": "b"}})
        pending = dict(bot.fetch_unprocessed(50))
        self.assertIn(QID1, pending)
        self.assertIn(QID2, pending)
        bot.mark_processed(QID2)
        remaining = dict(bot.fetch_unprocessed(50))
        self.assertIn(QID1, remaining)
        self.assertNotIn(QID2, remaining)


class ConsumerObservabilityTests(unittest.TestCase):
    """The consumer loop: pickup/processed logging, typed error
    lines, survival of bad updates, and the alive heartbeat."""

    def _run_consumer(self, fetch, process=None, mark=None):
        out = io.StringIO()
        with mock.patch.object(bot, "fetch_unprocessed",
                               side_effect=fetch), \
                mock.patch.object(bot, "process_update",
                                  side_effect=process), \
                mock.patch.object(bot, "mark_processed",
                                  side_effect=mark), \
                mock.patch.object(bot.time, "sleep",
                                  lambda _s: None), \
                redirect_stdout(out):
            with self.assertRaises(KeyboardInterrupt):
                bot.run_webhook_consumer()
        return out.getvalue()

    def test_pickup_and_processed_are_logged(self):
        payload = json.dumps({"update_id": 99120011,
                              "message": {"text": "hi"}})
        calls = {"fetch": 0, "seen": [], "marked": []}

        def fetch(_limit):
            calls["fetch"] += 1
            if calls["fetch"] == 1:
                return [(99120011, payload)]
            raise KeyboardInterrupt

        text = self._run_consumer(
            fetch,
            process=lambda upd: calls["seen"].append(upd),
            mark=lambda uid: calls["marked"].append(uid))
        self.assertIn("picked up 1 update(s)", text)
        self.assertIn("processing update 99120011", text)
        self.assertIn("update 99120011 processed", text)
        self.assertEqual(calls["seen"],
                         [{"update_id": 99120011,
                           "message": {"text": "hi"}}])
        self.assertEqual(calls["marked"], [99120011])

    def test_bad_update_is_logged_typed_marked_and_loop_continues(self):
        payload = json.dumps({"update_id": 99120012})
        calls = {"fetch": 0, "marked": []}

        def fetch(_limit):
            calls["fetch"] += 1
            if calls["fetch"] == 1:
                return [(99120012, payload)]
            raise KeyboardInterrupt

        def boom(_upd):
            raise ValueError("bad payload shape")

        text = self._run_consumer(
            fetch, process=boom,
            mark=lambda uid: calls["marked"].append(uid))
        self.assertIn("update error (ValueError)", text)
        self.assertIn("bad payload shape", text)
        self.assertNotIn("update 99120012 processed", text)
        # Still marked (no poison-pill redelivery loop) and the
        # loop went back for more (second fetch happened).
        self.assertEqual(calls["marked"], [99120012])
        self.assertEqual(calls["fetch"], 2)

    def test_queue_error_typed_and_alive_heartbeat(self):
        calls = {"fetch": 0}

        def fetch(_limit):
            calls["fetch"] += 1
            if calls["fetch"] == 1:
                raise RuntimeError("queue file gone")
            if calls["fetch"] == 2:
                return []
            raise KeyboardInterrupt

        out = io.StringIO()
        with mock.patch.object(bot, "fetch_unprocessed",
                               side_effect=fetch), \
                mock.patch.object(bot.time, "sleep",
                                  lambda _s: None), \
                mock.patch.object(bot.time, "time",
                                  side_effect=[1000.0, 1061.0]), \
                redirect_stdout(out):
            with self.assertRaises(KeyboardInterrupt):
                bot.run_webhook_consumer()
        text = out.getvalue()
        self.assertIn("queue error (RuntimeError)", text)
        self.assertIn("queue file gone", text)
        self.assertIn("consumer alive: queue empty", text)


class PgTimeoutTests(unittest.TestCase):
    def test_pg_connect_sets_statement_timeout(self):
        fake_conn = mock.Mock()
        fake_psycopg = types.ModuleType("psycopg")
        fake_psycopg.connect = mock.Mock(return_value=fake_conn)
        fake_rows = types.ModuleType("psycopg.rows")
        fake_rows.dict_row = object()
        fake_psycopg.rows = fake_rows
        with mock.patch.dict(sys.modules,
                             {"psycopg": fake_psycopg,
                              "psycopg.rows": fake_rows}):
            conn = bot._pg_connect()
        self.assertIs(conn, fake_conn)
        _args, kwargs = fake_psycopg.connect.call_args
        self.assertEqual(kwargs["connect_timeout"], 10)
        self.assertIs(kwargs["row_factory"], fake_rows.dict_row)
        executed = [c.args[0] for c in fake_conn.execute.call_args_list
                    if c.args and isinstance(c.args[0], str)]
        self.assertTrue(
            any("statement_timeout" in s for s in executed),
            "no statement_timeout SET issued: %r" % (executed,))


if __name__ == "__main__":
    unittest.main()
