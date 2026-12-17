"""Bot v12.28 — D1 persistent-memory wiring.

The storage layer gains a Postgres backend (Supabase session
pooler) behind the SAME db() interface every call site already
uses, selected only when DATABASE_URL is set. These tests prove:
  * version + catalog item (33);
  * backend selection: env absent -> sqlite; env present +
    connect failure -> sqlite fallback with the reason recorded
    and the bot fully functional; env present + success ->
    postgres;
  * every storage operation the bot performs (scan requests,
    tg_updates queue, training progress, per-user stats) against
    a recording FAKE psycopg connection — no real Postgres is
    contacted anywhere in this file;
  * SQL translation of the sqlite idioms (placeholders,
    INSERT OR IGNORE, the training_progress INSERT OR REPLACE);
  * DDL idempotence: the schema statements are all
    IF NOT EXISTS / ON CONFLICT, and re-running init is a no-op;
  * connections are short-lived: every fake connection the bot
    opened is closed by the time the operation returns;
  * the admin-only storage line on the progress card.
"""
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = \
    "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(
    tempfile.mkdtemp(), "test.db")
os.environ.pop("DATABASE_URL", None)
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

UID = 777001
UID2 = 777002


def _norm(sql):
    return " ".join(sql.split())


class FakeCursor:
    def __init__(self, rows=(), rowcount=0):
        self._rows = list(rows)
        self.rowcount = rowcount

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)


class FakePgServer:
    """Shared in-memory 'Postgres' behind every fake connection."""

    def __init__(self):
        self.tables = {"scan_requests": {}, "tg_updates": {},
                       "training_progress": {}, "bot_meta": {}}
        self.connections = []

    def connect(self):
        conn = FakePgConn(self)
        self.connections.append(conn)
        return conn


class FakePgConn:
    """Recording fake psycopg connection. Answers only the closed
    SQL set bot.py issues (post-translation); anything else is a
    hard failure so the fake can never silently pass."""

    _TABLE_ORDER = {
        "tg_updates": ("update_id", "payload", "processed",
                       "received_at"),
        "training_progress": ("user_id", "game", "level",
                              "updated_at"),
    }

    def __init__(self, server):
        self.server = server
        self.statements = []
        self.commits = 0
        self.rollbacks = 0
        self.closed = False

    # -- psycopg surface used by bot.py -------------------------
    def execute(self, sql, params=()):
        params = tuple(params or ())
        self.statements.append((sql, params))
        s = _norm(sql)
        t = self.server.tables
        if s.startswith("CREATE TABLE IF NOT EXISTS"):
            return FakeCursor(rowcount=0)
        if s.startswith("INSERT INTO bot_meta"):
            m = re.search(r"VALUES \('([^']*)', '([^']*)'\)", s)
            t["bot_meta"].setdefault(m.group(1), m.group(2))
            return FakeCursor(rowcount=1)
        if s.startswith("INSERT INTO scan_requests"):
            row = self._insert_row("scan_requests", s, params)
            t["scan_requests"][row["id"]] = row
            return FakeCursor(rowcount=1)
        if s.startswith("INSERT INTO tg_updates"):
            row = self._insert_row("tg_updates", s, params)
            if row["update_id"] in t["tg_updates"]:
                return FakeCursor(rowcount=0)  # ON CONFLICT DO NOTHING
            t["tg_updates"][row["update_id"]] = row
            return FakeCursor(rowcount=1)
        if s.startswith("INSERT INTO training_progress"):
            row = self._insert_row("training_progress", s, params)
            t["training_progress"][(row["user_id"], row["game"])] = row
            return FakeCursor(rowcount=1)
        if s.startswith("SELECT * FROM scan_requests WHERE id=%s"):
            row = t["scan_requests"].get(params[0])
            return FakeCursor([dict(row)] if row else [])
        if s.startswith("SELECT * FROM scan_requests WHERE user_id=%s"):
            rows = [r for r in t["scan_requests"].values()
                    if r["user_id"] == params[0]]
            rows.sort(key=lambda r: r["created_at"], reverse=True)
            return FakeCursor([dict(r) for r in rows[:params[1]]])
        if s.startswith("UPDATE scan_requests SET status=%s"):
            to_status, result, error, rid, from_status = params
            row = t["scan_requests"].get(rid)
            if not row or row["status"] != from_status:
                return FakeCursor(rowcount=0)
            row["status"] = to_status
            if result is not None:
                row["result"] = result
            if error is not None:
                row["error"] = error
            return FakeCursor(rowcount=1)
        if s.startswith("SELECT update_id, payload FROM tg_updates"):
            rows = [r for r in t["tg_updates"].values()
                    if r["processed"] == 0]
            rows.sort(key=lambda r: r["update_id"])
            return FakeCursor(
                [{"update_id": r["update_id"], "payload": r["payload"]}
                 for r in rows[:params[0]]])
        if s.startswith("UPDATE tg_updates SET processed=1"):
            row = t["tg_updates"].get(params[0])
            if not row:
                return FakeCursor(rowcount=0)
            row["processed"] = 1
            return FakeCursor(rowcount=1)
        if s.startswith("SELECT level FROM training_progress"):
            row = t["training_progress"].get((params[0], params[1]))
            return FakeCursor([{"level": row["level"]}] if row else [])
        if s.startswith("SELECT status, COUNT(*) AS n FROM scan_requests"):
            counts = {}
            for r in t["scan_requests"].values():
                if r["user_id"] == params[0]:
                    counts[r["status"]] = counts.get(r["status"], 0) + 1
            return FakeCursor([{"status": k, "n": v}
                               for k, v in counts.items()])
        if s.startswith("SELECT MIN(created_at) AS first_at"):
            rows = [r for r in t["scan_requests"].values()
                    if r["user_id"] == params[0]]
            if not rows:
                return FakeCursor([{"first_at": None, "last_at": None}])
            return FakeCursor([{
                "first_at": min(r["created_at"] for r in rows),
                "last_at": max(r["created_at"] for r in rows)}])
        if s.startswith("SELECT username FROM scan_requests"):
            rows = [r for r in t["scan_requests"].values()
                    if r["user_id"] == params[0]]
            if not rows:
                return FakeCursor([])
            rows.sort(key=lambda r: r["created_at"], reverse=True)
            return FakeCursor([{"username": rows[0]["username"]}])
        raise AssertionError("unexpected SQL for fake PG: " + s)

    def _insert_row(self, table, s, params):
        m = re.search(r"INSERT INTO " + table + r"\s*\(([^)]*)\)", s)
        if m:
            cols = [c.strip() for c in m.group(1).split(",")]
        else:
            cols = list(self._TABLE_ORDER[table])
        values = re.search(r"VALUES\s*\(([^)]*)\)", s).group(1)
        tokens = [tok.strip() for tok in values.split(",")]
        it = iter(params)
        row = {}
        for col, tok in zip(cols, tokens):
            if tok == "%s":
                row[col] = next(it)
            elif tok == "NULL":
                row[col] = None
            else:
                row[col] = int(tok)
        return row

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True


def _reset_storage():
    bot._STORAGE_STATE["backend"] = None
    bot._STORAGE_STATE["fallback_reason"] = None


class StorageStateGuard(unittest.TestCase):
    """Every test that touches backend selection restores the
    process-wide state so the rest of the suite is unaffected."""

    def setUp(self):
        _reset_storage()
        self._old_url = bot.DATABASE_URL
        self.addCleanup(self._restore)

    def _restore(self):
        bot.DATABASE_URL = self._old_url
        _reset_storage()


class VersionAndCatalogTests(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.112")

    def test_catalog_item_33(self):
        self.assertIn("(33)", bot.CATALOG_NOTE)
        self.assertIn("الذاكرة الدائمة", bot.CATALOG_NOTE)
        self.assertIn("DATABASE_URL", bot.CATALOG_NOTE)


class SelectionTests(StorageStateGuard):
    def test_env_absent_selects_sqlite(self):
        bot.DATABASE_URL = ""
        self.assertEqual(bot._storage_select(), "sqlite")
        backend, reason = bot.storage_status()
        self.assertEqual(backend, "sqlite")
        self.assertIsNone(reason)

    def test_env_present_connect_failure_falls_back(self):
        bot.DATABASE_URL = "postgresql://pooler.invalid:5432/postgres"

        def boom():
            raise RuntimeError("no route")

        with mock.patch.object(bot, "_pg_connect", side_effect=boom):
            self.assertEqual(bot._storage_select(), "sqlite")
        backend, reason = bot.storage_status()
        self.assertEqual(backend, "sqlite")
        self.assertEqual(reason, "RuntimeError")
        # The bot still boots and stores — on the local backend.
        self.assertEqual(bot.storage_init(), "sqlite")
        import sqlite3
        self.assertIsInstance(bot.db(), sqlite3.Connection)
        bot.training_set_level(UID, 2)
        self.assertEqual(bot.training_get_level(UID), 2)
        with bot.db() as c:
            c.execute("DELETE FROM training_progress WHERE user_id=?",
                      (UID,))

    def test_env_present_fake_success_selects_postgres(self):
        server = FakePgServer()
        bot.DATABASE_URL = "postgresql://pooler.fake:5432/postgres"
        with mock.patch.object(bot, "_pg_connect",
                               side_effect=server.connect):
            self.assertEqual(bot._storage_select(), "postgres")
        backend, reason = bot.storage_status()
        self.assertEqual(backend, "postgres")
        self.assertIsNone(reason)
        # Schema init ran on the selection connection: all five DDL
        # statements recorded, and that connection is closed.
        self.assertEqual(len(server.connections), 1)
        init_conn = server.connections[0]
        self.assertTrue(init_conn.closed)
        self.assertGreaterEqual(init_conn.commits, 1)
        creates = [s for s, _ in init_conn.statements
                   if _norm(s).startswith("CREATE TABLE")]
        # 4 core tables at v12.28; the D1 tail adds
        # mirrored tables through the same DDL:
        # +watches/+watch_snapshots (v12.52),
        # +shield_reports/+shield_entries (v12.53),
        # +radar_programs/+radar_roots/+radar_names
        # (v12.60), +program_dossiers (v12.61),
        # +pattern_corpus (v12.62),
        # +program_twins (v12.64),
        # +tech_watches/+tech_watch_assets
        # (v12.65), +honor_results (v12.67),
        # +pattern_cards (v12.68),
        # +fleets/+fleet_assets (v12.75),
        # +cert_watches/+cert_hosts (v12.76),
        # +gh_radar_orgs/+gh_radar_entries
        # (v12.83),
        # +brand_watches/+brand_candidates
        # (v12.84), +deepprobe_hosts (v12.96),
        # +ghost_radar_names/+ghost_radar_states
        # (v12.101),
        # +black_reaudit/+black_traps/
        # +black_deleted (v12.102) +media_cache (v12.103)
        # +castle_* x5 (v12.104) +castle2_* x2 (v12.105)
        # +inv_cases (v12.107)
        # +observatory_summaries (v12.109)
        # +vuln_radar_subs (v12.112).
        self.assertEqual(len(creates), 43)
        self.assertIn("1", server.tables["bot_meta"].values())


class PgOpsTests(StorageStateGuard):
    def setUp(self):
        super().setUp()
        self.server = FakePgServer()
        bot.DATABASE_URL = "postgresql://pooler.fake:5432/postgres"
        patcher = mock.patch.object(bot, "_pg_connect",
                                    side_effect=self.server.connect)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.assertEqual(bot._storage_select(), "postgres")

    def test_training_roundtrip_and_upsert(self):
        self.assertEqual(bot.training_get_level(UID), 0)
        bot.training_set_level(UID, 3)
        self.assertEqual(bot.training_get_level(UID), 3)
        bot.training_set_level(UID, 5)
        self.assertEqual(bot.training_get_level(UID), 5)
        # Upsert: still exactly one row for (user, game).
        self.assertEqual(len(self.server.tables["training_progress"]), 1)
        self.assertEqual(bot.training_get_level(UID, "academy"), 0)
        self.assertEqual(bot.training_get_level(UID2), 0)
        upserts = [s for conn in self.server.connections
                   for s, _ in conn.statements
                   if "ON CONFLICT (user_id, game) DO UPDATE" in s]
        self.assertTrue(upserts)

    def test_scan_request_lifecycle(self):
        req = {"id": "req-1", "user_id": UID, "username": "tester",
               "ip": "8.8.8.8", "auth_ref": "ref", "top_ports": 100,
               "status": "pending", "created_at": 1000.0,
               "expires_at": 2000.0}
        bot.save_request(req)
        got = bot.get_request("req-1")
        self.assertIsNotNone(got)
        self.assertEqual(got["ip"], "8.8.8.8")
        self.assertEqual(got["status"], "pending")
        self.assertEqual(got["kind"], "ip")
        self.assertEqual(got["ports_profile"], "quick")
        self.assertIsNone(got["result"])
        self.assertEqual([r["id"] for r in bot.list_requests(UID)],
                         ["req-1"])
        self.assertEqual(bot.list_requests(UID2), [])
        self.assertTrue(bot.transition("req-1", "pending", "approved"))
        self.assertFalse(bot.transition("req-1", "pending", "approved"))
        self.assertEqual(bot.get_request("req-1")["status"], "approved")
        self.assertTrue(bot.transition("req-1", "approved", "done",
                                       result="REPORT"))
        got = bot.get_request("req-1")
        self.assertEqual(got["result"], "REPORT")
        # COALESCE semantics: a later transition without a result
        # keeps the stored one.
        self.assertTrue(bot.transition("req-1", "done", "archived"))
        self.assertEqual(bot.get_request("req-1")["result"], "REPORT")
        self.assertIsNone(bot.get_request("no-such-id"))

    def test_tg_updates_flow(self):
        bot.enqueue_update({"update_id": 42, "message": {"text": "hi"}})
        bot.enqueue_update({"update_id": 42, "message": {"text": "hi"}})
        bot.enqueue_update({"update_id": 43, "message": {"text": "yo"}})
        pending = bot.fetch_unprocessed()
        self.assertEqual([u for u, _ in pending], [42, 43])
        bot.mark_processed(42)
        self.assertEqual([u for u, _ in bot.fetch_unprocessed()], [43])

    def test_user_request_stats(self):
        base = {"user_id": UID, "username": "tester", "ip": "1.1.1.1",
                "auth_ref": "r", "top_ports": 100,
                "expires_at": 9000.0}
        bot.save_request(dict(base, id="s1", status="done",
                              created_at=100.0))
        bot.save_request(dict(base, id="s2", status="done",
                              created_at=300.0))
        bot.save_request(dict(base, id="s3", status="pending",
                              created_at=200.0))
        stats = bot.user_request_stats(UID)
        self.assertEqual(stats["total"], 3)
        self.assertEqual(stats["by_status"], {"done": 2, "pending": 1})
        self.assertEqual(stats["first_at"], 100.0)
        self.assertEqual(stats["last_at"], 300.0)
        self.assertEqual(stats["username"], "tester")
        self.assertEqual(bot.user_request_stats(UID2)["total"], 0)

    def test_connections_are_short_lived(self):
        bot.training_set_level(UID, 1)
        bot.training_get_level(UID)
        # Selection connection + one per db() block, all closed.
        self.assertGreaterEqual(len(self.server.connections), 3)
        self.assertTrue(all(c.closed for c in self.server.connections))


class DdlIdempotenceTests(StorageStateGuard):
    def test_init_twice_no_error_no_unconditional_creates(self):
        server = FakePgServer()
        for _ in range(2):
            conn = server.connect()
            bot._pg_init_schema(conn)
            conn.close()
        self.assertEqual(server.tables["bot_meta"],
                         {"schema_version": "1"})
        for conn in server.connections:
            for sql, _ in conn.statements:
                s = _norm(sql)
                if s.startswith("CREATE TABLE"):
                    self.assertIn("IF NOT EXISTS", s)
                if s.startswith("INSERT INTO bot_meta"):
                    self.assertIn("ON CONFLICT", s)

    def test_pg_schema_mirrors_sqlite_columns(self):
        ddl = "\n".join(bot._PG_DDL)
        for col in ("id", "user_id", "username", "ip", "auth_ref",
                    "top_ports", "status", "created_at", "expires_at",
                    "result", "error", "proof_file_id", "proof_text",
                    "kind", "deep", "origin_ip", "store_link",
                    "apk_ref", "ports_profile", "update_id", "payload",
                    "processed", "received_at", "game", "level",
                    "updated_at"):
            self.assertIn(col, ddl)


class TranslateTests(unittest.TestCase):
    def test_placeholders(self):
        self.assertEqual(
            bot._pg_translate("SELECT * FROM scan_requests WHERE id=?"),
            "SELECT * FROM scan_requests WHERE id=%s")

    def test_insert_or_ignore(self):
        out = bot._pg_translate(
            "INSERT OR IGNORE INTO tg_updates VALUES (?,?,0,?)")
        self.assertTrue(out.startswith("INSERT INTO tg_updates"))
        self.assertTrue(out.endswith("ON CONFLICT DO NOTHING"))
        self.assertIn("(%s,%s,0,%s)", out)

    def test_insert_or_replace_training(self):
        out = bot._pg_translate(
            "INSERT OR REPLACE INTO training_progress"
            " (user_id, game, level, updated_at) VALUES (?,?,?,?)")
        self.assertIn("ON CONFLICT (user_id, game) DO UPDATE SET", out)
        self.assertIn("level=EXCLUDED.level", out)
        self.assertIn("(%s,%s,%s,%s)", out)

    def test_plain_sql_unchanged_but_placeholders(self):
        out = bot._pg_translate(
            "UPDATE tg_updates SET processed=1 WHERE update_id=?")
        self.assertEqual(
            out, "UPDATE tg_updates SET processed=1 WHERE update_id=%s")


class AdminStatusLineTests(StorageStateGuard):
    def test_admin_sees_storage_line_others_do_not(self):
        bot.DATABASE_URL = ""
        with mock.patch.object(bot, "ADMIN_ID", 4242):
            admin_card = bot.progress_card_text(4242)
            user_card = bot.progress_card_text(999)
        self.assertIn("🧠 التخزين (للمشرف)", admin_card)
        self.assertIn("محلي مؤقت", admin_card)
        self.assertNotIn("🧠 التخزين", user_card)


if __name__ == "__main__":
    unittest.main()
