"""Tests for bot v12.52 — «رادار المراقبة» (/watch).

The diff engine on recorded snapshots (added /
resolved / score delta exact), the canonical
finding identity (evidence text is NOT identity),
the baseline registration flow with its announced
baseline, the per-user bound of 5, the adapter
round-trip of both new tables, the lazy-due
computation with an injectable clock, and the
handler flows (command with inline argument,
state-step flow, /watchlist, /watchremove).
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 555201
OTHER = 555202
CHAT = 777201

F_OLD = {"category": "exposed", "host": "x.example",
          "severity": bot._SEV_HIGH, "title": "ملف .env",
          "source": "/.env", "evidence": "e1", "fix": "f"}
F_KEEP = {"category": "headers", "host": "x.example",
          "severity": bot._SEV_MED, "title": "لا CSP",
          "source": "h", "evidence": "e2", "fix": "f"}
F_NEW = {"category": "secrets", "host": "x.example",
         "severity": bot._SEV_HIGH, "title": "مفتاح",
         "source": "app.js", "evidence": "e3", "fix": "f"}


def build_v1(domain):
    return {"domain": domain, "score": 80,
            "findings": [dict(F_OLD), dict(F_KEEP)]}


def build_v2(domain):
    return {"domain": domain, "score": 65,
            "findings": [dict(F_KEEP), dict(F_NEW)]}


def canon(f):
    return {k: f[k] for k in
            ("category", "host", "severity", "title",
             "source")}


class TestWatchDiff(unittest.TestCase):

    def snap(self, score, findings, ts):
        return {"domain": "x.example", "ts": ts,
                "score": score,
                "findings": [canon(f) for f in findings]}

    def test_diff_exact(self):
        prev = self.snap(80, [F_OLD, F_KEEP], 1000.0)
        new = self.snap(65, [F_KEEP, F_NEW], 2000.0)
        d = bot.watch_diff(prev, new)
        self.assertEqual([f["title"] for f in d["added"]],
                         ["مفتاح"])
        self.assertEqual(
            [f["title"] for f in d["resolved"]],
            ["ملف .env"])
        self.assertEqual(d["score_delta"], -15)
        self.assertEqual(d["prev_score"], 80)
        self.assertEqual(d["new_score"], 65)
        self.assertTrue(bot.watch_diff_changed(d))

    def test_diff_none_without_previous(self):
        self.assertIsNone(bot.watch_diff(
            None, self.snap(80, [], 1.0)))

    def test_diff_no_change(self):
        prev = self.snap(80, [F_KEEP], 1000.0)
        new = self.snap(80, [F_KEEP], 2000.0)
        d = bot.watch_diff(prev, new)
        self.assertEqual(d["added"], [])
        self.assertEqual(d["resolved"], [])
        self.assertEqual(d["score_delta"], 0)
        self.assertFalse(bot.watch_diff_changed(d))
        card = bot.watch_diff_card("x.example", d)
        self.assertIn("لا تغيير", card)

    def test_evidence_is_not_identity(self):
        a = dict(F_KEEP)
        b = dict(F_KEEP)
        b["evidence"] = "نصّ دليل مختلف تماماً"
        prev = self.snap(80, [a], 1000.0)
        new = self.snap(80, [b], 2000.0)
        d = bot.watch_diff(prev, new)
        self.assertEqual(d["added"], [])
        self.assertEqual(d["resolved"], [])

    def test_canonical_dedupes_and_sorts(self):
        data = {"findings": [dict(F_KEEP), dict(F_KEEP),
                             dict(F_OLD)]}
        out = bot.watch_canonical_findings(data)
        self.assertEqual(len(out), 2)
        self.assertNotIn("evidence", out[0])
        self.assertNotIn("fix", out[0])


class TestWatchStorage(unittest.TestCase):

    def setUp(self):
        with bot.db() as c:
            c.execute("DELETE FROM watches")
            c.execute("DELETE FROM watch_snapshots")

    def test_snapshot_round_trip_via_adapter(self):
        snap = bot.watch_snapshot_store(
            "x.example", build_v1("x.example"),
            now=1234.5)
        self.assertEqual(snap["score"], 80)
        got = bot.watch_snapshots_for("x.example", 2)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["ts"], 1234.5)
        self.assertEqual(got[0]["findings"],
                         snap["findings"])
        self.assertEqual(
            bot.watch_last_check_ts("x.example"), 1234.5)
        self.assertIsNone(
            bot.watch_last_check_ts("absent.example"))

    def test_run_check_baseline_then_diff(self):
        snap1, diff1 = bot.watch_run_check(
            "x.example", build=build_v1, now=1000.0)
        self.assertIsNone(diff1)
        snap2, diff2 = bot.watch_run_check(
            "x.example", build=build_v2, now=2000.0)
        self.assertEqual(diff2["score_delta"], -15)
        self.assertEqual(len(diff2["added"]), 1)
        self.assertEqual(len(diff2["resolved"]), 1)
        card = bot.watch_diff_card("x.example", diff2)
        self.assertIn("80 ← 65", card)
        self.assertIn("نتائج جديدة", card)
        self.assertIn("نتائج اختفت", card)


class TestWatchRegister(unittest.TestCase):

    def setUp(self):
        with bot.db() as c:
            c.execute("DELETE FROM watches")
            c.execute("DELETE FROM watch_snapshots")

    def test_baseline_flow(self):
        card = bot.watch_register_card(
            USER, "x.example", build=build_v1, now=1000.0)
        self.assertIn("لقطة الأساس", card)
        self.assertIn("درجة الأساس: 80/100", card)
        self.assertIn(
            "الفحص التلقائي يجري عند نشاط الخدمة؛ "
            "والفحص اليدوي بـ /watchcheck فوري دائماً",
            card)
        self.assertIsNotNone(bot.watch_get(USER,
                                           "x.example"))
        snaps = bot.watch_snapshots_for("x.example", 5)
        self.assertEqual(len(snaps), 1)

    def test_duplicate_registration_no_new_snapshot(self):
        bot.watch_register_card(USER, "x.example",
                                build=build_v1, now=1000.0)
        card = bot.watch_register_card(
            USER, "x.example", build=build_v2, now=2000.0)
        self.assertIn("مسجّل في رادارك أصلاً", card)
        self.assertEqual(
            len(bot.watch_snapshots_for("x.example", 5)),
            1)

    def test_bound_five(self):
        for i in range(5):
            bot.watch_register_card(
                USER, f"d{i}.example", build=build_v1,
                now=1000.0)
        card = bot.watch_register_card(
            USER, "six.example", build=build_v1,
            now=1000.0)
        self.assertIn("بلغت حدّ الرادار", card)
        self.assertIsNone(bot.watch_get(USER,
                                        "six.example"))
        # another user is unaffected
        card2 = bot.watch_register_card(
            OTHER, "six.example", build=build_v1,
            now=1000.0)
        self.assertIn("لقطة الأساس", card2)

    def test_invalid_domain(self):
        card = bot.watch_register_card(
            USER, "not a domain!!", build=build_v1)
        self.assertTrue(card.startswith("❌"))
        self.assertEqual(bot.watch_list_for(USER), [])

    def test_check_card_requires_registration(self):
        card = bot.watch_check_card(
            USER, "x.example", build=build_v1, now=1.0)
        self.assertIn("ليس في رادارك", card)

    def test_check_card_diff(self):
        bot.watch_register_card(USER, "x.example",
                                build=build_v1, now=1000.0)
        card = bot.watch_check_card(
            USER, "x.example", build=build_v2, now=2000.0)
        self.assertIn("80 ← 65", card)

    def test_remove(self):
        bot.watch_register_card(USER, "x.example",
                                build=build_v1, now=1000.0)
        self.assertTrue(bot.watch_remove(USER,
                                         "x.example"))
        self.assertFalse(bot.watch_remove(USER,
                                          "x.example"))
        self.assertIsNone(bot.watch_get(USER,
                                        "x.example"))


class TestWatchDue(unittest.TestCase):

    def setUp(self):
        with bot.db() as c:
            c.execute("DELETE FROM watches")
            c.execute("DELETE FROM watch_snapshots")

    def _register_row(self, uid, domain, created,
                      interval=24.0):
        with bot.db() as c:
            c.execute(
                "INSERT INTO watches (user_id, domain,"
                " created_ts, interval_hours)"
                " VALUES (?,?,?,?)",
                (uid, domain, created, interval))

    def test_due_by_snapshot_age(self):
        self._register_row(USER, "x.example", 0.0)
        bot.watch_snapshot_store(
            "x.example", build_v1("x.example"), now=1000.0)
        self.assertEqual(bot.watch_due(now=1000.0 + 3600),
                         [])
        due = bot.watch_due(now=1000.0 + 25 * 3600)
        self.assertEqual(due, [(USER, "x.example")])

    def test_due_by_registration_without_snapshot(self):
        self._register_row(USER, "y.example", 500.0)
        self.assertEqual(bot.watch_due(now=500.0 + 3600),
                         [])
        self.assertEqual(
            bot.watch_due(now=500.0 + 24 * 3600),
            [(USER, "y.example")])

    def test_run_due_alerts_only_on_change(self):
        self._register_row(USER, "x.example", 0.0)
        bot.watch_snapshot_store(
            "x.example", build_v1("x.example"), now=1000.0)
        sent = []
        results = bot.watch_run_due(
            [(USER, "x.example")], build=build_v2,
            now=2000.0,
            notify=lambda uid, card: sent.append(
                (uid, card)))
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][0], USER)
        self.assertIn("تنبيه تغيّر", sent[0][1])
        self.assertEqual(results["x.example"]
                         ["score_delta"], -15)
        # second run with the same build: no change,
        # no alert
        sent.clear()
        bot.watch_run_due(
            [(USER, "x.example")], build=build_v2,
            now=3000.0,
            notify=lambda uid, card: sent.append(
                (uid, card)))
        self.assertEqual(sent, [])


class TestWatchHandlers(unittest.TestCase):

    def setUp(self):
        with bot.db() as c:
            c.execute("DELETE FROM watches")
            c.execute("DELETE FROM watch_snapshots")
        bot.STATE.pop(CHAT, None)
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long
        bot.send = lambda cid, text, markup=None: \
            self.sent.append((cid, text))
        bot.send_long = lambda cid, text, markup=None: \
            self.sent.append((cid, text))

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long

    def msg(self, text, uid=USER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid}, "text": text}

    def test_command_with_inline_arg_registers(self):
        with mock.patch.object(
                bot, "watch_register_card",
                wraps=bot.watch_register_card) as m:
            with mock.patch.object(
                    bot, "exposure_build",
                    side_effect=lambda d, deps=None:
                    build_v1(d)):
                bot.handle_message(
                    self.msg("/watch x.example"))
        self.assertTrue(m.called)
        texts = [t for _c, t in self.sent]
        self.assertTrue(any("لقطة الأساس" in t
                            for t in texts))

    def test_command_alone_sets_state(self):
        bot.handle_message(self.msg("/watch"))
        self.assertEqual(
            bot.STATE[CHAT]["step"], "watch_await_domain")

    def test_watchlist_card(self):
        bot.watch_register_card(USER, "x.example",
                                build=build_v1, now=1000.0)
        self.sent.clear()
        bot.handle_message(self.msg("/watchlist"))
        texts = [t for _c, t in self.sent]
        self.assertTrue(any("x.example" in t
                            and "80/100" in t
                            for t in texts))

    def test_watchremove_inline(self):
        bot.watch_register_card(USER, "x.example",
                                build=build_v1, now=1000.0)
        bot.handle_message(
            self.msg("/watchremove x.example"))
        self.assertIsNone(bot.watch_get(USER,
                                        "x.example"))

    def test_watch_button_sets_state(self):
        cb = {"id": "q1", "data": "watch_card",
              "from": {"id": USER},
              "message": {"chat": {"id": CHAT}}}
        with mock.patch.object(bot, "tg",
                               return_value={"ok": True}):
            bot.handle_callback(cb)
        self.assertEqual(
            bot.STATE[CHAT]["step"], "watch_await_domain")

    def test_version_pin(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")


if __name__ == "__main__":
    unittest.main()
