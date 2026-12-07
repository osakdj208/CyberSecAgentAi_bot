"""Tests for bot v12.53 — «درع المجتمع» (/report).

Submission -> PENDING -> admin approve/reject via
the production decision function and callback
wrapper, the published normalization (www /
trailing slash / case / default port / query
variants all collapse to one key), the reject
path leaving no entry, reporter privacy in the
public list, and the /link integration: the
shield line appears for a variant of an approved
URL, the verdict floors at caution, and rises to
danger only with the link's own deception flag.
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

USER = 555301
OTHER = 555302
CHAT = 777301
ADMIN = bot.ADMIN_ID


def clean_tables():
    with bot.db() as c:
        c.execute("DELETE FROM shield_reports")
        c.execute("DELETE FROM shield_entries")


class TestShieldNormalize(unittest.TestCase):

    def test_variants_collapse(self):
        base = bot.shield_normalize_key(
            "https://evil.example.com/login")
        for variant in (
                "http://evil.example.com/login",
                "https://www.evil.example.com/login",
                "https://EVIL.example.com/login/",
                "https://evil.example.com:443/login",
                "http://evil.example.com:80/login",
                "evil.example.com/login",
                "https://evil.example.com/login?x=1#y"):
            self.assertEqual(
                bot.shield_normalize_key(variant), base,
                variant)

    def test_distinct_paths_stay_distinct(self):
        self.assertNotEqual(
            bot.shield_normalize_key(
                "https://a.example/login"),
            bot.shield_normalize_key(
                "https://a.example/Login"))
        self.assertNotEqual(
            bot.shield_normalize_key(
                "https://a.example:8443/x"),
            bot.shield_normalize_key(
                "https://a.example/x"))

    def test_unusable_urls(self):
        self.assertIsNone(bot.shield_normalize_key(""))
        self.assertIsNone(
            bot.shield_normalize_key("not a url"))
        self.assertIsNone(
            bot.shield_normalize_key("ftp://a.example/x"))


class TestShieldFlow(unittest.TestCase):

    def setUp(self):
        clean_tables()
        self.notes = []
        self.notify = lambda cid, text, markup=None: \
            self.notes.append((cid, text, markup))

    def test_submit_pending_then_approve(self):
        rid, key = bot.shield_submit(
            USER, "https://www.evil.example.com/login/",
            "وصلني بالواتساب", now=1000.0)
        self.assertIsNotNone(rid)
        self.assertEqual(key, "evil.example.com/login")
        rep = bot.shield_get_report(rid)
        self.assertEqual(rep["status"], "pending")
        self.assertFalse(bot.shield_match_url(
            "https://evil.example.com/login"))
        decided = bot.shield_decide(rid, True,
                                    now=2000.0)
        self.assertEqual(decided["status"], "approved")
        self.assertTrue(bot.shield_match_url(
            "http://evil.example.com/login?z=9"))
        counts = bot.shield_counts()
        self.assertEqual(counts["entries"], 1)
        self.assertEqual(counts["pending"], 0)

    def test_reject_leaves_no_entry(self):
        rid, _key = bot.shield_submit(
            USER, "https://bad.example/x", now=1000.0)
        bot.shield_decide(rid, False, now=2000.0)
        self.assertFalse(bot.shield_match_url(
            "https://bad.example/x"))
        self.assertEqual(
            bot.shield_get_report(rid)["status"],
            "rejected")
        self.assertEqual(bot.shield_counts()
                         ["entries"], 0)

    def test_double_decision_is_noop(self):
        rid, _ = bot.shield_submit(
            USER, "https://bad.example/x", now=1000.0)
        bot.shield_decide(rid, True, now=2000.0)
        self.assertIsNone(bot.shield_decide(
            rid, False, now=3000.0))
        self.assertTrue(bot.shield_match_url(
            "https://bad.example/x"))

    def test_report_card_notifies_admin_with_buttons(
            self):
        text = bot.shield_report_card(
            USER, "https://evil.example.com/login "
                  "ملاحظة هنا",
            now=1000.0, notify=self.notify)
        self.assertIn("بانتظار مراجعة الأدمن", text)
        self.assertEqual(len(self.notes), 1)
        cid, body, markup = self.notes[0]
        self.assertEqual(cid, ADMIN)
        self.assertIn("evil.example.com", body)
        datas = [b["callback_data"] for row in
                 markup["inline_keyboard"] for b in row]
        self.assertTrue(any(d.startswith("shield_ok:")
                            for d in datas))
        self.assertTrue(any(d.startswith("shield_no:")
                            for d in datas))

    def test_decision_callback_admin_only(self):
        rid, _ = bot.shield_submit(
            USER, "https://evil.example.com/login",
            now=1000.0)
        out = bot.shield_decision_callback(
            CHAT, f"shield_ok:{rid}", OTHER,
            notify=self.notify)
        self.assertIn("للأدمن فقط", out)
        self.assertEqual(bot.shield_get_report(rid)
                         ["status"], "pending")
        out = bot.shield_decision_callback(
            CHAT, f"shield_ok:{rid}", ADMIN,
            notify=self.notify)
        self.assertIn("دخل الدرع", out)
        # reporter was notified of the approval
        self.assertTrue(any(cid == USER
                            for cid, _t, _m
                            in self.notes))

    def test_public_list_hides_reporter(self):
        rid, _ = bot.shield_submit(
            USER, "https://evil.example.com/login",
            now=1000.0)
        bot.shield_decide(rid, True, now=2000.0)
        card = bot.shield_list_card(OTHER)
        self.assertIn("evil.example.com/login", card)
        self.assertNotIn(str(USER), card)
        self.assertIn("المعتمدة في الدرع: 1", card)


def _quiet_chain(url):
    return {"hops": [{"url": url, "status": 200}],
            "final_url": url, "exceeded": False,
            "error": False}


class TestShieldLinkIntegration(unittest.TestCase):

    def setUp(self):
        clean_tables()

    def _collect(self, url):
        return bot.link_collect(
            url, chain_fetch=_quiet_chain,
            rdap_lookup=lambda d: None,
            blocklists_lookup=lambda d: None,
            tls_lookup=lambda h: {"ok": True,
                                  "verify": True})

    def test_no_shield_no_flag(self):
        res = self._collect("https://plain.example.com/")
        self.assertNotIn(
            "shield_listed",
            {f["id"] for f in res["flags"]})

    def test_shield_floors_verdict_at_caution(self):
        rid, _ = bot.shield_submit(
            USER, "https://plain.example.com/", now=1.0)
        bot.shield_decide(rid, True, now=2.0)
        res = self._collect(
            "http://www.plain.example.com")
        flag = [f for f in res["flags"]
                if f["id"] == "shield_listed"]
        self.assertEqual(len(flag), 1)
        self.assertEqual(
            flag[0]["text"],
            "🛡️ مُبلَّغ ومُعتمد في درع المجتمع")
        self.assertEqual(res["verdict"], "caution")

    def test_shield_plus_deception_is_danger(self):
        rid, _ = bot.shield_submit(
            USER, "https://paypa1.com/login",
            now=1.0)
        bot.shield_decide(rid, True, now=2.0)
        res = self._collect(
            "https://paypa1.com/login")
        self.assertIn(
            "brand_lookalike",
            {f["id"] for f in res["flags"]})
        self.assertEqual(res["verdict"], "danger")
        card = bot.link_card_lookup(
            "https://paypa1.com/login",
            chain_fetch=_quiet_chain,
            rdap_lookup=lambda d: None,
            blocklists_lookup=lambda d: None,
            tls_lookup=lambda h: {"ok": True,
                                  "verify": True})
        self.assertIn("🛡️ مُبلَّغ ومُعتمد في درع "
                      "المجتمع", card)


class TestShieldHandlers(unittest.TestCase):

    def setUp(self):
        clean_tables()
        bot.STATE.pop(CHAT, None)
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long
        bot.send = lambda cid, text, markup=None: \
            self.sent.append((cid, text, markup))
        bot.send_long = lambda cid, text, markup=None: \
            self.sent.append((cid, text, markup))

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long

    def msg(self, text, uid=USER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid}, "text": text}

    def test_report_command_prompts_then_submits(self):
        bot.handle_message(self.msg("/report"))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "report_await_url")
        self.sent.clear()
        bot.handle_message(self.msg(
            "https://evil.example.com/login وصلتني"))
        counts = bot.shield_counts()
        self.assertEqual(counts["pending"], 1)
        # admin got the review card (his chat id)
        self.assertTrue(any(cid == ADMIN
                            for cid, _t, _m in self.sent))

    def test_shield_command_shows_list(self):
        rid, _ = bot.shield_submit(
            USER, "https://evil.example.com/login",
            now=1.0)
        bot.shield_decide(rid, True, now=2.0)
        self.sent.clear()
        bot.handle_message(self.msg("/shield"))
        texts = [t for _c, t, _m in self.sent]
        self.assertTrue(any("evil.example.com/login"
                            in t for t in texts))

    def test_callback_route(self):
        rid, _ = bot.shield_submit(
            USER, "https://evil.example.com/login",
            now=1.0)
        cb = {"id": "q9", "data": f"shield_ok:{rid}",
              "from": {"id": ADMIN},
              "message": {"chat": {"id": CHAT}}}
        with mock.patch.object(bot, "tg",
                               return_value={"ok": True}):
            bot.handle_callback(cb)
        self.assertTrue(bot.shield_match_url(
            "https://evil.example.com/login"))

    def test_version_pin(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")


if __name__ == "__main__":
    unittest.main()
