"""Tests for bot v12.77 — «🍪 مدقق الجلسات
والكوكيز + 🔐 مقيّم قوة كلمات المرور»
(/cookies + /pwcheck).

Two LOCAL analyzers, both pure functions of
what the user pastes: the cookie auditor
grades pasted Set-Cookie lines attribute by
attribute against the published rules (a
fully-flagged cookie is clean; a bare
session cookie earns exactly the two high
notes + the SameSite medium; SameSite=None
without Secure is flagged, with Secure it
is clean; Path=/ and >30-day session
lifetimes are noted; values never appear),
and the password estimator grades patterns
by the published formula with hand-computed
fixtures (a common password = grade 0 with
a stubbed breach hit; a long random
passphrase = grade 4; the keyboard-walk,
repeat, periodic and year penalties each
fire exactly). The privacy suite proves
the doctrine: an adapter spy sees ZERO
statements on both card paths, /cookies
renders with the network poisoned, and a
submitted password appears in no stored
row of any table and in no reply beyond
its masked form.
"""
import datetime
import hashlib
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 771001
OTHER = 771002
CHAT = 777771

UTC = datetime.timezone.utc
NOW = datetime.datetime(
    2026, 12, 7, 12, 0, tzinfo=UTC).timestamp()

SECRET_VALUE = "V4LUE-SECRET-7788"
SYNTH_PW = "Synth!Passw0rd-TEST-9911"


def hibp_body_for(password, count):
    digest = hashlib.sha1(
        password.encode("utf-8")).hexdigest().upper()
    return (f"{digest[5:]}:{count}\n"
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:7\n")


class CookieParseTests(unittest.TestCase):

    def test_session_name_patterns(self):
        for name in ("sessionid", "PHPSESSID",
                     "connect.sid", "auth_token",
                     "remember_me", "JSESSIONID",
                     "ASP.NET_SessionId", "jwt",
                     "my_sid"):
            self.assertTrue(
                bot._cookie_session_like(name), name)
        for name in ("prefs", "lang", "_ga",
                     "theme", "cart_count"):
            self.assertFalse(
                bot._cookie_session_like(name), name)

    def test_parse_drops_value(self):
        rec = bot._cookie_parse(
            "Set-Cookie: sessionid=" + SECRET_VALUE +
            "; HttpOnly; Secure; SameSite=Lax")
        self.assertEqual(rec["name"], "sessionid")
        self.assertTrue(rec["httponly"])
        self.assertTrue(rec["secure"])
        self.assertEqual(rec["samesite"], "Lax")
        self.assertNotIn(SECRET_VALUE, str(rec))

    def test_expires_parse(self):
        ts = bot._cookie_expires_ts(
            "Mon, 01 Mar 2027 00:00:00 GMT")
        self.assertEqual(
            ts, datetime.datetime(
                2027, 3, 1,
                tzinfo=UTC).timestamp())
        self.assertIsNone(
            bot._cookie_expires_ts("not a date"))
        self.assertIsNone(
            bot._cookie_expires_ts(""))


class CookieCardTests(unittest.TestCase):

    def test_fully_flagged_cookie_is_clean(self):
        card = bot.cookies_card(
            "Set-Cookie: sessionid=x; HttpOnly; "
            "Secure; SameSite=Lax; Path=/app",
            now=NOW)
        self.assertIn("✅ سليم", card)
        self.assertIn("من أصل 1 كوكي: 1 سليم، 0",
                      card)

    def test_bare_session_cookie_exact_notes(self):
        card = bot.cookies_card(
            "sessionid=" + SECRET_VALUE, now=NOW)
        self.assertIn("بلا HttpOnly", card)
        self.assertIn("بلا Secure", card)
        self.assertIn("لا سمة SameSite", card)
        self.assertIn("🔴 2 عالية", card)
        self.assertIn("🟡 1 متوسطة", card)
        self.assertIn("🔵 0 خفيفة", card)
        self.assertNotIn("✅ سليم", card)
        self.assertNotIn(SECRET_VALUE, card)

    def test_samesite_variants(self):
        strict = bot.cookies_card(
            "Set-Cookie: sessionid=x; HttpOnly; "
            "Secure; SameSite=Strict", now=NOW)
        self.assertIn("✅ سليم", strict)
        none_secure = bot.cookies_card(
            "Set-Cookie: sessionid=x; HttpOnly; "
            "Secure; SameSite=None", now=NOW)
        self.assertIn("✅ سليم", none_secure)
        none_bare = bot.cookies_card(
            "Set-Cookie: prefs=x; SameSite=None",
            now=NOW)
        self.assertIn("SameSite=None بلا Secure",
                      none_bare)
        self.assertIn("🔴 1 عالية", none_bare)
        self.assertIn("🟡 0 متوسطة", none_bare)

    def test_unknown_samesite_value(self):
        card = bot.cookies_card(
            "Set-Cookie: prefs=x; SameSite=Banana",
            now=NOW)
        self.assertIn("قيمة SameSite غير معروفة",
                      card)
        self.assertIn("🟡 1 متوسطة", card)

    def test_path_root_low_note(self):
        card = bot.cookies_card(
            "Set-Cookie: sessionid=x; HttpOnly; "
            "Secure; SameSite=Lax; Path=/",
            now=NOW)
        self.assertIn("Path=/", card)
        self.assertIn("🔵 1 خفيفة", card)
        self.assertNotIn("✅ سليم", card)

    def test_long_life_max_age(self):
        card = bot.cookies_card(
            "Set-Cookie: sessionid=x; HttpOnly; "
            "Secure; SameSite=Lax; Max-Age=7776000",
            now=NOW)
        self.assertIn("عمر طويل لكوكي جلسة", card)
        self.assertIn("نحو 90 يوماً", card)
        short = bot.cookies_card(
            "Set-Cookie: sessionid=x; HttpOnly; "
            "Secure; SameSite=Lax; Max-Age=86400",
            now=NOW)
        self.assertIn("✅ سليم", short)

    def test_long_life_expires(self):
        card = bot.cookies_card(
            "Set-Cookie: sessionid=x; HttpOnly; "
            "Secure; SameSite=Lax; "
            "Expires=Mon, 01 Mar 2027 00:00:00 GMT",
            now=NOW)
        self.assertIn("عمر طويل لكوكي جلسة", card)
        self.assertIn("نحو 83 يوماً", card)
        past = bot.cookies_card(
            "Set-Cookie: sessionid=x; HttpOnly; "
            "Secure; SameSite=Lax; "
            "Expires=Wed, 01 Jan 2025 00:00:00 GMT",
            now=NOW)
        self.assertIn("✅ سليم", past)

    def test_multiple_cookies_one_paste(self):
        paste = (
            "Set-Cookie: sessionid=" + SECRET_VALUE +
            "; HttpOnly; Secure; SameSite=Lax; "
            "Path=/app\n"
            "auth_token=zzz\n"
            "Set-Cookie: prefs=dark; SameSite=Strict")
        card = bot.cookies_card(paste, now=NOW)
        self.assertIn("من أصل 3 كوكي: 2 سليم، 1",
                      card)
        # auth_token: session-like, bare ->
        # 2 high + 1 med; sessionid + prefs
        # are both clean.
        self.assertIn("🔴 2 عالية", card)
        self.assertIn("🟡 1 متوسطة", card)
        self.assertIn("«auth_token»", card)
        self.assertIn("«prefs»", card)
        self.assertNotIn(SECRET_VALUE, card)
        self.assertNotIn("zzz", card)

    def test_bare_value_without_prefix(self):
        card = bot.cookies_card(
            "sessionid=x; HttpOnly; Secure; "
            "SameSite=Strict", now=NOW)
        self.assertIn("✅ سليم", card)

    def test_garbage_and_empty(self):
        for bad in ("", "   ",
                    "hello world this is prose"):
            card = bot.cookies_card(bad, now=NOW)
            self.assertIn("لم أجد سطر Set-Cookie",
                          card)

    def test_text_cap(self):
        card = bot.cookies_card(
            "x" * (bot._COOKIES_MAX_TEXT + 1),
            now=NOW)
        self.assertIn("أطول من الحدّ", card)

    def test_cookie_count_cap(self):
        paste = "\n".join(
            f"c{i}=x; SameSite=Lax" for i in range(21))
        card = bot.cookies_card(paste, now=NOW)
        self.assertIn("من أصل 20 كوكي", card)
        self.assertIn("و1 كوكي إضافي", card)

    def test_zero_network(self):
        with mock.patch.object(
                bot.urllib.request, "urlopen",
                side_effect=AssertionError(
                    "network!")):
            card = bot.cookies_card(
                "sessionid=x; HttpOnly", now=NOW)
        self.assertIn("مدقق الجلسات والكوكيز",
                      card)


class StrengthTests(unittest.TestCase):

    def test_common_list_sane(self):
        n = len(bot._PW_COMMON)
        self.assertGreaterEqual(n, 180)
        self.assertLessEqual(n, 220)
        for word in ("password", "123456",
                     "qwerty", "letmein"):
            self.assertIn(word, bot._PW_COMMON)

    def test_common_password_grade0(self):
        st = bot.pw_strength("password")
        self.assertEqual(st["raw"], 37)
        self.assertEqual(st["pool"], 26)
        self.assertEqual(st["bits"], 0)
        self.assertEqual(st["grade"], 0)
        self.assertEqual(
            [p for p, _t in st["penalties"]], [40])

    def test_random_passphrase_top_grade(self):
        st = bot.pw_strength("Xq7#mZ2!vR9$pL4&")
        self.assertEqual(st["raw"], 108)
        self.assertEqual(st["pool"], 112)
        self.assertEqual(st["bits"], 108)
        self.assertEqual(st["grade"], 4)
        self.assertEqual(st["penalties"], [])

    def test_keyboard_walk_penalty(self):
        st = bot.pw_strength("asdf1234")
        self.assertEqual(st["raw"], 41)
        self.assertEqual(
            [p for p, _t in st["penalties"]], [24])
        self.assertEqual(st["bits"], 17)
        self.assertEqual(st["grade"], 0)

    def test_keyboard_walk_capped_at_two(self):
        st = bot.pw_strength("asdf1234zxcv")
        self.assertEqual(
            [p for p, _t in st["penalties"]], [24])
        self.assertEqual(st["bits"], 38)
        self.assertEqual(st["grade"], 2)

    def test_common_plus_walk(self):
        st = bot.pw_strength("qwerty123")
        self.assertEqual(
            [p for p, _t in st["penalties"]],
            [40, 12])
        self.assertEqual(st["bits"], 0)

    def test_repeat_penalty(self):
        st = bot.pw_strength("aaabbbccc")
        self.assertEqual(st["raw"], 42)
        self.assertEqual(
            [p for p, _t in st["penalties"]], [8])
        self.assertEqual(st["bits"], 34)
        self.assertEqual(st["grade"], 1)

    def test_periodic_penalty(self):
        st = bot.pw_strength("abcabcabc")
        self.assertEqual(
            [p for p, _t in st["penalties"]], [16])
        self.assertEqual(st["bits"], 26)
        self.assertEqual(st["grade"], 0)

    def test_year_penalty(self):
        st = bot.pw_strength("Summer2024!")
        self.assertEqual(st["raw"], 74)
        self.assertEqual(
            [p for p, _t in st["penalties"]], [8])
        self.assertEqual(st["bits"], 66)
        self.assertEqual(st["grade"], 3)

    def test_mask(self):
        self.assertEqual(bot._pw_mask("hunter2x"),
                         "h••••")
        self.assertEqual(bot._pw_mask("x"), "•")
        self.assertEqual(bot._pw_mask(""), "•")


class PwcheckCardTests(unittest.TestCase):

    def test_common_password_breach_hit(self):
        card = bot.pwcheck_card(
            "password",
            fetch=lambda prefix: hibp_body_for(
                "password", 9545824))
        self.assertIn("الدرجة 0/4", card)
        self.assertIn("9,545,824", card)
        self.assertIn(
            "لا ترسل كلمة مرور حقيقية تستخدمها",
            card)
        self.assertIn("p•••• (8 حرفاً)", card)
        self.assertNotIn("password", card)

    def test_breach_miss(self):
        card = bot.pwcheck_card(
            "Xq7#mZ2!vR9$pL4&",
            fetch=lambda prefix: "FFFF:3\n")
        self.assertIn("الدرجة 4/4", card)
        self.assertIn("لم يظهر في قاعدة التسريبات",
                      card)

    def test_breach_unreachable(self):
        def boom(prefix):
            raise RuntimeError("down")
        card = bot.pwcheck_card(
            "Xq7#mZ2!vR9$pL4&", fetch=boom)
        self.assertIn("تعذّر الوصول إلى قاعدة",
                      card)
        self.assertIn("الدرجة 4/4", card)

    def test_masked_only_echo(self):
        probe = "Zx9!qwErTy77"
        card = bot.pwcheck_card(
            probe, fetch=lambda prefix: "FFFF:3\n")
        self.assertIn("Z•••• (12 حرفاً)", card)
        self.assertNotIn(probe, card)
        self.assertNotIn("x9!qwEr", card)

    def test_empty_and_too_long(self):
        self.assertIn("أرسل نمط",
                      bot.pwcheck_card("   "))
        self.assertIn(
            "أطول من حدّ الفحص",
            bot.pwcheck_card("a" * 201))


class _SpyConn:

    def __init__(self, real, log):
        self._real = real
        self._log = log

    def __enter__(self):
        self._real.__enter__()
        return self

    def __exit__(self, *a):
        return self._real.__exit__(*a)

    def execute(self, sql, params=()):
        self._log.append(sql)
        return self._real.execute(sql, params)


class PrivacyTests(unittest.TestCase):

    def test_zero_storage_on_both_paths(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k), log)

        with mock.patch.object(bot, "db", spy_db):
            c1 = bot.cookies_card(
                "sessionid=x; HttpOnly", now=NOW)
            c2 = bot.pwcheck_card(
                "Xq7#mZ2!vR9$pL4&",
                fetch=lambda prefix: "FFFF:3\n")
        self.assertIn("مدقق الجلسات", c1)
        self.assertIn("الدرجة 4/4", c2)
        self.assertEqual(log, [])


class HandlerTests(unittest.TestCase):

    def setUp(self):
        bot.STATE.pop(CHAT, None)
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long
        bot.send = lambda cid, text, markup=None: \
            self.sent.append((cid, text))
        bot.send_long = lambda cid, text, \
            markup=None: self.sent.append((cid, text))

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long
        bot.STATE.pop(CHAT, None)

    def msg(self, text, uid=USER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid}, "text": text}

    def texts(self):
        return [t for _c, t in self.sent]

    def test_cookies_flow(self):
        bot.handle_message(self.msg("/cookies"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "cookies_await_headers")
        self.assertIn("مدقق الجلسات والكوكيز",
                      self.texts()[-1])
        bot.handle_message(self.msg(
            "Set-Cookie: sessionid=" + SECRET_VALUE +
            "; HttpOnly; Secure; SameSite=Lax; "
            "Path=/app"))
        card = self.texts()[-1]
        self.assertIn("✅ سليم", card)
        self.assertNotIn(SECRET_VALUE, card)
        self.assertNotIn(CHAT, bot.STATE)

    def test_pwcheck_flow(self):
        bot.handle_message(self.msg("/pwcheck"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "pwcheck_await_password")
        self.assertIn(
            "لا ترسل كلمة مرور حقيقية تستخدمها",
            self.texts()[-1])
        with mock.patch.object(
                bot, "_pwned_fetch",
                side_effect=RuntimeError("down")):
            bot.handle_message(self.msg(SYNTH_PW))
        card = self.texts()[-1]
        self.assertIn("مقيّم قوة كلمات المرور",
                      card)
        self.assertIn("تعذّر الوصول إلى قاعدة",
                      card)
        self.assertNotIn(CHAT, bot.STATE)
        for t in self.texts():
            self.assertNotIn(SYNTH_PW, t)

    def test_password_in_no_stored_row(self):
        # initialise the full schema first
        # (production does this at boot);
        # then run the whole /pwcheck flow
        # and scan EVERY row of EVERY table.
        with bot.db() as c:
            c.execute("SELECT 1")
        with mock.patch.object(
                bot, "_pwned_fetch",
                side_effect=RuntimeError("down")):
            bot.handle_message(self.msg("/pwcheck"))
            bot.handle_message(self.msg(SYNTH_PW))
        # NOTE: bot.DB_PATH, not this module's
        # _DB — in a full-suite process the
        # shared bot module was imported by
        # whichever test module came first,
        # and its DB_PATH is the live file.
        conn = sqlite3.connect(bot.DB_PATH)
        try:
            tables = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table'")]
            self.assertTrue(tables)
            for name in tables:
                for row in conn.execute(
                        f"SELECT * FROM \"{name}\""):
                    self.assertNotIn(
                        SYNTH_PW, str(row),
                        f"password leaked into {name}")
        finally:
            conn.close()

    def test_pwned_route_untouched(self):
        bot.handle_message(self.msg("/pwned"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "pwned_await_password")

    def test_callbacks_and_catalog(self):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cb1", "data": "cookies_card",
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "cookies_await_headers")
            bot.handle_callback({
                "id": "cb2", "data": "pwcheck_card",
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "pwcheck_await_password")
        self.assertEqual(bot.BOT_VERSION, "v12.100")
        self.assertIn("(71) مدقق الجلسات والكوكيز",
                      bot.CATALOG_NOTE)
        self.assertIn("(72) مقيّم قوة كلمات المرور",
                      bot.CATALOG_NOTE)
        flat = [btn["callback_data"] for row in
                bot.MAIN_KB["inline_keyboard"]
                for btn in row]
        self.assertIn("cookies_card", flat)
        self.assertIn("pwcheck_card", flat)


if __name__ == "__main__":
    unittest.main()
