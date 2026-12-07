"""Tests for bot v12.59 — «فحص حساب تواصل» (/social).

Parser matrix per platform; identity interpreters
against recorded payloads (TikTok/X/Instagram/
Facebook oEmbed + t.me preview pages, measured
live 2026-12-02); the contacts mask rules; the
XposedOrNot leg at its current api. host
(breached / clean / down); the handle-in-leaks leg
over the existing collectors' fakes; two full-card
fixtures whose every line is hand-computed; and
the handler flow incl. the optional-email step.
"""
import json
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

CHAT = 777901
USER = 555901

# ---- recorded payload shapes (measured live) ----
TT_FOUND = json.dumps({
    "version": "1.0", "type": "rich",
    "title": "TikTok's Creator Profile",
    "author_url": "https://www.tiktok.com/@tiktok",
    "author_name": "TikTok"})
TT_MISSING = '{"message":"Something went wrong","code":400}'
X_FOUND = json.dumps({
    "url": "https://x.com/X", "title": "",
    "type": "rich", "provider_name": "X"})
IG_FOUND = json.dumps({
    "version": "1.0", "provider_name": "Instagram",
    "type": "rich", "html": "<blockquote>x</blockquote>"})
IG_MISSING = json.dumps({"error": {
    "message": "The requested resource does not exist",
    "type": "OAuthException", "code": 24}})
IG_OTHER_ERR = json.dumps({"error": {
    "message": "other", "type": "OAuthException",
    "code": 100}})
FB_FOUND = json.dumps({
    "provider_url": "https://www.facebook.com",
    "provider_name": "Facebook",
    "html": "<div id=\"fb-root\"></div>"})
FB_MISSING = json.dumps({"error": {
    "message": "(#100) Invalid parameter",
    "type": "OAuthException", "code": 100}})
TG_FOUND_HTML = (
    '<html><head>'
    '<meta property="og:title" content="Student Channel">'
    '<meta property="og:description" content="'
    'Reach me at student.mail77@gmail.com or '
    '+967 700 123 456 for work">'
    '</head><body><div class="tgme_page_title">'
    '</div></body></html>')
TG_MISSING_HTML = (
    '<html><head>'
    '<meta property="og:title" content="'
    'Telegram: Contact @zzqx">'
    '<meta property="og:description" content="">'
    '</head><body><a>Send Message</a></body></html>')
XON_BREACHED = json.dumps({
    "breaches": [["Adobe", "LinkedIn", "Canva"]],
    "email": "student.mail77@gmail.com",
    "status": "success"})
XON_CLEAN = '{"Error":"Not found","email":null}'


def fetch_of(table, default=(500, "")):
    def _fetch(url):
        for key, val in table.items():
            if key in url:
                if isinstance(val, Exception):
                    raise val
                return val
        return default
    return _fetch


def parsed(platform, handle, url=None):
    return bot.social_parse(url) if url else {
        "platform": platform, "handle": handle,
        "url": bot.social_profile_url(platform, handle),
        "label": bot._SOCIAL_LABELS[platform],
        "searchable": not (platform == "facebook"
                           and handle.isdigit())}


class TestSocialParse(unittest.TestCase):

    def check(self, text, platform, handle):
        p = bot.social_parse(text)
        self.assertIsNotNone(p, text)
        self.assertEqual(p["platform"], platform)
        self.assertEqual(p["handle"], handle)
        return p

    def test_instagram(self):
        self.check("https://www.instagram.com/nasa/",
                   "instagram", "nasa")
        self.check("instagram.com/nasa/reels/",
                   "instagram", "nasa")
        self.check("https://m.instagram.com/nasa"
                   "?hl=en", "instagram", "nasa")

    def test_facebook(self):
        self.check("https://www.facebook.com/facebook",
                   "facebook", "facebook")
        p = self.check(
            "https://www.facebook.com/profile.php"
            "?id=100012345", "facebook", "100012345")
        self.assertFalse(p["searchable"])
        self.check("https://m.facebook.com/zuck/"
                   "posts/123", "facebook", "zuck")

    def test_x(self):
        self.check("https://x.com/X", "x", "X")
        self.check("https://twitter.com/X/status/1",
                   "x", "X")

    def test_tiktok(self):
        self.check("https://www.tiktok.com/@tiktok",
                   "tiktok", "tiktok")
        self.check("https://www.tiktok.com/@tiktok"
                   "/video/7300000000000000000",
                   "tiktok", "tiktok")

    def test_telegram(self):
        self.check("https://t.me/telegram",
                   "telegram", "telegram")
        self.check("https://t.me/s/durov",
                   "telegram", "durov")

    def test_youtube(self):
        self.check("https://www.youtube.com/@YouTube",
                   "youtube", "YouTube")
        self.check("https://www.youtube.com/channel/"
                   "UCBR8-60-B28hp2BmDPdntcQ",
                   "youtube", "UCBR8-60-B28hp2BmDPdntcQ")

    def test_snapchat(self):
        self.check("https://www.snapchat.com/add/"
                   "snapchat", "snapchat", "snapchat")

    def test_rejections(self):
        for bad in (
                "https://example.com/nasa",
                "https://www.instagram.com/p/Cabc123/",
                "https://www.instagram.com/reels/Cx/",
                "https://www.youtube.com/watch?v=abc",
                "https://www.youtube.com/shorts/abc",
                "https://t.me/joinchat/AAAAAEabc",
                "https://x.com/home",
                "https://www.facebook.com/watch",
                "https://www.tiktok.com/t/ZTRabc/",
                "https://www.snapchat.com/discover/x",
                "not a url at all",
                ""):
            self.assertIsNone(bot.social_parse(bad),
                              bad)


class TestSocialIdentity(unittest.TestCase):

    def test_tiktok_found_and_missing(self):
        p = parsed("tiktok", "tiktok")
        d = bot.social_identity(
            p, fetch=fetch_of({"oembed": (200, TT_FOUND)}))
        self.assertEqual(d["state"], "found")
        self.assertEqual(d["name"], "TikTok")
        d = bot.social_identity(
            p, fetch=fetch_of({"oembed": (400, TT_MISSING)}))
        self.assertEqual(d["state"], "not_found")

    def test_x_found_and_missing(self):
        p = parsed("x", "X")
        d = bot.social_identity(
            p, fetch=fetch_of({"oembed": (200, X_FOUND)}))
        self.assertEqual(d["state"], "found")
        d = bot.social_identity(
            p, fetch=fetch_of({"oembed": (404, "<html>")}))
        self.assertEqual(d["state"], "not_found")

    def test_instagram(self):
        p = parsed("instagram", "nasa")
        d = bot.social_identity(
            p, fetch=fetch_of({"oembed": (200, IG_FOUND)}))
        self.assertEqual(d["state"], "found")
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"oembed": (400, IG_MISSING)}))
        self.assertEqual(d["state"], "not_found")
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"oembed": (400, IG_OTHER_ERR)}))
        self.assertEqual(d["state"], "unknown")

    def test_facebook(self):
        p = parsed("facebook", "facebook")
        d = bot.social_identity(
            p, fetch=fetch_of({"oembed": (200, FB_FOUND)}))
        self.assertEqual(d["state"], "found")
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"oembed": (400, FB_MISSING)}))
        self.assertEqual(d["state"], "not_found")

    def test_telegram(self):
        p = parsed("telegram", "telegram")
        d = bot.social_identity(
            p, fetch=fetch_of({"t.me": (200, TG_FOUND_HTML)}))
        self.assertEqual(d["state"], "found")
        self.assertEqual(d["name"], "Student Channel")
        self.assertTrue(any("gmail" in t
                            for t in d["texts"]))
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"t.me": (200, TG_MISSING_HTML)}))
        self.assertEqual(d["state"], "not_found")

    def test_transport_failure_is_unknown(self):
        p = parsed("tiktok", "tiktok")
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"oembed": RuntimeError("boom")}))
        self.assertEqual(d["state"], "unknown")

    def test_snapchat_never_fetches_youtube_by_page(self):
        # v12.99: YouTube was WIRED by channel-page
        # status (200 real / 404 missing, measured
        # 2026-12-07); Snapchat remains unwireable
        # and must never fetch at all.
        calls = []

        def spy(url):
            calls.append(url)
            return 200, "{}"
        d = bot.social_identity(
            parsed("snapchat", "snap"), fetch=spy)
        self.assertEqual(d["state"], "unknown")
        self.assertEqual(calls, [])
        p = parsed("youtube", "YouTube")
        d = bot.social_identity(
            p, fetch=fetch_of({"youtube.com/@":
                                (200, "<html>")}))
        self.assertEqual(d["state"], "found")
        d = bot.social_identity(
            p, fetch=fetch_of({"youtube.com/@":
                                (404, "<html>")}))
        self.assertEqual(d["state"], "not_found")


class TestSocialContacts(unittest.TestCase):

    def test_mask_and_dedupe(self):
        c = bot.social_contacts(
            ["mail student.mail77@gmail.com and "
             "STUDENT.MAIL77@gmail.com again"])
        self.assertEqual(c["masked"], ["st…@gmail.com"])
        self.assertEqual(c["emails"],
                         ["student.mail77@gmail.com"])

    def test_phone_presence_only(self):
        c = bot.social_contacts(
            ["call +967 700 123 456"])
        self.assertTrue(c["phone"])
        c = bot.social_contacts(
            ["since 2024-01-15, 100K followers"])
        self.assertFalse(c["phone"])

    def test_mask_short_local(self):
        self.assertEqual(bot.social_mask_email("a@b.co"),
                         "a…@b.co")


class TestSocialXon(unittest.TestCase):

    def test_breached(self):
        d = bot.social_xon_check(
            "student.mail77@gmail.com",
            fetch=fetch_of({"check-email":
                            (200, XON_BREACHED)}))
        self.assertEqual(d["state"], "breached")
        self.assertEqual(d["count"], 3)
        self.assertEqual(d["names"],
                         ["Adobe", "LinkedIn", "Canva"])

    def test_clean(self):
        d = bot.social_xon_check(
            "nobody@example.com",
            fetch=fetch_of({"check-email":
                            (200, XON_CLEAN)}))
        self.assertEqual(d["state"], "clean")

    def test_down(self):
        d = bot.social_xon_check(
            "a@b.co", fetch=fetch_of(
                {"check-email": (503, "oops")}))
        self.assertEqual(d["state"], "down")
        d = bot.social_xon_check(
            "a@b.co", fetch=fetch_of(
                {"check-email": RuntimeError("x")}))
        self.assertEqual(d["state"], "down")


def pastes_hit(query):
    return ([{"source": "GitHub Gists",
              "where": "لصقة 1", "date": None,
              "type": "GitHub Token",
              "severity": bot._SEV_HIGH,
              "masked": "ghp_…cdef", "fix": "أبطله"}],
            {"psbdmp": True, "GitHub Gists": True},
            [])


def pastes_zero(query):
    return ([], {"psbdmp": True, "GitHub Gists": True},
            [])


def gh_zero_partial(query):
    return ([], {"Sourcegraph": True,
                 "grep.app": False})


def gh_zero(query):
    return ([], {"Sourcegraph": True,
                 "grep.app": True})


class TestSocialFullCards(unittest.TestCase):

    def collect_dirty(self):
        p = parsed("telegram", "studentchan")
        return bot.social_collect(
            p,
            fetch=fetch_of({"t.me": (200, TG_FOUND_HTML)}),
            xon_fetch=fetch_of(
                {"check-email": (200, XON_BREACHED)}),
            pastes_fn=pastes_hit, gh_fn=gh_zero_partial)

    def test_dirty_card_every_line(self):
        card = bot.social_card(self.collect_dirty())
        # concept + verdict (breached + typed hit)
        self.assertIn("رابط الحساب وحده لا يكشف "
                      "كلمة المرور", card)
        self.assertIn("🔴 خطر مرتفع", card)
        # identity with the public name
        self.assertIn("أكّدت المنصة وجود الحساب",
                      card)
        self.assertIn("Student Channel", card)
        # exposed contacts: masked only, never raw
        self.assertIn("بريد معلن: st…@gmail.com",
                      card)
        self.assertNotIn("student.mail77@gmail.com",
                         card)
        self.assertIn("رقم هاتف معلن علناً", card)
        # breach leg: count + names, source labelled
        self.assertIn("حسب قاعدة XposedOrNot", card)
        self.assertIn("ظهر في 3 تسرّباً", card)
        self.assertIn("Adobe", card)
        # leaks leg counts (1 typed from pastes)
        self.assertIn("1 نتيجة بأنماط أسرار معروفة "
                      "و0 ذِكراً فقط", card)
        # failed leg named (grep.app)
        self.assertIn("فهرس الكود grep.app", card)
        # hygiene tied to findings
        self.assertIn("انقل البريد المعلن", card)
        self.assertIn("غيّر كلمة مرور هذا البريد",
                      card)
        self.assertIn("معرّفك مذكور في مواد تسرّب",
                      card)
        # password handoff
        self.assertIn("/pwned", card)
        self.assertIn("k-anonymity", card)

    def test_clean_card(self):
        # v12.99: the stub must discriminate — the
        # similar-names leg probes variants of the
        # handle through the same oEmbed endpoint,
        # and a blanket-200 stub would "find" them
        # all. Only the exact @tiktok URL is found;
        # every other oEmbed query is a 400.
        def tt_fetch(url):
            if url.endswith("%40tiktok"):
                return 200, TT_FOUND
            if "oembed" in url:
                return 400, TT_MISSING
            return 500, ""
        p = parsed("tiktok", "tiktok")
        d = bot.social_collect(
            p, fetch=tt_fetch,
            pastes_fn=pastes_zero, gh_fn=gh_zero)
        card = bot.social_card(d)
        self.assertIn("🟢 نظيف في حدود المقاس", card)
        self.assertIn("TikTok", card)
        self.assertIn("لا بريد ولا رقم هاتف", card)
        self.assertIn("لا ذِكر للمعرّف", card)
        self.assertNotIn("أرجل لم تُقَس", card)
        # standard hygiene trio on a clean card
        self.assertIn("كلمة مرور فريدة لكل حساب",
                      card)
        self.assertIn("التحقق بخطوتين", card)

    def test_not_found_card(self):
        p = parsed("tiktok", "zzqx")
        d = bot.social_collect(
            p,
            fetch=fetch_of({"oembed":
                            (400, TT_MISSING)}),
            pastes_fn=pastes_zero, gh_fn=gh_zero)
        card = bot.social_card(d)
        self.assertIn("⚪ الحساب غير موجود", card)
        self.assertIn("المنصة تنفي وجود حساب", card)

    def test_youtube_wired_by_page_status(self):
        # v12.99: the channel page itself now
        # discriminates (200 real / 404 missing).
        p = parsed("youtube", "YouTube")
        d = bot.social_collect(
            p, fetch=fetch_of({"youtube.com/@":
                                (200, "<html>")}),
            pastes_fn=pastes_zero, gh_fn=gh_zero)
        card = bot.social_card(d)
        self.assertIn("أكّدت المنصة وجود الحساب",
                      card)
        d = bot.social_collect(
            p, fetch=fetch_of({"youtube.com/@":
                                (404, "<html>")}),
            pastes_fn=pastes_zero, gh_fn=gh_zero)
        card = bot.social_card(d)
        self.assertIn("⚪ الحساب غير موجود", card)


class TestSocialLookupFlow(unittest.TestCase):

    def test_unsupported(self):
        card, follow = bot.social_card_lookup(
            "https://example.com/x")
        self.assertIn("المنصات المدعومة", card)
        self.assertIsNone(follow)

    def test_followup_offered_without_email(self):
        card, follow = bot.social_card_lookup(
            "https://www.tiktok.com/@tiktok",
            fetch=fetch_of({"oembed": (200, TT_FOUND)}),
            pastes_fn=pastes_zero, gh_fn=gh_zero)
        self.assertIsNotNone(follow)
        self.assertIn("اختياري", card)

    def test_no_followup_when_email_found(self):
        card, follow = bot.social_card_lookup(
            "https://t.me/studentchan",
            fetch=fetch_of({"t.me": (200, TG_FOUND_HTML)}),
            xon_fetch=fetch_of(
                {"check-email": (200, XON_BREACHED)}),
            pastes_fn=pastes_zero, gh_fn=gh_zero)
        self.assertIsNone(follow)
        self.assertNotIn("اختياري", card)

    def test_email_card_paths(self):
        card = bot.social_email_card(
            "student.mail77@gmail.com",
            fetch=fetch_of({"check-email":
                            (200, XON_BREACHED)}))
        self.assertIn("ظهر بريدك في 3 تسرّباً", card)
        self.assertIn("st…@gmail.com", card)
        self.assertNotIn("student.mail77@gmail.com",
                         card)
        card = bot.social_email_card(
            "nobody@example.com",
            fetch=fetch_of({"check-email":
                            (200, XON_CLEAN)}))
        self.assertIn("لم يظهر البريد في القاعدة",
                      card)
        self.assertIn("لا يثبت أنه لم يتسرّب قط",
                      card)
        card = bot.social_email_card(
            "a@b.co", fetch=fetch_of(
                {"check-email": (503, "")}))
        self.assertIn("تعذّر الوصول", card)
        card = bot.social_email_card("not-an-email")
        self.assertIn("ليس بريداً صالحاً", card)


class TestSocialHandlers(unittest.TestCase):

    def setUp(self):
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
        bot.STATE.pop(CHAT, None)

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_command_then_url_then_skip(self):
        fake_parsed = parsed("tiktok", "tiktok")
        with mock.patch.object(
                bot, "social_card_lookup",
                return_value=("CARD", fake_parsed)):
            bot.handle_message(
                {"chat": {"id": CHAT},
                 "from": {"id": USER},
                 "text": "/social"})
            self.assertTrue(any("فحص حساب تواصل"
                                in t
                                for t in self.texts()))
            bot.handle_message(
                {"chat": {"id": CHAT},
                 "from": {"id": USER},
                 "text": "https://www.tiktok.com/"
                         "@tiktok"})
            self.assertIn("CARD", self.texts())
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "social_await_email")
        bot.handle_message(
            {"chat": {"id": CHAT},
             "from": {"id": USER}, "text": "تخطي"})
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any("انتهى" in t
                            for t in self.texts()))

    def test_email_step(self):
        bot.STATE[CHAT] = {"step": "social_await_email",
                           "platform": "tiktok",
                           "handle": "tiktok"}
        with mock.patch.object(
                bot, "social_email_card",
                return_value="EMAILCARD") as m:
            bot.handle_message(
                {"chat": {"id": CHAT},
                 "from": {"id": USER},
                 "text": "me@example.com"})
        m.assert_called_once()
        self.assertIn("EMAILCARD", self.texts())
        self.assertNotIn(CHAT, bot.STATE)

    def test_button_flow(self):
        cb = {"id": "q1", "data": "social_card",
              "from": {"id": USER},
              "message": {"chat": {"id": CHAT}}}
        with mock.patch.object(bot, "tg",
                               return_value={"ok": True}):
            bot.handle_callback(cb)
        self.assertTrue(any("فحص حساب تواصل" in t
                            for t in self.texts()))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "social_await_url")

    def test_version_pin(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")


if __name__ == "__main__":
    unittest.main()
