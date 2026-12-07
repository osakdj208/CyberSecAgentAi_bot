"""Tests for bot v12.99 — «توسيع فحص حساب تواصل»
(/social expansion).

Parser matrix for the thirteen measured platforms
+ the eleven declared ones; identity interpreters
against payloads recorded at measurement time
(2026-12-07, build egress: GitHub/Bluesky/Roblox/
Mastodon/Discord APIs, Twitch/Steam og:title,
YouTube page status); the seven merged features —
bio links graded by /link, cross-platform
fingerprint, similar names, account age, the
stranger's view with contact masking, the /100
exposure rubric hand-computed, and the WhatsApp
handoff; the never-ask line pinned at source
level; handler flows.
"""
import datetime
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

CHAT = 777902
USER = 555902

# ---- recorded payload shapes (measured live) ----
GH_REAL = json.dumps({
    "login": "torvalds", "id": 1024025,
    "html_url": "https://github.com/torvalds",
    "type": "User", "name": "Linus Torvalds",
    "company": "Linux Foundation",
    "blog": "https://torvalds-family.blogspot.com/",
    "location": "Portland, OR", "email": None,
    "bio": "Creator of Linux and Git",
    "twitter_username": None, "public_repos": 7,
    "public_gists": 0, "followers": 245242,
    "following": 0,
    "created_at": "2011-09-03T15:26:22Z"})
GH_MISSING = ('{"message":"Not Found",'
              '"documentation_url":"https://docs.'
              'github.com/rest","status":"404"}')
BSKY_REAL = json.dumps({
    "did": "did:plc:z72i7hdynmk6r22z27h6tvur",
    "handle": "bsky.app", "displayName": "Bluesky",
    "description": "official Bluesky account",
    "followersCount": 3166948, "followsCount": 11,
    "postsCount": 470,
    "createdAt": "2023-04-12T04:53:57.776Z"})
BSKY_MISSING = json.dumps({
    "error": "InvalidRequest",
    "message": "Profile not found"})
ROBLOX_REAL = json.dumps({
    "description": "Welcome to the Roblox profile!",
    "created": "2006-02-27T21:06:40.61Z",
    "isBanned": False, "id": 1, "name": "ROBLOX",
    "displayName": "ROBLOX"})
ROBLOX_MISSING = json.dumps({"errors": [{
    "code": 3,
    "message": "The user id is invalid."}]})
MASTO_REAL = json.dumps({
    "id": "1", "username": "Gargron",
    "acct": "Gargron", "display_name": "Eugen Rochko",
    "locked": False, "bot": False,
    "created_at": "2016-03-16T00:00:00.000Z",
    "note": "<p>Advisor. Site: https://zeon.co — "
            "mail me at eugen@zeon.co</p>",
    "fields": [{
        "name": "GitHub",
        "value": '<a href="https://github.com/'
                 'Gargron">github.com/Gargron</a>',
        "verified_at": "2023-02-07T23:24:40.347Z"}],
    "followers_count": 381962, "following_count": 771,
    "statuses_count": 83050,
    "url": "https://mastodon.social/@Gargron"})
MASTO_MISSING = '{"error":"Record not found"}'
TWITCH_REAL_HTML = (
    '<html><head><meta property="og:title" '
    'content="shroud - Twitch">'
    '<meta property="og:description" content="">'
    '</head><body></body></html>')
TWITCH_MISSING_HTML = (
    '<html><head><title>Twitch</title></head>'
    '<body></body></html>')
STEAM_REAL_HTML = (
    '<html><head><meta property="og:title" '
    'content="Steam Community :: gabelogannewell">'
    '</head><body></body></html>')
STEAM_ERR_HTML = (
    '<html><head><meta property="og:title" '
    'content="Steam Community :: Error">'
    '</head><body></body></html>')
DISCORD_REAL = json.dumps({
    "type": 0, "code": "discord", "expires_at": None,
    "guild": {"id": "81384788765712384",
              "name": "Discord"},
    "channel": {"id": "915878835802042428",
                "name": "announcements", "type": 0},
    "approximate_member_count": 123456,
    "approximate_presence_count": 23456,
    "inviter": {"id": "123", "username": "someone",
                "global_name": "Some One"}})
DISCORD_MISSING = json.dumps({
    "message": "Unknown Invite", "code": 10006})
XON_BREACHED = json.dumps({
    "breaches": [["Adobe", "Canva"]],
    "email": "dev.student99@gmail.com",
    "status": "success"})

GH_STUDENT = json.dumps({
    "login": "studentdev", "id": 42,
    "name": "Student Dev", "blog": "student-dev."
    "example.com",
    "bio": "Student dev — reach me at "
           "dev.student99@gmail.com or "
           "+967 700 123 456, my site "
           "https://student-dev.example.com and "
           "mirror http://insecure.example.net/x",
    "twitter_username": None, "public_repos": 3,
    "followers": 10, "following": 5,
    "created_at": "2020-01-15T08:00:00Z"})


def fetch_of(table, default=(500, "")):
    def _fetch(url):
        for key, val in table.items():
            if key in url:
                if isinstance(val, Exception):
                    raise val
                return val
        return default
    return _fetch


def parsed(platform, handle, url=None, **kw):
    if url:
        return bot.social_parse(url)
    p = {"platform": platform, "handle": handle,
         "url": bot.social_profile_url(platform,
                                       handle),
         "label": bot._SOCIAL_LABELS[platform],
         "searchable": True}
    p.update(kw)
    return p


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


def gh_zero(query):
    return ([], {"Sourcegraph": True,
                 "grep.app": True})


class TestParseNewPlatforms(unittest.TestCase):

    def check(self, text, platform, handle):
        p = bot.social_parse(text)
        self.assertIsNotNone(p, text)
        self.assertEqual(p["platform"], platform)
        self.assertEqual(p["handle"], handle)
        return p

    def test_github(self):
        self.check("https://github.com/torvalds",
                   "github", "torvalds")
        self.check("github.com/torvalds/linux",
                   "github", "torvalds")

    def test_bluesky(self):
        self.check("https://bsky.app/profile/bsky.app",
                   "bluesky", "bsky.app")
        self.check("https://bsky.app/profile/"
                   "user.bsky.social",
                   "bluesky", "user.bsky.social")

    def test_roblox_by_id(self):
        p = self.check(
            "https://www.roblox.com/users/1/profile",
            "roblox", "1")
        self.assertFalse(p["searchable"])

    def test_mastodon_any_instance(self):
        p = self.check("https://mastodon.social/"
                       "@Gargron", "mastodon", "Gargron")
        self.assertEqual(p["instance"],
                         "mastodon.social")
        p = self.check("https://fosstodon.org/@user",
                       "mastodon", "user")
        self.assertEqual(p["instance"], "fosstodon.org")

    def test_twitch(self):
        self.check("https://www.twitch.tv/shroud",
                   "twitch", "shroud")

    def test_steam_both_forms(self):
        p = self.check("https://steamcommunity.com/"
                       "id/gabelogannewell",
                       "steam", "gabelogannewell")
        self.assertTrue(p["searchable"])
        p = self.check("https://steamcommunity.com/"
                       "profiles/76561197960287930",
                       "steam", "76561197960287930")
        self.assertFalse(p["searchable"])

    def test_discord_invites(self):
        p = self.check("https://discord.gg/discord",
                       "discord", "discord")
        self.assertFalse(p["searchable"])
        self.check("https://discord.com/invite/"
                   "discord", "discord", "discord")

    def test_declared_platforms_parse(self):
        self.check("https://www.linkedin.com/in/zuck",
                   "linkedin", "zuck")
        self.check("https://www.threads.net/@zuck",
                   "threads", "zuck")
        self.check("https://medium.com/@user",
                   "medium", "user")
        self.check("https://www.pinterest.com/ideas"
                   "foryou", "pinterest", "ideasforyou")
        self.check("https://vk.com/durov", "vk",
                   "durov")
        self.check("https://www.tumblr.com/staff",
                   "tumblr", "staff")
        self.check("https://staff.tumblr.com/",
                   "tumblr", "staff")
        self.check("https://www.patreon.com/c/creator",
                   "patreon", "creator")
        self.check("https://www.quora.com/profile/"
                   "Some-One", "quora", "Some-One")
        self.check("https://vimeo.com/staff",
                   "vimeo", "staff")
        self.check("https://www.reddit.com/user/spez",
                   "reddit", "spez")
        self.check("https://old.reddit.com/u/spez",
                   "reddit", "spez")

    def test_new_rejections(self):
        for bad in (
                "https://github.com/settings",
                "https://github.com/explore",
                "https://bsky.app/search",
                "https://www.roblox.com/users/abc/"
                "profile",
                "https://steamcommunity.com/games",
                "https://discord.com/channels/1/2",
                "https://www.linkedin.com/company/"
                "microsoft",
                "https://mastodon.social/@Gargron/"
                "109876543",
                "https://www.twitch.tv/directory",
                "https://www.pinterest.com/ideas",
                "https://www.reddit.com/r/python"):
            self.assertIsNone(bot.social_parse(bad),
                              bad)


class TestNewIdentityLegs(unittest.TestCase):

    def test_github(self):
        p = parsed("github", "torvalds")
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"api.github.com": (200, GH_REAL)}))
        self.assertEqual(d["state"], "found")
        self.assertEqual(d["name"], "Linus Torvalds")
        prof = d["profile"]
        self.assertEqual(prof["created"],
                         "2011-09-03T15:26:22Z")
        self.assertEqual(prof["links"],
                         ["https://torvalds-family."
                          "blogspot.com/"])
        self.assertIn(("متابِعون", 245242),
                      prof["counts"])
        self.assertIn(("مستودع عام", 7), prof["counts"])
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"api.github.com": (404, GH_MISSING)}))
        self.assertEqual(d["state"], "not_found")
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"api.github.com": (403, "{}")}))
        self.assertEqual(d["state"], "unknown")

    def test_bluesky(self):
        p = parsed("bluesky", "bsky.app")
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"getProfile": (200, BSKY_REAL)}))
        self.assertEqual(d["state"], "found")
        self.assertEqual(d["name"], "Bluesky")
        self.assertEqual(d["profile"]["created"],
                         "2023-04-12T04:53:57.776Z")
        self.assertIn(("منشور", 470),
                      d["profile"]["counts"])
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"getProfile": (400, BSKY_MISSING)}))
        self.assertEqual(d["state"], "not_found")

    def test_roblox(self):
        p = parsed("roblox", "1")
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"users.roblox.com": (200,
                                      ROBLOX_REAL)}))
        self.assertEqual(d["state"], "found")
        self.assertEqual(d["name"], "ROBLOX")
        self.assertEqual(d["profile"]["created"],
                         "2006-02-27T21:06:40.61Z")
        self.assertFalse(d["profile"]["banned"])
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"users.roblox.com": (404,
                                      ROBLOX_MISSING)}))
        self.assertEqual(d["state"], "not_found")

    def test_mastodon(self):
        p = parsed("mastodon", "Gargron",
                   url="https://mastodon.social/@Gargron",
                   instance="mastodon.social")
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"accounts/lookup": (200, MASTO_REAL)}))
        self.assertEqual(d["state"], "found")
        self.assertEqual(d["name"], "Eugen Rochko")
        prof = d["profile"]
        self.assertEqual(prof["created"],
                         "2016-03-16T00:00:00.000Z")
        self.assertIn("https://github.com/Gargron",
                      prof["links"])
        self.assertIn("https://zeon.co", prof["links"])
        self.assertIn(("متابِعون", 381962),
                      prof["counts"])
        # the note's email is a contacts text
        c = bot.social_contacts(d["texts"])
        self.assertEqual(c["masked"], ["eu…@zeon.co"])
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"accounts/lookup": (404,
                                     MASTO_MISSING)}))
        self.assertEqual(d["state"], "not_found")

    def test_twitch(self):
        p = parsed("twitch", "shroud")
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"twitch.tv": (200, TWITCH_REAL_HTML)}))
        self.assertEqual(d["state"], "found")
        self.assertEqual(d["name"], "shroud")
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"twitch.tv": (200,
                               TWITCH_MISSING_HTML)}))
        self.assertEqual(d["state"], "not_found")
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"twitch.tv": RuntimeError("x")}))
        self.assertEqual(d["state"], "unknown")

    def test_steam(self):
        p = parsed("steam", "gabelogannewell")
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"steamcommunity.com": (200,
                                        STEAM_REAL_HTML)}))
        self.assertEqual(d["state"], "found")
        self.assertEqual(d["name"], "gabelogannewell")
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"steamcommunity.com": (200,
                                        STEAM_ERR_HTML)}))
        self.assertEqual(d["state"], "not_found")
        # throttled at measurement time: 429 is
        # unknown, never a guess either way
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"steamcommunity.com": (429, "")}))
        self.assertEqual(d["state"], "unknown")

    def test_discord(self):
        p = parsed("discord", "discord")
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"invites/": (200, DISCORD_REAL)}))
        self.assertEqual(d["state"], "found")
        self.assertEqual(d["name"], "Discord")
        extra = " ".join(d["profile"]["extra"])
        self.assertIn("announcements", extra)
        self.assertIn("123456", extra)
        self.assertIn("دائمة", extra)
        d = bot.social_identity(
            p, fetch=fetch_of(
                {"invites/": (404, DISCORD_MISSING)}))
        self.assertEqual(d["state"], "not_found")

    def test_declared_platforms_never_fetch(self):
        calls = []

        def spy(url):
            calls.append(url)
            return 200, "{}"
        for plat, handle in (
                ("linkedin", "zuck"),
                ("threads", "zuck"),
                ("medium", "user"),
                ("pinterest", "user"),
                ("vk", "durov"),
                ("tumblr", "staff"),
                ("patreon", "creator"),
                ("quora", "Some-One"),
                ("vimeo", "staff"),
                ("reddit", "spez"),
                ("snapchat", "snap")):
            d = bot.social_identity(
                parsed(plat, handle), fetch=spy)
            self.assertEqual(d["state"], "unknown",
                             plat)
            self.assertIn("profile", d)
        self.assertEqual(calls, [])


class TestMergedFeatures(unittest.TestCase):

    def test_extract_links(self):
        links = bot.social_extract_links(
            ["see https://zeon.co/x, and "
             "http://a.io/b).",
             '<a href="https://github.com/Gargron">'
             "g</a>"],
            ["blog.example.org"])
        self.assertEqual(
            links,
            ["https://zeon.co/x", "http://a.io/b",
             "https://github.com/Gargron",
             "https://blog.example.org"])

    def test_bio_links_grading(self):
        ident = {"texts": [
            "my links: https://faceb00k.com/login "
            "and http://plain.example.net/x and "
            "https://github.com/Gargron"],
            "profile": bot._social_empty_profile()}
        out = bot.social_bio_links(ident)
        by_url = {b["url"]: b["worst"] for b in out}
        self.assertEqual(
            by_url["https://faceb00k.com/login"],
            "high")
        self.assertEqual(
            by_url["http://plain.example.net/x"],
            "warn")
        self.assertEqual(
            by_url["https://github.com/Gargron"],
            "ok")

    def test_variants_exact(self):
        self.assertEqual(
            bot.social_name_variants("ab_cd"),
            ["ab_cd_", "_ab_cd", "ab_cd.", "ab_cd1",
             "ab_cd123", "theab_cd"])
        self.assertEqual(
            bot.social_name_variants("a.b")[5],
            "thea.b")

    def test_age_parts(self):
        today = datetime.date(2026, 12, 7)
        self.assertEqual(
            bot.social_age_parts(
                "2020-06-15T10:00:00Z", today=today),
            ("2020-06-15", "منذ نحو 6 سنوات"))
        self.assertEqual(
            bot.social_age_parts(
                "2026-11-20T00:00:00Z", today=today),
            ("2026-11-20", "منذ 17 يوماً"))
        self.assertEqual(
            bot.social_age_parts(
                "2025-12-07T00:00:00Z", today=today),
            ("2025-12-07", "منذ نحو سنة"))
        self.assertIsNone(bot.social_age_parts(
            "not-a-date", today=today))
        self.assertIsNone(bot.social_age_parts(
            "2999-01-01", today=today))
        self.assertIsNone(bot.social_age_parts(None))

    def test_fingerprint(self):
        p = parsed("telegram", "somehandle")
        fetch = fetch_of({
            "api.github.com": (200, GH_REAL)})
        fp = bot.social_fingerprint(p, fetch=fetch)
        self.assertEqual(fp["github"], "found")
        self.assertEqual(fp["twitch"], "unknown")
        self.assertEqual(fp["youtube"], "unknown")
        # excluded by nature, never keys
        for plat in ("mastodon", "roblox", "discord",
                     "telegram"):
            self.assertNotIn(plat, fp)

    def test_similar(self):
        p = parsed("github", "somehandle")
        fetch = fetch_of({
            "users/somehandle1": (200, GH_REAL),
            "api.github.com": (404, GH_MISSING)})
        sim = bot.social_similar(p, fetch=fetch)
        states = {s["handle"]: s["state"] for s in sim}
        self.assertEqual(states["somehandle1"],
                         "found")
        self.assertEqual(states["somehandle_"],
                         "not_found")
        self.assertEqual(len(sim), 6)
        # numeric / invite / declared -> None
        self.assertIsNone(bot.social_similar(
            parsed("roblox", "1"), fetch=fetch))
        self.assertIsNone(bot.social_similar(
            parsed("discord", "code"), fetch=fetch))
        self.assertIsNone(bot.social_similar(
            parsed("linkedin", "zuck"), fetch=fetch))

    def test_score_hand_computed(self):
        d = {"contacts": {"emails": [], "phone": False,
                          "masked": []},
             "xon": None, "leaks": None,
             "email": None,
             "bio_links": [{"url": "http://x.io",
                            "flags": [],
                            "worst": "warn"}],
             "similar": [{"handle": "a_",
                          "state": "found"},
                         {"handle": "a1",
                          "state": "not_found"}]}
        s = bot.social_exposure_score(d)
        # risky link 5 + one similar 5 = 10; leaks
        # unrun -> partial
        self.assertEqual(s["score"], 10)
        self.assertTrue(s["partial"])
        self.assertEqual(bot.social_score_band(10),
                         ("🟢", "منخفضة"))
        self.assertEqual(bot.social_score_band(0)[1],
                         "منعدمة الظاهر")
        self.assertEqual(bot.social_score_band(100)[1],
                         "حرجة")

    def test_public_text_masking(self):
        out = bot._social_public_text(
            "mail me at eugen@zeon.co or "
            "+967 700 123 456 anytime, est. 2020")
        self.assertNotIn("eugen@zeon.co", out)
        self.assertIn("eu…@zeon.co", out)
        self.assertNotIn("700 123 456", out)
        self.assertIn("«رقم مخفي»", out)
        self.assertIn("2020", out)


class TestFullCardFixtures(unittest.TestCase):

    def collect_student(self):
        p = parsed("github", "studentdev")
        return bot.social_collect(
            p,
            fetch=fetch_of({
                "api.github.com/users/studentdev":
                    (200, GH_STUDENT)}),
            xon_fetch=fetch_of(
                {"check-email": (200, XON_BREACHED)}),
            pastes_fn=pastes_hit, gh_fn=gh_zero)

    def test_student_card(self):
        d = self.collect_student()
        card = bot.social_card(d)
        # identity + age + counts
        self.assertIn("أكّدت المنصة وجود الحساب",
                      card)
        self.assertIn("Student Dev", card)
        self.assertIn("أُنشئ الحساب في 2020-01-15",
                      card)
        self.assertIn("متابِعون: 10", card)
        # stranger view: bio printed SANITIZED
        self.assertIn("هكذا يراك الغرباء", card)
        self.assertNotIn("dev.student99@gmail.com",
                         card)
        self.assertNotIn("700 123 456", card)
        self.assertIn("de…@gmail.com", card)
        self.assertIn("«رقم مخفي»", card)
        # contacts + breach
        self.assertIn("بريد معلن: de…@gmail.com",
                      card)
        self.assertIn("ظهر في 2 تسرّباً", card)
        # bio links: blog + two from the bio text,
        # deduped to 2; the http one is warn
        self.assertIn("روابط منشورة في الوصف "
                      "العلني", card)
        self.assertIn("http://insecure.example.net/x",
                      card)
        # whatsapp honesty handoff
        self.assertIn("wa.me", card)
        self.assertIn("تخمّن", card)
        # score: 25 email + 25 phone + 30 breached
        # + 20 typed + 5 risky link = 105 -> 100
        self.assertIn("درجة التعرّض: 100/100", card)
        self.assertIn("🔴 حرجة", card)
        self.assertIn("بريد معلن في الوصف العلني: "
                      "+25", card)
        self.assertIn("أعلام خطر من فحص /link",
                      card)
        # hygiene tied to the findings
        self.assertIn("انقل البريد المعلن", card)
        self.assertIn("روابط وصفك العلني", card)

    def test_linkedin_declared_card(self):
        calls = []

        def spy(url):
            calls.append(url)
            return 500, ""
        p = bot.social_parse(
            "https://www.linkedin.com/in/zuck")
        d = bot.social_collect(
            p, fetch=spy, pastes_fn=pastes_zero,
            gh_fn=gh_zero)
        card = bot.social_card(d)
        self.assertIn("لا قياس علني متاح", card)
        self.assertIn("LinkedIn", card)
        self.assertIn("جدار تسجيل دخول", card)
        self.assertFalse(any("linkedin.com" in u
                             for u in calls))
        # the leaks leg still runs for the handle
        self.assertIn("لا ذِكر للمعرّف", card)

    def test_discord_card(self):
        p = bot.social_parse("https://discord.gg/"
                             "discord")
        d = bot.social_collect(
            p, fetch=fetch_of(
                {"invites/": (200, DISCORD_REAL)}),
            pastes_fn=pastes_zero, gh_fn=gh_zero)
        card = bot.social_card(d)
        self.assertIn("Discord (دعوة)", card)
        self.assertIn("أكّدت المنصة وجود الحساب",
                      card)
        self.assertIn("السيرفر: Discord", card)
        self.assertIn("رابط دعوة لا معرّف مستخدم",
                      card)
        # no fingerprint for an invite code
        self.assertNotIn("بصمة الاسم", card)


class TestNeverAskLine(unittest.TestCase):

    def test_prompt_carries_the_line(self):
        self.assertIn("لا أسألك عنها هنا أبداً",
                      bot.SOCIAL_PROMPT)
        self.assertIn("لا يكشف كلمة المرور",
                      bot.SOCIAL_PROMPT)

    def test_social_source_never_requests_secrets(self):
        path = os.path.join(
            os.path.dirname(__file__), "..",
            "bot.py")
        src = open(path, encoding="utf-8").read()
        start = src.index("«فحص حساب تواصل» (bot v12.59)")
        end = src.index("«رادار أصول البرامج» (bot v12.60)")
        region = src[start:end]
        for forbidden in ("أرسل كلمة المرور",
                          "أدخل كلمة المرور",
                          "شارك كلمة المرور",
                          "رمز الجلسة",
                          "كود التحقق",
                          "رمز التحقق",
                          "كلمة مرور حسابك"):
            self.assertNotIn(forbidden, region)
        # the standing negation is printed in the
        # region's own doctrine comments
        self.assertIn("NEVER asks for a password",
                      region)


class TestSocialV1299Handlers(unittest.TestCase):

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

    def test_command_prompt_lists_new_platforms(self):
        bot.handle_message(
            {"chat": {"id": CHAT},
             "from": {"id": USER}, "text": "/social"})
        joined = "\n".join(self.texts())
        self.assertIn("GitHub", joined)
        self.assertIn("Mastodon", joined)
        self.assertIn("LinkedIn", joined)
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "social_await_url")

    def test_button_flow(self):
        cb = {"id": "q2", "data": "social_card",
              "from": {"id": USER},
              "message": {"chat": {"id": CHAT}}}
        with mock.patch.object(bot, "tg",
                               return_value={"ok": True}):
            bot.handle_callback(cb)
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "social_await_url")

    def test_catalog_keeps_100_items(self):
        self.assertIn("(53) فحص حساب تواصل",
                      bot.CATALOG_NOTE)
        self.assertIn("بصمة الاسم عبر المنصات",
                      bot.CATALOG_NOTE)
        self.assertIn("(100)", bot.CATALOG_NOTE)
        self.assertNotIn("(104)", bot.CATALOG_NOTE)

    def test_version_pin(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")


if __name__ == "__main__":
    unittest.main()
