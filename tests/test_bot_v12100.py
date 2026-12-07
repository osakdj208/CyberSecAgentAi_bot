# -*- coding: utf-8 -*-
"""v12.100 — the shadow/ghost account family (Soc2):
ghosthunt, namegrave, shadowaccts, archzombie,
digitaltwin, nameradar, emailshadow, burialplan,
strangereye, blackholes — over the /social legs."""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault(
    "BOT_DB_PATH",
    os.path.join(tempfile.mkdtemp(), "v12100.db"))
sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), ".."))

import bot  # noqa: E402

CHAT = 777100
USER = 777100
OTHER = 777101
HANDLE = "student99"

GH99 = json.dumps({
    "login": "student99", "id": 99,
    "name": "Student Nine",
    "blog": "https://twitter.com/student99",
    "bio": "find me at dev.student99@gmail.com or "
           "+967 777 123 456, site "
           "https://twitter.com/student99",
    "twitter_username": None, "public_repos": 3,
    "followers": 10, "following": 5,
    "created_at": "2015-03-04T10:00:00Z"})
BSKY99 = json.dumps({
    "did": "did:plc:student99",
    "handle": "student99.bsky.social",
    "displayName": "Student Nine",
    "description": "quiet account",
    "followersCount": 12, "followsCount": 9,
    "postsCount": 0,
    "createdAt": "2023-05-01T00:00:00.000Z"})
MASTO99 = json.dumps({
    "id": "109876543210", "username": "student99",
    "acct": "student99",
    "display_name": "Student Nine",
    "note": "<p>mail me at shadow.test99@gmail.com "
            "or +967 777 123 456</p>",
    "url": "https://mastodon.social/@student99",
    "avatar": "",
    "created_at": "2016-03-16T00:00:00.000Z",
    "followers_count": 120, "following_count": 80,
    "statuses_count": 2, "fields": []})
IG_OE = json.dumps({
    "author_name": "Student Nine",
    "title": "Student Nine on Instagram",
    "provider_name": "Instagram"})
TT_OE = json.dumps({
    "author_name": "Student Nine",
    "author_url": "https://www.tiktok.com/@student99",
    "title": "vid"})
X_OE = json.dumps({
    "author_name": "Student Nine",
    "html": "<blockquote>x</blockquote>"})


def fetch_of(table, default=(404, "")):
    def _fetch(url, limit=None):
        for key, val in table.items():
            if key in url:
                if isinstance(val, Exception):
                    raise val
                return val
        return default
    return _fetch


def main_world():
    """student99: found on ig/tt/gh (alive), bsky
    (0 posts -> dormant), mastodon (2016 + 2 posts
    -> dormant); free on x/telegram/youtube/twitch/
    steam; facebook unmeasurable."""
    return fetch_of({
        "api.github.com/users/student99":
            (200, GH99),
        "instagram_oembed": (200, IG_OE),
        "facebook_oembed": ConnectionError("down"),
        "publish.twitter.com": (404, "{}"),
        "tiktok.com/oembed": (200, TT_OE),
        "t.me/student99": (200, "<html>x</html>"),
        "youtube.com/@student99": (404, ""),
        "twitch.tv/student99":
            (200, "<html>no og</html>"),
        "steamcommunity.com/id/student99": (
            200, '<meta property="og:title" '
                 'content="Steam Community :: '
                 'Error">'),
        "public.api.bsky.app": (200, BSKY99),
        "mastodon.social/api": (200, MASTO99),
    })


def x_taken_world():
    """The main world, but X now answers found."""
    return fetch_of({
        "api.github.com/users/student99":
            (200, GH99),
        "instagram_oembed": (200, IG_OE),
        "facebook_oembed": ConnectionError("down"),
        "publish.twitter.com": (200, X_OE),
        "tiktok.com/oembed": (200, TT_OE),
        "t.me/student99": (200, "<html>x</html>"),
        "youtube.com/@student99": (404, ""),
        "twitch.tv/student99":
            (200, "<html>no og</html>"),
        "steamcommunity.com/id/student99": (
            200, '<meta property="og:title" '
                 'content="Steam Community :: '
                 'Error">'),
        "public.api.bsky.app": (200, BSKY99),
        "mastodon.social/api": (200, MASTO99),
    })


def no_github_world():
    """The main world, but GitHub answers 404."""
    return fetch_of({
        "instagram_oembed": (200, IG_OE),
        "facebook_oembed": ConnectionError("down"),
        "publish.twitter.com": (404, "{}"),
        "tiktok.com/oembed": (200, TT_OE),
        "t.me/student99": (200, "<html>x</html>"),
        "youtube.com/@student99": (404, ""),
        "twitch.tv/student99":
            (200, "<html>no og</html>"),
        "steamcommunity.com/id/student99": (
            200, '<meta property="og:title" '
                 'content="Steam Community :: '
                 'Error">'),
        "public.api.bsky.app": (200, BSKY99),
        "mastodon.social/api": (200, MASTO99),
    })


def dead_fetch(url, limit=None):
    raise ConnectionError("down")


def ident(state, profile=None):
    return {"state": state, "name": "N", "texts": [],
            "profile": profile or {}}


class TestGhostPlatformSet(unittest.TestCase):

    def test_eleven_measured_platforms(self):
        self.assertEqual(len(bot._GHOST_PLATFORMS), 11)
        self.assertNotIn("roblox", bot._GHOST_PLATFORMS)
        self.assertNotIn("discord", bot._GHOST_PLATFORMS)
        self.assertIn("mastodon", bot._GHOST_PLATFORMS)

    def test_parse_input_forms(self):
        p = bot.ghost_parse_input(
            "https://github.com/student99")
        self.assertEqual(p["platform"], "github")
        self.assertEqual(p["handle"], "student99")
        p = bot.ghost_parse_input("student99")
        self.assertIsNone(p["platform"])
        self.assertEqual(p["handle"], "student99")
        self.assertIsNone(
            bot.ghost_parse_input("!!bad handle!!"))
        self.assertIsNone(bot.ghost_parse_input(""))


class TestActivityRubric(unittest.TestCase):

    def test_banned_is_suspended(self):
        key, _l = bot.ghost_activity(
            ident("found", {"banned": True}))
        self.assertEqual(key, "suspended")

    def test_zero_posts_is_dormant(self):
        key, _l = bot.ghost_activity(ident(
            "found", {"counts": [("منشور", 0)]}))
        self.assertEqual(key, "dormant")

    def test_old_and_few_is_dormant(self):
        key, _l = bot.ghost_activity(
            ident("found",
                  {"counts": [("منشور", 5)],
                   "created": "2020-01-01T00:00:00Z"}),
            today=bot.datetime.date(2026, 12, 7))
        self.assertEqual(key, "dormant")

    def test_old_but_active_is_alive(self):
        key, _l = bot.ghost_activity(
            ident("found",
                  {"counts": [("منشور", 6)],
                   "created": "2020-01-01T00:00:00Z"}),
            today=bot.datetime.date(2026, 12, 7))
        self.assertEqual(key, "alive")

    def test_young_and_few_is_alive(self):
        key, _l = bot.ghost_activity(
            ident("found",
                  {"counts": [("منشور", 5)],
                   "created": "2024-01-01T00:00:00Z"}),
            today=bot.datetime.date(2026, 12, 7))
        self.assertEqual(key, "alive")

    def test_passthrough_states(self):
        self.assertEqual(
            bot.ghost_activity(ident("not_found"))[0],
            "not_found")
        self.assertEqual(
            bot.ghost_activity(ident("found"))[0],
            "alive")


class TestGhosthuntAndGrave(unittest.TestCase):

    def test_measure_states(self):
        measured = bot.ghost_measure(
            HANDLE, fetch=main_world())
        self.assertEqual(len(measured), 11)
        self.assertEqual(
            bot.ghost_activity(measured["bluesky"])[0],
            "dormant")
        self.assertEqual(
            bot.ghost_activity(measured["mastodon"])[0],
            "dormant")
        self.assertEqual(
            bot.ghost_activity(measured["github"])[0],
            "alive")
        self.assertEqual(measured["x"]["state"],
                         "not_found")
        self.assertEqual(measured["facebook"]["state"],
                         "unknown")

    def test_ghosthunt_card_counts(self):
        card = bot.ghosthunt_card_lookup(
            HANDLE, fetch=main_world())
        self.assertIn("صيّاد الأشباح", card)
        self.assertIn("5 حساباً موجوداً (2 شبحياً)",
                      card)
        self.assertIn("والاسم حرّ على 5 منصة", card)
        self.assertIn("وتعذّر قياس 1", card)
        self.assertIn("Bluesky", card)
        self.assertIn("Mastodon", card)
        self.assertIn("لا يطلب كلمة مرور", card)

    def test_namegrave_tally(self):
        card = bot.namegrave_card_lookup(
            HANDLE, fetch=main_world())
        self.assertIn("مقبرة الأسماء", card)
        self.assertIn(
            "3 حيّ، 2 ميت، 0 موقوف، 5 حرّ، "
            "1 تعذّر قياسه", card)
        self.assertIn("روبوكس", card)

    def test_bad_handle_refused(self):
        card = bot.ghosthunt_card_lookup(
            "!!", fetch=main_world())
        self.assertIn("لم أفهم المدخل", card)


class TestShadowAccts(unittest.TestCase):

    def test_variants_published(self):
        self.assertEqual(
            bot.social_name_variants("student99"),
            ["student99_", "_student99",
             "student99.", "student991",
             "student99123", "thestudent99"])

    def test_sweep_cap_and_found(self):
        def fetch(url, limit=None):
            if "api.github.com/users/student99_" in url:
                return 200, GH99
            if "api.github.com" in url:
                return 404, "{}"
            if "instagram_oembed" in url and \
                    "_student99" in url:
                return 200, IG_OE
            return 404, ""
        res = bot.ghost_shadow_collect(
            HANDLE, fetch=fetch)
        self.assertEqual(res["measured"], 24)
        self.assertEqual(res["possible"], 66)
        self.assertTrue(res["capped"])
        self.assertEqual(
            [(f["variant"], f["platform"])
             for f in res["found"]],
            [("student99_", "github"),
             ("_student99", "instagram")])
        card = bot.shadowaccts_card(res, HANDLE)
        self.assertIn("ليس حسابي", card)
        self.assertIn("قِيس 24 تركيبة", card)
        self.assertIn("من 66 ممكنة", card)
        self.assertIn("حدّ 24 قياساً", card)


CDX_TWO = json.dumps([
    ["timestamp", "statuscode"],
    ["20150304112233", "200"],
    ["20200101000000", "200"],
    ["20200102000000", "200"]])


def cdx_of(body):
    def _get(url, timeout=None, cap=None):
        return body
    return _get


class TestArchZombie(unittest.TestCase):

    LINK = "https://github.com/student99"

    def test_alive_with_old_archive(self):
        card = bot.archzombie_card_lookup(
            self.LINK, fetch=main_world(),
            get_text=cdx_of(CDX_TWO))
        self.assertIn("أرشيف الزومبي", card)
        self.assertIn("لقطات محفوظة: 3", card)
        self.assertIn("2020-01-02", card)
        self.assertIn("الزومبي غير مرجّح", card)

    def test_gone_with_archive_is_true_zombie(self):
        card = bot.archzombie_card_lookup(
            self.LINK, fetch=fetch_of({}),
            get_text=cdx_of(CDX_TWO))
        self.assertIn("زومبي حقيقي", card)

    def test_dormant_with_old_archive(self):
        card = bot.archzombie_card_lookup(
            "https://mastodon.social/@student99",
            fetch=main_world(), get_text=cdx_of(CDX_TWO))
        self.assertIn("زومبي مرجّح", card)

    def test_suspended_verdict_branch(self):
        parsed = bot.social_parse(self.LINK)
        card = bot.archzombie_card(
            parsed,
            ident("found", {"banned": True}),
            {"count": 2, "first": "20190101000000",
             "last": "20200102000000"})
        self.assertIn(
            "الحساب موقوف على المنصة وأرشيفه قديم",
            card)

    def test_no_snapshots(self):
        card = bot.archzombie_card_lookup(
            self.LINK, fetch=main_world(),
            get_text=cdx_of("[]"))
        self.assertIn("لا لقطات أرشيفية", card)

    def test_cdx_failure_declared(self):
        def boom(url, timeout=None, cap=None):
            raise ConnectionError("down")
        card = bot.archzombie_card_lookup(
            self.LINK, fetch=main_world(),
            get_text=boom)
        self.assertIn("تعذّر الوصول إلى فهرس أرشيف",
                      card)

    def test_bare_handle_refused(self):
        card = bot.archzombie_card_lookup("student99")
        self.assertIn("يحتاج رابط الملف نفسه", card)


class TestDigitalTwin(unittest.TestCase):

    def test_twin_card_and_masking(self):
        card = bot.digitaltwin_card_lookup(
            HANDLE, fetch=main_world())
        self.assertIn("التوأم الرقمي", card)
        self.assertIn("وُجد التوأم على 5 منصة", card)
        self.assertIn("Student Nine", card)
        self.assertIn("sh…@gmail.com", card)
        self.assertIn("رقم مخفي", card)
        self.assertNotIn("shadow.test99@gmail.com",
                         card)
        self.assertNotIn("dev.student99@gmail.com",
                         card)
        self.assertNotIn("777 123 456", card)


GRAVATAR_KNOWN = json.dumps({"entry": [{
    "displayName": "Shadow Tester",
    "preferredUsername": "shadowtest",
    "profileUrl": "https://gravatar.com/shadowtest",
    "currentLocation": "Sanaa",
    "accounts": [{"domain": "twitter.com",
                  "display": "@shadowtest"}]}]})


def xon_fetch_hit(url, limit=None):
    return 200, json.dumps({"breaches": [["Adobe"]]})


def pastes_hit(query):
    return ([{"source": "GitHub Gists",
              "where": "لصقة 1", "date": None,
              "type": "GitHub Token",
              "severity": bot._SEV_HIGH,
              "masked": "ghp_…cdef", "fix": "أبطله"}],
            {"psbdmp": True, "GitHub Gists": True},
            [])


def pastes_typed(query):
    return ([{"type": "password"}],
            {"stub": True}, [])


def gh_zero(query):
    return ([], {"Sourcegraph": True,
                 "grep.app": True})


class TestEmailShadow(unittest.TestCase):

    EMAIL = "shadow.test99@gmail.com"

    def test_full_shadow_masked(self):
        card = bot.emailshadow_card_lookup(
            self.EMAIL,
            fetch=fetch_of({"gravatar.com":
                            (200, GRAVATAR_KNOWN)}),
            xon_fetch=xon_fetch_hit,
            pastes_fn=pastes_typed, gh_fn=gh_zero)
        self.assertIn("ظلّ البريد", card)
        self.assertIn("sh…@gmail.com", card)
        self.assertNotIn("shadow.test99@gmail.com",
                         card)
        self.assertIn("Shadow Tester", card)
        self.assertIn("Adobe", card)
        self.assertIn("«shadow.test99»", card)

    def test_gravatar_states(self):
        grav = bot.ghost_gravatar(
            self.EMAIL,
            fetch=fetch_of({"gravatar.com":
                            (200, GRAVATAR_KNOWN)}))
        self.assertEqual(grav["state"], "found")
        self.assertEqual(grav["name"], "Shadow Tester")
        self.assertEqual(grav["accounts"],
                         ["twitter.com"])
        grav = bot.ghost_gravatar(
            "nobody.here@example.com",
            fetch=fetch_of({"gravatar.com": (200, "")}))
        self.assertEqual(grav["state"], "not_found")
        grav = bot.ghost_gravatar(
            "nobody.here@example.com",
            fetch=fetch_of({"gravatar.com":
                            ConnectionError("down")}))
        self.assertEqual(grav["state"], "unknown")

    def test_bad_email_refused(self):
        card = bot.emailshadow_card_lookup(
            "not-an-email")
        self.assertIn("بريداً إلكترونياً كاملاً", card)


class TestBurialPlan(unittest.TestCase):

    def test_instagram_route_measured_link(self):
        card = bot.burialplan_card_lookup(
            "https://www.instagram.com/student99/")
        self.assertIn("خطة الدفن", card)
        self.assertIn(
            "instagram.com/accounts/remove/request/"
            "permanent/", card)
        self.assertIn("مركز الحسابات", card)
        self.assertIn("البوت لا يحذف", card)

    def test_github_path_only_no_invented_url(self):
        card = bot.burialplan_card("github")
        self.assertIn("GitHub", card)
        self.assertNotIn("github.com/settings", card)
        self.assertNotIn("البوابة الرسمية", card)
        self.assertIn("دخول موحّد", card)

    def test_snapchat_help_link(self):
        card = bot.burialplan_card_lookup(
            "https://www.snapchat.com/add/student99")
        self.assertIn("help.snapchat.com", card)

    def test_unrouted_platform_generic_path(self):
        card = bot.burialplan_card("bluesky")
        self.assertIn("الطريق العام", card)

    def test_unknown_input_refused(self):
        card = bot.burialplan_card_lookup(
            "zzzz-not-a-platform")
        self.assertIn("أرسل رابط حسابك", card)


class TestStrangerEye(unittest.TestCase):

    def test_github_stranger_view(self):
        card = bot.strangereye_card_lookup(
            "https://github.com/student99",
            fetch=main_world())
        self.assertIn("عين الغريب", card)
        self.assertIn("de…@gmail.com", card)
        self.assertNotIn("dev.student99@gmail.com",
                         card)
        self.assertNotIn("777 123 456", card)
        self.assertIn(
            "يقود الغريب إلى حسابك على X (Twitter)",
            card)
        self.assertIn("موجود على 3 منصة أخرى مقاسة",
                      card)

    def test_not_found_account(self):
        card = bot.strangereye_card_lookup(
            "https://github.com/student99",
            fetch=fetch_of({}))
        self.assertIn("الغريب لا يجد شيئاً", card)

    def test_bare_handle_refused(self):
        card = bot.strangereye_card_lookup("student99")
        self.assertIn("تحتاج رابط ملف عام", card)


class TestBlackholes(unittest.TestCase):

    def test_card_is_static_and_measured(self):
        with mock.patch.object(
                bot, "_social_fetch",
                side_effect=AssertionError("fetch!")):
            card = bot.ghost_blackholes_card()
        self.assertIn("الثقوب السوداء", card)
        for name in ("Spokeo", "Acxiom", "Whitepages",
                     "BeenVerified",
                     "FastPeopleSearch",
                     "TruePeopleSearch",
                     "PeopleFinders"):
            self.assertIn(name, card)
        self.assertIn("spokeo.com/optout", card)
        self.assertIn("أجاب عند القياس", card)
        self.assertIn("جدار آلي", card)
        self.assertIn("قائمة مقاسة لا شاملة", card)


class TestNameRadar(unittest.TestCase):

    def setUp(self):
        bot.nameradar_remove(USER, HANDLE)
        bot.nameradar_remove(OTHER, HANDLE)

    def tearDown(self):
        bot.nameradar_remove(USER, HANDLE)
        bot.nameradar_remove(OTHER, HANDLE)

    def test_register_builds_baseline(self):
        card = bot.nameradar_register_card(
            USER, HANDLE, fetch=main_world())
        self.assertIn("رادار الاسم", card)
        self.assertIn("موجود على 5 منصة", card)
        row = bot.ghost_radar_get(USER, HANDLE)
        self.assertEqual(row["has_baseline"], 1)
        states = bot.ghost_radar_states_for(
            USER, HANDLE)
        self.assertEqual(states["github"], "found")
        self.assertEqual(states["x"], "not_found")
        self.assertNotIn("facebook", states)

    def test_check_detects_taken(self):
        bot.nameradar_register_card(
            USER, HANDLE, fetch=main_world())
        card = bot.nameradar_check_card(
            USER, HANDLE, fetch=x_taken_world())
        self.assertIn("صار مأخوذاً", card)
        states = bot.ghost_radar_states_for(
            USER, HANDLE)
        self.assertEqual(states["x"], "found")
        # a second identical check is quiet: the
        # change was consumed by the first one
        card = bot.nameradar_check_card(
            USER, HANDLE, fetch=x_taken_world())
        self.assertIn("لا تغيير", card)

    def test_round_reports_taken_list(self):
        bot.nameradar_register_card(
            USER, HANDLE, fetch=main_world())
        row = bot.ghost_radar_get(USER, HANDLE)
        res = bot.ghost_radar_round(
            USER, row, fetch=x_taken_world())
        self.assertEqual(res["taken"], ["x"])
        self.assertFalse(res["built_baseline"])

    def test_gone_counted_not_alerted(self):
        bot.nameradar_register_card(
            USER, HANDLE, fetch=main_world())
        row = bot.ghost_radar_get(USER, HANDLE)
        res = bot.ghost_radar_round(
            USER, row, fetch=no_github_world())
        self.assertEqual(res["taken"], [])
        self.assertEqual(res["gone"], 1)

    def test_all_unknown_round_changes_nothing(self):
        bot.nameradar_register_card(
            USER, HANDLE, fetch=main_world())
        before = bot.ghost_radar_states_for(
            USER, HANDLE)
        row = bot.ghost_radar_get(USER, HANDLE)
        res = bot.ghost_radar_round(
            USER, row, fetch=dead_fetch)
        self.assertFalse(res["ok"])
        after = bot.ghost_radar_states_for(
            USER, HANDLE)
        self.assertEqual(before, after)

    def test_no_baseline_round_builds_it(self):
        bot.nameradar_register_card(
            USER, HANDLE, fetch=dead_fetch)
        row = bot.ghost_radar_get(USER, HANDLE)
        self.assertEqual(row["has_baseline"], 0)
        res = bot.ghost_radar_round(
            USER, row, fetch=main_world())
        self.assertTrue(res["built_baseline"])

    def test_cap_five(self):
        for i in range(bot._GHOST_RADAR_CAP):
            bot.nameradar_register_card(
                USER, f"capname{i}", fetch=dead_fetch)
        card = bot.nameradar_register_card(
            USER, "onemore", fetch=dead_fetch)
        self.assertIn("ممتلئ", card)
        for i in range(bot._GHOST_RADAR_CAP):
            bot.nameradar_remove(USER, f"capname{i}")

    def test_users_never_leak(self):
        bot.nameradar_register_card(
            USER, HANDLE, fetch=main_world())
        self.assertIsNone(
            bot.ghost_radar_get(OTHER, HANDLE))
        card = bot.nameradar_list_card(OTHER)
        self.assertIn("لا أسماء مسجّلة بعد", card)
        card = bot.nameradar_check_card(
            OTHER, HANDLE, fetch=main_world())
        self.assertIn("ليس في رادار أسمائك", card)
        self.assertFalse(
            bot.nameradar_remove(OTHER, HANDLE))

    def test_list_and_remove(self):
        bot.nameradar_register_card(
            USER, HANDLE, fetch=main_world())
        card = bot.nameradar_list_card(USER)
        self.assertIn("@student99", card)
        self.assertIn("موجود على 5 منصة، وحرّ على 5",
                      card)
        self.assertTrue(
            bot.nameradar_remove(USER, HANDLE))
        self.assertEqual(
            bot.ghost_radar_states_for(USER, HANDLE),
            {})

    def test_run_due_alerts_owner(self):
        bot.nameradar_register_card(
            USER, HANDLE, fetch=main_world(),
            now=1000000.0)
        notes = []
        due = bot.ghost_radar_due(now=1090000.0)
        self.assertIn((USER, HANDLE), due)
        bot.ghost_radar_run_due(
            due, fetch=x_taken_world(),
            now=1090000.0,
            notify=lambda uid, txt: notes.append(
                (uid, txt)))
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0][0], USER)
        self.assertIn("صار مأخوذاً", notes[0][1])

    def test_fresh_registration_not_due(self):
        bot.nameradar_register_card(
            USER, HANDLE, fetch=main_world())
        due = bot.ghost_radar_due()
        self.assertNotIn((USER, HANDLE), due)


class TestGhostFamilyHandlers(unittest.TestCase):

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

    def test_menu_button(self):
        cb = {"id": "g1", "data": "ghost_family",
              "from": {"id": USER},
              "message": {"chat": {"id": CHAT}}}
        with mock.patch.object(bot, "tg",
                               return_value={"ok": True}):
            bot.handle_callback(cb)
        joined = "\n".join(self.texts())
        self.assertIn("عائلة ظلّ وشبح الحسابات",
                      joined)
        self.assertIn("/ghosthunt", joined)
        self.assertIn("/blackholes", joined)

    def test_ghosthunt_prompt_then_input(self):
        bot.handle_message(
            {"chat": {"id": CHAT},
             "from": {"id": USER},
             "text": "/ghosthunt"})
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "ghosthunt_await_input")
        with mock.patch.object(
                bot, "ghosthunt_card_lookup",
                return_value="CARD") as m:
            bot.handle_message(
                {"chat": {"id": CHAT},
                 "from": {"id": USER},
                 "text": "student99"})
        self.assertTrue(m.called)
        self.assertIn("CARD", self.texts())

    def test_ghosthunt_oneshot(self):
        with mock.patch.object(
                bot, "ghosthunt_card_lookup",
                return_value="CARD"):
            bot.handle_message(
                {"chat": {"id": CHAT},
                 "from": {"id": USER},
                 "text": "/ghosthunt student99"})
        self.assertIn("CARD", self.texts())
        self.assertNotIn(CHAT, bot.STATE)

    def test_blackholes_command_sends_card(self):
        bot.handle_message(
            {"chat": {"id": CHAT},
             "from": {"id": USER},
             "text": "/blackholes"})
        self.assertIn("الثقوب السوداء",
                      "\n".join(self.texts()))

    def test_nameradar_order_prefix_safe(self):
        bot.handle_message(
            {"chat": {"id": CHAT},
             "from": {"id": USER},
             "text": "/nameradarlist"})
        self.assertIn("رادار الاسم",
                      "\n".join(self.texts()))
        self.assertNotIn(CHAT, bot.STATE)
        bot.handle_message(
            {"chat": {"id": CHAT},
             "from": {"id": USER},
             "text": "/nameradar"})
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "nameradar_await_handle")

    def test_emailshadow_button_sets_state(self):
        cb = {"id": "g2", "data": "emailshadow_card",
              "from": {"id": USER},
              "message": {"chat": {"id": CHAT}}}
        with mock.patch.object(bot, "tg",
                               return_value={"ok": True}):
            bot.handle_callback(cb)
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "emailshadow_await_email")


class TestGhostFamilyHonesty(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")

    def test_catalog_item_101(self):
        self.assertIn("(101) عائلة ظلّ وشبح الحسابات",
                      bot.CATALOG_NOTE)
        self.assertNotIn("(102)", bot.CATALOG_NOTE)

    def test_menu_has_family_entry(self):
        blob = json.dumps(bot.MAIN_KB,
                          ensure_ascii=False,
                          default=str)
        self.assertIn("👻 عائلة الظل والشبح", blob)
        self.assertIn("ghost_family", blob)

    def test_new_region_never_asks_secrets(self):
        src = open(os.path.join(
            os.path.dirname(__file__), "..",
            "bot.py"), encoding="utf-8").read()
        start = src.index(
            "👻 عائلة ظلّ وشبح الحسابات» "
            "(bot v12.100)")
        end = src.index("v12.60", start)
        region = src[start:end]
        for bad in ("أرسل كلمة المرور",
                    "أدخل كلمة المرور",
                    "شارك كلمة المرور",
                    "رمز الجلسة",
                    "كود التحقق",
                    "رمز التحقق",
                    "كلمة مرور حسابك"):
            self.assertNotIn(bad, region)
        self.assertIn(
            "NEVER asks for a password", region)

    def test_radar_tables_exist(self):
        with bot.db() as conn:
            names = {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table'").fetchall()}
        self.assertIn("ghost_radar_names", names)
        self.assertIn("ghost_radar_states", names)
