"""Tests for bot v12.61 — «ملف البرنامج وحارس
السياسات» (/program).

The deterministic extraction on three recorded-
style policy fixtures (markdown-table, bullet,
messy mixed) with hand-computed sets asserted
exactly; the /inscope precedence matrix (explicit
out > explicit in > wildcards, out-wildcard beats
in-wildcard, wildcard never covers its own root);
creation (storage, caps, duplicate refusal, the
policy length cap); the asset map on recorded
crt.sh payloads (root reduction, per-root failure
declared, refresh); the policy guard diff
(added/removed/identical, headline on scope
addition, snapshot replaced, map rebuilt only
when roots change); the own-data-only access
discipline (non-leak); and the handler flows.
"""
import datetime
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

USER = 661001
OTHER = 661002
CHAT = 777701

NOW = datetime.datetime(
    2026, 12, 7, 12, 0,
    tzinfo=datetime.timezone.utc).timestamp()

F1 = """# Example Program Policy

## In Scope

| Asset | Type |
| --- | --- |
| *.example.com | Wildcard |
| example.com | Domain |
| https://app.example.com/login | URL |
| api.example.net | Domain |

## Out of Scope

| Asset | Type |
| --- | --- |
| blog.example.com | Domain |
| *.internal.example.com | Wildcard |

## Rules

- Do not use automated scanners against the production API.
- Rate limit: no more than 5 requests per second.
- Please add the header X-HackerOne-Research: your-username to every request.
- Bounties range from $50-$5,000 depending on severity.
"""

F1_IN = ["*.example.com", "example.com",
         "https://app.example.com/login",
         "api.example.net"]
F1_OUT = ["blog.example.com",
          "*.internal.example.com"]
F1_PROH = [
    "Do not use automated scanners against the "
    "production API.",
    "Rate limit: no more than 5 requests per "
    "second."]

F2 = """سياسة برنامج تجريبي

داخل النطاق:
- example.org
- *.example.org
- https://shop.example.org

خارج النطاق:
- staging.example.org
- test.example.org

تعليمات:
ممنوع استخدام أدوات الفحص الآلي.
لا يجوز اختبار بيئة الإنتاج خارج ساعات العمل.
للتواصل: security@example.org
المكافآت حتى 2,500 USD للثغرة الحرجة.
"""

F3 = """Program X — Policy (updated 2026)
In scope assets include the following:
- *.progx.io
- main progx.io dashboard at https://progx.io/dashboard
Out of scope: *.dev.progx.io and legacy.progx.io are excluded.
Anything at status.progx.io is out of scope.
Do not perform denial of service testing. Automated scanning is prohibited.
Include the X-Bug-Bounty header with value progx in all requests.
Rewards: €100 – €2,000 for critical issues, and $25 for low.
Contact: bounty@progx.io
"""


def entry(names, **kw):
    e = {"name_value": names}
    e.update(kw)
    return e


BASE_COM = [
    entry("example.com\nwww.example.com",
          not_before="2025-01-10T00:00:00"),
    entry("*.example.com\napi.example.com",
          not_before="2025-03-01T00:00:00"),
]
APP_COM = [entry("app.example.com\n"
                 "api.app.example.com")]
API_NET = [entry("api.example.net")]

FETCH = {"example.com": BASE_COM,
         "app.example.com": APP_COM,
         "api.example.net": API_NET}


def fetch_of(table, calls=None):
    def _fetch(root):
        if calls is not None:
            calls.append(root)
        return table.get(root)
    return _fetch


def clean_dossiers():
    with bot.db() as c:
        c.execute("DELETE FROM program_dossiers")


def create_f1(uid=USER, name="برنامج مثال",
              fetch=None):
    return bot.program_create_card(
        uid, name, F1,
        crtsh_entries=fetch or fetch_of(FETCH),
        now=NOW)


class TestExtractFixtures(unittest.TestCase):

    def test_f1_markdown_table_exact(self):
        ext = bot.program_extract_policy(F1)
        self.assertEqual(ext["in"], F1_IN)
        self.assertEqual(ext["out"], F1_OUT)
        self.assertEqual(ext["prohibitions"], F1_PROH)
        self.assertEqual(
            ext["headers"],
            ["X-HackerOne-Research: your-username"])
        self.assertEqual(ext["bounty"], ["$50-$5,000"])

    def test_f2_arabic_bullets_exact(self):
        ext = bot.program_extract_policy(F2)
        self.assertEqual(
            ext["in"], ["example.org", "*.example.org",
                        "https://shop.example.org"])
        self.assertEqual(
            ext["out"], ["staging.example.org",
                         "test.example.org"])
        self.assertEqual(
            ext["prohibitions"],
            ["ممنوع استخدام أدوات الفحص الآلي.",
             "لا يجوز اختبار بيئة الإنتاج خارج "
             "ساعات العمل."])
        self.assertEqual(ext["headers"], [])
        self.assertEqual(ext["bounty"], ["2,500 USD"])

    def test_f3_messy_mixed_exact(self):
        ext = bot.program_extract_policy(F3)
        self.assertEqual(
            ext["in"], ["*.progx.io",
                        "https://progx.io/dashboard",
                        "progx.io"])
        self.assertEqual(
            ext["out"], ["*.dev.progx.io",
                         "legacy.progx.io",
                         "status.progx.io"])
        self.assertEqual(
            ext["prohibitions"],
            ["Do not perform denial of service "
             "testing. Automated scanning is "
             "prohibited."])
        self.assertEqual(ext["headers"],
                         ["X-Bug-Bounty"])
        self.assertEqual(ext["bounty"],
                         ["€100 – €2,000", "$25"])


class TestExtractRules(unittest.TestCase):

    def test_empty_text(self):
        ext = bot.program_extract_policy("")
        self.assertEqual(ext, {"in": [], "out": [],
                               "prohibitions": [],
                               "headers": [],
                               "bounty": []})

    def test_assets_without_scope_context_ignored(self):
        ext = bot.program_extract_policy(
            "Visit example.com for details.\n"
            "Do not share your password.")
        self.assertEqual(ext["in"], [])
        self.assertEqual(ext["out"], [])
        self.assertEqual(ext["prohibitions"],
                         ["Do not share your "
                          "password."])

    def test_email_is_not_an_asset(self):
        ext = bot.program_extract_policy(
            "In scope:\n- example.com\n"
            "Contact: sec@example.com")
        self.assertEqual(ext["in"], ["example.com"])

    def test_file_extension_token_not_domain(self):
        ext = bot.program_extract_policy(
            "In scope:\n- example.com\n"
            "See policy.pdf and notes.txt")
        self.assertEqual(ext["in"], ["example.com"])

    def test_dedupe_preserves_order(self):
        ext = bot.program_extract_policy(
            "In scope:\n- b.example.com\n"
            "- a.example.com\n- b.example.com")
        self.assertEqual(ext["in"],
                         ["b.example.com",
                          "a.example.com"])

    def test_header_needs_header_context(self):
        # X-Frame-Options in a hardening paragraph is
        # not a research header and must not be kept.
        ext = bot.program_extract_policy(
            "In scope:\n- example.com\n"
            "We recommend X-Frame-Options on all "
            "pages.")
        self.assertEqual(ext["headers"], [])


class TestCreateAndShow(unittest.TestCase):

    def setUp(self):
        clean_dossiers()

    def test_create_stores_and_card(self):
        card = create_f1()
        self.assertIn("أُنشئ ملف برنامج", card)
        self.assertIn("مستخرج آلياً من النص", card)
        d = bot.program_get_dossier(USER, "برنامج مثال")
        self.assertEqual(d["in"], F1_IN)
        self.assertEqual(d["out"], F1_OUT)
        self.assertEqual(d["snapshot"], F1)
        self.assertEqual(
            d["snapshot_hash"],
            bot._prog_snapshot_hash(F1))
        m = d["map"]["roots"]
        self.assertEqual(m["example.com"]["count"], 3)
        self.assertEqual(
            m["app.example.com"]["count"], 2)
        self.assertEqual(
            m["api.example.net"]["count"], 1)
        self.assertIn("example.com: 3 اسماً", card)
        self.assertIn("app.example.com", card)

    def test_show_rerenders_without_refetch(self):
        calls = []
        create_f1(fetch=fetch_of(FETCH, calls))
        n_calls = len(calls)
        card = bot.program_show_card(USER, "برنامج مثال")
        self.assertEqual(len(calls), n_calls)
        self.assertIn("داخل النطاق (4)", card)
        self.assertIn("خارج النطاق (2)", card)
        self.assertIn("X-HackerOne-Research", card)
        self.assertIn("$50-$5,000", card)

    def test_failed_root_declared_in_map(self):
        table = dict(FETCH)
        del table["api.example.net"]
        card = create_f1(fetch=fetch_of(table))
        self.assertIn("تعذّر تعداد هذا الجذر", card)
        d = bot.program_get_dossier(USER, "برنامج مثال")
        self.assertTrue(
            d["map"]["roots"]["api.example.net"]
            ["failed"])

    def test_duplicate_create_refused(self):
        create_f1()
        card = create_f1()
        self.assertIn("عندك ملف لبرنامج", card)
        self.assertIn("/programupdate", card)

    def test_dossier_cap_five(self):
        for i in range(5):
            bot.program_create_card(
                USER, f"Prog{i}", F1,
                crtsh_entries=fetch_of(FETCH), now=NOW)
        card = bot.program_create_card(
            USER, "ProgX", F1,
            crtsh_entries=fetch_of(FETCH), now=NOW)
        self.assertIn("بلغت حدّ الملفات", card)

    def test_policy_length_cap(self):
        card = bot.program_create_card(
            USER, "Prog", "x" * 24001,
            crtsh_entries=fetch_of(FETCH), now=NOW)
        self.assertIn("أطول من الحدّ", card)
        self.assertEqual(bot.program_dossiers_for(
            USER), [])
        ok = bot.program_create_card(
            USER, "Prog", "x" * 24000,
            crtsh_entries=fetch_of(FETCH), now=NOW)
        self.assertIn("أُنشئ ملف", ok)

    def test_empty_groups_print_not_found(self):
        card = bot.program_create_card(
            USER, "Prog", "In scope:\n- example.com",
            crtsh_entries=fetch_of(
                {"example.com": []}), now=NOW)
        self.assertIn("لم أجدها في النص", card)
        self.assertIn("خارج النطاق: لم أجدها", card)

    def test_list_card(self):
        create_f1()
        card = bot.program_list_card(USER)
        self.assertIn("برنامج مثال", card)
        self.assertIn("داخل النطاق: 4", card)
        empty = bot.program_list_card(OTHER)
        self.assertIn("لا ملفات بعد", empty)


class TestMapRoots(unittest.TestCase):

    def setUp(self):
        clean_dossiers()

    def test_root_reduction(self):
        roots = bot._prog_roots_of(
            ["*.example.com", "example.com",
             "https://app.example.com/login",
             "api.example.net"])
        self.assertEqual(
            roots, ["example.com", "app.example.com",
                    "api.example.net"])

    def test_map_root_cap_and_skipped(self):
        assets = [f"r{i}.example.com"
                  for i in range(11)]
        m = bot.program_build_map(
            assets, crtsh_entries=fetch_of({}),
            now=NOW)
        self.assertEqual(len(m["roots"]), 10)
        self.assertEqual(m["skipped"],
                         ["r10.example.com"])
        self.assertTrue(all(
            v["failed"] for v in m["roots"].values()))

    def test_map_refresh_reruns_census(self):
        create_f1()
        grown = dict(FETCH)
        grown["example.com"] = BASE_COM + [
            entry("new.example.com")]
        card = bot.program_map_refresh_card(
            USER, "برنامج مثال",
            crtsh_entries=fetch_of(grown), now=NOW)
        self.assertIn("حُدّثت خريطة الأصول", card)
        d = bot.program_get_dossier(USER, "برنامج مثال")
        self.assertEqual(
            d["map"]["roots"]["example.com"]
            ["count"], 4)
        self.assertIn("new.example.com", card)


class TestInscope(unittest.TestCase):

    def setUp(self):
        clean_dossiers()
        create_f1()

    def verdict(self, q, name="برنامج مثال"):
        res = bot.program_inscope(USER, name, q)
        return res["verdict"], res["matched"]

    def test_exact_in(self):
        self.assertEqual(self.verdict("example.com"),
                         ("in", "example.com"))

    def test_wildcard_in(self):
        self.assertEqual(
            self.verdict("www.example.com"),
            ("in", "*.example.com"))

    def test_exact_out_beats_wildcard_in(self):
        # blog.example.com matches *.example.com
        # (in) AND the exact out entry — out wins.
        self.assertEqual(
            self.verdict("blog.example.com"),
            ("out", "blog.example.com"))

    def test_out_wildcard_beats_in_wildcard(self):
        self.assertEqual(
            self.verdict("x.internal.example.com"),
            ("out", "*.internal.example.com"))

    def test_wildcard_does_not_cover_its_root(self):
        # internal.example.com is not under
        # *.internal.example.com; it is under
        # *.example.com (in).
        self.assertEqual(
            self.verdict("internal.example.com"),
            ("in", "*.example.com"))

    def test_url_asset_matches_by_host_exact(self):
        self.assertEqual(
            self.verdict("app.example.com"),
            ("in", "https://app.example.com/login"))

    def test_exact_does_not_cover_subdomains(self):
        self.assertEqual(
            self.verdict("example.net"),
            ("unlisted", None))
        self.assertEqual(
            self.verdict("sub.api.example.net"),
            ("unlisted", None))

    def test_unlisted(self):
        self.assertEqual(self.verdict("other.org"),
                         ("unlisted", None))

    def test_case_and_url_query_forms(self):
        self.assertEqual(
            self.verdict("EXAMPLE.com")[0], "in")
        self.assertEqual(
            self.verdict(
                "https://www.example.com/path")[0],
            "in")

    def test_bad_query(self):
        res = bot.program_inscope(
            USER, "برنامج مثال", "not a host!!")
        self.assertEqual(res["verdict"], "badquery")

    def test_exact_out_beats_exact_in(self):
        clean_dossiers()
        bot.program_create_card(
            USER, "Dup",
            "In scope:\n- dup.example.com\n"
            "Out of scope:\n- dup.example.com",
            crtsh_entries=fetch_of({}), now=NOW)
        res = bot.program_inscope(
            USER, "Dup", "dup.example.com")
        self.assertEqual(res["verdict"], "out")

    def test_card_wording(self):
        card = bot.inscope_card(
            USER, "برنامج مثال", "blog.example.com")
        self.assertIn("خارج نطاق", card)
        card2 = bot.inscope_card(
            USER, "برنامج مثال", "other.org")
        self.assertIn("غير مذكور", card2)
        self.assertIn("ليس إذناً", card2)


class TestPolicyGuard(unittest.TestCase):

    def setUp(self):
        clean_dossiers()
        create_f1()

    def test_identical_no_change(self):
        card = bot.program_update_card(
            USER, "برنامج مثال", F1,
            crtsh_entries=fetch_of(FETCH), now=NOW)
        self.assertIn("لا تغيير", card)

    def test_whitespace_variant_is_identical(self):
        variant = F1.replace("\n\n", "\n\n\n\n")
        card = bot.program_update_card(
            USER, "برنامج مثال", variant,
            crtsh_entries=fetch_of(FETCH), now=NOW)
        self.assertIn("لا تغيير", card)

    def test_scope_addition_headlined_and_replaced(self):
        new = F1.replace(
            "| api.example.net | Domain |",
            "| api.example.net | Domain |\n"
            "| new.example.com | Domain |")
        card = bot.program_update_card(
            USER, "برنامج مثال", new,
            crtsh_entries=fetch_of(FETCH), now=NOW)
        self.assertIn("أصول جديدة دخلت النطاق", card)
        self.assertIn("new.example.com", card)
        self.assertIn("استُبدلت اللقطة القديمة",
                      card)
        d = bot.program_get_dossier(USER, "برنامج مثال")
        self.assertIn("new.example.com", d["in"])
        self.assertEqual(d["snapshot"], new)

    def test_removal_and_prohibition_change(self):
        new = F1.replace(
            "- Rate limit: no more than 5 requests "
            "per second.\n", "")
        new = new.replace(
            "| blog.example.com | Domain |\n", "")
        new = new.replace(
            "| example.com | Domain |\n", "")
        card = bot.program_update_card(
            USER, "برنامج مثال", new,
            crtsh_entries=fetch_of(FETCH), now=NOW)
        self.assertIn("أُزيل من داخل النطاق", card)
        self.assertIn("أُزيل من خارج النطاق", card)
        self.assertIn("ممنوعات أُزيلت", card)
        self.assertIn("Rate limit", card)

    def test_text_change_without_set_change(self):
        new = F1 + "\nThanks for participating.\n"
        card = bot.program_update_card(
            USER, "برنامج مثال", new,
            crtsh_entries=fetch_of(FETCH), now=NOW)
        self.assertIn("دون تغيّر في القوائم", card)
        d = bot.program_get_dossier(USER, "برنامج مثال")
        self.assertEqual(d["snapshot"], new)

    def test_map_rebuilt_only_when_roots_change(self):
        calls = []
        fetch = fetch_of(FETCH, calls)
        create_calls = len(calls)
        # prohibition-only change: no rebuild
        new = F1.replace(
            "- Rate limit: no more than 5 requests "
            "per second.\n", "")
        bot.program_update_card(
            USER, "برنامج مثال", new,
            crtsh_entries=fetch, now=NOW)
        self.assertEqual(len(calls), create_calls)
        # root-changing update: rebuild happens
        new2 = new.replace(
            "| api.example.net | Domain |",
            "| api.example.net | Domain |\n"
            "| extra.example.org | Domain |")
        bot.program_update_card(
            USER, "برنامج مثال", new2,
            crtsh_entries=fetch, now=NOW)
        self.assertGreater(len(calls), create_calls)
        self.assertIn("extra.example.org", calls)

    def test_update_missing_dossier(self):
        card = bot.program_update_card(
            USER, "غير موجود", F1,
            crtsh_entries=fetch_of(FETCH), now=NOW)
        self.assertIn("الحراسة على ملف موجود", card)

    def test_update_over_cap_keeps_snapshot(self):
        card = bot.program_update_card(
            USER, "برنامج مثال", "y" * 24001,
            crtsh_entries=fetch_of(FETCH), now=NOW)
        self.assertIn("لم تُمسّ", card)
        d = bot.program_get_dossier(USER, "برنامج مثال")
        self.assertEqual(d["snapshot"], F1)


class TestProgramAccess(unittest.TestCase):

    def setUp(self):
        clean_dossiers()
        create_f1()

    def test_other_user_sees_nothing(self):
        self.assertIsNone(bot.program_get_dossier(
            OTHER, "برنامج مثال"))
        self.assertEqual(
            bot.program_dossiers_for(OTHER), [])
        card = bot.program_show_card(
            OTHER, "برنامج مثال")
        self.assertIn("ليس لديك ملف", card)
        self.assertNotIn("example.com", card)
        self.assertIsNone(bot.program_inscope(
            OTHER, "برنامج مثال", "example.com"))
        card2 = bot.inscope_card(
            OTHER, "برنامج مثال", "example.com")
        self.assertIn("ليس لديك ملف", card2)

    def test_other_user_cannot_update_or_remove(self):
        card = bot.program_update_card(
            OTHER, "برنامج مثال", F3,
            crtsh_entries=fetch_of(FETCH), now=NOW)
        self.assertIn("ليس لديك ملف", card)
        self.assertFalse(bot.program_remove_dossier(
            OTHER, "برنامج مثال"))
        self.assertIsNotNone(
            bot.program_get_dossier(USER, "برنامج مثال"))

    def test_owner_remove(self):
        self.assertTrue(bot.program_remove_dossier(
            USER, "برنامج مثال"))
        self.assertEqual(
            bot.program_dossiers_for(USER), [])


class TestProgramHandlers(unittest.TestCase):

    def setUp(self):
        clean_dossiers()
        with bot.db() as c:
            c.execute("DELETE FROM radar_programs")
            c.execute("DELETE FROM radar_roots")
            c.execute("DELETE FROM radar_names")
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

    def texts(self):
        return [t for _c, t in self.sent]

    def test_two_step_flow(self):
        bot.handle_message(self.msg("/program"))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "program_await_name")
        bot.handle_message(self.msg("برنامج مثال"))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "program_await_policy")
        self.assertIn("24000",
                      self.texts()[-1])
        with mock.patch.object(
                bot, "_crtsh_entries",
                fetch_of(FETCH)):
            bot.handle_message(self.msg(F1))
        self.assertIsNotNone(
            bot.program_get_dossier(USER, "برنامج مثال"))
        self.assertTrue(any("أُنشئ ملف" in t
                            for t in self.texts()))

    def test_one_shot_inline(self):
        with mock.patch.object(
                bot, "_crtsh_entries",
                fetch_of(FETCH)):
            bot.handle_message(
                self.msg("/program برنامج مثال\n" + F1))
        self.assertIsNotNone(
            bot.program_get_dossier(USER, "برنامج مثال"))

    def test_inscope_command_with_spaced_name(self):
        with mock.patch.object(
                bot, "_crtsh_entries",
                fetch_of(FETCH)):
            bot.handle_message(
                self.msg("/program برنامج مثال\n" + F1))
        self.sent.clear()
        bot.handle_message(self.msg(
            "/inscope برنامج مثال blog.example.com"))
        self.assertTrue(any("خارج نطاق" in t
                            for t in self.texts()))
        bot.handle_message(self.msg("/inscope"))
        self.assertTrue(any("الصيغة" in t
                            for t in self.texts()))

    def test_list_show_remove_flows(self):
        with mock.patch.object(
                bot, "_crtsh_entries",
                fetch_of(FETCH)):
            bot.handle_message(
                self.msg("/program برنامج مثال\n" + F1))
            self.sent.clear()
            bot.handle_message(self.msg("/programlist"))
            self.assertTrue(any("برنامج مثال" in t
                                for t in self.texts()))
            bot.handle_message(self.msg(
                "/programshow برنامج مثال"))
            self.assertTrue(any("داخل النطاق (4)" in t
                                for t in self.texts()))
            bot.handle_message(self.msg(
                "/programremove برنامج مثال"))
        self.assertIsNone(
            bot.program_get_dossier(USER, "برنامج مثال"))

    def test_update_flow_via_states(self):
        with mock.patch.object(
                bot, "_crtsh_entries",
                fetch_of(FETCH)):
            bot.handle_message(
                self.msg("/program برنامج مثال\n" + F1))
            bot.handle_message(self.msg(
                "/programupdate برنامج مثال"))
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "programupdate_await_policy")
            self.sent.clear()
            bot.handle_message(self.msg(F1))
        self.assertTrue(any("لا تغيير" in t
                            for t in self.texts()))

    def test_over_cap_policy_keeps_state(self):
        bot.handle_message(self.msg("/program"))
        bot.handle_message(self.msg("برنامج مثال"))
        self.sent.clear()
        bot.handle_message(self.msg("x" * 24001))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "program_await_policy")
        self.assertTrue(any("أطول من الحدّ" in t
                            for t in self.texts()))

    def test_radar_synergy_note(self):
        bot.radar_register_card(
            USER, "برنامج مثال\nexample.com",
            crtsh_entries=fetch_of(
                {"example.com": BASE_COM}), now=NOW)
        with mock.patch.object(
                bot, "_crtsh_entries",
                fetch_of(FETCH)):
            bot.handle_message(
                self.msg("/program برنامج مثال\n" + F1))
        card = bot.program_show_card(USER, "برنامج مثال")
        self.assertIn("لهذا البرنامج رادار يعمل", card)

    def test_callback_sets_state(self):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbq1", "data": "program_card",
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "program_await_name")

    def test_catalog_and_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")
        self.assertIn("(55)", bot.CATALOG_NOTE)
        self.assertIn("ملف البرنامج وحارس السياسات",
                      bot.CATALOG_NOTE)
        self.assertIn("program_card", str(bot.MAIN_KB))


if __name__ == "__main__":
    unittest.main()
