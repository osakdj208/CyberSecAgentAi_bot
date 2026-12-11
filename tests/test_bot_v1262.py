"""Tests for bot v12.62 — «مدقق جاهزية التقرير
وعقل المحكّم» (/reportqa + /patterns).

The rubric fixtures carry INDEPENDENTLY
hand-computed scores (the arithmetic is written
next to each fixture); the taxonomy classifier
matrix (Arabic + English per class); the
informational cap (raw 73 -> 40) and the
out-of-scope headline; the pattern corpus
(add/classify/count/dedupe/cap/remove) and the
triager-mind comparison (class present/absent);
the statelessness of drafts (an adapter spy
asserts the QA path performs reads only, and
the analysis runs with the network poisoned);
caps; non-leak corpora; and the handler flows
(including the /report prefix regression: the
shield flow must stay untouched).
"""
import datetime
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET",
                      "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 662001
OTHER = 662002
CHAT = 777702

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
FETCH = {"example.com": BASE_COM,
         "app.example.com": [entry("app.example.com")],
         "api.example.net": [entry("api.example.net")]}


def fetch_of(table):
    def _fetch(root):
        return table.get(root)
    return _fetch


def clean_all():
    with bot.db() as c:
        c.execute("DELETE FROM program_dossiers")
        c.execute("DELETE FROM pattern_corpus")


def make_dossier(uid=USER, name="برنامج مثال"):
    return bot.program_create_card(
        uid, name, F1, crtsh_entries=fetch_of(FETCH),
        now=NOW)


def dossier():
    return bot.program_get_dossier(USER, "برنامج مثال")


# ------------------------------------------------ fixtures
# Hand-computed against the published rubric:
# asset in +20 / named +8 / out +0; steps >=3
# +25, 1-2 +10; impact full +25, vague +10;
# evidence +10; fix +10; severity +10;
# informational class caps the total at 40.

DRAFT_A_TITLE = (
    "IDOR in api.example.com allows access to "
    "other users' invoices")
DRAFT_A_BODY = """Steps to reproduce:
1. Log in as user A and open my invoices page.
2. Change the invoice id in the request to an invoice owned by user B.
3. Observe that the invoice of user B is returned in the response.
Impact: An attacker can read the private billing data and invoices of any user, exposing sensitive data of thousands of users and their accounts.
Evidence: Attached screenshot and the full HTTP request and response, plus a short video recording.
Severity: P2 (High severity, CVSS 7.5).
Remediation: Enforce access control checks on the server for every invoice object; the recommended fix is to verify ownership before returning data."""
# A: asset in-scope (wildcard) 20 + steps 25
# + impact full 25 + evidence 10 + fix 10
# + severity 10 = 100.

DRAFT_B_TITLE = "Missing security headers on example.com"
DRAFT_B_BODY = """The site example.com does not send important security headers such as Content Security Policy and HSTS.
Steps:
1. Open the site in a browser.
2. Inspect the response headers.
3. Note the missing headers.
Impact: This weakness might be abused in theory.
Evidence: A screenshot of the response headers is attached.
Severity: Low severity.
Remediation: Add the missing security headers to the server configuration."""
# B: asset named, no dossier 8 + steps 25
# + impact vague 10 + evidence 10 + fix 10
# + severity 10 = raw 73; class = config
# (informational) -> capped at 40.

DRAFT_C_TITLE = "Stored XSS in app.example.com comment field"
DRAFT_C_BODY = """Steps to reproduce:
1. Open the comment form on a post.
2. Submit a comment containing my test script payload.
3. Reload the page and watch the script run in the page.
Evidence: screenshot of the alert and a video recording of the run.
Severity: P3.
Remediation: Encode all user output and apply a strict content security policy; the fix is output encoding."""
# C: asset in-scope (URL asset host) 20 + steps
# 25 + impact NONE 0 + evidence 10 + fix 10
# + severity 10 = 75.

DRAFT_D_TITLE = (
    "IDOR in blog.example.com exposes other "
    "users' drafts")
DRAFT_D_BODY = """Steps to reproduce:
1. Log in and open one of my drafts.
2. Change the draft id to a draft owned by another user.
3. Read the returned draft content.
Impact: Any user can read the private drafts and data of other users, harming their privacy.
Evidence: screenshot and HTTP request and response are attached.
Severity: P2.
Remediation: Add access control checks for every draft object."""
# D: asset OUT of scope 0 + steps 25 + impact
# full 25 + evidence 10 + fix 10 + severity 10
# = 80, with the ⛔ headline.

DRAFT_E_TITLE = "SSRF in api.example.com URL fetcher"
DRAFT_E_BODY = """Steps to reproduce:
1. Submit an internal metadata URL to the fetcher.
2. Observe the internal response returned to me.
Impact: The server can be made to reach internal services and return their data, exposing internal data and users' tokens.
Evidence: screenshot of the returned response.
Severity: P2, CVSS 8.0.
Remediation: Allowlist the fetched hosts and block internal ranges; the fix is an allowlist."""
# E: asset in-scope 20 + steps (2) 10 + impact
# full 25 + evidence 10 + fix 10 + severity 10
# = 85.

CORPUS_TITLES = "\n".join([
    "IDOR in orders API exposes customer data",
    "Broken access control on admin panel",
    "Password reset poisoning leads to account takeover",
    "Stored XSS in comments",
    "Missing security headers on the main site",
])
# Corpus classes: access x2, auth x1, xss x1,
# config x1 — total 5.


class TestTaxonomy(unittest.TestCase):

    def test_english_samples(self):
        cases = [
            ("IDOR allows reading other users' data",
             "access"),
            ("Password reset token never expires, "
             "account takeover", "auth"),
            ("SSRF in the image proxy", "ssrf"),
            ("Stored XSS via profile name", "xss"),
            ("Race condition in coupon redemption",
             "logic"),
            ("GraphQL introspection exposes the "
             "full schema", "api"),
            ("Android deeplink opens internal "
             "screens", "mobile"),
            ("Information disclosure of sensitive "
             "data via directory listing", "info"),
            ("Missing security headers and server "
             "banner version disclosure", "config"),
        ]
        for text, want in cases:
            self.assertEqual(
                bot.reportqa_classify(text), want,
                text)

    def test_arabic_samples(self):
        cases = [
            ("تجاوز صلاحيات يسمح بقراءة ملفات "
             "مستخدمين آخرين", "access"),
            ("إعادة تعيين كلمة المرور لا تنتهي "
             "صلاحيتها", "auth"),
            ("غياب ترويسات الأمان وإصدار الخادم "
             "معلن", "config"),
            ("تسريب بيانات حساسة من نسخة احتياطية "
             "مكشوفة", "info"),
        ]
        for text, want in cases:
            self.assertEqual(
                bot.reportqa_classify(text), want,
                text)

    def test_no_hits_is_unclassified(self):
        self.assertIsNone(bot.reportqa_classify(
            "The weather is nice today"))
        self.assertIsNone(bot.reportqa_classify(""))

    def test_api_does_not_fire_inside_words(self):
        # «api» must not hit inside «rapid».
        self.assertIsNone(bot.reportqa_classify(
            "Rapid delivery service overview"))


class TestRubricFixtures(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()

    def test_complete_in_scope_is_100(self):
        res = bot.reportqa_analyze(
            DRAFT_A_TITLE, DRAFT_A_BODY,
            dossier=dossier())
        self.assertEqual(res["scope"], "in")
        self.assertEqual(res["asset_pts"], 20)
        self.assertEqual(res["steps"], 3)
        self.assertEqual(res["steps_pts"], 25)
        self.assertEqual(res["impact"], "full")
        self.assertEqual(res["impact_pts"], 25)
        self.assertEqual(res["evidence_pts"], 10)
        self.assertEqual(res["fix_pts"], 10)
        self.assertEqual(res["severity_pts"], 10)
        self.assertEqual(res["total"], 100)
        self.assertFalse(res["capped"])
        self.assertEqual(res["class"], "access")
        self.assertTrue(res["title_ok"])

    def test_headers_only_capped_at_40(self):
        res = bot.reportqa_analyze(
            DRAFT_B_TITLE, DRAFT_B_BODY)
        self.assertEqual(res["class"], "config")
        self.assertEqual(res["raw"], 73)
        self.assertTrue(res["capped"])
        self.assertEqual(res["total"], 40)
        self.assertEqual(res["impact"], "vague")
        card = bot.reportqa_card(
            USER, None,
            DRAFT_B_TITLE + "\n" + DRAFT_B_BODY)
        self.assertIn("صنف معلوماتي غالباً", card)
        self.assertIn("درجة الجاهزية: 40/100", card)
        self.assertIn("اسأل نفسك", card)

    def test_missing_impact_is_75(self):
        res = bot.reportqa_analyze(
            DRAFT_C_TITLE, DRAFT_C_BODY,
            dossier=dossier())
        self.assertEqual(res["impact"], "none")
        self.assertEqual(res["impact_pts"], 0)
        self.assertEqual(res["total"], 75)
        self.assertEqual(res["class"], "xss")

    def test_out_of_scope_zero_and_headline(self):
        res = bot.reportqa_analyze(
            DRAFT_D_TITLE, DRAFT_D_BODY,
            dossier=dossier())
        self.assertEqual(res["scope"], "out")
        self.assertEqual(res["asset_pts"], 0)
        self.assertEqual(res["matched"],
                         "blog.example.com")
        self.assertEqual(res["total"], 80)
        card = bot.reportqa_card(
            USER, "برنامج مثال",
            DRAFT_D_TITLE + "\n" + DRAFT_D_BODY)
        self.assertIn("⛔", card)
        self.assertIn("خارج نطاق برنامجك", card)
        self.assertIn("درجة الجاهزية: 80/100", card)

    def test_partial_steps_is_85(self):
        res = bot.reportqa_analyze(
            DRAFT_E_TITLE, DRAFT_E_BODY,
            dossier=dossier())
        self.assertEqual(res["steps"], 2)
        self.assertEqual(res["steps_pts"], 10)
        self.assertEqual(res["total"], 85)
        self.assertEqual(res["class"], "ssrf")

    def test_unlisted_asset_named_only(self):
        res = bot.reportqa_analyze(
            "Access control issue in "
            "unknown.example.org panel",
            "1. a\n2. b\n3. c", dossier=dossier())
        self.assertEqual(res["scope"], "unlisted")
        self.assertEqual(res["asset_pts"], 8)

    def test_no_asset_no_points(self):
        res = bot.reportqa_analyze(
            "A serious problem", "some text",
            dossier=dossier())
        self.assertIsNone(res["host"])
        self.assertEqual(res["scope"], "noasset")
        self.assertEqual(res["asset_pts"], 0)

    def test_card_states_not_stored(self):
        card = bot.reportqa_card(
            USER, "برنامج مثال",
            DRAFT_A_TITLE + "\n" + DRAFT_A_BODY)
        self.assertIn("لم تُحفَظ", card)
        self.assertIn("100/100", card)
        self.assertIn("القواعد المعلنة", card)

    def test_named_program_not_found_continues(self):
        card = bot.reportqa_card(
            USER, "برنامج وهمي",
            DRAFT_A_TITLE + "\n" + DRAFT_A_BODY)
        self.assertIn("لم أجد ملفاً", card)
        self.assertIn("أكملت التدقيق بدونه", card)
        # named-only asset: 8 + 25 + 25 + 10
        # + 10 + 10 = 88.
        self.assertIn("88/100", card)

    def test_draft_cap(self):
        card = bot.reportqa_card(
            USER, None, "t\n" + "x" * 12001)
        self.assertIn("أطول من الحدّ", card)
        self.assertIn("12000", card)

    def test_empty_draft(self):
        card = bot.reportqa_card(USER, None, "   ")
        self.assertIn("فارغة", card)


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


class TestStatelessness(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()
        bot.patterns_add(USER, "برنامج مثال",
                         CORPUS_TITLES, now=NOW)

    def test_qa_path_writes_nothing(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k), log)

        with mock.patch.object(bot, "db", spy_db):
            card = bot.reportqa_card(
                USER, "برنامج مثال",
                DRAFT_A_TITLE + "\n" + DRAFT_A_BODY)
        self.assertIn("100/100", card)
        self.assertTrue(log)  # reads did happen
        writes = [s for s in log
                  if s.lstrip().upper().startswith(
                      ("INSERT", "UPDATE", "DELETE",
                       "REPLACE"))]
        self.assertEqual(writes, [])

    def test_qa_zero_network(self):
        with mock.patch.object(
                bot.urllib.request, "urlopen",
                side_effect=AssertionError(
                    "network!")):
            card = bot.reportqa_card(
                USER, "برنامج مثال",
                DRAFT_A_TITLE + "\n" + DRAFT_A_BODY)
        self.assertIn("100/100", card)


class TestPatterns(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()

    def test_add_classifies_and_counts(self):
        res = bot.patterns_add(
            USER, "برنامج مثال", CORPUS_TITLES,
            now=NOW)
        self.assertEqual(res["added"], 5)
        self.assertEqual(res["duplicates"], 0)
        self.assertEqual(res["total"], 5)
        self.assertEqual(
            res["added_counts"],
            {"access": 2, "auth": 1, "xss": 1,
             "config": 1})
        rows = bot.patterns_get(USER, "برنامج مثال")
        self.assertEqual(len(rows), 5)

    def test_dedupe_within_and_across_pastes(self):
        bot.patterns_add(USER, "برنامج مثال",
                         CORPUS_TITLES, now=NOW)
        res = bot.patterns_add(
            USER, "برنامج مثال", CORPUS_TITLES,
            now=NOW)
        self.assertEqual(res["added"], 0)
        self.assertEqual(res["duplicates"], 5)
        res2 = bot.patterns_add(
            USER, "برنامج مثال",
            "Stored XSS in comments\n"
            "Stored XSS in comments", now=NOW)
        self.assertEqual(res2["added"], 0)
        self.assertEqual(res2["duplicates"], 1)

    def test_line_cap_200(self):
        text = "\n".join(
            f"Missing headers variant {i}"
            for i in range(205))
        res = bot.patterns_add(
            USER, "برنامج مثال", text, now=NOW)
        self.assertTrue(res["truncated"])
        self.assertEqual(res["processed"], 200)
        self.assertEqual(res["total"], 200)
        card = bot.patterns_add_card(
            USER, "برنامج مثال", text, now=NOW)
        self.assertIn("تجاوزت حدّ", card)

    def test_unclassified_stored_as_other(self):
        res = bot.patterns_add(
            USER, "برنامج مثال",
            "Quarterly newsletter about the office",
            now=NOW)
        self.assertEqual(res["added_counts"],
                         {"other": 1})

    def test_list_and_remove(self):
        bot.patterns_add(USER, "برنامج مثال",
                         CORPUS_TITLES, now=NOW)
        card = bot.patterns_list_card(USER)
        self.assertIn("برنامج مثال", card)
        self.assertIn("5 عنواناً", card)
        self.assertIn("تجاوز ضوابط الوصول", card)
        n = bot.patterns_remove(USER, "برنامج مثال")
        self.assertEqual(n, 5)
        self.assertEqual(
            bot.patterns_get(USER, "برنامج مثال"),
            [])
        card2 = bot.patterns_remove_card(
            USER, "برنامج مثال")
        self.assertIn("ليس لديك مدوّنة", card2)

    def test_bad_program_name(self):
        res = bot.patterns_add(USER, "x", "title",
                                 now=NOW)
        self.assertIn("error", res)

    def test_non_leak(self):
        bot.patterns_add(USER, "برنامج مثال",
                         CORPUS_TITLES, now=NOW)
        self.assertEqual(
            bot.patterns_get(OTHER, "برنامج مثال"),
            [])
        card = bot.patterns_list_card(OTHER)
        self.assertIn("لا مدوّنات بعد", card)
        self.assertEqual(
            bot.patterns_remove(OTHER, "برنامج مثال"),
            0)
        self.assertEqual(
            len(bot.patterns_get(USER,
                                 "برنامج مثال")), 5)
        qa = bot.reportqa_card(
            OTHER, "برنامج مثال",
            DRAFT_A_TITLE + "\n" + DRAFT_A_BODY)
        self.assertNotIn("عقل المحكّم", qa)


class TestTriagerMind(unittest.TestCase):

    def setUp(self):
        clean_all()
        make_dossier()
        bot.patterns_add(USER, "برنامج مثال",
                         CORPUS_TITLES, now=NOW)

    def test_class_present_in_corpus(self):
        card = bot.reportqa_card(
            USER, "برنامج مثال",
            DRAFT_A_TITLE + "\n" + DRAFT_A_BODY)
        self.assertIn("عقل المحكّم", card)
        self.assertIn("5 عنواناً لصقتها أنت", card)
        self.assertIn("دفعه برنامجك 2 مرة", card)

    def test_class_absent_is_caution(self):
        card = bot.reportqa_card(
            USER, "برنامج مثال",
            DRAFT_E_TITLE + "\n" + DRAFT_E_BODY)
        self.assertIn("عقل المحكّم", card)
        self.assertIn("إشارة حذر", card)
        self.assertIn("ليس دليل رفض", card)

    def test_no_corpus_no_section(self):
        clean_all()
        make_dossier()
        card = bot.reportqa_card(
            USER, "برنامج مثال",
            DRAFT_A_TITLE + "\n" + DRAFT_A_BODY)
        self.assertNotIn("عقل المحكّم", card)


class TestHandlers(unittest.TestCase):

    def setUp(self):
        clean_all()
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

    def msg(self, text, uid=USER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid}, "text": text}

    def texts(self):
        return [t for _c, t in self.sent]

    def _make_dossier(self):
        with mock.patch.object(
                bot, "_crtsh_entries",
                fetch_of(FETCH)):
            bot.handle_message(self.msg(
                "/program برنامج مثال\n" + F1))

    def test_reportqa_two_step_with_program(self):
        self._make_dossier()
        bot.handle_message(self.msg("/reportqa"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "reportqa_await_program")
        bot.handle_message(self.msg("برنامج مثال"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "reportqa_await_draft")
        self.assertIn("12000", self.texts()[-1])
        self.sent.clear()
        bot.handle_message(self.msg(
            DRAFT_A_TITLE + "\n" + DRAFT_A_BODY))
        self.assertTrue(any("100/100" in t
                            for t in self.texts()))
        self.assertTrue(any("لم تُحفَظ" in t
                            for t in self.texts()))
        self.assertNotIn(CHAT, bot.STATE)

    def test_reportqa_skip_program(self):
        bot.handle_message(self.msg("/reportqa"))
        bot.handle_message(self.msg("تخطي"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "reportqa_await_draft")
        self.assertIsNone(
            bot.STATE[CHAT]["program"])
        self.sent.clear()
        bot.handle_message(self.msg(
            DRAFT_B_TITLE + "\n" + DRAFT_B_BODY))
        self.assertTrue(any("40/100" in t
                            for t in self.texts()))
        self.assertTrue(any("صنف معلوماتي" in t
                            for t in self.texts()))

    def test_reportqa_one_shot(self):
        self._make_dossier()
        self.sent.clear()
        bot.handle_message(self.msg(
            "/reportqa برنامج مثال\n"
            + DRAFT_A_TITLE + "\n" + DRAFT_A_BODY))
        self.assertTrue(any("100/100" in t
                            for t in self.texts()))

    def test_reportqa_over_cap_keeps_state(self):
        bot.handle_message(self.msg("/reportqa"))
        bot.handle_message(self.msg("تخطي"))
        self.sent.clear()
        bot.handle_message(self.msg(
            "t\n" + "x" * 12001))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "reportqa_await_draft")
        self.assertTrue(any("أطول من الحدّ" in t
                            for t in self.texts()))

    def test_patterns_flow(self):
        bot.handle_message(self.msg("/patterns"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "patterns_await_program")
        bot.handle_message(self.msg("برنامج مثال"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "patterns_await_titles")
        self.sent.clear()
        bot.handle_message(self.msg(CORPUS_TITLES))
        self.assertTrue(any("أُضيف 5 جديداً" in t
                            for t in self.texts()))
        self.assertEqual(
            len(bot.patterns_get(USER,
                                 "برنامج مثال")), 5)
        bot.handle_message(self.msg("/patternslist"))
        self.assertTrue(any("5 عنواناً" in t
                            for t in self.texts()))
        bot.handle_message(self.msg(
            "/patternsremove برنامج مثال"))
        self.assertEqual(
            bot.patterns_get(USER, "برنامج مثال"),
            [])

    def test_patterns_one_shot(self):
        bot.handle_message(self.msg(
            "/patterns برنامج مثال\n"
            + CORPUS_TITLES))
        self.assertEqual(
            len(bot.patterns_get(USER,
                                 "برنامج مثال")), 5)

    def test_report_prefix_regression(self):
        # /report stays the shield flow — the QA
        # commands must not swallow it.
        bot.handle_message(self.msg("/report"))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "report_await_url")

    def test_callbacks_set_state(self):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbq1", "data": "reportqa_card",
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "reportqa_await_program")
            bot.handle_callback({
                "id": "cbq2", "data": "patterns_card",
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "patterns_await_program")

    def test_catalog_and_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")
        self.assertIn("(56)", bot.CATALOG_NOTE)
        self.assertIn("مدقق جاهزية التقرير",
                      bot.CATALOG_NOTE)
        self.assertIn("reportqa_card",
                      str(bot.MAIN_KB))
        self.assertIn("patterns_card",
                      str(bot.MAIN_KB))


if __name__ == "__main__":
    unittest.main()
