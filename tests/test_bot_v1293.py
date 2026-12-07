"""Tests for bot v12.93 — «🚪 تعداد
سطح المصادقة العلني» (/authsurface) +
«📜 قارئ سياسة كلمات المرور المعلنة»
(/pwpolicy), mega-list stage G3: a
census of the authentication surface an
organization publishes itself (CT names
matched against a published pattern
list, archive-index paths matched
against a published path list, and the
v12.92 identity-document outcomes as
flags) plus a reader for the DECLARED
password policy (the standard
change-password well-known, host-only
on redirect, and policy sentences
quoted verbatim from the
organization's own registration pages
by a published extraction rule).

Fixtures carry INDEPENDENTLY
hand-computed expectations: the CT
fixture's 7 census names yield exactly
4 pattern matches with tags in the
published pattern order; the archive
fixture's 6 URLs yield per-pattern
counts /login=2 and 1 each for
/signin, /oauth, /authorize, /account
and /.well-known/; the registration
fixture's 4 candidate URLs are capped
at 3 fetches (the 4th is never
requested) and its two policy sentences
are quoted character-for-character.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET",
                      "s" * 40)

import bot  # noqa: E402

CHAT = 424242
USER = 964567764


# ------------------------------------------------ fetch stubs

def R(status, body=""):
    """The v12.92 (_am_fetch) result shape."""
    return {"status": status, "body": body,
            "error": None, "error_kind": None}


def E(kind):
    return {"status": None, "body": "",
            "error": "URLError", "error_kind": kind}


def R2(status, body="", location=None):
    """The v12.93 (_as_fetch) result shape."""
    return {"status": status, "body": body,
            "location": location,
            "error": None, "error_kind": None}


def E2(kind):
    return {"status": None, "body": "",
            "location": None,
            "error": "URLError", "error_kind": kind}


class AmRouter:
    """One-argument router for the v12.92
    identity collectors."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        return self.routes.get(url, R(404))


class AsRouter:
    """(url, follow=...) router for the
    v12.93 fetcher."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, url, follow=True):
        self.calls.append((url, follow))
        return self.routes.get(url, R2(404))


def ct_entry(name):
    return {"name_value": name,
            "common_name": name,
            "entry_timestamp":
                "2024-01-01T00:00:00",
            "not_before": "2024-01-01T00:00:00"}


def arch_rows(*urls):
    return ([{"url": url,
              "ts": "20240101000000",
              "status": "200",
              "mime": "text/html"}
             for url in urls], False)


# ------------------------------------------------ fixtures

CT_NAMES = [
    "example.com",
    "login.example.com",
    "my-account.example.com",
    "sso-login.example.com",
    "auth.example.com",
    "www.example.com",
    "mail.example.com",
]


def ct_fetch_ok(_domain):
    return [ct_entry(name) for name in CT_NAMES]


def ct_fetch_fail(_domain):
    return None


ARCH_URLS = [
    "https://example.com/login",
    "https://example.com/account/login",
    "https://example.com/oauth/authorize",
    "https://example.com/.well-known/"
    "openid-configuration",
    "https://example.com/about",
    "https://login.example.com/signin",
]


def wb_fetch_ok(_domain):
    return arch_rows(*ARCH_URLS)


def cc_fetch_empty(_domain):
    return ([], False)


def cc_fetch_fail(_domain):
    return None


OIDC_DOC = """{
  "issuer": "https://example.com",
  "authorization_endpoint":
    "https://example.com/authorize",
  "token_endpoint": "https://example.com/token",
  "jwks_uri": "https://example.com/jwks.json",
  "grant_types_supported": ["authorization_code"],
  "response_types_supported": ["code"],
  "code_challenge_methods_supported": ["S256"],
  "token_endpoint_auth_methods_supported":
    ["client_secret_basic"],
  "scopes_supported": ["openid"]
}"""


def id_fetch_oidc_only():
    return AmRouter({
        "https://example.com/.well-known/"
        "openid-configuration": R(200, OIDC_DOC)})


def id_fetch_down():
    return AmRouter({})


def id_fetch_error():
    def fetch(_url):
        return E("dns")
    return fetch


# ------------------------------------------------ name rule

class NameRuleTest(unittest.TestCase):

    def test_full_label_match(self):
        self.assertEqual(
            bot.authsurface_match_name(
                "login.example.com"), ["login"])
        self.assertEqual(
            bot.authsurface_match_name(
                "sso.example.com"), ["sso"])
        self.assertEqual(
            bot.authsurface_match_name(
                "id.example.com"), ["id"])

    def test_hyphen_components_in_pattern_order(self):
        self.assertEqual(
            bot.authsurface_match_name(
                "my-account.example.com"),
            ["account", "my"])
        self.assertEqual(
            bot.authsurface_match_name(
                "sso-login.example.com"),
            ["login", "sso"])

    def test_non_matches(self):
        self.assertEqual(
            bot.authsurface_match_name(
                "www.example.com"), [])
        self.assertEqual(
            bot.authsurface_match_name(
                "mail.example.com"), [])
        self.assertEqual(
            bot.authsurface_match_name(
                "example.com"), [])
        # a pattern inside a longer component
        # does NOT match: components are whole
        self.assertEqual(
            bot.authsurface_match_name(
                "logins.example.com"), [])
        self.assertEqual(
            bot.authsurface_match_name(
                "mylogin.example.com"), [])


# ------------------------------------------------ CT leg

class CtLegTest(unittest.TestCase):

    def test_fixture_matches_exact(self):
        leg = bot.authsurface_ct_leg(
            "example.com", ct_fetch=ct_fetch_ok)
        self.assertEqual(leg["state"], "ok")
        self.assertEqual(leg["total"], 7)
        self.assertEqual(
            leg["matches"],
            [("auth.example.com", ["auth"]),
             ("login.example.com", ["login"]),
             ("my-account.example.com",
              ["account", "my"]),
             ("sso-login.example.com",
              ["login", "sso"])])

    def test_failed_census_declared(self):
        leg = bot.authsurface_ct_leg(
            "example.com", ct_fetch=ct_fetch_fail)
        self.assertEqual(leg["state"], "failed")
        self.assertEqual(leg["matches"], [])

    def test_raising_census_declared(self):
        def boom(_domain):
            raise RuntimeError("crt.sh down")
        leg = bot.authsurface_ct_leg(
            "example.com", ct_fetch=boom)
        self.assertEqual(leg["state"], "failed")


# ------------------------------------------------ archive leg

class ArchiveLegTest(unittest.TestCase):

    def test_fixture_counts_exact(self):
        leg = bot.authsurface_archive_leg(
            "example.com", wayback_fetch=wb_fetch_ok,
            cc_fetch=cc_fetch_empty)
        self.assertEqual(leg["state"], "ok")
        self.assertEqual(leg["total_urls"], 6)
        counts = {pat: slot["count"]
                  for pat, slot
                  in leg["patterns"].items()
                  if slot["count"]}
        self.assertEqual(counts, {
            "/login": 2, "/signin": 1,
            "/oauth": 1, "/authorize": 1,
            "/account": 1, "/.well-known/": 1})
        self.assertEqual(
            leg["patterns"]["/login"]["examples"],
            ["/login", "/account/login"])
        self.assertEqual(
            leg["patterns"]["/signin"]["examples"],
            ["login.example.com/signin"])
        self.assertEqual(leg["failed_sources"], [])

    def test_one_source_failed_partial(self):
        leg = bot.authsurface_archive_leg(
            "example.com", wayback_fetch=wb_fetch_ok,
            cc_fetch=cc_fetch_fail)
        self.assertEqual(leg["state"], "ok")
        self.assertEqual(leg["failed_sources"],
                         ["commoncrawl"])
        self.assertEqual(leg["total_urls"], 6)

    def test_both_sources_failed(self):
        leg = bot.authsurface_archive_leg(
            "example.com",
            wayback_fetch=lambda _d: None,
            cc_fetch=cc_fetch_fail)
        self.assertEqual(leg["state"], "failed")


# ------------------------------------------------ identity leg

class IdentityLegTest(unittest.TestCase):

    def test_oidc_present_saml_absent(self):
        leg = bot.authsurface_identity_leg(
            "example.com",
            fetch=id_fetch_oidc_only())
        self.assertEqual(leg["oidc"], "present")
        self.assertEqual(leg["saml"], "absent")

    def test_both_absent(self):
        leg = bot.authsurface_identity_leg(
            "example.com", fetch=id_fetch_down())
        self.assertEqual(leg["oidc"], "absent")
        self.assertEqual(leg["saml"], "absent")

    def test_transport_error_unknown(self):
        leg = bot.authsurface_identity_leg(
            "example.com", fetch=id_fetch_error())
        self.assertEqual(leg["oidc"], "unknown")
        self.assertEqual(leg["saml"], "unknown")
        self.assertEqual(leg["oidc_state"],
                         "failed")


# ------------------------------------------------ authsurface card

def surface_kwargs(**over):
    kw = {"ct_fetch": ct_fetch_ok,
          "wayback_fetch": wb_fetch_ok,
          "cc_fetch": cc_fetch_empty,
          "id_fetch": id_fetch_oidc_only()}
    kw.update(over)
    return kw


class AuthsurfaceCardTest(unittest.TestCase):

    def test_full_card(self):
        card = bot.authsurface_card_lookup(
            "example.com", **surface_kwargs())
        self.assertIn(
            "🚪 تعداد سطح المصادقة العلني — "
            "example.com", card)
        self.assertIn(
            "4 اسماً مطابقاً من أصل 7", card)
        self.assertIn(
            "login.example.com — [login]", card)
        self.assertIn(
            "my-account.example.com — "
            "[account، my]", card)
        self.assertIn(
            "/login — 2 مساراً "
            "(أمثلة: /login، /account/login)",
            card)
        self.assertIn(
            "اكتشاف OIDC/OAuth: موجود ✅", card)
        self.assertIn(
            "بيانات SAML الوصفية: غير موجود",
            card)
        self.assertIn(
            "هذا تعداد سطح معلن — وجود بوابة "
            "دخول ليس عيباً", card)

    def test_failed_legs_declared(self):
        card = bot.authsurface_card_lookup(
            "example.com",
            **surface_kwargs(
                ct_fetch=ct_fetch_fail,
                wayback_fetch=lambda _d: None,
                cc_fetch=cc_fetch_fail,
                id_fetch=id_fetch_error()))
        self.assertIn("تعذّر جلب تعداد الشهادات",
                      card)
        self.assertIn("تعذّر فهرسا الأرشيف", card)
        self.assertIn("تعذّر التحقق", card)

    def test_partial_archive_declared(self):
        card = bot.authsurface_card_lookup(
            "example.com",
            **surface_kwargs(cc_fetch=cc_fetch_fail))
        self.assertIn("التعداد جزئي", card)

    def test_bad_target(self):
        card = bot.authsurface_card_lookup(
            "!!!", **surface_kwargs())
        self.assertTrue(card.startswith("❌"))

    def test_ip_target_refused(self):
        card = bot.authsurface_card_lookup(
            "1.2.3.4", **surface_kwargs())
        self.assertTrue(card.startswith("❌"))


# ------------------------------------------------ change-password

CP_URL = ("https://example.com/.well-known/"
          "change-password")


class ChangePasswordTest(unittest.TestCase):

    def test_direct_200(self):
        fetch = AsRouter({CP_URL: R2(200, "ok")})
        res = bot.pwpolicy_change_password(
            "example.com", fetch=fetch)
        self.assertEqual(res["state"], "present")
        self.assertEqual(fetch.calls,
                         [(CP_URL, False)])

    def test_redirect_host_only(self):
        fetch = AsRouter({CP_URL: R2(
            302, "",
            location="https://id.example.com/"
                     "account/change-password"
                     "?next=/home")})
        res = bot.pwpolicy_change_password(
            "example.com", fetch=fetch)
        self.assertEqual(res["state"], "redirect")
        self.assertEqual(res["host"],
                         "id.example.com")

    def test_relative_redirect_same_host(self):
        fetch = AsRouter({CP_URL: R2(
            301, "", location="/account/password")})
        res = bot.pwpolicy_change_password(
            "example.com", fetch=fetch)
        self.assertEqual(res["state"], "redirect")
        self.assertEqual(res["host"],
                         "example.com")

    def test_absent_404(self):
        res = bot.pwpolicy_change_password(
            "example.com", fetch=AsRouter({}))
        self.assertEqual(res["state"], "absent")

    def test_other_status_failed(self):
        fetch = AsRouter({CP_URL: R2(500, "")})
        res = bot.pwpolicy_change_password(
            "example.com", fetch=fetch)
        self.assertEqual(res["state"], "failed")
        self.assertEqual(res["status"], 500)

    def test_transport_failed(self):
        def fetch(_url, follow=True):
            return E2("dns")
        res = bot.pwpolicy_change_password(
            "example.com", fetch=fetch)
        self.assertEqual(res["state"], "failed")
        self.assertIsNone(res["status"])


# ------------------------------------------------ candidates + quotes

REG_URLS = [
    "https://example.com/register",
    "https://example.com/signup",
    "https://example.com/join/partner",
    "https://example.com/create-account",
    "https://example.com/login",
    "https://example.com/about",
]


def wb_fetch_reg(_domain):
    return arch_rows(*REG_URLS)


POLICY_PAGE = (
    "<html><head><title>Join</title>"
    "<script>var hint = \"password must be "
    "at least 99 characters\";</script></head>"
    "<body><h1>Create your account.</h1>"
    "<p>Your password must be at least 8 "
    "characters long.</p>"
    "<p>Passwords must include an uppercase "
    "letter and a number.</p>"
    "<p>Forgot your password? Reset it "
    "here.</p>"
    "<p>Welcome to our service.</p>"
    "</body></html>")

PLAIN_PAGE = (
    "<html><body><p>Join our partner "
    "program today and grow with us.</p>"
    "</body></html>")

EXPECTED_QUOTES = [
    "Your password must be at least 8 "
    "characters long.",
    "Passwords must include an uppercase "
    "letter and a number.",
]


def reg_router():
    return AsRouter({
        "https://example.com/create-account":
            R2(200, POLICY_PAGE),
        "https://example.com/join/partner":
            R2(200, PLAIN_PAGE),
        "https://example.com/register":
            R2(404, "")})


class CandidatesTest(unittest.TestCase):

    def test_candidates_capped_sorted(self):
        cand = bot.pwpolicy_candidates(
            "example.com",
            wayback_fetch=wb_fetch_reg,
            cc_fetch=cc_fetch_empty)
        self.assertEqual(cand["state"], "ok")
        self.assertEqual(cand["total"], 4)
        self.assertEqual(cand["candidates"], [
            "https://example.com/create-account",
            "https://example.com/join/partner",
            "https://example.com/register"])

    def test_archive_failed(self):
        cand = bot.pwpolicy_candidates(
            "example.com",
            wayback_fetch=lambda _d: None,
            cc_fetch=cc_fetch_fail)
        self.assertEqual(cand["state"], "failed")
        self.assertEqual(cand["candidates"], [])

    def test_no_candidates(self):
        cand = bot.pwpolicy_candidates(
            "example.com",
            wayback_fetch=wb_fetch_ok,
            cc_fetch=cc_fetch_empty)
        self.assertEqual(cand["state"], "ok")
        self.assertEqual(cand["total"], 0)


class ExtractQuotesTest(unittest.TestCase):

    def test_two_sentences_exact(self):
        self.assertEqual(
            bot.pwpolicy_extract_quotes(
                POLICY_PAGE), EXPECTED_QUOTES)

    def test_script_body_never_quoted(self):
        page = ("<html><body><script>"
                "var x = \"Your password must "
                "be at least 99 characters "
                "long.\";</script>"
                "<p>Hello there, welcome.</p>"
                "</body></html>")
        self.assertEqual(
            bot.pwpolicy_extract_quotes(page),
            [])

    def test_password_without_cue_not_quoted(self):
        page = ("<html><body><p>Forgot your "
                "password? Reset it here.</p>"
                "</body></html>")
        self.assertEqual(
            bot.pwpolicy_extract_quotes(page),
            [])

    def test_cue_without_password_not_quoted(self):
        page = ("<html><body><p>Our usernames "
                "must be at least 5 characters "
                "long.</p></body></html>")
        self.assertEqual(
            bot.pwpolicy_extract_quotes(page),
            [])

    def test_long_quote_capped(self):
        sent = ("Your password must be at "
                "least 12 characters and "
                + "very " * 40 + "strong indeed.")
        page = f"<html><body><p>{sent}</p>" \
               "</body></html>"
        quotes = bot.pwpolicy_extract_quotes(
            page)
        self.assertEqual(len(quotes), 1)
        self.assertEqual(
            len(quotes[0]), 160 + 1)
        self.assertTrue(
            quotes[0].endswith("…"))


class PagesQuotesTest(unittest.TestCase):

    def test_fetch_cap_and_quotes(self):
        cand = bot.pwpolicy_candidates(
            "example.com",
            wayback_fetch=wb_fetch_reg,
            cc_fetch=cc_fetch_empty)
        fetch = reg_router()
        pages = bot.pwpolicy_pages_quotes(
            cand["candidates"], fetch=fetch)
        self.assertEqual(pages["fetched"], 3)
        self.assertEqual(pages["ok_pages"], 2)
        self.assertEqual(pages["quotes"],
                         EXPECTED_QUOTES)
        fetched_urls = [url for url, _f
                        in fetch.calls]
        self.assertNotIn(
            "https://example.com/signup",
            fetched_urls)
        self.assertEqual(len(fetch.calls), 3)


# ------------------------------------------------ pwpolicy card

def pw_kwargs(**over):
    kw = {"fetch": None,
          "wayback_fetch": wb_fetch_reg,
          "cc_fetch": cc_fetch_empty}
    kw.update(over)
    return kw


class PwpolicyCardTest(unittest.TestCase):

    def test_redirect_card_host_only(self):
        fetch = AsRouter({
            CP_URL: R2(
                302, "",
                location="https://id.example.com/"
                         "account/change-password"
                         "?next=/home"),
            "https://example.com/create-account":
                R2(200, POLICY_PAGE),
            "https://example.com/join/partner":
                R2(200, PLAIN_PAGE),
            "https://example.com/register":
                R2(404, "")})
        card = bot.pwpolicy_card_lookup(
            "example.com", **pw_kwargs(fetch=fetch))
        self.assertIn(
            "📜 سياسة كلمات المرور المعلنة — "
            "example.com", card)
        self.assertIn(
            "يعيد التوجيه إلى المضيف: "
            "id.example.com", card)
        self.assertNotIn(
            "account/change-password", card)
        self.assertNotIn("next=/home", card)
        self.assertIn("نص كما نشرته المنظمة:",
                      card)
        self.assertIn(
            "«Your password must be at least 8 "
            "characters long.»", card)
        self.assertIn(
            "«Passwords must include an "
            "uppercase letter and a number.»",
            card)
        self.assertIn("وُجدت 4 صفحة مرشّحة",
                      card)

    def test_direct_and_absent_states(self):
        fetch = AsRouter({CP_URL: R2(200, "")})
        card = bot.pwpolicy_card_lookup(
            "example.com", **pw_kwargs(fetch=fetch))
        self.assertIn("يردّ مباشرة (HTTP 200)",
                      card)
        card = bot.pwpolicy_card_lookup(
            "example.com",
            **pw_kwargs(fetch=AsRouter({})))
        self.assertIn("غير موجود (HTTP 404)",
                      card)

    def test_no_policy_honest_line(self):
        fetch = AsRouter({CP_URL: R2(200, "")})
        card = bot.pwpolicy_card_lookup(
            "example.com",
            fetch=fetch,
            wayback_fetch=wb_fetch_ok,
            cc_fetch=cc_fetch_empty)
        self.assertIn("لا صفحات تسجيل مرشّحة",
                      card)
        self.assertIn(
            "لا سياسة معلنة قابلة للاستخراج",
            card)

    def test_archive_failed_declared(self):
        card = bot.pwpolicy_card_lookup(
            "example.com",
            fetch=AsRouter({CP_URL: R2(200, "")}),
            wayback_fetch=lambda _d: None,
            cc_fetch=cc_fetch_fail)
        self.assertIn("تعذّر فهرسا الأرشيف",
                      card)

    def test_bad_target(self):
        card = bot.pwpolicy_card_lookup(
            "!!!", fetch=AsRouter({}))
        self.assertTrue(card.startswith("❌"))


# ------------------------------------------------ privacy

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


class PrivacyTest(unittest.TestCase):

    def test_cards_touch_no_storage(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k), log)

        with mock.patch.object(bot, "db", spy_db):
            bot.authsurface_card_lookup(
                "example.com", **surface_kwargs())
            bot.pwpolicy_card_lookup(
                "example.com",
                **pw_kwargs(fetch=reg_router()))
        self.assertEqual(log, [])


# ------------------------------------------------ handler flows

class HandlerFlowTest(unittest.TestCase):

    def setUp(self):
        bot.STATE.clear()
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long

        def fake_send(cid, text, markup=None):
            self.sent.append((cid, text, markup))

        def fake_long(cid, text, markup=None):
            self.sent.append((cid, text, markup))

        bot.send = fake_send
        bot.send_long = fake_long
        patches = [
            mock.patch.object(
                bot, "_crtsh_entries",
                lambda _d: [ct_entry(n)
                            for n in CT_NAMES]),
            mock.patch.object(
                bot, "_arch_fetch_wayback",
                wb_fetch_reg),
            mock.patch.object(
                bot, "_arch_fetch_commoncrawl",
                cc_fetch_empty),
            mock.patch.object(
                bot, "_am_fetch",
                id_fetch_oidc_only()),
            mock.patch.object(
                bot, "_as_fetch", reg_router()),
        ]
        for patch in patches:
            patch.start()
        self._patches = patches

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long
        for patch in self._patches:
            patch.stop()
        bot.STATE.clear()

    def msg(self, text):
        return {"chat": {"id": CHAT},
                "from": {"id": USER}, "text": text}

    def cb(self, data):
        with mock.patch.object(
                bot, "tg", lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_authsurface_bare_opens_step(self):
        bot.handle_message(self.msg("/authsurface"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "authsurface_await_target")
        self.assertTrue(any(
            "تعداد سطح المصادقة" in t
            for t in self.texts()))

    def test_authsurface_button_opens_step(self):
        self.cb("authsurface_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "authsurface_await_target")

    def test_authsurface_one_shot(self):
        bot.handle_message(
            self.msg("/authsurface example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "login.example.com — [login]" in t
            for t in self.texts()))

    def test_authsurface_step_flow(self):
        bot.handle_message(self.msg("/authsurface"))
        bot.handle_message(self.msg("example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "تعداد سطح المصادقة العلني" in t
            for t in self.texts()))

    def test_pwpolicy_bare_opens_step(self):
        bot.handle_message(self.msg("/pwpolicy"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "pwpolicy_await_target")

    def test_pwpolicy_button_opens_step(self):
        self.cb("pwpolicy_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "pwpolicy_await_target")

    def test_pwpolicy_one_shot(self):
        bot.handle_message(
            self.msg("/pwpolicy example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "نص كما نشرته المنظمة" in t
            for t in self.texts()))

    def test_pwpolicy_step_flow(self):
        bot.handle_message(self.msg("/pwpolicy"))
        bot.handle_message(self.msg("example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "سياسة كلمات المرور المعلنة" in t
            for t in self.texts()))

    def test_one_shot_garbage(self):
        bot.handle_message(
            self.msg("/authsurface !!!"))
        self.assertTrue(any(
            t.startswith("❌") for t in self.texts()))


# ------------------------------------------------ wiring

class WiringTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")

    def test_catalog_items(self):
        self.assertIn(
            "(92) تعداد سطح المصادقة العلني",
            bot.CATALOG_NOTE)
        self.assertIn(
            "(93) سياسة كلمات المرور المعلنة",
            bot.CATALOG_NOTE)

    def test_keyboard_buttons(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("authsurface_card", callbacks)
        self.assertIn("pwpolicy_card", callbacks)

    def test_prompts_state_purpose(self):
        self.assertIn("ليس عيباً",
                      bot.AUTHSURFACE_PROMPT)
        self.assertIn("حرفياً",
                      bot.PWPOLICY_PROMPT)


if __name__ == "__main__":
    unittest.main()
