"""Bot v12.10 deep headers / CORS / CSP card:
(1) CSP parsed directive-by-directive — unsafe-inline/eval,
    wildcard, data:, missing default-src/frame-ancestors/
    object-src each flagged with severity + fix;
(2) CORS verdicts from three benign Origin probes: reflection,
    reflection+credentials, wildcard+credentials, wildcard,
    restricted, absent, and failed probe (تعذّر الفحص);
(3) HSTS and the standard header set, cookie-flag audit with
    NAMES ONLY (values never read into any output);
(4) A+..F grade by documented caps (lowest wins; unknown is
    never punished or rewarded).
All network access is mocked; nothing here touches the internet."""
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

STRONG_HEADERS = {
    "content-security-policy": [
        "default-src 'self'; script-src 'self'; "
        "object-src 'none'; frame-ancestors 'self'; "
        "base-uri 'self'"],
    "strict-transport-security": [
        "max-age=63072000; includeSubDomains; preload"],
    "x-content-type-options": ["nosniff"],
    "x-frame-options": ["DENY"],
    "referrer-policy": ["strict-origin-when-cross-origin"],
    "permissions-policy": ["camera=(), microphone=()"],
    "cross-origin-opener-policy": ["same-origin"],
    "set-cookie": ["sid=VALUE1; Secure; HttpOnly; SameSite=Lax"],
}

WEAK_HEADERS = {
    "content-security-policy": [
        "script-src 'unsafe-inline' 'unsafe-eval' data: *"],
    "set-cookie": ["sess=VALUE2; Path=/"],
}


def base(headers, scheme="https"):
    return {"final_url": f"{scheme}://fixture.example/",
            "scheme": scheme, "status": 200, "headers": headers}


def probe(kind, acao=None, acac=None, error=None,
          origin="https://evil-origin-test.example"):
    return {"kind": kind, "origin": origin, "acao": acao,
            "acac": acac, "error": error}


def texts(result, section=None):
    checks = (result["sections"][section] if section
              else result["findings"])
    return " | ".join(c["text"] for c in checks)


class CspParserTest(unittest.TestCase):
    def test_parse_directives(self):
        d = bot._parse_csp("default-src 'self'; script-src a b; "
                           "object-src 'none'")
        self.assertEqual(d["default-src"], ["'self'"])
        self.assertEqual(d["script-src"], ["a", "b"])
        self.assertEqual(d["object-src"], ["'none'"])

    def test_effective_falls_back_to_default_src(self):
        d = bot._parse_csp("default-src 'none'")
        self.assertEqual(bot._csp_effective(d, "script-src"),
                         ["'none'"])
        self.assertIsNone(bot._csp_effective({}, "script-src"))


class CspChecksTest(unittest.TestCase):
    def test_strong_csp_clean(self):
        r = bot.headers_analyze(base(STRONG_HEADERS), [])
        self.assertIn("CSP قوية", texts(r, "csp"))

    def test_absent_csp_flagged_and_caps(self):
        r = bot.headers_analyze(base({}), [])
        self.assertIn("غائبة", texts(r, "csp"))
        self.assertEqual(r["grade"], "B")   # CSP cap B, HSTS cap A

    def test_weak_csp_all_flags(self):
        r = bot.headers_analyze(base(WEAK_HEADERS), [])
        blob = texts(r, "csp")
        for needle in ("unsafe-inline", "unsafe-eval", "data:",
                       "(*)"):
            self.assertIn(needle, blob)
        self.assertIn("default-src", blob)

    def test_wildcard_caps_d(self):
        h = {"content-security-policy": ["script-src *"]}
        r = bot.headers_analyze(base(h), [])
        self.assertEqual(r["grade"], "D")

    def test_unsafe_inline_caps_c(self):
        h = {"content-security-policy": [
            "default-src 'self'; script-src 'self' "
            "'unsafe-inline'; object-src 'none'; "
            "frame-ancestors 'self'; base-uri 'self'"],
            "strict-transport-security": ["max-age=63072000"],
            "x-content-type-options": ["nosniff"],
            "x-frame-options": ["DENY"],
            "referrer-policy": ["no-referrer"],
            "permissions-policy": ["camera=()"]}
        r = bot.headers_analyze(base(h), [])
        self.assertEqual(r["grade"], "C")

    def test_nonce_mitigates_unsafe_inline(self):
        h = {"content-security-policy": [
            "script-src 'unsafe-inline' 'nonce-abc123'"]}
        r = bot.headers_analyze(base(h), [])
        csp = [c for c in r["sections"]["csp"]
               if "unsafe-inline" in c["text"]]
        self.assertEqual(csp[0]["severity"], bot._SEV_LOW)


class CorsVerdictTest(unittest.TestCase):
    def analyze(self, probes):
        return bot.headers_analyze(base(STRONG_HEADERS), probes)

    def test_reflection_with_credentials_is_high(self):
        r = self.analyze([probe(
            "نطاق غريب", acao="https://evil-origin-test.example",
            acac="true")])
        cors = r["sections"]["cors"]
        self.assertEqual(cors[0]["severity"], bot._SEV_HIGH)
        self.assertEqual(r["grade"], "D")

    def test_reflection_without_credentials(self):
        r = self.analyze([probe(
            "نطاق غريب", acao="https://evil-origin-test.example")])
        self.assertEqual(r["sections"]["cors"][0]["severity"],
                         bot._SEV_MED)

    def test_wildcard_with_credentials(self):
        r = self.analyze([probe("نطاق غريب", acao="*",
                                acac="true")])
        self.assertEqual(r["sections"]["cors"][0]["severity"],
                         bot._SEV_MED)
        self.assertIn("متناقض", texts(r, "cors"))

    def test_wildcard_plain_is_low(self):
        r = self.analyze([probe("نطاق غريب", acao="*")])
        self.assertEqual(r["sections"]["cors"][0]["severity"],
                         bot._SEV_LOW)

    def test_restricted_and_absent_are_ok(self):
        r = self.analyze([
            probe("نطاق غريب", acao="https://app.example.com"),
            probe("أصل فارغ null", acao=None, origin="null")])
        self.assertTrue(all(c["severity"] == "✅"
                            for c in r["sections"]["cors"]))

    def test_failed_probe_is_honest_unknown(self):
        r = self.analyze([probe("نطاق غريب", error="TimeoutError")])
        self.assertIn("تعذّر الفحص", texts(r, "cors"))
        # unknown never punishes: strong headers still grade A+
        self.assertEqual(r["grade"], "A+")


class OtherHeadersTest(unittest.TestCase):
    def test_strong_full_grade_a_plus(self):
        r = bot.headers_analyze(base(STRONG_HEADERS), [])
        self.assertEqual(r["grade"], "A+")

    def test_http_scheme_caps_c(self):
        r = bot.headers_analyze(base(STRONG_HEADERS,
                                     scheme="http"), [])
        self.assertEqual(r["grade"], "C")
        self.assertIn("HTTP بلا تشفير", texts(r, "other"))

    def test_short_hsts_flagged(self):
        h = dict(STRONG_HEADERS)
        h["strict-transport-security"] = ["max-age=300"]
        r = bot.headers_analyze(base(h), [])
        self.assertIn("قصيرة العمر", texts(r, "other"))
        self.assertEqual(r["grade"], "B")

    def test_missing_xcto_and_frame_flagged(self):
        h = {"content-security-policy": [
            "default-src 'self'; script-src 'self'; "
            "object-src 'none'; base-uri 'self'"]}
        r = bot.headers_analyze(base(h), [])
        blob = texts(r, "other")
        self.assertIn("X-Content-Type-Options غائبة", blob)
        self.assertIn("clickjacking", blob)


class CookieAuditTest(unittest.TestCase):
    def test_flagless_cookie_flagged(self):
        r = bot.headers_analyze(base(WEAK_HEADERS), [])
        blob = texts(r, "cookies")
        self.assertIn("sess", blob)
        self.assertIn("HttpOnly", blob)
        self.assertIn("Secure", blob)
        self.assertIn("SameSite", blob)

    def test_complete_cookie_ok(self):
        r = bot.headers_analyze(base(STRONG_HEADERS), [])
        self.assertIn("الأعلام مكتملة", texts(r, "cookies"))

    def test_cookie_value_never_in_output(self):
        r = bot.headers_analyze(base(STRONG_HEADERS), [])
        self.assertNotIn("VALUE1", repr(r))
        r2 = bot.headers_analyze(base(WEAK_HEADERS), [])
        self.assertNotIn("VALUE2", repr(r2))

    def test_no_cookies_is_informational(self):
        r = bot.headers_analyze(base({}), [])
        self.assertIn("لم يضع أي كوكيز", texts(r, "cookies"))


class CardRenderTest(unittest.TestCase):
    def fake_fetch(self, url, origin=None):
        if origin is None:
            return {"status": 200, "final_url": url,
                    "headers": WEAK_HEADERS}
        return {"status": 200, "final_url": url, "headers": {
            "access-control-allow-origin": [origin],
            "access-control-allow-credentials": ["true"]}}

    def test_card_end_to_end(self):
        with mock.patch.object(bot, "_headers_fetch",
                               self.fake_fetch):
            card = bot.headers_card_lookup("fixture.example")
        self.assertIn("بطاقة الترويسات", card)
        self.assertIn("الدرجة العامة: D", card)
        self.assertIn("يعكس أي Origin", card)
        self.assertIn("sess", card)
        self.assertNotIn("VALUE2", card)
        self.assertIn("قيم الكوكيز لا تُقرأ", card)

    def test_base_fetch_failure_is_honest(self):
        def boom(url, origin=None):
            raise OSError("no route")

        with mock.patch.object(bot, "_headers_fetch", boom):
            card = bot.headers_card_lookup("down.example")
        self.assertIn("لا بطاقة ولا تخمين", card)

    def test_invalid_target_rejected(self):
        card = bot.headers_card_lookup("not a host!!")
        self.assertTrue(card.startswith("❌"))


class WiringTest(unittest.TestCase):
    def test_menu_button_present(self):
        callbacks = [btn["callback_data"]
                     for row in bot.MAIN_KB["inline_keyboard"]
                     for btn in row]
        self.assertIn("headers_card", callbacks)

    def test_version_bumped(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")

    def test_command_sets_state(self):
        sent = []
        with mock.patch.object(
                bot, "send",
                lambda chat_id, text, markup=None: sent.append(text)):
            bot.handle_message({"chat": {"id": 99130},
                                "from": {"id": 99130},
                                "text": "/headers"})
        self.assertEqual(bot.STATE[99130]["step"],
                         "headers_await_target")
        self.assertTrue(any("ترويسات" in t for t in sent))
        bot.STATE.pop(99130, None)


if __name__ == "__main__":
    unittest.main()
