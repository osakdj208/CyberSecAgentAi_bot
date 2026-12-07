"""Tests for bot v12.73 — «🛡️ كاشف الجدار +
🔖 بصمة الأيقونة» (stage T5 of the students'
100-tool table queue): two PASSIVE legs
inside the existing /tech card.

The WAF leg matches a published signature
table against the artifacts of the ordinary
response only — the fixtures here are
response dicts, and no test (or code path)
ever sends a provocative request. The
favicon leg is proven against published
MurmurHash3 vectors: mmh3(b"") == 0 and
mmh3(b"foo") == -156908512 (the mmh3
package's documented values), and the
published favicon vector from
phishdestroy.io's favicon-hash tool page:
a 108-byte 16x16 PNG (MD5
687bba8c4cd9980ec195986b32ee42cb) whose
Shodan http.favicon.hash is 2033577382.
The pure-Python implementation was also
verified bit-exact against the reference
mmh3 package over 109 fuzz vectors during
the build (scratch/v1273).
"""
import base64
import hashlib
import os
import random
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN",
                      "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET",
                      "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

# The published favicon vector (see docstring).
PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9h"
    "AAAAM0lEQVR42mPgFhT/TwlmABF2z7aShWljwMevX/"
    "Biog1At20IGkD1MCA5FkayAQOTFyjBAJ3am11k6YHE"
    "AAAAAElFTkSuQmCC")
PNG_BYTES = base64.b64decode(PNG_B64)
PNG_HASH = 2033577382

PLAIN_BODY = "<html><body>hello</body></html>"


def _fetched(body=PLAIN_BODY, headers=None,
             cookies="", cookie_names=None,
             final_url="https://example.com/"):
    out = {"final_url": final_url, "status": 200,
           "headers": headers or {},
           "cookies": cookies, "body": body,
           "truncated": False}
    if cookie_names is not None:
        out["cookie_names"] = cookie_names
    return out


def _fav_ok(raw=PNG_BYTES, ctype="image/png",
            status=200, truncated=False):
    return {"status": status,
            "content_type": ctype, "raw": raw,
            "truncated": truncated}


class TestMmh3(unittest.TestCase):

    def test_published_scalar_vectors(self):
        self.assertEqual(bot._mmh3_x86_32(b""), 0)
        self.assertEqual(
            bot._mmh3_x86_32(b"foo"), -156908512)
        self.assertEqual(
            bot._mmh3_x86_32(b"foo", 42),
            -1322301282)

    def test_determinism_and_signed_range(self):
        rng = random.Random(1273)
        for n in (0, 1, 3, 4, 5, 8, 63, 64, 65,
                  300):
            data = bytes(rng.randrange(256)
                         for _ in range(n))
            first = bot._mmh3_x86_32(data)
            self.assertEqual(
                first, bot._mmh3_x86_32(data))
            self.assertTrue(
                -2**31 <= first < 2**31)

    def test_published_favicon_vector(self):
        self.assertEqual(len(PNG_BYTES), 108)
        self.assertEqual(
            hashlib.md5(PNG_BYTES).hexdigest(),
            "687bba8c4cd9980ec195986b32ee42cb")
        self.assertEqual(
            bot.favicon_hash(PNG_BYTES), PNG_HASH)


class TestWafDetect(unittest.TestCase):

    def _vendors(self, fetched):
        return {item["vendor"]: item["artifact"]
                for item in bot.waf_detect(fetched)}

    def test_cloudflare_cf_ray(self):
        got = self._vendors(_fetched(
            headers={"cf-ray": "8f00-ORD"}))
        self.assertEqual(got["Cloudflare"],
                         "ترويسة cf-ray")

    def test_cloudflare_cookies_and_server(self):
        got = self._vendors(_fetched(
            cookie_names=["__cf_bm"]))
        self.assertIn("Cloudflare", got)
        got = self._vendors(_fetched(
            headers={"server": "cloudflare"}))
        self.assertEqual(
            got["Cloudflare"],
            "ترويسة Server: cloudflare")

    def test_cloudflare_near_misses(self):
        got = self._vendors(_fetched(
            headers={"server": "cloudflarex"},
            cookie_names=["__cf_bmx"]))
        self.assertNotIn("Cloudflare", got)

    def test_akamai(self):
        got = self._vendors(_fetched(
            cookie_names=["ak_bmsc"]))
        self.assertEqual(got["Akamai"],
                         "كوكيز ak_bmsc")
        got = self._vendors(_fetched(headers={
            "x-akamai-transformed": "9 - 0 -"}))
        self.assertEqual(
            got["Akamai"],
            "ترويسة x-akamai-transformed")
        got = self._vendors(_fetched(
            cookie_names=["ak_bmsc_evil"]))
        self.assertNotIn("Akamai", got)

    def test_aws_waf(self):
        got = self._vendors(_fetched(
            cookie_names=["aws-waf-token"]))
        self.assertIn("AWS WAF", got)
        got = self._vendors(_fetched(headers={
            "x-amzn-trace-id": "Root=1-abc"}))
        self.assertEqual(got["AWS WAF"],
                         "ترويسة x-amzn-trace-id")
        # CloudFront's x-amz-* is NOT x-amzn-*.
        got = self._vendors(_fetched(headers={
            "x-amz-cf-id": "xyz"}))
        self.assertNotIn("AWS WAF", got)

    def test_imperva(self):
        got = self._vendors(_fetched(
            cookie_names=["incap_ses_123_456"]))
        self.assertEqual(got["Imperva/Incapsula"],
                         "كوكيز incap_ses_123_456")
        got = self._vendors(_fetched(
            cookie_names=["visid_incap_789"]))
        self.assertIn("Imperva/Incapsula", got)
        got = self._vendors(_fetched(
            headers={"x-iinfo": "1-2-3"}))
        self.assertIn("Imperva/Incapsula", got)
        got = self._vendors(_fetched(
            cookie_names=["incap_ses"]))
        self.assertNotIn("Imperva/Incapsula",
                         got)

    def test_f5_ts_cookie_strict_shape(self):
        got = self._vendors(_fetched(
            cookie_names=["TS01e5f9c3"]))
        self.assertEqual(got["F5 BIG-IP"],
                         "كوكيز TS01e5f9c3")
        for bad in ("TS123", "TSXYZ12345",
                    "TSessionId", "TS_01e5f9c3",
                    "TS01e5f9c", "ts01e5f9c3"):
            got = self._vendors(_fetched(
                cookie_names=[bad]))
            self.assertNotIn("F5 BIG-IP", got,
                             bad)

    def test_sucuri(self):
        got = self._vendors(_fetched(
            headers={"x-sucuri-id": "1"}))
        self.assertIn("Sucuri", got)
        got = self._vendors(_fetched(
            headers={"x-sucuri-cache": "HIT"}))
        self.assertIn("Sucuri", got)

    def test_modsecurity_explicit_marker_only(self):
        got = self._vendors(_fetched(
            body="<html>ModSecurity audit "
                 "log</html>"))
        self.assertIn("ModSecurity", got)
        got = self._vendors(_fetched(
            body="<html>powered by mod_security"
                 "</html>"))
        self.assertIn("ModSecurity", got)
        got = self._vendors(_fetched(
            body="<html>we take security "
                 "seriously</html>"))
        self.assertNotIn("ModSecurity", got)

    def test_fastly(self):
        got = self._vendors(_fetched(headers={
            "x-fastly-request-id": "ab12"}))
        self.assertEqual(
            got["Fastly"],
            "ترويسة x-fastly-request-id")
        got = self._vendors(_fetched(
            headers={"via": "1.1 fastly"}))
        self.assertIn("Fastly", got)
        got = self._vendors(_fetched(
            headers={"via": "1.1 varnish"}))
        self.assertNotIn("Fastly", got)

    def test_no_hit_and_multi_vendor(self):
        self.assertEqual(
            bot.waf_detect(_fetched()), [])
        got = self._vendors(_fetched(
            headers={"cf-ray": "x",
                     "server": "cloudflare"},
            cookie_names=["__cf_bm", "ak_bmsc"]))
        self.assertEqual(set(got),
                         {"Cloudflare", "Akamai"})
        # one entry per vendor, first signature
        self.assertEqual(got["Cloudflare"],
                         "ترويسة cf-ray")

    def test_cookie_names_fallback_parser(self):
        joined = ("ak_bmsc=AA; expires=Wed, 21 "
                  "Oct 2015 07:28:00 GMT; path=/; "
                  "__cf_bm=BB; path=/; Secure")
        got = self._vendors(_fetched(
            cookies=joined))
        self.assertIn("Akamai", got)
        self.assertIn("Cloudflare", got)
        self.assertEqual(
            bot._cookie_names_of(
                {"cookies": joined}),
            ["ak_bmsc", "__cf_bm"])

    def test_card_no_hit_honesty_line(self):
        card = "\n".join(bot.waf_card_lines(
            _fetched()))
        self.assertIn("لم تُرصد بصمة جدار معروفة",
                      card)
        self.assertIn("هذا لا ينفي وجوده", card)


class TestFaviconLeg(unittest.TestCase):

    def _lines(self, got=None, exc=None,
               fetched=None):
        if exc is not None:
            def fetch(url):
                raise exc
        else:
            def fetch(url):
                return got
        return "\n".join(bot.favicon_card_lines(
            fetched or _fetched(),
            favicon_fetch=fetch))

    def test_real_icon_hash_lines(self):
        card = self._lines(got=_fav_ok())
        self.assertIn(str(PNG_HASH), card)
        self.assertIn(
            f"http.favicon.hash:{PNG_HASH}", card)
        self.assertIn("108 بايت", card)
        self.assertIn("image/png", card)

    def test_fetch_failure_declared(self):
        card = self._lines(exc=OSError("down"))
        self.assertIn("تعذّر جلب /favicon.ico",
                      card)
        self.assertIn("لم تُحسب بصمة", card)
        self.assertNotIn("http.favicon.hash:",
                         card)

    def test_html_masquerade_by_content_type(self):
        card = self._lines(got=_fav_ok(
            raw=b"<html><title>404</title>",
            ctype="text/html", status=404))
        self.assertIn("ليست أيقونة حقيقية", card)
        self.assertNotIn("http.favicon.hash:",
                         card)

    def test_html_masquerade_by_sniff(self):
        card = self._lines(got=_fav_ok(
            raw=b"<!DOCTYPE html><html>x</html>",
            ctype="image/x-icon"))
        self.assertIn("ليست أيقونة حقيقية", card)
        self.assertNotIn("http.favicon.hash:",
                         card)

    def test_empty_and_truncated_declared(self):
        card = self._lines(got=_fav_ok(raw=b""))
        self.assertIn("فارغاً", card)
        self.assertNotIn("http.favicon.hash:",
                         card)
        card = self._lines(got=_fav_ok(
            truncated=True))
        self.assertIn("أكبر من حدّ القراءة", card)
        self.assertNotIn("http.favicon.hash:",
                         card)

    def test_svg_icon_is_hashed(self):
        svg = (b'<svg xmlns="http://www.w3.org/'
               b'2000/svg"></svg>')
        card = self._lines(got=_fav_ok(
            raw=svg, ctype="image/svg+xml"))
        self.assertIn(
            f"http.favicon.hash:"
            f"{bot.favicon_hash(svg)}", card)

    def test_same_host_url_and_missing_url(self):
        seen = {}

        def fetch(url):
            seen["url"] = url
            return _fav_ok()
        bot.favicon_card_lines(
            _fetched(final_url="https://sub."
                     "example.co.uk:8443/p?q=1"),
            favicon_fetch=fetch)
        self.assertEqual(
            seen["url"],
            "https://sub.example.co.uk:8443"
            "/favicon.ico")
        card = "\n".join(bot.favicon_card_lines(
            _fetched(final_url=""),
            favicon_fetch=fetch))
        self.assertIn("تعذّر تحديد عنوان", card)


class TestCardIntegration(unittest.TestCase):

    def test_both_legs_render_inside_tech_card(
            self):
        fetched = _fetched(
            body="<html><meta name=\"generator\" "
                 "content=\"WordPress 6.5.2\">"
                 "</html>",
            headers={"cf-ray": "8f00-ORD",
                     "server": "cloudflare"},
            cookie_names=["__cf_bm"])
        with mock.patch.object(
                bot, "_tech_fetch",
                return_value=fetched), \
             mock.patch.object(
                bot, "_favicon_fetch",
                return_value=_fav_ok()) as fav:
            card = bot.tech_card_lookup(
                "example.com")
        self.assertEqual(
            fav.call_args[0][0],
            "https://example.com/favicon.ico")
        self.assertIn("WordPress", card)
        self.assertIn("🛡️ كاشف الجدار", card)
        self.assertIn("Cloudflare — من ترويسة "
                      "cf-ray", card)
        self.assertIn("🔖 بصمة الأيقونة", card)
        self.assertIn(
            f"http.favicon.hash:{PNG_HASH}",
            card)
        self.assertIn("غياب بصمة جدار لا يعني "
                      "غيابه", card)

    def test_legs_fail_independently(self):
        fetched = _fetched(
            headers={"x-sucuri-id": "9"})
        with mock.patch.object(
                bot, "_tech_fetch",
                return_value=fetched), \
             mock.patch.object(
                bot, "_favicon_fetch",
                side_effect=OSError("down")):
            card = bot.tech_card_lookup(
                "example.com")
        self.assertIn("Sucuri", card)
        self.assertIn("تعذّر جلب /favicon.ico",
                      card)


class TestWiring(unittest.TestCase):

    def test_version_and_catalog(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.102")
        self.assertIn("كاشف جدار",
                      bot.CATALOG_NOTE)
        self.assertIn("http.favicon.hash",
                      bot.CATALOG_NOTE)
        self.assertIn("(18) بصمة التقنيات",
                      bot.CATALOG_NOTE)
        callbacks = {btn["callback_data"]
                     for row in
                     bot.MAIN_KB["inline_keyboard"]
                     for btn in row}
        self.assertIn("tech_card", callbacks)

    def test_signature_table_is_finite(self):
        vendors = {row[0]
                   for row in bot._WAF_SIGNATURES}
        self.assertEqual(vendors, {
            "Cloudflare", "Akamai", "AWS WAF",
            "Imperva/Incapsula", "F5 BIG-IP",
            "Sucuri", "ModSecurity", "Fastly"})


if __name__ == "__main__":
    unittest.main()
