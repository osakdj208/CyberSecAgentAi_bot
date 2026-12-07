"""Bot v12.6 advanced measurement pack:
(1) deep TLS card — bounded handshake probing of public TLS config,
    a minimal stdlib X.509 DER reader, and an A+..F grade from a
    documented rule table, with probe failures reported honestly
    (never guessed);
(2) tech fingerprint from ONE polite GET, versions only when the
    page itself publicly exposes them, every detection labelled
    with its evidence type;
(3) JWT analyzer — LOCAL decode only; the token is never stored,
    logged, or echoed beyond a 10-char mask.
All network access is mocked; nothing here touches the internet."""
import base64
import json
import os
import ssl
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

# Self-signed fixtures generated with OpenSSL for this suite:
# RSA-2048 (CN=example.com, SANs example.com + www.example.com),
# EC P-256 (CN=ec.example.org), RSA-1024 (CN=weak.example.net).
RSA_CERT_B64 = (
    "MIIDfDCCAmSgAwIBAgIURQ1v162g+jfH3N+Oe8uLfnYxvF8wDQYJKoZIhvcNAQELBQAwOTELMAkG"
    "A1UEBhMCVVMxFDASBgNVBAoMC0V4YW1wbGUgSW5jMRQwEgYDVQQDDAtleGFtcGxlLmNvbTAeFw0y"
    "NjExMzAwMTM1MTBaFw0yNzExMzAwMTM1MTBaMDkxCzAJBgNVBAYTAlVTMRQwEgYDVQQKDAtFeGFt"
    "cGxlIEluYzEUMBIGA1UEAwwLZXhhbXBsZS5jb20wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK"
    "AoIBAQC9y0wvfu2HOu3o0gdF6SXc4V7O+71O0kFBwy2Y2xQaQSs8m64K87QqjP9K0VcRb01nxPTS"
    "/Zxw+m8rsQZqESeSmQf6o2N7ZUkbMRAT/l/Vm2RxHVG1zYmTFP36bD/58AosYC50Ic9xJl6HUq5K"
    "AoPsSXY78BZjqURg3+Geq0aQjYh7b2MXkp5wqHcQfctf0BvK2IUIUMfTBBhmtGXgCVs5Hbl+9qkN"
    "UebITn4J5+ZzOI/g3YxY2J7F3f5yc/ZYXpEN9o0AC3CYSOV3US9XRJTPlvoILyyma/kW0udt7rXZ"
    "5wUnx0ncZgbrGEsg9BfhVvrg5drXOSplN2DR6rdDd41nAgMBAAGjfDB6MB0GA1UdDgQWBBQlsOTX"
    "FfAVhSD1z+Ld8qV+Gy1NxzAfBgNVHSMEGDAWgBQlsOTXFfAVhSD1z+Ld8qV+Gy1NxzAPBgNVHRMB"
    "Af8EBTADAQH/MCcGA1UdEQQgMB6CC2V4YW1wbGUuY29tgg93d3cuZXhhbXBsZS5jb20wDQYJKoZI"
    "hvcNAQELBQADggEBAIOvo7utRoj9ScAoUTJm8X0HFd9VnBCKe0XtUS9uesXTz7p0ADQMW43A6c0G"
    "lHY5vyMfCKuO0U0BP2H9sC6IYEfnsulsKSBAgnkwYBzR1s1owPyE8sBouCeFXJdhw0WbHTVvWF9A"
    "kAPKXv6ET4uNxwWoRdQVJbTPItb7MW0xa+BOeLLFodFVZeyFwSN5QQSLDk4aR6H1WRa4fcYhtjMA"
    "3NVqO4tOak4k+UEcOVqtC14r9G2NxiULz4KDK4ae0Yb2pXgRhK/rQf5Le2qpRpk37fvHeONIW/Gw"
    "7MK+d2PgEHG99HsP9Ep0drltZz7lQ13tCA35eGvpSkqVv0Z2+AD8Lw8=")
EC_CERT_B64 = (
    "MIIBxzCCAWygAwIBAgIUfn7I04j8hIdfheLStIvaQtx5hCIwCgYIKoZIzj0EAwIwKzEQMA4GA1UE"
    "CgwHRUMgVGVzdDEXMBUGA1UEAwwOZWMuZXhhbXBsZS5vcmcwHhcNMjYxMTMwMDEzNTEwWhcNMjcw"
    "MjI4MDEzNTEwWjArMRAwDgYDVQQKDAdFQyBUZXN0MRcwFQYDVQQDDA5lYy5leGFtcGxlLm9yZzBZ"
    "MBMGByqGSM49AgEGCCqGSM49AwEHA0IABCij+IbiSHt5aDnhWZDg3NyhxsqsDVVGyyRN/IYlUicK"
    "g6ZBL3A5sq6+SwpRFvDiUzggVnrzwBUugUZbPh0lA5GjbjBsMB0GA1UdDgQWBBTrli6zUoQfdKEe"
    "HWohKv4ng+MlTTAfBgNVHSMEGDAWgBTrli6zUoQfdKEeHWohKv4ng+MlTTAPBgNVHRMBAf8EBTAD"
    "AQH/MBkGA1UdEQQSMBCCDmVjLmV4YW1wbGUub3JnMAoGCCqGSM49BAMCA0kAMEYCIQD75qvhV97O"
    "3m97+SKst8FkZsZQUUXdMelcaPd5rZisnQIhAMf/N85ZtVv0PbWYQMXLtFHOZo7C7MMCF8Rrr8Zl"
    "XFPV")
WEAK_CERT_B64 = (
    "MIICEjCCAXugAwIBAgIUdKGxS5uV/1iC43ykj4lqIwGf2QQwDQYJKoZIhvcNAQELBQAwGzEZMBcG"
    "A1UEAwwQd2Vhay5leGFtcGxlLm5ldDAeFw0yNjExMzAwMTM1MTBaFw0yNzExMzAwMTM1MTBaMBsx"
    "GTAXBgNVBAMMEHdlYWsuZXhhbXBsZS5uZXQwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAKw9"
    "XLCavGv+WmTLeqP/qC5NErNE8F29Bj7CNYjew51AmB7h5tVoLKIjGYZB/gQOs3PwO4xEV7HTmPsa"
    "f4dyq5tzk4cOhVKxWRudIwfQ/Uyy6tfKelzoPsnbzrZk8bRGk2QvfcKRF2FVeIfvbNewoZVz7rk+"
    "lOlBK4AaUUHfuBXrAgMBAAGjUzBRMB0GA1UdDgQWBBQdCHkT95P9nbZi3M+BO3fa68OcJDAfBgNV"
    "HSMEGDAWgBQdCHkT95P9nbZi3M+BO3fa68OcJDAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEB"
    "CwUAA4GBAD9kwqE84ixJ/1cdF3bt3glUZESjHd5FpRBsUoLxO65xtT00VHK5vwIKj6lFKgyDUxMW"
    "21CFmqy3k8ZsLDt/02NYeZD4fgDGQufGzJ9XC7mZ/DmX2dpDJft2+y2W1E3zvarI2dfKvnPUcWZE"
    "cFGoWjFd3YvArDGOD/1sySTMUAUZ")


def _der(b64):
    return base64.b64decode(b64)


def _probe(**over):
    base = {"default": {"ok": True, "cipher": "TLS_AES_256_GCM_SHA384"},
            "protocols": {"TLS 1.0": {"status": "rejected"},
                          "TLS 1.1": {"status": "rejected"},
                          "TLS 1.2": {"status": "enabled"},
                          "TLS 1.3": {"status": "enabled"}},
            "cert": {"expired": False, "not_yet_valid": False,
                     "self_signed": False, "name_mismatch": False,
                     "key_type": "RSA", "key_bits": 2048},
            "verify": {"ok": True},
            "hsts": {"ok": True, "present": True}}
    base.update(over)
    return base


class CertDerTests(unittest.TestCase):
    def test_rsa_cert_fields(self):
        cert = bot.parse_cert_der(_der(RSA_CERT_B64))
        self.assertEqual(cert["subject_cn"], "example.com")
        self.assertEqual(cert["issuer_org"], "Example Inc")
        self.assertEqual(cert["sans"],
                         ["example.com", "www.example.com"])
        self.assertEqual(cert["key_type"], "RSA")
        self.assertEqual(cert["key_bits"], 2048)
        self.assertTrue(cert["self_signed"])  # fixture is self-signed
        self.assertEqual(cert["not_before"].year, 2026)
        self.assertEqual(cert["not_after"].year, 2027)

    def test_ec_cert_fields(self):
        cert = bot.parse_cert_der(_der(EC_CERT_B64))
        self.assertEqual(cert["subject_cn"], "ec.example.org")
        self.assertEqual(cert["key_type"], "EC")
        self.assertEqual(cert["key_bits"], 256)
        self.assertIn("P-256", cert["key_label"])
        self.assertEqual(cert["sans"], ["ec.example.org"])

    def test_weak_rsa_key_size(self):
        cert = bot.parse_cert_der(_der(WEAK_CERT_B64))
        self.assertEqual(cert["key_bits"], 1024)

    def test_garbage_der_returns_none(self):
        self.assertIsNone(bot.parse_cert_der(b"\x30\x03\x02\x01\x05"))
        self.assertIsNone(bot.parse_cert_der(b"not a certificate"))

    def test_name_matching(self):
        self.assertTrue(bot._tls_name_matches(
            "www.example.com", ["*.example.com"], None))
        self.assertTrue(bot._tls_name_matches(
            "example.com", ["example.com"], None))
        self.assertFalse(bot._tls_name_matches(
            "deep.www.example.com", ["*.example.com"], None))
        self.assertFalse(bot._tls_name_matches(
            "other.org", ["example.com"], "example.com"))


class TlsGradeTests(unittest.TestCase):
    def test_aplus_configuration(self):
        grade, flags = bot.tls_grade(_probe())
        self.assertEqual(grade, "A+")
        self.assertEqual(flags, [])

    def test_expired_and_tls10_is_f(self):
        probe = _probe()
        probe["cert"]["expired"] = True
        probe["protocols"]["TLS 1.0"] = {"status": "enabled"}
        grade, flags = bot.tls_grade(probe)
        self.assertEqual(grade, "F")
        self.assertTrue(any("منتهية" in f for f in flags))
        self.assertTrue(any("TLS 1.0" in f for f in flags))

    def test_tls10_alone_caps_c(self):
        probe = _probe()
        probe["protocols"]["TLS 1.0"] = {"status": "enabled"}
        grade, _flags = bot.tls_grade(probe)
        self.assertEqual(grade, "C")

    def test_missing_hsts_caps_a(self):
        probe = _probe()
        probe["hsts"] = {"ok": True, "present": False}
        grade, flags = bot.tls_grade(probe)
        self.assertEqual(grade, "A")
        self.assertTrue(any("HSTS" in f for f in flags))

    def test_self_signed_caps_d(self):
        probe = _probe()
        probe["cert"]["self_signed"] = True
        grade, _flags = bot.tls_grade(probe)
        self.assertEqual(grade, "D")

    def test_small_rsa_key_caps(self):
        probe = _probe()
        probe["cert"]["key_bits"] = 1024
        grade, _flags = bot.tls_grade(probe)
        self.assertEqual(grade, "B")
        probe["cert"]["key_bits"] = 512
        grade, _flags = bot.tls_grade(probe)
        self.assertEqual(grade, "C")

    def test_weak_cipher_caps_c(self):
        probe = _probe()
        probe["default"]["cipher"] = "DES-CBC3-SHA"
        grade, flags = bot.tls_grade(probe)
        self.assertEqual(grade, "C")
        self.assertTrue(any("ضعيف" in f for f in flags))

    def test_no_handshake_no_grade(self):
        grade, flags = bot.tls_grade({"default": {"ok": False}})
        self.assertIsNone(grade)
        self.assertEqual(flags, [])

    def test_failed_probes_do_not_cap(self):
        probe = _probe()
        for name in probe["protocols"]:
            probe["protocols"][name] = {"status": "failed"}
        probe["hsts"] = {"ok": False, "present": None}
        grade, _flags = bot.tls_grade(probe)
        self.assertEqual(grade, "A+")  # unknown is never punished


class TlsProbeHonestyTests(unittest.TestCase):
    def test_all_handshakes_fail_card_is_honest(self):
        with mock.patch.object(bot, "_tls_handshake",
                               side_effect=OSError("no route")):
            card = bot.tls_card_lookup("example.com")
        self.assertIn("تعذّر إتمام مصافحة TLS", card)
        self.assertIn("لا درجة", card)
        self.assertNotIn("🏅 الدرجة: A", card)

    def test_probe_one_timeout_is_failed_not_rejected(self):
        with mock.patch.object(bot, "_tls_handshake",
                               side_effect=TimeoutError("timed out")):
            result = bot._tls_probe_one(
                "example.com", 443, ssl.TLSVersion.TLSv1)
        self.assertEqual(result["status"], "failed")

    def test_probe_one_ssl_rejection_is_rejected(self):
        with mock.patch.object(
                bot, "_tls_handshake",
                side_effect=ssl.SSLError("handshake failure")):
            result = bot._tls_probe_one(
                "example.com", 443, ssl.TLSVersion.TLSv1)
        self.assertEqual(result["status"], "rejected")

    def test_probe_bounds(self):
        self.assertLessEqual(bot._TLS_PROBE_TIMEOUT, 8)
        self.assertLessEqual(bot._TLS_TOTAL_BUDGET, 45)
        # default + verify + 4 pinned + HSTS request <= 8 connections
        self.assertLessEqual(2 + len(bot._TLS_PROTOCOLS) + 1, 8)

    def test_full_card_with_mocked_probe(self):
        fake = _probe()
        fake["default"].update(version="TLSv1.3", cipher_bits=256)
        fake["cert"].update(
            subject="Example Inc", issuer="Example CA",
            sans=["example.com"], key_label="RSA 2048 بت",
            days_left=200, not_before=None, not_after=None)
        with mock.patch.object(bot, "tls_probe", return_value=fake):
            card = bot.tls_card_lookup("example.com")
        self.assertIn("🏅 الدرجة: A+", card)
        self.assertIn("TLS 1.3: ✅ مفعّل", card)
        self.assertIn("HSTS", card)


WP_BODY = """<html><head>
<meta name="generator" content="WordPress 6.5.2" />
<script src="/wp-includes/js/jquery/jquery-3.7.1.min.js"></script>
<link rel="stylesheet" href="/wp-content/themes/x/style.css" />
<script async src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>
</head><body>hello</body></html>"""

SHOPIFY_BODY = """<html><head><script src="https://cdn.shopify.com/s/files/x.js"></script>
</head><body>shop</body></html>"""

PLAIN_BODY = "<html><head><title>hi</title></head><body>plain</body></html>"


def _fetched(body, headers=None, cookies=""):
    return {"final_url": "https://example.com/", "status": 200,
            "headers": headers or {}, "cookies": cookies,
            "body": body, "truncated": False}


class TechDetectTests(unittest.TestCase):
    def _by_name(self, found):
        return {item["name"]: item for item in found}

    def test_wordpress_with_public_version(self):
        found = self._by_name(bot.tech_detect(_fetched(
            WP_BODY, headers={"server": "nginx"})))
        cms = found["نظام إدارة المحتوى"]
        self.assertEqual(cms["detail"], "WordPress 6.5.2")
        self.assertIn("generator", cms["evidence"])
        self.assertEqual(found["الخادم"]["detail"], "nginx")
        jq = found["مكتبة JavaScript"]
        self.assertIn("3.7.1", jq["detail"])
        self.assertIn("Google Analytics", found["أداة تحليل"]["detail"])

    def test_shopify_headers_and_cookies(self):
        found = self._by_name(bot.tech_detect(_fetched(
            SHOPIFY_BODY, headers={"x-shopify-stage": "production"},
            cookies="_shopify_y=abc")))
        self.assertEqual(found["منصة متجر"]["detail"], "Shopify")

    def test_plain_site_minimal_and_honest(self):
        found = bot.tech_detect(_fetched(PLAIN_BODY))
        self.assertEqual(found, [])
        with mock.patch.object(bot, "_tech_fetch",
                               return_value=_fetched(PLAIN_BODY)):
            card = bot.tech_card_lookup("example.com")
        self.assertIn("لم تُلتقط بصمات تقنية معلنة", card)
        self.assertIn("غياب دليل", card)

    def test_fetch_failure_is_honest(self):
        with mock.patch.object(bot, "_tech_fetch",
                               side_effect=OSError("down")):
            card = bot.tech_card_lookup("example.com")
        self.assertIn("تعذّبت زيارة الصفحة", card)
        self.assertIn("لا بصمة ولا تخمين", card)

    def test_drupal_via_header(self):
        found = self._by_name(bot.tech_detect(_fetched(
            PLAIN_BODY, headers={"x-generator": "Drupal 10"})))
        self.assertEqual(found["نظام إدارة المحتوى"]["detail"], "Drupal")


def _b64json(obj):
    return base64.urlsafe_b64encode(
        json.dumps(obj).encode()).decode().rstrip("=")


def _token(header, payload, sig="c2ln"):
    return f"{_b64json(header)}.{_b64json(payload)}.{sig}"


class JwtTests(unittest.TestCase):
    def test_alg_none_flagged(self):
        tok = _token({"alg": "none", "typ": "JWT"},
                     {"sub": "u1", "exp": int(time.time()) + 600}, sig="")
        info = bot.jwt_analyze(tok)
        self.assertTrue(any("alg=none" in f for f in info["flags"]))
        self.assertTrue(any("التوقيع فارغ" in f for f in info["flags"]))

    def test_expired_flagged(self):
        tok = _token({"alg": "RS256"},
                     {"exp": int(time.time()) - 3600})
        info = bot.jwt_analyze(tok)
        self.assertTrue(any("منتهٍ" in f for f in info["flags"]))
        card = bot.jwt_card_lookup(tok)
        self.assertIn("منتهٍ 🔴", card)

    def test_missing_exp_flagged(self):
        tok = _token({"alg": "HS256"}, {"sub": "u1"})
        info = bot.jwt_analyze(tok)
        self.assertTrue(any("لا حقل انتهاء" in f for f in info["flags"]))

    def test_long_lived_flagged(self):
        now = int(time.time())
        tok = _token({"alg": "HS256"},
                     {"iat": now, "exp": now + 800 * 86400})
        info = bot.jwt_analyze(tok)
        self.assertTrue(any("أطول من سنة" in f for f in info["flags"]))

    def test_sensitive_claim_names_only(self):
        secret_value = "4111111111111111"
        tok = _token({"alg": "HS256"},
                     {"sub": "u1", "credit_card": secret_value,
                      "exp": int(time.time()) + 600})
        info = bot.jwt_analyze(tok)
        self.assertEqual(info["sensitive_claims"], ["credit_card"])
        card = bot.jwt_card_lookup(tok)
        self.assertIn("credit_card", card)       # the NAME is shown
        self.assertNotIn(secret_value, card)     # the VALUE never is

    def test_token_never_echoed_beyond_mask(self):
        tok = _token({"alg": "HS256", "kid": "k1"},
                     {"iss": "https://issuer.example", "aud": "api",
                      "sub": "user-9", "exp": int(time.time()) + 600})
        card = bot.jwt_card_lookup(tok)
        self.assertNotIn(tok, card)
        self.assertNotIn(tok[:11], card.replace(tok[:10] + "…", ""))
        self.assertIn(tok[:10] + "…", card)
        self.assertIn("https://issuer.example", card)
        self.assertNotIn("user-9", card)  # sub value is not displayed

    def test_malformed_tokens(self):
        self.assertIn("error", bot.jwt_analyze("not-a-jwt"))
        self.assertIn("error", bot.jwt_analyze("a.b.c"))
        self.assertIn("error", bot.jwt_analyze(""))
        card = bot.jwt_card_lookup("a.b")
        self.assertTrue(card.startswith("❌"))

    def test_clean_token_no_flags(self):
        now = int(time.time())
        tok = _token({"alg": "RS256", "typ": "JWT"},
                     {"iss": "https://i.example", "iat": now,
                      "exp": now + 3600})
        info = bot.jwt_analyze(tok)
        self.assertEqual(info["flags"], [])
        self.assertIn("لا ملاحظات", bot.jwt_card_lookup(tok))

    def test_handler_does_not_store_token(self):
        tok = _token({"alg": "HS256"}, {"sub": "u1"})
        sent = []
        bot.STATE[999001] = {"step": "jwt_await_token"}
        msg = {"chat": {"id": 999001}, "from": {"id": 987654321},
               "text": tok}
        with mock.patch.object(
                bot, "send", side_effect=lambda c, t, m=None:
                sent.append(t)), \
             mock.patch.object(
                bot, "send_long", side_effect=lambda c, t, m=None:
                sent.append(t)):
            bot.handle_message(msg)
        joined = "\n".join(sent)
        self.assertNotIn(tok, joined)
        self.assertNotIn("jwt_await_token", str(bot.STATE.get(999001)))
        self.assertEqual(bot.list_requests(987654321), [])
        # and the token string appears in no stored request field
        conn = bot.db()
        try:
            rows = conn.execute(
                "SELECT * FROM scan_requests").fetchall()
        finally:
            conn.close()
        self.assertNotIn(tok, json.dumps([dict(r) for r in rows],
                                         default=str))


class WiringTests(unittest.TestCase):
    def test_version_and_menu(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")
        callbacks = {btn["callback_data"]
                     for row in bot.MAIN_KB["inline_keyboard"]
                     for btn in row}
        self.assertIn("tls_card", callbacks)
        self.assertIn("tech_card", callbacks)
        self.assertIn("jwt_tool", callbacks)
        self.assertIn("محلّل JWT", bot.CATALOG_NOTE)
        self.assertIn("بصمة التقنيات", bot.CATALOG_NOTE)

    def test_no_subprocess_in_new_tools(self):
        with mock.patch.object(
                bot.subprocess, "run",
                side_effect=AssertionError("subprocess used")), \
             mock.patch.object(bot, "_tech_fetch",
                               return_value=_fetched(PLAIN_BODY)):
            bot.tech_card_lookup("example.com")
            bot.jwt_card_lookup(_token({"alg": "HS256"}, {"sub": "x"}))


if __name__ == "__main__":
    unittest.main()
