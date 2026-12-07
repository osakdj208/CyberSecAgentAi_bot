"""Tests for bot v12.92 — «🔑 تدقيق
بيانات OIDC/OAuth وSAML العلنية»
(/authmeta), mega-list stage G2: a
public identity-metadata audit. The
discovery documents are published by
the identity provider itself for
integrators; the tool fetches the OIDC
well-known path first and the OAuth
authorization-server path ONLY when the
first is absent, then the five
published SAML paths in order, and
grades both by PUBLISHED rules. Every
document carries its own honest state
(ok | absent | invalid | failed); a
domain with neither document is a
normal result, not a failure.

Fixtures carry INDEPENDENTLY
hand-computed expectations: the secure
OIDC document grades ZERO notes; the
insecure one grades exactly five
(🔴 http, 🟠 implicit, 🟠 PKCE
undeclared, 🟡 none, 🟡 jwks); the full
SAML descriptor parses field-for-field
with its signing certificate expiring
2030-01-01 — exactly 1121 days after
the fixed clock 2026-12-07 — and the
weak descriptor (WantAssertionsSigned
false, no SLO, certificate expired
2020-06-15) grades exactly
🟡/🔵/🟠 with «منذ 2366 يوماً».
"""
import datetime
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

FIXED_NOW = datetime.datetime(
    2026, 12, 7, tzinfo=datetime.timezone.utc)


def fixed_clock():
    return FIXED_NOW.timestamp()


# ------------------------------------------------ fetch stubs

def R(status, body=""):
    return {"status": status, "body": body,
            "error": None, "error_kind": None}


def E(kind):
    return {"status": None, "body": "",
            "error": "URLError", "error_kind": kind}


OIDC_SECURE = """{
  "issuer": "https://idp.example.com",
  "authorization_endpoint":
    "https://idp.example.com/authorize",
  "token_endpoint": "https://idp.example.com/token",
  "userinfo_endpoint":
    "https://idp.example.com/userinfo",
  "jwks_uri": "https://idp.example.com/jwks.json",
  "grant_types_supported":
    ["authorization_code", "refresh_token"],
  "response_types_supported": ["code"],
  "code_challenge_methods_supported": ["S256"],
  "token_endpoint_auth_methods_supported":
    ["client_secret_basic"],
  "scopes_supported": ["openid", "profile", "email"]
}"""

OIDC_INSECURE = """{
  "issuer": "http://idp.example.com",
  "authorization_endpoint":
    "http://idp.example.com/authorize",
  "token_endpoint": "https://idp.example.com/token",
  "grant_types_supported":
    ["authorization_code", "implicit"],
  "response_types_supported":
    ["code", "id_token token"],
  "token_endpoint_auth_methods_supported":
    ["none", "client_secret_basic"],
  "scopes_supported": ["openid"]
}"""

CERT_VALID = "MIIC7DCCAdSgAwIBAgIUT+6jLE68h567QK8L2AdyNleoen0wDQYJKoZIhvcNAQELBQAwMDEYMBYGA1UEAwwPaWRwLmV4YW1wbGUuY29tMRQwEgYDVQQKDAtGaXh0dXJlIElkUDAeFw0yNTAxMDEwMDAwMDBaFw0zMDAxMDEwMDAwMDBaMDAxGDAWBgNVBAMMD2lkcC5leGFtcGxlLmNvbTEUMBIGA1UECgwLRml4dHVyZSBJZFAwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDJ7QOPHCH/zzoCP16HRsBJ4ZDQuyZziBGo4NJkkGozezK8spBtImqS0BPdd9QcexdEy5HA4hfhgDtbW8afceQVNGoIqDblu0yW+neNv0vZUsX6IjoqbwQRM9+HwSHSmjus5zA3vPRreRyMBG8KPx+CTSkgbjJrbByhTzAKEJvikyXHaP/fRkubR8zPdn2XvpdcrtNT8ojPvkQAy0k1D7dwl+2b9uS3sDGB4JI8+p2pWtL/9fMWlOp80nhj3Dwphvq8eLtvgXuPtR3CvEs+kZ/f6/0gpidCUKuwT8xZvODHEeoHL+jvp4uU+/KLxeIr02pb/fJsB/qX/Nmo1PftfkJTAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAC7YPMhHnRmY4AlMX7Q+6ES0qrugParQKTccxTD18dNvyrSnnoli7CkC/17eG10ruax6WVPnFxNK7ckK9b7VYpcXmC9b9Fz2woB7Ap/Qpy9XV2SOgUeBbll6dDnQr51nnBW3PiNqR2tV9mXIbhLRdt/u19YUBCb8JeH21BYuy1E/xmdUvf6YN3LxjfZDeJyjQG4rC3II15dNIYZeb2xeqN70Pend6JnQANKUYJSfhRSdvPUgSOgq5BI2trWgj2XF+aQhxNTwaZaHTeTwjlQ+I6wJsz7cLVMH9xb0in76miLznjrEp1hPRFi/Lvde3OHAPGGr7yP6FgUvVc4uNA+MN3M="
CERT_EXPIRED = "MIIC7DCCAdSgAwIBAgIUXuL56l4zFCVqYPP8xL9YjyVW7swwDQYJKoZIhvcNAQELBQAwMDEYMBYGA1UEAwwPb2xkLmV4YW1wbGUuY29tMRQwEgYDVQQKDAtGaXh0dXJlIElkUDAeFw0xOTAxMDEwMDAwMDBaFw0yMDA2MTUwMDAwMDBaMDAxGDAWBgNVBAMMD29sZC5leGFtcGxlLmNvbTEUMBIGA1UECgwLRml4dHVyZSBJZFAwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCU1hGPOb0ChGIVNDuMXSZNwSgkEkMBR5KSRSxMf9ebtD8vmXex6VcnvjyiBty+4wk03cLCpNETRCWyjMky/Iy1Y+6sK+A+tNfeebaaVDTQYgl5ujL8V4QD4ODm3sBZBVQvspwh9k6YYRBbl3fF68MrQNKFX84mOAzjtvHGY02a5NSFSJu7h176PFm98q0SsS9S9A09rnWzZHHHph/Cj2Q6VKAGoH6GowYN5gZcRHyO46d+Ef3T4mNnl9fgMeW6syDVSzzgrWPF4qClbj+UQkZu5rwwxTKeRRkwRLxcdcWwZiaJpidOVgOIyJ2ooWlyqgLpxAfc7lhIT7cfLOayN2mtAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAA2/I3RN368HLQkMR9vti2iG04KNtvWXJLee+CwKtQHjUGp4tc7vtVW8SaKeR6HDkvBPf7vwhP1mFCQWLJs/0j4Up+aLPV5OwG5GWOylT+DElHxQQ1BUnVKqgfub8tMiung3+WHbot4KmBgGCfmg3ACO7QMPHZIONFfXZY0l2gLpyInm3JYrXqLy7u0Yo9XTfP5FAmznZK5Q8Suu4uIUMaZX1S/gwTgO+EUjb1x4TZGRiBOrITVv6yg1T6nrrT3VTXmUcr4ZwOSNflomv9cH6x6WPeij3vbYpEKVghpxLrur7DRRwZUZ5cFnB0J5y+ILqZlepBYzoI+5yDX2Sl/rDMo="

SAML_FULL = """<?xml version="1.0"?>
<md:EntityDescriptor
 xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
 xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
 entityID="https://idp.example.com/saml">
 <md:IDPSSODescriptor WantAssertionsSigned="true"
  protocolSupportEnumeration=
   "urn:oasis:names:tc:SAML:2.0:protocol">
  <md:KeyDescriptor use="signing">
   <ds:KeyInfo><ds:X509Data>
    <ds:X509Certificate>MIIC7DCCAdSgAwIBAgIUT+6jLE68h567QK8L2AdyNleoen0wDQYJKoZIhvcNAQELBQAwMDEYMBYGA1UEAwwPaWRwLmV4YW1wbGUuY29tMRQwEgYDVQQKDAtGaXh0dXJlIElkUDAeFw0yNTAxMDEwMDAwMDBaFw0zMDAxMDEwMDAwMDBaMDAxGDAWBgNVBAMMD2lkcC5leGFtcGxlLmNvbTEUMBIGA1UECgwLRml4dHVyZSBJZFAwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDJ7QOPHCH/zzoCP16HRsBJ4ZDQuyZziBGo4NJkkGozezK8spBtImqS0BPdd9QcexdEy5HA4hfhgDtbW8afceQVNGoIqDblu0yW+neNv0vZUsX6IjoqbwQRM9+HwSHSmjus5zA3vPRreRyMBG8KPx+CTSkgbjJrbByhTzAKEJvikyXHaP/fRkubR8zPdn2XvpdcrtNT8ojPvkQAy0k1D7dwl+2b9uS3sDGB4JI8+p2pWtL/9fMWlOp80nhj3Dwphvq8eLtvgXuPtR3CvEs+kZ/f6/0gpidCUKuwT8xZvODHEeoHL+jvp4uU+/KLxeIr02pb/fJsB/qX/Nmo1PftfkJTAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAC7YPMhHnRmY4AlMX7Q+6ES0qrugParQKTccxTD18dNvyrSnnoli7CkC/17eG10ruax6WVPnFxNK7ckK9b7VYpcXmC9b9Fz2woB7Ap/Qpy9XV2SOgUeBbll6dDnQr51nnBW3PiNqR2tV9mXIbhLRdt/u19YUBCb8JeH21BYuy1E/xmdUvf6YN3LxjfZDeJyjQG4rC3II15dNIYZeb2xeqN70Pend6JnQANKUYJSfhRSdvPUgSOgq5BI2trWgj2XF+aQhxNTwaZaHTeTwjlQ+I6wJsz7cLVMH9xb0in76miLznjrEp1hPRFi/Lvde3OHAPGGr7yP6FgUvVc4uNA+MN3M=
    </ds:X509Certificate>
   </ds:X509Data></ds:KeyInfo>
  </md:KeyDescriptor>
  <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
  <md:SingleLogoutService
   Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
   Location="https://idp.example.com/saml/logout"/>
  <md:SingleSignOnService
   Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
   Location="https://idp.example.com/saml/login"/>
  <md:SingleSignOnService
   Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
   Location="https://idp.example.com/saml/login/post"/>
 </md:IDPSSODescriptor>
</md:EntityDescriptor>"""

SAML_WEAK = """<?xml version="1.0"?>
<md:EntityDescriptor
 xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
 xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
 entityID="https://old.example.com/saml">
 <md:IDPSSODescriptor WantAssertionsSigned="false"
  protocolSupportEnumeration=
   "urn:oasis:names:tc:SAML:2.0:protocol">
  <md:KeyDescriptor use="signing">
   <ds:KeyInfo><ds:X509Data>
    <ds:X509Certificate>MIIC7DCCAdSgAwIBAgIUXuL56l4zFCVqYPP8xL9YjyVW7swwDQYJKoZIhvcNAQELBQAwMDEYMBYGA1UEAwwPb2xkLmV4YW1wbGUuY29tMRQwEgYDVQQKDAtGaXh0dXJlIElkUDAeFw0xOTAxMDEwMDAwMDBaFw0yMDA2MTUwMDAwMDBaMDAxGDAWBgNVBAMMD29sZC5leGFtcGxlLmNvbTEUMBIGA1UECgwLRml4dHVyZSBJZFAwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCU1hGPOb0ChGIVNDuMXSZNwSgkEkMBR5KSRSxMf9ebtD8vmXex6VcnvjyiBty+4wk03cLCpNETRCWyjMky/Iy1Y+6sK+A+tNfeebaaVDTQYgl5ujL8V4QD4ODm3sBZBVQvspwh9k6YYRBbl3fF68MrQNKFX84mOAzjtvHGY02a5NSFSJu7h176PFm98q0SsS9S9A09rnWzZHHHph/Cj2Q6VKAGoH6GowYN5gZcRHyO46d+Ef3T4mNnl9fgMeW6syDVSzzgrWPF4qClbj+UQkZu5rwwxTKeRRkwRLxcdcWwZiaJpidOVgOIyJ2ooWlyqgLpxAfc7lhIT7cfLOayN2mtAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAA2/I3RN368HLQkMR9vti2iG04KNtvWXJLee+CwKtQHjUGp4tc7vtVW8SaKeR6HDkvBPf7vwhP1mFCQWLJs/0j4Up+aLPV5OwG5GWOylT+DElHxQQ1BUnVKqgfub8tMiung3+WHbot4KmBgGCfmg3ACO7QMPHZIONFfXZY0l2gLpyInm3JYrXqLy7u0Yo9XTfP5FAmznZK5Q8Suu4uIUMaZX1S/gwTgO+EUjb1x4TZGRiBOrITVv6yg1T6nrrT3VTXmUcr4ZwOSNflomv9cH6x6WPeij3vbYpEKVghpxLrur7DRRwZUZ5cFnB0J5y+ILqZlepBYzoI+5yDX2Sl/rDMo=
    </ds:X509Certificate>
   </ds:X509Data></ds:KeyInfo>
  </md:KeyDescriptor>
  <md:SingleSignOnService
   Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
   Location="https://old.example.com/saml/login"/>
 </md:IDPSSODescriptor>
</md:EntityDescriptor>"""


def router(routes):
    """fetch(url) from an exact {url: result}
    table; any other URL is a 404."""
    calls = []

    def fetch(url):
        calls.append(url)
        return routes.get(url, R(404))

    fetch.calls = calls
    return fetch


def world_fetch(url):
    """The handler world: idp.example.com is a
    fully secure IdP; everything else 404s."""
    if url == ("https://idp.example.com"
               "/.well-known/openid-configuration"):
        return R(200, OIDC_SECURE)
    if url == "https://idp.example.com/saml/metadata":
        return R(200, SAML_FULL)
    return R(404)


# ------------------------------------------------ OIDC analysis

class OidcAnalysisTest(unittest.TestCase):

    def test_secure_document_zero_notes(self):
        import json
        ana = bot.authmeta_analyze_oidc(
            json.loads(OIDC_SECURE))
        self.assertEqual(ana["notes"], [])
        self.assertEqual(
            ana["fields"]["issuer"],
            "https://idp.example.com")
        self.assertEqual(
            ana["fields"]["jwks_uri"],
            "https://idp.example.com/jwks.json")
        self.assertEqual(ana["scopes_count"], 3)
        self.assertTrue(ana["ccm_declared"])
        self.assertEqual(ana["ccm"], ["S256"])

    def test_insecure_document_exact_five_notes(self):
        import json
        ana = bot.authmeta_analyze_oidc(
            json.loads(OIDC_INSECURE))
        marks = [n[0] for n in ana["notes"]]
        self.assertEqual(
            marks, ["🔴", "🟠", "🟠", "🟡", "🟡"])
        http_note = ana["notes"][0][1]
        self.assertIn("المُصدِر (Issuer)", http_note)
        self.assertIn("نقطة التفويض", http_note)
        self.assertNotIn("نقطة الرموز", http_note)
        self.assertIn("implicit", ana["notes"][1][1])
        self.assertIn("غير معلن", ana["notes"][2][1])
        self.assertIn("none", ana["notes"][3][1])
        self.assertIn("JWKS", ana["notes"][4][1])
        for _mark, _text, why in ana["notes"]:
            self.assertTrue(why)
        self.assertFalse(ana["ccm_declared"])
        self.assertIsNone(ana["fields"]["jwks_uri"])
        self.assertIsNone(
            ana["fields"]["userinfo_endpoint"])
        self.assertEqual(ana["scopes_count"], 1)

    def test_pkce_plain_only_is_s256_note(self):
        import json
        doc = json.loads(OIDC_SECURE)
        doc["code_challenge_methods_supported"] = \
            ["plain"]
        ana = bot.authmeta_analyze_oidc(doc)
        self.assertEqual(len(ana["notes"]), 1)
        self.assertEqual(ana["notes"][0][0], "🟠")
        self.assertIn("S256", ana["notes"][0][1])
        self.assertNotIn("غير معلن",
                         ana["notes"][0][1])

    def test_response_type_token_without_code(self):
        import json
        doc = json.loads(OIDC_SECURE)
        doc["grant_types_supported"] = \
            ["authorization_code"]
        doc["response_types_supported"] = \
            ["code", "id_token"]
        ana = bot.authmeta_analyze_oidc(doc)
        self.assertEqual(len(ana["notes"]), 1)
        self.assertEqual(ana["notes"][0][0], "🟠")

    def test_hybrid_response_type_not_implicit(self):
        import json
        doc = json.loads(OIDC_SECURE)
        doc["response_types_supported"] = \
            ["code id_token"]
        ana = bot.authmeta_analyze_oidc(doc)
        self.assertEqual(ana["notes"], [])


# ------------------------------------------------ discovery fetch

class DiscoveryFetchTest(unittest.TestCase):

    def test_oidc_path_first(self):
        fetch = router({
            "https://a.example.com/.well-known/"
            "openid-configuration": R(200, OIDC_SECURE)})
        res = bot.authmeta_fetch_discovery(
            "a.example.com", fetch=fetch)
        self.assertEqual(res["state"], "ok")
        self.assertEqual(
            res["path"],
            "/.well-known/openid-configuration")
        self.assertEqual(len(fetch.calls), 1)

    def test_oauth_fallback_only_on_404(self):
        fetch = router({
            "https://a.example.com/.well-known/"
            "oauth-authorization-server":
                R(200, OIDC_SECURE)})
        res = bot.authmeta_fetch_discovery(
            "a.example.com", fetch=fetch)
        self.assertEqual(res["state"], "ok")
        self.assertEqual(
            res["path"],
            "/.well-known/oauth-authorization-server")
        self.assertEqual(len(fetch.calls), 2)

    def test_both_404_absent(self):
        fetch = router({})
        res = bot.authmeta_fetch_discovery(
            "a.example.com", fetch=fetch)
        self.assertEqual(res["state"], "absent")
        self.assertEqual(len(fetch.calls), 2)

    def test_invalid_json_is_invalid_not_absent(self):
        fetch = router({
            "https://a.example.com/.well-known/"
            "openid-configuration":
                R(200, "<html>not json</html>")})
        res = bot.authmeta_fetch_discovery(
            "a.example.com", fetch=fetch)
        self.assertEqual(res["state"], "invalid")
        self.assertEqual(len(fetch.calls), 1)

    def test_json_array_is_invalid(self):
        fetch = router({
            "https://a.example.com/.well-known/"
            "openid-configuration": R(200, "[1, 2]")})
        res = bot.authmeta_fetch_discovery(
            "a.example.com", fetch=fetch)
        self.assertEqual(res["state"], "invalid")

    def test_http_500_is_failed_no_fallback(self):
        fetch = router({
            "https://a.example.com/.well-known/"
            "openid-configuration": R(500, "err"),
            "https://a.example.com/.well-known/"
            "oauth-authorization-server":
                R(200, OIDC_SECURE)})
        res = bot.authmeta_fetch_discovery(
            "a.example.com", fetch=fetch)
        self.assertEqual(res["state"], "failed")
        self.assertEqual(res["status"], 500)
        self.assertEqual(len(fetch.calls), 1)

    def test_transport_failure_is_failed(self):
        fetch = router({
            "https://a.example.com/.well-known/"
            "openid-configuration": E("dns")})
        res = bot.authmeta_fetch_discovery(
            "a.example.com", fetch=fetch)
        self.assertEqual(res["state"], "failed")
        self.assertIsNone(res["status"])


# ------------------------------------------------ SAML parsing

class SamlParseTest(unittest.TestCase):

    def test_full_descriptor_exact(self):
        data = bot.authmeta_parse_saml(
            SAML_FULL, clock=fixed_clock)
        self.assertEqual(
            data["entity_id"],
            "https://idp.example.com/saml")
        self.assertTrue(data["has_idp"])
        self.assertIs(
            data["want_assertions_signed"], True)
        self.assertEqual(
            data["sso"],
            [("HTTP-Redirect",
              "https://idp.example.com/saml/login"),
             ("HTTP-POST",
              "https://idp.example.com/saml/login/post")])
        self.assertEqual(
            data["slo"],
            [("HTTP-Redirect",
              "https://idp.example.com/saml/logout")])
        self.assertEqual(
            data["nameid_formats"], ["emailAddress"])
        self.assertEqual(len(data["certs"]), 1)
        self.assertEqual(
            data["cert_expiry"], "2030-01-01")
        self.assertEqual(
            data["cert_days_left"], 1121)
        self.assertFalse(data["cert_unreadable"])
        self.assertEqual(
            bot.authmeta_grade_saml(data), [])

    def test_weak_descriptor_exact_grades(self):
        data = bot.authmeta_parse_saml(
            SAML_WEAK, clock=fixed_clock)
        self.assertIs(
            data["want_assertions_signed"], False)
        self.assertEqual(data["slo"], [])
        self.assertEqual(
            data["cert_expiry"], "2020-06-15")
        self.assertEqual(
            data["cert_days_left"], -2366)
        notes = bot.authmeta_grade_saml(data)
        self.assertEqual(
            [n[0] for n in notes],
            ["🟡", "🔵", "🟠"])
        self.assertIn("2366", notes[2][1])

    def test_non_metadata_is_none(self):
        self.assertIsNone(bot.authmeta_parse_saml(
            "<html><body>login</body></html>"))
        self.assertIsNone(
            bot.authmeta_parse_saml("not xml"))
        self.assertIsNone(
            bot.authmeta_parse_saml(""))

    def test_unreadable_cert_declared(self):
        xml = SAML_FULL.replace(
            CERT_VALID, "QUJDZA==")  # base64 "ABCD"
        data = bot.authmeta_parse_saml(
            xml, clock=fixed_clock)
        self.assertEqual(len(data["certs"]), 1)
        self.assertIsNone(data["cert_expiry"])
        self.assertTrue(data["cert_unreadable"])

    def test_sp_only_descriptor(self):
        xml = (
            '<md:EntityDescriptor '
            'xmlns:md="urn:oasis:names:tc:SAML:2.0:'
            'metadata" '
            'entityID="https://sp.example.com">'
            '<md:SPSSODescriptor '
            'protocolSupportEnumeration='
            '"urn:oasis:names:tc:SAML:2.0:protocol"/>'
            '</md:EntityDescriptor>')
        data = bot.authmeta_parse_saml(xml)
        self.assertFalse(data["has_idp"])
        self.assertEqual(
            bot.authmeta_grade_saml(data), [])


# ------------------------------------------------ SAML fetch

class SamlFetchTest(unittest.TestCase):

    def test_first_parsing_path_wins(self):
        fetch = router({
            "https://a.example.com/saml/metadata":
                R(200, "<html>login page</html>"),
            "https://a.example.com/saml2/metadata":
                R(200, SAML_FULL)})
        res = bot.authmeta_fetch_saml(
            "a.example.com", fetch=fetch,
            clock=fixed_clock)
        self.assertEqual(res["state"], "ok")
        self.assertEqual(
            res["path"], "/saml2/metadata")
        self.assertEqual(len(fetch.calls), 2)

    def test_all_404_absent(self):
        fetch = router({})
        res = bot.authmeta_fetch_saml(
            "a.example.com", fetch=fetch)
        self.assertEqual(res["state"], "absent")
        self.assertEqual(len(fetch.calls), 5)

    def test_200_but_no_metadata_invalid(self):
        fetch = router({
            "https://a.example.com/saml/metadata":
                R(200, "<html>portal</html>")})
        res = bot.authmeta_fetch_saml(
            "a.example.com", fetch=fetch)
        self.assertEqual(res["state"], "invalid")

    def test_no_http_answer_failed(self):
        def fetch(_url):
            return E("dns")
        res = bot.authmeta_fetch_saml(
            "a.example.com", fetch=fetch)
        self.assertEqual(res["state"], "failed")


# ------------------------------------------------ cards

class CardTest(unittest.TestCase):

    def test_both_absent_card(self):
        card = bot.authmeta_card_lookup(
            "plain.example.com", fetch=router({}))
        self.assertIn("لا مستندات هوية علنية", card)
        self.assertIn("نتيجة طبيعية", card)
        self.assertIn("غير موجود", card)
        self.assertIn("غير موجودة", card)

    def test_full_card(self):
        card = bot.authmeta_card_lookup(
            "idp.example.com", fetch=world_fetch,
            clock=fixed_clock)
        self.assertIn(
            "🔑 تدقيق بيانات الهوية العلنية — "
            "idp.example.com", card)
        self.assertIn(
            "المصدر: /.well-known/"
            "openid-configuration", card)
        self.assertIn("2030-01-01", card)
        self.assertIn("1121", card)
        self.assertIn("HTTP-Redirect", card)
        self.assertIn("emailAddress", card)
        self.assertIn(
            "✅ لا ملاحظات بالقواعد المنشورة.",
            card)

    def test_insecure_card_grades(self):
        fetch = router({
            "https://idp.example.com/.well-known/"
            "openid-configuration":
                R(200, OIDC_INSECURE)})
        card = bot.authmeta_card_lookup(
            "idp.example.com", fetch=fetch)
        self.assertIn("🔴", card)
        self.assertIn("غير معلن", card)
        self.assertIn("لماذا:", card)

    def test_invalid_json_card(self):
        fetch = router({
            "https://a.example.com/.well-known/"
            "openid-configuration":
                R(200, "not json at all")})
        card = bot.authmeta_card_lookup(
            "a.example.com", fetch=fetch)
        self.assertIn("ليس JSON صالحاً", card)

    def test_failed_discovery_card(self):
        fetch = router({
            "https://a.example.com/.well-known/"
            "openid-configuration": R(503, "")})
        card = bot.authmeta_card_lookup(
            "a.example.com", fetch=fetch)
        self.assertIn("HTTP 503", card)

    def test_weak_saml_card(self):
        fetch = router({
            "https://old.example.com/saml/metadata":
                R(200, SAML_WEAK)})
        card = bot.authmeta_card_lookup(
            "old.example.com", fetch=fetch,
            clock=fixed_clock)
        self.assertIn("منتهية منذ 2366 يوماً", card)
        self.assertIn("WantAssertionsSigned", card)

    def test_bad_target(self):
        card = bot.authmeta_card_lookup(
            "!!!", fetch=router({}))
        self.assertTrue(card.startswith("❌"))

    def test_ip_target_refused(self):
        card = bot.authmeta_card_lookup(
            "1.2.3.4", fetch=router({}))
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

    def test_card_touches_no_storage(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k), log)

        with mock.patch.object(bot, "db", spy_db):
            bot.authmeta_card_lookup(
                "idp.example.com", fetch=world_fetch,
                clock=fixed_clock)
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
        fetch = mock.patch.object(
            bot, "_am_fetch", world_fetch)
        fetch.start()
        self._fetch = fetch

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long
        self._fetch.stop()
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

    def test_bare_command_opens_step(self):
        bot.handle_message(self.msg("/authmeta"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "authmeta_await_target")
        self.assertTrue(any(
            "تدقيق بيانات الهوية العلنية" in t
            for t in self.texts()))

    def test_button_opens_step(self):
        self.cb("authmeta_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "authmeta_await_target")

    def test_one_shot_domain(self):
        bot.handle_message(
            self.msg("/authmeta idp.example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "المصدر: /.well-known/"
            "openid-configuration" in t
            for t in self.texts()))

    def test_one_shot_garbage(self):
        bot.handle_message(
            self.msg("/authmeta !!!"))
        self.assertTrue(any(
            t.startswith("❌") for t in self.texts()))

    def test_step_flow(self):
        bot.handle_message(self.msg("/authmeta"))
        bot.handle_message(
            self.msg("idp.example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "2030-01-01" in t for t in self.texts()))


# ------------------------------------------------ wiring

class WiringTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")

    def test_catalog_item(self):
        self.assertIn(
            "(91) تدقيق بيانات الهوية العلنية",
            bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("authmeta_card", callbacks)

    def test_prompt_states_purpose(self):
        self.assertIn("مزوّد الهوية",
                      bot.AUTHMETA_PROMPT)
        self.assertIn("نتيجة طبيعية",
                      bot.AUTHMETA_PROMPT)


if __name__ == "__main__":
    unittest.main()
