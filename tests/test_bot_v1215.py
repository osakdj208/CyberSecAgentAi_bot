"""Bot v12.15 — four new sections composed into the v12.14
«تقرير الانكشاف الشامل»:
(1) light ownership/reputation verdict per host IP (the deep
    IP card's own sources, cached per unique IP);
(2) subdomain-takeover detection (CNAME fingerprints +
    provider unclaimed signatures; detection only);
(3) DNS TXT secrets (v12.8 families; site-verification
    tokens classified as such, never as secrets) and
    certificate-expiry warnings;
(4) domain blocklist reputation (Spamhaus DBL / SURBL /
    URIBL) via DoH with honest refusal decoding — a refusal
    code is never read as listed or as clean.
All network access is faked. Sample secrets are FAKE fixtures
assembled from fragments."""
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = \
    "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(tempfile.mkdtemp(),
                                         "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

FAKE_AWS_TXT = "AKIA" + "Z9X8Y7W6V5T4S3R2"   # 20 chars, AKIA…S3R2


# ---------------- (1) light IP verdict ----------------

def _fake_ip_json(ipwho=True, flags=True):
    def get_json(url, timeout=12):
        if "ipwho.is" in url:
            if not ipwho:
                raise OSError("down")
            return {"success": True, "type": "IPv4",
                    "connection": {"asn": 64500,
                                   "org": "Fixture Org",
                                   "isp": "Fixture ISP"}}
        if "ip-api.com" in url:
            if not flags:
                raise OSError("down")
            return {"status": "success", "proxy": False,
                    "hosting": True, "mobile": False}
        raise OSError("unexpected url " + url)
    return get_json


class IpLightCollectTest(unittest.TestCase):
    def test_full_light_verdict(self):
        with mock.patch.object(
                bot, "_rdap_info",
                return_value={"name": "FIXTURE-NET"}), \
             mock.patch.object(
                bot, "_ipinfo_lookup",
                return_value={"org": "AS64500 Fixture ISP"}), \
             mock.patch.object(
                bot, "threat_list_hits",
                return_value=([], ["Feodo C2", "SSLBL"])):
            out = bot.ip_light_collect(
                "192.0.2.10", get_json=_fake_ip_json())
        self.assertTrue(out["ok"])
        self.assertEqual(out["owner"], "Fixture ISP")
        self.assertEqual(out["asn"], "AS64500")
        self.assertIn("استضافة", out["kind"])
        self.assertIs(out["agree"], True)
        self.assertEqual(out["hits"], [])
        self.assertEqual(out["checked"], ["Feodo C2", "SSLBL"])

    def test_threat_hit_carried(self):
        with mock.patch.object(bot, "_rdap_info",
                               return_value=None), \
             mock.patch.object(bot, "_ipinfo_lookup",
                               return_value=None), \
             mock.patch.object(
                bot, "threat_list_hits",
                return_value=(["Feodo Tracker — C2"],
                              ["Feodo C2"])):
            out = bot.ip_light_collect(
                "192.0.2.11", get_json=_fake_ip_json())
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["hits"]), 1)

    def test_total_source_failure_is_failure(self):
        def dead(url, timeout=12):
            raise OSError("down")
        with mock.patch.object(bot, "_rdap_info",
                               return_value=None), \
             mock.patch.object(bot, "_ipinfo_lookup",
                               return_value=None), \
             mock.patch.object(
                bot, "threat_list_hits",
                return_value=([], [])):
            out = bot.ip_light_collect("192.0.2.12",
                                       get_json=dead)
        self.assertFalse(out["ok"])
        self.assertIsNone(out["kind"])
        self.assertIsNotNone(out["error"])


class HostIpCollectTest(unittest.TestCase):
    def _doh(self, table):
        def doh(name, rtype):
            return table.get((name, rtype))
        return doh

    def test_shared_ip_queried_once(self):
        calls = []

        def ip_light(ip):
            calls.append(ip)
            return {"ip": ip, "ok": True, "owner": "X",
                    "asn": "AS1", "kind": "استضافة",
                    "hits": [], "checked": ["Feodo C2"],
                    "agree": None, "error": None}
        table = {("a.example", "A"): ["192.0.2.1"],
                 ("a.example", "AAAA"): [],
                 ("b.example", "A"): ["192.0.2.1"],
                 ("b.example", "AAAA"): []}
        cache = {}
        doh = self._doh(table)
        ra = bot.host_ip_collect("a.example", doh_query=doh,
                                 ip_light=ip_light, cache=cache)
        rb = bot.host_ip_collect("b.example", doh_query=doh,
                                 ip_light=ip_light, cache=cache)
        self.assertTrue(ra["ok"] and rb["ok"])
        self.assertEqual(calls, ["192.0.2.1"])

    def test_resolution_failure_vs_no_address(self):
        doh = self._doh({})  # every lookup fails -> None
        out = bot.host_ip_collect("gone.example", doh_query=doh,
                                  ip_light=lambda ip: None)
        self.assertFalse(out["ok"])
        table = {("empty.example", "A"): [],
                 ("empty.example", "AAAA"): []}
        out = bot.host_ip_collect(
            "empty.example", doh_query=self._doh(table),
            ip_light=lambda ip: None)
        self.assertTrue(out["ok"])
        self.assertTrue(out["no_address"])

    def test_aaaa_only_host(self):
        table = {("v6.example", "A"): [],
                 ("v6.example", "AAAA"): ["2001:db8::5"]}
        out = bot.host_ip_collect(
            "v6.example", doh_query=self._doh(table),
            ip_light=lambda ip: {"ip": ip, "ok": True,
                                 "owner": "V6 Org", "asn": None,
                                 "kind": "استضافة", "hits": [],
                                 "checked": [], "agree": None,
                                 "error": None})
        self.assertTrue(out["ok"])
        self.assertEqual(out["ip"], "2001:db8::5")


# ---------------- (3a) TXT classification ----------------

class TxtClassifyTest(unittest.TestCase):
    def test_verification_tokens(self):
        cases = {
            "google-site-verification=abc123": "Google",
            "facebook-domain-verification=xyz": "Meta",
            "apple-domain-verification=xyz": "Apple",
            "MS=ms12345678": "Microsoft",
            "atlassian-domain-verification=zz": "Atlassian",
            "yandex-verification: abc": "Yandex",
        }
        for value, vendor in cases.items():
            kind, got = bot._txt_classify(value)
            self.assertEqual((kind, got),
                             ("verification", vendor), value)

    def test_mail_records_skipped(self):
        for value in ("v=spf1 include:_spf.google.com -all",
                      "v=DMARC1; p=reject",
                      "v=DKIM1; k=rsa; p=MIIB..."):
            self.assertEqual(bot._txt_classify(value)[0],
                             "mail", value)

    def test_plain_values_go_to_scan(self):
        for value in ("some-deployment-note", FAKE_AWS_TXT,
                      "hello world"):
            self.assertEqual(bot._txt_classify(value)[0],
                             "scan", value)


# ---------------- (3b) certificate expiry ----------------

class CertExpiryFindingTest(unittest.TestCase):
    def test_tiers(self):
        self.assertEqual(
            bot.cert_expiry_finding(-3)[0], bot._SEV_HIGH)
        self.assertIsNone(
            bot.cert_expiry_finding(-3, include_expired=False))
        self.assertEqual(
            bot.cert_expiry_finding(0)[0], bot._SEV_MED)
        self.assertEqual(
            bot.cert_expiry_finding(14)[0], bot._SEV_MED)
        self.assertEqual(
            bot.cert_expiry_finding(15)[0], bot._SEV_LOW)
        self.assertEqual(
            bot.cert_expiry_finding(30)[0], bot._SEV_LOW)
        self.assertIsNone(bot.cert_expiry_finding(31))
        self.assertIsNone(bot.cert_expiry_finding(None))

    def test_cert_light_failures(self):
        def boom(host, port):
            raise OSError("no route")
        self.assertIsNone(bot._cert_light("h.example",
                                          handshake=boom))

        def junk(host, port):
            return {"der": b"not-a-cert"}
        self.assertIsNone(bot._cert_light("h.example",
                                          handshake=junk))


# ---------------- (2) subdomain takeover ----------------

class TakeoverProviderTest(unittest.TestCase):
    def test_suffix_and_contains_matching(self):
        self.assertEqual(
            bot._takeover_provider_for(
                "someuser.github.io.")["name"], "GitHub Pages")
        self.assertEqual(
            bot._takeover_provider_for(
                "app.herokuapp.com")["name"], "Heroku")
        self.assertEqual(
            bot._takeover_provider_for(
                "bucket.s3-website-us-east-1.amazonaws.com"
            )["name"], "AWS S3")
        self.assertEqual(
            bot._takeover_provider_for(
                "bucket.s3.amazonaws.com")["name"], "AWS S3")
        self.assertIsNone(
            bot._takeover_provider_for("cdn.example.net"))
        self.assertIsNone(bot._takeover_provider_for(""))

    def test_fingerprint_only_providers_exist(self):
        azure = bot._takeover_provider_for(
            "site.azurewebsites.net")
        self.assertEqual(azure["name"], "Azure Web Apps")
        self.assertEqual(azure["signatures"], ())


def _takeover_doh(table, fail=()):
    """Fake DoH: table answers, [] for 'no such record'
    (like the real resolver), None only for names in fail
    (a genuine lookup failure)."""
    def doh(name, rtype):
        if name in fail:
            return None
        return table.get((name, rtype), [])
    return doh


class TakeoverCollectTest(unittest.TestCase):
    def test_confirmed_needs_fingerprint_and_signature(self):
        table = {("app.example.com", "CNAME"):
                 ["user.github.io."]}
        out = bot.takeover_collect(
            "app.example.com", doh_query=_takeover_doh(table),
            fetch=lambda host: {
                "status": 404,
                "body": "There isn't a GitHub Pages site "
                        "here."})
        self.assertEqual(out["verdict"], "confirmed")
        self.assertEqual(out["provider"], "GitHub Pages")
        self.assertEqual(out["target"], "user.github.io")

    def test_dangling_provider_without_signature(self):
        table = {("old.example.com", "CNAME"):
                 ["gone.herokuapp.com."]}
        out = bot.takeover_collect(
            "old.example.com", doh_query=_takeover_doh(table),
            fetch=lambda host: {"status": 404,
                                "body": "router error page"})
        self.assertEqual(out["verdict"], "dangling")
        self.assertEqual(out["provider"], "Heroku")

    def test_dangling_when_probe_fails(self):
        table = {("old.example.com", "CNAME"):
                 ["gone.herokuapp.com."]}

        def fetch(host):
            raise OSError("no route")
        out = bot.takeover_collect(
            "old.example.com", doh_query=_takeover_doh(table),
            fetch=fetch)
        self.assertEqual(out["verdict"], "dangling")
        self.assertTrue(out["probe_failed"])

    def test_fingerprint_only_never_confirms(self):
        table = {("app.example.com", "CNAME"):
                 ["site.azurewebsites.net."]}
        calls = []

        def fetch(host):
            calls.append(host)
            return {"status": 404, "body": "anything"}
        out = bot.takeover_collect(
            "app.example.com", doh_query=_takeover_doh(table),
            fetch=fetch)
        self.assertEqual(out["verdict"], "dangling")
        self.assertEqual(calls, [])  # no signatures -> no probe

    def test_generic_dangling_chain(self):
        table = {("x.example.com", "CNAME"):
                 ["dead.example.net."],
                 ("dead.example.net", "A"): [],
                 ("dead.example.net", "AAAA"): []}
        out = bot.takeover_collect(
            "x.example.com", doh_query=_takeover_doh(table),
            fetch=lambda host: None)
        self.assertEqual(out["verdict"], "dangling")
        self.assertIsNone(out["provider"])

    def test_no_cname_and_resolving_chain_are_none(self):
        table = {("www.example.com", "CNAME"): []}
        out = bot.takeover_collect(
            "www.example.com", doh_query=_takeover_doh(table),
            fetch=lambda host: None)
        self.assertEqual(out["verdict"], "none")
        table = {("www.example.com", "CNAME"):
                 ["cdn.example.net."],
                 ("cdn.example.net", "A"): ["192.0.2.5"],
                 ("cdn.example.net", "AAAA"): []}
        out = bot.takeover_collect(
            "www.example.com", doh_query=_takeover_doh(table),
            fetch=lambda host: None)
        self.assertEqual(out["verdict"], "none")

    def test_lookup_failure_is_failure(self):
        out = bot.takeover_collect(
            "x.example.com",
            doh_query=_takeover_doh({}, fail={"x.example.com"}),
            fetch=lambda host: None)
        self.assertFalse(out["ok"])

    def test_multi_hop_chain_to_provider(self):
        table = {("blog.example.com", "CNAME"):
                 ["proxy.example.net."],
                 ("proxy.example.net", "CNAME"):
                 ["user.github.io."]}
        out = bot.takeover_collect(
            "blog.example.com",
            doh_query=_takeover_doh(table),
            fetch=lambda host: {
                "status": 404,
                "body": "There isn't a GitHub Pages site "
                        "here."})
        self.assertEqual(out["verdict"], "confirmed")
        self.assertEqual(out["target"], "user.github.io")
        self.assertEqual(len(out["chain"]), 2)


# ---------------- (4) domain blocklists ----------------

class BlocklistDecodeTest(unittest.TestCase):
    def test_clean_is_empty_answers(self):
        for lid in ("dbl", "surbl", "uribl"):
            self.assertEqual(
                bot._blocklist_decode(lid, [])[0], "clean")

    def test_dbl_listed_codes(self):
        state, detail = bot._blocklist_decode(
            "dbl", ["127.0.1.4"])
        self.assertEqual(state, "listed")
        self.assertIn("تصيّد", detail)
        state, _ = bot._blocklist_decode("dbl", ["127.0.1.2"])
        self.assertEqual(state, "listed")

    def test_refusal_range_never_read(self):
        for lid in ("dbl", "surbl", "uribl"):
            state, _ = bot._blocklist_decode(
                lid, ["127.255.255.254"])
            self.assertEqual(state, "refused", lid)

    def test_surbl_bitmask(self):
        state, detail = bot._blocklist_decode(
            "surbl", ["127.0.0.254"])
        self.assertEqual(state, "listed")
        self.assertIn("PH", detail)
        state, detail = bot._blocklist_decode(
            "surbl", ["127.0.0.4"])
        self.assertEqual(state, "listed")
        self.assertIn("PH", detail)

    def test_uribl_listed_and_resolver_refusal(self):
        state, detail = bot._blocklist_decode(
            "uribl", ["127.0.0.2"])
        self.assertEqual(state, "listed")
        self.assertIn("السوداء", detail)
        state, detail = bot._blocklist_decode(
            "uribl", ["127.0.0.1"])
        self.assertEqual(state, "refused")
        self.assertIn("127.0.0.1", detail)


class BlocklistsCollectTest(unittest.TestCase):
    def test_mixed_states(self):
        table = {
            ("bad.example.dbl.spamhaus.org", "A"):
                ["127.0.1.2"],
            ("bad.example.multi.surbl.org", "A"): [],
            ("bad.example.multi.uribl.com", "A"):
                ["127.0.0.1"],
        }

        def doh(name, rtype):
            return table.get((name, rtype))
        out = bot.domain_blocklists_collect(
            "bad.example", doh_query=doh)
        self.assertTrue(out["ok"])  # dbl + surbl answered
        states = {r["id"]: r["state"] for r in out["results"]}
        self.assertEqual(states, {"dbl": "listed",
                                  "surbl": "clean",
                                  "uribl": "refused"})

    def test_all_refused_is_not_ok(self):
        def doh(name, rtype):
            if "uribl" in name:
                return ["127.0.0.1"]
            return ["127.255.255.254"]
        out = bot.domain_blocklists_collect(
            "x.example", doh_query=doh)
        self.assertFalse(out["ok"])
        self.assertTrue(all(
            r["state"] == "refused" for r in out["results"]))


# ---------------- scoring integration ----------------

class ScoringV1215Test(unittest.TestCase):
    def _finding(self, cat, sev):
        return {"category": cat, "severity": sev}

    def test_takeover_cap_30(self):
        findings = [self._finding("takeover", bot._SEV_HIGH)
                    for _ in range(4)]  # raw 40 -> cap 30
        score, per_cat = bot.exposure_score(findings)
        self.assertEqual(score, 70)
        self.assertEqual(per_cat["takeover"], 40)

    def test_reputation_cap_20(self):
        findings = [self._finding("reputation", bot._SEV_HIGH)
                    for _ in range(3)]  # raw 30 -> cap 20
        score, _ = bot.exposure_score(findings)
        self.assertEqual(score, 80)

    def test_dangling_is_low_deduction(self):
        findings = [self._finding("takeover", bot._SEV_LOW)]
        score, _ = bot.exposure_score(findings)
        self.assertEqual(score, 98)


# ---------------- full-build fixture (all four sections) ----
#
# Hosts of fixture.example:
#   app.fixture.example   CNAME -> GitHub Pages, unclaimed
#                         signature served  => takeover 🔴
#   old.fixture.example   CNAME -> Heroku, no signature
#                         => takeover 🟡 ; shares the main
#                         host's IP (queried once)
#   clean.fixture.example cert expires in 10 days => TLS 🟠
# Main domain: TXT holds a planted FAKE AWS key (secrets 🔴),
# a google-site-verification (info, NOT a secret) and an SPF
# record (mail, skipped). DBL lists the domain (🔴), SURBL
# clean, URIBL refuses via public resolver (تعذّر).
# Hand-computed score (HIGH -10, MED -5, LOW -2; caps
# secrets 40 / takeover 30 / reputation 20 / tls 20):
#   secrets 10 + takeover 12 + reputation 10 + tls 5 = 37
#   => score 63.

_CLEAN_HEADERS = {
    "content-security-policy": [
        "default-src 'self'; script-src 'self'; "
        "object-src 'none'; frame-ancestors 'self'; "
        "base-uri 'self'"],
    "strict-transport-security": [
        "max-age=31536000; includeSubDomains"],
    "x-content-type-options": ["nosniff"],
    "x-frame-options": ["DENY"],
    "referrer-policy": ["strict-origin-when-cross-origin"],
    "permissions-policy": ["camera=()"],
    "cross-origin-opener-policy": ["same-origin"],
}

_CLEAN_PROBE = {
    "host": "x",
    "default": {"ok": True, "version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "cipher_bits": 256},
    "protocols": {"TLS 1.0": {"status": "rejected"},
                  "TLS 1.1": {"status": "rejected"},
                  "TLS 1.2": {"status": "enabled"},
                  "TLS 1.3": {"status": "enabled"}},
    "cert": {"expired": False, "not_yet_valid": False,
             "name_mismatch": False, "self_signed": False,
             "key_type": "EC", "key_bits": 256,
             "days_left": 90},
    "verify": {"ok": True},
    "hsts": {"ok": True, "present": True,
             "value": "max-age=31536000"},
}

_CLEAN_AUDIT = {
    "domain": "x", "mx_failed": False, "mx": ["mx.example"],
    "txt_failed": False,
    "spf": {"state": "present", "verdict": "ok",
            "record": "v=spf1 -all"},
    "dmarc": {"state": "present", "policy": "reject",
              "pct": 100, "record": "v=DMARC1; p=reject"},
    "dkim": {"found": ["google"], "checked": 14,
             "failed": False},
    "mta_sts": True, "tls_rpt": True,
}

_DOH_TABLE = {
    ("app.fixture.example", "CNAME"): ["someuser.github.io."],
    ("someuser.github.io", "CNAME"): [],
    ("someuser.github.io", "A"): ["185.199.108.153"],
    ("someuser.github.io", "AAAA"): [],
    ("old.fixture.example", "CNAME"): ["gone.herokuapp.com."],
    ("gone.herokuapp.com", "CNAME"): [],
    ("clean.fixture.example", "CNAME"): [],
    ("fixture.example", "A"): ["203.0.113.10"],
    ("fixture.example", "AAAA"): [],
    ("app.fixture.example", "A"): ["185.199.108.153"],
    ("app.fixture.example", "AAAA"): [],
    ("old.fixture.example", "A"): ["203.0.113.10"],
    ("old.fixture.example", "AAAA"): [],
    ("clean.fixture.example", "A"): ["198.51.100.7"],
    ("clean.fixture.example", "AAAA"): [],
    ("fixture.example.dbl.spamhaus.org", "A"): ["127.0.1.4"],
    ("fixture.example.multi.surbl.org", "A"): [],
    ("fixture.example.multi.uribl.com", "A"): ["127.0.0.1"],
}

_TXT_TABLE = {
    "fixture.example": [
        "v=spf1 -all",
        "google-site-verification=abc123xyz",
        FAKE_AWS_TXT],
    "clean.fixture.example": ["MS=ms12345678"],
}


def fixture_deps(ip_calls):
    def doh_query(name, rtype):
        return _DOH_TABLE.get((name, rtype), [])

    def doh_txt(name):
        return _TXT_TABLE.get(name, [])

    def ip_light(ip):
        ip_calls.append(ip)
        return {"ip": ip, "ok": True,
                "owner": "Fixture Hosting", "asn": "AS64500",
                "kind": "استضافة/مركز بيانات — عنوان خادم",
                "hits": [], "checked": ["Feodo C2", "SSLBL"],
                "agree": True, "error": None}

    def takeover_fetch(host):
        if host == "app.fixture.example":
            return {"status": 404,
                    "body": "There isn't a GitHub Pages site "
                            "here."}
        return {"status": 404, "body": "Heroku router error"}

    def cert_light(host):
        if host == "clean.fixture.example":
            return {"days_left": 10}
        return {"days_left": 90}

    return {
        "crtsh_entries": lambda domain: [
            {"name_value": "app.fixture.example\n"
                           "old.fixture.example\n"
                           "clean.fixture.example",
             "common_name": "fixture.example"}],
        "secrets_fetch": lambda url: {
            "final_url": url, "status": 200,
            "body": "<html>ok</html>"},
        "exposed_fetch": lambda url: {
            "final_url": url, "status": 404, "body": b"nf"},
        "errors_fetch": lambda url: {
            "final_url": url, "status": 404, "headers": {},
            "body": "Not Found"},
        "buckets_fetch": lambda url: (
            {"status": None, "body": "",
             "error": "URLError"}
            if "blob.core.windows.net" in url else
            {"status": 404,
             "body": "<Error><Code>NoSuchBucket</Code>"
                     "</Error>",
             "error": None}),
        "headers_fetch": lambda url, origin=None: {
            "status": 200, "final_url": url,
            "headers": dict(_CLEAN_HEADERS)},
        "gh_sg_fetch": lambda q: [],
        "gh_grep_fetch": lambda q: [],
        "archive_cdx_fetch": lambda domain: [],
        "archive_avail_fetch": lambda original: None,
        "archive_cap_fetch": lambda ts, original: "",
        "tls_probe": lambda host: dict(_CLEAN_PROBE),
        "tech_fetch": lambda url: {
            "final_url": url, "status": 200, "headers": {},
            "cookies": "", "body": ""},
        "email_data": lambda domain: dict(_CLEAN_AUDIT),
        "doh_query": doh_query,
        "doh_txt": doh_txt,
        "ip_light": ip_light,
        "takeover_fetch": takeover_fetch,
        "cert_light": cert_light,
    }


class ExposureBuildV1215Test(unittest.TestCase):
    def setUp(self):
        self.ip_calls = []
        self.data = bot.exposure_build(
            "fixture.example",
            deps=fixture_deps(self.ip_calls))
        self.text = bot.exposure_report(
            "fixture.example",
            deps=fixture_deps([]))

    def test_score_matches_hand_computation(self):
        self.assertEqual(self.data["score"], 63,
                         self.data["per_category"])
        self.assertEqual(
            self.data["per_category"],
            {"secrets": 10, "takeover": 12,
             "reputation": 10, "tls": 5})

    def test_no_component_failed(self):
        self.assertFalse(self.data["partial"],
                         self.data["failed_components"])
        cats = {(c["category"], c["host"])
                for c in self.data["components"]}
        for sub in ("app.fixture.example",
                    "old.fixture.example",
                    "clean.fixture.example"):
            self.assertIn(("takeover", sub), cats)
        self.assertIn(("dnssec", "fixture.example"), cats)
        self.assertIn(("reputation", "fixture.example"), cats)

    def test_takeover_tiers_attributed(self):
        tk = {f["host"]: f for f in self.data["findings"]
              if f["category"] == "takeover"}
        self.assertEqual(
            tk["app.fixture.example"]["severity"],
            bot._SEV_HIGH)
        self.assertIn("مؤكد",
                      tk["app.fixture.example"]["title"])
        self.assertEqual(
            tk["old.fixture.example"]["severity"],
            bot._SEV_LOW)
        self.assertNotIn("clean.fixture.example", tk)

    def test_txt_secret_masked_and_verifications_info(self):
        sec = [f for f in self.data["findings"]
               if f["category"] == "secrets"]
        self.assertEqual(len(sec), 1)
        self.assertEqual(sec[0]["host"], "fixture.example")
        self.assertIn("TXT", sec[0]["source"])
        self.assertEqual(sec[0]["evidence"], "AKIA…S3R2")
        self.assertNotIn(FAKE_AWS_TXT, self.text)
        self.assertIn("AKIA…S3R2", self.text)
        infos = "\n".join(self.data["infos"])
        self.assertIn("رمز تحقق ملكية (Google)", infos)
        self.assertIn("رمز تحقق ملكية (Microsoft)", infos)

    def test_shared_ip_queried_once_and_noted(self):
        self.assertEqual(len(self.ip_calls), 3)
        self.assertEqual(
            self.data["host_ips"]["old.fixture.example"]
            ["shared_with"], ["fixture.example"])
        self.assertIn("العنوان مشترك مع", self.text)

    def test_reputation_block_rendered_honestly(self):
        states = {r["id"]: r["state"]
                  for r in self.data["reputation"]}
        self.assertEqual(states, {"dbl": "listed",
                                  "surbl": "clean",
                                  "uribl": "refused"})
        self.assertIn("Spamhaus DBL: مُدرج", self.text)
        self.assertIn("SURBL multi: غير مدرج", self.text)
        self.assertIn("URIBL multi: تعذّر الاستعلام",
                      self.text)

    def test_no_clean_hosts_and_score_line(self):
        self.assertEqual(self.data["clean_hosts"], [])
        self.assertIn("درجة الانكشاف: 63/100", self.text)
        self.assertIn("قابل للاستيلاء — مؤكد", self.text)
        self.assertIn("🧭 ملكية المضيفات", self.text)


# ---------------- wiring ----------------

class WiringV1215Test(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.101")

    def test_new_categories_registered(self):
        self.assertEqual(
            bot._EXPOSURE_CATEGORY_CAPS["takeover"], 30)
        self.assertEqual(
            bot._EXPOSURE_CATEGORY_CAPS["reputation"], 20)
        for cat in ("hostip", "takeover", "dnssec",
                    "reputation"):
            self.assertIn(cat, bot._EXPOSURE_CATEGORY_LABELS)


if __name__ == "__main__":
    unittest.main()
