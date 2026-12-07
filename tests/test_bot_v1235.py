"""Bot v12.35 — «📧 MX المعلّقة والأسماء الداخلية»
(two /exposure sections). Dangling MX runs on
RECORDED raw DoH answers (status kept): NXDOMAIN
host flagged, NODATA host flagged, resolving host
clean, failed lookup = component failure (never a
verdict), unknown host unjudged, Null MX a note,
no-MX a note. Internal names screen RECORDED crt.sh
entries: documented markers only (labels, suffixes,
non-global IP literals); public names stay silent.
The decommissioned-provider sub-check is NOT
implemented — documented in code: no citable list
exists, and guessing would be fabrication."""
import os
import sys
import tempfile
import unittest

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = \
    "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(
    tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot


def doh_from(table, fail=()):
    def doh(name, rtype):
        if name in fail:
            return None
        return table.get((name, rtype),
                         {"status": 0, "answers": []})
    return doh


MX_TABLE = {
    ("mx.example", "MX"): {"status": 0, "answers": [
        "10 dead.mx.example.", "20 live.mx.example.",
        "30 ghost.mx.example.", "40 odd.mx.example."]},
    ("dead.mx.example", "A"): {"status": 3, "answers": []},
    ("dead.mx.example", "AAAA"): {"status": 3,
                                   "answers": []},
    ("live.mx.example", "A"): {"status": 0, "answers": [
        "203.0.113.25"]},
    ("live.mx.example", "AAAA"): {"status": 0,
                                  "answers": []},
    ("ghost.mx.example", "A"): {"status": 0,
                                "answers": []},
    ("ghost.mx.example", "AAAA"): {"status": 0,
                                   "answers": []},
    ("odd.mx.example", "A"): {"status": 2, "answers": []},
    ("odd.mx.example", "AAAA"): {"status": 2,
                                 "answers": []},
}


class MxParseTest(unittest.TestCase):
    def test_parse_pref_and_host(self):
        out = bot._mx_parse(["20 b.example.com.",
                             "10 a.example.com.",
                             "relay.example.com."])
        self.assertEqual([r["host"] for r in out],
                         ["a.example.com", "b.example.com",
                          "relay.example.com"])
        self.assertEqual(out[0]["pref"], 10)
        self.assertIsNone(out[2]["pref"])


class DanglingMxTest(unittest.TestCase):
    def test_exactly_the_dead_ones_flagged(self):
        res = bot.dangling_mx_collect(
            "mx.example", doh=doh_from(MX_TABLE))
        self.assertTrue(res["ok"])
        dead = {d["host"]: d["reason"]
                for d in res["dangling"]}
        self.assertEqual(dead, {
            "dead.mx.example": "nxdomain",
            "ghost.mx.example": "no-address"})
        states = {r["host"]: r["state"]
                  for r in res["records"]}
        self.assertEqual(states["live.mx.example"],
                         "resolves")
        self.assertEqual(states["odd.mx.example"],
                         "unknown")
        self.assertEqual(res["unknown"],
                         ["odd.mx.example"])

    def test_failed_mx_lookup_not_a_verdict(self):
        res = bot.dangling_mx_collect(
            "mx.example",
            doh=doh_from(MX_TABLE, fail={"mx.example"}))
        self.assertFalse(res["ok"])

    def test_failed_host_lookup_unjudged(self):
        res = bot.dangling_mx_collect(
            "mx.example",
            doh=doh_from(MX_TABLE,
                         fail={"dead.mx.example"}))
        self.assertTrue(res["ok"])
        self.assertEqual(res["dangling"], [
            d for d in res["dangling"]
            if d["host"] == "ghost.mx.example"])
        self.assertIn("dead.mx.example", res["unknown"])

    def test_null_mx_is_a_decision(self):
        table = {("nomail.example", "MX"): {
            "status": 0, "answers": ["0 ."]}}
        res = bot.dangling_mx_collect(
            "nomail.example", doh=doh_from(table))
        self.assertTrue(res["ok"])
        self.assertTrue(res["null_mx"])
        self.assertEqual(res["dangling"], [])

    def test_no_mx_records(self):
        res = bot.dangling_mx_collect(
            "bare.example", doh=doh_from({}))
        self.assertTrue(res["ok"])
        self.assertFalse(res["null_mx"])
        self.assertEqual(res["records"], [])

    def test_plain_wrapper_semantics(self):
        plain = bot._doh_raw_from_plain(
            lambda name, rtype: [] if rtype != "MX" else
            ["10 dead.example."])
        res = bot.dangling_mx_collect("wrap.example",
                                      doh=plain)
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["dangling"]), 1)
        self.assertEqual(res["dangling"][0]["reason"],
                         "no-address")


class InternalNamesTest(unittest.TestCase):
    ENTRIES = [
        {"name_value": "www.example.com\n"
                       "gitlab.corp.example.com\n"
                       "vpn.internal.example.com",
         "common_name": "example.com"},
        {"name_value": "mail.corp.local\n"
                       "api.example.com\n"
                       "192.168.1.10\n"
                       "*.wiki.example.com",
         "common_name": "confluence.example.com"},
    ]

    def test_exact_flagged_set(self):
        out = bot.internal_cert_names(self.ENTRIES)
        self.assertEqual(out, [
            "192.168.1.10",
            "confluence.example.com",
            "gitlab.corp.example.com",
            "mail.corp.local",
            "vpn.internal.example.com",
            "wiki.example.com",
        ])

    def test_clean_entries_silent(self):
        entries = [{"name_value": "www.example.com\n"
                                  "shop.example.com",
                    "common_name": "example.com"}]
        self.assertEqual(bot.internal_cert_names(entries),
                         [])

    def test_public_ip_literal_not_flagged(self):
        entries = [{"name_value": "203.0.113.10",
                    "common_name": ""}]
        # 203.0.113.0/24 is documentation space (not
        # global) — flagged as a non-global literal.
        self.assertEqual(bot.internal_cert_names(entries),
                         ["203.0.113.10"])
        entries = [{"name_value": "8.8.8.8",
                    "common_name": ""}]
        self.assertEqual(bot.internal_cert_names(entries),
                         [])

    def test_home_arpa_suffix(self):
        entries = [{"name_value": "nas.home.arpa",
                    "common_name": ""}]
        self.assertEqual(bot.internal_cert_names(entries),
                         ["nas.home.arpa"])


def hermetic_deps(**over):
    deps = {
        "crtsh_entries": lambda domain: [
            {"name_value": "www.mx.example\n"
                           "gitlab.corp.mx.example",
             "common_name": "mx.example"}],
        "secrets_fetch": lambda url: {
            "final_url": url, "status": 200,
            "body": "<html>clean</html>"},
        "exposed_fetch": lambda url: {
            "final_url": url, "status": 404, "body": b"nf"},
        "headers_fetch": lambda url, origin=None: {
            "status": 200, "final_url": url, "headers": {}},
        "gh_sg_fetch": lambda q: [],
        "gh_grep_fetch": lambda q: [],
        "archive_cdx_fetch": lambda domain: [],
        "archive_avail_fetch": lambda original: None,
        "archive_cap_fetch": lambda ts, original: "",
        "tls_probe": lambda host: {"default": {"ok": False}},
        "tech_fetch": lambda url: {
            "final_url": url, "status": 200, "headers": {},
            "cookies": "", "body": ""},
        "email_data": lambda domain: {
            "mx": ["dead.mx.example"], "mx_failed": False,
            "txt_failed": False,
            "spf": {"state": "present", "verdict": "ok"},
            "dmarc": {"state": "present",
                      "policy": "reject"},
            "dkim": {"found": ["google"], "checked": 14,
                     "failed": False}},
        "doh_query": lambda name, rtype: [],
        "doh_txt": lambda name: [],
        "doh_raw": doh_from(MX_TABLE),
        "ip_light": lambda ip: {
            "ip": ip, "ok": True, "owner": "Fixture",
            "asn": "AS64500", "kind": "استضافة",
            "hits": [], "checked": [], "agree": None,
            "error": None},
        "takeover_fetch": lambda host: None,
        "cert_light": lambda host: {"days_left": 90},
        "errors_fetch": lambda url: {
            "final_url": url, "status": 404, "headers": {},
            "body": "Not Found"},
        "buckets_fetch": lambda url: {
            "status": 404,
            "body": "<Error><Code>NoSuchBucket</Code>"
                    "</Error>", "error": None},
        "osv_fetch": lambda eco, name, ver: {"vulns": []},
        "kev_fetch": lambda: [],
    }
    deps.update(over)
    return deps


class ExposureSectionsTest(unittest.TestCase):
    def test_both_sections_land(self):
        data = bot.exposure_build("mx.example",
                                  deps=hermetic_deps())
        cats = {(f["category"], f["severity"])
                for f in data["findings"]}
        self.assertIn(("email", bot._SEV_HIGH), cats)
        self.assertIn(("certnames", bot._SEV_LOW), cats)
        mx_titles = [f["title"] for f in data["findings"]
                     if f["category"] == "email"
                     and "MX" in f["title"]]
        self.assertEqual(len(mx_titles), 2)
        self.assertTrue(any("dead.mx.example" in t
                            for t in mx_titles))
        cert = [f for f in data["findings"]
                if f["category"] == "certnames"][0]
        self.assertIn("gitlab.corp.mx.example",
                      cert["evidence"])
        comps = {c["category"]: c["ok"]
                 for c in data["components"]}
        self.assertTrue(comps["dnsmx"])
        self.assertTrue(comps["certnames"])

    def test_failed_mx_lookup_fails_component_only(self):
        deps = hermetic_deps(
            doh_raw=doh_from(MX_TABLE, fail={"mx.example"}))
        data = bot.exposure_build("mx.example", deps=deps)
        comps = {c["category"]: c["ok"]
                 for c in data["components"]}
        self.assertFalse(comps["dnsmx"])
        self.assertFalse(any(
            "MX معلّق" in f["title"]
            for f in data["findings"]))

    def test_discovery_failure_fails_certnames(self):
        deps = hermetic_deps(crtsh_entries=lambda d: None)
        data = bot.exposure_build("mx.example", deps=deps)
        comps = {c["category"]: c["ok"]
                 for c in data["components"]}
        self.assertFalse(comps["certnames"])


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")

    def test_categories_registered(self):
        self.assertIn("dnsmx",
                      bot._EXPOSURE_CATEGORY_LABELS)
        self.assertIn("certnames",
                      bot._EXPOSURE_CATEGORY_LABELS)
        self.assertIn("certnames",
                      bot._EXPOSURE_CATEGORY_CAPS)


if __name__ == "__main__":
    unittest.main()
