"""Bot v12.14 — «تقرير الانكشاف الشامل» + widening of the leak
family:
(1) secret pattern families 15 -> 25 (Azure conn string, GCP
    service account, npm, PyPI, Heroku, DigitalOcean, Cloudflare
    context, Vault, age, credentials-in-URL) — each with a fake
    positive sample and a placeholder negative, under the same
    masking / placeholder-exclusion discipline as v12.8;
(2) exposed paths 24 -> 48 under the SAME signature discipline
    (confirmed by content signature only) — signature tests for
    every new kind;
(3) the consolidated exposure report: crt.sh host discovery and
    deterministic selection, composition of the existing
    collectors, published scoring rules (per-severity deductions,
    per-category caps, failed components excluded and named),
    cross-host aggregation ordered by severity, honest failure
    handling.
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

# ---------------- fake fixture secrets (fragments) ----------------
FAKE_AZURE_KEY = ("Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2Yz3Bc4"
                  "De5Fg6Hi7Jk8Lm9No0Pq1Rs2Tu3Vw4Xy5Za6Bc7==")
FAKE_AZURE = ("DefaultEndpointsProtocol=https;AccountName=store1;"
              "AccountKey=" + FAKE_AZURE_KEY +
              ";EndpointSuffix=core.windows.net")
FAKE_GCP_ID = "0123456789abcdef" * 2 + "01234567"
FAKE_GCP = ('{"type": "service_account", "private_key_id": "' +
            FAKE_GCP_ID + '", "project_id": "demo"}')
FAKE_NPM = "npm_" + "a1B2c3D4" * 4 + "e5F6"
FAKE_PYPI = "pypi-" + "AgEIcHlwaS5vcmcCJ" + "a1b2c3d4e5f6g7h8i9"
FAKE_HEROKU = "123e4567-e89b-12d3-a456-426614174000"
FAKE_DO = "dop_v1_" + "0123456789abcdef" * 4
FAKE_CF = "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2Yz3B"
FAKE_VAULT = "hvs." + "CAESIj1234567890abcdefXYZ"
FAKE_AGE = ("AGE-SECRET-KEY-1" +
            "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L" +
            "QPZRY9X8GF2TVDW0S3JN54KHCE")
FAKE_URL_CREDS = "https://deploy:Str0ngPassw0rd@hooks.acme-corp.net/wh"


def scan(text):
    return bot.secrets_scan_text(text, "fixture.js")


def by_id(findings, fam_id):
    return [f for f in findings
            if f["type"] == dict(
                (p["id"], p["label"]) for p in
                bot._SECRET_PATTERNS)[fam_id]]


class WidenedFamiliesTest(unittest.TestCase):
    def test_25_families_unique_ids(self):
        ids = [p["id"] for p in bot._SECRET_PATTERNS]
        self.assertEqual(len(ids), 25)
        self.assertEqual(len(set(ids)), 25)

    def _positive(self, fam_id, text, raw_secret):
        found = scan(text)
        mine = by_id(found, fam_id)
        self.assertEqual(len(mine), 1,
                         f"{fam_id}: {found}")
        self.assertNotIn(raw_secret, mine[0]["masked"])
        self.assertIn("…", mine[0]["masked"])
        return mine[0]

    def test_azure_conn(self):
        item = self._positive("azure_conn",
                              "var c = \"" + FAKE_AZURE + "\";",
                              FAKE_AZURE_KEY)
        self.assertEqual(item["severity"], bot._SEV_HIGH)

    def test_azure_placeholder_negative(self):
        text = ("DefaultEndpointsProtocol=https;AccountName=x;"
                "AccountKey=" + "x" * 86 + "==;EndpointSuffix=y")
        self.assertEqual(by_id(scan(text), "azure_conn"), [])

    def test_gcp_service_account(self):
        item = self._positive("gcp_service_account", FAKE_GCP,
                              FAKE_GCP_ID)
        self.assertEqual(item["severity"], bot._SEV_HIGH)

    def test_gcp_placeholder_negative(self):
        text = '{"private_key_id": "' + "a" * 40 + '"}'
        self.assertEqual(
            by_id(scan(text), "gcp_service_account"), [])

    def test_npm_token(self):
        self._positive("npm_token", "token: " + FAKE_NPM, FAKE_NPM)

    def test_npm_placeholder_negative(self):
        self.assertEqual(
            by_id(scan("npm_" + "test" * 9), "npm_token"), [])

    def test_pypi_token(self):
        self._positive("pypi_token", "twine " + FAKE_PYPI,
                       FAKE_PYPI)

    def test_pypi_placeholder_negative(self):
        text = "pypi-" + "example" + "x" * 30
        self.assertEqual(by_id(scan(text), "pypi_token"), [])

    def test_heroku(self):
        item = self._positive(
            "heroku", 'HEROKU_API_KEY="' + FAKE_HEROKU + '"',
            FAKE_HEROKU)
        self.assertEqual(item["severity"], bot._SEV_HIGH)

    def test_heroku_negative(self):
        self.assertEqual(
            by_id(scan('HEROKU_API_KEY="your-key-here"'),
                  "heroku"), [])

    def test_digitalocean(self):
        self._positive("digitalocean", "do_token=" + FAKE_DO,
                       FAKE_DO)

    def test_digitalocean_format_negative(self):
        # Too short to be a dop_v1_ token (64 hex required).
        self.assertEqual(
            by_id(scan("dop_v1_" + "ab" * 10), "digitalocean"),
            [])

    def test_cloudflare(self):
        item = self._positive(
            "cloudflare",
            'CLOUDFLARE_API_TOKEN = "' + FAKE_CF + '"', FAKE_CF)
        self.assertEqual(item["severity"], bot._SEV_MED)

    def test_cloudflare_placeholder_negative(self):
        text = 'CF_API_KEY = "your-cloudflare-token-here-123456"'
        self.assertEqual(by_id(scan(text), "cloudflare"), [])

    def test_vault_token(self):
        self._positive("vault_token", "VAULT_TOKEN=" + FAKE_VAULT,
                       FAKE_VAULT)

    def test_vault_placeholder_negative(self):
        self.assertEqual(
            by_id(scan("hvs." + "test" * 6), "vault_token"), [])

    def test_age_key(self):
        self._positive("age_key", "key: " + FAKE_AGE, FAKE_AGE)

    def test_age_negative_lowercase(self):
        self.assertEqual(by_id(scan(FAKE_AGE.lower()), "age_key"),
                         [])

    def test_url_creds(self):
        item = self._positive("url_creds",
                              "webhook = " + FAKE_URL_CREDS,
                              FAKE_URL_CREDS)
        self.assertEqual(item["severity"], bot._SEV_MED)

    def test_url_creds_docs_negative(self):
        self.assertEqual(
            by_id(scan("https://user:password@example.com/"),
                  "url_creds"), [])

    def test_url_creds_dedup_with_db_uri(self):
        uri = "mongodb://admin:Str0ngPassw0rd@db.acme-corp.net/x"
        found = scan("uri = \"" + uri + "\"")
        types = [f["type"] for f in found]
        self.assertEqual(len(found), 1)
        self.assertIn("قاعدة بيانات", types[0])


class WidenedSignaturesTest(unittest.TestCase):
    def sig(self, kind, body):
        if isinstance(body, str):
            body = body.encode()
        return bot._exposed_signature(
            kind, body, body.decode("utf-8", "replace"))

    def test_48_paths_all_kinds_labeled(self):
        self.assertEqual(len(bot._EXPOSED_PATHS), 48)
        for _, kind in bot._EXPOSED_PATHS:
            self.assertIn(kind, bot._EXPOSED_LABELS)

    def test_webconfig(self):
        body = ('<?xml version="1.0"?><configuration>'
                '<connectionStrings><add name="Db" '
                'connectionString="Server=x"/></connectionStrings>'
                '</configuration>')
        sev, _ = self.sig("webconfig", body)
        self.assertEqual(sev, bot._SEV_MED)
        self.assertIsNone(self.sig("webconfig", "<html>hi</html>"))

    def test_htaccess(self):
        sev, _ = self.sig("htaccess",
                          "RewriteEngine On\nRewriteRule ^a$ b\n")
        self.assertEqual(sev, bot._SEV_LOW)
        self.assertIsNone(self.sig("htaccess", "just some text"))

    def test_metadata_composer_json(self):
        sev, ev = self.sig(
            "metadata",
            '{"name": "acme/app", "require": {"php": ">=8.1"}}')
        self.assertEqual(sev, bot._SEV_INFO)
        self.assertIn("composer.json", ev)

    def test_metadata_composer_lock(self):
        sev, ev = self.sig("metadata",
                           '{"packages": [], "packages-dev": []}')
        self.assertEqual(sev, bot._SEV_INFO)
        self.assertIn("composer.lock", ev)

    def test_metadata_package_json(self):
        sev, ev = self.sig(
            "metadata",
            '{"name": "app", "scripts": {"start": "node ."}}')
        self.assertEqual(sev, bot._SEV_INFO)
        self.assertIn("package.json", ev)

    def test_metadata_negative(self):
        self.assertIsNone(self.sig("metadata", '{"foo": 1}'))
        self.assertIsNone(self.sig("metadata", "not json at all"))

    def test_actuator_env(self):
        sev, _ = self.sig(
            "actuator", '{"propertySources": [{"name": "sys"}]}')
        self.assertEqual(sev, bot._SEV_HIGH)

    def test_actuator_configprops(self):
        sev, _ = self.sig(
            "actuator", '{"contexts": {"app": {"beans": {}}}}')
        self.assertEqual(sev, bot._SEV_MED)
        self.assertIsNone(self.sig("actuator", "{}"))

    def test_elmah(self):
        sev, _ = self.sig("elmah",
                          "<title>Error Log for /app</title>")
        self.assertEqual(sev, bot._SEV_MED)
        self.assertIsNone(self.sig("elmah", "<title>Welcome</title>"))

    def test_trace_axd(self):
        sev, _ = self.sig("trace_axd",
                          "<h1>Application Trace</h1>")
        self.assertEqual(sev, bot._SEV_MED)

    def test_adminer_phpmyadmin(self):
        self.assertEqual(
            self.sig("adminer", "<title>Login - Adminer</title>")[0],
            bot._SEV_MED)
        self.assertEqual(
            self.sig("phpmyadmin",
                     "<title>phpMyAdmin</title>")[0], bot._SEV_MED)

    def test_pprof(self):
        sev, _ = self.sig(
            "pprof",
            '<a href="/debug/pprof/goroutine">goroutine</a>')
        self.assertEqual(sev, bot._SEV_MED)
        self.assertIsNone(self.sig("pprof", "goroutine alone"))

    def test_api_docs(self):
        sev, _ = self.sig(
            "api_docs",
            '{"openapi": "3.0.0", "paths": {"/users": {}}}')
        self.assertEqual(sev, bot._SEV_LOW)
        self.assertIsNone(
            self.sig("api_docs", '{"openapi": "3.0.0"}'))

    def test_config_file_json(self):
        sev, _ = self.sig(
            "config_file",
            '{"database": {"host": "db.internal"}, "debug": true}')
        self.assertEqual(sev, bot._SEV_LOW)

    def test_config_file_json_error_page_negative(self):
        self.assertIsNone(self.sig(
            "config_file", '{"error": "not found", "code": 404}'))

    def test_config_file_yaml(self):
        body = ("server:\n  port: 8080\ndatabase:\n  host: x\n"
                "app:\n  name: y\n")
        sev, _ = self.sig("config_file", body)
        self.assertEqual(sev, bot._SEV_LOW)

    def test_config_file_secret_wins(self):
        stripe = "sk_live_" + "4eC39HqLyjWDarjt" + "T1zdp7dc"
        body = ("payment:\n  stripe_key: " + stripe +
                "\n  mode: live\n")
        sev, ev = self.sig("config_file", body)
        self.assertEqual(sev, bot._SEV_HIGH)
        self.assertNotIn(stripe, ev)

    def test_dockerfile(self):
        sev, _ = self.sig("dockerfile",
                          "FROM python:3.12\nWORKDIR /app\n")
        self.assertEqual(sev, bot._SEV_LOW)
        self.assertIsNone(self.sig("dockerfile", "plain readme"))

    def test_tar(self):
        raw = b"\0" * 257 + b"ustar\0" + b"\0" * 100
        sev, _ = self.sig("tar", raw)
        self.assertEqual(sev, bot._SEV_HIGH)
        self.assertIsNone(self.sig("tar", b"\0" * 400))

    def test_env_variants_reuse_env_signature(self):
        body = "APP_NAME=x\nDB_HOST=db\nDB_PORT=5432\n"
        sev, _ = self.sig("env", body)
        self.assertEqual(sev, bot._SEV_HIGH)


# ---------------- composition fixtures ----------------
CLEAN_HEADERS = {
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

CLEAN_PROBE = {
    "host": "x", "default": {"ok": True, "version": "TLSv1.3",
                             "cipher": "TLS_AES_256_GCM_SHA384",
                             "cipher_bits": 256},
    "protocols": {"TLS 1.0": {"status": "rejected"},
                  "TLS 1.1": {"status": "rejected"},
                  "TLS 1.2": {"status": "enabled"},
                  "TLS 1.3": {"status": "enabled"}},
    "cert": {"expired": False, "not_yet_valid": False,
             "name_mismatch": False, "self_signed": False,
             "key_type": "EC", "key_bits": 256},
    "verify": {"ok": True},
    "hsts": {"ok": True, "present": True,
             "value": "max-age=31536000"},
}

CLEAN_AUDIT = {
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


def _finding(cat, sev):
    return {"category": cat, "host": "h", "severity": sev,
            "title": "t", "source": "s", "evidence": "",
            "fix": ""}


def clean_deps(**over):
    deps = {
        "crtsh_entries": lambda domain: [],
        "secrets_fetch": lambda url: {
            "final_url": url, "status": 200,
            "body": "<html>clean</html>"},
        "exposed_fetch": lambda url: {
            "final_url": url, "status": 404, "body": b"nope"},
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
            "headers": dict(CLEAN_HEADERS)},
        "gh_sg_fetch": lambda q: [],
        "gh_grep_fetch": lambda q: [],
        "archive_cdx_fetch": lambda domain: [],
        "archive_avail_fetch": lambda original: None,
        "archive_cap_fetch": lambda ts, original: "",
        "tls_probe": lambda host: dict(CLEAN_PROBE),
        "tech_fetch": lambda url: {
            "final_url": url, "status": 200, "headers": {},
            "cookies": "", "body": ""},
        "email_data": lambda domain: dict(CLEAN_AUDIT),
        # v12.15 sections: fully faked like everything else
        "doh_query": lambda name, rtype: [],
        "doh_txt": lambda name: [],
        "ip_light": lambda ip: {
            "ip": ip, "ok": True, "owner": "Fixture",
            "asn": "AS64500", "kind": "استضافة",
            "hits": [], "checked": [], "agree": None,
            "error": None},
        "takeover_fetch": lambda host: None,
        "cert_light": lambda host: {"days_left": 90},
    }
    deps.update(over)
    return deps


class ScoringTest(unittest.TestCase):
    def test_clean_is_100(self):
        score, _ = bot.exposure_score([])
        self.assertEqual(score, 100)

    def test_single_deductions(self):
        self.assertEqual(
            bot.exposure_score([_finding("secrets",
                                         bot._SEV_HIGH)])[0], 90)
        self.assertEqual(
            bot.exposure_score([_finding("headers",
                                         bot._SEV_MED)])[0], 95)
        self.assertEqual(
            bot.exposure_score([_finding("email",
                                         bot._SEV_LOW)])[0], 98)
        self.assertEqual(
            bot.exposure_score([_finding("exposed",
                                         bot._SEV_INFO)])[0],
            100)

    def test_category_cap(self):
        five_high = [_finding("secrets", bot._SEV_HIGH)
                     for _ in range(5)]
        score, per_cat = bot.exposure_score(five_high)
        self.assertEqual(per_cat["secrets"], 50)   # raw
        self.assertEqual(score, 60)                # capped at 40

    def test_mixed_hand_computed(self):
        findings = [_finding("secrets", bot._SEV_HIGH),
                    _finding("exposed", bot._SEV_HIGH),
                    _finding("headers", bot._SEV_MED)]
        self.assertEqual(bot.exposure_score(findings)[0], 75)

    def test_floor_zero(self):
        findings = []
        for cat, cap_n in (("secrets", 4), ("exposed", 4),
                           ("headers", 3), ("ghleaks", 2),
                           ("archive", 2), ("tls", 2),
                           ("email", 2)):
            findings += [_finding(cat, bot._SEV_HIGH)
                         for _ in range(cap_n)]
        self.assertEqual(bot.exposure_score(findings)[0], 0)


class HostSelectionTest(unittest.TestCase):
    ENTRIES = [
        {"name_value": "api.example.com\nwww.example.com",
         "common_name": "api.example.com"},
        {"name_value": "*.example.com",
         "common_name": "*.example.com"},
        {"name_value": "zzz.example.com",
         "common_name": "zzz.example.com"},
        {"name_value": "api.example.com",
         "common_name": "api.example.com"},
        {"name_value": "other.org", "common_name": "other.org"},
        {"name_value": "example.com",
         "common_name": "example.com"},
        {"name_value": "deep.sub.example.com",
         "common_name": "deep.sub.example.com"},
        {"name_value": "bad name.example.com",
         "common_name": "bad name.example.com"},
    ]

    def test_priority_then_count_then_alpha(self):
        hosts, wildcard = bot.exposure_select_hosts(
            "example.com", self.ENTRIES)
        self.assertEqual(
            hosts,
            ["example.com", "www.example.com", "api.example.com",
             "deep.sub.example.com", "zzz.example.com"])
        self.assertTrue(wildcard)

    def test_cap_eight_subs(self):
        entries = [{"name_value": f"s{i}.example.com",
                    "common_name": f"s{i}.example.com"}
                   for i in range(12)]
        hosts, wildcard = bot.exposure_select_hosts(
            "example.com", entries)
        self.assertEqual(len(hosts), 9)
        self.assertFalse(wildcard)

    def test_no_entries_main_only(self):
        hosts, wildcard = bot.exposure_select_hosts(
            "example.com", [])
        self.assertEqual(hosts, ["example.com"])
        self.assertFalse(wildcard)


class TlsEmailDerivationTest(unittest.TestCase):
    def test_tls_unmeasurable_is_none(self):
        probe = {"default": {"ok": False}}
        self.assertIsNone(bot.tls_exposure_findings(probe))

    def test_tls_expired_high(self):
        probe = dict(CLEAN_PROBE)
        probe["cert"] = dict(CLEAN_PROBE["cert"], expired=True)
        found = bot.tls_exposure_findings(probe)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], bot._SEV_HIGH)

    def test_tls_clean_empty(self):
        self.assertEqual(
            bot.tls_exposure_findings(dict(CLEAN_PROBE)), [])

    def test_tls_10_enabled_med(self):
        probe = dict(CLEAN_PROBE)
        probe["protocols"] = dict(
            CLEAN_PROBE["protocols"],
            **{"TLS 1.0": {"status": "enabled"}})
        found = bot.tls_exposure_findings(probe)
        self.assertEqual([f["severity"] for f in found],
                         [bot._SEV_MED])

    def test_email_total_failure_none(self):
        audit = dict(CLEAN_AUDIT, mx_failed=True, txt_failed=True)
        self.assertIsNone(bot.email_exposure_findings(audit))

    def test_email_no_mx_clean(self):
        audit = dict(CLEAN_AUDIT, mx=[])
        self.assertEqual(bot.email_exposure_findings(audit),
                         ([], []))

    def test_email_dangerous_and_absent(self):
        audit = dict(
            CLEAN_AUDIT,
            spf={"state": "present", "verdict": "dangerous"},
            dmarc={"state": "absent"})
        found, _ = bot.email_exposure_findings(audit)
        sevs = sorted(f["severity"] for f in found)
        self.assertEqual(sevs, [bot._SEV_HIGH, bot._SEV_MED])

    def test_email_unknown_spf_note(self):
        audit = dict(CLEAN_AUDIT, spf={"state": "unknown"})
        found, notes = bot.email_exposure_findings(audit)
        self.assertEqual(found, [])
        self.assertTrue(any("SPF" in n for n in notes))


def dirty_deps():
    def secrets_fetch(url):
        if "api.dirty.example" in url:
            return {"final_url": url, "status": 200,
                    "body": "<html>ok</html>"}
        if url.endswith("/app.js"):
            return {"final_url": url, "status": 200,
                    "body": "var t = '" + FAKE_DO + "';"}
        return {"final_url": url, "status": 200,
                "body": '<script src="/app.js"></script>'}

    def exposed_fetch(url):
        if "/haris-baseline-" in url:
            return {"final_url": url, "status": 404,
                    "body": b"nf"}
        if url == "https://dirty.example/.env":
            return {"final_url": url, "status": 200,
                    "body": b"APP_NAME=x\nDB_HOST=db\n"
                            b"DB_PORT=5432\n"}
        return {"final_url": url, "status": 404, "body": b"nf"}

    def headers_fetch(url, origin=None):
        if "api.dirty.example" in url:
            return {"status": 200, "final_url": url,
                    "headers": dict(CLEAN_HEADERS)}
        return {"status": 200, "final_url": url, "headers": {}}

    entries = [{"name_value": "api.dirty.example",
                "common_name": "api.dirty.example"}]
    return clean_deps(
        crtsh_entries=lambda domain: entries,
        secrets_fetch=secrets_fetch,
        exposed_fetch=exposed_fetch,
        headers_fetch=headers_fetch)


class ReportCompositionTest(unittest.TestCase):
    def test_two_host_attribution_and_score(self):
        data = bot.exposure_build("dirty.example",
                                  deps=dirty_deps())
        self.assertEqual(data["hosts"],
                         ["dirty.example", "api.dirty.example"])
        self.assertEqual(data["clean_hosts"],
                         ["api.dirty.example"])
        self.assertFalse(data["partial"])
        # hand-computed: secrets 1xHIGH (-10) + exposed 1xHIGH
        # (-10) + headers 4xMED + 3xLOW (-26) = -46 -> 54
        self.assertEqual(data["score"], 54)
        dirty = [f for f in data["findings"]
                 if f["host"] == "dirty.example"]
        clean = [f for f in data["findings"]
                 if f["host"] == "api.dirty.example"]
        self.assertEqual(clean, [])
        cats = {(f["category"], f["severity"]) for f in dirty}
        self.assertIn(("secrets", bot._SEV_HIGH), cats)
        self.assertIn(("exposed", bot._SEV_HIGH), cats)

    def test_report_text_masked_and_scored(self):
        text = bot.exposure_report("dirty.example",
                                   deps=dirty_deps())
        self.assertIn("درجة الانكشاف: 54/100", text)
        self.assertIn("dop_…cdef", text)
        self.assertNotIn(FAKE_DO, text)
        self.assertIn("api.dirty.example", text)
        self.assertIn("مضيفات نظيفة", text)

    def test_findings_ordered_high_first(self):
        data = bot.exposure_build("dirty.example",
                                  deps=dirty_deps())
        ranks = [bot._SEV_RANK[f["severity"]]
                 for f in data["findings"]]
        self.assertEqual(ranks, sorted(ranks))
        self.assertEqual(data["findings"][0]["severity"],
                         bot._SEV_HIGH)

    def test_failed_components_named_and_partial(self):
        def boom(*a, **k):
            raise OSError("down")

        deps = clean_deps(gh_sg_fetch=boom, gh_grep_fetch=boom,
                          archive_cdx_fetch=boom)
        data = bot.exposure_build("example.com", deps=deps)
        failed = {(c["category"]) for c in
                  data["failed_components"]}
        # v12.41: the undead section rides the same CDX
        # fetch, so it honestly fails alongside archive
        self.assertEqual(failed, {"ghleaks", "archive",
                                  "undead"})
        self.assertTrue(data["partial"])
        self.assertEqual(data["score"], 100)
        text = bot.exposure_report("example.com", deps=deps)
        self.assertIn("من المكوّنات المكتملة فقط", text)
        self.assertIn("تسرّبات GitHub", text)
        self.assertIn("تسرّب الأرشيف", text)

    def test_discovery_failure_named(self):
        deps = clean_deps(crtsh_entries=lambda domain: None)
        data = bot.exposure_build("example.com", deps=deps)
        self.assertEqual(data["hosts"], ["example.com"])
        self.assertTrue(data["discovery_failed"])
        self.assertTrue(data["partial"])

    def test_budget_skips_components_by_name(self):
        ticks = {"t": 0}

        def clock():
            ticks["t"] += 60
            return ticks["t"]

        deps = clean_deps(clock=clock, budget=100)
        data = bot.exposure_build("example.com", deps=deps)
        errors = [c["error"] for c in data["failed_components"]]
        self.assertTrue(
            any("تجاوز حدّ وقت التقرير" in (e or "")
                for e in errors))
        self.assertTrue(data["partial"])

    def test_all_clean_report(self):
        data = bot.exposure_build("example.com",
                                  deps=clean_deps())
        self.assertEqual(data["score"], 100)
        self.assertEqual(data["clean_hosts"], ["example.com"])
        text = bot.exposure_report("example.com",
                                   deps=clean_deps())
        self.assertIn("درجة الانكشاف: 100/100", text)
        self.assertIn("لا نتائج انكشاف", text)


class ExposureWiringTest(unittest.TestCase):
    def test_menu_button_present(self):
        callbacks = [btn["callback_data"]
                     for row in bot.MAIN_KB["inline_keyboard"]
                     for btn in row]
        self.assertIn("exposure_report", callbacks)

    def test_version_bumped(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")

    def test_catalog_item_27(self):
        self.assertIn("(27) تقرير الانكشاف الشامل",
                      bot.CATALOG_NOTE)

    def test_command_sets_state(self):
        sent = []
        with mock.patch.object(
                bot, "send",
                lambda chat_id, text, markup=None:
                    sent.append(text)):
            bot.handle_message({"chat": {"id": 99214},
                                "from": {"id": 99214},
                                "text": "/exposure"})
        self.assertEqual(bot.STATE[99214]["step"],
                         "exposure_await_domain")
        self.assertTrue(any("الانكشاف الشامل" in t
                            for t in sent))
        bot.STATE.pop(99214, None)


if __name__ == "__main__":
    unittest.main()
