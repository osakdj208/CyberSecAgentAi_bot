"""Tests for bot v12.80 — «⚖️ مقيّم
خطورة التعرّض» (/expose), stage S6: the
stronger sibling of the scattered
single-signature cards.

The grader adds NO probing of its own:
it grades only what the bot's EXISTING
public legs observe — tls_probe,
headers_collect (through a recording
wrapper around its own fetcher),
_tech_fetch/tech_detect/waf_detect, and
the archive-index machinery (arch_merge
+ _arch_census_stats ghosts). Pinned
here: the published grading table (each
family firing exactly once at its
published grade), the hand-computed
combined bundle in exact order, failed
legs declared by name and contributing
nothing, the all-legs-failed failure
card (distinct from the zero-signature
card), version-required rows NOT firing
on versionless fingerprints, per-row
«ما تعنيه»/«التحقق اليدوي» presence, the
/expose vs /exposed vs /exposure
routing separation, and zero storage on
the card path.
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
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 801001
CHAT = 808801

NOT_AFTER = datetime.datetime(
    2027, 1, 15, tzinfo=datetime.timezone.utc)


# ------------------------- stub legs

def tls_stub(expired=False, days_left=90,
             proto10="rejected",
             proto11="rejected",
             cipher="ECDHE-RSA-AES128-GCM-SHA256",
             hsts_present=True,
             hsts_ok=True, default_ok=True):
    def probe(_host, _port=443):
        cert = None
        if default_ok:
            cert = {
                "expired": expired,
                "days_left": days_left,
                "not_after": NOT_AFTER,
                "not_yet_valid": False,
                "self_signed": False,
                "name_mismatch": False,
                "key_type": "RSA",
                "key_bits": 2048,
                "sans": ["example.com"],
                "subject_cn": "example.com"}
        return {
            "host": _host,
            "default": (
                {"ok": True, "version": "TLSv1.3",
                 "cipher": cipher,
                 "cipher_bits": 128}
                if default_ok else
                {"ok": False,
                 "error": "SSLError"}),
            "protocols": {
                "TLS 1.0": {"status": proto10},
                "TLS 1.1": {"status": proto11},
                "TLS 1.2": {"status": "enabled"},
                "TLS 1.3": {"status": "enabled"}},
            "cert": cert,
            "verify": {"ok": True},
            "hsts": {"ok": hsts_ok,
                     "present": hsts_present,
                     "value": None}}
    return probe


def headers_stub(base=None, probes=None):
    """probes: {origin: {lower: [values]}}."""
    def fetch(url, origin=None):
        if origin is None:
            return {"status": 200,
                    "final_url": url,
                    "headers": base or {}}
        return {"status": 200,
                "final_url": url,
                "headers": (probes or {}).get(
                    origin, {})}
    return fetch


def headers_boom(url, origin=None):
    raise RuntimeError("site down")


def tech_stub(body="", headers=None,
              cookies=""):
    def fetch(_url):
        return {"final_url": "https://example.com/",
                "status": 200,
                "headers": headers or {},
                "cookies": cookies,
                "cookie_names": [],
                "body": body,
                "truncated": False}
    return fetch


def tech_boom(_url):
    raise RuntimeError("no route")


def arch_rows(*urls):
    rows = [{"url": u, "ts": "20240102030405",
             "status": "200",
             "mime": "text/html"}
            for u in urls]
    return lambda _domain: (rows, False)


def arch_none(_domain):
    return None


CLEAN = dict(
    tls_fn=tls_stub(),
    headers_fetch=headers_stub(),
    tech_fetch=tech_stub(body="<html>hello</html>"),
    wayback_fetch=arch_rows(
        "https://example.com/index.html"),
    cc_fetch=arch_none)


def families(res):
    return [it["family"] for it in res["items"]]


# ------------------------- archive ghosts

class GhostGradeTests(unittest.TestCase):

    def test_env_is_high(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                wayback_fetch=arch_rows(
                    "https://example.com/.env")))
        self.assertEqual(families(res),
                         ["ghost_env"])
        self.assertEqual(
            res["items"][0]["grade"], "high")

    def test_env_variants_aggregate(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                wayback_fetch=arch_rows(
                    "https://example.com/.env",
                    "https://example.com/.env.local",
                    "https://example.com/app/.env")))
        self.assertEqual(families(res),
                         ["ghost_env"])
        self.assertIn("×3",
                      res["items"][0]["signature"])

    def test_zip_med_and_admin_info(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                wayback_fetch=arch_rows(
                    "https://example.com/backup.zip",
                    "https://example.com/admin/")))
        self.assertEqual(
            families(res),
            ["ghost_zip", "ghost_internal_path"])
        grades = {it["family"]: it["grade"]
                  for it in res["items"]}
        self.assertEqual(grades["ghost_zip"],
                         "med")
        self.assertEqual(
            grades["ghost_internal_path"],
            "info")

    def test_sql_and_git_high(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                wayback_fetch=arch_rows(
                    "https://example.com/db.sql",
                    "https://example.com/.git/HEAD")))
        grades = {it["family"]: it["grade"]
                  for it in res["items"]}
        self.assertEqual(grades["ghost_sql"],
                         "high")
        self.assertEqual(
            grades["ghost_git_head"], "high")

    def test_unknown_kind_falls_back_info(self):
        with mock.patch.object(
                bot, "_arch_ghost_kind",
                lambda _url: "mystery_kind"):
            res = bot.expose_collect(
                "example.com", **dict(
                    CLEAN,
                    wayback_fetch=arch_rows(
                        "https://example.com/x")))
        self.assertEqual(
            families(res), ["ghost_mystery_kind"])
        self.assertEqual(
            res["items"][0]["grade"], "info")

    def test_partial_archive_failure_declared(self):
        res = bot.expose_collect(
            "example.com", **CLEAN)
        arch = [leg for leg in res["legs"]
                if leg["key"] == "archive"][0]
        self.assertTrue(arch["ok"])
        self.assertIn("Common Crawl",
                      arch["note"])

    def test_both_archive_sources_fail(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN, wayback_fetch=arch_none))
        arch = [leg for leg in res["legs"]
                if leg["key"] == "archive"][0]
        self.assertFalse(arch["ok"])


# ------------------------- TLS rows

class TlsGradeTests(unittest.TestCase):

    def test_expired_is_med(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                tls_fn=tls_stub(expired=True,
                                days_left=-3)))
        self.assertEqual(families(res),
                         ["tls_expired"])
        self.assertEqual(
            res["items"][0]["grade"], "med")
        self.assertIn("2027-01-15",
                      res["items"][0]["signature"])

    def test_expiring_within_7_is_low(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN, tls_fn=tls_stub(
                    days_left=5)))
        self.assertEqual(families(res),
                         ["tls_expiring"])
        self.assertEqual(
            res["items"][0]["grade"], "low")

    def test_expiring_in_8_days_no_row(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN, tls_fn=tls_stub(
                    days_left=8)))
        self.assertEqual(families(res), [])

    def test_old_protocols_low(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN, tls_fn=tls_stub(
                    proto10="enabled",
                    proto11="enabled")))
        self.assertEqual(
            families(res),
            ["tls_proto_10", "tls_proto_11"])

    def test_weak_cipher_low(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN, tls_fn=tls_stub(
                    cipher="RC4-SHA")))
        self.assertEqual(families(res),
                         ["tls_weak_cipher"])

    def test_hsts_absent_is_info(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN, tls_fn=tls_stub(
                    hsts_present=False)))
        self.assertEqual(families(res),
                         ["tls_hsts_missing"])
        self.assertEqual(
            res["items"][0]["grade"], "info")

    def test_hsts_unmeasured_no_row(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN, tls_fn=tls_stub(
                    hsts_ok=False,
                    hsts_present=False)))
        self.assertEqual(families(res), [])

    def test_tls_leg_failure_declared(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN, tls_fn=tls_stub(
                    default_ok=False)))
        leg = [leg for leg in res["legs"]
               if leg["key"] == "tls"][0]
        self.assertFalse(leg["ok"])
        self.assertEqual(families(res), [])


# ------------------------- headers rows

class HeadersGradeTests(unittest.TestCase):

    def test_server_version_low(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                headers_fetch=headers_stub(
                    base={"server":
                          ["Apache/2.4.49"]})))
        self.assertEqual(families(res),
                         ["hdr_server_version"])
        self.assertEqual(
            res["items"][0]["grade"], "low")

    def test_server_without_version_no_row(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                headers_fetch=headers_stub(
                    base={"server": ["nginx"]})))
        self.assertEqual(families(res), [])

    def test_powered_version_low(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                headers_fetch=headers_stub(
                    base={"x-powered-by":
                          ["PHP/7.4.33"]})))
        self.assertEqual(families(res),
                         ["hdr_powered_version"])

    def test_cors_reflect_creds_high(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                headers_fetch=headers_stub(
                    probes={
                        "https://sub.example.com": {
                            "access-control-allow-origin":
                                ["https://sub.example.com"],
                            "access-control-allow-credentials":
                                ["true"]}})))
        self.assertEqual(families(res),
                         ["cors_reflect_creds"])
        self.assertEqual(
            res["items"][0]["grade"], "high")

    def test_cors_wildcard_creds_med(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                headers_fetch=headers_stub(
                    probes={
                        "https://evil-origin-test.example": {
                            "access-control-allow-origin":
                                ["*"],
                            "access-control-allow-credentials":
                                ["true"]}})))
        self.assertEqual(families(res),
                         ["cors_wildcard_creds"])
        self.assertEqual(
            res["items"][0]["grade"], "med")

    def test_cors_wildcard_no_creds_no_row(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                headers_fetch=headers_stub(
                    probes={
                        "https://evil-origin-test.example": {
                            "access-control-allow-origin":
                                ["*"]}})))
        self.assertEqual(families(res), [])

    def test_headers_leg_failure_declared(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                headers_fetch=headers_boom))
        leg = [leg for leg in res["legs"]
               if leg["key"] == "headers"][0]
        self.assertFalse(leg["ok"])
        self.assertEqual(families(res), [])


# ------------------------- tech rows

class TechGradeTests(unittest.TestCase):

    def test_php_eol_low(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                tech_fetch=tech_stub(
                    headers={"x-powered-by":
                             "PHP/5.6.40"})))
        self.assertEqual(families(res),
                         ["tech_eol_php"])
        self.assertEqual(
            res["items"][0]["grade"], "low")

    def test_php_supported_no_row(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                tech_fetch=tech_stub(
                    headers={"x-powered-by":
                             "PHP/8.2.12"})))
        self.assertEqual(families(res), [])

    def test_jquery_eol_low(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                tech_fetch=tech_stub(
                    body='<script src="/js/'
                         'jquery-1.12.4.min.js">'
                         '</script>')))
        self.assertEqual(families(res),
                         ["tech_eol_jquery"])

    def test_versionless_wordpress_no_row(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                tech_fetch=tech_stub(
                    body='<link href="/wp-'
                         'content/themes/x/'
                         'style.css">')))
        self.assertEqual(families(res), [])

    def test_dir_listing_med(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                tech_fetch=tech_stub(
                    body="<html><head><title>"
                         "Index of /files/"
                         "</title></head>")))
        self.assertEqual(families(res),
                         ["dir_listing"])
        self.assertEqual(
            res["items"][0]["grade"], "med")

    def test_tech_leg_failure_declared(self):
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN, tech_fetch=tech_boom))
        leg = [leg for leg in res["legs"]
               if leg["key"] == "tech"][0]
        self.assertFalse(leg["ok"])
        self.assertEqual(families(res), [])


# ------------------------- the combined
# hand-computed bundle

COMBINED = dict(
    tls_fn=tls_stub(days_left=5,
                    proto10="enabled",
                    hsts_present=False),
    headers_fetch=headers_stub(
        base={"server": ["Apache/2.4.49 (Unix)"],
              "x-powered-by": ["PHP/7.4.33"]},
        probes={
            "https://evil-origin-test.example": {
                "access-control-allow-origin":
                    ["*"],
                "access-control-allow-credentials":
                    ["true"]},
            "https://sub.example.com": {
                "access-control-allow-origin":
                    ["https://sub.example.com"],
                "access-control-allow-credentials":
                    ["true"]}}),
    tech_fetch=tech_stub(
        body="<html><head><title>Index of "
             "/files/</title></head>"),
    wayback_fetch=arch_rows(
        "https://example.com/.env",
        "https://example.com/backup.zip",
        "https://example.com/admin/",
        "https://example.com/index.html"),
    cc_fetch=arch_none)

EXPECTED_ORDER = [
    "ghost_env", "cors_reflect_creds",
    "ghost_zip", "cors_wildcard_creds",
    "dir_listing",
    "hdr_server_version",
    "hdr_powered_version", "tls_expiring",
    "tls_proto_10",
    "ghost_internal_path",
    "tls_hsts_missing"]


class CombinedTests(unittest.TestCase):

    def test_exact_order_and_grades(self):
        res = bot.expose_collect(
            "example.com", **COMBINED)
        self.assertEqual(families(res),
                         EXPECTED_ORDER)
        grades = [it["grade"]
                  for it in res["items"]]
        self.assertEqual(
            grades,
            ["high", "high", "med", "med",
             "med", "low", "low", "low",
             "low", "info", "info"])

    def test_every_item_has_meaning_verify(self):
        res = bot.expose_collect(
            "example.com", **COMBINED)
        for it in res["items"]:
            self.assertTrue(it["meaning"])
            self.assertTrue(it["verify"])
            self.assertTrue(it["signature"])

    def test_card_summary_and_rows(self):
        card = bot.expose_card_lookup(
            "example.com", **COMBINED)
        self.assertIn("⚖️ مقيّم خطورة "
                      "التعرّض", card)
        self.assertIn("ليس اختراقاً ولا "
                      "إثبات أثر", card)
        self.assertIn("🔴 عالية ×2", card)
        self.assertIn("🟠 متوسطة ×3", card)
        self.assertIn("🟡 منخفضة ×4", card)
        self.assertIn("🔵 معلومة ×2", card)
        self.assertEqual(
            card.count("ما تعنيه:"), 11)
        self.assertEqual(
            card.count("التحقق اليدوي:"), 11)
        self.assertIn("Common Crawl", card)

    def test_zero_signature_card(self):
        card = bot.expose_card_lookup(
            "example.com", **CLEAN)
        self.assertIn("لا توقيعات قابلة "
                      "للتصنيف", card)
        self.assertIn("غياب التوقيع ليس "
                      "شهادة أمان", card)
        self.assertNotIn("تعذّرت كل أرجل",
                         card)

    def test_all_legs_failed_card(self):
        card = bot.expose_card_lookup(
            "example.com",
            tls_fn=tls_stub(default_ok=False),
            headers_fetch=headers_boom,
            tech_fetch=tech_boom,
            wayback_fetch=arch_none,
            cc_fetch=arch_none)
        self.assertIn("تعذّرت كل أرجل "
                      "القياس", card)
        self.assertNotIn("لا توقيعات "
                          "قابلة", card)

    def test_item_cap_overflow_counted(self):
        kinds = [
            "/.env", "/.aws/credentials",
            "/credentials.txt", "/.git/HEAD",
            "/.git/config", "/db.sql",
            "/backup.zip", "/backup.tar.gz",
            "/backup.tar", "/file.bak",
            "/config.php.bak",
            "/.svn/entries", "/.hg/hgrc",
            "/config.yml", "/web.config",
            "/actuator/env", "/phpinfo.php",
            "/server-status",
            "/debug/pprof/", "/elmah.axd",
            "/trace.axd", "/adminer.php",
            "/phpmyadmin/", "/debug.log",
            "/Dockerfile", "/.htaccess",
            "/.DS_Store", "/composer.json",
            "/swagger.json", "/.gitignore",
            "/admin/"]
        urls = ["https://example.com" + p
                for p in kinds]
        res = bot.expose_collect(
            "example.com", **dict(
                CLEAN,
                wayback_fetch=arch_rows(*urls)))
        self.assertEqual(len(res["items"]),
                         31)
        card = bot.expose_card_lookup(
            "example.com", **dict(
                CLEAN,
                wayback_fetch=arch_rows(*urls)))
        self.assertIn("و7 بنداً إضافياً "
                      "لم تُعرض", card)

    def test_bad_target_cards(self):
        card = bot.expose_card_lookup(
            "not a domain!!", **CLEAN)
        self.assertTrue(card.startswith("❌"))
        card = bot.expose_card_lookup(
            "192.0.2.1", **CLEAN)
        self.assertTrue(card.startswith("❌"))


# ------------------------- privacy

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


class PrivacyTests(unittest.TestCase):

    def test_zero_storage_on_card_path(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k),
                            log)

        with mock.patch.object(bot, "db",
                               spy_db):
            card = bot.expose_card_lookup(
                "example.com", **COMBINED)
        self.assertIn("مقيّم خطورة", card)
        self.assertEqual(log, [])


# ------------------------- handler flows

class HandlerFlowTest(unittest.TestCase):

    def setUp(self):
        bot.STATE.clear()
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long

        def fake_send(cid, text, markup=None):
            self.sent.append((cid, text,
                              markup))

        def fake_long(cid, text, markup=None):
            self.sent.append((cid, text,
                              markup))

        bot.send = fake_send
        bot.send_long = fake_long
        self._patches = [
            mock.patch.object(
                bot, "tls_probe",
                tls_stub(days_left=5)),
            mock.patch.object(
                bot, "_headers_fetch",
                headers_stub(
                    base={"server":
                          ["Apache/2.4.49"]})),
            mock.patch.object(
                bot, "_tech_fetch",
                tech_stub(body="<html>x</html>")),
            mock.patch.object(
                bot, "_arch_fetch_wayback",
                arch_rows(
                    "https://example.com/.env")),
            mock.patch.object(
                bot, "_arch_fetch_commoncrawl",
                arch_none)]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        bot.send = self._send
        bot.send_long = self._send_long
        bot.STATE.clear()

    def msg(self, text, uid=USER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid},
                "text": text}

    def cb(self, data, uid=USER):
        with mock.patch.object(
                bot, "tg", lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": uid},
                "message": {"chat":
                            {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_one_shot(self):
        bot.handle_message(
            self.msg("/expose example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "مقيّم خطورة التعرّض" in t
            and "ghost" not in t
            and ".env" in t
            for t in self.texts()))

    def test_two_step(self):
        bot.handle_message(self.msg("/expose"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "expose_await_domain")
        bot.handle_message(
            self.msg("example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "مقيّم خطورة التعرّض" in t
            for t in self.texts()))

    def test_menu_button(self):
        self.cb("expose_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "expose_await_domain")
        self.assertTrue(any(
            "مقيّم خطورة التعرّض" in t
            for t in self.texts()))

    def test_exposed_and_exposure_untouched(self):
        bot.handle_message(
            self.msg("/exposed"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "exposed_await_target")
        bot.STATE.clear()
        bot.handle_message(
            self.msg("/exposure"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "exposure_await_domain")


class CatalogAndVersionTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.103")

    def test_catalog_item(self):
        self.assertIn("(77) مقيّم خطورة "
                      "التعرّض", bot.CATALOG_NOTE)
        self.assertIn("غياب التوقيع ليس "
                      "شهادة أمان",
                      bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("expose_card", callbacks)


if __name__ == "__main__":
    unittest.main()
