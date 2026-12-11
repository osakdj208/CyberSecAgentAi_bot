"""Tests for bot v12.91 — «☁️ رادار
حاويات السحابة» (/cloudbuckets),
mega-list stage G1: the STRONGER SIBLING
of the v12.24 «🪣 الدلاء السحابية»
(/buckets, untouched). /buckets derives
<=40 candidate names from the registrable
label alone and probes S3/GCS/Azure; the
radar derives from the FULL domain forms
plus the org's own CT-published subdomain
names, uses the published 20-word suffix
set, probes a FOURTH provider (Wasabi),
parses KeyCount/IsTruncated listing
detail, applies a refined Azure rule
(absent only on DNS failure — any other
transport failure is «غير حاسم»), and
caps checks at 60 per provider-run with
the remainder counted.

STATUS ONLY throughout: probe URLs are
bucket-level endpoints, object names in
listing bodies are never rendered, and
nothing is stored.

Fixtures carry INDEPENDENTLY
hand-computed expectations: for
example.com with a census of
{api, assets}.example.com the bases are
exactly 7, the generated candidates
exactly 173, the per-provider checked
set the first 60 with remainder 120, and
the flattened Azure set exactly 126
(checked 60, remainder 60); for the bare
name «acme» the candidates are exactly
31 and the Azure set exactly 20.
"""
import os
import re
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
    return {"status": status, "body": body,
            "error": None, "error_kind": None}


def E(kind):
    return {"status": None, "body": "",
            "error": "URLError", "error_kind": kind}


LISTING_2 = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    "<ListBucketResult"
    ' xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
    "<Name>acme</Name><KeyCount>2</KeyCount>"
    "<MaxKeys>1000</MaxKeys>"
    "<IsTruncated>false</IsTruncated>"
    "<Contents><Key>secret-plan.pdf</Key></Contents>"
    "<Contents><Key>db.sql</Key></Contents>"
    "</ListBucketResult>")

LISTING_1_TRUNC = (
    "<ListBucketResult><Name>acmedata</Name>"
    "<IsTruncated>true</IsTruncated>"
    "<Contents><Key>only.bin</Key></Contents>"
    "</ListBucketResult>")

NOSUCH = ("<Error><Code>NoSuchBucket</Code>"
          "<Message>The specified bucket does not "
          "exist</Message></Error>")


def split_url(url):
    """(provider, name) for a probe URL."""
    rest = url[len("https://"):]
    host, _, path = rest.partition("/")
    if host.endswith(".s3.amazonaws.com"):
        return ("s3", host[:-len(".s3.amazonaws.com")])
    if host == "storage.googleapis.com":
        return ("gcs", path)
    if host == "s3.wasabisys.com":
        return ("wasabi", path)
    if host.endswith(".blob.core.windows.net"):
        return ("azure",
                host[:-len(".blob.core.windows.net")])
    raise AssertionError(f"unexpected URL: {url}")


def world_fetch(url):
    """The scripted mini-world for «acme»."""
    provider, name = split_url(url)
    if provider == "s3":
        if name == "acme":
            return R(200, LISTING_2)
        if name == "acme-backup":
            return R(403)
        return R(404, NOSUCH)
    if provider == "gcs":
        if name == "acme":
            return R(403)
        return R(404, NOSUCH)
    if provider == "wasabi":
        if name == "acmedata":
            return R(200, LISTING_1_TRUNC)
        return R(404, NOSUCH)
    if name == "acme":
        return R(400)
    return E("dns")


CT_ENTRIES = [
    {"name_value": "api.example.com",
     "common_name": "api.example.com",
     "not_before": "2024-01-01T00:00:00",
     "entry_timestamp": "2024-01-01T00:00:00"},
    {"name_value": "assets.example.com",
     "common_name": "assets.example.com",
     "not_before": "2024-06-01T00:00:00",
     "entry_timestamp": "2024-06-01T00:00:00"},
    {"name_value": "*.example.com",
     "common_name": "example.com",
     "not_before": "2023-01-01T00:00:00",
     "entry_timestamp": "2023-01-01T00:00:00"},
]


def ct_ok(_domain):
    return CT_ENTRIES


def ct_down(_domain):
    return None


def domain_world():
    """(bases, candidates) for example.com with
    the fixture census — the hand-computed
    derivation."""
    ct_bases, ct_labels, state, total, used = \
        bot.cloudbuckets_ct_bases(
            "example.com", ct_ok)
    bases = bot.cloudbuckets_bases(
        "domain", "example.com", "example", ct_bases)
    candidates = bot.cloudbuckets_candidates(
        bases, "example", ct_labels)
    return bases, candidates


# ------------------------------------------------ target parsing

class ParseTargetTest(unittest.TestCase):

    def test_domain(self):
        self.assertEqual(
            bot.cloudbuckets_parse_target(
                "example.com"),
            ("domain", "example.com", "example"))

    def test_subdomain_domain(self):
        self.assertEqual(
            bot.cloudbuckets_parse_target(
                "api.example.com"),
            ("domain", "api.example.com", "example"))

    def test_url_unwrapped(self):
        self.assertEqual(
            bot.cloudbuckets_parse_target(
                "https://example.com/path"),
            ("domain", "example.com", "example"))

    def test_bare_name(self):
        self.assertEqual(
            bot.cloudbuckets_parse_target("acme"),
            ("name", "acme", "acme"))

    def test_refusals(self):
        for bad in ("", "!!!", "a", "exa mple.com",
                    "1.2.3.4"):
            with self.assertRaises(ValueError):
                bot.cloudbuckets_parse_target(bad)


# ------------------------------------------------ derivation

class DerivationTest(unittest.TestCase):

    def test_ct_bases_exact(self):
        bases, labels, state, total, used = \
            bot.cloudbuckets_ct_bases(
                "example.com", ct_ok)
        self.assertEqual(state, "ok")
        self.assertEqual(total, 2)
        self.assertEqual(used, 2)
        self.assertEqual(
            bases, ["api-example-com", "api",
                    "assets-example-com", "assets"])
        self.assertEqual(labels, ["api", "assets"])

    def test_ct_failure_declared(self):
        bases, labels, state, total, used = \
            bot.cloudbuckets_ct_bases(
                "example.com", ct_down)
        self.assertEqual(
            (bases, labels, state, total, used),
            ([], [], "failed", 0, 0))

    def test_ct_cap(self):
        entries = [
            {"name_value": f"s{i:02d}.example.com",
             "not_before": "2024-01-01T00:00:00",
             "entry_timestamp": "2024-01-01T00:00:00"}
            for i in range(1, 11)]
        _b, _l, state, total, used = \
            bot.cloudbuckets_ct_bases(
                "example.com", lambda _d: entries)
        self.assertEqual((state, total, used),
                         ("ok", 10, 8))

    def test_bases_exact(self):
        bases, _c = domain_world()
        self.assertEqual(
            bases,
            ["example.com", "example-com", "example",
             "api-example-com", "api",
             "assets-example-com", "assets"])

    def test_candidates_exact_counts(self):
        _b, candidates = domain_world()
        self.assertEqual(len(candidates), 173)
        self.assertEqual(len(set(candidates)), 173)
        self.assertEqual(candidates[0], "example.com")
        # the suffix words the v12.24 set lacks
        for name in ("example-test", "example-public",
                     "example-private",
                     "example-bucket",
                     "example.com-backup",
                     "assets-example-com",
                     "examplebackup", "apibackup"):
            self.assertIn(name, candidates)

    def test_provider_cap_and_remainder(self):
        _b, candidates = domain_world()
        checked, remainder = \
            bot.cloudbuckets_provider_names(candidates)
        self.assertEqual(len(checked), 60)
        self.assertEqual(remainder, 113)
        self.assertEqual(checked[0], "example.com")
        self.assertEqual(checked[59], "example-archive")
        self.assertNotIn("example-public", checked)
        self.assertIn("example-test", checked)

    def test_azure_set_exact(self):
        _b, candidates = domain_world()
        checked, remainder = \
            bot.cloudbuckets_azure_names(candidates)
        self.assertEqual(len(checked), 60)
        self.assertEqual(remainder, 60)
        self.assertEqual(checked[0], "examplecom")
        for name in checked:
            self.assertRegex(name, r"^[a-z0-9]{3,24}$")

    def test_azure_length_drop(self):
        checked, remainder = \
            bot.cloudbuckets_azure_names(
                ["a" * 25, "validname"])
        self.assertEqual(checked, ["validname"])
        self.assertEqual(remainder, 0)

    def test_bare_name_candidates(self):
        bases = bot.cloudbuckets_bases(
            "name", "acme", "acme", [])
        candidates = bot.cloudbuckets_candidates(
            bases, "acme", [])
        self.assertEqual(bases, ["acme"])
        self.assertEqual(len(candidates), 31)
        azure, azure_rest = \
            bot.cloudbuckets_azure_names(candidates)
        self.assertEqual(len(azure), 20)
        self.assertEqual(azure_rest, 0)

    def test_sibling_differs_from_v1224(self):
        # /buckets derives from the label alone and
        # its word set has no «test»; the radar's
        # derivation is a different, wider one.
        old = bot.buckets_candidates("example")
        self.assertNotIn("example-test", old)
        _b, candidates = domain_world()
        self.assertIn("example-test", candidates)
        self.assertIn("example.com", candidates)
        self.assertNotIn("example.com", old)


# ------------------------------------------------ interpreters

class InterpretS3Test(unittest.TestCase):

    def test_listable_full_detail(self):
        body = (
            "<ListBucketResult><KeyCount>3</KeyCount>"
            "<IsTruncated>true</IsTruncated>"
            "<Contents><Key>a</Key></Contents>"
            "<Contents><Key>b</Key></Contents>"
            "<Contents><Key>c</Key></Contents>"
            "</ListBucketResult>")
        v = bot.cloudbuckets_interpret_s3(
            "x", R(200, body))
        self.assertEqual(v["status"], "listable")
        self.assertEqual(v["count"], 3)
        self.assertEqual(v["key_count"], 3)
        self.assertTrue(v["truncated"])

    def test_listable_no_keycount(self):
        v = bot.cloudbuckets_interpret_s3(
            "x", R(200, LISTING_1_TRUNC))
        self.assertEqual(v["status"], "listable")
        self.assertEqual(v["count"], 1)
        self.assertIsNone(v["key_count"])
        self.assertTrue(v["truncated"])

    def test_private(self):
        v = bot.cloudbuckets_interpret_s3("x", R(403))
        self.assertEqual(v["status"], "private")

    def test_absent(self):
        v = bot.cloudbuckets_interpret_s3(
            "x", R(404, NOSUCH))
        self.assertEqual(v["status"], "absent")

    def test_bare_404_unknown(self):
        v = bot.cloudbuckets_interpret_s3(
            "x", R(404, "<Error/>"))
        self.assertEqual(v["status"], "unknown")

    def test_301_reprobe(self):
        body = ("<Error><Code>PermanentRedirect"
                "</Code><Endpoint>acme.s3.eu-west-1"
                ".amazonaws.com</Endpoint></Error>")
        seen = []

        def fetch(url):
            seen.append(url)
            return R(403)

        v = bot.cloudbuckets_interpret_s3(
            "acme", R(301, body), fetch)
        self.assertEqual(v["status"], "private")
        self.assertEqual(
            seen, ["https://acme.s3.eu-west-1"
                   ".amazonaws.com/"])
        self.assertIn("المنطقة", v["note"])

    def test_301_without_fetch(self):
        body = ("<Error><Endpoint>acme.s3.eu-west-1"
                ".amazonaws.com</Endpoint></Error>")
        v = bot.cloudbuckets_interpret_s3(
            "acme", R(301, body))
        self.assertEqual(v["status"], "private")
        self.assertIn("منطقة أخرى", v["note"])

    def test_transport_unknown(self):
        v = bot.cloudbuckets_interpret_s3(
            "x", E("dns"))
        self.assertEqual(v["status"], "unknown")


class InterpretGcsTest(unittest.TestCase):

    def test_states(self):
        self.assertEqual(
            bot.cloudbuckets_interpret_gcs(
                "x", R(200, LISTING_1_TRUNC))["status"],
            "listable")
        self.assertEqual(
            bot.cloudbuckets_interpret_gcs(
                "x", R(403))["status"], "private")
        self.assertEqual(
            bot.cloudbuckets_interpret_gcs(
                "x", R(404, NOSUCH))["status"],
            "absent")
        self.assertEqual(
            bot.cloudbuckets_interpret_gcs(
                "x", R(301))["status"], "unknown")
        self.assertEqual(
            bot.cloudbuckets_interpret_gcs(
                "x", E("timeout"))["status"],
            "unknown")


class InterpretWasabiTest(unittest.TestCase):

    def test_states(self):
        self.assertEqual(
            bot.cloudbuckets_interpret_wasabi(
                "x", R(200, LISTING_1_TRUNC))["status"],
            "listable")
        self.assertEqual(
            bot.cloudbuckets_interpret_wasabi(
                "x", R(403))["status"], "private")
        self.assertEqual(
            bot.cloudbuckets_interpret_wasabi(
                "x", R(404, NOSUCH))["status"],
            "absent")

    def test_region_answers_undecided(self):
        for status in (301, 400):
            v = bot.cloudbuckets_interpret_wasabi(
                "x", R(status))
            self.assertEqual(v["status"], "unknown")
            self.assertIn("منطقة Wasabi أخرى",
                          v["note"])

    def test_transport_unknown(self):
        v = bot.cloudbuckets_interpret_wasabi(
            "x", E("dns"))
        self.assertEqual(v["status"], "unknown")


class InterpretAzureTest(unittest.TestCase):
    """The shipped Azure rule: any HTTP answer =
    exists; DNS failure = absent; any other
    transport failure = «غير حاسم»."""

    def test_any_http_is_exists(self):
        for status in (200, 400, 403, 404, 409):
            v = bot.cloudbuckets_interpret_azure(
                "x", R(status))
            self.assertEqual(v["status"], "exists")
            self.assertIn(f"HTTP {status}", v["note"])

    def test_dns_failure_is_absent(self):
        v = bot.cloudbuckets_interpret_azure(
            "x", E("dns"))
        self.assertEqual(v["status"], "absent")

    def test_other_failures_undecided(self):
        for kind in ("timeout", "transport"):
            v = bot.cloudbuckets_interpret_azure(
                "x", E(kind))
            self.assertEqual(v["status"], "unknown")
            self.assertIn("غير DNS", v["note"])


# ------------------------------------------------ collect

class CollectTest(unittest.TestCase):

    def test_acme_world_exact(self):
        res = bot.cloudbuckets_collect(
            "acme", fetch=world_fetch)
        self.assertEqual(res["mode"], "name")
        self.assertEqual(res["generated"], 31)
        self.assertEqual(res["ct_state"], "na")
        per = res["providers"]
        s3 = per["AWS S3"]
        self.assertEqual(s3["checked"], 31)
        self.assertEqual(s3["remainder"], 0)
        self.assertEqual(
            s3["counts"],
            {"listable": 1, "private": 1, "exists": 0,
             "absent": 29, "unknown": 0})
        first = s3["results"][0]
        self.assertEqual(first["name"], "acme")
        self.assertEqual(first["status"], "listable")
        self.assertEqual(first["count"], 2)
        self.assertEqual(first["key_count"], 2)
        self.assertFalse(first["truncated"])
        gcs = per["Google GCS"]
        self.assertEqual(gcs["counts"]["private"], 1)
        self.assertEqual(gcs["counts"]["absent"], 30)
        was = per["Wasabi"]
        self.assertEqual(was["counts"]["listable"], 1)
        self.assertEqual(was["results"][0]["name"],
                         "acmedata")
        self.assertTrue(
            was["results"][0]["truncated"])
        az = per["Azure Blob"]
        self.assertEqual(az["checked"], 20)
        self.assertEqual(az["counts"]["exists"], 1)
        self.assertEqual(az["counts"]["absent"], 19)

    def test_domain_world_counts(self):
        res = bot.cloudbuckets_collect(
            "example.com", fetch=world_fetch,
            ct_fetch=ct_ok)
        self.assertEqual(res["mode"], "domain")
        self.assertEqual(res["generated"], 173)
        self.assertEqual(res["ct_state"], "ok")
        self.assertEqual(res["ct_total"], 2)
        per = res["providers"]
        for provider in ("AWS S3", "Google GCS",
                         "Wasabi"):
            self.assertEqual(
                per[provider]["checked"], 60)
            self.assertEqual(
                per[provider]["remainder"], 113)
        self.assertEqual(
            per["Azure Blob"]["checked"], 60)
        self.assertEqual(
            per["Azure Blob"]["remainder"], 60)

    def test_ct_failure_still_collects(self):
        res = bot.cloudbuckets_collect(
            "example.com", fetch=world_fetch,
            ct_fetch=ct_down)
        self.assertEqual(res["ct_state"], "failed")
        self.assertEqual(len(res["bases"]), 3)

    def test_deadline_marks_unknown(self):
        calls = {"n": 0}

        def clock():
            calls["n"] += 1
            return 0.0 if calls["n"] == 1 else 99999.0

        fetched = []

        def fetch(url):
            fetched.append(url)
            return world_fetch(url)

        res = bot.cloudbuckets_collect(
            "acme", fetch=fetch, clock=clock)
        s3 = res["providers"]["AWS S3"]
        self.assertEqual(s3["checked"], 31)
        self.assertEqual(s3["counts"]["unknown"], 31)
        self.assertEqual(fetched, [])

    def test_probe_urls_are_bucket_level_only(self):
        urls = []

        def fetch(url):
            urls.append(url)
            return world_fetch(url)

        bot.cloudbuckets_collect("acme", fetch=fetch)
        self.assertEqual(len(urls), 31 * 3 + 20)
        shapes = (
            re.compile(
                r"^https://[a-z0-9.\-]+\.s3"
                r"\.amazonaws\.com/$"),
            re.compile(
                r"^https://storage\.googleapis\.com"
                r"/[a-z0-9.\-]+$"),
            re.compile(
                r"^https://s3\.wasabisys\.com"
                r"/[a-z0-9.\-]+$"),
            re.compile(
                r"^https://[a-z0-9]+\.blob\.core"
                r"\.windows\.net/$"))
        for url in urls:
            self.assertTrue(
                any(s.match(url) for s in shapes),
                url)


# ------------------------------------------------ card

class CardTest(unittest.TestCase):

    def test_acme_card(self):
        card = bot.cloudbuckets_card_lookup(
            "acme", fetch=world_fetch)
        self.assertIn("رادار حاويات السحابة", card)
        self.assertIn("وضع الاسم الواحد", card)
        self.assertIn("acme — قائمته علنية", card)
        self.assertIn("مفاتيح الصفحة: 2", card)
        self.assertIn("acmedata — قائمته علنية",
                      card)
        self.assertIn("أطول من صفحة واحدة", card)
        self.assertIn("حساب موجود", card)
        self.assertIn(
            "وجود الحاوية ليس عيباً — القائمة "
            "العلنية هي الإشارة", card)
        # object names are never rendered
        self.assertNotIn("secret-plan.pdf", card)
        self.assertNotIn("db.sql", card)
        self.assertNotIn("only.bin", card)

    def test_domain_card_ct_lines(self):
        card = bot.cloudbuckets_card_lookup(
            "example.com", fetch=world_fetch,
            ct_fetch=ct_ok)
        self.assertIn("تعداد الشهادات: 2", card)
        self.assertIn("تُرك 113 فوق الحدّ", card)

    def test_domain_card_ct_failure(self):
        card = bot.cloudbuckets_card_lookup(
            "example.com", fetch=world_fetch,
            ct_fetch=ct_down)
        self.assertIn("تعذّر جلبه", card)

    def test_invalid_input_card(self):
        card = bot.cloudbuckets_card_lookup(
            "!!!", fetch=world_fetch)
        self.assertTrue(card.startswith("❌"))

    def test_honest_zero(self):
        def absent_fetch(url):
            provider, _n = split_url(url)
            if provider == "azure":
                return E("dns")
            return R(404, NOSUCH)

        card = bot.cloudbuckets_card_lookup(
            "acme", fetch=absent_fetch)
        self.assertIn("لا حاويات مكتشفة", card)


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
            bot.cloudbuckets_card_lookup(
                "example.com", fetch=world_fetch,
                ct_fetch=ct_ok)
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
            bot, "_cb_fetch", world_fetch)
        fetch.start()
        self._fetch = fetch
        ct = mock.patch.object(
            bot, "_crtsh_entries", ct_ok)
        ct.start()
        self._ct = ct

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long
        self._fetch.stop()
        self._ct.stop()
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
        bot.handle_message(self.msg("/cloudbuckets"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "cloudbuckets_await_target")
        self.assertTrue(any(
            "رادار حاويات السحابة" in t
            for t in self.texts()))

    def test_button_opens_step(self):
        self.cb("cloudbuckets_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "cloudbuckets_await_target")

    def test_one_shot_domain(self):
        bot.handle_message(
            self.msg("/cloudbuckets example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "تعداد الشهادات: 2" in t
            for t in self.texts()))

    def test_one_shot_garbage(self):
        bot.handle_message(
            self.msg("/cloudbuckets !!!"))
        self.assertTrue(any(
            t.startswith("❌") for t in self.texts()))

    def test_step_accepts_name(self):
        bot.handle_message(self.msg("/cloudbuckets"))
        bot.handle_message(self.msg("acme"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "وضع الاسم الواحد" in t
            for t in self.texts()))

    def test_step_garbage_card(self):
        bot.handle_message(self.msg("/cloudbuckets"))
        bot.handle_message(self.msg("!!!"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            t.startswith("❌") for t in self.texts()))


# ------------------------------------------------ wiring

class WiringTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")

    def test_catalog_item(self):
        self.assertIn(
            "(90) رادار حاويات السحابة",
            bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("cloudbuckets_card", callbacks)

    def test_prompt_states_four_providers(self):
        self.assertIn("أربع منصات",
                      bot.CLOUDBUCKETS_PROMPT)
        self.assertIn("لا يُفتح أي ملف",
                      bot.CLOUDBUCKETS_PROMPT)


if __name__ == "__main__":
    unittest.main()
