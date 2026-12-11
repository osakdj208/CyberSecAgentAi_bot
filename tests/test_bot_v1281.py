"""Tests for bot v12.81 — «🧬 الحمض
النووي للبنية» (/dna) + «🕸️ خريطة
علاقات الأصول» (/relmap), stage E1 of
the expert list: two views over the
bot's EXISTING public legs.

Pinned here: the two published provider
tables (suffix + the Route 53 contains
rule, the MX preference strip, the
«مزود آخر» raw fallback), the DNA
fixture card end to end (Cloudflare NS
+ Google Workspace MX + ipinfo hosting
+ TLS issuer/SAN + CT count), a failed
leg declared on its own line while the
card still renders, the hand-computed
relmap clusters (5 names -> {3,2} + 0
singletons), the singleton/failure/
empty census fixture, SAN kinship
exactness, the 30-name resolve cap with
extras counted, the census-failure
card, handler flows for both commands,
and zero storage on both card paths.
"""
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

USER = 801101
CHAT = 808901


# ------------------------- stub legs

def doh_stub(table):
    """table: {(name, rtype): value}; a
    missing key answers [] (no record);
    an explicit None is a failed lookup."""
    def query(name, rtype):
        return table.get((name, rtype), [])
    return query


def crtsh_stub(names):
    """One crt.sh payload carrying exactly
    the given names (None -> the query
    failed)."""
    if names is None:
        return lambda domain: None
    payload = [{
        "name_value": "\n".join(names),
        "common_name": names[0] if names
        else "",
        "not_before": "2026-01-01T00:00:00",
    }]
    return lambda domain: payload


def tls_stub(sans=("example.com",),
             issuer_org="Let's Encrypt",
             days_left=45, ok=True):
    def probe(_host, _port=443):
        if not ok:
            return {"host": _host,
                    "default": {"ok": False,
                                "error": "OSError"},
                    "cert": None,
                    "protocols": {},
                    "verify": {"ok": None},
                    "hsts": {"ok": False,
                             "present": None,
                             "value": None}}
        return {"host": _host,
                "default": {"ok": True,
                            "version": "TLSv1.3",
                            "cipher": "ECDHE",
                            "cipher_bits": 128},
                "cert": {"issuer_org": issuer_org,
                         "issuer_cn": "R12",
                         "issuer": "O=LE",
                         "sans": list(sans),
                         "days_left": days_left,
                         "expired": False},
                "protocols": {},
                "verify": {"ok": True},
                "hsts": {"ok": True,
                         "present": True,
                         "value": "max-age=1"}}
    return probe


def tech_stub(body='<link href="/wp-content/x.css">',
              headers=None):
    fetched = {"final_url": "https://example.com/",
               "status": 200,
               "headers": headers if headers
               is not None else
               {"server": "nginx/1.24.0"},
               "cookies": "",
               "cookie_names": [],
               "body": body,
               "truncated": False}
    return lambda url: fetched


def ipinfo_stub(ip):
    return {"ip": ip,
            "org": "AS64500 Example Hosting Ltd",
            "city": "Frankfurt",
            "country": "DE"}


DNA_DOH = doh_stub({
    ("example.com", "NS"): [
        "bob.ns.cloudflare.com.",
        "ada.ns.cloudflare.com."],
    ("example.com", "MX"): [
        "20 alt1.aspmx.l.google.com.",
        "10 aspmx.l.google.com."],
    ("example.com", "A"): ["203.0.113.10"],
})

DNA_KW = dict(
    doh=DNA_DOH,
    tls_fn=tls_stub(sans=("example.com",
                          "www.example.com",
                          "api.example.com")),
    tech_fetch=tech_stub(),
    crtsh_entries=crtsh_stub([
        "example.com", "www.example.com",
        "api.example.com",
        "mail.example.com"]),
    ipinfo_fn=ipinfo_stub)


# ------------------------- provider tables

class ProviderTableTest(unittest.TestCase):

    def test_ns_suffix_matches(self):
        t = bot._DNA_NS_PROVIDERS
        self.assertEqual(
            bot._dna_provider_of(
                "ada.ns.cloudflare.com", t),
            "Cloudflare")
        self.assertEqual(
            bot._dna_provider_of(
                "ns-cloud-a1.googledomains.com", t),
            "Google (Cloud DNS / Domains)")
        self.assertEqual(
            bot._dna_provider_of(
                "ns1-07.azure-dns.com", t),
            "Microsoft Azure DNS")
        self.assertEqual(
            bot._dna_provider_of(
                "ns2-35.azure-dns.net", t),
            "Microsoft Azure DNS")

    def test_ns_route53_contains_rule(self):
        t = bot._DNA_NS_PROVIDERS
        self.assertEqual(
            bot._dna_provider_of(
                "ns-123.awsdns-45.com", t),
            "Amazon Route 53")
        self.assertEqual(
            bot._dna_provider_of(
                "ns-9.awsdns-01.co.uk", t),
            "Amazon Route 53")

    def test_mx_suffix_matches(self):
        t = bot._DNA_MX_PROVIDERS
        self.assertEqual(
            bot._dna_provider_of(
                "aspmx.l.google.com", t),
            "Google Workspace")
        self.assertEqual(
            bot._dna_provider_of(
                "example-com.mail.protection."
                "outlook.com", t),
            "Microsoft 365")
        self.assertEqual(
            bot._dna_provider_of(
                "mx1.pphosted.com", t),
            "Proofpoint")
        self.assertEqual(
            bot._dna_provider_of(
                "us-smtp-inbound-1.mimecast.com",
                t),
            "Mimecast")

    def test_unknown_is_none_never_guessed(self):
        self.assertIsNone(
            bot._dna_provider_of(
                "ns1.mystery-dns.net",
                bot._DNA_NS_PROVIDERS))
        self.assertIsNone(
            bot._dna_provider_of(
                "mail.somehost.org",
                bot._DNA_MX_PROVIDERS))

    def test_summary_agreement_and_mix(self):
        t = bot._DNA_NS_PROVIDERS
        self.assertEqual(
            bot._dna_provider_summary(
                ["ada.ns.cloudflare.com",
                 "bob.ns.cloudflare.com"], t),
            "Cloudflare")
        mixed = bot._dna_provider_summary(
            ["ada.ns.cloudflare.com",
             "ns-1.awsdns-02.com"], t)
        self.assertIn("Cloudflare", mixed)
        self.assertIn("Amazon Route 53", mixed)
        self.assertIn(" + ", mixed)
        self.assertIsNone(
            bot._dna_provider_summary(
                ["ns1.mystery-dns.net"], t))

    def test_mx_preference_stripped(self):
        self.assertEqual(
            bot._dna_host_of(
                "10 aspmx.l.google.com."),
            "aspmx.l.google.com")
        self.assertEqual(
            bot._dna_host_of(
                "ada.ns.cloudflare.com."),
            "ada.ns.cloudflare.com")


# ------------------------- /dna

class DnaCardTest(unittest.TestCase):

    def test_full_fixture_card(self):
        res = bot.dna_collect("example.com",
                              **DNA_KW)
        self.assertEqual(res["domain"],
                         "example.com")
        sec = res["sections"]
        self.assertEqual(
            sec["ns"]["provider"], "Cloudflare")
        self.assertEqual(
            sec["mx"]["provider"],
            "Google Workspace")
        self.assertEqual(
            sec["mx"]["hosts"],
            ["alt1.aspmx.l.google.com",
             "aspmx.l.google.com"])
        self.assertEqual(sec["hosting"]["ip"],
                         "203.0.113.10")
        self.assertEqual(sec["tls"]["sans"], 3)
        self.assertEqual(sec["ct"]["count"], 4)
        card = bot.dna_card_lookup(
            "example.com", **DNA_KW)
        self.assertIn("🧬 الحمض النووي "
                      "للبنية — example.com", card)
        self.assertIn("Cloudflare", card)
        self.assertIn("Google Workspace", card)
        self.assertIn("AS64500 Example "
                      "Hosting Ltd", card)
        self.assertIn("Let's Encrypt", card)
        self.assertIn("3 اسماً في SAN", card)
        self.assertIn("تنتهي بعد 45 يوماً",
                      card)
        self.assertIn("4 اسماً معروفاً", card)
        self.assertIn("WordPress", card)

    def test_unknown_ns_raw_fallback(self):
        kw = dict(DNA_KW)
        kw["doh"] = doh_stub({
            ("example.com", "NS"): [
                "ns1.mystery-dns.net."],
            ("example.com", "MX"): [],
            ("example.com", "A"): [
                "203.0.113.10"]})
        card = bot.dna_card_lookup(
            "example.com", **kw)
        self.assertIn("مزود آخر", card)
        self.assertIn("ns1.mystery-dns.net",
                      card)
        self.assertIn("لا سجلات MX معلنة",
                      card)

    def test_failed_leg_declared_card_renders(self):
        kw = dict(DNA_KW)
        kw["tls_fn"] = tls_stub(ok=False)
        kw["crtsh_entries"] = crtsh_stub(None)
        card = bot.dna_card_lookup(
            "example.com", **kw)
        # TLS + CT sections declare their
        # own failure; the rest still render.
        self.assertIn("🔐 شهادة TLS: ⚠️ "
                      "تعذّر", card)
        self.assertIn("📜 سجلّات الشفافية "
                      "(CT): ⚠️ تعذّر", card)
        self.assertIn("Cloudflare", card)
        self.assertIn("Google Workspace",
                      card)

    def test_failed_doh_sections_declared(self):
        kw = dict(DNA_KW)
        kw["doh"] = doh_stub({
            ("example.com", "NS"): None,
            ("example.com", "MX"): None,
            ("example.com", "A"): None})
        card = bot.dna_card_lookup(
            "example.com", **kw)
        self.assertIn("🌐 خوادم الأسماء "
                      "(NS): ⚠️ تعذّر", card)
        self.assertIn("✉️ خوادم البريد "
                      "(MX): ⚠️ تعذّر", card)
        self.assertIn("🖥️ الاستضافة: ⚠️",
                      card)

    def test_ipinfo_failure_keeps_ip(self):
        kw = dict(DNA_KW)
        kw["ipinfo_fn"] = lambda ip: None
        card = bot.dna_card_lookup(
            "example.com", **kw)
        self.assertIn("203.0.113.10", card)
        self.assertIn("تعذّر جلب منظمة/ASN",
                      card)

    def test_refused_target(self):
        card = bot.dna_card_lookup(
            "203.0.113.10", **DNA_KW)
        self.assertTrue(card.startswith("❌"))


# ------------------------- /relmap

RELMAP_NAMES = ["example.com",
                "a.example.com",
                "b.example.com",
                "c.example.com",
                "d.example.com"]

RELMAP_DOH = doh_stub({
    ("example.com", "A"): ["203.0.113.1"],
    ("a.example.com", "A"): ["203.0.113.1"],
    ("b.example.com", "A"): ["203.0.113.1"],
    ("c.example.com", "A"): ["203.0.113.2"],
    ("d.example.com", "A"): ["203.0.113.2"],
    ("example.com", "NS"): [
        "ada.ns.cloudflare.com.",
        "bob.ns.cloudflare.com."],
})

RELMAP_KW = dict(
    doh=RELMAP_DOH,
    tls_fn=tls_stub(sans=("example.com",
                          "a.example.com",
                          "*.example.com")),
    crtsh_entries=crtsh_stub(RELMAP_NAMES))


class RelmapCardTest(unittest.TestCase):

    def test_hand_computed_clusters(self):
        res = bot.relmap_collect(
            "example.com", **RELMAP_KW)
        self.assertTrue(res["census_ok"])
        self.assertEqual(res["total"], 5)
        self.assertEqual(
            res["clusters"],
            [("203.0.113.1",
              ["a.example.com",
               "b.example.com",
               "example.com"]),
             ("203.0.113.2",
              ["c.example.com",
               "d.example.com"])])
        self.assertEqual(res["singletons"], [])
        self.assertEqual(res["failed"], 0)
        self.assertEqual(res["empty"], 0)
        self.assertEqual(
            res["kin"],
            ["a.example.com", "example.com"])
        card = bot.relmap_card_lookup(
            "example.com", **RELMAP_KW)
        self.assertIn("203.0.113.1 — 3 "
                      "أسماء تتشارك هذا "
                      "العنوان", card)
        self.assertIn("203.0.113.2 — 2 "
                      "أسماء تتشارك هذا "
                      "العنوان", card)
        self.assertIn("أسماء وحيدة "
                      "العنوان: 0", card)
        self.assertIn("قرابة الشهادة (2 "
                      "أسماء من التعداد", card)
        self.assertIn("ada.ns.cloudflare.com",
                      card)
        self.assertNotIn("نفس المالك", card)

    def test_singletons_failures_empty(self):
        names = ["example.com",
                 "s1.example.com",
                 "f1.example.com",
                 "e1.example.com"]
        kw = dict(
            doh=doh_stub({
                ("example.com", "A"): [
                    "198.51.100.1"],
                ("s1.example.com", "A"): [
                    "198.51.100.2"],
                ("f1.example.com", "A"): None,
                ("e1.example.com", "A"): [],
                ("example.com", "NS"): [
                    "ada.ns.cloudflare.com."]}),
            tls_fn=tls_stub(ok=False),
            crtsh_entries=crtsh_stub(names))
        res = bot.relmap_collect(
            "example.com", **kw)
        self.assertEqual(res["clusters"], [])
        self.assertEqual(
            sorted(res["singletons"]),
            ["example.com", "s1.example.com"])
        self.assertEqual(res["failed"], 1)
        self.assertEqual(res["empty"], 1)
        self.assertIsNone(res["kin"])
        card = bot.relmap_card_lookup(
            "example.com", **kw)
        self.assertIn("لا عناقيد", card)
        self.assertIn("أسماء وحيدة "
                      "العنوان: 2", card)
        self.assertIn("تعذّر حلّ 1 اسماً",
                      card)
        self.assertIn("1 بلا سجل A", card)
        self.assertIn("🔐 قرابة الشهادة: "
                      "⚠️ تعذّر", card)

    def test_resolve_cap_counts_extras(self):
        names = ["example.com"] + [
            f"s{i:02d}.example.com"
            for i in range(35)]
        calls = []

        def counting_doh(name, rtype):
            if rtype == "A":
                calls.append(name)
                return ["192.0.2.1"]
            return ["ada.ns.cloudflare.com."]

        kw = dict(doh=counting_doh,
                  tls_fn=tls_stub(),
                  crtsh_entries=crtsh_stub(names))
        res = bot.relmap_collect(
            "example.com", **kw)
        self.assertEqual(res["total"], 36)
        self.assertEqual(len(calls), 30)
        self.assertEqual(res["extras"], 6)
        card = bot.relmap_card_lookup(
            "example.com", **kw)
        self.assertIn("6 اسماً إضافياً لم "
                      "يُحلّ", card)

    def test_census_failure_card(self):
        kw = dict(doh=RELMAP_DOH,
                  tls_fn=tls_stub(),
                  crtsh_entries=crtsh_stub(None))
        card = bot.relmap_card_lookup(
            "example.com", **kw)
        self.assertIn("لا خريطة بلا تعداد",
                      card)

    def test_kinship_empty(self):
        kw = dict(RELMAP_KW)
        kw["tls_fn"] = tls_stub(
            sans=("other.org",))
        res = bot.relmap_collect(
            "example.com", **kw)
        self.assertEqual(res["kin"], [])
        card = bot.relmap_card_lookup(
            "example.com", **kw)
        self.assertIn("لا اسم من التعداد "
                      "في قائمة SAN", card)


# ------------------------- zero storage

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

    def test_zero_storage_both_cards(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k),
                            log)

        with mock.patch.object(bot, "db",
                               spy_db):
            dna = bot.dna_card_lookup(
                "example.com", **DNA_KW)
            rel = bot.relmap_card_lookup(
                "example.com", **RELMAP_KW)
        self.assertIn("الحمض النووي", dna)
        self.assertIn("خريطة علاقات", rel)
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
                bot, "_doh_query",
                _merged_doh()),
            mock.patch.object(
                bot, "tls_probe",
                tls_stub(sans=(
                    "example.com",
                    "a.example.com",
                    "www.example.com",
                    "api.example.com"))),
            mock.patch.object(
                bot, "_tech_fetch",
                tech_stub()),
            mock.patch.object(
                bot, "_crtsh_entries",
                _merged_crtsh()),
            mock.patch.object(
                bot, "_ipinfo_lookup",
                ipinfo_stub)]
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

    def test_dna_one_shot(self):
        bot.handle_message(
            self.msg("/dna example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "الحمض النووي للبنية" in t
            and "Cloudflare" in t
            for t in self.texts()))

    def test_dna_two_step(self):
        bot.handle_message(self.msg("/dna"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "dna_await_domain")
        bot.handle_message(
            self.msg("example.com"))
        self.assertTrue(any(
            "الحمض النووي للبنية" in t
            for t in self.texts()))

    def test_dna_callback(self):
        self.cb("dna_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "dna_await_domain")
        self.assertTrue(any(
            "الحمض النووي" in t
            for t in self.texts()))

    def test_relmap_one_shot(self):
        bot.handle_message(
            self.msg("/relmap example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "خريطة علاقات الأصول" in t
            and "203.0.113.1" in t
            for t in self.texts()))

    def test_relmap_two_step(self):
        bot.handle_message(
            self.msg("/relmap"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "relmap_await_domain")
        bot.handle_message(
            self.msg("example.com"))
        self.assertTrue(any(
            "خريطة علاقات الأصول" in t
            for t in self.texts()))

    def test_relmap_callback(self):
        self.cb("relmap_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "relmap_await_domain")
        self.assertTrue(any(
            "خريطة علاقات" in t
            for t in self.texts()))


def _merged_doh():
    """One DoH stub serving both the DNA
    and the relmap fixtures."""
    table = {
        ("example.com", "NS"): [
            "bob.ns.cloudflare.com.",
            "ada.ns.cloudflare.com."],
        ("example.com", "MX"): [
            "10 aspmx.l.google.com."],
        ("example.com", "A"): ["203.0.113.1"],
        ("a.example.com", "A"): ["203.0.113.1"],
        ("b.example.com", "A"): ["203.0.113.1"],
        ("c.example.com", "A"): ["203.0.113.2"],
        ("d.example.com", "A"): ["203.0.113.2"],
        ("www.example.com", "A"): [
            "203.0.113.9"],
        ("api.example.com", "A"): [
            "203.0.113.9"],
        ("mail.example.com", "A"): [
            "203.0.113.9"],
    }
    return doh_stub(table)


def _merged_crtsh():
    names = ["example.com", "a.example.com",
             "b.example.com", "c.example.com",
             "d.example.com",
             "www.example.com",
             "api.example.com",
             "mail.example.com"]
    return crtsh_stub(names)


# ------------------------- wiring

class CatalogAndVersionTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.103")

    def test_catalog_items(self):
        self.assertIn("(78) الحمض النووي "
                      "للبنية", bot.CATALOG_NOTE)
        self.assertIn("(79) خريطة علاقات "
                      "الأصول", bot.CATALOG_NOTE)

    def test_keyboard_buttons(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("dna_card", callbacks)
        self.assertIn("relmap_card", callbacks)


if __name__ == "__main__":
    unittest.main()
