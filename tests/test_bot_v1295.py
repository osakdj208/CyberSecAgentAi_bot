"""Tests for bot v12.95 — «📧 التدقيق
العميق لأمن البريد» (/maildeep), mega-list
stage G5a: the deep mail-security audit —
SPF parsed with an RFC 7208 DNS-lookup
count (include chains resolved one level,
loop-guarded), DMARC parsed by tags
(p/sp/pct/rua/alignment), a DKIM census
over the published 17-selector list with
key-size estimates from the decoded p=
length, MTA-STS with its published policy
file fetched and parsed, TLS-RPT and BIMI.

Fixtures carry INDEPENDENTLY hand-computed
expectations: the over-limit SPF chain is
2 own include steps + 5 nested terms + 5
nested terms = exactly 12 lookups (over
the limit of 10, PermError) and its
second-level includes are counted as terms
but never fetched; the clean record counts
exactly 1; the DKIM fixture's 294-byte key
estimates RSA ~2048 by the published table.
A failed lookup is pinned as «تعذّر
التحقق» in every family — never absence.
"""
import base64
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
DOMAIN = "example.com"


# ------------------------------------------------ DoH / fetch stubs

def doh_from(table, calls=None):
    """A _doh_txt-shaped stub: the table maps
    a name to its TXT list, or None for a
    failed lookup; unlisted names answer
    empty (absent)."""
    def _doh(name):
        if calls is not None:
            calls.append(name)
        if name in table:
            return table[name]
        return []
    return _doh


def fetch_from(routes, calls=None):
    """An _am_fetch-shaped stub keyed by URL;
    unlisted URLs answer 404."""
    def _fetch(url):
        if calls is not None:
            calls.append(url)
        return routes.get(url, {
            "status": 404, "body": "",
            "error": None, "error_kind": None})
    return _fetch


def F200(body):
    return {"status": 200, "body": body,
            "error": None, "error_kind": None}


STS_URL = ("https://mta-sts.example.com"
           "/.well-known/mta-sts.txt")
STS_POLICY = ("version: STSv1\n"
              "mode: enforce\n"
              "max_age: 86400\n"
              "mx: mx1.example.com\n"
              "mx: mx2.example.com\n")


def rsa_p(num_bytes):
    return base64.b64encode(
        bytes([0x30]) + bytes(num_bytes - 1)
    ).decode()


DKIM_GOOGLE = ("v=DKIM1; k=rsa; p="
               + rsa_p(294))
DKIM_SEL1 = ("v=DKIM1; k=ed25519; p="
             + base64.b64encode(
                 bytes(32)).decode())
DKIM_S1 = "v=DKIM1; k=rsa; p="

FULL_TABLE = {
    DOMAIN: [
        "v=spf1 ip4:192.0.2.0/24 mx -all",
        "google-site-verification=abc"],
    "_dmarc.example.com": [
        "v=DMARC1; p=reject; sp=none; "
        "pct=100; rua=mailto:dmarc@example.com; "
        "aspf=s; adkim=s"],
    "google._domainkey.example.com": [
        DKIM_GOOGLE],
    "selector1._domainkey.example.com": [
        DKIM_SEL1],
    "_mta-sts.example.com": [
        "v=STSv1; id=20240101000000"],
    "_smtp._tls.example.com": [
        "v=TLSRPTv1; "
        "rua=mailto:tlsrpt@example.com"],
    "default._bimi.example.com": [
        "v=BIMI1; "
        "l=https://example.com/logo.svg; "
        "a=https://example.com/vmc.pem"],
}


def full_kwargs():
    return {"doh_txt": doh_from(FULL_TABLE),
            "fetch": fetch_from(
                {STS_URL: F200(STS_POLICY)})}


# ------------------------------------------------ SPF counting

class SpfCountTest(unittest.TestCase):

    def test_over_limit_chain_exact_12(self):
        calls = []
        table = {
            DOMAIN: [
                "v=spf1 "
                "include:_spf-a.example.net "
                "include:_spf-b.example.net "
                "-all"],
            "_spf-a.example.net": [
                "v=spf1 "
                "include:x1.example.net "
                "include:x2.example.net "
                "mx a exists:chk.example.net "
                "-all"],
            "_spf-b.example.net": [
                "v=spf1 "
                "include:y1.example.net "
                "include:y2.example.net "
                "mx a ptr -all"],
        }
        res = bot.maildeep_spf(
            DOMAIN, doh_from(table, calls))
        self.assertEqual(res["verdict"], "over")
        cnt = res["count"]
        self.assertEqual(cnt["count"], 12)
        self.assertEqual(cnt["own"], 2)
        self.assertEqual(
            cnt["contributions"],
            [("_spf-a.example.net", 5),
             ("_spf-b.example.net", 5)])
        # one level only: the nested records'
        # own includes are counted as terms,
        # never fetched
        self.assertNotIn("x1.example.net", calls)
        self.assertNotIn("y1.example.net", calls)
        self.assertEqual(
            calls.count("_spf-a.example.net"), 1)
        self.assertEqual(
            calls.count("_spf-b.example.net"), 1)

    def test_clean_strict_counts_one(self):
        res = bot.maildeep_spf(
            DOMAIN, doh_from(FULL_TABLE))
        self.assertEqual(res["verdict"],
                         "strict")
        self.assertEqual(
            res["count"]["count"], 1)
        self.assertEqual(
            res["qualifier"], "-all")

    def test_softfail(self):
        table = {DOMAIN: ["v=spf1 a ~all"]}
        res = bot.maildeep_spf(
            DOMAIN, doh_from(table))
        self.assertEqual(res["verdict"], "soft")
        self.assertEqual(
            res["count"]["count"], 1)

    def test_weak_variants(self):
        for record in ("v=spf1 a ?all",
                       "v=spf1 a +all",
                       "v=spf1 a",
                       "v=spf1 mx all"):
            res = bot.maildeep_spf(
                DOMAIN,
                doh_from({DOMAIN: [record]}))
            self.assertEqual(
                res["verdict"], "weak", record)

    def test_multiple_records(self):
        table = {DOMAIN: ["v=spf1 a -all",
                          "v=spf1 mx -all"]}
        res = bot.maildeep_spf(
            DOMAIN, doh_from(table))
        self.assertTrue(res["multiple"])
        self.assertEqual(res["records"], 2)

    def test_absent_and_unknown(self):
        res = bot.maildeep_spf(
            DOMAIN, doh_from({DOMAIN: ["hello"]}))
        self.assertEqual(res["state"], "absent")
        res = bot.maildeep_spf(
            DOMAIN, doh_from({DOMAIN: None}))
        self.assertEqual(res["state"],
                         "unknown")

    def test_self_include_is_a_loop(self):
        table = {DOMAIN: [
            "v=spf1 include:example.com -all"]}
        res = bot.maildeep_spf(
            DOMAIN, doh_from(table))
        cnt = res["count"]
        self.assertEqual(cnt["count"], 1)
        self.assertEqual(cnt["loops"],
                         ["example.com"])
        self.assertEqual(res["verdict"],
                         "strict")

    def test_unresolved_includes(self):
        table = {
            DOMAIN: [
                "v=spf1 "
                "include:gone.example.net "
                "include:down.example.net "
                "-all"],
            "gone.example.net": [],
            "down.example.net": None,
        }
        res = bot.maildeep_spf(
            DOMAIN, doh_from(table))
        cnt = res["count"]
        self.assertEqual(cnt["count"], 2)
        self.assertEqual(
            cnt["unresolved"],
            [("gone.example.net", "none"),
             ("down.example.net", "failed")])
        self.assertEqual(cnt["contributions"],
                         [])

    def test_redirect_counts_and_resolves(self):
        table = {
            DOMAIN: [
                "v=spf1 redirect=_spf."
                "example.org"],
            "_spf.example.org": [
                "v=spf1 mx a -all"],
        }
        res = bot.maildeep_spf(
            DOMAIN, doh_from(table))
        self.assertEqual(
            res["count"]["count"], 3)
        self.assertEqual(
            res["count"]["contributions"],
            [("_spf.example.org", 2)])

    def test_macro_include_not_fetched(self):
        calls = []
        table = {DOMAIN: [
            "v=spf1 include:%{d}.spf.example."
            "net -all"]}
        res = bot.maildeep_spf(
            DOMAIN, doh_from(table, calls))
        cnt = res["count"]
        self.assertEqual(cnt["count"], 1)
        self.assertEqual(
            cnt["unresolved"],
            [("%{d}.spf.example.net", "macro")])
        self.assertEqual(
            calls, [DOMAIN])


# ------------------------------------------------ DMARC

class DmarcTest(unittest.TestCase):

    def test_reject_full_tags(self):
        res = bot.maildeep_dmarc(
            DOMAIN, doh_from(FULL_TABLE))
        self.assertEqual(res["state"],
                         "present")
        self.assertEqual(res["policy"],
                         "reject")
        self.assertEqual(res["sub_policy"],
                         "none")
        self.assertEqual(res["pct"], 100)
        self.assertTrue(res["rua"])
        self.assertEqual(res["aspf"], "s")
        self.assertEqual(res["adkim"], "s")
        self.assertFalse(res["multiple"])

    def test_none_policy(self):
        table = {"_dmarc.example.com": [
            "v=DMARC1; p=none"]}
        res = bot.maildeep_dmarc(
            DOMAIN, doh_from(table))
        self.assertEqual(res["policy"], "none")
        self.assertIsNone(res["pct"])
        self.assertFalse(res["rua"])
        # alignment defaults to relaxed
        self.assertEqual(res["aspf"], "r")
        self.assertEqual(res["adkim"], "r")

    def test_quarantine_partial_pct(self):
        table = {"_dmarc.example.com": [
            "v=DMARC1; p=quarantine; pct=50; "
            "ruf=mailto:f@example.com"]}
        res = bot.maildeep_dmarc(
            DOMAIN, doh_from(table))
        self.assertEqual(res["policy"],
                         "quarantine")
        self.assertEqual(res["pct"], 50)
        self.assertTrue(res["ruf"])

    def test_multiple_absent_unknown(self):
        table = {"_dmarc.example.com": [
            "v=DMARC1; p=none",
            "v=DMARC1; p=reject"]}
        res = bot.maildeep_dmarc(
            DOMAIN, doh_from(table))
        self.assertTrue(res["multiple"])
        res = bot.maildeep_dmarc(
            DOMAIN, doh_from({}))
        self.assertEqual(res["state"],
                         "absent")
        res = bot.maildeep_dmarc(
            DOMAIN, doh_from(
                {"_dmarc.example.com": None}))
        self.assertEqual(res["state"],
                         "unknown")


# ------------------------------------------------ DKIM

class DkimTest(unittest.TestCase):

    def test_census_finds_keys_with_sizes(
            self):
        res = bot.maildeep_dkim(
            DOMAIN, doh_from(FULL_TABLE))
        self.assertEqual(res["state"],
                         "present")
        self.assertEqual(res["checked"], 17)
        self.assertEqual(res["failed"], 0)
        by_sel = {item["selector"]: item
                  for item in res["found"]}
        self.assertEqual(
            set(by_sel),
            {"google", "selector1"})
        self.assertEqual(
            by_sel["google"]["key"],
            "RSA ~2048 بت")
        self.assertEqual(
            by_sel["google"]["bytes"], 294)
        self.assertEqual(
            by_sel["selector1"]["key"],
            "Ed25519")

    def test_revoked_key(self):
        table = {"s1._domainkey.example.com":
                 [DKIM_S1]}
        res = bot.maildeep_dkim(
            DOMAIN, doh_from(table))
        self.assertEqual(len(res["found"]), 1)
        self.assertTrue(
            res["found"][0]["revoked"])

    def test_key_size_table(self):
        for num, bits in ((162, 1024),
                          (294, 2048),
                          (422, 3072),
                          (550, 4096)):
            info = bot._md_dkim_key_info(
                "v=DKIM1; k=rsa; p="
                + rsa_p(num))
            self.assertEqual(
                info["key"], f"RSA ~{bits} بت",
                num)
        info = bot._md_dkim_key_info(
            "v=DKIM1; p=" + rsa_p(200))
        self.assertEqual(
            info["key"],
            "RSA (200 بايت مشفّرة)")

    def test_absent_partial_and_unknown(self):
        res = bot.maildeep_dkim(
            DOMAIN, doh_from({}))
        self.assertEqual(res["state"],
                         "absent")
        self.assertEqual(res["failed"], 0)
        table = {"google._domainkey."
                 "example.com": None}
        res = bot.maildeep_dkim(
            DOMAIN, doh_from(table))
        self.assertEqual(res["state"],
                         "absent")
        self.assertEqual(res["failed"], 1)
        res = bot.maildeep_dkim(
            DOMAIN, lambda name: None)
        self.assertEqual(res["state"],
                         "unknown")
        self.assertEqual(res["failed"], 17)


# ------------------------------------------------ MTA-STS / TLS-RPT / BIMI

class StsTest(unittest.TestCase):

    def test_enforce_policy_parsed(self):
        res = bot.maildeep_mtasts(
            DOMAIN, doh_from(FULL_TABLE),
            fetch_from({STS_URL: F200(
                STS_POLICY)}))
        self.assertEqual(res["state"],
                         "present")
        self.assertEqual(res["file"], "ok")
        self.assertEqual(
            res["policy"]["mode"], "enforce")
        self.assertEqual(
            res["policy"]["max_age"], "86400")
        self.assertEqual(
            res["policy"]["mx"],
            ["mx1.example.com",
             "mx2.example.com"])

    def test_txt_without_file_is_declared(
            self):
        res = bot.maildeep_mtasts(
            DOMAIN, doh_from(FULL_TABLE),
            fetch_from({}))
        self.assertEqual(res["file"],
                         "failed")
        self.assertEqual(res["status"], 404)

    def test_absent_and_unknown(self):
        res = bot.maildeep_mtasts(
            DOMAIN, doh_from({}), fetch_from({}))
        self.assertEqual(res["state"],
                         "absent")
        res = bot.maildeep_mtasts(
            DOMAIN,
            doh_from({"_mta-sts.example.com":
                      None}),
            fetch_from({}))
        self.assertEqual(res["state"],
                         "unknown")


class RptBimiTest(unittest.TestCase):

    def test_tlsrpt(self):
        res = bot.maildeep_tlsrpt(
            DOMAIN, doh_from(FULL_TABLE))
        self.assertEqual(res["state"],
                         "present")
        self.assertTrue(res["rua"])
        res = bot.maildeep_tlsrpt(
            DOMAIN, doh_from({}))
        self.assertEqual(res["state"],
                         "absent")
        res = bot.maildeep_tlsrpt(
            DOMAIN, doh_from(
                {"_smtp._tls.example.com":
                 None}))
        self.assertEqual(res["state"],
                         "unknown")

    def test_bimi(self):
        res = bot.maildeep_bimi(
            DOMAIN, doh_from(FULL_TABLE))
        self.assertEqual(res["state"],
                         "present")
        self.assertTrue(res["logo"])
        self.assertTrue(res["assertion"])
        table = {"default._bimi.example.com":
                 ["v=BIMI1; l=; a="]}
        res = bot.maildeep_bimi(
            DOMAIN, doh_from(table))
        self.assertFalse(res["logo"])
        self.assertFalse(res["assertion"])
        res = bot.maildeep_bimi(
            DOMAIN, doh_from({}))
        self.assertEqual(res["state"],
                         "absent")


# ------------------------------------------------ the card

class CardTest(unittest.TestCase):

    def test_full_card_rollup(self):
        card = bot.maildeep_card_lookup(
            DOMAIN, **full_kwargs())
        self.assertIn(
            "SPF: ✅ صارم (-all) — "
            "1 استعلامات", card)
        self.assertIn("DMARC: ✅ reject",
                      card)
        self.assertIn(
            "DKIM: ✅ مفاتيح معلنة لـ "
            "2 محدّداً من 17", card)
        self.assertIn("MTA-STS: ✅ enforce",
                      card)
        self.assertIn("TLS-RPT: ✅ موجود",
                      card)
        self.assertIn("BIMI: ✅ موجود",
                      card)
        self.assertIn("RSA ~2048 بت", card)
        self.assertIn("Ed25519", card)
        self.assertIn("لا يُخزَّن شيء", card)

    def test_over_limit_card(self):
        table = {
            DOMAIN: [
                "v=spf1 "
                "include:_spf-a.example.net "
                "include:_spf-b.example.net "
                "-all"],
            "_spf-a.example.net": [
                "v=spf1 include:x.example "
                "include:y.example mx a "
                "exists:z.example -all"],
            "_spf-b.example.net": [
                "v=spf1 include:x.example "
                "include:y.example mx a "
                "ptr -all"],
        }
        card = bot.maildeep_card_lookup(
            DOMAIN,
            doh_txt=doh_from(table),
            fetch=fetch_from({}))
        self.assertIn(
            "SPF: 🔴 يتجاوز حد الاستعلامات "
            "(12 من 10)", card)
        self.assertIn("PermError", card)

    def test_all_lookups_failed_never_absent(
            self):
        card = bot.maildeep_card_lookup(
            DOMAIN,
            doh_txt=lambda name: None,
            fetch=fetch_from({}))
        self.assertIn("SPF: ⚠️ تعذّر التحقق",
                      card)
        self.assertIn(
            "DMARC: ⚠️ تعذّر التحقق", card)
        self.assertIn("DKIM: ⚠️ تعذّر التحقق",
                      card)
        self.assertIn(
            "MTA-STS: ⚠️ تعذّر التحقق", card)
        self.assertNotIn("SPF: ❌ غير موجود",
                         card)
        self.assertNotIn("DMARC: ❌ غير موجود",
                         card)

    def test_empty_domain_all_absent(self):
        card = bot.maildeep_card_lookup(
            DOMAIN, doh_txt=doh_from({}),
            fetch=fetch_from({}))
        self.assertIn("SPF: ❌ غير موجود",
                      card)
        self.assertIn("DMARC: ❌ غير موجود",
                      card)
        self.assertIn(
            "لا محدّدات معروفة في القائمة "
            "المنشورة — لا يعني غياب DKIM",
            card)

    def test_garbage_target(self):
        card = bot.maildeep_card_lookup(
            "!!!", **full_kwargs())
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
            return _SpyConn(real_db(*a, **k),
                            log)

        with mock.patch.object(bot, "db",
                               spy_db):
            bot.maildeep_card_lookup(
                DOMAIN, **full_kwargs())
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
        patches = [
            mock.patch.object(
                bot, "_doh_txt",
                doh_from(FULL_TABLE)),
            mock.patch.object(
                bot, "_am_fetch",
                fetch_from({STS_URL: F200(
                    STS_POLICY)})),
        ]
        for patch in patches:
            patch.start()
        self._patches = patches

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long
        for patch in self._patches:
            patch.stop()
        bot.STATE.clear()

    def msg(self, text):
        return {"chat": {"id": CHAT},
                "from": {"id": USER},
                "text": text}

    def cb(self, data):
        with mock.patch.object(
                bot, "tg", lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": USER},
                "message": {
                    "chat": {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_bare_opens_step(self):
        bot.handle_message(
            self.msg("/maildeep"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "maildeep_await_target")
        self.assertTrue(any(
            "التدقيق العميق" in t
            for t in self.texts()))

    def test_step_flow_renders_card(self):
        bot.handle_message(
            self.msg("/maildeep"))
        bot.handle_message(
            self.msg("example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "DMARC: ✅ reject" in t
            for t in self.texts()))

    def test_one_shot(self):
        bot.handle_message(
            self.msg("/maildeep example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "SPF: ✅ صارم" in t
            for t in self.texts()))

    def test_callback_opens_step(self):
        self.cb("maildeep_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "maildeep_await_target")

    def test_one_shot_garbage(self):
        bot.handle_message(
            self.msg("/maildeep !!!"))
        self.assertTrue(any(
            t.startswith("❌")
            for t in self.texts()))


# ------------------------------------------------ wiring

class WiringTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.102")

    def test_catalog_item(self):
        self.assertIn(
            "(95) التدقيق العميق لأمن البريد",
            bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("maildeep_card",
                      callbacks)

    def test_prompt_states_doctrine(self):
        self.assertIn("لا يُخزَّن شيء",
                      bot.MAILDEEP_PROMPT)
        self.assertIn("تعذّر التحقق",
                      bot.MAILDEEP_PROMPT)

    def test_sibling_distinct_from_basic(self):
        # the basic posture read stays as it
        # was; the deep audit is its own tool
        # with its own published selector list
        self.assertTrue(hasattr(
            bot, "email_audit_data"))
        self.assertTrue(hasattr(
            bot, "maildeep_card_lookup"))
        self.assertEqual(
            len(bot._MD_DKIM_SELECTORS), 17)
        self.assertIn(
            "everlytick",
            bot._MD_DKIM_SELECTORS)


if __name__ == "__main__":
    unittest.main()
