"""Bot v12.21 suspicious-link checker (/link). The bot
unwraps one pasted URL's HTTP redirect chain (<= 8 hops,
headers only — the body is never read and no page is ever
rendered), then judges the FINAL destination with
measurable signals only: string-level deception analysis,
RDAP domain age, a light TLS handshake check and the
v12.15 URI-blocklist reputation. Every network dependency
is injected and faked; the chain fetcher itself is proven
against a real local server in the build fixture."""
import datetime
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

NOW = datetime.datetime(2026, 12, 1,
                        tzinfo=datetime.timezone.utc)


def _ids(flags):
    return {f["id"] for f in flags}


def _chain(*urls_statuses):
    hops = [{"url": u, "status": s} for u, s in urls_statuses]
    return {"hops": hops, "final_url": urls_statuses[-1][0],
            "exceeded": False, "error": False}


def _clean_deps(**over):
    deps = {
        "chain_fetch": lambda u: _chain((u, 200)),
        "rdap_lookup": lambda d: {"created": "2010-01-01"},
        "blocklists_lookup": lambda d: {
            "ok": True,
            "results": [
                {"id": "dbl", "label": "Spamhaus DBL",
                 "state": "clean", "detail": ""},
                {"id": "surbl", "label": "SURBL multi",
                 "state": "clean", "detail": ""},
                {"id": "uribl", "label": "URIBL multi",
                 "state": "refused", "detail": ""}]},
        "tls_lookup": lambda h: {"ok": True, "verify": True},
        "now": NOW,
    }
    deps.update(over)
    return deps


class RegistrableTest(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(
            bot.link_registrable("example.com"),
            ("example.com", "example", []))

    def test_subdomains(self):
        self.assertEqual(
            bot.link_registrable("a.b.example.com"),
            ("example.com", "example", ["a", "b"]))

    def test_two_level_suffix(self):
        self.assertEqual(
            bot.link_registrable("login.bank.co.uk"),
            ("bank.co.uk", "bank", ["login"]))

    def test_ip_literal(self):
        reg, main, subs = bot.link_registrable("203.0.113.7")
        self.assertEqual((reg, subs), ("203.0.113.7", []))


class LevenshteinTest(unittest.TestCase):
    def test_distances(self):
        self.assertEqual(bot._link_levenshtein("paypal",
                                               "paypal"), 0)
        self.assertEqual(bot._link_levenshtein("paypol",
                                               "paypal"), 1)
        self.assertGreater(bot._link_levenshtein("google",
                                                 "paypal"), 2)


class DeceptionFlagsTest(unittest.TestCase):
    def test_official_brand_is_clean(self):
        self.assertEqual(
            bot.link_url_flags("https://www.paypal.com/signin"),
            [])
        self.assertEqual(
            bot.link_url_flags("https://paypal.com/"), [])

    def test_leet_lookalike(self):
        flags = bot.link_url_flags("https://paypa1.com/login")
        self.assertIn("brand_lookalike", _ids(flags))
        hit = [f for f in flags
               if f["id"] == "brand_lookalike"][0]
        self.assertEqual(hit["level"], "high")

    def test_keyword_contained_lookalike(self):
        flags = bot.link_url_flags(
            "https://paypal-secure-login.com/")
        self.assertIn("brand_lookalike", _ids(flags))

    def test_edit_distance_lookalike(self):
        flags = bot.link_url_flags("https://paypol.com/")
        self.assertIn("brand_lookalike", _ids(flags))

    def test_brand_in_subdomain(self):
        flags = bot.link_url_flags(
            "https://paypal.com.evil-host.net/login")
        self.assertIn("brand_lookalike", _ids(flags))

    def test_http_scheme(self):
        flags = bot.link_url_flags("http://example.com/")
        self.assertIn("scheme_http", _ids(flags))

    def test_ip_literal(self):
        flags = bot.link_url_flags("http://203.0.113.9/login")
        self.assertIn("ip_literal", _ids(flags))

    def test_at_trick(self):
        flags = bot.link_url_flags(
            "https://paypal.com@evil.net/")
        hit = [f for f in flags if f["id"] == "at_trick"]
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0]["level"], "high")

    def test_shortener(self):
        flags = bot.link_url_flags("https://bit.ly/3AbCdEf")
        self.assertIn("shortener", _ids(flags))

    def test_punycode_mixed_script(self):
        # xn--pple-43d.com is the classic Cyrillic-а "apple"
        flags = bot.link_url_flags("https://xn--pple-43d.com/")
        ids = _ids(flags)
        self.assertIn("punycode", ids)
        self.assertIn("mixed_script", ids)

    def test_subdomain_bait(self):
        flags = bot.link_url_flags(
            "https://login.verify.example-site.com/")
        self.assertIn("subdomain_bait", _ids(flags))

    def test_deep_subdomains(self):
        flags = bot.link_url_flags(
            "https://a.b.c.d.example.com/")
        self.assertIn("deep_subdomains", _ids(flags))

    def test_risky_tld_alone_is_info_only(self):
        flags = bot.link_url_flags("https://example.top/")
        hit = [f for f in flags if f["id"] == "risky_tld"]
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0]["level"], "info")

    def test_risky_tld_combo(self):
        flags = bot.link_url_flags(
            "https://account-login.example.top/")
        self.assertIn("risky_tld_combo", _ids(flags))


class CollectTest(unittest.TestCase):
    def test_clean_link_ok_verdict(self):
        res = bot.link_collect("https://example.com/page",
                               **_clean_deps())
        self.assertTrue(res["ok"])
        self.assertEqual(res["verdict"], "ok")
        self.assertEqual(res["age"]["days"],
                         (NOW.date() - datetime.date(
                             2010, 1, 1)).days)

    def test_bad_input(self):
        res = bot.link_collect("   ", **_clean_deps())
        self.assertFalse(res["ok"])
        res = bot.link_collect("ftp://x", **_clean_deps())
        self.assertFalse(res["ok"])

    def test_schemeless_input_gets_https(self):
        res = bot.link_collect("example.com/page",
                               **_clean_deps())
        self.assertTrue(res["ok"])
        self.assertTrue(res["original_url"].startswith(
            "https://"))

    def test_new_domain_is_danger(self):
        deps = _clean_deps(
            rdap_lookup=lambda d: {"created": "2026-11-25"})
        res = bot.link_collect("https://example.com/",
                               **deps)
        self.assertEqual(res["verdict"], "danger")
        self.assertIn("age_new", _ids(res["flags"]))

    def test_young_domain_is_caution(self):
        deps = _clean_deps(
            rdap_lookup=lambda d: {"created": "2026-09-01"})
        res = bot.link_collect("https://example.com/",
                               **deps)
        self.assertEqual(res["verdict"], "caution")
        self.assertIn("age_young", _ids(res["flags"]))

    def test_listed_domain_is_danger(self):
        def bl(d):
            return {"ok": True, "results": [
                {"id": "dbl", "label": "Spamhaus DBL",
                 "state": "listed",
                 "detail": "نطاق تصيّد موثّق"}]}
        deps = _clean_deps(blocklists_lookup=bl)
        res = bot.link_collect("https://example.com/",
                               **deps)
        self.assertEqual(res["verdict"], "danger")
        self.assertIn("listed_dbl", _ids(res["flags"]))

    def test_lookalike_final_is_danger(self):
        deps = _clean_deps()
        res = bot.link_collect("https://paypa1.com/login",
                               **deps)
        self.assertEqual(res["verdict"], "danger")

    def test_http_final_is_caution(self):
        deps = _clean_deps(tls_lookup=lambda h: None)
        res = bot.link_collect("http://example.com/", **deps)
        self.assertEqual(res["verdict"], "caution")
        self.assertIn("scheme_http", _ids(res["flags"]))

    def test_long_chain_warns(self):
        chain = {"hops": [{"url": f"https://h{i}.example.com/",
                           "status": 302} for i in range(4)]
                 + [{"url": "https://example.com/",
                     "status": 200}],
                 "final_url": "https://example.com/",
                 "exceeded": False, "error": False}
        deps = _clean_deps(chain_fetch=lambda u: chain)
        res = bot.link_collect("https://h0.example.com/",
                               **deps)
        self.assertIn("chain_long", _ids(res["flags"]))

    def test_exceeded_chain_warns(self):
        chain = {"hops": [{"url": "https://example.com/",
                           "status": 302}] * 9,
                 "final_url": "https://example.com/",
                 "exceeded": True, "error": False}
        deps = _clean_deps(chain_fetch=lambda u: chain)
        res = bot.link_collect("https://example.com/", **deps)
        self.assertIn("chain_too_long", _ids(res["flags"]))

    def test_downgrade_warns(self):
        chain = _chain(("https://a.example.com/", 302),
                       ("http://example.com/", 200))
        deps = _clean_deps(chain_fetch=lambda u: chain,
                           tls_lookup=lambda h: None)
        res = bot.link_collect("https://a.example.com/",
                               **deps)
        self.assertIn("chain_downgrade", _ids(res["flags"]))

    def test_broken_tls_warns(self):
        deps = _clean_deps(
            tls_lookup=lambda h: {"ok": False, "verify": None})
        res = bot.link_collect("https://example.com/",
                               **deps)
        self.assertIn("tls_broken", _ids(res["flags"]))
        self.assertEqual(res["verdict"], "caution")

    def test_rdap_failure_is_neutral(self):
        deps = _clean_deps(rdap_lookup=lambda d: None)
        res = bot.link_collect("https://example.com/",
                               **deps)
        self.assertEqual(res["verdict"], "ok")
        self.assertIsNone(res["age"]["created"])


class CardTest(unittest.TestCase):
    def test_card_lists_chain_and_verdict(self):
        chain = _chain(("https://bit.ly/x", 302),
                       ("https://mid.example.net/", 302),
                       ("https://example.com/", 200))
        deps = _clean_deps(chain_fetch=lambda u: chain)
        card = bot.link_card_lookup("https://bit.ly/x",
                                    **deps)
        self.assertIn("سلسلة التحويل: 3 محطة", card)
        self.assertIn("bit.ly", card)
        self.assertIn("mid.example.net", card)
        self.assertIn("الوجهة النهائية", card)
        self.assertIn("عمر النطاق: أُنشئ في 2010-01-01", card)
        self.assertIn("قد يخفي محتوى ضاراً", card)

    def test_card_danger_reasons_listed(self):
        card = bot.link_card_lookup("https://paypa1.com/",
                                    **_clean_deps())
        self.assertIn("🔴 الحكم: خطر مرجّح", card)
        self.assertIn("الأسباب المقاسة:", card)
        self.assertIn("paypal.com", card)

    def test_card_fetch_failure_honest(self):
        chain = {"hops": [{"url": "https://example.com/",
                           "status": None}],
                 "final_url": "https://example.com/",
                 "exceeded": False, "error": True}
        deps = _clean_deps(chain_fetch=lambda u: chain)
        card = bot.link_card_lookup("https://example.com/",
                                    **deps)
        self.assertIn("تعذّر فتح الرابط نفسه", card)

    def test_display_url_masks_password(self):
        shown = bot._link_display_url(
            "https://user:secretpass@evil.com/x")
        self.assertNotIn("secretpass", shown)
        self.assertIn("***", shown)

    def test_wiring(self):
        buttons = {(b["text"], b["callback_data"])
                   for row in bot.MAIN_KB["inline_keyboard"]
                   for b in row}
        self.assertIn(("🔗 كاشف الروابط", "link_check"),
                      buttons)
        self.assertEqual(bot.BOT_VERSION, "v12.101")
        self.assertIn("كاشف الروابط المشبوهة",
                      bot.CATALOG_NOTE)


if __name__ == "__main__":
    unittest.main()
