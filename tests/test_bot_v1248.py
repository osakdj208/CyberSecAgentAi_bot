"""Tests for bot v12.48 — «صيّاد الانتحال» (/impersonate).

Mutation generator (documented rules, dedup, the
original never generated, the 120 cap counted),
candidate assembly by priority kind, existence
interpreters over recorded crt.sh/DNS fixtures
(cert evidence with first-seen, DNS evidence,
own-domain exclusion, substring extras), failure
honesty (crt.sh down declared, DNS unknowns never
judged), and the handler flow.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

CHAT = 777048


def crtsh_fixture(entries):
    def fetch(label):
        return entries
    return fetch


def doh_fixture(alive=(), unknown=()):
    def doh(name, rtype):
        if name in unknown:
            return None
        if name in alive:
            return {"status": 0,
                    "answers": ["203.0.113.7"]}
        return {"status": 3, "answers": []}
    return doh


ENTRIES = [
    {"name_value": "brandx.net\nwww.brandx.net",
     "common_name": "brandx.net",
     "not_before": "2023-05-01T00:00:00"},
    {"name_value": "shop-brandx-foo.com",
     "common_name": "shop-brandx-foo.com",
     "not_before": "2024-01-15T00:00:00"},
    {"name_value": "brandx.com\nmail.brandx.com",
     "common_name": "brandx.com",
     "not_before": "2022-01-01T00:00:00"},
]


class MutationTest(unittest.TestCase):
    def test_documented_rules_fire(self):
        muts = bot.impersonate_mutations("paypal")
        self.assertIn("paypa", muts)        # deletion
        self.assertIn("aypal", muts)        # deletion
        self.assertIn("payppal", muts)      # duplication
        self.assertIn("apypal", muts)       # transposition
        self.assertIn("payapl", muts)       # transposition
        self.assertIn("paypa1", muts)       # l -> 1
        self.assertIn("p4ypal", muts)       # a -> 4
        self.assertIn("pay-pal", muts)      # hyphen

    def test_rn_m_both_ways(self):
        self.assertIn("bum", bot.impersonate_mutations("burn"))
        self.assertIn("rnicrosoft",
                      bot.impersonate_mutations("microsoft"))

    def test_never_original_and_deduped(self):
        for label in ("paypal", "aa", "brandx", "o0"):
            muts = bot.impersonate_mutations(label)
            self.assertNotIn(label, muts)
            self.assertEqual(len(muts), len(set(muts)))

    def test_candidates_kinds_and_original_absent(self):
        cands, total = bot.impersonate_candidates(
            "brandx", "com")
        domains = [d for d, _ in cands]
        self.assertNotIn("brandx.com", domains)
        self.assertEqual(len(domains), len(set(domains)))
        kinds = dict(cands)
        self.assertEqual(kinds["brandx.net"], "tld")
        self.assertEqual(kinds["brandx-support.com"],
                         "suffix")
        self.assertEqual(kinds["brandx-help.com"],
                         "suffix")
        self.assertEqual(total, len(cands))

    def test_cap_counts_overflow(self):
        cands, total = bot.impersonate_candidates(
            "abcdefghijklmnopqrstuvwxyzabcd", "com")
        self.assertGreater(total, 120)
        self.assertEqual(len(cands), 120)


class ParseTest(unittest.TestCase):
    def test_domain_and_bare_label(self):
        self.assertEqual(
            bot.impersonate_parse("example.com"),
            ("example.com", "example", "com"))
        self.assertEqual(
            bot.impersonate_parse("brandx"),
            ("brandx.com", "brandx", "com"))
        self.assertEqual(
            bot.impersonate_parse("https://Example.IO/x"),
            ("example.io", "example", "io"))

    def test_invalid_label_rejected(self):
        with self.assertRaises(ValueError):
            bot.impersonate_parse("!!bad!!")


class CollectTest(unittest.TestCase):
    def test_three_planted_found_exactly(self):
        res = bot.impersonate_collect(
            "brandx.com",
            crtsh_substring=crtsh_fixture(ENTRIES),
            doh=doh_fixture(alive={"brandx-help.com"}))
        self.assertTrue(res["ok"])
        found = [(f["domain"], f["evidence"])
                 for f in res["found"]]
        self.assertEqual(found, [("brandx.net", "cert"),
                                 ("brandx-help.com", "dns")])
        cert = res["found"][0]
        self.assertEqual(cert["first_seen"], "2023-05-01")
        self.assertEqual(cert["kind"], "tld")
        self.assertEqual(res["found"][1]["kind"],
                         "suffix")
        extras = [e["domain"] for e in res["extras"]]
        self.assertEqual(extras, ["www.brandx.net",
                                  "shop-brandx-foo.com"])
        self.assertEqual(res["extras_total"], 2)
        self.assertEqual(res["unknown"], 0)
        self.assertFalse(res["crtsh_failed"])

    def test_clean_fixture_honest_zero(self):
        res = bot.impersonate_collect(
            "brandx.com",
            crtsh_substring=crtsh_fixture([]),
            doh=doh_fixture())
        self.assertEqual(res["found"], [])
        self.assertEqual(res["extras_total"], 0)
        card = bot.impersonate_card_lookup(
            "brandx.com",
            crtsh_substring=crtsh_fixture([]),
            doh=doh_fixture())
        self.assertIn("لا اسم مشابهاً", card)
        self.assertIn("الوجود ليس إثبات انتحال", card)

    def test_crtsh_failure_declared_dns_still_works(self):
        res = bot.impersonate_collect(
            "brandx.com",
            crtsh_substring=crtsh_fixture(None),
            doh=doh_fixture(alive={"brandx-help.com"}))
        self.assertTrue(res["crtsh_failed"])
        self.assertEqual([f["domain"] for f in res["found"]],
                         ["brandx-help.com"])
        card = bot.impersonate_card_lookup(
            "brandx.com",
            crtsh_substring=crtsh_fixture(None),
            doh=doh_fixture(alive={"brandx-help.com"}))
        self.assertIn("تعذّر الاستعلام من crt.sh", card)

    def test_dns_unknown_never_judged(self):
        res = bot.impersonate_collect(
            "brandx.com",
            crtsh_substring=crtsh_fixture([]),
            doh=doh_fixture(unknown={"brandx.net",
                                     "brandx.org"}))
        self.assertEqual(res["unknown"], 2)
        self.assertEqual(res["found"], [])

    def test_resolves_interpreter(self):
        doh = doh_fixture(alive={"a.example"})
        self.assertTrue(bot._impersonate_resolves(
            "a.example", doh))
        self.assertFalse(bot._impersonate_resolves(
            "gone.example", doh))
        self.assertIsNone(bot._impersonate_resolves(
            "a.example", lambda n, t: None))
        servfail = lambda n, t: {"status": 2, "answers": []}
        self.assertIsNone(bot._impersonate_resolves(
            "a.example", servfail))


class HandlerTest(unittest.TestCase):
    def setUp(self):
        bot.STATE.pop(CHAT, None)

    def tearDown(self):
        bot.STATE.pop(CHAT, None)

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")

    def test_menu_button(self):
        flat = [b for row in bot.MAIN_KB["inline_keyboard"]
                for b in row]
        self.assertIn(("🎭 صيّاد الانتحال",
                       "impersonate_card"),
                      [(b["text"], b["callback_data"])
                       for b in flat])

    def test_command_and_state_flow(self):
        msg = {"chat": {"id": CHAT}, "from": {"id": CHAT},
               "text": "/impersonate"}
        with mock.patch.object(bot, "send"):
            bot.handle_message(msg)
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "impersonate_await_domain")
        sent = []
        with mock.patch.object(bot, "send",
                               lambda *a, **k: None), \
                mock.patch.object(
                    bot, "send_long",
                    lambda cid, text, kb=None:
                    sent.append(text)), \
                mock.patch.object(
                    bot, "impersonate_card_lookup",
                    return_value="🎭 بطاقة") as lk:
            bot.handle_message(
                {"chat": {"id": CHAT},
                 "from": {"id": CHAT},
                 "text": "brandx.com"})
        self.assertEqual(lk.call_args[0][0], "brandx.com")
        self.assertEqual(sent, ["🎭 بطاقة"])
        self.assertNotIn(CHAT, bot.STATE)


if __name__ == "__main__":
    unittest.main()
