"""Tests for bot v12.44 — domain family tree (/tree).

Recorded crt.sh entries spanning 2019-2026 + a DoH
resolver fixture: lineage aggregation (first/last
cert dates, issuers, cert counts) must be exact,
grouping by year of first appearance exact, today's
state measured with the v12.38 resolution rule
(alive / ghost / unknown) and bounded at 25 with the
rest honestly «لم يُقَس اليوم», display bounded at
60 names with the truncation declared.
"""
import datetime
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

LE = "Let's Encrypt"
DC = "DigiCert Inc"
SG = "Sectigo"


def entry(names, issuer, nb, cn=None):
    e = {"name_value": names, "issuer_name": issuer,
         "not_before": nb}
    if cn:
        e["common_name"] = cn
    return e


ENTRIES = [
    entry("old.tree.example", LE, "2019-03-01T00:00:00"),
    entry("gone.tree.example", LE, "2019-06-15T00:00:00"),
    entry("tree.example", DC, "2020-07-07T00:00:00",
          cn="tree.example"),
    entry("api.tree.example", DC, "2021-01-10T00:00:00"),
    entry("api.tree.example", LE, "2023-05-20T00:00:00"),
    entry("*.wild.tree.example", LE, "2022-11-11T00:00:00"),
    entry("mystery.tree.example", DC, "2024-02-02T00:00:00"),
    entry("nodate.tree.example", SG, None),
    entry("other.org", LE, "2019-01-01T00:00:00"),
]

ALIVE = {"old.tree.example", "api.tree.example",
         "tree.example"}
DEAD = {"gone.tree.example", "wild.tree.example",
        "nodate.tree.example"}


def doh(name, rtype):
    if name in ALIVE:
        return {"status": 0, "answers": ["192.0.2.1"]}
    if name in DEAD:
        return {"status": 0, "answers": []}
    return {"status": 2, "answers": []}  # SERVFAIL


def crtsh(domain):
    return list(ENTRIES)


class TreeLineageTest(unittest.TestCase):
    def test_aggregation_exact(self):
        lin = bot.tree_lineage(ENTRIES)
        api = lin["api.tree.example"]
        self.assertEqual(api["first"],
                         datetime.date(2021, 1, 10))
        self.assertEqual(api["last"],
                         datetime.date(2023, 5, 20))
        self.assertEqual(api["issuers"], {LE, DC})
        self.assertEqual(api["certs"], 2)
        # wildcard prefix normalized away
        self.assertIn("wild.tree.example", lin)
        self.assertEqual(
            lin["wild.tree.example"]["first"],
            datetime.date(2022, 11, 11))
        # dateless cert: no date is guessed
        self.assertIsNone(lin["nodate.tree.example"]["first"])
        self.assertIsNone(lin["nodate.tree.example"]["last"])
        self.assertEqual(lin["nodate.tree.example"]["certs"], 1)

    def test_common_name_not_double_counted(self):
        lin = bot.tree_lineage(ENTRIES)
        self.assertEqual(lin["tree.example"]["certs"], 1)


class TreeCollectTest(unittest.TestCase):
    def collect(self):
        return bot.tree_collect("tree.example",
                                crtsh_entries=crtsh, doh=doh)

    def test_scope_order_and_counts(self):
        res = self.collect()
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_names"], 7)  # other.org out
        self.assertEqual(res["shown"], 7)
        self.assertEqual(res["truncated"], 0)
        self.assertEqual(res["total_certs"], 9)
        self.assertEqual(res["issuers_total"], 3)
        names = [r["name"] for r in res["rows"]]
        self.assertEqual(names, [
            "old.tree.example", "gone.tree.example",
            "tree.example", "api.tree.example",
            "wild.tree.example", "mystery.tree.example",
            "nodate.tree.example"])
        self.assertEqual(res["alive"], 3)
        self.assertEqual(res["ghosts"], 3)
        self.assertEqual(res["unknown"], 1)
        self.assertEqual(res["unmeasured"], 0)

    def test_states_per_row(self):
        res = self.collect()
        states = {r["name"]: r["state"] for r in res["rows"]}
        self.assertEqual(states["old.tree.example"], "alive")
        self.assertEqual(states["gone.tree.example"], "ghost")
        self.assertEqual(states["mystery.tree.example"],
                         "unknown")
        self.assertEqual(states["nodate.tree.example"], "ghost")

    def test_resolution_bounded_at_25(self):
        many = [entry(f"n{i:02d}.tree.example", LE,
                      f"{2001 + i}-01-01T00:00:00")
                for i in range(27)]
        calls = []

        def counting_doh(name, rtype):
            calls.append(name)
            return {"status": 0, "answers": ["192.0.2.1"]}

        res = bot.tree_collect(
            "tree.example",
            crtsh_entries=lambda d: many, doh=counting_doh)
        self.assertEqual(res["alive"], 25)
        self.assertEqual(res["unmeasured"], 2)
        self.assertEqual(len(set(calls)), 25)

    def test_display_truncated_at_60(self):
        many = [entry(f"n{i:02d}.tree.example", LE,
                      f"{2001 + (i % 25)}-01-01T00:00:00")
                for i in range(65)]
        res = bot.tree_collect(
            "tree.example", crtsh_entries=lambda d: many,
            doh=doh)
        self.assertEqual(res["total_names"], 65)
        self.assertEqual(res["shown"], 60)
        self.assertEqual(res["truncated"], 5)

    def test_crtsh_failure_named(self):
        res = bot.tree_collect("tree.example",
                               crtsh_entries=lambda d: None,
                               doh=doh)
        self.assertFalse(res["ok"])
        self.assertIn("تعذّر الاستعلام من crt.sh", res["text"])

    def test_invalid_domain(self):
        res = bot.tree_collect("not a domain",
                               crtsh_entries=crtsh, doh=doh)
        self.assertFalse(res["ok"])


class TreeCardTest(unittest.TestCase):
    def card(self):
        return bot.tree_card_lookup("tree.example",
                                    crtsh_entries=crtsh,
                                    doh=doh)

    def test_card_groups_years_and_summarizes(self):
        card = self.card()
        self.assertIn("🏺 شجرة عائلة النطاق — tree.example",
                      card)
        self.assertIn("7 اسماً", card)
        self.assertIn("📅 ظهرت أول مرة في 2019:", card)
        self.assertIn("📅 ظهرت أول مرة في 2021:", card)
        self.assertIn("📅 ظهرت أول مرة في سنة غير مقروءة:",
                      card)
        self.assertIn("🪦 شبح — لا يحلّ اليوم", card)
        self.assertIn("🟢 حيّ اليوم", card)
        self.assertIn("❔ تعذّر التحقق من حلّه اليوم", card)
        self.assertIn("أول شهادة 2021-01-10 · آخر شهادة "
                      "2023-05-20", card)
        self.assertIn("ملاحظة الصدق", card)
        self.assertNotIn("⏳ لم يُقَس اليوم", card)  # all measured

    def test_card_truncation_declared(self):
        many = [entry(f"n{i:02d}.tree.example", LE,
                      f"{2001 + (i % 25)}-01-01T00:00:00")
                for i in range(65)]
        card = bot.tree_card_lookup(
            "tree.example", crtsh_entries=lambda d: many,
            doh=doh)
        self.assertIn("مقصوصة عند حدّ العرض", card)
        self.assertIn("⏳ لم يُقَس اليوم", card)

    def test_empty_tree_honest(self):
        card = bot.tree_card_lookup(
            "tree.example", crtsh_entries=lambda d: [],
            doh=doh)
        self.assertIn("لا أسماء في سجلّات الشفافية", card)


def _msg(text, chat=777001):
    return {"chat": {"id": chat}, "from": {"id": chat},
            "text": text}


class TreeHandlerTest(unittest.TestCase):
    def setUp(self):
        bot.STATE.pop(777001, None)

    def tearDown(self):
        bot.STATE.pop(777001, None)

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")

    def test_menu_button(self):
        flat = [item for row in bot.MAIN_KB["inline_keyboard"]
                for item in row]
        self.assertIn(("🏺 شجرة عائلة النطاق", "tree_card"),
                      [(b["text"], b["callback_data"])
                       for b in flat])

    def test_command_sets_state(self):
        with mock.patch.object(bot, "send") as send:
            bot.handle_message(_msg("/tree"))
        self.assertEqual(bot.STATE[777001]["step"],
                         "tree_await_domain")
        self.assertIn("شجرة عائلة النطاق",
                      send.call_args[0][1])

    def test_state_flow_builds_card(self):
        bot.STATE[777001] = {"step": "tree_await_domain"}
        sent = []
        with mock.patch.object(bot, "send",
                               lambda *a, **k: None), \
                mock.patch.object(
                    bot, "send_long",
                    lambda cid, text, kb=None:
                    sent.append(text)), \
                mock.patch.object(bot, "_crtsh_entries",
                                  crtsh), \
                mock.patch.object(bot, "_doh_raw", doh):
            bot.handle_message(_msg("tree.example"))
        self.assertEqual(len(sent), 1)
        self.assertIn("شجرة عائلة النطاق", sent[0])
        self.assertIn("gone.tree.example", sent[0])


if __name__ == "__main__":
    unittest.main()
