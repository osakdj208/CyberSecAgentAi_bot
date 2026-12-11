"""Bot v12.38 — «🪦 شهادات الشبح» (/ghostcerts).
Recorded crt.sh payloads and fabricated DoH answers
only. Census math (per issuer: count, earliest/latest
issuance, covered names), per-name latest-certificate
coverage, the live-certificate window against an
injected today, the resolve state machine (alive needs
an answer, dead needs all three types answered empty,
anything else is unknown — never judged), the ghost
list with the live-cert-for-dead-name flag, crt.sh
failure named, foreign co-SAN names excluded."""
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

NOW = datetime.date(2026, 6, 1)

ENTRIES = [
    {"issuer_name": "Issuer Alpha",
     "name_value": "fixture.example\nwww.fixture.example",
     "common_name": "fixture.example",
     "not_before": "2025-01-10T00:00:00",
     "not_after": "2026-01-10T00:00:00"},
    {"issuer_name": "Issuer Alpha",
     "name_value": "old.fixture.example",
     "not_before": "2023-03-01T00:00:00",
     "not_after": "2024-03-01T00:00:00"},
    {"issuer_name": "Issuer Beta",
     "name_value": "ghost.fixture.example",
     "not_before": "2025-06-01T00:00:00",
     "not_after": "2026-06-15T00:00:00"},
    {"issuer_name": "Issuer Beta",
     "name_value": "api.fixture.example",
     "not_before": "2024-05-05T00:00:00",
     "not_after": "2025-05-05T00:00:00"},
    {"issuer_name": "Issuer Gamma",
     "name_value": "www.fixture.example",
     "not_before": "2026-02-01T00:00:00",
     "not_after": "2027-02-01T00:00:00"},
    {"issuer_name": "Issuer Gamma",
     "name_value": "shared.other.example",
     "not_before": "2026-02-01T00:00:00",
     "not_after": "2027-02-01T00:00:00"},
]

ALIVE = {"fixture.example", "www.fixture.example",
         "api.fixture.example"}


def crtsh(entries):
    return lambda domain: entries


def doh_factory(alive, fail=(), servfail=()):
    def doh(name, rtype):
        if name in fail:
            return None
        if name in servfail:
            return {"status": 2, "answers": []}
        if name in alive and rtype == "A":
            return {"status": 0, "answers": ["192.0.2.10"]}
        return {"status": 3, "answers": []}
    return doh


class CensusTest(unittest.TestCase):
    def test_census_math_exact(self):
        census, _ = bot.ghostcerts_census(ENTRIES)
        by_issuer = {c["issuer"]: c for c in census}
        self.assertEqual(len(census), 3)
        alpha = by_issuer["Issuer Alpha"]
        self.assertEqual(alpha["count"], 2)
        self.assertEqual(alpha["earliest"],
                         datetime.date(2023, 3, 1))
        self.assertEqual(alpha["latest"],
                         datetime.date(2025, 1, 10))
        self.assertEqual(alpha["names"],
                         {"fixture.example",
                          "www.fixture.example",
                          "old.fixture.example"})
        beta = by_issuer["Issuer Beta"]
        self.assertEqual(beta["count"], 2)
        self.assertEqual(beta["names"],
                         {"ghost.fixture.example",
                          "api.fixture.example"})
        gamma = by_issuer["Issuer Gamma"]
        self.assertEqual(gamma["count"], 2)
        # sorted by count desc: all counts 2 -> issuer asc
        self.assertEqual([c["issuer"] for c in census],
                         ["Issuer Alpha", "Issuer Beta",
                          "Issuer Gamma"])

    def test_coverage_latest_cert_and_live_window(self):
        _, coverage = bot.ghostcerts_census(ENTRIES)
        bot._ghostcerts_live(coverage, NOW)
        www = coverage["www.fixture.example"]
        # latest cert for www is Gamma's (2026-02-01)
        self.assertEqual(www["issuer"], "Issuer Gamma")
        self.assertEqual(www["not_before"],
                         datetime.date(2026, 2, 1))
        self.assertTrue(www["live"])
        self.assertEqual(www["live_until"],
                         datetime.date(2027, 2, 1))
        ghost = coverage["ghost.fixture.example"]
        self.assertTrue(ghost["live"])
        self.assertEqual(ghost["live_until"],
                         datetime.date(2026, 6, 15))
        old = coverage["old.fixture.example"]
        self.assertFalse(old["live"])
        self.assertIsNone(old["live_until"])

    def test_cert_day_unparseable_is_none(self):
        self.assertIsNone(bot._cert_day("not-a-date"))
        self.assertIsNone(bot._cert_day(""))
        self.assertIsNone(bot._cert_day(None))
        self.assertEqual(bot._cert_day("2024-12-31T23:59:59"),
                         datetime.date(2024, 12, 31))


class ResolveTest(unittest.TestCase):
    def test_alive_on_any_answer(self):
        doh = doh_factory({"a.fixture.example"})
        self.assertEqual(
            bot.ghostcerts_resolve("a.fixture.example", doh),
            "alive")

    def test_dead_needs_all_answered_empty(self):
        doh = doh_factory(set())
        self.assertEqual(
            bot.ghostcerts_resolve("gone.fixture.example",
                                   doh),
            "dead")

    def test_lookup_failure_is_unknown(self):
        doh = doh_factory(set(), fail={"x.fixture.example"})
        self.assertEqual(
            bot.ghostcerts_resolve("x.fixture.example", doh),
            "unknown")

    def test_servfail_is_unknown_not_dead(self):
        doh = doh_factory(set(),
                          servfail={"y.fixture.example"})
        self.assertEqual(
            bot.ghostcerts_resolve("y.fixture.example", doh),
            "unknown")


class CollectTest(unittest.TestCase):
    def test_ghosts_exact_with_live_flag(self):
        res = bot.ghostcerts_collect(
            "fixture.example", crtsh_entries=crtsh(ENTRIES),
            doh=doh_factory(ALIVE), now=NOW)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_certs"], 6)
        # foreign co-SAN name never enters the name list
        self.assertEqual(res["names_total"], 5)
        self.assertEqual(res["alive"], 3)
        self.assertEqual(res["unknown"], [])
        ghosts = {g["name"]: g for g in res["ghosts"]}
        self.assertEqual(set(ghosts),
                         {"old.fixture.example",
                          "ghost.fixture.example"})
        live = ghosts["ghost.fixture.example"]
        self.assertTrue(live["live"])
        self.assertEqual(live["issuer"], "Issuer Beta")
        self.assertEqual(live["not_before"],
                         datetime.date(2025, 6, 1))
        self.assertFalse(ghosts["old.fixture.example"]["live"])
        # live-cert ghosts sort first
        self.assertEqual(res["ghosts"][0]["name"],
                         "ghost.fixture.example")

    def test_crtsh_failure_named(self):
        res = bot.ghostcerts_collect(
            "fixture.example", crtsh_entries=lambda d: None,
            doh=doh_factory(ALIVE), now=NOW)
        self.assertFalse(res["ok"])
        self.assertIn("تعذّر الاستعلام من crt.sh",
                      res["text"])

    def test_no_certs_honest(self):
        res = bot.ghostcerts_collect(
            "fixture.example", crtsh_entries=crtsh([]),
            doh=doh_factory(ALIVE), now=NOW)
        self.assertTrue(res["ok"])
        self.assertEqual(res["census"], [])
        self.assertEqual(res["ghosts"], [])


class CardTest(unittest.TestCase):
    def test_card_renders_census_and_ghosts(self):
        card = bot.ghostcerts_card_lookup(
            "fixture.example", crtsh_entries=crtsh(ENTRIES),
            doh=doh_factory(ALIVE), now=NOW)
        self.assertIn("🪦 شهادات الشبح — fixture.example",
                      card)
        self.assertIn("Issuer Alpha", card)
        self.assertIn("🪦 ghost.fixture.example", card)
        self.assertIn("شهادة حيّة لاسم ميت", card)
        self.assertIn("🪦 old.fixture.example", card)
        self.assertIn("أثر تاريخي فقط", card)
        self.assertNotIn("shared.other.example", card)

    def test_card_all_alive_honest_zero(self):
        card = bot.ghostcerts_card_lookup(
            "fixture.example", crtsh_entries=crtsh(ENTRIES),
            doh=doh_factory(
                ALIVE | {"old.fixture.example",
                         "ghost.fixture.example"}),
            now=NOW)
        self.assertIn("لا أسماء شبح", card)
        self.assertNotIn("شهادة حيّة لاسم ميت", card)

    def test_card_no_certs(self):
        card = bot.ghostcerts_card_lookup(
            "fixture.example", crtsh_entries=crtsh([]),
            doh=doh_factory(ALIVE), now=NOW)
        self.assertIn("لا شهادات منشورة", card)


class VersionPinTest(unittest.TestCase):
    def test_bot_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")


if __name__ == "__main__":
    unittest.main()
