"""Bot v12.42 — the digital graveyard: the Shadow
Ghost family unifier. Composition from the four
recorded collects, published shadow-score math vs
an independent hand calculation, failed-component
exclusion, and the rule-ordered burial list."""
import importlib.util
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))
os.environ.setdefault("ENGINE_API_TOKEN", "test-token")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)
CA_A = "CN=CA Alpha, O=Alpha"
CA_B = "CN=CA Beta, O=Beta"


def _entry(name, nb, na, issuer=CA_A):
    return {"name_value": name, "common_name": name,
            "issuer_name": issuer, "not_before": nb,
            "not_after": na}


ENTRIES = [
    _entry("fixture.example", "2025-01-01T00:00:00",
           "2027-01-01T00:00:00"),
    _entry("www.fixture.example", "2025-01-01T00:00:00",
           "2027-01-01T00:00:00"),
    _entry("ghost.fixture.example",
           "2025-06-01T00:00:00", "2027-06-01T00:00:00",
           issuer=CA_B),
    _entry("old.fixture.example", "2023-01-01T00:00:00",
           "2024-01-01T00:00:00"),
    _entry("legacy.fixture.example",
           "2025-01-01T00:00:00", "2027-01-01T00:00:00"),
    _entry("vpn.fixture.example", "2025-01-01T00:00:00",
           "2027-01-01T00:00:00"),
]

_DOH = {
    ("fixture.example", "A"): (0, ["203.0.113.10"]),
    ("www.fixture.example", "A"): (0, ["203.0.113.10"]),
    ("legacy.fixture.example", "CNAME"):
        (0, ["deadsvc.fixture.example"]),
    ("deadsvc.fixture.example", "A"): (3, []),
    ("deadsvc.fixture.example", "AAAA"): (3, []),
    ("deadsvc.fixture.example", "CNAME"): (3, []),
    ("vpn.fixture.example", "A"): (0, ["192.168.1.5"]),
}


def fake_doh(name, rtype):
    # production _doh_raw answers are data strings
    status, values = _DOH.get((name, rtype), (0, []))
    return {"status": status, "answers": list(values)}


HTML = ('<html><body><script>fetch("/api/v1/users");'
        'fetch("/api/v3/users");</script></body></html>')


def fake_fetch(url):
    if url.endswith("/api/v1/"):
        return {"final_url": url, "status": 401,
                "body": ""}
    return {"final_url": url, "status": 200,
            "body": HTML}


ROWS = [{"ts": "20210304120000",
         "original": "https://fixture.example/.env",
         "mimetype": "text/plain", "status": "200"}]
FAKE_SECRET = "ghp_" + "C" * 36


def full_kwargs(**over):
    kw = dict(
        crtsh_entries=lambda d: list(ENTRIES),
        doh=fake_doh, fetch=fake_fetch,
        cdx_fetch=lambda d: list(ROWS),
        live_fetch=lambda url: {
            "final_url": url, "status": 404, "body": ""},
        avail_fetch=lambda original: None,
        cap_fetch=lambda ts, original: (
            "TOKEN=" + FAKE_SECRET
            if original.endswith("/.env") else ""),
        now=NOW)
    kw.update(over)
    return kw


class ScoreRulesTest(unittest.TestCase):
    def test_hand_calculation(self):
        # 1 live ghost -10, 1 dangling -5, 1 zombie
        # -5, 1 undead with secret -10, 1 plain ghost
        # -2, 1 private -2 -> 100-34 = 66
        score, per = bot.graveyard_score({
            "live_ghosts": 1, "dangling": 1,
            "zombies": 1, "undead": [True],
            "ghosts": 1, "private": 1})
        self.assertEqual(score, 66)
        self.assertEqual(per["live_ghosts"], 10)
        self.assertEqual(per["undead"], 10)

    def test_caps_and_floor(self):
        score, per = bot.graveyard_score({
            "live_ghosts": 9, "dangling": 9,
            "zombies": 9,
            "undead": [True, True, True],
            "ghosts": 9, "private": 9})
        self.assertEqual(per["live_ghosts"], 40)
        self.assertEqual(per["dangling"], 20)
        self.assertEqual(per["undead"], 20)
        self.assertEqual(score, 0)

    def test_undead_plain_five(self):
        score, per = bot.graveyard_score({
            "undead": [False, False]})
        self.assertEqual(per["undead"], 10)
        self.assertEqual(score, 90)


class CompositionTest(unittest.TestCase):
    def test_all_four_families_compose(self):
        res = bot.graveyard_collect("fixture.example",
                                    **full_kwargs())
        self.assertTrue(res["ok"])
        self.assertTrue(all(res["components"].values()))
        self.assertFalse(res["partial"])
        self.assertEqual(len(res["live_ghosts"]), 1)
        self.assertEqual(res["plain_ghosts"],
                         ["old.fixture.example"])
        # hand-computed: -10 -5 -5 -10 -2 -2 = 66
        self.assertEqual(res["score"], 66)

    def test_card_sections_score_and_burial_order(self):
        card = bot.graveyard_card_lookup(
            "fixture.example", **full_kwargs())
        for marker in ("🪦 شهادات الشبح",
                       "🧟 واجهات الزومبي",
                       "🌑 ظلال DNS",
                       "🗑️ أرشيف لم يمت",
                       "درجة الظل: 66/100",
                       "⚱️ أول ما يُدفن"):
            self.assertIn(marker, card)
        self.assertNotIn(FAKE_SECRET, card)
        order = [card.index("١. ألغِ الشهادات"),
                 card.index("٢. احذف السجلات"),
                 card.index("٣. اطلب إزالة"),
                 card.index("٤. أوقف الواجهات"),
                 card.index("٥. نظّف"),
                 card.index("٦. انقل الأسماء")]
        self.assertEqual(order, sorted(order))

    def test_failed_component_excluded_and_named(self):
        def boom(domain):
            raise OSError("wayback down")

        res = bot.graveyard_collect(
            "fixture.example",
            **full_kwargs(cdx_fetch=boom))
        self.assertFalse(res["components"]["undead"])
        self.assertTrue(res["partial"])
        # without undead: -10 -5 -5 -2 -2 = 76
        self.assertEqual(res["score"], 76)
        card = bot.graveyard_card_lookup(
            "fixture.example",
            **full_kwargs(cdx_fetch=boom))
        self.assertIn("تعذّر مكوّن أرشيف لم يمت", card)
        self.assertIn("من المكوّنات المكتملة فقط", card)

    def test_clean_graveyard_is_empty(self):
        alive = [_entry("www.fixture.example",
                        "2025-01-01T00:00:00",
                        "2027-01-01T00:00:00")]

        def one_version(url):
            return {"final_url": url, "status": 200,
                    "body": '<script>fetch("/api/v2/x")'
                            '</script>'}

        card = bot.graveyard_card_lookup(
            "fixture.example",
            crtsh_entries=lambda d: alive, doh=fake_doh,
            fetch=one_version, cdx_fetch=lambda d: [],
            live_fetch=lambda url: {
                "final_url": url, "status": 200,
                "body": ""},
            avail_fetch=lambda o: None,
            cap_fetch=lambda ts, o: "", now=NOW)
        self.assertIn("درجة الظل: 100/100", card)
        self.assertIn("المقبرة فارغة", card)


class WiringTest(unittest.TestCase):
    def test_button_prompt_version(self):
        callbacks = set()
        for row in bot.MAIN_KB["inline_keyboard"]:
            for btn in row:
                callbacks.add(btn["callback_data"])
        self.assertIn("graveyard_card", callbacks)
        self.assertIn("⚰️", bot.GRAVEYARD_PROMPT)
        self.assertEqual(bot.BOT_VERSION, "v12.100")


if __name__ == "__main__":
    unittest.main()
