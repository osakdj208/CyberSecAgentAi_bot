"""Tests for bot v12.46 — domain duel (/duel).

Recorded collect fixtures (exposure_build results
stubbed at the build seam): comparison math and
difference lines must be exact, the verdict names
the better-postured domain only on measured
categories, a tie is a tie, partial data carries
its caveat, and a one-sided failure produces an
honest one-sided report with NO fabricated verdict.
The handler is a two-step state flow.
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


def finding(sev, cat, title="t", host="h"):
    return {"severity": sev, "category": cat,
            "title": title, "host": host,
            "source": "قياس", "evidence": "دليل",
            "fix": "إصلاح"}


def data(domain, score, findings, failed=None,
         partial=False):
    return {"domain": domain, "score": score,
            "findings": findings,
            "failed_components": failed or [],
            "partial": partial, "hosts": [domain]}


DIRTY = data("dirty.example", 50, [
    finding(bot._SEV_HIGH, "secrets"),
    finding(bot._SEV_HIGH, "exposed"),
    finding(bot._SEV_MED, "headers"),
    finding(bot._SEV_MED, "headers"),
    finding(bot._SEV_MED, "headers"),
    finding(bot._SEV_LOW, "tls"),
    finding(bot._SEV_INFO, "apimap"),  # never counted
])
CLEAN = data("clean.example", 100, [])
PARTIAL = data("part.example", 73, [
    finding(bot._SEV_MED, "headers")],
    failed=[{"label": "تسرّبات GitHub",
             "host": "part.example", "error": "تعذّر"}],
    partial=True)


def build_stub(mapping):
    def build(domain, deps=None):
        res = mapping[domain]
        if isinstance(res, Exception):
            raise res
        return res
    return build


class DuelCompareTest(unittest.TestCase):
    def test_table_and_differences_exact(self):
        comp = bot.duel_compare(DIRTY, CLEAN)
        cats = [r["category"] for r in comp["table"]]
        self.assertEqual(cats, ["secrets", "exposed",
                                "headers", "tls"])
        self.assertEqual(comp["differences"], [
            "«كشف المفاتيح»: لدى dirty.example 1 "
            "نتيجة، وclean.example نظيف فيها",
            "«الملفات المكشوفة»: لدى dirty.example 1 "
            "نتيجة، وclean.example نظيف فيها",
            "«الترويسات وCORS/CSP»: لدى dirty.example "
            "3 نتيجة، وclean.example نظيف فيها",
            "«قياس TLS»: لدى dirty.example 1 نتيجة، "
            "وclean.example نظيف فيها",
            "الدرجة: clean.example 100/100 مقابل "
            "dirty.example 50/100 (فرق 50 نقطة)",
        ])

    def test_high_count_difference_line(self):
        a = data("a.example", 90, [
            finding(bot._SEV_HIGH, "headers"),
            finding(bot._SEV_HIGH, "headers")])
        b = data("b.example", 95, [
            finding(bot._SEV_HIGH, "headers")])
        comp = bot.duel_compare(a, b)
        self.assertIn(
            "«الترويسات وCORS/CSP»: نتائج عالية "
            "الخطورة 2 لدى a.example مقابل 1 لدى "
            "b.example", comp["differences"])

    def test_identical_collects_no_differences(self):
        a = data("a.example", 88, [
            finding(bot._SEV_MED, "headers")])
        b = data("b.example", 88, [
            finding(bot._SEV_MED, "headers")])
        comp = bot.duel_compare(a, b)
        self.assertEqual(comp["differences"], [])


class DuelCardTest(unittest.TestCase):
    def card(self, mapping, a="dirty.example",
             b="clean.example"):
        return bot.duel_card_lookup(
            a, b, build=build_stub(mapping))

    def test_clean_side_wins(self):
        card = self.card({"dirty.example": DIRTY,
                          "clean.example": CLEAN})
        self.assertIn("🅰️ dirty.example — درجة "
                      "الانكشاف: 50/100", card)
        self.assertIn("🅱️ clean.example — درجة "
                      "الانكشاف: 100/100", card)
        self.assertIn("📊 مقارنة الفئات", card)
        self.assertIn("clean.example أفضل وضعاً على "
                      "المقاس: 100/100 مقابل 50/100", card)
        self.assertNotIn("⚠️ لدى", card)  # no caveat

    def test_tie_verdict(self):
        a = data("a.example", 88, [])
        b = data("b.example", 88, [])
        card = self.card({"a.example": a, "b.example": b},
                         a="a.example", b="b.example")
        self.assertIn("🤝 تعادل على المقاس", card)
        self.assertIn("لا نتائج مسجّلة لدى أيٍّ منهما",
                      card)

    def test_partial_caveat_present(self):
        card = self.card({"part.example": PARTIAL,
                          "clean.example": CLEAN},
                         a="part.example", b="clean.example")
        self.assertIn("(من المكوّنات المكتملة فقط)", card)
        self.assertIn("⚠️ لدى part.example مكوّنات "
                      "تعذّرت (تسرّبات GitHub)", card)
        self.assertIn("clean.example أفضل وضعاً", card)

    def test_one_side_failure_no_verdict(self):
        card = self.card(
            {"dirty.example": DIRTY,
             "clean.example": OSError("network down")})
        self.assertIn("فشل الجمع", card)
        self.assertIn("network down", card)
        self.assertIn("dirty.example: اكتمل جمعه وحده",
                      card)
        self.assertIn("ليست حكم مبارزة", card)
        self.assertNotIn("أفضل وضعاً", card)
        self.assertNotIn("تعادل على المقاس", card)
        self.assertNotIn("📊 مقارنة الفئات", card)

    def test_invalid_domain(self):
        card = bot.duel_card_lookup(
            "not a domain", "clean.example",
            build=build_stub({}))
        self.assertTrue(card.startswith("❌"))


def _msg(text, chat=777003):
    return {"chat": {"id": chat}, "from": {"id": chat},
            "text": text}


class DuelHandlerTest(unittest.TestCase):
    def setUp(self):
        bot.STATE.pop(777003, None)

    def tearDown(self):
        bot.STATE.pop(777003, None)

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.101")

    def test_menu_button(self):
        flat = [b for row in bot.MAIN_KB["inline_keyboard"]
                for b in row]
        self.assertIn(("⚔️ مبارزة النطاقات", "duel_card"),
                      [(b["text"], b["callback_data"])
                       for b in flat])

    def test_two_step_flow(self):
        with mock.patch.object(bot, "send"):
            bot.handle_message(_msg("/duel"))
        self.assertEqual(bot.STATE[777003]["step"],
                         "duel_await_first")
        with mock.patch.object(bot, "send") as send:
            bot.handle_message(_msg("dirty.example"))
        self.assertEqual(bot.STATE[777003]["step"],
                         "duel_await_second")
        self.assertEqual(bot.STATE[777003]["duel_a"],
                         "dirty.example")
        self.assertIn("النطاق الثاني",
                      send.call_args[0][1])
        sent = []
        with mock.patch.object(bot, "send",
                               lambda *a, **k: None), \
                mock.patch.object(
                    bot, "send_long",
                    lambda cid, text, kb=None:
                    sent.append(text)), \
                mock.patch.object(
                    bot, "duel_card_lookup",
                    return_value="⚔️ بطاقة مبارزة") as lk:
            bot.handle_message(_msg("clean.example"))
        self.assertEqual(lk.call_args[0][0], "dirty.example")
        self.assertEqual(lk.call_args[0][1], "clean.example")
        self.assertEqual(sent, ["⚔️ بطاقة مبارزة"])
        self.assertNotIn(777003, bot.STATE)

    def test_invalid_first_domain_clears_state(self):
        bot.STATE[777003] = {"step": "duel_await_first"}
        with mock.patch.object(bot, "send") as send:
            bot.handle_message(_msg("not a domain"))
        self.assertNotIn(777003, bot.STATE)
        self.assertTrue(send.call_args[0][1].startswith("❌"))


if __name__ == "__main__":
    unittest.main()
