"""Tests for bot v12.49 — «ملف المهاجم» (/dossier).

The reorganization mapping over recorded collects:
every finding lands in its published section in
severity order, identity carries the collect's
infos, strengths are the categories whose
components all completed with zero findings of
any severity, empty sections print «لا شيء مقاس
هنا», a failed collect yields no dossier, and the
handler flow is one state step.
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

CHAT = 777049
H, M, L, I = bot._SEV_HIGH, bot._SEV_MED, bot._SEV_LOW, bot._SEV_INFO


def F(cat, sev, title, host="ex.com", evidence=""):
    return {"category": cat, "host": host,
            "severity": sev, "title": title,
            "source": cat, "evidence": evidence,
            "fix": ""}


def C(cat, ok=True):
    return {"name": cat, "label": cat, "host": "ex.com",
            "category": cat, "ok": ok, "detail": ""}


def dirty_collect():
    return {
        "domain": "ex.com", "hosts": ["ex.com"],
        "components": [C(c) for c in (
            "tech", "exposed", "secrets", "cve",
            "headers", "zombie", "buckets", "tls")],
        "failed_components": [],
        "findings": [
            F("tech", I, "بصمة: nginx"),
            F("zombie", M, "نسخة API قديمة حية /v1"),
            F("exposed", H, "ملف .env مكشوف ومؤكد"),
            F("secrets", H, "سرّ مكشوف في كود الصفحة",
              evidence="dop_v1_12••••cdef"),
            F("headers", M, "لا ترويسة CSP"),
            F("cve", H, "ثغرة مؤكدة النطاق CVE-2024-0001"),
        ],
        "infos": ["🔎 البصمة التقنية (ex.com): nginx"],
        "host_ips": {}, "reputation": {},
        "clean_hosts": [], "score": 40,
        "partial": False}


def clean_collect():
    cats = ("tech", "exposed", "secrets", "cve",
            "headers", "tls", "email")
    return {
        "domain": "ex.com", "hosts": ["ex.com"],
        "components": [C(c) for c in cats],
        "failed_components": [], "findings": [],
        "infos": [], "host_ips": {}, "reputation": {},
        "clean_hosts": ["ex.com"], "score": 100,
        "partial": False}


class OrganizeTest(unittest.TestCase):
    def test_mapping_and_order(self):
        s = bot.dossier_organize(dirty_collect())
        self.assertEqual([f["category"] for f in s["identity"]],
                         ["tech"])
        self.assertEqual([f["category"] for f in s["entry"]],
                         ["exposed", "zombie"])
        self.assertEqual([f["category"] for f in s["leak"]],
                         ["secrets"])
        self.assertEqual([f["category"] for f in s["exploit"]],
                         ["cve", "headers"])

    def test_every_exposure_category_is_mapped(self):
        mapping = bot._dossier_section_map()
        for cat in bot._EXPOSURE_CATEGORY_LABELS:
            self.assertIn(cat, mapping, cat)

    def test_strengths_exclude_any_finding_category(self):
        s = bot.dossier_organize(dirty_collect())
        self.assertEqual(
            set(s["strengths"]),
            {bot._EXPOSURE_CATEGORY_LABELS["buckets"],
             bot._EXPOSURE_CATEGORY_LABELS["tls"]})
        # tech has only an INFO finding — still not
        # a strength (zero findings of ANY severity).
        self.assertNotIn(
            bot._EXPOSURE_CATEGORY_LABELS["tech"],
            s["strengths"])

    def test_failed_component_blocks_strength(self):
        data = clean_collect()
        data["components"][5]["ok"] = False   # tls
        data["failed_components"] = [data["components"][5]]
        s = bot.dossier_organize(data)
        self.assertNotIn(
            bot._EXPOSURE_CATEGORY_LABELS["tls"],
            s["strengths"])


class CardTest(unittest.TestCase):
    def test_dirty_card_sections_in_order(self):
        card = bot.dossier_card_lookup(
            "ex.com", build=lambda d, deps=None:
            dirty_collect())
        idx = [card.index(mark) for mark in
               ("①", "②", "③", "④", "⑤")]
        self.assertEqual(idx, sorted(idx))
        self.assertIn("dop_v1_12••••cdef", card)
        self.assertIn("إعادة عرض لتقرير الانكشاف", card)
        self.assertIn("درجة الانكشاف 40/100", card)
        self.assertIn("🔎 البصمة التقنية (ex.com)", card)

    def test_clean_card_empty_sections_honest(self):
        card = bot.dossier_card_lookup(
            "ex.com", build=lambda d, deps=None:
            clean_collect())
        self.assertEqual(card.count("لا شيء مقاس هنا"), 4)
        self.assertIn("✅", card)
        self.assertIn(bot._EXPOSURE_CATEGORY_LABELS["tls"],
                      card)

    def test_failed_collect_no_dossier(self):
        def boom(d, deps=None):
            raise RuntimeError("network down")
        card = bot.dossier_card_lookup("ex.com",
                                       build=boom)
        self.assertIn("تعذّر جمع الانكشاف", card)
        self.assertNotIn("①", card)

    def test_failed_components_named(self):
        data = clean_collect()
        data["components"][5]["ok"] = False
        data["failed_components"] = [
            {"label": "فحص TLS", "host": "ex.com",
             "category": "tls", "ok": False,
             "name": "tls", "detail": "timeout"}]
        data["partial"] = True
        card = bot.dossier_card_lookup(
            "ex.com", build=lambda d, deps=None: data)
        self.assertIn("غياب قياس لا نظافة", card)
        self.assertIn("من المكوّنات المكتملة فقط", card)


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
        self.assertIn(("📋 ملف المهاجم", "dossier_card"),
                      [(b["text"], b["callback_data"])
                       for b in flat])

    def test_command_and_state_flow(self):
        msg = {"chat": {"id": CHAT}, "from": {"id": CHAT},
               "text": "/dossier"}
        with mock.patch.object(bot, "send"):
            bot.handle_message(msg)
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "dossier_await_domain")
        sent = []
        with mock.patch.object(bot, "send",
                               lambda *a, **k: None), \
                mock.patch.object(
                    bot, "send_long",
                    lambda cid, text, kb=None:
                    sent.append(text)), \
                mock.patch.object(
                    bot, "dossier_card_lookup",
                    return_value="📋 ملف") as lk:
            bot.handle_message(
                {"chat": {"id": CHAT},
                 "from": {"id": CHAT}, "text": "ex.com"})
        self.assertEqual(lk.call_args[0][0], "ex.com")
        self.assertEqual(sent, ["📋 ملف"])
        self.assertNotIn(CHAT, bot.STATE)


if __name__ == "__main__":
    unittest.main()
