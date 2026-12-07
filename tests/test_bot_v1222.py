"""Bot v12.22 scam-message analyzer (/scam). Pure local
rule-based social-engineering analysis of pasted message
text: NOTHING is sent anywhere and no link is ever
fetched — links in the text get only the v12.21
string-level host analysis. Marker families carry
documented weights; every fired marker is quoted
verbatim with its explanation. Tests assert each family
fires, a benign message scores zero, quotes are exact
substrings, and the analyzer performs zero network calls
even for messages full of links."""
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = \
    "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(
    tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

BANK_SCAM = (
    "عميلنا العزيز، نحن بنك اليمن الدولي. نعلمك أنه "
    "سيتم إيقاف حسابك خلال 24 ساعة بسبب تحديث أمني. "
    "لتجنب الإيقاف أرسل رمز التحقق الذي وصلك الآن "
    "فوراً.")
PRIZE_SCAM = (
    "مبروك! لقد ربحت جائزة 5000 دولار في السحب "
    "الأسبوعي. استلم جائزتك الآن من هنا: "
    "https://bit.ly/3xYzAbC")
BENIGN = (
    "السلام عليكم يا أمي، سأصل إلى البيت عند الساعة "
    "السابعة مساءً إن شاء الله. لا تنسي تحضير العشاء، "
    "وسأحضر معي الخبز واللبن من السوق.")


def _fam_ids(res):
    return {f["id"] for f in res["families"]}


class FamilyFiresTest(unittest.TestCase):
    def test_code_request_ar(self):
        res = bot.scam_analyze("أرسل رمز التحقق الآن")
        self.assertIn("code_request", _fam_ids(res))

    def test_code_request_en(self):
        res = bot.scam_analyze(
            "Please send us the verification code now")
        self.assertIn("code_request", _fam_ids(res))

    def test_authority(self):
        res = bot.scam_analyze("نحن بنك اليمن الدولي، "
                               "نخطركم بتحديث حساباتكم")
        self.assertIn("authority", _fam_ids(res))

    def test_prize(self):
        res = bot.scam_analyze("مبروك! ربحت جائزة كبيرة")
        self.assertIn("prize", _fam_ids(res))

    def test_urgency(self):
        res = bot.scam_analyze(
            "سيتم إيقاف حسابك خلال 24 ساعة")
        self.assertIn("urgency", _fam_ids(res))

    def test_payment_channel(self):
        res = bot.scam_analyze(
            "حوّل الرسوم إلى حساب شخصي باسم السيد أحمد "
            "لإتمام العملية")
        self.assertIn("payment_channel", _fam_ids(res))

    def test_phone_lure(self):
        res = bot.scam_analyze(
            "للاستفسار اتصل بنا على الرقم "
            "+967 777 123 456 في أي وقت")
        self.assertIn("phone_lure", _fam_ids(res))

    def test_link_shortener_weight(self):
        res = bot.scam_analyze(PRIZE_SCAM)
        self.assertIn("link_risk", _fam_ids(res))
        fam = [f for f in res["families"]
               if f["id"] == "link_risk"][0]
        self.assertEqual(fam["weight"], 2)

    def test_link_lookalike_weight(self):
        res = bot.scam_analyze(
            "سجل دخولك هنا http://paypa1.com/login الآن")
        fam = [f for f in res["families"]
               if f["id"] == "link_risk"]
        self.assertEqual(len(fam), 1)
        self.assertEqual(fam[0]["weight"], 4)

    def test_clean_link_no_link_family(self):
        res = bot.scam_analyze(
            "هذا رابط الموقع الرسمي https://example.com/"
            "about للاطلاع على التفاصيل الكاملة")
        self.assertNotIn("link_risk", _fam_ids(res))
        self.assertEqual(len(res["urls"]), 1)


class ScoringTest(unittest.TestCase):
    def test_bank_scam_is_danger(self):
        res = bot.scam_analyze(BANK_SCAM)
        self.assertEqual(res["verdict"], "danger")
        self.assertEqual(res["score"], 9)
        self.assertEqual(
            _fam_ids(res),
            {"authority", "urgency", "code_request"})

    def test_prize_scam_is_caution(self):
        res = bot.scam_analyze(PRIZE_SCAM)
        self.assertEqual(res["verdict"], "caution")
        self.assertEqual(res["score"], 5)

    def test_benign_is_zero(self):
        res = bot.scam_analyze(BENIGN)
        self.assertEqual(res["score"], 0)
        self.assertEqual(res["verdict"], "ok")
        self.assertEqual(res["families"], [])

    def test_family_weight_counted_once(self):
        res = bot.scam_analyze(
            "مبروك مبروك مبروك ربحت جائزة وجوائز كثيرة")
        fam = [f for f in res["families"]
               if f["id"] == "prize"][0]
        self.assertEqual(res["score"], fam["weight"])

    def test_quotes_are_exact_substrings(self):
        res = bot.scam_analyze(BANK_SCAM)
        for fam in res["families"]:
            for hit in fam["hits"]:
                self.assertIn(hit["quote"], BANK_SCAM)


class NoNetworkTest(unittest.TestCase):
    def test_zero_network_even_with_links(self):
        msg = (BANK_SCAM + " http://paypa1.com/login "
               "https://bit.ly/xyz")
        with mock.patch.object(
                bot.urllib.request, "urlopen",
                side_effect=AssertionError("network!")):
            res = bot.scam_analyze(msg)
        self.assertEqual(res["verdict"], "danger")


class CardTest(unittest.TestCase):
    def test_card_quotes_and_actions(self):
        card = bot.scam_card_lookup(BANK_SCAM)
        self.assertIn("🔴 الحكم: احتيال مرجّح", card)
        self.assertIn("«أرسل رمز التحقق»", card)
        self.assertIn("ماذا تفعل", card)
        self.assertIn("لا ترسل أي رمز تحقق", card)
        self.assertIn("ليست إدانة نهائية", card)

    def test_card_benign(self):
        card = bot.scam_card_lookup(BENIGN)
        self.assertIn("🟢 الحكم: لا علامات احتيال ظاهرة",
                      card)
        self.assertIn("درجة العلامات: 0", card)

    def test_card_too_short(self):
        self.assertIn("❌", bot.scam_card_lookup("قصيرة"))

    def test_wiring(self):
        buttons = {(b["text"], b["callback_data"])
                   for row in bot.MAIN_KB["inline_keyboard"]
                   for b in row}
        self.assertIn(("💬 محلّل الرسائل", "scam_check"),
                      buttons)
        self.assertEqual(bot.BOT_VERSION, "v12.102")
        self.assertIn("محلّل رسائل الاحتيال",
                      bot.CATALOG_NOTE)


if __name__ == "__main__":
    unittest.main()
