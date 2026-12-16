"""اختبارات castle_core — منطق قلعة هاريس (31,32,36,41,44,45,46,47,48,49,50)."""
import io
import os
import sys
import unittest
import zipfile
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import castle_core as cc

# اثنين 2026-12-14 19:00 UTC وما حوله — توقيتات حقيقية معلومة اليوم/الساعة
MON_19 = datetime(2026, 12, 14, 19, 0, tzinfo=timezone.utc)
assert MON_19.weekday() == 0


def fixture_facts():
    posts = []
    for i in range(6):  # 6 منشورات اثنين 19:00
        posts.append({
            "ts": (MON_19 - timedelta(weeks=i)).timestamp(),
            "caption": "درس أمن سيبراني جديد عن حماية الحساب #أمن #حماية",
            "hashtags": ["أمن", "حماية"],
            "url": f"https://example.com/p/{i}",
        })
    posts.append({
        "ts": (MON_19 + timedelta(days=4, hours=1)).timestamp(),  # جمعة 20:00
        "caption": "تجربة حماية عملية #أمن",
        "hashtags": [],
        "url": "https://example.com/p/6",
    })
    posts.append({"caption": "منشور بلا توقيت", "hashtags": ["يتيم"]})
    return {
        "username": "haris", "platform": "instagram", "is_private": False,
        "followers": 1200, "following": 300,
        "posts": posts,
        "logins": [{"ts": 1, "device": "phone"},
                   {"ts": 2, "device": "?", "unknown": True}],
        "sessions": [
            {"device": "هاتفي", "current": True,
             "last_active_ts": datetime.now(timezone.utc).timestamp()},
            {"device": "جهاز غريب", "unknown": True,
             "last_active_ts": (datetime.now(timezone.utc) - timedelta(days=200)).timestamp()},
        ],
        "apps": [
            {"name": "تطبيق واسع", "permissions": ["messages", "contacts"]},
            {"name": "تطبيق خفيف", "permissions": ["profile"]},
        ],
        "recovery": {"emails_masked": ["h***@example.com"],
                     "phones_masked": ["77***21"]},
        "messages": [{"text": "SECRET_MESSAGE_BODY"}],
    }


class TestHeatmap(unittest.TestCase):
    def test_grid_and_best(self):
        result = cc.heatmap(fixture_facts()["posts"])
        self.assertEqual(result["total"], 7)
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(result["grid"][0][19], 6)   # الاثنين 19:00
        self.assertEqual(result["grid"][4][20], 1)   # الجمعة 20:00
        self.assertEqual(result["best_slots"][0],
                         {"weekday": 0, "weekday_ar": "الاثنين", "hour": 19, "count": 6})
        self.assertIn("الاثنين", result["card"])

    def test_tz_offset_shifts_hour(self):
        result = cc.heatmap(fixture_facts()["posts"], tz_offset_hours=3)
        self.assertEqual(result["grid"][0][22], 6)
        self.assertIn("UTC+3", result["card"])

    def test_empty_honest(self):
        result = cc.heatmap([])
        self.assertEqual(result["total"], 0)
        self.assertEqual(result["best_slots"], [])
        self.assertIn("لا خريطة تُختلق", result["card"])


class TestHashtags(unittest.TestCase):
    def test_counts_diversity_top(self):
        result = cc.hashtag_history(fixture_facts()["posts"])
        # مرة واحدة لكل منشور حتى لو وُجد في القائمة والكابشن معاً
        top = {t["tag"]: t["count"] for t in result["top"]}
        self.assertEqual(top["أمن"], 7)
        self.assertEqual(top["حماية"], 6)
        self.assertEqual(top["يتيم"], 1)
        self.assertEqual(result["unique_tags"], 3)
        self.assertEqual(result["posts_with_hashtags"], 8)

    def test_no_posts_honest(self):
        result = cc.hashtag_history(None)
        self.assertEqual(result["total_tags"], 0)
        self.assertIsNone(result["diversity"])


class TestCalendar(unittest.TestCase):
    def test_personalized_30_days(self):
        result = cc.content_calendar(fixture_facts(), days=30, start="2026-12-14")
        self.assertTrue(result["personalized"])
        self.assertEqual(len(result["days"]), 30)
        first = result["days"][0]
        self.assertEqual(first["date"], "2026-12-14")
        self.assertEqual(first["weekday_ar"], "الاثنين")
        self.assertEqual(first["time"], "19:00")  # من نشاطه الفعلي يوم الاثنين
        self.assertIn("نشاطك", first["time_basis"])
        self.assertTrue(first["hashtags"])
        # الفكرة مبنية على كلمات كابشناته
        self.assertTrue(any(kw in d["idea"] for d in result["days"]
                            for kw in ("سيبراني", "حماية", "الحساب", "درس")))

    def test_no_data_labeled_generic(self):
        result = cc.content_calendar({}, days=7, start="2026-12-14")
        self.assertFalse(result["personalized"])
        self.assertEqual(result["days"][0]["time"], "19:00")
        self.assertIn("افتراضي", result["days"][0]["time_basis"])
        self.assertIn("عامة", result["days"][0]["idea_basis"])
        self.assertIn("لا تخصيص مُدّعى", result["card"])


class TestFortressScore(unittest.TestCase):
    def test_rules_sum_100(self):
        self.assertEqual(sum(r[2] for r in cc.SCORE_RULES), 100)

    def test_full_measurement_math(self):
        facts = fixture_facts()
        result = cc.fortress_score(facts, extras={
            "two_factor_declared": True, "exposed_contacts": 1,
            "leak_found": False, "bio_score": 80})
        items = {i["key"]: i for i in result["items"]}
        self.assertEqual(items["two_factor"]["earned"], 15)
        self.assertEqual(items["recovery"]["earned"], 15)
        self.assertEqual(items["sessions"]["earned"], 15 - 2)   # جلستان، واحدة مجهولة
        self.assertEqual(items["apps"]["earned"], 8 - 2)        # تطبيقان، واحد واسع
        self.assertEqual(items["login_anomalies"]["earned"], 7)  # شذوذ واحد
        self.assertEqual(items["exposed_contacts"]["earned"], 6)
        self.assertEqual(items["leak"]["earned"], 10)
        self.assertEqual(items["bio"]["earned"], 4)
        self.assertEqual(items["privacy"]["earned"], 2)         # حساب عام
        self.assertFalse(items["location_posts"]["measured"])   # لا بيانات موقع
        # المقاس: 95 حداً، المكتسب 15+15+13+6+7+6+10+4+2=78
        self.assertEqual(result["measured_max"], 95)
        self.assertEqual(result["earned"], 78)
        self.assertEqual(result["score"], round(100 * 78 / 95))
        self.assertEqual(result["coverage"], 0.95)
        self.assertEqual(len(result["rules"]), 10)
        # خطة الإصلاح مرتبة بالأثر تنازلياً
        lost = [s["lost"] for s in result["fix_plan"]]
        self.assertEqual(lost, sorted(lost, reverse=True))
        self.assertIn("غير مقاس", result["card"])

    def test_unmeasured_no_fake_penalty_or_grant(self):
        # لا شيء معروف إطلاقاً -> لا درجة
        result = cc.fortress_score({})
        self.assertIsNone(result["score"])
        self.assertEqual(result["coverage"], 0)
        self.assertEqual(len(result["unmeasured"]), 10)
        self.assertEqual(result["fix_plan"], [])
        # بند واحد مقاس كامل -> 100 لكن بتغطية 15% معلنة
        result = cc.fortress_score({}, extras={"two_factor_declared": True})
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["coverage"], 0.15)
        self.assertIn("التغطية منخفضة", result["card"])

    def test_empty_recovery_is_measured_zero(self):
        facts = {"recovery": {"emails_masked": [], "phones_masked": []}}
        items = {i["key"]: i for i in cc.fortress_score(facts)["items"]}
        self.assertTrue(items["recovery"]["measured"])
        self.assertEqual(items["recovery"]["earned"], 0)

    def test_leak_and_no_2fa_hurt(self):
        result = cc.fortress_score({}, extras={
            "two_factor_declared": False, "leak_found": True})
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["fix_plan"][0]["key"], "two_factor")  # −15 قبل −10


class TestRecovery(unittest.TestCase):
    def test_masked_and_complete(self):
        result = cc.recovery_inventory(fixture_facts())
        self.assertTrue(result["has_email"] and result["has_phone"])
        self.assertEqual(result["warnings"], [])
        self.assertIn("h***@example.com", result["card"])

    def test_unmasked_input_is_masked_defensively(self):
        facts = {"recovery": {"emails_masked": ["haris@example.com"],
                              "phones_masked": ["777123421"]}}
        result = cc.recovery_inventory(facts)
        self.assertNotIn("haris@example.com", result["card"])
        self.assertNotIn("777123421", result["card"])

    def test_missing_and_stale(self):
        self.assertFalse(cc.recovery_inventory({})["known"])
        old = (datetime.now(timezone.utc) - timedelta(days=800)).timestamp()
        facts = {"recovery": {"emails_masked": ["h***@x.com"],
                              "phones_masked": [], "updated_ts": old}}
        result = cc.recovery_inventory(facts)
        self.assertTrue(result["stale"])
        self.assertTrue(any("لا هاتف" in w for w in result["warnings"]))


class TestLeakRadar(unittest.TestCase):
    def test_not_checked_honest_and_due(self):
        card = cc.leak_radar_card("h***@example.com", None, None)
        self.assertIn("لم يُفحص بعد", card)
        self.assertIn("حان موعد الفحص", card)

    def test_found_and_next_date(self):
        last = datetime(2026, 12, 1, tzinfo=timezone.utc)
        card = cc.leak_radar_card(
            "h***@example.com",
            {"found": True, "breaches": [
                {"name": "ExampleBreach", "date": "2024-01-01",
                 "data_classes": ["passwords"]}]},
            last.timestamp(), now=datetime(2026, 12, 10, tzinfo=timezone.utc))
        self.assertIn("ExampleBreach", card)
        self.assertIn("الفحص التالي: 2026-12-31", card)

    def test_clean_result_not_overclaimed(self):
        card = cc.leak_radar_card("h***@x.com", {"found": False}, None)
        self.assertIn("لا يعني استحالة", card)


class TestRevokePlan(unittest.TestCase):
    def test_ordered_by_risk_current_last(self):
        result = cc.revoke_plan(fixture_facts())
        plan = result["plan"]
        self.assertEqual(plan[0]["name"], "جهاز غريب")       # مجهول + خامل
        self.assertEqual(plan[0]["risk"], "عالية")
        self.assertEqual(plan[-1]["name"], "هاتفي")           # الحالية أخيراً
        self.assertIn("إنستغرام", result["steps"])            # خطوات رسمية للمنصة

    def test_empty_honest(self):
        result = cc.revoke_plan({})
        self.assertEqual(result["plan"], [])
        self.assertIn("لا خطة تُختلق", result["card"])


class TestBackupBundle(unittest.TestCase):
    def test_zip_opens_contains_and_excludes_messages(self):
        data = cc.backup_bundle(fixture_facts())
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = set(zf.namelist())
            self.assertEqual(names, {"summary.txt", "posts.csv",
                                     "captions.txt", "links.txt"})
            everything = b"".join(zf.read(n) for n in names).decode("utf-8")
        self.assertNotIn("SECRET_MESSAGE_BODY", everything)   # حد صارم
        self.assertIn("haris", everything)
        self.assertIn("https://example.com/p/0", everything)
        self.assertIn("درس أمن سيبراني", everything)

    def test_empty_facts_still_valid_zip(self):
        with zipfile.ZipFile(io.BytesIO(cc.backup_bundle({}))) as zf:
            self.assertIn("summary.txt", zf.namelist())


class TestPdfReport(unittest.TestCase):
    def test_pdf_or_honest_none(self):
        facts = fixture_facts()
        score = cc.fortress_score(facts, extras={"two_factor_declared": True})
        data = cc.pdf_report(facts, score, [{"title": "قسم", "body": "نص عربي"}])
        if cc._pdf_libs() is None:
            self.assertIsNone(data)  # تخطٍّ صادق: المكتبات غير مثبتة هنا
            self.skipTest("reportlab/arabic_reshaper/bidi غير مثبتة محلياً — PDF يعيد None بصدق")
        self.assertIsInstance(data, bytes)
        self.assertTrue(data.startswith(b"%PDF"))


class TestCompareAndDashboard(unittest.TestCase):
    def test_compare_delta_and_items(self):
        facts = fixture_facts()
        old = cc.fortress_score(facts, extras={"two_factor_declared": False})
        new = cc.fortress_score(facts, extras={"two_factor_declared": True})
        result = cc.compare_scores(old, new)
        self.assertGreater(result["delta"], 0)
        change = next(c for c in result["changes"] if c["key"] == "two_factor")
        self.assertEqual((change["diff"], change["status"]), (15, "تحسّن"))

    def test_compare_missing_score_honest(self):
        result = cc.compare_scores(cc.fortress_score({}),
                                   cc.fortress_score(fixture_facts()))
        self.assertIsNone(result["delta"])
        self.assertIn("لا فرق يُختلق", result["card"])

    def test_dashboard(self):
        score = cc.fortress_score(fixture_facts(),
                                  extras={"two_factor_declared": False})
        card = cc.dashboard_card({"username": "haris", "platform": "instagram"},
                                 score, ["جلسة مجهولة", {"text": "تسريب محتمل"}])
        self.assertIn("@haris", card)
        self.assertIn("درجة الحصن", card)
        self.assertIn("خطوتك التالية", card)
        self.assertIn("تنبيهات مفتوحة (2)", card)
        empty = cc.dashboard_card({}, None, [])
        self.assertIn("لا فحص بعد", empty)


class TestCatalog(unittest.TestCase):
    def test_exactly_50_numbered(self):
        catalog = cc.tools_catalog()
        self.assertEqual(len(catalog), 50)
        self.assertEqual([t["number"] for t in catalog], list(range(1, 51)))
        for tool in catalog:
            self.assertTrue(tool["name"] and tool["group"] and tool["source"])
        by_number = {t["number"]: t["name"] for t in catalog}
        self.assertEqual(by_number[31], "خريطة حرارة النشر")
        self.assertEqual(by_number[41], "درجة حصانة الحساب /100")
        self.assertEqual(by_number[50], "لوحة «حسابي»")

    def test_catalog_returns_copies(self):
        cc.tools_catalog()[0]["name"] = "عبث"
        self.assertNotEqual(cc.tools_catalog()[0]["name"], "عبث")


if __name__ == "__main__":
    unittest.main()
