# -*- coding: utf-8 -*-
"""Tests for castle_public — أدوات القلعة: حساب عام وبايو ومحتوى نصي.

الأدوات 21,22,23,26,27,28,29,30,33,34 + parse_profile_url + رمز
إثبات الملكية. لا شبكة إطلاقاً: fetch وmeasurer وهميان محقونان.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import castle_public as cp  # noqa: E402


class TestAnalyzeBio(unittest.TestCase):
    def test_good_bio_scores_high(self):
        bio = ("محمد | باحث أمن سيبراني من اليمن\n"
               "أعلّم الحماية خطوة بخطوة 🛡️\n"
               "للتواصل: https://example.com")
        r = cp.analyze_bio(bio)
        self.assertTrue(r["fits"])
        self.assertEqual(r["limit"], 150)
        self.assertEqual(r["line_count"], 3)
        self.assertEqual(r["link_count"], 1)
        self.assertTrue(r["has_cta"])
        self.assertGreaterEqual(r["clarity_score"], 85)
        self.assertTrue(r["keywords"])

    def test_over_limit(self):
        r = cp.analyze_bio("أ" * 200)
        self.assertFalse(r["fits"])
        self.assertEqual(r["over_by"], 50)
        self.assertEqual(r["remaining"], -50)
        self.assertTrue(any("اختصر" in t for t in r["tips"]))

    def test_exact_limit_fits(self):
        self.assertTrue(cp.analyze_bio("ب" * 150)["fits"])
        self.assertFalse(cp.analyze_bio("ب" * 151)["fits"])

    def test_platform_limits(self):
        self.assertEqual(cp.analyze_bio("x" * 90, "tiktok")["limit"], 80)
        self.assertFalse(cp.analyze_bio("x" * 90, "tiktok")["fits"])
        self.assertTrue(cp.analyze_bio("x" * 90, "instagram")["fits"])
        self.assertIsNone(cp.analyze_bio("hi", "myspace")["limit"])
        self.assertIsNone(cp.analyze_bio("hi", "myspace")["fits"])

    def test_empty_bio_low_score(self):
        r = cp.analyze_bio("")
        self.assertEqual(r["length"], 0)
        self.assertLess(r["clarity_score"], 45)
        self.assertFalse(r["has_cta"])

    def test_emoji_and_mentions_counted(self):
        r = cp.analyze_bio("hello @friend 🔥🔥🔥 #tag")
        self.assertEqual(r["emoji_count"], 3)
        self.assertEqual(r["mentions"], ["friend"])
        self.assertEqual(r["hashtags"], ["tag"])

    def test_score_reasons_sum_to_score(self):
        for bio in ("", "قصير", "محمد باحث أمن\nللتواصل واتساب 🔥",
                    "x " * 100):
            r = cp.analyze_bio(bio)
            total = sum(int(reason.rsplit("+", 1)[1])
                        for reason in r["score_reasons"])
            self.assertEqual(total, r["clarity_score"], bio)
            self.assertTrue(0 <= r["clarity_score"] <= 100)

    def test_card_arabic_and_rule_declared(self):
        card = cp.bio_card("محمد | مصمم\nللطلب راسلني")
        self.assertIn("تحليل البايو", card)
        self.assertIn("درجة الوضوح", card)
        self.assertIn("قاعدة الدرجة", card)
        # البطاقة تقبل نتيجة جاهزة أيضاً
        self.assertEqual(cp.bio_card(cp.analyze_bio("محمد | مصمم\nللطلب راسلني")),
                         card)


class TestGenerateBios(unittest.TestCase):
    def test_both_languages_within_150(self):
        bios = cp.generate_bios("محمد", "باحث أمن سيبراني", "صنعاء",
                                "أعلّم الحماية", lang="both")
        self.assertEqual(len(bios), 8)
        for bio in bios:
            self.assertLessEqual(len(bio), 150, bio)
            self.assertIn("محمد", bio)

    def test_lang_selection(self):
        self.assertEqual(len(cp.generate_bios("A", "Dev", lang="ar")), 4)
        self.assertEqual(len(cp.generate_bios("A", "Dev", lang="en")), 4)
        self.assertEqual(len(cp.generate_bios("A", "Dev", lang="xx")), 8)

    def test_long_inputs_still_fit(self):
        bios = cp.generate_bios("اسم طويل جداً " * 10, "مهنة " * 20,
                                "مدينة " * 10, "هدف " * 30)
        for bio in bios:
            self.assertLessEqual(len(bio), 150, bio)

    def test_no_invented_numbers(self):
        for bio in cp.generate_bios("محمد", "مصمم"):
            self.assertNotRegex(bio, r"\d+\s*[kK+]?\s*(متابع|followers)")

    def test_card(self):
        card = cp.bios_card(cp.generate_bios("محمد", "مصمم", lang="ar"))
        self.assertIn("نسخة 1", card)
        self.assertIn("150", card)


class TestBrandMap(unittest.TestCase):
    def test_measurer_injected(self):
        table = {"instagram": "taken", "facebook": "free",
                 "tiktok": "taken"}
        r = cp.brand_map("@haris_ai", lambda p, u: table.get(p, "unknown"))
        self.assertTrue(r["valid"])
        self.assertEqual(r["username"], "haris_ai")
        self.assertEqual(r["taken"], 2)
        self.assertEqual(r["free"], 1)
        self.assertEqual(r["unknown"], 7)
        self.assertAlmostEqual(r["consistency"], 2 / 3, places=3)
        urls = {x["platform"]: x["url"] for x in r["results"]}
        self.assertEqual(urls["instagram"],
                         "https://www.instagram.com/haris_ai/")
        self.assertEqual(urls["tiktok"], "https://www.tiktok.com/@haris_ai")

    def test_no_measurer_all_unknown_honest(self):
        r = cp.brand_map("haris")
        self.assertEqual(r["unknown"], len(cp.BRAND_PLATFORMS))
        self.assertIsNone(r["consistency"])
        self.assertIn("لم يُحقن مقياس", cp.brand_card(r))

    def test_measurer_exception_and_synonyms(self):
        def boom(platform, username):
            if platform == "x":
                raise RuntimeError("down")
            return {"instagram": "exists", "facebook": "available"}.get(
                platform, "???")
        r = cp.brand_map("haris", boom)
        by = {x["platform"]: x["status"] for x in r["results"]}
        self.assertEqual(by["instagram"], "taken")
        self.assertEqual(by["facebook"], "free")
        self.assertEqual(by["x"], "unknown")
        self.assertEqual(by["github"], "unknown")

    def test_invalid_username(self):
        for bad in ("", "has space", "اسم", "a" * 31, "a/b"):
            r = cp.brand_map(bad, lambda p, u: "taken")
            self.assertFalse(r["valid"], bad)
            self.assertEqual(r["results"], [])
        self.assertIn("غير صالح", cp.brand_card(cp.brand_map("has space")))

    def test_platform_subset_and_card(self):
        r = cp.brand_map("haris", lambda p, u: "free",
                         platforms=["instagram", "tiktok", "nope"])
        self.assertEqual([x["platform"] for x in r["results"]],
                         ["instagram", "tiktok"])
        card = cp.brand_card(r)
        self.assertIn("خريطة العلامة", card)
        self.assertIn("حرّ ظاهرياً", card)
        self.assertIn("التسجيل وحده يحسم", card)


class TestValidatePublicUrl(unittest.TestCase):
    def test_public_ok(self):
        for url in ("https://example.com/path?q=1",
                    "http://sub.example.co.uk",
                    "https://8.8.8.8/",
                    "https://[2606:4700:4700::1111]/"):
            ok, reason = cp.validate_public_url(url)
            self.assertTrue(ok, (url, reason))

    def test_ssrf_refusals(self):
        bad = [
            "http://127.0.0.1/admin",
            "http://10.0.0.5/",
            "http://172.16.1.1/",
            "http://192.168.1.1/router",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://[fe80::1]/",
            "http://localhost:8000/",
            "http://service.internal/",
            "http://printer.local/",
            "http://2130706433/",          # 127.0.0.1 عدداً وحيداً
            "http://0x7f000001/",          # hex
            "http://0177.0.0.1/",          # أوكتال
            "https://user:pass@example.com/",
            "ftp://example.com/file",
            "file:///etc/passwd",
            "https://example.com:8443/",
            "https://example.com:22/",
            "https://intranet/",
            "",
            "not a url",
        ]
        for url in bad:
            ok, reason = cp.validate_public_url(url)
            self.assertFalse(ok, url)
            self.assertTrue(reason, url)


class TestRedirectChain(unittest.TestCase):
    def fake(self, table):
        calls = []

        def fetch(url):
            calls.append(url)
            return table[url]
        fetch.calls = calls
        return fetch

    def test_simple_ok(self):
        fetch = self.fake({"https://example.com/": (200, {})})
        r = cp.redirect_chain("https://example.com/", fetch=fetch)
        self.assertEqual(r["verdict"], "ok")
        self.assertEqual(r["hop_count"], 1)
        self.assertEqual(r["final_status"], 200)
        self.assertFalse(r["cross_domain"])

    def test_chain_followed_and_cross_domain(self):
        fetch = self.fake({
            "https://bit.ly/abc": (301, {"Location": "https://example.com/x"}),
            "https://example.com/x": (200, {}),
        })
        r = cp.redirect_chain("https://bit.ly/abc", fetch=fetch)
        self.assertEqual(r["verdict"], "ok")
        self.assertEqual(r["hop_count"], 2)
        self.assertTrue(r["is_shortener"])
        self.assertTrue(r["cross_domain"])
        self.assertIn("رابط مختصر", cp.redirect_card(r))

    def test_relative_location(self):
        fetch = self.fake({
            "https://example.com/a": (302, {"location": "/b"}),
            "https://example.com/b": (200, {}),
        })
        r = cp.redirect_chain("https://example.com/a", fetch=fetch)
        self.assertEqual(r["final_url"], "https://example.com/b")

    def test_ssrf_start_blocked_without_fetch(self):
        fetch = self.fake({})
        r = cp.redirect_chain("http://127.0.0.1/admin", fetch=fetch)
        self.assertEqual(r["verdict"], "blocked")
        self.assertEqual(fetch.calls, [])

    def test_ssrf_hop_blocked(self):
        fetch = self.fake({
            "https://example.com/go": (302, {"Location":
                                             "http://169.254.169.254/"}),
        })
        r = cp.redirect_chain("https://example.com/go", fetch=fetch)
        self.assertEqual(r["verdict"], "blocked")
        self.assertIn("قفزة تحويل مرفوضة", r["blocked_reason"])
        self.assertEqual(fetch.calls, ["https://example.com/go"])

    def test_https_downgrade_flagged(self):
        fetch = self.fake({
            "https://example.com/": (301, {"Location": "http://example.com/"}),
            "http://example.com/": (200, {}),
        })
        r = cp.redirect_chain("https://example.com/", fetch=fetch)
        self.assertTrue(r["https_downgrade"])
        self.assertIn("تنزيل أمان", cp.redirect_card(r))

    def test_loop_detected(self):
        fetch = self.fake({
            "https://example.com/a": (302, {"Location": "https://example.com/b"}),
            "https://example.com/b": (302, {"Location": "https://example.com/a"}),
        })
        r = cp.redirect_chain("https://example.com/a", fetch=fetch)
        self.assertEqual(r["verdict"], "loop")
        self.assertTrue(r["loop"])

    def test_max_hops(self):
        table = {}
        for i in range(30):
            table["https://example.com/%d" % i] = (
                302, {"Location": "https://example.com/%d" % (i + 1)})
        r = cp.redirect_chain("https://example.com/0",
                              fetch=self.fake(table), max_hops=3)
        self.assertEqual(r["verdict"], "too_many_hops")
        self.assertLessEqual(r["hop_count"], 5)

    def test_fetch_error_honest(self):
        def fetch(url):
            raise TimeoutError("slow")
        r = cp.redirect_chain("https://example.com/", fetch=fetch)
        self.assertEqual(r["verdict"], "error")
        self.assertIn("TimeoutError", r["error"])

    def test_dict_fetch_form_and_http_error(self):
        r = cp.redirect_chain(
            "https://example.com/missing",
            fetch=lambda u: {"status": 404, "headers": {}})
        self.assertEqual(r["verdict"], "http_error")
        self.assertEqual(r["final_status"], 404)


class TestExposedContacts(unittest.TestCase):
    def test_email_masked_never_raw(self):
        r = cp.exposed_contacts("راسلني على mohammed.ali@example.com اليوم")
        self.assertEqual(r["emails"], ["m•••@example.com"])
        self.assertNotIn("mohammed.ali", str(r))
        self.assertNotIn("mohammed.ali", cp.contacts_card(r))

    def test_phones_masked_never_raw(self):
        text = "واتساب +967 777 123 456 أو محلي 712345678"
        r = cp.exposed_contacts(text)
        self.assertEqual(r["phone_count"], 2)
        blob = str(r) + cp.contacts_card(r)
        self.assertNotIn("777123456", blob.replace(" ", ""))
        self.assertNotIn("712345678", blob)
        self.assertTrue(any(p.endswith("56") for p in r["phones"]))

    def test_whatsapp_link_not_double_counted(self):
        r = cp.exposed_contacts("اطلب من https://wa.me/967777123456 الآن")
        self.assertEqual(r["whatsapp_count"], 1)
        self.assertEqual(r["phone_count"], 0)
        self.assertNotIn("777123456", str(r))

    def test_dates_and_ids_not_phones(self):
        r = cp.exposed_contacts("نشر في 2026-12-16 ورقم الطلب 1234567890123456")
        self.assertEqual(r["phone_count"], 0)
        self.assertEqual(r["total"], 0)
        self.assertEqual(r["risk"], "لا شيء مكشوف")

    def test_risk_levels(self):
        self.assertEqual(cp.exposed_contacts("a@b.com")["risk"], "منخفض")
        many = "a@b.com c@d.com +967777111222 +967777333444"
        self.assertEqual(cp.exposed_contacts(many)["risk"], "عالٍ")

    def test_card(self):
        card = cp.contacts_card(cp.exposed_contacts("a@b.com"))
        self.assertIn("مقنّعة دائماً", card)
        self.assertIn("a•••@b.com", card)


class TestMentionsHashtags(unittest.TestCase):
    def test_counts_and_order(self):
        r = cp.mentions_hashtags([
            "شكراً @Haris و @pixel #أمن #يمن",
            "مع @haris مجدداً #أمن #تقنية",
        ])
        self.assertEqual(r["mentions"][0], ("haris", 2))
        self.assertEqual(dict(r["hashtags"])["أمن"], 2)
        self.assertEqual(r["unique_hashtags"], 3)
        self.assertEqual(r["avg_hashtags_per_caption"], 2.0)
        self.assertEqual(r["hashtags_in_every_caption"], ["أمن"])

    def test_over_30_flagged(self):
        cap = " ".join("#tag%d" % i for i in range(31))
        r = cp.mentions_hashtags([cap, "عادي"])
        self.assertEqual(r["captions_over_30_hashtags"], [1])
        self.assertIn("تتجاوز 30", cp.mentions_hashtags_card(r))

    def test_empty_and_string_input(self):
        self.assertEqual(cp.mentions_hashtags([])["caption_count"], 0)
        self.assertEqual(cp.mentions_hashtags("#واحد")["total_hashtags"], 1)


class TestPostsIndex(unittest.TestCase):
    def test_sorted_newest_first(self):
        card = cp.posts_index([
            {"url": "https://instagram.com/p/1", "caption": "الأول #يمن",
             "date": "2026-01-05"},
            {"url": "https://instagram.com/p/2", "caption": "الثاني",
             "date": "2026-12-01", "type": "reel"},
        ])
        self.assertLess(card.index("الثاني"), card.index("الأول"))
        self.assertIn("2026-01-05 ← 2026-12-01", card)
        self.assertIn("هاشتاغ في الكابشن: 1", card)

    def test_flexible_keys_and_missing_url(self):
        card = cp.posts_index([{"link": "", "text": "بلا رابط",
                                "created_at": "2026-05-01T10:00:00"}])
        self.assertIn("بلا رابط في البيانات", card)
        self.assertIn("الفهرس ناقص", card)

    def test_empty(self):
        self.assertIn("لا بيانات", cp.posts_index([]))
        self.assertIn("لا بيانات", cp.posts_index(None))

    def test_long_caption_truncated(self):
        card = cp.posts_index([{"url": "https://x.com/1",
                                "caption": "كلمة " * 60}])
        self.assertIn("…", card)


class TestSnapshot(unittest.TestCase):
    def test_no_raw_bio_stored(self):
        snap = cp.profile_snapshot(username="@haris", display_name="هاريس",
                                   bio="بايو سري المحتوى", followers=100,
                                   taken_at="2026-12-16")
        self.assertNotIn("بايو سري", str(snap))
        self.assertEqual(snap["username"], "haris")
        self.assertEqual(len(snap["bio_fp"]), 16)

    def test_diff_detects_changes(self):
        old = cp.profile_snapshot(username="haris", display_name="هاريس",
                                  bio="قديم", photo_url="https://cdn/a.jpg",
                                  followers=100, taken_at="2026-12-01")
        new = cp.profile_snapshot(username="haris_ai", display_name="هاريس",
                                  bio="جديد أطول", photo_url="https://cdn/a.jpg",
                                  followers=150, taken_at="2026-12-16")
        d = cp.snapshot_diff(old, new)
        self.assertTrue(d["any_change"])
        self.assertIn("username", d["changed"])
        self.assertIn("bio_fp", d["changed"])
        self.assertIn("display_name_fp", d["unchanged"])
        self.assertEqual(d["followers_delta"], 50)
        card = cp.snapshot_card(d)
        self.assertIn("رادار تغيير", card)
        self.assertIn("بصمة الصورة من رابطها", card)
        self.assertNotIn("جديد أطول", card)

    def test_identical_no_change(self):
        snap = cp.profile_snapshot(username="haris", bio="نفسه", followers=5)
        d = cp.snapshot_diff(snap, dict(snap))
        self.assertFalse(d["any_change"])
        self.assertIn("لا تغيير", cp.snapshot_card(d))

    def test_photo_bytes_fingerprint(self):
        a = cp.profile_snapshot(photo_bytes=b"img-v1")
        b = cp.profile_snapshot(photo_bytes=b"img-v2")
        self.assertEqual(a["photo_source"], "bytes")
        self.assertIn("photo_fp", cp.snapshot_diff(a, b)["changed"])


class TestHashtagCheck(unittest.TestCase):
    def test_banned_example_flagged_with_disclaimer(self):
        r = cp.hashtag_check(["#alone", "#أمن_سيبراني"])
        self.assertEqual(r["banned_examples"], ["alone"])
        card = cp.hashtag_check_card(r)
        self.assertIn("ليست رسمية ولا شاملة", card)

    def test_duplicates_numeric_long_short(self):
        r = cp.hashtag_check("#يمن #يمن #12345 #x #" + "ط" * 31)
        flags = {i["tag"]: i["flags"] for i in r["items"]}
        self.assertIn("duplicate", flags["يمن"] if False else
                      r["items"][1]["flags"])
        self.assertIn("numeric_only", flags["12345"])
        self.assertIn("too_short", flags["x"])
        self.assertEqual(r["duplicates"], ["يمن"])

    def test_string_input_and_clean_verdict(self):
        r = cp.hashtag_check("#تقنية #يمن #تعليم")
        self.assertEqual(r["total"], 3)
        self.assertEqual(r["verdict"], "سليمة شكلياً")

    def test_over_30_total(self):
        r = cp.hashtag_check(["#tag%d" % i for i in range(31)])
        self.assertTrue(r["over_30_total"])


class TestGenerateHashtags(unittest.TestCase):
    def test_security_domain_classified(self):
        r = cp.generate_hashtags(
            "كيف تحمي حسابك من الاختراق بكلمات مرور قوية", topic="توعية")
        self.assertIn("أمن_سيبراني", r["broad"])
        self.assertTrue(r["medium"])
        self.assertTrue(r["niche"])
        self.assertLessEqual(r["total"], 30)

    def test_no_duplicates_no_banned(self):
        r = cp.generate_hashtags("طبخ وصفات أكل في المطبخ اليمني اللذيذ")
        all_tags = [t.lower() for t in r["broad"] + r["medium"] + r["niche"]]
        self.assertEqual(len(all_tags), len(set(all_tags)))
        self.assertFalse(set(all_tags) & cp.BANNED_HASHTAG_EXAMPLES)

    def test_unknown_domain_fallback_declared(self):
        r = cp.generate_hashtags("يوم جميل في الحديقة مع الأصدقاء")
        self.assertIn("محتوى_عربي", r["broad"])
        card = cp.generate_hashtags_card(r)
        self.assertIn("واسعة", card)
        self.assertIn("الكل للنسخ", card)

    def test_derived_from_caption_words(self):
        r = cp.generate_hashtags("تعليم البرمجة للطلاب في اليمن خطوة بخطوة")
        blob = " ".join(r["broad"] + r["medium"] + r["niche"])
        self.assertTrue("برمجة" in blob or "Programming" in blob)


class TestParseProfileUrl(unittest.TestCase):
    def test_instagram_profile(self):
        r = cp.parse_profile_url("https://www.instagram.com/Haris.AI/")
        self.assertEqual(r, {"platform": "instagram", "username": "haris.ai",
                             "kind": "profile", "code": None,
                             "url": "https://www.instagram.com/haris.ai/"})

    def test_facebook_profile_and_id(self):
        self.assertEqual(
            cp.parse_profile_url("facebook.com/Some.Page")["username"],
            "some.page")
        r = cp.parse_profile_url(
            "https://www.facebook.com/profile.php?id=123456")
        self.assertEqual(r["kind"], "profile_id")
        self.assertEqual(r["code"], "123456")

    def test_lookalike_hosts_refused(self):
        for url in ("https://instagram.com.evil.com/haris",
                    "https://evilinstagram.com/haris",
                    "https://instagram-com.evil.com/haris",
                    "https://www.instagram.com@evil.com/haris",
                    "https://tiktok.com/@haris",
                    "https://example.com/haris",
                    "@haris", "", "https://www.instagram.com/"):
            self.assertIsNone(cp.parse_profile_url(url), url)

    def test_post_and_reel_kinds(self):
        r = cp.parse_profile_url("https://www.instagram.com/p/ABC123/")
        self.assertEqual((r["kind"], r["code"], r["username"]),
                         ("post", "ABC123", None))
        r = cp.parse_profile_url("https://www.instagram.com/reel/XYZ/")
        self.assertEqual(r["kind"], "reel")


class TestBioCode(unittest.TestCase):
    def test_code_shape_and_uniqueness(self):
        codes = {cp.bio_code() for _ in range(50)}
        self.assertEqual(len(codes), 50)
        for code in codes:
            self.assertRegex(code, r"^HARIS-[A-Z2-9]{6}$")
            # جسم الرمز بلا أحرف ملتبسة (البادئة HARIS فيها I أصلاً)
            self.assertNotRegex(code.split("-", 1)[1], r"[O0I1]")

    def test_code_in_text_tolerant(self):
        code = cp.bio_code()
        self.assertTrue(cp.code_in_text(code, "بايو فيه %s مؤقتاً" % code))
        self.assertTrue(cp.code_in_text(code, code.lower().replace("-", " ")))
        self.assertFalse(cp.code_in_text(code, "بايو عادي بلا رمز"))
        self.assertFalse(cp.code_in_text("AB-1", "AB-1"))  # قصير جداً

    def test_card_warns_never_password(self):
        card = cp.bio_code_card("HARIS-ABC234")
        self.assertIn("HARIS-ABC234", card)
        self.assertIn("لا ترسل", card)


if __name__ == "__main__":
    unittest.main()
