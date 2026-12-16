"""اختبارات castle_archive — فيكستشرات واقعية الشكل تُبنى في الذاكرة."""
import io
import json
import os
import sys
import unittest
import zipfile
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import castle_archive as ca


def ts(y, m, d, h=10):
    return int(datetime(y, m, d, h, tzinfo=timezone.utc).timestamp())


def moji(s):
    """محاكاة ترميز ميتا: UTF-8 مخزن كأحرف latin-1."""
    return s.encode("utf-8").decode("latin-1")


def make_zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, obj in files.items():
            zf.writestr(name, obj if isinstance(obj, (str, bytes))
                        else json.dumps(obj, ensure_ascii=False))
    return buf.getvalue()


def smd(**cells):
    """string_map_data من {label: value} أو {label: (value, timestamp)}."""
    out = {}
    for label, v in cells.items():
        if isinstance(v, tuple):
            out[label] = {"href": "", "value": v[0], "timestamp": v[1]}
        else:
            out[label] = {"href": "", "value": v, "timestamp": 0}
    return {"string_map_data": out}


def rel(user, when):
    return {"title": user, "media_list_data": [],
            "string_list_data": [{
                "href": f"https://www.instagram.com/{user}",
                "value": user, "timestamp": when}]}


def ig_archive():
    logins = []
    for i in range(8):  # دخول معتاد: اليمن، أندرويد، نهارا
        logins.append(smd(**{
            "Time": ("", ts(2026, 11, 1 + i, 10)),
            "IP Address": f"185.10.2.{i}",
            "Device": "Android SM-A155F",
            "Location": "Sanaa, Yemen"}))
    logins.append(smd(**{  # دخول شاذ: دولة وجهاز وساعة وشبكة جديدة
        "Time": ("", ts(2026, 11, 20, 3)),
        "IP Address": "45.99.1.7",
        "Device": "iPhone 15",
        "Location": "Cairo, Egypt"}))
    files = {
        "personal_information/personal_information.json": {
            "profile_user": [smd(**{
                "Username": "haris_ye",
                "Name": moji("محمد علي"),
                "Email": "haris.secret@gmail.com",
                "Phone Number": "+967737467773",
                "Password": "hunter2secret",
                "Creation Date": ("2020-01-15", ts(2020, 1, 15)),
            })]},
        "personal_information/profile_changes.json": {
            "profile_profile_changes": [smd(**{
                "Changed": "Username",
                "Old Value": "old_haris",
                "New Value": "haris_ye",
                "Change Date": ("", ts(2024, 5, 1)),
            })]},
        "security/login_activity.json": {
            "account_history_login_history": logins},
        "security/devices.json": {"devices_devices": [
            smd(**{"Device Model": "Android SM-A155F",
                   "Device ID": "abcdef123456",
                   "Last Login": ("", ts(2026, 11, 25))}),
            smd(**{"Device Model": "Windows PC",
                   "Last Login": ("", ts(2026, 10, 2))})]},
        "security/active_sessions.json": {"sessions": [
            smd(**{"Device": "Android SM-A155F", "Location": "Sanaa, Yemen",
                   "IP Address": "185.10.2.3", "Current": "true",
                   "Time": ("", ts(2026, 11, 25))})]},
        "apps/apps_and_websites.json": {"apps_installed_apps": [
            smd(**{"Name": "OldGame", "Added on": ("", ts(2021, 3, 1))}),
            smd(**{"Name": "PhotoEditor", "Added on": ("", ts(2025, 6, 1))})]},
        "ads_information/advertisers_using_your_activity_or_information.json": {
            "ig_custom_audiences_all_types": [
                smd(**{"Advertiser Name": "ShopX"}),
                smd(**{"Advertiser Name": "TravelY"})]},
        "ads_information/ad_interests.json": {
            "inferred_data_ig_interest_categories": [
                smd(**{"Interest": "Football"}),
                smd(**{"Interest": moji("الأمن السيبراني")})]},
        "connections/followers_and_following/followers_1.json": [
            rel("ahmed", ts(2025, 1, 1)), rel("sara", ts(2025, 2, 1)),
            rel("fan_only", ts(2025, 3, 1))],
        "connections/followers_and_following/following.json": {
            "relationships_following": [
                rel("ahmed", ts(2025, 1, 2)), rel("sara", ts(2025, 2, 2)),
                rel("celebrity", ts(2025, 4, 1))]},
        "connections/followers_and_following/pending_follow_requests.json": {
            "relationships_follow_requests_sent": [rel("waiting_user", ts(2026, 1, 1))]},
        "connections/followers_and_following/blocked_accounts.json": {
            "relationships_blocked_users": [rel("spammer", ts(2025, 9, 1))]},
        "your_instagram_activity/comments/post_comments_1.json": [
            smd(**{"Comment": (moji("قلعة هاريس تحمي حسابك، راسلني "
                                    "haris.secret@gmail.com "
                                    "https://example.com/tips"),
                               ts(2026, 8, 1)),
                   "Media Owner": "pixel"}),
            smd(**{"Comment": ("تعليق عادي", ts(2026, 8, 2)),
                   "Media Owner": "ahmed"})],
        "your_instagram_activity/searches/recent_searches.json": {
            "searches_user": [
                smd(**{"Search": ("bug bounty yemen", ts(2026, 11, 10))}),
                smd(**{"Search": ("intigriti", ts(2026, 11, 12))})]},
        "your_instagram_activity/messages/inbox/ahmed_123/message_1.json": {
            "participants": [{"name": "ahmed"}, {"name": moji("محمد علي")}],
            "messages": [
                {"sender_name": "ahmed", "timestamp_ms": ts(2026, 11, 1) * 1000,
                 "content": "سرّي جدا لا يُخزَّن أبدا"},
                {"sender_name": moji("محمد علي"),
                 "timestamp_ms": ts(2026, 11, 2) * 1000,
                 "content": "شوف https://evil.example.net/x",
                 "share": {"link": "https://evil.example.net/x"}}],
            "title": "ahmed"},
        "your_instagram_activity/stories/stories.json": {"ig_stories": [
            {"uri": "media/stories/1.jpg", "creation_timestamp": ts(2026, 11, 5),
             "title": "يوم التدريب"},
            {"uri": "media/stories/2.jpg", "creation_timestamp": ts(2026, 11, 20),
             "title": ""}]},
        "your_instagram_activity/stories/highlights.json": {"ig_highlights": [
            {"uri": "media/highlights/1.jpg",
             "creation_timestamp": ts(2026, 9, 1), "title": "دروس"}]},
        "your_instagram_activity/media/tagged_posts.json": [
            {"uri": "media/tagged/1.jpg", "creation_timestamp": ts(2026, 7, 1),
             "title": "منشور وسموني فيه"}],
        "your_instagram_activity/media/photos_of_you.json": [
            {"uri": "media/photos/1.jpg", "creation_timestamp": ts(2026, 7, 3),
             "title": "صورة جماعية"}],
        "your_instagram_activity/places/checkins.json": {"checkins": [
            smd(**{"Place": "Old Sanaa", "Time": ("", ts(2026, 6, 1))})]},
        "pages/pages_you_admin.json": {"pages": [
            smd(**{"Page Name": "Haris AI", "Role": "Admin"})]},
        "your_instagram_activity/media/posts_1.json": [
            {"media": [{"uri": "media/posts/1.jpg",
                        "creation_timestamp": ts(2026, 10, 1),
                        "title": "درس اليوم #أمن @pixel "
                                 "https://news.example.org/a",
                        "string_map_data": {
                            "Location": {"value": "Sanaa",
                                         "timestamp": 0, "href": ""}}}],
             "title": "", "creation_timestamp": ts(2026, 10, 1)}],
        "connections/contacts/synced_contacts.json": {
            "contacts_contact_info": [
                smd(**{"Contact Information": "+967711222333"})]},
    }
    return make_zip(files)


class RichArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.facts = ca.load_archive(ig_archive(), "instagram-haris.zip")

    def card(self, n, q=""):
        return ca.tool_card(self.facts, n, q)

    def test_username_and_platform(self):
        self.assertEqual(ca.archive_username(self.facts), "haris_ye")
        self.assertEqual(self.facts["platform"], "instagram")
        self.assertEqual(self.facts["display_name"], "محمد علي")  # mojibake أُصلح

    def test_summary_counts(self):
        c = ca.summary_counts(self.facts)
        self.assertEqual(c["followers"], 3)
        self.assertEqual(c["following"], 3)
        self.assertEqual(c["messages"], 2)
        self.assertEqual(c["conversations"], 1)
        self.assertEqual(c["logins"], 9)

    def test_tool01_timeline(self):
        card = self.card(1)
        self.assertIn("2020-01-15", card)
        self.assertIn("old_haris", card)
        self.assertIn("haris_ye", card)

    def test_tool02_anomaly_high_score(self):
        card = self.card(2)
        self.assertIn("القاعدة المعلنة", card)
        self.assertIn("100/100", card)
        self.assertIn("Egypt", card)
        self.assertIn("45.***.***.7", card)
        self.assertNotIn("45.99.1.7", card)

    def test_tool03_devices(self):
        card = self.card(3)
        self.assertIn("Android SM-A155F", card)
        self.assertIn("***3456", card)
        self.assertNotIn("abcdef123456", card)

    def test_tool04_sessions(self):
        self.assertIn("الحالية", self.card(4))

    def test_tool05_apps_age(self):
        card = self.card(5)
        self.assertIn("OldGame", card)
        self.assertIn("منذ", card)
        self.assertLess(card.index("OldGame"), card.index("PhotoEditor"))

    def test_tool06_advertisers(self):
        self.assertIn("ShopX", self.card(6))

    def test_tool07_interests_mojibake(self):
        card = self.card(7)
        self.assertIn("Football", card)
        self.assertIn("الأمن السيبراني", card)

    def test_tool08_diffs(self):
        card = self.card(8)
        self.assertIn("@celebrity", card)   # تتابعهم ولا يردون
        self.assertIn("@fan_only", card)    # يتابعونك ولا ترد
        self.assertIn("متبادل: 2", card)

    def test_tool09_pending_blocked(self):
        card = self.card(9)
        self.assertIn("@waiting_user", card)
        self.assertIn("@spammer", card)

    def test_tool10_pages_admin(self):
        self.assertIn("Haris AI", self.card(10))

    def test_tool11_checkins_and_post_locations(self):
        card = self.card(11)
        self.assertIn("Old Sanaa", card)
        self.assertIn("Sanaa", card)

    def test_tool13_comment_search(self):
        card = self.card(13, "قلعة")
        self.assertIn("1 من 2", card)
        self.assertIn("قلعة هاريس", card)
        self.assertNotIn("haris.secret@gmail.com", card)  # مقنّع في المقتطف
        self.assertIn("كلمة البحث", self.card(13))        # بلا كلمة: إرشاد
        self.assertIn("لا تعليق يحوي", self.card(13, "كلمة-غائبة"))

    def test_tool14_shared_domains(self):
        card = self.card(14)
        self.assertIn("example.com", card)
        self.assertIn("news.example.org", card)
        self.assertIn("evil.example.net ×2", card)

    def test_tool15_message_stats_no_content(self):
        card = self.card(15)
        self.assertIn("محادثات: 1", card)
        self.assertIn("رسائل إجمالا: 2", card)
        self.assertIn("أرسلتها أنت: 1", card)
        self.assertNotIn("سرّي جدا", repr(self.facts))
        self.assertNotIn("سرّي جدا", card)

    def test_tool16_searches(self):
        self.assertIn("intigriti", self.card(16))

    def test_tool17_tagged_posts(self):
        self.assertIn("منشور وسموني فيه", self.card(17))

    def test_tool18_tagged_photos(self):
        self.assertIn("صورة جماعية", self.card(18))

    def test_tool19_stories_highlights(self):
        card = self.card(19)
        self.assertIn("قصص مؤرشفة: 2", card)
        self.assertIn("هايلايت: 1", card)
        self.assertIn("2026-11: 2", card)

    def test_tool20_masked_recovery(self):
        card = self.card(20)
        self.assertIn("ha***@gmail.com", card)
        self.assertIn("+967***33", card)
        self.assertNotIn("haris.secret@gmail.com", card)
        self.assertNotIn("737467773", card)
        self.assertNotIn("711222333", card)

    def test_no_password_anywhere(self):
        self.assertNotIn("hunter2secret", repr(self.facts))
        for n in ca.TOOLS:
            self.assertNotIn("hunter2secret", self.card(n, "x"))

    def test_posts_structured(self):
        post = self.facts["posts"][0]
        self.assertIn("أمن", post["hashtags"])
        self.assertIn("pixel", post["mentions"])
        self.assertEqual(post["location"], "Sanaa")


class FacebookShapeTests(unittest.TestCase):
    def test_label_values_and_profile_v2(self):
        files = {
            "profile_information/profile_information.json": {"profile_v2": {
                "name": {"full_name": moji("محمد علي")},
                "username": "mohammed.ali",
                "registration_timestamp": ts(2015, 4, 2),
                "emails": {"emails": ["old.mail@yahoo.com"]}}},
            "security_and_login_information/login_activity.json": [
                {"label_values": [
                    {"label": "Time", "value": "", "timestamp": ts(2026, 11, 1)},
                    {"label": "IP Address", "value": "102.3.4.5"},
                    {"label": "Browser", "value": "Chrome on Windows"},
                    {"label": "City", "value": "Aden, Yemen"}],
                 "timestamp": ts(2026, 11, 1)}],
            "ads_information/ad_interests.json": {
                "topics_v2": ["Technology", "Yemen"]},
            "your_facebook_activity/checkins.json": {"checkins_v2": [
                {"timestamp": ts(2026, 5, 1),
                 "data": [{"place": {"name": "Aden Mall"}}]}]},
            "your_facebook_activity/comments.json": {"comments_v2": [
                {"timestamp": ts(2026, 5, 2),
                 "data": [{"comment": {"comment": "تعليق فيسبوك"}}]}]},
        }
        facts = ca.load_archive(make_zip(files), "facebook.zip")
        self.assertEqual(facts["platform"], "facebook")
        self.assertEqual(ca.archive_username(facts), "mohammed.ali")
        self.assertIn("2015-04-02", ca.tool_card(facts, 1))
        self.assertIn("Technology", ca.tool_card(facts, 7))
        self.assertIn("Aden Mall", ca.tool_card(facts, 11))
        self.assertIn("تعليق فيسبوك", ca.tool_card(facts, 13, "فيسبوك"))
        self.assertIn("ol***@yahoo.com", ca.tool_card(facts, 20))
        # جهاز مستنتج من سجل الدخول بصدق
        self.assertIn("مستنتجة من سجل الدخول", ca.tool_card(facts, 3))


class SafetyAndHonestyTests(unittest.TestCase):
    def test_empty_archive_honest_cards(self):
        facts = ca.load_archive(make_zip({"readme.txt": "hi"}), "empty.zip")
        self.assertIsNone(ca.archive_username(facts))
        for n in ca.TOOLS:
            self.assertIn("لا توجد بيانات", ca.tool_card(facts, n, "x"),
                          f"tool {n}")

    def test_zip_slip_rejected(self):
        for evil in ("../evil.json", "/abs.json", "a/../../evil.json",
                     "..\\evil.json"):
            with self.assertRaises(ca.ArchiveError, msg=evil):
                ca.load_archive(make_zip({evil: {"x": 1}}), "a.zip")

    def test_zip_bomb_ratio_rejected(self):
        bomb = make_zip({"big.json": json.dumps({"x": "a" * 2_000_000})})
        with self.assertRaises(ca.ArchiveError):
            ca.load_archive(bomb, "bomb.zip")

    def test_file_count_limit(self):
        data = make_zip({f"f{i}.json": {"x": i} for i in range(5)})
        with mock.patch.object(ca, "MAX_FILES", 3):
            with self.assertRaises(ca.ArchiveError):
                ca.load_archive(data, "many.zip")

    def test_total_size_limit(self):
        data = make_zip({"a.json": {"x": "y" * 5000}})
        with mock.patch.object(ca, "MAX_TOTAL_UNCOMPRESSED", 1000):
            with self.assertRaises(ca.ArchiveError):
                ca.load_archive(data, "big.zip")

    def test_oversize_json_skipped_with_warning(self):
        data = make_zip({"followers_1.json": [rel("ahmed", ts(2025, 1, 1))],
                         "huge.json": {"x": "z" * 5000}})
        with mock.patch.object(ca, "MAX_JSON_FILE", 2000):
            facts = ca.load_archive(data, "a.zip")
        self.assertEqual(facts["followers"], ["ahmed"])
        self.assertTrue(any("ضخم" in w for w in facts["warnings"]))

    def test_single_json_file(self):
        data = json.dumps([rel("ahmed", ts(2025, 1, 1))]).encode()
        facts = ca.load_archive(data, "followers_1.json")
        self.assertEqual(facts["followers"], ["ahmed"])

    def test_garbage_rejected(self):
        with self.assertRaises(ca.ArchiveError):
            ca.load_archive(b"not a zip not json", "x.bin")
        with self.assertRaises(ca.ArchiveError):
            ca.load_archive(b"", "x.zip")
        with self.assertRaises(ca.ArchiveError):
            ca.load_archive(b"PK\x03\x04garbage", "x.zip")

    def test_html_only_archive_warns(self):
        facts = ca.load_archive(
            make_zip({"index.html": "<html></html>"}), "html.zip")
        self.assertTrue(any("HTML" in w for w in facts["warnings"]))

    def test_mojibake_and_mask_helpers(self):
        self.assertEqual(ca.fix_mojibake(moji("سلام")), "سلام")
        self.assertEqual(ca.fix_mojibake("café"), "café")
        self.assertEqual(ca.mask_email("ab@x.com"), "a***@x.com")
        self.assertEqual(ca.mask_ip("1.2.3.4"), "1.***.***.4")
        self.assertNotIn("737467773",
                         ca.scrub_text("اتصل +967 737 467 773 الآن"))

    def test_tool12_and_unknown(self):
        facts = ca.load_archive(make_zip({"readme.txt": "hi"}), "e.zip")
        self.assertIn("12", ca.tool_card(facts, 12))
        self.assertIn("غير معروف", ca.tool_card(facts, 99))


if __name__ == "__main__":
    unittest.main()
