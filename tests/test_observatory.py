# -*- coding: utf-8 -*-
"""Tests for observatory — «🌐 مرصد الحساب العام» (60 من 60).

No network: every leg is injected. Acceptance contract: each of
the sixty cards carries a «📏 مقاس» measured value + source, in
the rich case AND in the fully blocked case, with no filler, no
button questions and no promise of later depth.
"""
import io
import json
import os
import re
import sys
import unittest
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import observatory as obs  # noqa: E402


def _fetch_rich(url):
    if "getProfile" in url:
        return 200, json.dumps({
            "handle": "bsky.app", "displayName": "Bluesky",
            "description": "official #bluesky @team "
                           "https://bsky.app 🔥",
            "avatar": "https://example.com/a.png",
            "followersCount": 1000000, "followsCount": 50,
            "postsCount": 900,
            "createdAt": "2023-04-12T04:53:57Z"})
    if "getAuthorFeed" in url:
        feed = []
        for i in range(12):
            feed.append({"post": {
                "uri": f"at://x/app.bsky.feed.post/r{i}",
                "likeCount": 100 + i * 10, "replyCount": 5 + i,
                "record": {
                    "text": f"post number {i} #tag{i % 3} "
                            "@friend subscribe now $10 🔥",
                    "createdAt": f"2026-12-{15 - i:02d}T10:00:00Z"},
                "embed": {"$type": "app.bsky.embed.video#view"
                          if i % 3 == 0 else
                          "app.bsky.embed.images#view"}}})
        return 200, json.dumps({"feed": feed})
    if "soundcloud" in url:
        return 200, ('<meta property="og:title" content="Bluesky">'
                     '<meta property="og:description" '
                     'content="official">')
    if "rdap" in url:
        return 200, json.dumps({
            "events": [
                {"eventAction": "registration",
                 "eventDate": "2022-01-01T00:00:00Z"},
                {"eventAction": "expiration",
                 "eventDate": "2027-01-01T00:00:00Z"}],
            "entities": [{"roles": ["registrar"],
                          "vcardArray": ["vcard", [[
                              "fn", {}, "text",
                              "Example Registrar"]]]}]})
    if "web.archive.org" in url:
        return 200, json.dumps(
            [["timestamp"], ["20230101"], ["20261201"]])
    return 404, ""


def _deps(public):
    return {
        "measured_public": lambda p, u: public,
        "identity": lambda p, h: {
            "state": "found", "name": "Bluesky",
            "texts": ["official"],
            "profile": {"bio": "official",
                        "links": ["https://bsky.app"]}},
        "fetch": _fetch_rich,
        "fetch_bytes": lambda url: b"",
        "doh": lambda n, t: {
            "A": ["1.2.3.4"], "MX": ["10 mail.example.com."],
            "TXT": ['"v=spf1 -all"']}.get(t, []),
        "rdap": lambda d: None,
        "cert": lambda d: {"not_after": "2027-06-01",
                           "issuer": "Example CA"},
        "tls": lambda h: {"status": "failed"},
        "link_flags": lambda u: [],
        "profile_url": lambda p, h: f"https://example.com/{p}/{h}",
        "fingerprint_platforms": ("instagram", "x", "github"),
        "closed_reasons": {"linkedin": "جدار دخول"},
    }


RICH_PUBLIC = {
    "state": "found", "name": "Bluesky",
    "bio": "official #bluesky @team https://bsky.app 🔥",
    "texts": [], "captions": [],
    "profile": {"counts": [], "created": "2023-04-12",
                "links": ["https://bsky.app"], "extra": []},
    "contacts": {"masked": [], "phone": False}, "xon": None,
    "leaks": {"typed": 1, "plain": 2},
    "leaks_detail": {"pastes_typed": 1, "pastes_plain": 2,
                     "gh_typed": 0, "gh_plain": 0},
    "bio_links": [{"url": "https://bsky.app/?utm_source=x",
                   "flags": [], "worst": "ok"}],
    "fingerprint": {"instagram": "unknown", "x": "found",
                    "github": "found"},
    "similar": [], "http_status": None, "source": "محرك /social",
    "avatar": {}, "username_analysis": {},
}

BLOCKED_PUBLIC = {
    "state": "unknown", "name": "", "bio": "", "texts": [],
    "captions": [], "profile": {},
    "contacts": {"emails": [], "masked": [], "phone": False},
    "email_masked": "", "xon": None,
    "leaks": {"typed": 0, "plain": 0}, "bio_links": [],
    "fingerprint": {"x": "found", "tiktok": "found",
                    "facebook": "not_found", "github": "unknown"},
    "similar": [], "http_status": 400,
    "source": "محرك فحص الحساب العام /social", "avatar": {},
    "username_analysis": {},
}


def _rich_snapshot():
    return obs.collect(
        {"platform": "bluesky", "username": "bsky.app",
         "url": "https://bsky.app/profile/bsky.app"},
        _deps(RICH_PUBLIC))


def _blocked_snapshot():
    deps = _deps(BLOCKED_PUBLIC)
    deps["fetch"] = lambda url: (404, "")
    deps["doh"] = lambda n, t: []
    return obs.collect(
        {"platform": "instagram", "username": "m2e0_",
         "url": "https://www.instagram.com/m2e0_/"},
        deps)


class Contract(unittest.TestCase):
    def test_sixty_tools_six_groups(self):
        self.assertEqual(len(obs.TOOLS), 60)
        self.assertEqual([t["no"] for t in obs.TOOLS],
                         list(range(1, 61)))
        self.assertEqual(
            [(g[2], g[3]) for g in obs.GROUPS],
            [(1, 10), (11, 20), (21, 30), (31, 40), (41, 50),
             (51, 60)])

    def test_rich_cards_all_measured_no_filler(self):
        snap = _rich_snapshot()
        summary = obs.summary_card(snap)
        self.assertIn("60 من 60", summary)
        self.assertIn("📏 مقاس", summary)
        for no, result in enumerate(obs.all_cards(snap), 1):
            card = result["card"]
            self.assertIn(f"{no}/60", card, no)
            self.assertIn("📏 مقاس", card, no)
            self.assertIn("المصدر:", card, no)
            self.assertTrue(re.search(r"\d", card), no)
            for bad in obs.FORBIDDEN_PHRASES:
                self.assertNotIn(bad, card, (no, bad))

    def test_blocked_cards_all_measured_with_status(self):
        snap = _blocked_snapshot()
        for no, result in enumerate(obs.all_cards(snap), 1):
            card = result["card"]
            self.assertIn("📏 مقاس", card, no)
            self.assertTrue(re.search(r"\d", card), no)
            for bad in obs.FORBIDDEN_PHRASES:
                self.assertNotIn(bad, card, (no, bad))
        self.assertIn("HTTP 400", obs.tool_card(3, snap)["card"])
        self.assertIn("HTTP 400", obs.tool_card(31, snap)["card"])
        self.assertIn("محجوبة", obs.tool_card(41, snap)["card"])

    def test_files_are_real(self):
        snap = _rich_snapshot()
        pdf = obs.tool_card(56, snap)
        self.assertTrue(pdf["document"][1].startswith(b"%PDF"))
        self.assertGreater(len(pdf["document"][1]), 1000)
        presence = obs.tool_card(57, snap)
        self.assertIn(b"platform", presence["document"][1])
        self.assertGreater(
            presence["document"][1].count(b"\n"), 10)
        posts = obs.tool_card(58, snap)
        self.assertEqual(posts["document"][1].count(b"\n"), 13)

    def test_scores_declared_rules(self):
        snap = _rich_snapshot()
        sc = obs.scores(snap)
        for no in (51, 52, 53, 54, 55):
            score, parts = sc[no]
            self.assertTrue(0 <= score <= 100, no)
            self.assertTrue(parts, no)
            card = obs.tool_card(no, snap)["card"]
            self.assertIn("بقاعدة معلنة", card, no)
            self.assertIn(f"{score}/100", card, no)

    def test_similar_variants_are_new_family(self):
        variants = [v for v, _t in obs.similar_variants("haris")]
        old_family = {"haris_", "_haris", "haris.", "haris1",
                      "haris123", "theharis", "realharis"}
        self.assertFalse(set(variants) & old_family)
        self.assertTrue(any("4" in v or "1" in v
                            for v in variants))  # leet
        self.assertLessEqual(len(variants), 8)

    def test_parse_target(self):
        parse = lambda text: {  # noqa: E731
            "platform": "instagram", "handle": "nasa",
            "url": "https://www.instagram.com/nasa/"} \
            if "instagram.com" in text else None
        target = obs.parse_target(
            "https://www.instagram.com/nasa/", parse)
        self.assertEqual(target["platform"], "instagram")
        bare = obs.parse_target("@nasa", parse)
        self.assertIsNone(bare["platform"])
        self.assertEqual(bare["username"], "nasa")
        self.assertIsNone(obs.parse_target("hello world", parse))
        self.assertIsNone(obs.parse_target("", parse))

    def test_enrichment_merge(self):
        snap = _blocked_snapshot()
        self.assertEqual(len(snap["posts"]["items"]), 0)
        enrichment = obs.parse_enrichment(
            "captions.txt",
            "أول كابشن تجريبي #وسم\n"
            "ثاني كابشن مع رابط https://example.com/x\n"
            .encode("utf-8"))
        self.assertEqual(len(enrichment["captions"]), 2)
        self.assertEqual(enrichment["links"],
                         ["https://example.com/x"])
        merged = obs.apply_enrichment(snap, enrichment)
        self.assertEqual(len(merged["posts"]["items"]), 2)
        self.assertIn("ملف إثراء", obs.summary_card(merged))
        card41 = obs.tool_card(41, merged)["card"]
        self.assertIn("#وسم", card41)

    def test_enrichment_zip_and_json(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("data.json", json.dumps(
                [{"caption": "كابشن من أرشيف الطالب هنا",
                  "url": "https://example.org/a"}]))
        enrichment = obs.parse_enrichment("export.zip",
                                          buf.getvalue())
        self.assertEqual(enrichment["members"], 1)
        self.assertEqual(len(enrichment["captions"]), 1)
        self.assertEqual(enrichment["links"],
                         ["https://example.org/a"])

    def test_previous_comparison_signed(self):
        snap = _rich_snapshot()
        snap["previous"] = dict(obs.metrics(snap),
                                followers=900000, score51=60)
        card = obs.tool_card(60, snap)["card"]
        self.assertIn("+100,000", card)
        snap["previous"] = None
        self.assertIn("أول فحص", obs.tool_card(60, snap)["card"])

    def test_contacts_masked_in_cards(self):
        snap = _rich_snapshot()
        snap["bio"] = "mail me haris.secret@example.com or +967777123456"
        for no in (6, 56):
            card = obs.tool_card(no, snap)["card"]
            self.assertNotIn("haris.secret@", card, no)
            self.assertNotIn("777123456", card, no)

    def test_filler_absent_from_source(self):
        path = os.path.join(os.path.dirname(__file__), "..",
                            "observatory.py")
        source = open(path, encoding="utf-8").read()
        # the FORBIDDEN tuple itself names the phrases
        source = re.sub(r"FORBIDDEN_PHRASES = \(.*?\)", "",
                        source, flags=re.S)
        for bad in obs.FORBIDDEN_PHRASES:
            if bad == "؟":
                continue
            self.assertNotIn(bad, source, bad)


if __name__ == "__main__":
    unittest.main()
