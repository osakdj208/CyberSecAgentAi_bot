# -*- coding: utf-8 -*-
"""observatory — «🌐 مرصد الحساب العام» (bot v12.109).

Sixty link-only tools over ONE public account (Instagram, Facebook
or any platform the /social engine knows), a separate section
beside the two castles (50+50) and the investigator (10): it
announces «60 من 60» in its own home.

Measurement contract (measured_bot_tool_suites): one rich measured
pass per account, reused by all sixty cards — the bot's /social
engine (identity, masked contacts, XposedOrNot, handle leaks, bio
links graded by /link rules, name fingerprint, similar names),
oEmbed probes with the HTTP status as a measured value, public
profile APIs where the platform publishes them (GitHub, Bluesky,
Mastodon, Telegram preview), presence probes on ten further
platforms measured live from the build environment on 2026-12-16
(Mastodon, DEV, SoundCloud, Flickr, Patreon, Docker Hub, Hacker
News, Substack, Linktree, Kick — each discriminates an existing
handle from a missing one, or its block status is printed),
RDAP/DNS-over-HTTPS/TLS/Wayback public reads for the bio-link
domain, a public posts sample where the platform answers
(Bluesky feed, Mastodon statuses, GitHub public events, Telegram
channel preview), and local analysis. Legs run in parallel; the
bot glue caches the snapshot for 15 minutes.

Every card carries a «📏 مقاس» line with measured values (a
number, a named list, a score with its declared rule, a generated
file, or a documented blocked/empty result with its HTTP/source
status) plus its source. No card asks anything, no card is a
generic plan, and nothing promises depth later. A public link
cannot reveal private sessions, devices or account data; the
cards measure the public surface and say so with numbers. The bot
never asks for a password, session cookie or verification code.
An optional enrichment file (text/CSV/JSON/ZIP the student sends)
is merged into the measurement, never required, never refused.
"""
import csv
import difflib
import hashlib
import io
import json
import math
import os
import re
import statistics
import unicodedata
import zipfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlparse

__all__ = [
    "TOOLS", "GROUPS", "FORBIDDEN_PHRASES", "parse_target",
    "collect", "apply_enrichment", "parse_enrichment",
    "summary_card", "tool_card", "all_cards", "metrics",
    "scores", "presence_csv", "posts_csv", "identity_pdf",
    "similar_variants", "mask_username",
]

ADEN = timezone(timedelta(hours=3))

GROUPS = [
    ("أ", "هوية الصفحة العامة", 1, 10),
    ("ب", "روابط الصفحة ونطاقها", 11, 20),
    ("ج", "حضور الاسم عبر الويب", 21, 30),
    ("د", "إيقاع النشر العام", 31, 40),
    ("هـ", "محتوى الكابشنات العامة", 41, 50),
    ("و", "ملفات ودرجات ختامية", 51, 60),
]

_TOOL_NAMES = [
    # أ) هوية الصفحة العامة 1-10
    "نوع الحساب وفئته", "حالة التوثيق والخصوصية",
    "عدّادات المتابِعين والمتابَعين والمنشورات",
    "نسبة متابِعين ÷ متابَعين",
    "كثافة منشورات لكل ألف متابِع",
    "طول البايو ونسبة امتلائه",
    "لغة البايو واتجاهها", "إيموجي البايو: عدد وأنواع",
    "منشنات البايو المستخرجة", "هاشتاغات البايو",
    # ب) روابط الصفحة ونطاقها 11-20
    "عدد روابط البايو وترتيبها", "نطاقات الروابط الفريدة",
    "روابط مختصرة مكشوفة", "معاملات تتبع UTM في الروابط",
    "بروتوكول الروابط http/https", "عمر نطاق رابط البايو",
    "شهادة TLS لنطاق الرابط: انتهاء ومُصدر",
    "سجلات DNS لنطاق الرابط (A/MX/TXT)",
    "وجود SPF وDMARC لنطاق الرابط",
    "أرشفة نطاق الرابط في Wayback",
    # ج) حضور الاسم عبر الويب 21-30
    "حضور الاسم في 10 منصات إضافية",
    "تطابق اسم العرض عبر المنصات الحاضرة",
    "تطابق البايو عبر المنصات",
    "تطابق رابط الموقع عبر المنصات",
    "صورة البروفايل: أبعاد وحجم وبصمة",
    "تشابه صورة البروفايل عبر المنصات",
    "أسماء مشابهة بتحويلات حرفية جديدة",
    "نطاقات تحمل الاسم", "بريد بنمط الاسم على نطاقه (MX)",
    "ذكر الاسم في مواد مسربة عامة",
    # د) إيقاع النشر العام 31-40
    "تاريخ أحدث منشور عام",
    "وسيط الفاصل بين آخر 12 منشورًا",
    "أطول فجوة نشر في العينة",
    "توزيع النشر على أيام الأسبوع",
    "توزيع النشر على ساعات اليوم بتوقيت عدن",
    "نسبة الريلز والفيديو في العينة",
    "متوسط إعجاب العينة ووسيطه",
    "متوسط تعليقات العينة ووسيطه",
    "معدل تفاعل العينة ÷ المتابِعين",
    "أطول وأقصر كابشن في العينة",
    # هـ) محتوى الكابشنات العامة 41-50
    "هاشتاغات العينة الأكثر تكرارًا",
    "منشنات العينة الأكثر تكرارًا",
    "روابط داخل الكابشنات ونطاقاتها",
    "كلمات العينة الأعلى تكرارًا",
    "نسبة كابشنات بلا هاشتاغ وبلا منشن",
    "إيموجي الكابشنات: عدد لكل منشور",
    "لغة الكابشنات الغالبة",
    "عبارات دعوة لفعل في الكابشنات",
    "تكرار كابشنات متطابقة وشبه متطابقة",
    "ذكر أسعار وعملات في الكابشنات",
    # و) ملفات ودرجات ختامية 51-60
    "درجة اكتمال الصفحة /100",
    "درجة اتساق الهوية عبر المنصات /100",
    "درجة نشاط النشر /100", "درجة تفاعل نسبي /100",
    "درجة مخاطر روابط الصفحة /100",
    "بطاقة هوية عامة PDF", "جدول حضور CSV",
    "جدول منشورات العينة CSV",
    "بصمة فحص SHA256 وختم زمني",
    "مقارنة بفحص سابق محفوظ",
]


def _group_of(no):
    for letter, _title, lo, hi in GROUPS:
        if lo <= no <= hi:
            return letter
    return ""


TOOLS = [{"no": i + 1, "name": name, "group": _group_of(i + 1)}
         for i, name in enumerate(_TOOL_NAMES)]

# Acceptance gate (v12.108 lesson): none of these may appear in a
# card — filler, button questions, promises of later depth.
FORBIDDEN_PHRASES = (
    "لم تُجب", "أجب بالأزرار", "تعميق اختياري", "لا يظهر من رابط",
    "قريبًا", "في إصدار قادم", "سنضيف", "سيظهر لاحقًا",
    "خطة عامة", "؟",
)

PLATFORM_AR = {
    "instagram": "إنستغرام", "facebook": "فيسبوك", "x": "X",
    "tiktok": "تيك توك", "telegram": "تيليجرام",
    "youtube": "يوتيوب", "snapchat": "سناب شات",
    "github": "GitHub", "bluesky": "Bluesky",
    "roblox": "Roblox", "mastodon": "Mastodon",
    "twitch": "Twitch", "steam": "Steam",
    "discord": "Discord", "linkedin": "LinkedIn",
    "threads": "Threads", "medium": "Medium",
    "pinterest": "Pinterest", "vk": "VK", "tumblr": "Tumblr",
    "patreon": "Patreon", "quora": "Quora", "vimeo": "Vimeo",
    "reddit": "Reddit", "devto": "DEV", "soundcloud": "SoundCloud",
    "flickr": "Flickr", "dockerhub": "Docker Hub",
    "hackernews": "Hacker News", "substack": "Substack",
    "linktree": "Linktree", "kick": "Kick", "carrd": "Carrd",
    "keybase": "Keybase",
}

# Ten further presence probes (tool 21), each measured live
# 2026-12-16 from the build environment with an existing handle
# (nasa/pg) against a missing one: every leg discriminates by
# HTTP status or API body, or prints its block status.
EXTRA_PLATFORMS = (
    "mastodon", "devto", "soundcloud", "flickr", "patreon",
    "dockerhub", "hackernews", "substack", "linktree", "kick",
)

_SHORTENERS = frozenset({
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "s.id", "tiny.cc", "rebrand.ly",
    "bl.ink", "short.io", "lnkd.in", "dlvr.it", "qr.ae", "adf.ly",
    "bit.do", "shorturl.at", "v.gd", "x.co", "tr.im", "gg.gg",
    "rbgy.me", "shorte.st", "clck.ru", "u.to", "j.mp",
})

_TRACKING_PARAMS = frozenset({
    "utm_source", "utm_medium", "utm_campaign", "utm_term",
    "utm_content", "fbclid", "gclid", "igshid", "igsh", "mc_cid",
    "mc_eid", "ref_src", "ref_url", "_ga", "yclid", "msclkid",
})

_HANDLE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+")
_MENTION_RE = re.compile(r"(?<![\w.])@([A-Za-z0-9._]{2,30})")
_HASHTAG_RE = re.compile(r"#([\w\u0600-\u06FF]{2,50})")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"\+?\d[\d\s\-()]{7,}\d")
_ARABIC_RE = re.compile(r"[\u0600-\u06FF]")
_LATIN_RE = re.compile(r"[A-Za-z]")
_WORD_RE = re.compile(r"[A-Za-z\u0600-\u06FF]{3,}")
_PRICE_RE = re.compile(
    r"(?:\$|€|£|﷼|ر\.س|ريال|دولار|USD|SAR|AED|YER|EUR)\s?\d[\d,\.]*"
    r"|\d[\d,\.]*\s?(?:\$|€|£|ر\.س|ريال|دولار|USD|SAR|AED|YER|EUR)")

_CTA_PHRASES = (
    "اشترك", "تابعني", "تابعنا", "رابط في البايو", "الرابط في البايو",
    "خصم", "عرض خاص", "اطلب الآن", "اشترِ الآن", "اشتري الآن",
    "سجّل الآن", "سجل الآن", "حمّل", "حمل التطبيق", "شارك",
    "subscribe", "follow me", "link in bio", "discount", "sale",
    "buy now", "order now", "sign up", "download", "join now",
    "check the link", "shop now", "limited offer",
)

_STOPWORDS = frozenset({
    "the", "and", "for", "with", "this", "that", "from", "your",
    "you", "are", "was", "will", "have", "has", "not", "but",
    "all", "can", "our", "out", "who", "get", "one", "new",
    "في", "من", "إلى", "على", "أن", "إن", "ما", "لا", "هو",
    "هي", "مع", "هذا", "هذه", "كان", "بعد", "قبل", "عند",
    "لدى", "بين", "غير", "أي", "كل", "لم", "لن", "قد", "لقد",
})

_TWO_LEVEL_SUFFIXES = frozenset({
    "co.uk", "org.uk", "com.sa", "net.sa", "org.sa", "gov.sa",
    "com.eg", "net.eg", "com.ae", "net.ae", "com.qa", "com.kw",
    "com.om", "com.bh", "com.jo", "com.lb", "com.au", "net.au",
    "com.br", "com.mx", "co.in", "com.in", "co.jp", "com.cn",
    "com.tw", "com.hk", "co.kr", "com.tr", "com.pl", "com.ru",
    "com.ua", "co.za", "com.ng", "com.pk", "com.bd", "com.my",
    "com.sg", "com.ph", "com.vn", "co.id", "com.co", "com.pe",
    "com.ve", "com.cl", "gov.uk", "ac.uk",
})


def _s(value):
    return "" if value is None else str(value)


def _num(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    try:
        return int(str(value).replace(",", "").strip())
    except Exception:
        return None


def _fmt(value):
    if value is None:
        return "غير منشور"
    if isinstance(value, float):
        return f"{value:,.2f}".rstrip("0").rstrip(".")
    return f"{value:,}"


def mask_username(username):
    u = _s(username)
    if len(u) <= 2:
        return u[:1] + "…"
    return u[:2] + "…" + u[-1:]


def _mask_contacts(text):
    """Emails masked, phone-shaped runs hidden — raw contact
    values never print, even inside a quoted bio/caption."""
    def hide_email(m):
        local, _, domain = m.group(0).partition("@")
        return f"{local[:2]}…@{domain}"
    out = _EMAIL_RE.sub(hide_email, _s(text))

    def hide_phone(m):
        digits = re.sub(r"\D", "", m.group(0))
        return "«رقم مخفي»" if 9 <= len(digits) <= 15 else m.group(0)
    return _PHONE_RE.sub(hide_phone, out)


def _strip_html(text):
    import html as _html
    out = re.sub(r"<br\s*/?>", "\n", _s(text), flags=re.I)
    out = re.sub(r"</p\s*>", "\n", out, flags=re.I)
    out = re.sub(r"<[^>]+>", " ", out)
    out = re.sub(r"[ \t]+", " ", _html.unescape(out)).strip()
    out = re.sub(r"(?<=[\s(])@ (?=[A-Za-z0-9_])", "@", out)
    out = re.sub(r"(?<=[\s(])# (?=[\w\u0600-\u06FF])", "#", out)
    return out


def _og(body, prop):
    m = re.search(
        r'property="%s" content="([^"]*)"' % re.escape(prop),
        body or "")
    if not m:
        m = re.search(
            r'content="([^"]*)" property="%s"' % re.escape(prop),
            body or "")
    if not m:
        return ""
    import html as _html
    return _html.unescape(m.group(1)).strip()


def registrable_domain(host):
    host = _s(host).lower().strip(".")
    labels = [x for x in host.split(".") if x]
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in _TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return last_two


def _host_of(url):
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def extract_urls(texts):
    out, seen = [], set()
    for text in texts or []:
        for m in _URL_RE.findall(_s(text)):
            url = m.rstrip(".,;:!?…،؛")
            if url.lower() not in seen and len(url) <= 500:
                seen.add(url.lower())
                out.append(url)
    return out


def _emoji_list(text):
    out = []
    for ch in _s(text):
        if unicodedata.category(ch) in ("So", "Sk") or \
                ord(ch) >= 0x1F000 or ch in "❤️⭐🔥✨✅⚠️":
            out.append(ch)
    return out


def _language_mix(text):
    text = _s(text)
    ar = len(_ARABIC_RE.findall(text))
    la = len(_LATIN_RE.findall(text))
    total = ar + la
    if not total:
        return {"arabic": 0, "latin": 0, "arabic_pct": 0,
                "latin_pct": 0, "dominant": "بلا حروف مقاسة",
                "direction": "غير محدد"}
    ar_pct = round(ar * 100 / total)
    dominant = ("العربية" if ar_pct >= 60 else
                "الإنجليزية/اللاتينية" if ar_pct <= 40 else "مختلطة")
    return {"arabic": ar, "latin": la, "arabic_pct": ar_pct,
            "latin_pct": 100 - ar_pct, "dominant": dominant,
            "direction": "من اليمين لليسار" if ar >= la
            else "من اليسار لليمين"}


def _similarity(a, b):
    a, b = _s(a).strip().lower(), _s(b).strip().lower()
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a, b).ratio()


def parse_target(text, social_parse=None):
    """Link or bare @name -> {platform|None, username, url, bare}.

    A link is parsed by the bot's /social engine (injected). A
    bare @name returns platform=None; the glue resolves it by
    measured probes, never by asking."""
    raw = _s(text).strip()
    if not raw or len(raw) > 500:
        return None
    if social_parse is not None and ("/" in raw or "." in raw):
        parsed = None
        try:
            parsed = social_parse(raw)
        except Exception:
            parsed = None
        if parsed and parsed.get("handle"):
            return {"platform": parsed["platform"],
                    "username": parsed["handle"],
                    "url": parsed.get("url") or "",
                    "instance": parsed.get("instance"),
                    "bare": False}
    cand = raw.lstrip("@").strip("/").lower()
    if " " not in raw and _HANDLE_RE.match(cand):
        return {"platform": None, "username": cand, "url": "",
                "instance": None, "bare": True}
    return None


# ---------------------------------------------------------------- legs
# Every leg returns measured values plus its status; a failure is
# a documented status (HTTP code / source), never invented data.
# ``fetch(url) -> (status, body)`` is injected by the glue (the
# bot's bounded public fetch); tests inject fakes.

def _fetch_json(fetch, url):
    try:
        status, body = fetch(url)
    except Exception as exc:
        return 0, None, type(exc).__name__
    try:
        data = json.loads(body)
    except Exception:
        data = None
    return status, data, ""


def _rich_profile(platform, username, fetch, instance=None):
    """Public profile-API enrichment where the platform publishes
    one without a key. Returns {} fields + http_status."""
    out = {"http_status": None, "type": None, "category": None,
           "verified": None, "private": None, "avatar_url": "",
           "counts": {}, "created": None, "bio": "", "name": "",
           "links": [], "account_id": None, "source": ""}
    u = username
    if platform == "github":
        status, data, _e = _fetch_json(
            fetch, f"https://api.github.com/users/{u}")
        out["http_status"] = status
        out["source"] = "GitHub API العام"
        if status == 200 and isinstance(data, dict):
            out["type"] = data.get("type")
            out["name"] = data.get("name") or ""
            out["bio"] = data.get("bio") or ""
            out["avatar_url"] = data.get("avatar_url") or ""
            out["created"] = data.get("created_at")
            out["counts"] = {
                "followers": _num(data.get("followers")),
                "following": _num(data.get("following")),
                "posts": _num(data.get("public_repos")),
                "posts_label": "مستودع عام"}
            blog = _s(data.get("blog")).strip()
            if blog:
                out["links"] = [blog if "://" in blog
                                else "https://" + blog]
            if data.get("twitter_username"):
                out["category"] = ("حساب X مرتبط معلن: @"
                                   + _s(data["twitter_username"]))
    elif platform == "bluesky":
        handle = u if "." in u else u + ".bsky.social"
        status, data, _e = _fetch_json(
            fetch, "https://public.api.bsky.app/xrpc/"
            "app.bsky.actor.getProfile?actor=" + handle)
        out["http_status"] = status
        out["source"] = "Bluesky API العام"
        if status == 200 and isinstance(data, dict):
            out["name"] = data.get("displayName") or ""
            out["bio"] = data.get("description") or ""
            out["avatar_url"] = data.get("avatar") or ""
            out["created"] = data.get("createdAt")
            out["counts"] = {
                "followers": _num(data.get("followersCount")),
                "following": _num(data.get("followsCount")),
                "posts": _num(data.get("postsCount")),
                "posts_label": "منشور"}
            ver = data.get("verification") or {}
            if isinstance(ver, dict) and ver.get("verifiedStatus"):
                out["verified"] = ver["verifiedStatus"] == "valid"
            labels = data.get("labels") or []
            if labels:
                out["category"] = "وسوم منصة: " + "، ".join(
                    _s(x.get("val")) for x in labels
                    if isinstance(x, dict))[:120]
    elif platform == "mastodon":
        host = instance or "mastodon.social"
        status, data, _e = _fetch_json(
            fetch, f"https://{host}/api/v1/accounts/lookup?acct={u}")
        out["http_status"] = status
        out["source"] = f"Mastodon API العام ({host})"
        if status == 200 and isinstance(data, dict):
            out["account_id"] = _s(data.get("id")) or None
            out["name"] = data.get("display_name") or ""
            out["bio"] = _strip_html(data.get("note") or "")
            out["avatar_url"] = data.get("avatar") or ""
            out["created"] = data.get("created_at")
            out["private"] = bool(data.get("locked"))
            out["type"] = "بوت معلن" if data.get("bot") else "حساب شخصي"
            out["counts"] = {
                "followers": _num(data.get("followers_count")),
                "following": _num(data.get("following_count")),
                "posts": _num(data.get("statuses_count")),
                "posts_label": "منشور"}
            for field in data.get("fields") or []:
                if isinstance(field, dict):
                    out["links"] += extract_urls(
                        [_s(field.get("value"))])
    elif platform == "telegram":
        try:
            status, body = fetch(f"https://t.me/{u}")
        except Exception:
            status, body = 0, ""
        out["http_status"] = status
        out["source"] = "معاينة تيليجرام العامة t.me"
        if status == 200 and "tgme_page_title" in body:
            out["name"] = _og(body, "og:title")
            out["bio"] = _og(body, "og:description")
            out["avatar_url"] = _og(body, "og:image")
            m = re.search(r'tgme_page_extra">([^<]+)<', body)
            extra = m.group(1).strip() if m else ""
            subs = re.search(r"([\d\s,]+)\s*subscribers", extra)
            members = re.search(r"([\d\s,]+)\s*members", extra)
            if subs:
                out["type"] = "قناة"
                out["counts"] = {
                    "followers": _num(subs.group(1).replace(" ", "")),
                    "following": None, "posts": None,
                    "posts_label": "منشور"}
            elif members:
                out["type"] = "مجموعة"
                out["counts"] = {
                    "followers": _num(members.group(1).replace(" ", "")),
                    "following": None, "posts": None,
                    "posts_label": "منشور"}
            else:
                out["type"] = "حساب مستخدم"
    elif platform == "roblox":
        status, data, _e = _fetch_json(
            fetch, f"https://users.roblox.com/v1/users/{u}")
        out["http_status"] = status
        out["source"] = "Roblox API العام"
        if status == 200 and isinstance(data, dict):
            out["name"] = data.get("displayName") or ""
            out["bio"] = data.get("description") or ""
            out["created"] = data.get("created")
            out["category"] = ("محظور من المنصة" if data.get("isBanned")
                               else "غير محظور")
    return out


_EXTRA_URLS = {
    "mastodon": "https://mastodon.social/api/v1/accounts/lookup?acct={h}",
    "devto": "https://dev.to/{h}",
    "soundcloud": "https://soundcloud.com/{h}",
    "flickr": "https://www.flickr.com/people/{h}/",
    "patreon": "https://www.patreon.com/{h}",
    "dockerhub": "https://hub.docker.com/v2/users/{h}/",
    "hackernews": "https://hacker-news.firebaseio.com/v0/user/{h}.json",
    "substack": "https://{h}.substack.com/",
    "linktree": "https://linktr.ee/{h}",
    "kick": "https://kick.com/api/v2/channels/{h}",
    "carrd": "https://{h}.carrd.co/",
    "vk": "https://vk.com/{h}",
}

_EXTRA_PROFILE_URLS = {
    "mastodon": "https://mastodon.social/@{h}",
    "devto": "https://dev.to/{h}",
    "soundcloud": "https://soundcloud.com/{h}",
    "flickr": "https://www.flickr.com/people/{h}/",
    "patreon": "https://www.patreon.com/{h}",
    "dockerhub": "https://hub.docker.com/u/{h}",
    "hackernews": "https://news.ycombinator.com/user?id={h}",
    "substack": "https://{h}.substack.com/",
    "linktree": "https://linktr.ee/{h}",
    "kick": "https://kick.com/{h}",
    "carrd": "https://{h}.carrd.co/",
    "vk": "https://vk.com/{h}",
}


def _extra_probe(platform, handle, fetch):
    """One extra-platform presence probe -> measured row."""
    row = {"platform": platform,
           "label": PLATFORM_AR.get(platform, platform),
           "state": "unknown", "http_status": None, "name": "",
           "bio": "", "links": [], "avatar_url": "",
           "url": _EXTRA_PROFILE_URLS[platform].format(h=handle)}
    if not _HANDLE_RE.match(handle) or \
            (platform in ("substack", "carrd", "mastodon")
             and ("." in handle or "_" in handle)):
        row["note"] = "صيغة الاسم غير صالحة لهذه المنصة"
        return row
    url = _EXTRA_URLS[platform].format(h=handle)
    try:
        status, body = fetch(url)
    except Exception as exc:
        row["http_status"] = 0
        row["note"] = type(exc).__name__
        return row
    row["http_status"] = status
    if platform == "hackernews":
        if status == 200 and body.strip() == "null":
            row["state"] = "not_found"
        elif status == 200:
            try:
                data = json.loads(body)
            except Exception:
                data = None
            if isinstance(data, dict) and data.get("id"):
                row["state"] = "found"
                row["bio"] = _strip_html(data.get("about") or "")
                row["name"] = _s(data.get("id"))
                row["extra"] = f"كارما {data.get('karma')}"
        return row
    if status == 404:
        row["state"] = "not_found"
        return row
    if status != 200:
        row["note"] = f"حجب/رفض HTTP {status}"
        return row
    row["state"] = "found"
    if platform in ("mastodon", "dockerhub", "kick"):
        try:
            data = json.loads(body)
        except Exception:
            data = {}
        if platform == "mastodon":
            row["name"] = data.get("display_name") or ""
            row["bio"] = _strip_html(data.get("note") or "")
            row["avatar_url"] = data.get("avatar") or ""
            for field in data.get("fields") or []:
                if isinstance(field, dict):
                    row["links"] += extract_urls([_s(field.get("value"))])
        elif platform == "dockerhub":
            row["name"] = data.get("full_name") or ""
            row["avatar_url"] = data.get("gravatar_url") or ""
            row["bio"] = data.get("company") or ""
        else:
            user = data.get("user") or {}
            row["name"] = user.get("username") or ""
            row["bio"] = user.get("bio") or ""
            row["avatar_url"] = user.get("profile_pic") or ""
            row["extra"] = f"متابِعون {data.get('followers_count')}"
    else:
        row["name"] = _og(body, "og:title")
        row["bio"] = _og(body, "og:description")
        row["avatar_url"] = _og(body, "og:image")
    row["links"] = list(dict.fromkeys(
        row["links"] + extract_urls([row["bio"]])))
    return row


def similar_variants(handle):
    """NEW transform family (tool 27) — deliberately disjoint
    from the /social similar set (handle+_, _+handle, handle+.,
    handle+1, handle+123, the/real+handle, _<->.): leet swaps,
    middle dot/dash insertion, dash<->underscore, doubled tail,
    vowel removal. Returns [(variant, transform_ar)]."""
    h = _s(handle).lower()
    out = []

    def add(variant, label):
        if variant and variant != h and len(variant) <= 64 and \
                _HANDLE_RE.match(variant) and \
                variant not in [v for v, _ in out]:
            out.append((variant, label))

    leet = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5",
            "t": "7", "l": "1"}
    swapped = "".join(leet.get(c, c) for c in h)
    if swapped != h:
        add(swapped, "ليت كامل")
    for i, c in enumerate(h):
        if c in leet:
            add(h[:i] + leet[c] + h[i + 1:], "ليت حرف واحد")
            break
    if len(h) >= 4:
        mid = len(h) // 2
        if h[mid - 1].isalnum() and h[mid].isalnum():
            add(h[:mid] + "." + h[mid:], "نقطة وسطية")
            add(h[:mid] + "-" + h[mid:], "شرطة وسطية")
            add(h[:mid] + "_" + h[mid:], "شرطة سفلية وسطية")
    if "_" in h:
        add(h.replace("_", "-"), "سفلية إلى شرطة")
    if "-" in h:
        add(h.replace("-", "_"), "شرطة إلى سفلية")
    if h and h[-1].isalpha():
        add(h + h[-1], "مضاعفة الحرف الأخير")
    devoweled = re.sub(r"[aeiou]", "", h)
    if len(devoweled) >= 3:
        add(devoweled, "حذف الحروف المتحركة")
    add(h + "official", "لاحقة official")
    return out[:8]


def _posts_leg(platform, username, fetch, rich, http_status):
    """Public posts sample (tools 31-50) where the platform
    answers without a key; otherwise a documented block."""
    out = {"state": "blocked", "http_status": http_status,
           "source": "", "items": [], "note": ""}
    u = username
    if platform == "bluesky":
        handle = u if "." in u else u + ".bsky.social"
        status, data, _e = _fetch_json(
            fetch, "https://public.api.bsky.app/xrpc/"
            "app.bsky.feed.getAuthorFeed?actor=" + handle +
            "&limit=12&filter=posts_no_replies")
        out["http_status"] = status
        out["source"] = "Bluesky API العام (getAuthorFeed)"
        if status == 200 and isinstance(data, dict):
            for entry in data.get("feed") or []:
                post = entry.get("post") or {}
                record = post.get("record") or {}
                embed = post.get("embed") or {}
                etype = _s(embed.get("$type"))
                kind = ("فيديو" if "video" in etype else
                        "صورة" if "images" in etype else
                        "رابط" if "external" in etype else
                        "اقتباس" if "record" in etype else "نص")
                rkey = _s(post.get("uri")).rsplit("/", 1)[-1]
                out["items"].append({
                    "ts": record.get("createdAt"),
                    "text": record.get("text") or "",
                    "likes": _num(post.get("likeCount")),
                    "comments": _num(post.get("replyCount")),
                    "views": None, "kind": kind,
                    "url": f"https://bsky.app/profile/{handle}"
                           f"/post/{rkey}"})
    elif platform == "mastodon":
        host = "mastodon.social"
        account_id = rich.get("account_id")
        if account_id:
            status, data, _e = _fetch_json(
                fetch, f"https://{host}/api/v1/accounts/"
                f"{account_id}/statuses?limit=12"
                "&exclude_replies=true&exclude_reblogs=true")
            out["http_status"] = status
            out["source"] = f"Mastodon API العام ({host})"
            if status == 200 and isinstance(data, list):
                for st in data:
                    media = st.get("media_attachments") or []
                    kinds = [_s(m.get("type")) for m in media
                             if isinstance(m, dict)]
                    kind = ("فيديو" if any(k in ("video", "gifv")
                                           for k in kinds) else
                            "صورة" if kinds else "نص")
                    out["items"].append({
                        "ts": st.get("created_at"),
                        "text": _strip_html(st.get("content") or ""),
                        "likes": _num(st.get("favourites_count")),
                        "comments": _num(st.get("replies_count")),
                        "views": None, "kind": kind,
                        "url": st.get("url") or ""})
        else:
            out["note"] = "تعذّر جلب معرّف الحساب من واجهة المنصة"
    elif platform == "github":
        status, data, _e = _fetch_json(
            fetch, f"https://api.github.com/users/{u}"
            "/events/public?per_page=12")
        out["http_status"] = status
        out["source"] = "GitHub API العام (أحداث علنية)"
        if status == 200 and isinstance(data, list):
            for ev in data:
                payload = ev.get("payload") or {}
                text = ""
                commits = payload.get("commits") or []
                if commits and isinstance(commits[0], dict):
                    text = _s(commits[0].get("message"))
                repo = (ev.get("repo") or {}).get("name") or ""
                out["items"].append({
                    "ts": ev.get("created_at"),
                    "text": text or f"{ev.get('type')} في {repo}",
                    "likes": None, "comments": None,
                    "views": None, "kind": _s(ev.get("type")),
                    "url": f"https://github.com/{repo}" if repo else ""})
    elif platform == "telegram":
        try:
            status, body = fetch(f"https://t.me/s/{u}")
        except Exception:
            status, body = 0, ""
        out["http_status"] = status
        out["source"] = "معاينة القناة العامة t.me/s"
        blocks = re.split(r'tgme_widget_message_wrap', body)[1:]
        for block in blocks[-12:]:
            date_m = re.search(r'<time datetime="([^"]+)"', block)
            text_m = re.search(
                r'tgme_widget_message_text[^>]*>(.*?)</div>',
                block, re.S)
            views_m = re.search(
                r'tgme_widget_message_views">([^<]+)<', block)
            link_m = re.search(
                r'tgme_widget_message_date" href="([^"]+)"', block)
            views = None
            if views_m:
                raw = views_m.group(1).strip().replace(" ", "")
                mult = 1
                if raw.endswith(("K", "k")):
                    mult, raw = 1000, raw[:-1]
                elif raw.endswith(("M", "m")):
                    mult, raw = 1000000, raw[:-1]
                base = _num(raw.replace(",", ""))
                if base is None:
                    try:
                        base = float(raw)
                    except Exception:
                        base = None
                views = int(base * mult) if base is not None else None
            kind = ("فيديو" if "tgme_widget_message_video" in block
                    else "صورة" if "tgme_widget_message_photo" in block
                    else "نص")
            out["items"].append({
                "ts": date_m.group(1) if date_m else None,
                "text": _strip_html(text_m.group(1)) if text_m else "",
                "likes": None, "comments": None, "views": views,
                "kind": kind,
                "url": link_m.group(1) if link_m else ""})
        if not out["items"]:
            out["note"] = ("لا معاينة منشورات عامة لهذا الاسم "
                           "(حساب مستخدم لا قناة، أو قناة خاصة)")
    else:
        out["source"] = "قياس المنصة العام"
        out["note"] = ("المنصة لا تنشر عينة منشورات قابلة للقياس "
                       "من رابط عام بلا مفتاح API")
    if out["items"]:
        out["state"] = "ok"
    elif out["state"] == "blocked" and not out["note"]:
        out["note"] = "العينة العامة فارغة في القياس"
        out["state"] = "empty"
    return out


def _domain_legs(domain, deps):
    """RDAP age, TLS certificate, DNS A/MX/TXT, SPF/DMARC and
    Wayback for the primary bio-link domain. All public reads;
    every failure keeps its status."""
    out = {"domain": domain, "rdap": None, "rdap_status": None,
           "tls": None, "dns": {}, "spf": None, "dmarc": None,
           "wayback": None}
    if not domain:
        return out
    fetch = deps["fetch"]
    from concurrent.futures import ThreadPoolExecutor

    def leg_rdap():
        return _domain_rdap_leg(domain, deps)

    def leg_tls():
        return _domain_tls_leg(domain, deps)

    def leg_dns():
        return _domain_dns_leg(domain, deps)

    def leg_wayback():
        return _domain_wayback_leg(domain, deps)

    with ThreadPoolExecutor(max_workers=4) as ex:
        f_rdap = ex.submit(leg_rdap)
        f_tls = ex.submit(leg_tls)
        f_dns = ex.submit(leg_dns)
        f_wb = ex.submit(leg_wayback)
        rdap, rdap_status = f_rdap.result()
        tls = f_tls.result()
        dns, spf, dmarc = f_dns.result()
        wayback = f_wb.result()
    out.update({"rdap": rdap, "rdap_status": rdap_status,
                "tls": tls, "dns": dns, "spf": spf,
                "dmarc": dmarc, "wayback": wayback})
    return out


def _domain_rdap_leg(domain, deps):
    fetch = deps["fetch"]
    rdap = None
    rdap_status = None
    if deps.get("rdap"):
        try:
            rdap = deps["rdap"](domain)
        except Exception:
            rdap = None
    if not rdap:
        for url in (f"https://rdap.org/domain/{domain}",
                    "https://rdap.verisign.com/com/v1/domain/"
                    + domain):
            status, data, _e = _fetch_json(fetch, url)
            rdap_status = status
            if status == 200 and isinstance(data, dict) and \
                    not data.get("errorCode"):
                rdap = {}
                for ev in data.get("events") or []:
                    if ev.get("eventAction") == "registration":
                        rdap["created"] = _s(ev.get("eventDate"))[:10]
                    elif ev.get("eventAction") == "expiration":
                        rdap["expires"] = _s(ev.get("eventDate"))[:10]
                for ent in data.get("entities") or []:
                    if "registrar" in (ent.get("roles") or []):
                        vcard = ent.get("vcardArray") or []
                        if len(vcard) > 1 and isinstance(vcard[1], list):
                            for item in vcard[1]:
                                if item and item[0] == "fn" and \
                                        len(item) > 3:
                                    rdap["registrar"] = _s(item[3])[:100]
                        break
                if rdap:
                    break
    return rdap, rdap_status


def _domain_tls_leg(domain, deps):
    fetch = deps["fetch"]
    # TLS: direct handshake (injected) with crt.sh public-log
    # fallback, source declared either way.
    tls = None
    if deps.get("tls"):
        try:
            tls = deps["tls"](domain)
        except Exception:
            tls = None
    if not tls or not tls.get("not_after"):
        cert = None
        if deps.get("cert"):
            try:
                cert = deps["cert"](domain)
            except Exception:
                cert = None
        if not cert or not cert.get("not_after"):
            st4, data4, _e4 = _fetch_json(
                fetch, "https://api.certspotter.com/v1/issuances"
                "?domain=" + domain
                + "&include_subdomains=false&expand=issuer")
            if st4 == 200 and isinstance(data4, list) and data4:
                latest = max(data4,
                             key=lambda e: e.get("not_before") or "")
                issuer = latest.get("issuer") or {}
                cert = {
                    "not_after": _s(latest.get("not_after"))[:10],
                    "issuer": _s(issuer.get("name"))[:100],
                    "source": "سجلات الشفافية العامة CertSpotter"}
        if not cert or not cert.get("not_after"):
            st3, data3, _e3 = _fetch_json(
                fetch, "https://crt.sh/?q=" + domain
                + "&output=json")
            if st3 == 200 and isinstance(data3, list) and data3:
                latest = max(data3,
                             key=lambda e: e.get("not_before") or "")
                cert = {"not_after": _s(latest.get("not_after"))[:10],
                        "issuer": _s(latest.get("issuer_name"))[:100]}
        if cert and cert.get("not_after"):
            tls = {"not_after": cert["not_after"],
                   "issuer": cert.get("issuer") or "",
                   "source": cert.get("source") or
                   "سجلات الشفافية العامة crt.sh",
                   "handshake": (tls or {}).get("status")}
        elif tls is None:
            tls = {"status": "failed"}
    return tls


def _domain_dns_leg(domain, deps):
    out = {"dns": {}, "spf": None, "dmarc": None}
    # DNS over HTTPS (injected _doh_query shape)
    doh = deps.get("doh")
    if doh:
        for rtype in ("A", "MX", "TXT"):
            try:
                out["dns"][rtype] = doh(domain, rtype)
            except Exception:
                out["dns"][rtype] = None
        txts = out["dns"].get("TXT")
        if txts is None:
            out["spf"] = None
        else:
            joined = []
            for item in txts:
                chunks = re.findall(r'"([^"]*)"', item)
                joined.append("".join(chunks) if chunks else item)
            out["dns"]["TXT"] = joined
            spf = [t for t in joined
                   if t.lower().startswith("v=spf1")]
            out["spf"] = spf[0][:160] if spf else ""
        try:
            dmarc_raw = doh(f"_dmarc.{domain}", "TXT")
        except Exception:
            dmarc_raw = None
        if dmarc_raw is None:
            out["dmarc"] = None
        else:
            joined = []
            for item in dmarc_raw:
                chunks = re.findall(r'"([^"]*)"', item)
                joined.append("".join(chunks) if chunks else item)
            dm = [t for t in joined
                  if t.lower().startswith("v=dmarc1")]
            out["dmarc"] = dm[0][:160] if dm else ""
    return out["dns"], out["spf"], out["dmarc"]


def _domain_wayback_leg(domain, deps):
    fetch = deps["fetch"]
    out = {"wayback": None}
    # Wayback CDX: first/last snapshot + distinct-day count
    status, data, _e = _fetch_json(
        fetch, "https://web.archive.org/cdx/search/cdx?url="
        + domain + "&output=json&fl=timestamp"
        "&collapse=timestamp:8&limit=2000")
    if status == 200 and isinstance(data, list) and len(data) > 1:
        stamps = [row[0] for row in data[1:]
                  if isinstance(row, list) and row]
        if stamps:
            out["wayback"] = {
                "first": stamps[0][:8], "last": stamps[-1][:8],
                "days": len(stamps), "http_status": status}
    if out["wayback"] is None:
        # availability API fallback: first/last snapshot measured,
        # distinct-day count declared unmeasured
        first = last = None
        for stamp in ("19960101", "29990101"):
            st2, data2, _e2 = _fetch_json(
                fetch, "https://archive.org/wayback/available?url="
                + domain + "&timestamp=" + stamp)
            snap = ((data2 or {}).get("archived_snapshots") or {}) \
                .get("closest") or {}
            ts = _s(snap.get("timestamp"))[:8]
            if st2 == 200 and ts:
                if stamp.startswith("1996"):
                    first = ts
                else:
                    last = ts
        if first or last:
            out["wayback"] = {"first": first or last,
                              "last": last or first,
                              "days": None, "http_status": status}
        else:
            out["wayback"] = {"http_status": status, "days": 0}
    return out["wayback"]


def _avatar_measure(url, fetch_bytes):
    """Avatar bytes -> dims/size/SHA256 + 8x8 average hash."""
    if not url or not _s(url).startswith("http"):
        return {}
    try:
        data = fetch_bytes(url)
    except Exception:
        return {}
    if not data:
        return {}
    out = {"url": url, "bytes": len(data),
           "sha256": hashlib.sha256(data).hexdigest(),
           "width": None, "height": None, "ahash": None}
    try:
        from PIL import Image
        img = Image.open(io.BytesIO(data))
        out["width"], out["height"] = img.size
        small = img.convert("L").resize((8, 8))
        pixels = list(small.getdata())
        avg = sum(pixels) / len(pixels)
        bits = "".join("1" if p >= avg else "0" for p in pixels)
        out["ahash"] = f"{int(bits, 2):016x}"
    except Exception:
        pass
    return out


def _ahash_similarity(a, b):
    if not a or not b:
        return None
    try:
        dist = bin(int(a, 16) ^ int(b, 16)).count("1")
    except Exception:
        return None
    return round((64 - dist) * 100 / 64)


_COUNT_LABELS = {
    "متابِعون": "followers", "متابعون": "followers",
    "يتابع": "following", "متابَعون": "following",
    "منشور": "posts", "منشورات": "posts",
    "مستودع عام": "posts",
}


def collect(target, deps, now=None):
    """One rich measured pass -> snapshot dict reused by all 60
    cards. ``deps`` (injected by the glue, faked in tests):
    measured_public(platform, username), identity(platform,
    handle), fetch(url)->(status, body), fetch_bytes(url)->bytes,
    doh(name, rtype), rdap(domain), cert(domain), tls(host),
    link_flags(url), profile_url(platform, handle),
    fingerprint_platforms, closed_reasons."""
    from concurrent.futures import ThreadPoolExecutor
    now = now or datetime.now(timezone.utc)
    platform = target["platform"]
    username = _s(target["username"]).lstrip("@")
    fetch = deps["fetch"]

    def leg_public():
        try:
            return deps["measured_public"](platform, username)
        except Exception:
            return {}

    def leg_rich():
        try:
            return _rich_profile(platform, username, fetch,
                                 target.get("instance"))
        except Exception:
            return {"http_status": 0, "counts": {}, "links": []}

    def leg_extra():
        plats = [p for p in EXTRA_PLATFORMS if p != platform]
        if platform == "mastodon":
            plats = plats + ["vk"]
        plats = plats[:10]
        with ThreadPoolExecutor(max_workers=10) as ex:
            return list(ex.map(
                lambda p: _extra_probe(p, username, fetch), plats))

    def leg_similar():
        variants = similar_variants(username)
        rows = []
        closed = deps.get("closed_reasons") or {}
        if platform in closed or username.isdigit():
            return [{"handle": v, "transform": t,
                     "state": "unknown",
                     "note": closed.get(platform,
                                        "معرّف رقمي لا اسم")}
                    for v, t in variants]
        def probe(item):
            variant, label = item
            try:
                ident = deps["identity"](platform, variant)
                state = ident.get("state") or "unknown"
            except Exception:
                state = "unknown"
            return {"handle": variant, "transform": label,
                    "state": state,
                    "similarity": round(
                        _similarity(username, variant) * 100)}
        with ThreadPoolExecutor(max_workers=8) as ex:
            rows = list(ex.map(probe, variants))
        return rows

    def leg_name_domains():
        base = re.sub(r"[^a-z0-9-]", "", username.lower())
        rows = []
        if len(base) < 3 or not deps.get("doh"):
            return rows
        def probe(tld):
            domain = f"{base}.{tld}"
            try:
                ns = deps["doh"](domain, "NS")
                a = deps["doh"](domain, "A")
            except Exception:
                ns = a = None
            if ns is None and a is None:
                state = "unknown"
            elif ns or a:
                state = "found"
            else:
                state = "not_found"
            return {"domain": domain, "state": state,
                    "ns": (ns or [])[:3], "a": (a or [])[:3]}
        with ThreadPoolExecutor(max_workers=6) as ex:
            rows = list(ex.map(probe,
                               ("com", "net", "io", "org", "co", "me")))
        return rows

    with ThreadPoolExecutor(max_workers=5) as ex:
        f_public = ex.submit(leg_public)
        f_rich = ex.submit(leg_rich)
        f_extra = ex.submit(leg_extra)
        f_similar = ex.submit(leg_similar)
        f_domains = ex.submit(leg_name_domains)
        public = f_public.result() or {}
        rich = f_rich.result() or {}
        extra = f_extra.result() or []
        similar_new = f_similar.result() or []
        name_domains = f_domains.result() or []

    profile = public.get("profile") or {}
    name = public.get("name") or rich.get("name") or ""
    bio = public.get("bio") or rich.get("bio") or \
        profile.get("bio") or ""
    bio = re.sub(r"(?<=[\s(])@ (?=[A-Za-z0-9_])", "@", bio)
    bio = re.sub(r"(?<=[\s(])# (?=[\w\u0600-\u06FF])", "#", bio)
    texts = list(public.get("texts") or [])
    if bio and bio not in texts:
        texts.append(bio)
    counts = {"followers": None, "following": None, "posts": None,
              "posts_label": "منشور"}
    for label, value in profile.get("counts") or []:
        key = _COUNT_LABELS.get(_s(label))
        if key and counts[key] is None:
            counts[key] = _num(value)
            if key == "posts":
                counts["posts_label"] = _s(label)
    for key in ("followers", "following", "posts"):
        if counts[key] is None and (rich.get("counts") or {}).get(key) \
                is not None:
            counts[key] = rich["counts"][key]
    if (rich.get("counts") or {}).get("posts_label"):
        counts["posts_label"] = rich["counts"]["posts_label"]

    # bio links: /social graded links + rich profile links + URLs
    # measured in public texts, deduped in order
    own_hosts = {
        "instagram": {"instagram.com"},
        "facebook": {"facebook.com", "fb.com"},
        "x": {"x.com", "twitter.com"},
        "tiktok": {"tiktok.com"}, "telegram": {"t.me"},
        "youtube": {"youtube.com"}, "github": {"github.com"},
        "bluesky": {"bsky.app"}, "twitch": {"twitch.tv"},
        "steam": {"steamcommunity.com"},
        "mastodon": {target.get("instance") or "mastodon.social"},
    }.get(platform, set())
    link_rows, seen = [], set()
    graded = {x.get("url"): x for x in public.get("bio_links") or []}
    candidates = [x.get("url") for x in public.get("bio_links") or []]
    candidates += list(rich.get("links") or [])
    candidates += list(profile.get("links") or [])
    candidates += extract_urls(texts)
    for url in candidates:
        url = _s(url).strip()
        if not url or url.lower() in seen or len(url) > 500:
            continue
        if "://" not in url:
            url = "https://" + url
        host = _host_of(url)
        if "." not in host or registrable_domain(host) in own_hosts:
            continue
        seen.add(url.lower())
        flags = (graded.get(url) or {}).get("flags")
        worst = (graded.get(url) or {}).get("worst")
        if flags is None and deps.get("link_flags"):
            try:
                flags = deps["link_flags"](url)
            except Exception:
                flags = []
            levels = {f.get("level") for f in flags or []}
            worst = ("high" if "high" in levels else
                     "warn" if "warn" in levels else
                     "info" if "info" in levels else "ok")
        try:
            params = [k for k, _v in parse_qsl(urlparse(url).query)]
        except Exception:
            params = []
        link_rows.append({
            "url": url, "host": host,
            "domain": registrable_domain(host),
            "scheme": urlparse(url).scheme or "https",
            "shortener": host in _SHORTENERS or
            registrable_domain(host) in _SHORTENERS,
            "tracking": [p for p in params
                         if p.lower() in _TRACKING_PARAMS],
            "params": params, "flags": flags or [],
            "worst": worst or "ok"})
        if len(link_rows) >= 10:
            break

    primary_domain = link_rows[0]["domain"] if link_rows else ""
    # cross-platform detail for present platforms (tools 22-26)
    fingerprint = public.get("fingerprint") or {}
    cross = []
    present_fp = [p for p, s in fingerprint.items() if s == "found"]
    present_extra = [r for r in extra if r["state"] == "found"]

    def cross_row_fp(plat):
        handle = username
        if plat == "bluesky" and "." not in handle:
            handle = handle + ".bsky.social"
        try:
            ident = deps["identity"](plat, handle)
        except Exception:
            ident = {}
        prof = ident.get("profile") or {}
        try:
            rich_x = _rich_profile(plat, handle, fetch)
        except Exception:
            rich_x = {}
        links = list(prof.get("links") or []) + \
            list(rich_x.get("links") or []) + \
            extract_urls(ident.get("texts") or [])
        avatar_url = rich_x.get("avatar_url") or ""
        name = ident.get("name") or rich_x.get("name") or ""
        if plat == "github" and not avatar_url:
            avatar_url = f"https://github.com/{username}.png?size=128"
        if deps.get("oembed") and plat in (
                "instagram", "facebook", "x", "tiktok"):
            try:
                _st, author, thumb = deps["oembed"](
                    plat, deps["profile_url"](plat, username))
                name = name or author or ""
                avatar_url = avatar_url or thumb or ""
            except Exception:
                pass
        return {"platform": plat,
                "label": PLATFORM_AR.get(plat, plat),
                "name": name,
                "bio": prof.get("bio") or rich_x.get("bio") or "",
                "links": list(dict.fromkeys(links)),
                "avatar_url": avatar_url,
                "url": deps["profile_url"](plat, username)
                if deps.get("profile_url") else ""}

    with ThreadPoolExecutor(max_workers=10) as ex:
        f_domain = ex.submit(_domain_legs, primary_domain, deps) \
            if primary_domain else None
        f_posts = ex.submit(_posts_leg, platform, username, fetch,
                            rich, public.get("http_status"))
        cross = list(ex.map(cross_row_fp, present_fp[:8]))
        domain_legs = f_domain.result() if f_domain else \
            _domain_legs("", deps)
        posts = f_posts.result()
    for row in present_extra:
        cross.append({"platform": row["platform"],
                      "label": row["label"], "name": row["name"],
                      "bio": row["bio"], "links": row["links"],
                      "avatar_url": row["avatar_url"],
                      "url": row["url"]})
    cross = cross[:12]

    # avatar measurement: target + cross (parallel, capped)
    avatar = dict(public.get("avatar") or {})
    if not avatar.get("sha256") and rich.get("avatar_url"):
        avatar = _avatar_measure(rich["avatar_url"],
                                 deps["fetch_bytes"])
    elif rich.get("avatar_url") and not avatar.get("url"):
        avatar["url"] = rich["avatar_url"]
    if avatar.get("url") and not avatar.get("ahash"):
        measured = _avatar_measure(avatar["url"],
                                   deps["fetch_bytes"])
        for key, value in measured.items():
            avatar.setdefault(key, value)
            if key == "ahash":
                avatar[key] = value

    def cross_avatar(row):
        if row.get("avatar_url"):
            row["avatar"] = _avatar_measure(row["avatar_url"],
                                            deps["fetch_bytes"])
        else:
            row["avatar"] = {}
        return row
    with ThreadPoolExecutor(max_workers=8) as ex:
        cross = list(ex.map(cross_avatar, cross))

    # MX for the name-pattern mail leg (tool 29)
    mx_domain = primary_domain or (
        re.sub(r"[^a-z0-9-]", "", username.lower()) + ".com"
        if len(username) >= 3 else "")
    mx_rows, mx_state = [], "unknown"
    if mx_domain and deps.get("doh"):
        try:
            mx = deps["doh"](mx_domain, "MX")
        except Exception:
            mx = None
        if mx is None:
            mx_state = "unknown"
        elif mx:
            mx_state, mx_rows = "found", mx[:5]
        else:
            mx_state = "not_found"

    state = public.get("state") or "unknown"
    http_status = public.get("http_status")
    if state == "unknown" and rich.get("http_status") == 200 and \
            (rich.get("name") or rich.get("counts")):
        state = "found"
    if http_status is None:
        http_status = rich.get("http_status")
    snapshot = {
        "target": {"platform": platform, "username": username,
                   "url": target.get("url") or
                   (deps["profile_url"](platform, username)
                    if deps.get("profile_url") else ""),
                   "label": PLATFORM_AR.get(platform, platform),
                   "bare": bool(target.get("bare")),
                   "resolution": target.get("resolution") or ""},
        "state": state,
        "http_status": http_status,
        "source": public.get("source") or "قياس عام مباشر",
        "name": name, "bio": bio, "texts": texts,
        "type": rich.get("type"), "category": rich.get("category"),
        "verified": rich.get("verified"),
        "private": rich.get("private"),
        "created": profile.get("created") or rich.get("created"),
        "banned": bool(profile.get("banned")),
        "extra_lines": list(profile.get("extra") or []),
        "counts": counts, "raw_counts": profile.get("counts") or [],
        "bio_links": link_rows, "primary_domain": primary_domain,
        "domain_legs": domain_legs,
        "fingerprint": fingerprint, "extra_presence": extra,
        "cross": cross, "avatar": avatar,
        "similar": public.get("similar") or [],
        "similar_new": similar_new, "name_domains": name_domains,
        "mx": {"domain": mx_domain, "state": mx_state,
               "records": mx_rows},
        "contacts": public.get("contacts") or {},
        "xon": public.get("xon"),
        "leaks": public.get("leaks") or {"typed": 0, "plain": 0},
        "leaks_detail": public.get("leaks_detail") or {},
        "username_analysis": public.get("username_analysis") or {},
        "posts": posts, "enrichment": None, "previous": None,
        "checked_at": now.astimezone(ADEN).strftime(
            "%Y-%m-%d %H:%M") + " بتوقيت عدن",
        "now_ts": now.timestamp(),
    }
    snapshot["fingerprint_hash"] = _snapshot_hash(snapshot)
    return snapshot


def _snapshot_hash(snapshot):
    core = {k: snapshot.get(k) for k in (
        "target", "state", "name", "bio", "counts", "bio_links",
        "fingerprint", "similar_new", "leaks", "checked_at")}
    core["extra"] = [(r["platform"], r["state"])
                     for r in snapshot.get("extra_presence") or []]
    core["posts"] = [(p.get("ts"), p.get("url"))
                     for p in (snapshot.get("posts") or {})
                     .get("items") or []]
    return hashlib.sha256(json.dumps(
        core, ensure_ascii=False, sort_keys=True,
        default=str).encode()).hexdigest()


# ---------------------------------------------------------------- enrichment
def parse_enrichment(filename, data):
    """Optional student file -> measured enrichment dict. Text,
    CSV, JSON and ZIP (text members) are parsed in memory; the
    raw file is never stored by the caller. Counts are measured,
    captions/texts/links extracted — nothing invented."""
    name = _s(filename).lower()
    out = {"kind": "ملف", "texts": [], "captions": [], "links": [],
           "bytes": len(data or b""), "members": 0}
    if not data:
        return out
    texts = []
    if name.endswith(".zip") or data[:2] == b"PK":
        out["kind"] = "أرشيف ZIP"
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist()[:200]:
                    if info.is_dir() or info.file_size > 2_000_000:
                        continue
                    if not info.filename.lower().endswith(
                            (".txt", ".csv", ".json", ".md")):
                        continue
                    try:
                        raw = zf.read(info.filename)
                    except Exception:
                        continue
                    out["members"] += 1
                    texts.append(raw.decode("utf-8", "replace"))
        except Exception:
            pass
    else:
        out["kind"] = ("CSV" if name.endswith(".csv") else
                       "JSON" if name.endswith(".json") else "نصي")
        out["members"] = 1
        texts.append(data.decode("utf-8", "replace"))
    captions, links = [], []
    for text in texts:
        links += extract_urls([text])
        stripped = text.strip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(stripped)
            except Exception:
                parsed = None
            if parsed is not None:
                _harvest_json(parsed, captions, links)
                continue
        for line in text.splitlines():
            line = line.strip().strip(",")
            if len(line) >= 8:
                captions.append(line[:500])
    out["captions"] = list(dict.fromkeys(captions))[:60]
    out["links"] = list(dict.fromkeys(links))[:30]
    out["texts"] = [t[:2000] for t in texts if t.strip()][:10]
    return out


def _harvest_json(node, captions, links, depth=0):
    if depth > 6 or len(captions) > 80:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            if key.lower() in ("caption", "text", "title",
                               "description", "bio") and \
                    isinstance(value, str) and len(value) >= 8:
                captions.append(value[:500])
            elif key.lower() in ("url", "link", "href") and \
                    isinstance(value, str) and \
                    value.startswith("http"):
                links.append(value)
            else:
                _harvest_json(value, captions, links, depth + 1)
    elif isinstance(node, list):
        for item in node[:200]:
            _harvest_json(item, captions, links, depth + 1)


def apply_enrichment(snapshot, enrichment):
    """Merge a parsed enrichment file into a snapshot copy:
    captions join the posts sample (undated, source declared),
    links join bio links, counts printed on the summary."""
    if not enrichment:
        return snapshot
    snapshot["enrichment"] = {
        "kind": enrichment.get("kind") or "ملف",
        "bytes": enrichment.get("bytes") or 0,
        "members": enrichment.get("members") or 0,
        "captions": len(enrichment.get("captions") or []),
        "links": len(enrichment.get("links") or []),
        "texts": len(enrichment.get("texts") or [])}
    existing = {_s(p.get("text")) for p in
                snapshot["posts"]["items"]}
    for caption in enrichment.get("captions") or []:
        if caption not in existing:
            snapshot["posts"]["items"].append({
                "ts": None, "text": caption, "likes": None,
                "comments": None, "views": None,
                "kind": "من ملف الإثراء", "url": ""})
    if snapshot["posts"]["items"] and \
            snapshot["posts"]["state"] != "ok":
        snapshot["posts"]["state"] = "ok"
        snapshot["posts"]["note"] = (
            "العينة من ملف الإثراء الذي أرسله الطالب؛ "
            "قياس المنصة المباشر: " +
            (snapshot["posts"].get("note") or "محجوب"))
    seen = {x["url"].lower() for x in snapshot["bio_links"]}
    for url in enrichment.get("links") or []:
        if url.lower() in seen or len(snapshot["bio_links"]) >= 10:
            continue
        host = _host_of(url)
        snapshot["bio_links"].append({
            "url": url, "host": host,
            "domain": registrable_domain(host),
            "scheme": urlparse(url).scheme or "https",
            "shortener": host in _SHORTENERS,
            "tracking": [], "params": [], "flags": [],
            "worst": "ok", "from_enrichment": True})
    snapshot["fingerprint_hash"] = _snapshot_hash(snapshot)
    return snapshot


# ---------------------------------------------------------------- analysis
def _parse_ts(value):
    if not value:
        return None
    try:
        text = _s(value).replace("Z", "+00:00")
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _dated_posts(snapshot):
    items = []
    for post in snapshot["posts"]["items"]:
        dt = _parse_ts(post.get("ts"))
        if dt:
            items.append((dt, post))
    return sorted(items, key=lambda x: x[0], reverse=True)


def _caption_texts(snapshot):
    return [_s(p.get("text")) for p in snapshot["posts"]["items"]
            if _s(p.get("text")).strip()]


def _posts_blocked_line(snapshot):
    posts = snapshot["posts"]
    status = posts.get("http_status")
    return (f"عينة المنشورات محجوبة القياس"
            + (f" (HTTP {status})" if status is not None else "")
            + f" — {posts.get('note') or 'لا بيانات عامة'} · "
            f"المصدر: {posts.get('source') or 'قياس المنصة العام'}")


def _state_ar(state):
    return {"found": "حاضر", "not_found": "غائب",
            "unknown": "محجوب القياس"}.get(state, "محجوب القياس")


def _presence_rows(snapshot):
    rows = []
    target = snapshot["target"]
    rows.append({"platform": target["platform"],
                 "label": target["label"],
                 "state": snapshot["state"],
                 "http_status": snapshot.get("http_status"),
                 "name": snapshot.get("name") or "",
                 "url": target.get("url") or ""})
    for plat, state in sorted(
            (snapshot.get("fingerprint") or {}).items()):
        rows.append({"platform": plat,
                     "label": PLATFORM_AR.get(plat, plat),
                     "state": state, "http_status": None,
                     "name": "", "url": ""})
    for row in snapshot.get("extra_presence") or []:
        rows.append({"platform": row["platform"],
                     "label": row["label"], "state": row["state"],
                     "http_status": row.get("http_status"),
                     "name": row.get("name") or "",
                     "url": row.get("url") or ""})
    return rows


def scores(snapshot):
    """Tools 51-55: declared-rule scores -> {no: (score, parts)}
    where parts are (label, points, cap) measured components."""
    out = {}
    # 51 completeness
    parts = []
    def add51(label, pts, cap):
        parts.append((label, max(0, min(cap, pts)), cap))
    add51("اسم عرض منشور", 15 if snapshot.get("name") else 0, 15)
    bio_len = len(snapshot.get("bio") or "")
    add51("بايو منشور", 15 if bio_len >= 20 else
          8 if bio_len else 0, 15)
    add51("صورة بروفايل مقاسة",
          15 if (snapshot.get("avatar") or {}).get("sha256") else 0, 15)
    counts = snapshot["counts"]
    add51("عدّادات منشورة",
          5 * sum(1 for k in ("followers", "following", "posts")
                  if counts.get(k) is not None), 15)
    add51("رابط بايو منشور",
          15 if snapshot.get("bio_links") else 0, 15)
    add51("تاريخ إنشاء منشور", 10 if snapshot.get("created") else 0, 10)
    add51("حالة توثيق/خصوصية معلنة",
          15 if snapshot.get("verified") is not None or
          snapshot.get("private") is not None else 0, 15)
    out[51] = (sum(p for _l, p, _c in parts), parts)
    # 52 identity consistency
    cross = snapshot.get("cross") or []
    name = snapshot.get("name") or ""
    name_scores = [round(_similarity(name, r.get("name")) * 100)
                   for r in cross if r.get("name")]
    bio_scores = [round(_similarity(snapshot.get("bio"),
                                    r.get("bio")) * 100)
                  for r in cross if r.get("bio")]
    my_domains = {x["domain"] for x in snapshot.get("bio_links") or []}
    link_match = sum(
        1 for r in cross
        if my_domains & {registrable_domain(_host_of(u))
                         for u in r.get("links") or []})
    avatar_sims = [_ahash_similarity(
        (snapshot.get("avatar") or {}).get("ahash"),
        (r.get("avatar") or {}).get("ahash")) for r in cross]
    avatar_sims = [s for s in avatar_sims if s is not None]
    parts = [
        (f"تطابق اسم العرض (متوسط {len(name_scores)} منصة)",
         round((sum(name_scores) / len(name_scores)) * 0.4)
         if name_scores else 0, 40),
        (f"تطابق البايو (متوسط {len(bio_scores)} منصة)",
         round((sum(bio_scores) / len(bio_scores)) * 0.3)
         if bio_scores else 0, 30),
        (f"رابط موقع متطابق ({link_match} من {len(cross)})",
         round(link_match * 15 / len(cross)) if cross else 0, 15),
        (f"تشابه الصورة (متوسط {len(avatar_sims)} منصة)",
         round((sum(avatar_sims) / len(avatar_sims)) * 0.15)
         if avatar_sims else 0, 15),
    ]
    out[52] = (sum(p for _l, p, _c in parts), parts)
    # 53 activity
    dated = _dated_posts(snapshot)
    now = datetime.fromtimestamp(snapshot.get("now_ts") or 0,
                                 timezone.utc)
    if dated:
        age_days = max(0, (now - dated[0][0]).days)
        recency = (40 if age_days <= 7 else 30 if age_days <= 30
                   else 20 if age_days <= 90 else
                   10 if age_days <= 365 else 0)
        gaps = [(dated[i][0] - dated[i + 1][0]).total_seconds()
                / 86400 for i in range(len(dated) - 1)]
        median_gap = statistics.median(gaps) if gaps else None
        rhythm = (30 if median_gap is not None and median_gap <= 2
                  else 22 if median_gap is not None and median_gap <= 7
                  else 12 if median_gap is not None and median_gap <= 30
                  else 5 if median_gap is not None else 0)
        parts = [(f"حداثة أحدث منشور ({age_days} يومًا)", recency, 40),
                 (f"وسيط الفاصل ({median_gap:.1f} يوم)"
                  if median_gap is not None else "وسيط الفاصل",
                  rhythm, 30),
                 (f"حجم العينة المؤرخة ({len(dated)})",
                  min(30, len(dated) * 30 // 12), 30)]
    else:
        parts = [("حداثة أحدث منشور (لا عينة مؤرخة مقاسة)", 0, 40),
                 ("وسيط الفاصل (لا عينة مؤرخة مقاسة)", 0, 30),
                 ("حجم العينة المؤرخة (0)", 0, 30)]
    out[53] = (sum(p for _l, p, _c in parts), parts)
    # 54 engagement
    rate, basis = _engagement_rate(snapshot)
    if rate is None:
        parts = [(f"معدل التفاعل ({basis})", 0, 100)]
        out[54] = (0, parts)
    else:
        score = (100 if rate >= 5 else 85 if rate >= 3 else
                 70 if rate >= 1.5 else 55 if rate >= 0.8 else
                 40 if rate >= 0.4 else 25 if rate >= 0.15 else
                 10 if rate > 0 else 0)
        out[54] = (score, [(f"معدل تفاعل {rate:.2f}% ({basis})",
                            score, 100)])
    # 55 link risk (0 = no measured risk, 100 = maximum)
    links = snapshot.get("bio_links") or []
    shorteners = sum(1 for x in links if x.get("shortener"))
    http_links = sum(1 for x in links if x.get("scheme") == "http")
    tracking = sum(1 for x in links if x.get("tracking"))
    high = sum(1 for x in links if x.get("worst") == "high")
    warn = sum(1 for x in links if x.get("worst") == "warn")
    legs = snapshot.get("domain_legs") or {}
    rdap = legs.get("rdap") or {}
    young = 0
    if rdap.get("created"):
        created = _parse_ts(rdap["created"])
        if created and (now - created).days < 180:
            young = 15
    mail = (5 if legs.get("spf") == "" else 0) + \
        (5 if legs.get("dmarc") == "" else 0)
    tls = legs.get("tls") or {}
    tls_bad = 0
    if links and tls.get("not_after"):
        expiry = _parse_ts(tls["not_after"])
        if expiry and expiry < now:
            tls_bad = 15
    elif links and tls.get("status") == "failed":
        tls_bad = 0  # measurement failure is not domain risk
    parts = [
        (f"روابط مختصرة ({shorteners})", min(30, shorteners * 15), 30),
        (f"روابط http غير مشفرة ({http_links})",
         min(20, http_links * 10), 20),
        (f"معاملات تتبع ({tracking} رابطًا)",
         min(10, tracking * 5), 10),
        (f"أعلام خطر /link (عالية {high}، تحذير {warn})",
         min(40, high * 20 + warn * 10), 40),
        ("نطاق حديث أقل من 180 يومًا", young, 15),
        ("غياب SPF/DMARC مقاس", mail, 10),
        ("شهادة TLS منتهية مقاسة", tls_bad, 15),
    ]
    out[55] = (min(100, sum(p for _l, p, _c in parts)), parts)
    return out


def _engagement_rate(snapshot):
    """(rate_pct, basis) from the measured sample, or (None, why)."""
    items = snapshot["posts"]["items"]
    likes = [p["likes"] for p in items if p.get("likes") is not None]
    comments = [p["comments"] for p in items
                if p.get("comments") is not None]
    followers = snapshot["counts"].get("followers")
    if not likes and not comments:
        return None, f"0 من {len(items)} منشورًا في العينة يحمل أعداد تفاعل"
    if not followers:
        return None, "عدد المتابِعين غير منشور في القياس"
    avg_likes = sum(likes) / len(likes) if likes else 0
    avg_comments = sum(comments) / len(comments) if comments else 0
    rate = (avg_likes + avg_comments) * 100 / followers
    return rate, (f"متوسط إعجاب {avg_likes:,.0f} + تعليقات "
                  f"{avg_comments:,.0f} ÷ {_fmt(followers)} متابِعًا")


def metrics(snapshot):
    """Masked summary metrics stored for tool 60 comparison."""
    sc = scores(snapshot)
    presence = _presence_rows(snapshot)
    return {
        "followers": snapshot["counts"].get("followers"),
        "following": snapshot["counts"].get("following"),
        "posts": snapshot["counts"].get("posts"),
        "bio_len": len(snapshot.get("bio") or ""),
        "bio_links": len(snapshot.get("bio_links") or []),
        "presence_found": sum(1 for r in presence
                              if r["state"] == "found"),
        "presence_measured": len(presence),
        "similar_new_found": sum(
            1 for r in snapshot.get("similar_new") or []
            if r["state"] == "found"),
        "risky_links": sum(1 for x in snapshot.get("bio_links") or []
                           if x.get("worst") in ("high", "warn")),
        "sample_posts": len(snapshot["posts"]["items"]),
        "score51": sc[51][0], "score52": sc[52][0],
        "score53": sc[53][0], "score54": sc[54][0],
        "score55": sc[55][0],
        "leaks_typed": (snapshot.get("leaks") or {}).get("typed", 0),
        "leaks_plain": (snapshot.get("leaks") or {}).get("plain", 0),
    }


# ---------------------------------------------------------------- files
def presence_csv(snapshot):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["platform", "label", "state", "http_status",
                     "display_name", "url"])
    for row in _presence_rows(snapshot):
        writer.writerow([row["platform"], row["label"],
                         row["state"],
                         row["http_status"] if
                         row["http_status"] is not None else "",
                         row["name"], row["url"]])
    return buf.getvalue().encode("utf-8-sig")


def posts_csv(snapshot):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["date_utc", "kind", "likes", "comments",
                     "views", "url", "caption"])
    items = snapshot["posts"]["items"]
    if not items:
        writer.writerow(["", "blocked",
                         "", "", "",
                         "", _posts_blocked_line(snapshot)])
    for post in items:
        writer.writerow([
            _s(post.get("ts")), _s(post.get("kind")),
            post.get("likes") if post.get("likes") is not None else "",
            post.get("comments")
            if post.get("comments") is not None else "",
            post.get("views") if post.get("views") is not None else "",
            _s(post.get("url")),
            _mask_contacts(post.get("text"))[:500]])
    return buf.getvalue().encode("utf-8-sig")


def _pdf_lines(snapshot):
    target = snapshot["target"]
    counts = snapshot["counts"]
    sc = scores(snapshot)
    presence = _presence_rows(snapshot)
    lines = [
        "🌐 بطاقة هوية عامة — مرصد الحساب العام (60 من 60)",
        f"الحساب: @{target['username']} ({target['label']})",
        f"الرابط العام: {target.get('url') or ''}",
        f"الاسم الظاهر المقاس: {snapshot.get('name') or 'غير منشور'}",
        f"حالة القياس: {_state_ar(snapshot['state'])}"
        + (f" (HTTP {snapshot['http_status']})"
           if snapshot.get("http_status") is not None else ""),
        f"متابِعون: {_fmt(counts.get('followers'))} · "
        f"متابَعون: {_fmt(counts.get('following'))} · "
        f"{counts.get('posts_label') or 'منشورات'}: "
        f"{_fmt(counts.get('posts'))}",
        f"بايو مقاس ({len(snapshot.get('bio') or '')} حرفًا): "
        f"{_mask_contacts(snapshot.get('bio'))[:300]}",
        f"روابط بايو مقاسة: {len(snapshot.get('bio_links') or [])}",
    ]
    lines += [f"• {x['url'][:110]} [{x.get('worst')}]"
              for x in snapshot.get("bio_links") or []]
    found = [r["label"] for r in presence if r["state"] == "found"]
    absent = [r["label"] for r in presence
              if r["state"] == "not_found"]
    blocked = [r["label"] for r in presence
               if r["state"] == "unknown"]
    lines += [
        f"حضور الاسم: حاضر {len(found)} ({'، '.join(found)})",
        f"غائب {len(absent)} ({'، '.join(absent)})",
        f"محجوب القياس {len(blocked)} ({'، '.join(blocked)})",
        f"أسماء مشابهة جديدة موجودة: "
        f"{sum(1 for r in snapshot.get('similar_new') or [] if r['state'] == 'found')}"
        f" من {len(snapshot.get('similar_new') or [])} صيغة مقاسة",
        f"عينة منشورات مقاسة: {len(snapshot['posts']['items'])} "
        f"({snapshot['posts'].get('source') or 'قياس عام'})",
        "الدرجات المعلنة القاعدة: "
        + " · ".join(f"{no}: {sc[no][0]}/100"
                     for no in (51, 52, 53, 54, 55)),
        f"بصمة الفحص SHA256: {snapshot.get('fingerprint_hash')}",
        f"وقت الفحص: {snapshot.get('checked_at')}",
        f"المصدر: {snapshot.get('source')}",
        "قياس سطح عام فقط: لا كلمة مرور ولا كوكيز ولا كود، "
        "والبيانات الخاصة لا تُقاس من رابط عام.",
    ]
    return lines


def _wrap_lines(lines, width=88):
    out = []
    for raw in lines:
        text = _s(raw)
        while len(text) > width:
            cut = text.rfind(" ", 0, width)
            if cut < width // 2:
                cut = width
            out.append(text[:cut].rstrip())
            text = text[cut:].lstrip()
        out.append(text)
    return out


def identity_pdf(snapshot):
    """Arabic identity-card PDF bytes — always a real file
    (reportlab + bundled font, Pillow-image fallback, minimal
    PDF last resort, same pattern as the investigator)."""
    lines = _pdf_lines(snapshot)
    font_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "assets", "IBMPlexSansArabic-Regular.ttf")
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.pdfgen import canvas
        import arabic_reshaper
        from bidi.algorithm import get_display
        if os.path.exists(font_path):
            try:
                pdfmetrics.registerFont(
                    TTFont("ObsArabic", font_path))
            except Exception:
                pass
            buffer = io.BytesIO()
            page_w, page_h = A4
            pdf = canvas.Canvas(buffer, pagesize=A4)
            pdf.setTitle("Public Account Observatory")
            y = page_h - 50
            for raw in _wrap_lines(lines, 95):
                if y < 50:
                    pdf.showPage()
                    y = page_h - 50
                pdf.setFont("ObsArabic", 12)
                shaped = get_display(
                    arabic_reshaper.reshape(raw)) if raw else ""
                pdf.drawRightString(page_w - 45, y, shaped)
                y -= 20
            pdf.showPage()
            pdf.save()
            return buffer.getvalue()
    except Exception:
        pass
    try:
        from PIL import Image, ImageDraw, ImageFont
        if os.path.exists(font_path):
            font = ImageFont.truetype(font_path, 21)
            title_font = ImageFont.truetype(font_path, 29)
            wrapped = _wrap_lines(lines, 78)
            pages = []
            for start in range(0, max(1, len(wrapped)), 44):
                chunk = wrapped[start:start + 44]
                img = Image.new("L", (827, 1169), 255)
                draw = ImageDraw.Draw(img)
                y = 40
                for i, line in enumerate(chunk):
                    use = title_font if start == 0 and i == 0 else font
                    draw.text((787, y), line, font=use, fill=0,
                              anchor="ra")
                    y += 38 if use is title_font else 25
                buf = io.BytesIO()
                img.save(buf, format="JPEG", quality=68)
                pages.append(buf.getvalue())
            objects, kids, page_ids = [], [], []
            next_id = 3
            for jpeg in pages:
                img_id, page_id = next_id, next_id + 1
                next_id += 2
                page_ids.append(page_id)
                kids.append(f"{page_id} 0 R")
                objects.append((img_id,
                                b"<< /Type /XObject /Subtype /Image "
                                b"/Width 827 /Height 1169 "
                                b"/ColorSpace /DeviceGray "
                                b"/BitsPerComponent 8 "
                                b"/Filter /DCTDecode /Length "
                                + str(len(jpeg)).encode() +
                                b" >>\nstream\n" + jpeg +
                                b"\nendstream"))
                content = (f"q 595 0 0 842 0 0 cm /Im{img_id} Do Q"
                           .encode())
                objects.append((page_id,
                                b"<< /Type /Page /Parent 2 0 R "
                                b"/MediaBox [0 0 595 842] /Resources "
                                b"<< /XObject << /Im" +
                                str(img_id).encode() + b" " +
                                str(img_id).encode() +
                                b" 0 R >> >> /Contents " +
                                str(next_id).encode() + b" 0 R >>"))
                objects.append((next_id,
                                b"<< /Length " +
                                str(len(content)).encode() +
                                b" >>\nstream\n" + content +
                                b"\nendstream"))
                next_id += 1
            objects.append((1, b"<< /Type /Catalog /Pages 2 0 R >>"))
            objects.append((2, b"<< /Type /Pages /Kids [" +
                            " ".join(kids).encode() +
                            b"] /Count " + str(len(pages)).encode() +
                            b" >>"))
            out = io.BytesIO()
            out.write(b"%PDF-1.4\n")
            offsets = {}
            for obj_id, body in sorted(objects):
                offsets[obj_id] = out.tell()
                out.write(f"{obj_id} 0 obj\n".encode() + body +
                          b"\nendobj\n")
            xref = out.tell()
            size = max(offsets) + 1
            out.write(f"xref\n0 {size}\n".encode())
            out.write(b"0000000000 65535 f \n")
            for obj_id in range(1, size):
                out.write(f"{offsets.get(obj_id, 0):010d} 00000 n \n"
                          .encode())
            out.write(b"trailer\n<< /Size " + str(size).encode() +
                      b" /Root 1 0 R >>\nstartxref\n" +
                      str(xref).encode() + b"\n%%EOF\n")
            return out.getvalue()
    except Exception:
        pass
    text_lines = []
    for line in lines:
        safe = line.encode("ascii", "replace").decode()
        text_lines.append(safe.replace("\\", "\\\\")
                          .replace("(", "\\(").replace(")", "\\)"))
    content = ["BT /F1 11 Tf 50 800 Td"]
    for line in text_lines[:55]:
        content.append(f"({line[:110]}) Tj 0 -14 Td")
    content.append("ET")
    stream = "\n".join(content).encode()
    objects = [
        (1, b"<< /Type /Catalog /Pages 2 0 R >>"),
        (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        (3, b"<< /Type /Page /Parent 2 0 R "
            b"/MediaBox [0 0 595 842] /Resources "
            b"<< /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"),
        (4, b"<< /Type /Font /Subtype /Type1 "
            b"/BaseFont /Helvetica >>"),
        (5, b"<< /Length " + str(len(stream)).encode() +
            b" >>\nstream\n" + stream + b"\nendstream"),
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = {}
    for obj_id, body in objects:
        offsets[obj_id] = out.tell()
        out.write(f"{obj_id} 0 obj\n".encode() + body + b"\nendobj\n")
    xref = out.tell()
    out.write(b"xref\n0 6\n0000000000 65535 f \n")
    for obj_id in range(1, 6):
        out.write(f"{offsets[obj_id]:010d} 00000 n \n".encode())
    out.write(b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n" +
              str(xref).encode() + b"\n%%EOF\n")
    return out.getvalue()


# ---------------------------------------------------------------- cards
def _head(no, snapshot):
    tool = TOOLS[no - 1]
    target = snapshot["target"]
    return (f"🌐 {no}/60 · {tool['name']} — "
            f"@{target['username']} ({target['label']})")


def _card(no, snapshot, measured, source, extra=()):
    lines = [_head(no, snapshot), f"📏 مقاس: {measured}"]
    lines += list(extra)
    lines.append(f"المصدر: {source}")
    return "\n".join(lines)


def summary_card(snapshot):
    target = snapshot["target"]
    counts = snapshot["counts"]
    sc = scores(snapshot)
    presence = _presence_rows(snapshot)
    found = [r["label"] for r in presence if r["state"] == "found"]
    absent = [r["label"] for r in presence
              if r["state"] == "not_found"]
    blocked = [r["label"] for r in presence
               if r["state"] == "unknown"]
    sim_found = [r["handle"] for r in snapshot.get("similar_new") or []
                 if r["state"] == "found"]
    risky = [x for x in snapshot.get("bio_links") or []
             if x.get("worst") in ("high", "warn")]
    lines = [
        "🔥 ملخص تنفيذي — 🌐 مرصد الحساب العام (60 من 60)",
        f"👤 @{target['username']} ({target['label']}) · "
        f"الحالة المقاسة: {_state_ar(snapshot['state'])}"
        + (f" (HTTP {snapshot['http_status']})"
           if snapshot.get("http_status") is not None else "")
        + (f" · الاسم الظاهر: {snapshot['name']}"
           if snapshot.get("name") else ""),
    ]
    if target.get("resolution"):
        lines.append(f"🧭 تفسير الاسم: {target['resolution']}")
    lines.append(
        f"📏 مقاس: متابِعون {_fmt(counts.get('followers'))} · "
        f"متابَعون {_fmt(counts.get('following'))} · "
        f"{counts.get('posts_label') or 'منشورات'} "
        f"{_fmt(counts.get('posts'))} · بايو "
        f"{len(snapshot.get('bio') or '')} حرفًا · روابط بايو "
        f"{len(snapshot.get('bio_links') or [])} · عينة منشورات "
        f"{len(snapshot['posts']['items'])}")
    lines.append(
        f"🌐 حضور الاسم: حاضر {len(found)} "
        f"({'، '.join(found) if found else 'لا شيء'}) · "
        f"غائب {len(absent)} · محجوب القياس {len(blocked)} "
        f"من أصل {len(presence)} منصة مقاسة")
    lines.append(
        f"👥 أسماء مشابهة جديدة موجودة: {len(sim_found)}"
        + (f" ({'، '.join('@' + h for h in sim_found)})"
           if sim_found else "")
        + f" من {len(snapshot.get('similar_new') or [])} صيغة · "
        f"روابط خطرة/محذّرة: {len(risky)}")
    leaks = snapshot.get("leaks") or {}
    lines.append(
        f"🕳️ بصمات تسريب الاسم: مصنّفة {leaks.get('typed', 0)} · "
        f"عامة {leaks.get('plain', 0)} · درجات: اكتمال "
        f"{sc[51][0]}/100 · اتساق {sc[52][0]}/100 · نشاط "
        f"{sc[53][0]}/100 · تفاعل {sc[54][0]}/100 · مخاطر روابط "
        f"{sc[55][0]}/100")
    if snapshot.get("enrichment"):
        enr = snapshot["enrichment"]
        lines.append(
            f"📎 ملف إثراء مدمج ({enr['kind']}): "
            f"{enr['captions']} كابشنًا · {enr['links']} رابطًا · "
            f"{enr['members']} عضوًا · {_fmt(enr['bytes'])} بايت")
    lines.append(
        f"🕐 {snapshot.get('checked_at')} · بصمة الفحص "
        f"{_s(snapshot.get('fingerprint_hash'))[:16]}… · "
        "الستون كاملة متتابعة الآن 1–60 مع ملفات PDF/CSV مولدة.")
    return "\n".join(lines)


def _bio_limit(platform):
    return {"instagram": 150, "facebook": 101, "x": 160,
            "tiktok": 80, "telegram": 70, "github": 160,
            "bluesky": 256, "mastodon": 500}.get(platform, 150)


def _card_1_10(no, s):
    counts = s["counts"]
    bio = s.get("bio") or ""
    status = s.get("http_status")
    blocked_note = (f"حجب قياس موثق (HTTP {status})"
                    if status is not None else "حجب قياس موثق")
    if no == 1:
        value = s.get("type") or (
            "حساب عام ظاهر" if s["state"] == "found" else
            "غير ظاهر علنًا" if s["state"] == "not_found" else
            blocked_note)
        extra = []
        if s.get("category"):
            extra.append(f"🏷️ فئة/علامة مقاسة: {s['category']}")
        if s.get("banned"):
            extra.append("⛔ المنصة تعلن حظر هذا الحساب")
        extra += [f"• {line}" for line in s.get("extra_lines") or []]
        return _card(no, s,
                     f"النوع: {value} · الحالة: "
                     f"{_state_ar(s['state'])}"
                     + (f" (HTTP {status})" if status is not None
                        else ""),
                     s.get("source") or "قياس عام", extra)
    if no == 2:
        verified = ("موثّق معلن" if s.get("verified") is True else
                    "غير موثّق معلن" if s.get("verified") is False
                    else "التوثيق غير معلن في القياس العام")
        private = ("خاص (مقفل) معلن" if s.get("private") is True
                   else "عام معلن" if s.get("private") is False
                   else "الخصوصية غير معلنة في القياس العام")
        return _card(no, s,
                     f"التوثيق: {verified} · الخصوصية: {private} · "
                     f"ظهور الصفحة: {_state_ar(s['state'])}"
                     + (f" (HTTP {status})" if status is not None
                        else ""),
                     "حقول عامة من واجهة المنصة ومعاينتها العامة")
    if no == 3:
        return _card(no, s,
                     f"متابِعون {_fmt(counts.get('followers'))} · "
                     f"متابَعون {_fmt(counts.get('following'))} · "
                     f"{counts.get('posts_label') or 'منشورات'} "
                     f"{_fmt(counts.get('posts'))}"
                     + ("" if counts.get("followers") is not None
                        else f" · {blocked_note}"),
                     "حقول عدّادات عامة من المنصة")
    if no == 4:
        followers, following = counts.get("followers"), \
            counts.get("following")
        if followers is not None and following:
            ratio = followers / following
            band = ("حساب جماهيري" if ratio >= 100 else
                    "حساب مؤثر" if ratio >= 10 else
                    "حساب متوازن" if ratio >= 0.5 else
                    "حساب متابِع أكثر مما يُتابَع")
            measured = (f"النسبة {ratio:,.2f} "
                        f"({_fmt(followers)} ÷ {_fmt(following)}) · "
                        f"تصنيف بقاعدة معلنة: {band} "
                        "(جماهيري ≥100، مؤثر ≥10، متوازن ≥0.5)")
        elif followers is not None and following == 0:
            measured = (f"متابِعون {_fmt(followers)} ومتابَعون 0 — "
                        "النسبة غير منتهية حسابيًا، تصنيف: "
                        "بثّ أحادي الاتجاه")
        else:
            measured = (f"عدّادان غير منشورين في القياس "
                        f"(متابِعون {_fmt(followers)}، متابَعون "
                        f"{_fmt(following)}) — النسبة 0 محسوبة "
                        f"من غياب موثق · {blocked_note}")
        return _card(no, s, measured, "حساب محلي من عدّادات الأداة 3")
    if no == 5:
        followers, posts = counts.get("followers"), counts.get("posts")
        if followers and posts is not None:
            density = posts * 1000 / followers
            measured = (f"{density:,.2f} "
                        f"{counts.get('posts_label') or 'منشور'} "
                        f"لكل ألف متابِع ({_fmt(posts)} ÷ "
                        f"{_fmt(followers)} × 1000)")
        else:
            measured = (f"الكثافة 0 محسوبة من غياب موثق "
                        f"(منشورات {_fmt(posts)}، متابِعون "
                        f"{_fmt(followers)}) · {blocked_note}")
        return _card(no, s, measured, "حساب محلي من عدّادات الأداة 3")
    if no == 6:
        limit = _bio_limit(s["target"]["platform"])
        pct = round(len(bio) * 100 / limit) if limit else 0
        extra = []
        if bio:
            extra.append(f"📝 البايو المقاس: "
                         f"{_mask_contacts(bio)[:220]}")
        return _card(no, s,
                     f"طول البايو {len(bio)} حرفًا · امتلاء {pct}% "
                     f"من حدّ {limit} حرفًا لهذه المنصة · "
                     f"أسطر {bio.count(chr(10)) + 1 if bio else 0}",
                     "نص بايو عام مقاس" if bio else
                     f"بايو فارغ في القياس · {blocked_note}", extra)
    if no == 7:
        mix = _language_mix(bio)
        return _card(no, s,
                     f"اللغة الغالبة: {mix['dominant']} · عربي "
                     f"{mix['arabic_pct']}% ({mix['arabic']} حرفًا) · "
                     f"لاتيني {mix['latin_pct']}% "
                     f"({mix['latin']} حرفًا) · الاتجاه: "
                     f"{mix['direction']}",
                     "تحليل نصي محلي على البايو العام المقاس")
    if no == 8:
        emojis = _emoji_list(bio)
        kinds = Counter(emojis)
        listing = "، ".join(f"{e}×{n}" for e, n in
                            kinds.most_common(10)) or "لا شيء"
        return _card(no, s,
                     f"عدد الإيموجي {len(emojis)} · أنواع فريدة "
                     f"{len(kinds)} · القائمة: {listing}",
                     "تحليل محلي على البايو العام المقاس")
    if no == 9:
        mentions = list(dict.fromkeys(_MENTION_RE.findall(bio)))
        return _card(no, s,
                     f"منشنات مستخرجة: {len(mentions)}"
                     + (f" ({'، '.join('@' + m for m in mentions)})"
                        if mentions else " — صفر صريح في البايو المقاس"),
                     "استخراج نمطي من نص البايو العام")
    if no == 10:
        tags = list(dict.fromkeys(_HASHTAG_RE.findall(bio)))
        return _card(no, s,
                     f"هاشتاغات مستخرجة: {len(tags)}"
                     + (f" ({'، '.join('#' + t for t in tags)})"
                        if tags else " — صفر صريح في البايو المقاس"),
                     "استخراج نمطي من نص البايو العام")
    return None


def _card_11_20(no, s):
    links = s.get("bio_links") or []
    legs = s.get("domain_legs") or {}
    domain = s.get("primary_domain") or ""
    no_links = ("روابط بايو مقاسة: 0 — صفر صريح، وبقية بنود "
                "النطاق بلا موضوع قياس")
    if no == 11:
        extra = [f"{i}. {x['url'][:110]} [{x.get('worst')}]"
                 + (" (من ملف الإثراء)" if x.get("from_enrichment")
                    else "")
                 for i, x in enumerate(links, 1)]
        return _card(no, s, f"عدد روابط البايو {len(links)} مرتبة "
                     "كما نُشرت", "حقول روابط عامة ونصوص الصفحة "
                     "العامة، مقيّمة بقواعد /link", extra)
    if no == 12:
        domains = list(dict.fromkeys(x["domain"] for x in links))
        return _card(no, s,
                     f"نطاقات فريدة: {len(domains)}"
                     + (f" ({'، '.join(domains)})" if domains
                        else " — صفر صريح"),
                     "تحليل محلي لروابط الأداة 11")
    if no == 13:
        short = [x for x in links if x.get("shortener")]
        return _card(no, s,
                     f"روابط مختصرة مكشوفة: {len(short)} من "
                     f"{len(links)}"
                     + (f" ({'، '.join(x['host'] for x in short)})"
                        if short else " — صفر صريح"),
                     "قائمة مختصرات معروفة في محرك /link")
    if no == 14:
        rows = [(x["host"], x["tracking"]) for x in links
                if x.get("tracking")]
        total = sum(len(t) for _h, t in rows)
        listing = "، ".join(f"{h}: {'+'.join(t)}" for h, t in rows)
        return _card(no, s,
                     f"معاملات تتبع مقاسة: {total} في {len(rows)} "
                     f"رابطًا من {len(links)}"
                     + (f" ({listing})" if rows else " — صفر صريح"),
                     "تحليل معاملات URL محليًا (UTM وfbclid وأشباهها)")
    if no == 15:
        https = sum(1 for x in links if x.get("scheme") == "https")
        http = sum(1 for x in links if x.get("scheme") == "http")
        return _card(no, s,
                     f"https مشفرة: {https} · http غير مشفرة: "
                     f"{http} · المجموع {len(links)}",
                     "تحليل محلي لبروتوكول روابط الأداة 11")
    if not domain:
        return _card(no, s, no_links,
                     "قياس روابط البايو العام في الأداة 11")
    if no == 16:
        rdap = legs.get("rdap") or {}
        created = _parse_ts(rdap.get("created"))
        if created:
            days = (datetime.fromtimestamp(s["now_ts"], timezone.utc)
                    - created).days
            measured = (f"نطاق {domain} أُنشئ {rdap['created']} · "
                        f"عمره {_fmt(days)} يومًا"
                        + (f" · المسجّل: {rdap['registrar']}"
                           if rdap.get("registrar") else "")
                        + (f" · ينتهي {rdap['expires']}"
                           if rdap.get("expires") else ""))
        else:
            status = legs.get("rdap_status")
            measured = (f"عمر نطاق {domain} محجوب القياس"
                        + (f" (HTTP {status})" if status is not None
                           else "") + " — سجل RDAP لم يجب")
        return _card(no, s, measured, "RDAP العام لسجل النطاق")
    if no == 17:
        tls = legs.get("tls") or {}
        expiry = _parse_ts(tls.get("not_after"))
        if expiry:
            days = (expiry - datetime.fromtimestamp(
                s["now_ts"], timezone.utc)).days
            measured = (f"شهادة {domain} تنتهي "
                        f"{_s(tls['not_after'])[:10]} · متبقٍّ "
                        f"{_fmt(days)} يومًا · المُصدر: "
                        f"{tls.get('issuer') or 'غير معلن'}")
            source = tls.get("source") or "مصافحة TLS مباشرة"
        else:
            measured = (f"شهادة {domain} محجوبة القياس "
                        f"(حالة المصافحة: {tls.get('status') or 'فشل'})"
                        " — لا تاريخ انتهاء مقاس")
            source = "مصافحة TLS مباشرة وسجلات crt.sh العامة"
        return _card(no, s, measured, source)
    if no == 18:
        dns = legs.get("dns") or {}
        def show(rtype):
            value = dns.get(rtype)
            if value is None:
                return f"{rtype}: فشل القياس"
            if not value:
                return f"{rtype}: 0 سجل"
            return (f"{rtype}: {len(value)} "
                    f"({'، '.join(_s(v)[:60] for v in value[:4])})")
        return _card(no, s,
                     f"سجلات {domain} — " + " · ".join(
                         show(t) for t in ("A", "MX", "TXT")),
                     "DNS-over-HTTPS العام (dns.google)")
    if no == 19:
        def state(value):
            return ("فشل القياس" if value is None else
                    "موجود: " + value if value else "غائب: 0 سجل")
        return _card(no, s,
                     f"SPF لنطاق {domain}: {state(legs.get('spf'))} · "
                     f"DMARC: {state(legs.get('dmarc'))}",
                     "سجلات TXT العامة عبر DNS-over-HTTPS")
    if no == 20:
        wb = legs.get("wayback") or {}
        if wb.get("first"):
            def fmt_day(stamp):
                return f"{stamp[:4]}-{stamp[4:6]}-{stamp[6:8]}"
            measured = (f"أرشفة {domain}: أول لقطة "
                        f"{fmt_day(wb['first'])} · آخر لقطة "
                        f"{fmt_day(wb['last'])} · أيام مؤرشفة "
                        + (f"{_fmt(wb['days'])}"
                           if wb.get("days") is not None else
                           "غير مقاسة (فهرس CDX محجوب)"))
        else:
            status = wb.get("http_status")
            measured = (f"أرشفة {domain}: 0 يوم مؤرشف مقاس"
                        + (f" (HTTP {status})" if status is not None
                           else ""))
        return _card(no, s, measured,
                     "فهرس Wayback CDX العام (web.archive.org)")
    return None


def _card_21_30(no, s):
    extra = s.get("extra_presence") or []
    cross = s.get("cross") or []
    if no == 21:
        rows = []
        for row in extra:
            line = (f"• {row['label']}: {_state_ar(row['state'])}"
                    + (f" (HTTP {row['http_status']})"
                       if row.get("http_status") is not None else "")
                    + (f" — {row['note']}" if row.get("note") else "")
                    + (f" · {row['name'][:40]}" if row.get("name")
                       and row["state"] == "found" else ""))
            rows.append(line)
        found = sum(1 for r in extra if r["state"] == "found")
        absent = sum(1 for r in extra if r["state"] == "not_found")
        blocked = sum(1 for r in extra if r["state"] == "unknown")
        return _card(no, s,
                     f"حاضر {found} · غائب {absent} · محجوب "
                     f"{blocked} من {len(extra)} منصة إضافية",
                     "مجسات وجود عامة مقاسة حيًّا (حالة HTTP لكل "
                     "منصة في القائمة)", rows)
    if no == 22:
        name = s.get("name") or ""
        rows, scores_ = [], []
        for row in cross:
            if row.get("name"):
                score = round(_similarity(name, row["name"]) * 100)
                scores_.append(score)
                rows.append(f"• {row['label']}: {row['name'][:50]} "
                            f"— تطابق {score}%")
        avg = round(sum(scores_) / len(scores_)) if scores_ else 0
        return _card(no, s,
                     f"اسم العرض الأصلي: {name or 'غير منشور'} · "
                     f"منصات حاضرة بأسماء مقاسة {len(scores_)} من "
                     f"{len(cross)} · متوسط التطابق {avg}%",
                     "حقول أسماء عامة عبر المنصات الحاضرة + تشابه "
                     "نصي محلي", rows)
    if no == 23:
        rows, scores_ = [], []
        for row in cross:
            if row.get("bio"):
                score = round(_similarity(s.get("bio"),
                                          row["bio"]) * 100)
                scores_.append(score)
                rows.append(f"• {row['label']}: تشابه بايو "
                            f"{score}% ({len(row['bio'])} حرفًا)")
        avg = round(sum(scores_) / len(scores_)) if scores_ else 0
        return _card(no, s,
                     f"بايو أصلي {len(s.get('bio') or '')} حرفًا · "
                     f"منصات ببايو مقاس {len(scores_)} من "
                     f"{len(cross)} · متوسط التشابه {avg}%",
                     "نصوص بايو عامة + تشابه نصي محلي", rows)
    if no == 24:
        my_domains = {x["domain"] for x in s.get("bio_links") or []}
        rows, matched = [], 0
        for row in cross:
            domains = {registrable_domain(_host_of(u))
                       for u in row.get("links") or []}
            hit = my_domains & domains
            if hit:
                matched += 1
            rows.append(f"• {row['label']}: روابط "
                        f"{len(row.get('links') or [])}"
                        + (f" · متطابق: {'، '.join(sorted(hit))}"
                           if hit else " · لا تطابق"))
        return _card(no, s,
                     f"نطاقات موقعي: "
                     f"{'، '.join(sorted(my_domains)) or '0'} · "
                     f"منصات متطابقة الرابط {matched} من {len(cross)}",
                     "حقول روابط عامة عبر المنصات الحاضرة", rows)
    if no == 25:
        av = s.get("avatar") or {}
        if av.get("sha256"):
            measured = (f"أبعاد {av.get('width')}×{av.get('height')} "
                        f"· حجم {_fmt(av.get('bytes'))} بايت · "
                        f"SHA256 {av['sha256'][:16]}…"
                        + (f" · بصمة إدراكية {av['ahash']}"
                           if av.get("ahash") else ""))
            source = "جلب عام لصورة البروفايل المنشورة وقياس بايتاتها"
        else:
            measured = ("صورة بروفايل غير مقاسة: 0 بايت — المنصة "
                        "لم تنشر مصغّرة عامة في القياس"
                        + (f" (HTTP {s['http_status']})"
                           if s.get("http_status") is not None else ""))
            source = "معاينة المنصة العامة وoEmbed"
        return _card(no, s, measured, source)
    if no == 26:
        mine = (s.get("avatar") or {}).get("ahash")
        rows, sims = [], []
        for row in cross:
            sim = _ahash_similarity(
                mine, (row.get("avatar") or {}).get("ahash"))
            if sim is not None:
                sims.append(sim)
                rows.append(f"• {row['label']}: تشابه صورة {sim}%")
            elif row.get("avatar_url"):
                rows.append(f"• {row['label']}: صورة منشورة بلا "
                            "بصمة قابلة للقياس")
        avg = round(sum(sims) / len(sims)) if sims else 0
        return _card(no, s,
                     f"منصات بصورة مقاسة البصمة {len(sims)} من "
                     f"{len(cross)} · متوسط التشابه {avg}%"
                     + ("" if mine else " · صورة الحساب الأصلي "
                        "غير مقاسة فالمقارنة 0 موثقة"),
                     "بصمة إدراكية محلية (aHash 8×8) على صور عامة",
                     rows)
    if no == 27:
        rows = s.get("similar_new") or []
        found = [r for r in rows if r["state"] == "found"]
        listing = [f"• @{r['handle']} ({r['transform']}): "
                   f"{_state_ar(r['state'])}"
                   + (f" · تشابه {r['similarity']}%"
                      if r.get("similarity") is not None else "")
                   + (f" — {r['note']}" if r.get("note") else "")
                   for r in rows]
        return _card(no, s,
                     f"صيغ جديدة مقاسة {len(rows)} · موجودة "
                     f"{len(found)}"
                     + (f" ({'، '.join('@' + r['handle'] for r in found)})"
                        if found else " — صفر موجود"),
                     "توليد تحويلات حرفية جديدة + مجسات وجود على "
                     "نفس المنصة", listing)
    if no == 28:
        rows = s.get("name_domains") or []
        listing = [f"• {r['domain']}: "
                   + ("بسجلات DNS" if r["state"] == "found" else
                      "لا سجلات DNS" if r["state"] == "not_found"
                      else "فشل القياس")
                   + (f" (NS: {'، '.join(r['ns'][:2])})"
                      if r.get("ns") else "")
                   for r in rows]
        found = sum(1 for r in rows if r["state"] == "found")
        return _card(no, s,
                     f"نطاقات تحمل الاسم بسجلات DNS: {found} من "
                     f"{len(rows)} امتدادًا مقاسًا",
                     "DNS-over-HTTPS العام (سجلات NS/A)", listing)
    if no == 29:
        mx = s.get("mx") or {}
        state = mx.get("state")
        measured = (f"نطاق {mx.get('domain') or '—'}: سجلات MX "
                    + (f"موجودة {len(mx.get('records') or [])} "
                       f"({'، '.join(mx['records'][:3])}) — بريد "
                       "بنمط الاسم قابل للاستقبال على هذا النطاق"
                       if state == "found" else
                       "غائبة: 0 سجل — لا استقبال بريد مقاس"
                       if state == "not_found" else
                       "فشل قياس DNS موثق")
                    + " · فحص MX فقط، بلا أي إرسال")
        return _card(no, s, measured,
                     "DNS-over-HTTPS العام (سجلات MX فقط)")
    if no == 30:
        leaks = s.get("leaks") or {}
        detail = s.get("leaks_detail") or {}
        xon = s.get("xon") or {}
        extra = []
        if detail:
            extra.append(
                f"• مواد لصق عامة: مصنّفة "
                f"{detail.get('pastes_typed', 0)} · عامة "
                f"{detail.get('pastes_plain', 0)}")
            extra.append(
                f"• تسرّبات GitHub: مصنّفة "
                f"{detail.get('gh_typed', 0)} · عامة "
                f"{detail.get('gh_plain', 0)}")
        if xon:
            extra.append(
                f"• بريد مكشوف في اختراقات XposedOrNot: "
                f"{xon.get('state')} ({xon.get('count', 0)} اختراقًا)")
        return _card(no, s,
                     f"ذكر الاسم في مواد مسربة: مصنّفة "
                     f"{leaks.get('typed', 0)} · عامة "
                     f"{leaks.get('plain', 0)} · المجموع "
                     f"{leaks.get('typed', 0) + leaks.get('plain', 0)}",
                     "مجمّعات /pastes وتسرّبات GitHub القائمة "
                     "بصيغة عدّ لكل مصدر", extra)
    return None


def _card_31_40(no, s):
    posts = s["posts"]
    items = posts["items"]
    dated = _dated_posts(s)
    now = datetime.fromtimestamp(s["now_ts"], timezone.utc)
    if not items:
        return _card(no, s, _posts_blocked_line(s),
                     posts.get("source") or "قياس المنصة العام")
    if no == 31:
        if dated:
            dt, post = dated[0]
            days = max(0, (now - dt).days)
            measured = (f"أحدث منشور {dt.date().isoformat()} · "
                        f"منذ {_fmt(days)} يومًا · نوعه "
                        f"{post.get('kind')}"
                        + (f" · {post['url']}" if post.get("url")
                           else ""))
        else:
            measured = (f"عينة {len(items)} منشورًا بلا تواريخ "
                        "مقاسة (من ملف إثراء) — أحدث تاريخ 0 موثق")
        return _card(no, s, measured,
                     posts.get("source") or "عينة منشورات عامة")
    if no in (32, 33):
        if len(dated) < 2:
            return _card(no, s,
                         f"منشورات مؤرخة مقاسة {len(dated)} من "
                         f"{len(items)} — فواصل قابلة للقياس 0 موثقة",
                         posts.get("source") or "عينة منشورات عامة")
        gaps = [((dated[i][0] - dated[i + 1][0]).total_seconds()
                 / 3600, dated[i + 1][0], dated[i][0])
                for i in range(len(dated) - 1)]
        if no == 32:
            median_h = statistics.median([g[0] for g in gaps])
            measured = (f"وسيط الفاصل {median_h:.1f} ساعة "
                        f"({median_h / 24:.2f} يوم) عبر "
                        f"{len(gaps)} فاصلًا بين {len(dated)} "
                        "منشورًا مؤرخًا")
        else:
            gap_h, start, end = max(gaps)
            measured = (f"أطول فجوة {gap_h / 24:.1f} يوم "
                        f"({gap_h:.0f} ساعة) من "
                        f"{start.date().isoformat()} إلى "
                        f"{end.date().isoformat()} عبر {len(gaps)} "
                        "فاصلًا مقاسًا")
        return _card(no, s, measured,
                     "حساب محلي على تواريخ العينة العامة")
    if no == 34:
        names = ["الاثنين", "الثلاثاء", "الأربعاء", "الخميس",
                 "الجمعة", "السبت", "الأحد"]
        counts = [0] * 7
        for dt, _post in dated:
            counts[dt.astimezone(ADEN).weekday()] += 1
        listing = " · ".join(f"{names[i]} {counts[i]}"
                             for i in range(7))
        return _card(no, s,
                     f"توزيع {len(dated)} منشورًا مؤرخًا: {listing}",
                     "حساب محلي بتوقيت عدن على تواريخ العينة")
    if no == 35:
        counts = [0] * 24
        for dt, _post in dated:
            counts[dt.astimezone(ADEN).hour] += 1
        peak = max(range(24), key=lambda h: counts[h]) if dated else 0
        listing = " · ".join(f"{h:02d}:00={counts[h]}"
                             for h in range(24) if counts[h])
        return _card(no, s,
                     f"ذروة النشر {peak:02d}:00 بتوقيت عدن "
                     f"({counts[peak]} منشورًا) من {len(dated)} "
                     f"مؤرخًا · الساعات النشطة: "
                     f"{listing or 'لا شيء'}",
                     "حساب محلي بتوقيت عدن (UTC+3) على تواريخ العينة")
    if no == 36:
        kinds = Counter(_s(p.get("kind")) for p in items)
        video = sum(n for k, n in kinds.items()
                    if k in ("فيديو", "ريلز"))
        pct = round(video * 100 / len(items)) if items else 0
        listing = "، ".join(f"{k} {n}" for k, n in
                            kinds.most_common())
        return _card(no, s,
                     f"ريلز/فيديو {video} من {len(items)} ({pct}%) · "
                     f"أنواع العينة: {listing}",
                     posts.get("source") or "أنواع منشورات عامة")
    if no in (37, 38):
        key = "likes" if no == 37 else "comments"
        label = "إعجاب" if no == 37 else "تعليقات"
        values = [p[key] for p in items if p.get(key) is not None]
        if values:
            measured = (f"متوسط {label} {sum(values) / len(values):,.1f} "
                        f"· وسيط {statistics.median(values):,.0f} · "
                        f"أعلى {max(values):,} · عينة {len(values)} "
                        f"من {len(items)} منشورًا يحمل العدد")
        else:
            views = [p["views"] for p in items
                     if p.get("views") is not None]
            measured = (f"أعداد {label} غير منشورة في مصدر العينة: "
                        f"0 من {len(items)} منشورًا يحملها"
                        + (f" · مشاهدات مقاسة بدلًا: متوسط "
                           f"{sum(views) / len(views):,.0f} عبر "
                           f"{len(views)} منشورًا" if views else ""))
        return _card(no, s, measured,
                     posts.get("source") or "أعداد عامة في العينة")
    if no == 39:
        rate, basis = _engagement_rate(s)
        if rate is not None:
            measured = (f"معدل التفاعل {rate:.2f}% — {basis} · "
                        "قاعدة معلنة: (متوسط إعجاب + متوسط "
                        "تعليقات) ÷ المتابِعين × 100")
        else:
            measured = f"معدل التفاعل 0% محسوب من غياب موثق — {basis}"
        return _card(no, s, measured,
                     "حساب محلي من أعداد العينة وعدّاد المتابِعين")
    if no == 40:
        texts = [(len(_s(p.get("text"))), p) for p in items]
        longest = max(texts, key=lambda x: x[0])
        shortest = min(texts, key=lambda x: x[0])
        extra = []
        for label, (length, post) in (("الأطول", longest),
                                      ("الأقصر", shortest)):
            extra.append(
                f"• {label} {length} حرفًا: "
                f"{_mask_contacts(post.get('text'))[:140]}"
                + (f" · {post['url']}" if post.get("url") else ""))
        return _card(no, s,
                     f"أطول كابشن {longest[0]} حرفًا · أقصر كابشن "
                     f"{shortest[0]} حرفًا · عينة {len(items)} منشورًا",
                     "نصوص كابشنات عامة مقاسة", extra)
    return None


def _card_41_50(no, s):
    posts = s["posts"]
    texts = _caption_texts(s)
    if not texts:
        return _card(no, s, _posts_blocked_line(s) +
                     " · كابشنات مقاسة: 0",
                     posts.get("source") or "قياس المنصة العام")
    if no == 41:
        counter = Counter()
        for text in texts:
            counter.update(t.lower() for t in _HASHTAG_RE.findall(text))
        top = counter.most_common(10)
        return _card(no, s,
                     f"هاشتاغات فريدة {len(counter)} في {len(texts)} "
                     "كابشنًا · الأكثر تكرارًا: "
                     + ("، ".join(f"#{t}×{n}" for t, n in top)
                        or "صفر صريح"),
                     "تحليل محلي لكابشنات العينة العامة")
    if no == 42:
        counter = Counter()
        for text in texts:
            counter.update(m.lower() for m in _MENTION_RE.findall(text))
        top = counter.most_common(10)
        return _card(no, s,
                     f"منشنات فريدة {len(counter)} في {len(texts)} "
                     "كابشنًا · الأكثر تكرارًا: "
                     + ("، ".join(f"@{m}×{n}" for m, n in top)
                        or "صفر صريح"),
                     "تحليل محلي لكابشنات العينة العامة")
    if no == 43:
        counter = Counter()
        total = 0
        for text in texts:
            for url in extract_urls([text]):
                host = _host_of(url)
                if "." not in host:
                    continue
                total += 1
                counter[registrable_domain(host)] += 1
        top = counter.most_common(10)
        return _card(no, s,
                     f"روابط داخل الكابشنات {total} · نطاقات فريدة "
                     f"{len(counter)}"
                     + (" · " + "، ".join(f"{d}×{n}" for d, n in top)
                        if top else " — صفر صريح"),
                     "استخراج نمطي من كابشنات العينة العامة")
    if no == 44:
        counter = Counter()
        for text in texts:
            cleaned = _URL_RE.sub(" ", text.lower())
            for word in _WORD_RE.findall(cleaned):
                if word not in _STOPWORDS:
                    counter[word] += 1
        top = counter.most_common(12)
        return _card(no, s,
                     f"كلمات فريدة بعد حذف الوقفيات {len(counter)} "
                     f"في {len(texts)} كابشنًا · الأعلى تكرارًا: "
                     + ("، ".join(f"{w}×{n}" for w, n in top)
                        or "صفر صريح"),
                     "تحليل محلي لكابشنات العينة العامة")
    if no == 45:
        no_tag = sum(1 for t in texts if not _HASHTAG_RE.search(t))
        no_mention = sum(1 for t in texts
                         if not _MENTION_RE.search(t))
        return _card(no, s,
                     f"بلا هاشتاغ {no_tag} من {len(texts)} "
                     f"({round(no_tag * 100 / len(texts))}%) · "
                     f"بلا منشن {no_mention} من {len(texts)} "
                     f"({round(no_mention * 100 / len(texts))}%)",
                     "حساب محلي على كابشنات العينة العامة")
    if no == 46:
        counts = [len(_emoji_list(t)) for t in texts]
        return _card(no, s,
                     f"متوسط إيموجي لكل منشور "
                     f"{sum(counts) / len(counts):.2f} · أقصى "
                     f"{max(counts)} · مجموع {sum(counts)} في "
                     f"{len(texts)} كابشنًا",
                     "تحليل محلي لكابشنات العينة العامة")
    if no == 47:
        mix = _language_mix("\n".join(texts))
        return _card(no, s,
                     f"اللغة الغالبة: {mix['dominant']} · عربي "
                     f"{mix['arabic_pct']}% ({mix['arabic']} حرفًا) · "
                     f"لاتيني {mix['latin_pct']}% "
                     f"({mix['latin']} حرفًا) عبر {len(texts)} كابشنًا",
                     "تحليل نصي محلي لكابشنات العينة العامة")
    if no == 48:
        found = []
        total = 0
        lowered = [t.lower() for t in texts]
        for phrase in _CTA_PHRASES:
            hits = sum(1 for t in lowered if phrase in t)
            if hits:
                total += hits
                found.append(f"«{phrase}»×{hits}")
        return _card(no, s,
                     f"عبارات دعوة لفعل مقاسة: {total} ظهورًا في "
                     f"{len(texts)} كابشنًا"
                     + (f" · وُجدت: {'، '.join(found[:10])}"
                        if found else " — صفر صريح"),
                     "قاموس عبارات عربي/إنجليزي معلن على العينة")
    if no == 49:
        pairs = []
        for i in range(len(texts)):
            for j in range(i + 1, len(texts)):
                sim = _similarity(texts[i], texts[j])
                if sim >= 0.85:
                    pairs.append((i + 1, j + 1, round(sim * 100)))
        listing = "، ".join(f"({a}،{b}) {score}%"
                            for a, b, score in pairs[:8])
        return _card(no, s,
                     f"أزواج كابشنات متطابقة/شبه متطابقة "
                     f"(تشابه ≥85%): {len(pairs)} من "
                     f"{len(texts) * (len(texts) - 1) // 2} زوجًا مقاسًا"
                     + (f" · {listing}" if pairs else " — صفر صريح"),
                     "تشابه نصي محلي بين كابشنات العينة")
    if no == 50:
        found = []
        for text in texts:
            found += _PRICE_RE.findall(text)
        return _card(no, s,
                     f"ذكر أسعار/عملات مقاس: {len(found)} في "
                     f"{len(texts)} كابشنًا"
                     + (f" · قيم وُجدت: {'، '.join(found[:8])}"
                        if found else " — صفر صريح"),
                     "استخراج نمطي للأسعار والعملات من العينة")
    return None


def _card_51_60(no, s):
    if no in (51, 52, 53, 54, 55):
        score, parts = scores(s)[no]
        listing = " · ".join(f"{label} {pts}/{cap}"
                             for label, pts, cap in parts)
        direction = (" · 0 يعني لا مخاطر مقاسة و100 أقصى مخاطر"
                     if no == 55 else "")
        return {"card": _card(
            no, s, f"الدرجة {score}/100 بقاعدة معلنة — {listing}"
            + direction,
            "حساب محلي من القياسات السابقة في هذا الفحص")}
    username = s["target"]["username"]
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", username)[:40]
    if no == 56:
        data = identity_pdf(s)
        return {"card": _card(
            no, s,
            f"ملف PDF مولد فعليًا: observatory-{safe}.pdf · "
            f"{_fmt(len(data))} بايت · بصمته "
            f"{hashlib.sha256(data).hexdigest()[:16]}…",
            "توليد محلي من قياس هذا الفحص"),
            "document": (f"observatory-{safe}.pdf", data,
                         "🌐 بطاقة هوية عامة — مرصد الحساب العام")}
    if no == 57:
        data = presence_csv(s)
        rows = _presence_rows(s)
        return {"card": _card(
            no, s,
            f"ملف CSV مولد فعليًا: observatory-presence-{safe}.csv "
            f"· {_fmt(len(data))} بايت · صفوف {len(rows)} منصة "
            f"(حاضر {sum(1 for r in rows if r['state'] == 'found')} · "
            f"غائب {sum(1 for r in rows if r['state'] == 'not_found')} · "
            f"محجوب {sum(1 for r in rows if r['state'] == 'unknown')})",
            "توليد محلي من قياس الحضور في هذا الفحص"),
            "document": (f"observatory-presence-{safe}.csv", data,
                         "🌐 جدول حضور الاسم عبر المنصات")}
    if no == 58:
        data = posts_csv(s)
        items = s["posts"]["items"]
        return {"card": _card(
            no, s,
            f"ملف CSV مولد فعليًا: observatory-posts-{safe}.csv · "
            f"{_fmt(len(data))} بايت · صفوف منشورات {len(items)}"
            + ("" if items else " · صف توثيق حجب واحد بحالته"),
            s["posts"].get("source") or "عينة منشورات عامة"),
            "document": (f"observatory-posts-{safe}.csv", data,
                         "🌐 جدول منشورات العينة العامة")}
    if no == 59:
        return {"card": _card(
            no, s,
            f"بصمة SHA256 لبيانات الفحص: "
            f"{s.get('fingerprint_hash')} · ختم زمني: "
            f"{s.get('checked_at')}",
            "حساب محلي على بيانات قياس هذا الفحص")}
    if no == 60:
        current = metrics(s)
        previous = s.get("previous")
        labels = {
            "followers": "متابِعون", "following": "متابَعون",
            "posts": "منشورات", "bio_len": "طول البايو",
            "bio_links": "روابط بايو",
            "presence_found": "منصات حاضرة",
            "similar_new_found": "أسماء مشابهة موجودة",
            "risky_links": "روابط خطرة",
            "sample_posts": "منشورات عينة",
            "score51": "اكتمال", "score52": "اتساق",
            "score53": "نشاط", "score54": "تفاعل",
            "score55": "مخاطر روابط",
            "leaks_typed": "تسريب مصنّف",
            "leaks_plain": "تسريب عام",
        }
        if not previous:
            listing = " · ".join(
                f"{labels[k]} {_fmt(current.get(k))}"
                for k in labels)
            return {"card": _card(
                no, s,
                f"أول فحص محفوظ لهذا الحساب — خط أساس مقاس: "
                f"{listing}",
                "ملخصات مقنّعة محفوظة لهذا المستخدم")}
        diffs = []
        for key, label in labels.items():
            cur, prev = current.get(key), previous.get(key)
            if cur is None or prev is None:
                diffs.append(f"{label}: {_fmt(prev)} ← {_fmt(cur)}")
            else:
                diff = cur - prev
                diffs.append(f"{label}: {_fmt(cur)} "
                             f"({diff:+,})")
        return {"card": _card(
            no, s,
            "فروق موقعة عن الفحص السابق المحفوظ: " +
            " · ".join(diffs),
            "ملخصات مقنّعة محفوظة لهذا المستخدم")}
    return None


def tool_card(no, snapshot):
    """{card, document?} for tools 1-60 from one snapshot."""
    if no < 1 or no > 60:
        raise ValueError(f"observatory tool out of range: {no}")
    if no <= 10:
        return {"card": _card_1_10(no, snapshot)}
    if no <= 20:
        return {"card": _card_11_20(no, snapshot)}
    if no <= 30:
        return {"card": _card_21_30(no, snapshot)}
    if no <= 40:
        return {"card": _card_31_40(no, snapshot)}
    if no <= 50:
        return {"card": _card_41_50(no, snapshot)}
    return _card_51_60(no, snapshot)


def all_cards(snapshot):
    return [tool_card(no, snapshot) for no in range(1, 61)]
