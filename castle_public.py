# -*- coding: utf-8 -*-
"""castle_public — أدوات الحساب العام والبايو والمحتوى النصي.

قسم «قلعة هاريس الرقمية» في بوت محمد: الأدوات 21, 22, 23, 26, 27,
28, 29, 30, 33, 34، إضافة إلى مساعدين (تحليل رابط بروفايل عام، ورمز
إثبات ملكية مؤقت يوضع في البايو).

قواعد ثابتة في هذا الملف:
  * stdlib فقط، ولا حالة عالمية، ولا كتابة على القرص.
  * الشبكة لا تحدث إلا في أداة واحدة (26 سلسلة التحويلات) وعبر دالة
    ``fetch`` قابلة للحقن؛ التنفيذ الافتراضي مهذب ومحدود: مهلة، حد
    حجم قراءة، User-Agent واضح يعرّف نفسه، بلا كوكيز وبلا تسجيل دخول
    وبلا تتبّع تلقائي للتحويلات (نمشيها قفزة قفزة ونفحص كل قفزة).
  * أداة 23 لا تقيس بنفسها: تستقبل ``measurer`` يحقنه المنسق من قياس
    /social القائم، فلا طلبات شبكية مكررة من هنا.
  * البريد والهاتف يخرجان مقنّعين دائماً — لا تعيد أي دالة أو بطاقة
    القيمة الخام، حتى داخل القاموس.
  * كل درجة أو تصنيف له قاعدة معلنة في البطاقة نفسها، وكل قائمة
    مرجعية (حدود المنصات، الوسوم المقيدة تاريخياً) معلنة المصدر
    والحدود؛ لا ادعاء شمول ولا ضمان قبول عند المنصة.
  * البوت لا يطلب كلمة مرور ولا رمز جلسة ولا كود تحقق أبداً؛ رمز
    إثبات الملكية هنا يضعه صاحب الحساب بنفسه في بايو حسابه العام
    مؤقتاً ثم يحذفه، ولا يُرسل أي سر إلى البوت.

API (كل بطاقة عربية، وكل نتيجة محسوبة من المدخل):

  21  analyze_bio(text, platform="instagram") -> dict
      bio_card(text_or_result, platform="instagram") -> str
  22  generate_bios(name, profession, city="", goal="",
                    lang="both") -> list[str]        # كل نسخة ≤150
      bios_card(bios) -> str
  23  brand_map(username, measurer=None, platforms=None) -> dict
        measurer(platform_key, username)
            -> "taken" | "free" | "unknown"
      brand_card(result) -> str
  26  redirect_chain(url, fetch=None, max_hops=10) -> dict
        fetch(url) -> (status:int, headers:dict)
                   | {"status": int, "headers": dict}
      redirect_card(result) -> str
      validate_public_url(url) -> (bool, str)   # حارس SSRF وحده
  27  exposed_contacts(text) -> dict            # مقنّع دائماً
      contacts_card(result) -> str
  28  mentions_hashtags(captions: list[str]) -> dict
      mentions_hashtags_card(result) -> str
  29  posts_index(posts: list[dict]) -> str     # من بيانات معطاة
  30  profile_snapshot(username="", display_name="", bio="",
                       photo_url="", photo_bytes=None, followers=None,
                       platform="instagram", taken_at="") -> dict
      snapshot_diff(old, new) -> dict
      snapshot_card(diff) -> str
  33  hashtag_check(tags) -> dict               # list أو نص
      hashtag_check_card(result) -> str
  34  generate_hashtags(caption, topic="") -> dict
      generate_hashtags_card(result) -> str

  مساعدان:
      parse_profile_url(url) -> dict | None     # إنستا/فيسبوك فقط
      bio_code(prefix="HARIS") -> str
      code_in_text(code, text) -> bool
      bio_code_card(code) -> str
"""
import hashlib
import http.client
import ipaddress
import re
import secrets
import socket
import ssl
import unicodedata
from collections import Counter
from datetime import datetime
from urllib.parse import quote, unquote, urljoin, urlparse

__all__ = [
    "PLATFORM_BIO_LIMITS", "BRAND_PLATFORMS", "BANNED_HASHTAG_EXAMPLES",
    "analyze_bio", "bio_card", "generate_bios", "bios_card",
    "brand_map", "brand_card",
    "redirect_chain", "redirect_card", "validate_public_url",
    "exposed_contacts", "contacts_card",
    "mentions_hashtags", "mentions_hashtags_card",
    "posts_index",
    "profile_snapshot", "snapshot_diff", "snapshot_card",
    "hashtag_check", "hashtag_check_card",
    "generate_hashtags", "generate_hashtags_card",
    "parse_profile_url", "bio_code", "code_in_text", "bio_code_card",
]

USER_AGENT = "HarisCastleBot/1.0 (+public redirect check; no cookies, no login)"
FETCH_TIMEOUT = 8.0          # ثوانٍ لكل قفزة
FETCH_MAX_BYTES = 65536      # نقرأ الترويسات عملياً؛ الجسم لا يلزمنا

# حدود بايو معلنة من المنصات وقت الكتابة (2026-12). قد تتغير؛ البطاقة
# تذكر أنها حدود معروفة لا وعد قبول، والمنصة هي الحكم عند الحفظ.
PLATFORM_BIO_LIMITS = {
    "instagram": 150,
    "facebook": 101,     # سطر التعريف (Intro) في البروفايل
    "tiktok": 80,
    "x": 160,
    "twitter": 160,
    "telegram": 70,
    "whatsapp": 139,     # «حول» (About)
    "threads": 150,
    "youtube": 1000,     # وصف القناة
    "linkedin": 220,     # العنوان المهني (Headline)
}
PLATFORM_NAMES_AR = {
    "instagram": "إنستغرام", "facebook": "فيسبوك", "tiktok": "تيك توك",
    "x": "إكس", "twitter": "إكس", "telegram": "تيليجرام",
    "whatsapp": "واتساب", "threads": "ثريدز", "youtube": "يوتيوب",
    "linkedin": "لينكدإن",
}

# ---------------------------------------------------------------- helpers

_EMOJI_RE = re.compile(
    "[\U0001F000-\U0001FAFF\u2600-\u26FF\u2700-\u27BF\u2B00-\u2BFF"
    "\uFE0F\u200D]")
_URL_RE = re.compile(r"https?://[^\s<>\")\]]+|www\.[^\s<>\")\]]+", re.I)
_MENTION_RE = re.compile(r"(?<![\w.])@([A-Za-z0-9._]{1,30})")
_HASHTAG_RE = re.compile(r"#([^\s#@.,;:!?()\[\]{}<>\"'«»/\\|]+)")
_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_+\-]{2,}|[\u0600-\u06FF]{3,}")

_STOPWORDS = frozenset("""
the and for with you your from this that are was were will have has had
not but all can our out who get one two new now day way use see how its
في من إلى على عن أن إن ما لا لم لن هو هي كان كانت يكون تكون هذا هذه
ذلك تلك مع عند لدى بين غير كل أي أيضا بعد قبل عندي لدي أنا نحن أنت
كيف ماذا لماذا متى أين هل منه منها فيه فيها عليه عليها إليه إليها
""".split())


def _s(value):
    return "" if value is None else str(value)


def _keywords(text, limit=8):
    """أكثر الكلمات دلالة: تكرار بعد حذف كلمات الوقف والروابط والوسوم."""
    cleaned = _URL_RE.sub(" ", _s(text))
    cleaned = _HASHTAG_RE.sub(" ", _MENTION_RE.sub(" ", cleaned))
    counts = Counter()
    for word in _WORD_RE.findall(cleaned):
        low = word.lower()
        if low in _STOPWORDS or len(low) < 3:
            continue
        counts[low] += 1
    return [w for w, _ in counts.most_common(limit)]


def _mask_email(email):
    local, _, domain = email.partition("@")
    head = local[:1] or "•"
    return "%s•••@%s" % (head, domain)


def _mask_phone(raw):
    """تقنيع هاتف: يبقى مفتاح الدولة التقريبي وآخر رقمين فقط."""
    digits = re.sub(r"\D", "", _s(raw))
    if len(digits) < 4:
        return "•••"
    last2 = digits[-2:]
    if _s(raw).strip().startswith("+") or digits.startswith("00"):
        body = digits[2:] if digits.startswith("00") else digits
        return "+%s ••• ••• %s" % (body[:3], last2)
    return "%s•• ••• •%s" % (digits[:1], last2)


def _footer(text):
    return "\nالمصدر والحد: %s" % text


# ------------------------------------------------------- 21: محلل البايو

_CTA_PATTERNS = [
    r"تواصل", r"راسل", r"احجز", r"اشترك", r"تابع(?:ني|نا)?\b", r"اطلب",
    r"اضغط", r"الرابط", r"واتساب", r"للطلب", r"للتواصل", r"للحجز",
    r"\bdm\b", r"contact", r"\bbook\b", r"follow", r"subscribe",
    r"\border\b", r"link in bio", r"whatsapp", r"shop now", r"join",
]
_CTA_RE = re.compile("|".join(_CTA_PATTERNS), re.I)


def analyze_bio(text, platform="instagram"):
    """21 — تحليل بايو: طول/حد، كلمات مفتاحية، روابط، CTA، إيموجي، أسطر.

    درجة الوضوح (0–100) بقاعدة معلنة، مجموعها 100:
      ضمن حد المنصة وغير فارغ 20 · طول كافٍ (≥30) 15 (10–29: 8) ·
      كلمات مفتاحية ≥3: 15 (واحدة على الأقل: 8) · دعوة لإجراء CTA: 20 ·
      رابط أو منشن: 15 · أسطر 2–4: 10 (سطر واحد: 5، أكثر من 4: 3) ·
      إيموجي 1–4: 5 (صفر: 2، أكثر من 8: 0).
    الدرجة قياس شكلي للوضوح، لا حكم على جودة المحتوى ولا وعد نمو.
    """
    text = _s(text)
    platform = _s(platform).lower() or "instagram"
    limit = PLATFORM_BIO_LIMITS.get(platform)
    length = len(text)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    links = _URL_RE.findall(text)
    mentions = _MENTION_RE.findall(text)
    hashtags = _HASHTAG_RE.findall(text)
    emojis = _EMOJI_RE.findall(text)
    # لا نحسب علامات التركيب (VS16/ZWJ) إيموجي مستقلاً
    emoji_count = sum(1 for e in emojis if e not in ("\uFE0F", "\u200D"))
    keywords = _keywords(text)
    cta_hits = sorted({m.group(0).lower() for m in _CTA_RE.finditer(text)})
    words = [w for w in re.split(r"\s+", text.strip()) if w]

    reasons = []
    score = 0
    if text.strip() and (limit is None or length <= limit):
        score += 20
        reasons.append("ضمن حد المنصة وغير فارغ: +20")
    elif text.strip():
        reasons.append("يتجاوز حد المنصة: +0")
    else:
        reasons.append("بايو فارغ: +0")
    if length >= 30:
        score += 15
        reasons.append("طول كافٍ لشرح من أنت (≥30 حرفاً): +15")
    elif length >= 10:
        score += 8
        reasons.append("طول قصير (10–29 حرفاً): +8")
    else:
        reasons.append("طول شحيح جداً: +0")
    if len(keywords) >= 3:
        score += 15
        reasons.append("كلمات مفتاحية واضحة (≥3): +15")
    elif keywords:
        score += 8
        reasons.append("كلمة مفتاحية واحدة على الأقل: +8")
    else:
        reasons.append("لا كلمات مفتاحية قابلة للبحث: +0")
    if cta_hits:
        score += 20
        reasons.append("دعوة لإجراء (CTA): +20")
    else:
        reasons.append("لا دعوة لإجراء: +0")
    if links or mentions:
        score += 15
        reasons.append("رابط أو منشن يقود الزائر لخطوة تالية: +15")
    else:
        reasons.append("لا رابط ولا منشن: +0")
    if 2 <= len(lines) <= 4:
        score += 10
        reasons.append("مقسّم على 2–4 أسطر: +10")
    elif len(lines) == 1:
        score += 5
        reasons.append("سطر واحد: +5")
    elif len(lines) > 4:
        score += 3
        reasons.append("أسطر كثيرة (>4) تشتت العين: +3")
    if 1 <= emoji_count <= 4:
        score += 5
        reasons.append("إيموجي معتدل (1–4): +5")
    elif emoji_count == 0:
        score += 2
        reasons.append("بلا إيموجي: +2")
    elif emoji_count <= 8:
        score += 2
        reasons.append("إيموجي كثير (5–8): +2")
    else:
        reasons.append("إيموجي مفرط (>8): +0")

    tips = []
    if limit is not None and length > limit:
        tips.append("اختصر %d حرفاً ليدخل حد %s (%d)."
                    % (length - limit,
                       PLATFORM_NAMES_AR.get(platform, platform), limit))
    if not cta_hits:
        tips.append("أضف دعوة واحدة واضحة: «للتواصل واتساب» أو «احجز من الرابط».")
    if not links and not mentions:
        tips.append("ضع رابطاً واحداً أو منشن حسابك الثاني إن وجد.")
    if len(lines) == 1 and length > 60:
        tips.append("قسّمه على سطرين أو ثلاثة: من أنت / ماذا تقدم / كيف يصلون إليك.")
    if emoji_count > 8:
        tips.append("خفف الإيموجي؛ أكثر من 8 يزاحم الكلمات المفتاحية.")
    if len(keywords) < 3:
        tips.append("اذكر مهنتك ومدينتك أو مجالك بكلمات يبحث عنها الناس.")

    grade = ("ممتاز" if score >= 85 else "جيد" if score >= 65 else
             "مقبول" if score >= 45 else "يحتاج عملاً")
    return {
        "platform": platform,
        "platform_ar": PLATFORM_NAMES_AR.get(platform, platform),
        "limit": limit,
        "length": length,
        "remaining": (limit - length) if limit is not None else None,
        "over_by": max(0, length - limit) if limit is not None else 0,
        "fits": (length <= limit) if limit is not None else None,
        "line_count": len(lines),
        "word_count": len(words),
        "emoji_count": emoji_count,
        "links": links,
        "link_count": len(links),
        "mentions": mentions,
        "hashtags": hashtags,
        "keywords": keywords,
        "has_cta": bool(cta_hits),
        "cta_hits": cta_hits,
        "clarity_score": score,
        "clarity_grade": grade,
        "score_reasons": reasons,
        "tips": tips,
    }


def bio_card(text_or_result, platform="instagram"):
    """بطاقة 21 العربية. تقبل نص البايو أو نتيجة analyze_bio."""
    r = (text_or_result if isinstance(text_or_result, dict)
         else analyze_bio(text_or_result, platform))
    lines = ["🧾 تحليل البايو — %s" % r["platform_ar"]]
    if r["limit"] is not None:
        state = ("✅ ضمن الحد" if r["fits"]
                 else "⛔ يتجاوز الحد بـ%d حرفاً" % r["over_by"])
        lines.append("الطول: %d / %d حرفاً (%s، المتبقي %d)"
                     % (r["length"], r["limit"], state, r["remaining"]))
    else:
        lines.append("الطول: %d حرفاً (لا حد معروف لهذه المنصة عندنا)"
                     % r["length"])
    lines.append("أسطر: %d · كلمات: %d · إيموجي: %d"
                 % (r["line_count"], r["word_count"], r["emoji_count"]))
    lines.append("روابط: %d · منشن: %d · هاشتاغ: %d"
                 % (r["link_count"], len(r["mentions"]), len(r["hashtags"])))
    if r["keywords"]:
        lines.append("كلمات مفتاحية: %s" % "، ".join(r["keywords"]))
    lines.append("دعوة لإجراء (CTA): %s"
                 % ("موجودة (%s)" % "، ".join(r["cta_hits"])
                    if r["has_cta"] else "غير موجودة"))
    lines.append("درجة الوضوح: %d/100 — %s"
                 % (r["clarity_score"], r["clarity_grade"]))
    lines.append("قاعدة الدرجة: حدّ المنصة 20 + طول كافٍ 15 + كلمات "
                 "مفتاحية 15 + CTA ‏20 + رابط/منشن 15 + تقسيم أسطر 10 "
                 "+ إيموجي معتدل 5.")
    for tip in r["tips"]:
        lines.append("💡 %s" % tip)
    lines.append(_footer("الدرجة قياس شكلي للوضوح من نصك أنت، لا وعد "
                         "نمو؛ وحدود المنصات قد تتغير والحكم عند الحفظ."))
    return "\n".join(lines)


# ------------------------------------------------------- 22: مولّد بايو

def _fit(text, limit=150):
    """يقصّ عند حد حرفي مع إبقاء آخر كلمة كاملة قدر الإمكان."""
    text = re.sub(r"\s+", " ", _s(text)).strip()
    if len(text) <= limit:
        return text
    cut = text[:limit - 1]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut.rstrip(" |·،,") + "…"


def generate_bios(name, profession, city="", goal="", lang="both"):
    """22 — نسخ بايو جاهزة عربية/إنجليزية، كل نسخة ≤150 حرفاً (حد إنستا).

    القوالب ثابتة ومعلنة، والمتغيرات من مدخلك فقط؛ لا نخترع إنجازات
    ولا أرقام متابعين. lang: "ar" أو "en" أو "both".
    """
    name = _s(name).strip() or "اسمك"
    profession = _s(profession).strip() or "مهنتك"
    city = _s(city).strip()
    goal = _s(goal).strip()
    lang = _s(lang).lower()
    if lang not in ("ar", "en", "both"):
        lang = "both"

    ar = []
    ar.append("%s | %s%s%s" % (
        name, profession,
        (" · %s" % city) if city else "",
        (" — %s" % goal) if goal else ""))
    ar.append("%s — %s%s\n%s\nللتواصل: راسلني خاص 📩" % (
        name, profession,
        (" في %s" % city) if city else "",
        goal or "أشارك خبرتي هنا خطوة بخطوة"))
    ar.append("أنا %s، %s%s.\n%s\nتابعني للمزيد 👇" % (
        name, profession,
        (" من %s" % city) if city else "",
        goal or "محتوى عملي بلا حشو"))
    ar.append("%s ✦ %s%s\n%s" % (
        profession, name,
        (" · 📍%s" % city) if city else "",
        ("🎯 %s" % goal) if goal else "🎯 أبني وأشارك ما أتعلمه"))

    en = []
    en.append("%s ✦ %s%s%s 👇" % (
        name, profession,
        (" · %s" % city) if city else "",
        (" — %s" % goal) if goal else ""))
    en.append("%s — %s%s\n%s\nDM for inquiries 📩" % (
        name, profession,
        (" based in %s" % city) if city else "",
        goal or "Sharing what I learn, step by step"))
    en.append("I'm %s, a %s%s.\n%s\nFollow for more 👇" % (
        name, profession,
        (" from %s" % city) if city else "",
        goal or "Practical content, no fluff"))
    en.append("%s | %s%s\n%s" % (
        profession, name,
        (" · 📍%s" % city) if city else "",
        ("🎯 %s" % goal) if goal else "🎯 Building in public"))

    picked = (ar if lang == "ar" else en if lang == "en" else ar + en)
    out, seen = [], set()
    for bio in picked:
        # الأسطر تبقى؛ القصّ لكل سطر على حدة ثم للمجموع إن لزم
        fitted = "\n".join(_fit(ln, 150) for ln in bio.splitlines())
        if len(fitted) > 150:
            fitted = _fit(fitted.replace("\n", " | "), 150)
        if fitted not in seen:
            seen.add(fitted)
            out.append(fitted)
    return out


def bios_card(bios):
    bios = list(bios or [])
    lines = ["✍️ نسخ بايو جاهزة: %d نسخة (كل نسخة ≤150 حرفاً — "
             "حد إنستغرام)" % len(bios)]
    if not bios:
        lines.append("نسخ مولّدة: 0 · مجموع الأحرف: 0")
    for i, bio in enumerate(bios, 1):
        lines.append("\n— نسخة %d (%d حرفاً):\n%s" % (i, len(bio), bio))
    lines.append(_footer("قوالب ثابتة بمتغيراتك أنت؛ عدّلها بصوتك قبل "
                         "النشر، ولا تضف إنجازاً لم يحدث."))
    return "\n".join(lines)


# ------------------------------------------------- 23: خريطة العلامة

# (مفتاح المنصة، الاسم العربي، قالب رابط البروفايل العام)
BRAND_PLATFORMS = [
    ("instagram", "إنستغرام", "https://www.instagram.com/{u}/"),
    ("facebook", "فيسبوك", "https://www.facebook.com/{u}"),
    ("tiktok", "تيك توك", "https://www.tiktok.com/@{u}"),
    ("x", "إكس", "https://x.com/{u}"),
    ("youtube", "يوتيوب", "https://www.youtube.com/@{u}"),
    ("telegram", "تيليجرام", "https://t.me/{u}"),
    ("threads", "ثريدز", "https://www.threads.net/@{u}"),
    ("snapchat", "سناب شات", "https://www.snapchat.com/add/{u}"),
    ("github", "غيت هاب", "https://github.com/{u}"),
    ("linkedin", "لينكدإن", "https://www.linkedin.com/in/{u}"),
]
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._]{1,30}$")
_STATUS_SYNONYMS = {
    "taken": "taken", "exists": "taken", "found": "taken",
    "free": "free", "available": "free", "not_found": "free",
    "unknown": "unknown", "error": "unknown", "": "unknown",
}


def brand_map(username, measurer=None, platforms=None):
    """23 — خريطة علامة: حالة اسم المستخدم عبر المنصات.

    القياس نفسه لا يحدث هنا: ``measurer(platform_key, username)`` يحقنه
    المنسق من قياس /social القائم ويعيد "taken"/"free"/"unknown".
    بلا measurer تعود كل النتائج unknown بصراحة، وأي استثناء من
    measurer يتحول إلى unknown لتلك المنصة وحدها.
    نسبة الاتساق = المأخوذ ÷ (المأخوذ + الحر) بين النتائج المعروفة فقط.
    """
    username = _s(username).strip().lstrip("@").strip()
    chosen = BRAND_PLATFORMS
    if platforms:
        wanted = {_s(p).lower() for p in platforms}
        chosen = [p for p in BRAND_PLATFORMS if p[0] in wanted]
    if not _USERNAME_RE.match(username):
        return {"username": username, "valid": False,
                "error": "اسم مستخدم غير صالح للقياس: حروف إنجليزية "
                         "وأرقام ونقطة وشرطة سفلية، 1–30 حرفاً.",
                "results": [], "taken": 0, "free": 0, "unknown": 0,
                "consistency": None}
    results = []
    for key, label, template in chosen:
        status = "unknown"
        if measurer is not None:
            try:
                status = _STATUS_SYNONYMS.get(
                    _s(measurer(key, username)).strip().lower(), "unknown")
            except Exception:
                status = "unknown"
        results.append({
            "platform": key, "label_ar": label, "status": status,
            "url": template.format(u=quote(username, safe="._")),
        })
    taken = sum(1 for r in results if r["status"] == "taken")
    free = sum(1 for r in results if r["status"] == "free")
    unknown = sum(1 for r in results if r["status"] == "unknown")
    known = taken + free
    return {
        "username": username, "valid": True, "error": None,
        "results": results, "taken": taken, "free": free,
        "unknown": unknown,
        "consistency": round(taken / known, 3) if known else None,
        "measured": measurer is not None,
    }


def brand_card(result):
    if not result.get("valid"):
        name = _s(result.get("username"))
        return ("🗺️ خريطة العلامة\n⛔ %s\n"
                "الاسم المُدخل: @%s · طوله %d حرفًا · منصات "
                "مفحوصة: 0 · مأخوذ 0 · حر 0 · غير معروف 0\n"
                "المصدر والحد: فحص صيغة الاسم محليًا قبل أي "
                "قياس منصات."
                % (result.get("error", "مدخل غير صالح"),
                   name, len(name)))
    icon = {"taken": "🔴 مأخوذ", "free": "🟢 حرّ ظاهرياً",
            "unknown": "⚪ غير معروف"}
    lines = ["🗺️ خريطة العلامة — @%s" % result["username"]]
    for r in result["results"]:
        lines.append("%s: %s\n   %s" % (r["label_ar"], icon[r["status"]],
                                        r["url"]))
    lines.append("المجموع: مأخوذ %d · حر %d · غير معروف %d"
                 % (result["taken"], result["free"], result["unknown"]))
    known = result["taken"] + result["free"]
    lines.append("اتساق العلامة: %d%% (مأخوذ %d من معروف %d من "
                 "أصل %d منصة مفحوصة)."
                 % (round((result["consistency"] or 0) * 100),
                    result["taken"], known,
                    len(result["results"])))
    if not result.get("measured"):
        lines.append("⚠️ لم يُحقن مقياس، فكل النتائج «غير معروف» — "
                     "لا قياس فعلي حدث.")
    lines.append(_footer("«حر» يعني أن القياس العام لم يجد حساباً بهذا "
                         "الاسم وقت الفحص؛ قد يكون محجوزاً أو ممنوعاً "
                         "عند المنصة، والتسجيل وحده يحسم."))
    return "\n".join(lines)


# ------------------------------------------- 26: سلسلة التحويلات + SSRF

_SHORTENERS = frozenset("""
bit.ly t.co tinyurl.com goo.gl ow.ly is.gd buff.ly rb.gy cutt.ly
shorturl.at s.id rebrand.ly bl.ink lnkd.in fb.me youtu.be
""".split())
_PRIVATE_SUFFIXES = (".local", ".internal", ".home", ".lan", ".corp",
                     ".intranet", ".localhost")


def _host_is_numeric_form(host):
    """يلتقط صيغ IP المموّهة: عدد وحيد، hex، أوكتال، أجزاء رقمية."""
    if re.fullmatch(r"0[xX][0-9a-fA-F]+", host):
        return True
    if re.fullmatch(r"\d+", host):
        return True
    parts = host.split(".")
    return len(parts) > 1 and all(
        re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", p) for p in parts)


def validate_public_url(url):
    """حارس SSRF وحده: (True, "") أو (False, سبب عربي).

    يرفض: غير http/https، بيانات دخول داخل الرابط، منفذاً غير 80/443،
    localhost ونطاقات داخلية، IP حرفياً غير عام (خاص/محلي/رابط-محلي/
    محجوز/متعدد البث)، وصيغ IP رقمية مموّهة (2130706433، 0x7f000001).
    لا يحلّ DNS؛ الحلّ وفحص النتائج مسؤولية الجالب الافتراضي.
    """
    url = _s(url).strip()
    if not url or len(url) > 2048:
        return False, "رابط فارغ أو أطول من 2048 حرفاً"
    try:
        parsed = urlparse(url)
    except ValueError:
        return False, "رابط لا يُقرأ"
    if parsed.scheme.lower() not in ("http", "https"):
        return False, "المخطط مرفوض: http وhttps فقط"
    if parsed.username or parsed.password:
        return False, "بيانات دخول داخل الرابط مرفوضة"
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return False, "لا مضيف في الرابط"
    if "%" in host:
        return False, "مضيف بترميز منطقة (zone id) مرفوض"
    try:
        port = parsed.port
    except ValueError:
        return False, "منفذ لا يُقرأ"
    if port is not None and port not in (80, 443):
        return False, "منفذ غريب مرفوض: 80 و443 فقط"
    if host == "localhost" or host.endswith(_PRIVATE_SUFFIXES):
        return False, "مضيف محلي/داخلي مرفوض"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if not ip.is_global:
            return False, "عنوان IP غير عام مرفوض (خاص/محلي/محجوز)"
        return True, ""
    if _host_is_numeric_form(host):
        return False, "صيغة IP رقمية مموّهة مرفوضة"
    if "." not in host:
        return False, "اسم مضيف بلا نطاق مرفوض"
    if not re.fullmatch(r"[a-z0-9\-\.]+", host) or ".." in host:
        return False, "اسم مضيف غير سليم"
    return True, ""


def _resolve_and_check(host):
    """يحلّ DNS ويرفض إن كان أي عنوان ناتج غير عام (ضد إعادة الربط
    البسيطة). يبقى احتمال TOCTOU نظري بين الفحص والاتصال معلناً."""
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    if not infos:
        raise OSError("لا نتائج DNS")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise OSError("يحلّ المضيف إلى عنوان غير عام: %s" % ip)


def _default_fetch(url):
    """جالب افتراضي مهذب: HEAD (ثم GET عند 405/501)، بلا كوكيز، بلا
    تتبع تحويلات، مهلة وحد قراءة، وفحص DNS قبل الاتصال."""
    parsed = urlparse(url)
    host = parsed.hostname
    _resolve_and_check(host)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*",
               "Connection": "close"}
    for method in ("HEAD", "GET"):
        if parsed.scheme.lower() == "https":
            conn = http.client.HTTPSConnection(
                host, parsed.port or 443, timeout=FETCH_TIMEOUT,
                context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(
                host, parsed.port or 80, timeout=FETCH_TIMEOUT)
        try:
            conn.request(method, path, headers=headers)
            resp = conn.getresponse()
            resp.read(FETCH_MAX_BYTES)
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            if method == "HEAD" and resp.status in (405, 501):
                continue
            return resp.status, hdrs
        finally:
            conn.close()
    return 0, {}


def redirect_chain(url, fetch=None, max_hops=10):
    """26 — سلسلة تحويلات رابط عام، قفزة قفزة مع فحص SSRF لكل قفزة.

    ``fetch(url)`` قابل للحقن للاختبار؛ الافتراضي _default_fetch.
    يعيد dict فيه hops وfinal_url وfinal_status وverdict وblocked_reason
    وعلمَا https_downgrade وcross_domain وis_shortener.
    """
    fetch = fetch or _default_fetch
    try:
        max_hops = max(1, min(20, int(max_hops)))
    except (TypeError, ValueError):
        max_hops = 10
    current = _s(url).strip()
    result = {"start_url": current, "hops": [], "final_url": None,
              "final_status": None, "hop_count": 0, "verdict": None,
              "blocked_reason": None, "error": None,
              "https_downgrade": False, "cross_domain": False,
              "is_shortener": False, "loop": False}
    ok, reason = validate_public_url(current)
    if not ok:
        result["verdict"] = "blocked"
        result["blocked_reason"] = reason
        return result
    start_host = (urlparse(current).hostname or "").lower()
    result["is_shortener"] = start_host in _SHORTENERS or any(
        start_host.endswith("." + s) for s in _SHORTENERS)
    visited = []
    for _ in range(max_hops + 1):
        if current in visited:
            result["loop"] = True
            result["verdict"] = "loop"
            result["final_url"] = current
            break
        visited.append(current)
        try:
            fetched = fetch(current)
        except Exception as exc:  # شبكة/DNS/مهلة — خطأ صادق لا انهيار
            result["verdict"] = "error"
            result["error"] = "%s: %s" % (type(exc).__name__, exc)
            result["final_url"] = current
            break
        if isinstance(fetched, dict):
            status = fetched.get("status")
            headers = fetched.get("headers") or {}
            location = fetched.get("location") or headers.get("location") \
                or headers.get("Location")
        else:
            status, headers = fetched
            headers = headers or {}
            location = headers.get("location") or headers.get("Location")
        try:
            status = int(status)
        except (TypeError, ValueError):
            status = 0
        hop = {"url": current, "status": status,
               "location": _s(location) if location else None}
        result["hops"].append(hop)
        result["final_url"] = current
        result["final_status"] = status
        if status in (301, 302, 303, 307, 308) and location:
            nxt = urljoin(current, _s(location).strip())
            if urlparse(current).scheme == "https" \
                    and urlparse(nxt).scheme == "http":
                result["https_downgrade"] = True
            ok, reason = validate_public_url(nxt)
            if not ok:
                result["verdict"] = "blocked"
                result["blocked_reason"] = "قفزة تحويل مرفوضة: %s" % reason
                result["final_url"] = nxt
                break
            if len(result["hops"]) > max_hops:
                result["verdict"] = "too_many_hops"
                break
            current = nxt
            continue
        result["verdict"] = ("ok" if 200 <= status < 400 else
                             "http_error" if status else "error")
        break
    else:
        result["verdict"] = "too_many_hops"
    result["hop_count"] = len(result["hops"])
    final_host = (urlparse(result["final_url"] or "").hostname or "").lower()
    result["cross_domain"] = bool(final_host and final_host != start_host)
    return result


def redirect_card(result):
    lines = ["🔗 سلسلة التحويلات — قفزات مقاسة: %d"
             % len(result.get("hops") or []),
             "البداية: %s" % result["start_url"]]
    if result.get("is_shortener"):
        lines.append("⚠️ رابط مختصر معروف — الوجهة الحقيقية أدناه.")
    for i, hop in enumerate(result["hops"], 1):
        lines.append("%d) [HTTP %s] %s"
                     % (i, hop["status"] or 0, hop["url"]))
        if hop.get("location"):
            lines.append("   ↪ إلى: %s" % hop["location"])
    verdict_ar = {
        "ok": "✅ وصل لوجهة نهائية", "blocked": "⛔ أُوقف الفحص حمايةً",
        "loop": "🔁 حلقة تحويلات", "too_many_hops": "⛔ تحويلات كثيرة جداً",
        "http_error": "⚠️ الوجهة ردت بخطأ HTTP", "error": "⚠️ تعذر الجلب",
    }.get(result.get("verdict"),
          "حالة غير مصنفة (%s)" % result.get("verdict"))
    lines.append("الحكم: %s" % verdict_ar)
    if result.get("blocked_reason"):
        lines.append("سبب الإيقاف: %s" % result["blocked_reason"])
    if result.get("error"):
        lines.append("الخطأ: %s" % result["error"])
    if result.get("final_url"):
        lines.append("الوجهة الأخيرة: %s (HTTP %s)"
                     % (result["final_url"],
                        result.get("final_status") or 0))
    if result.get("https_downgrade"):
        lines.append("🚨 تنزيل أمان: تحويل من https إلى http في الطريق.")
    if result.get("cross_domain"):
        lines.append("ملاحظة: الوجهة على نطاق مختلف عن البداية.")
    lines.append(_footer("فحصنا الترويسات فقط بلا دخول وبلا كوكيز، "
                         "ورفضنا أي قفزة نحو عنوان خاص أو محلي. "
                         "سلامة الوجهة نفسها لا يضمنها هذا الفحص."))
    return "\n".join(lines)


# ------------------------------------------- 27: بيانات تواصل مكشوفة

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_WA_RE = re.compile(
    r"(?:wa\.me/|api\.whatsapp\.com/send\?phone=|chat\.whatsapp\.com/)"
    r"(\+?\d[\d\s\-]{6,}\d)", re.I)
_PHONE_CANDIDATE_RE = re.compile(r"(?<!\d)(\+?\d[\d\s().\-]{7,}\d)(?!\d)")


def exposed_contacts(text):
    """27 — بريد/هاتف/واتساب مكشوف في نص عام، مقنّع دائماً.

    لا تعيد الدالة أي قيمة خام: البريد a•••@domain، والهاتف مفتاح
    تقريبي وآخر رقمين. أرقام واتساب لا تُحسب مرتين كهاتف أيضاً.
    الهاتف بلا مفتاح دولي يُقبل فقط 9–12 رقماً يبدأ بـ7 أو 0 (تقليل
    الإيجابيات الكاذبة من التواريخ والمعرّفات) — حدّ معلن.
    """
    text = _s(text)
    work = text
    whatsapp = []
    for m in _WA_RE.finditer(work):
        digits = re.sub(r"\D", "", m.group(1))
        if 7 <= len(digits) <= 15:
            whatsapp.append(_mask_phone("+" + digits))
    work = _WA_RE.sub(" ", work)

    emails = [_mask_email(m.group(0)) for m in _EMAIL_RE.finditer(work)]
    work = _EMAIL_RE.sub(" ", work)

    phones = []
    for m in _PHONE_CANDIDATE_RE.finditer(work):
        raw = m.group(1).strip()
        digits = re.sub(r"\D", "", raw)
        if raw.startswith("+"):
            if not (8 <= len(digits) <= 15):
                continue
        else:
            if not (9 <= len(digits) <= 12) or digits[0] not in "70":
                continue
        phones.append(_mask_phone(raw))

    # إزالة التكرار مع حفظ الترتيب
    def dedupe(seq):
        seen, out = set(), []
        for item in seq:
            if item not in seen:
                seen.add(item)
                out.append(item)
        return out

    emails, phones, whatsapp = dedupe(emails), dedupe(phones), dedupe(whatsapp)
    total = len(emails) + len(phones) + len(whatsapp)
    risk = ("لا شيء مكشوف" if total == 0 else
            "منخفض" if total == 1 else "متوسط" if total <= 3 else "عالٍ")
    tips = []
    if phones or whatsapp:
        tips.append("رقمك المكشوف باب للسبام وانتحال واتساب؛ استخدم زر "
                    "تواصل المنصة أو رقم عمل منفصلاً.")
    if emails:
        tips.append("بريد مكشوف يعني رسائل تصيد موجهة؛ فعّل التحقق "
                    "بخطوتين وراجع قواعد إعادة التوجيه.")
    if not total:
        tips.append("لم نجد بريداً أو هاتفاً أو رابط واتساب في هذا النص.")
    return {"emails": emails, "phones": phones, "whatsapp": whatsapp,
            "email_count": len(emails), "phone_count": len(phones),
            "whatsapp_count": len(whatsapp), "total": total,
            "risk": risk, "tips": tips}


def contacts_card(result):
    lines = ["🕵️ بيانات تواصل مكشوفة (مقنّعة دائماً)"]
    lines.append("بريد: %d%s" % (result["email_count"],
                 (" — " + "، ".join(result["emails"]))
                 if result["emails"] else ""))
    lines.append("هاتف: %d%s" % (result["phone_count"],
                 (" — " + "، ".join(result["phones"]))
                 if result["phones"] else ""))
    lines.append("واتساب: %d%s" % (result["whatsapp_count"],
                 (" — " + "، ".join(result["whatsapp"]))
                 if result["whatsapp"] else ""))
    lines.append("مستوى الانكشاف: %s (المجموع %d)"
                 % (result["risk"], result["total"]))
    for tip in result["tips"]:
        lines.append("💡 %s" % tip)
    lines.append(_footer("نفحص النص الذي أعطيتنا إياه فقط ونقنّع كل ما "
                         "نجده؛ أرقام بلا مفتاح دولي لا تُقبل إلا بصيغة "
                         "محلية معروفة، فقد يفوتنا رقم مكتوب بحروف."))
    return "\n".join(lines)


# ------------------------------------------- 28: منشن وهاشتاغ

def mentions_hashtags(captions):
    """28 — تكرار وترتيب المنشن والهاشتاغ عبر كابشنات معطاة."""
    if isinstance(captions, str):
        captions = [captions]
    captions = [_s(c) for c in (captions or [])]
    mentions, hashtags = Counter(), Counter()
    per_caption_tags = []
    for cap in captions:
        found_m = [m.lower() for m in _MENTION_RE.findall(cap)]
        found_h = [h.lower() for h in _HASHTAG_RE.findall(cap)]
        mentions.update(found_m)
        hashtags.update(found_h)
        per_caption_tags.append(len(found_h))
    n = len(captions)
    over = [i + 1 for i, c in enumerate(per_caption_tags) if c > 30]
    in_all = ([t for t, c in hashtags.items() if n and c >= n]
              if n > 1 else [])
    return {
        "caption_count": n,
        "mentions": mentions.most_common(),
        "hashtags": hashtags.most_common(),
        "unique_mentions": len(mentions),
        "unique_hashtags": len(hashtags),
        "total_mentions": sum(mentions.values()),
        "total_hashtags": sum(hashtags.values()),
        "avg_hashtags_per_caption": (round(sum(per_caption_tags) / n, 2)
                                     if n else 0),
        "max_hashtags_in_caption": max(per_caption_tags) if n else 0,
        "captions_over_30_hashtags": over,
        "hashtags_in_every_caption": sorted(in_all),
    }


def mentions_hashtags_card(result):
    lines = ["🏷️ المنشن والهاشتاغ في %d كابشن" % result["caption_count"]]
    if result["mentions"]:
        lines.append("المنشن (الأكثر تكراراً أولاً):")
        lines += ["  @%s ×%d" % (m, c) for m, c in result["mentions"][:15]]
    else:
        lines.append("منشن مقاس: 0 في %d كابشن."
                     % result["caption_count"])
    if result["hashtags"]:
        lines.append("الهاشتاغ (الأكثر تكراراً أولاً):")
        lines += ["  #%s ×%d" % (h, c) for h, c in result["hashtags"][:20]]
    else:
        lines.append("هاشتاغ مقاس: 0 في %d كابشن."
                     % result["caption_count"])
    lines.append("فريد: منشن %d · هاشتاغ %d | متوسط الهاشتاغ للكابشن: %s"
                 % (result["unique_mentions"], result["unique_hashtags"],
                    result["avg_hashtags_per_caption"]))
    if result["captions_over_30_hashtags"]:
        lines.append("⚠️ كابشنات تتجاوز 30 هاشتاغاً (حد إنستغرام المعروف): %s"
                     % "، ".join(str(i)
                                 for i in result["captions_over_30_hashtags"]))
    if result["hashtags_in_every_caption"]:
        lines.append("وسوم في كل كابشن (قد تبدو سباماً): %s"
                     % " ".join("#" + t
                                for t in result["hashtags_in_every_caption"]))
    lines.append(_footer("عدّ من نصوصك المعطاة فقط؛ لا نجلب منشورات "
                         "من المنصة ولا نحكم على وصولها."))
    return "\n".join(lines)


# ------------------------------------------- 29: فهرس منشورات

def _parse_date(value):
    text = _s(value).strip()
    if not text:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d",
                "%d/%m/%Y", "%d-%m-%Y"):
        try:
            return datetime.strptime(text[:19] if "T" in text else text, fmt)
        except ValueError:
            continue
    return None


def posts_index(posts):
    """29 — فهرس روابط/كابشنات/تواريخ من بيانات معطاة (أرشيف أو روابط).

    كل عنصر dict بمفاتيح مرنة: url/link، caption/text/title،
    date/created_at، type. الترتيب بالأحدث إن فُهمت التواريخ،
    وإلا بترتيب الإدخال. لا جلب من المنصة.
    """
    posts = [p for p in (posts or []) if isinstance(p, dict)]
    if not posts:
        return ("🗂️ فهرس المنشورات — لا بيانات منشورات مُدخلة، "
                "منشورات مقاسة: 0\n"
                "روابط: 0 · كابشنات: 0 · تواريخ معروفة: 0 · "
                "هاشتاغات: 0\n"
                "المصدر والحد: بيانات المنشورات المُدخلة إلى "
                "الأداة، وعددها في هذا الفحص 0.")
    rows = []
    for p in posts:
        url = _s(p.get("url") or p.get("link")).strip()
        caption = _s(p.get("caption") or p.get("text")
                     or p.get("title")).strip()
        date_raw = _s(p.get("date") or p.get("created_at")).strip()
        rows.append({"url": url, "caption": caption, "date_raw": date_raw,
                     "date": _parse_date(date_raw),
                     "type": _s(p.get("type")).strip(),
                     "tags": len(_HASHTAG_RE.findall(caption))})
    dated = [r for r in rows if r["date"]]
    if len(dated) == len(rows):
        rows.sort(key=lambda r: r["date"], reverse=True)
        order_note = "مرتب بالأحدث أولاً"
    else:
        order_note = "بترتيب الإدخال (تواريخ غير مكتملة)"
    lines = ["🗂️ فهرس المنشورات — %d منشوراً (%s)" % (len(rows), order_note)]
    if dated:
        lo = min(r["date"] for r in dated).strftime("%Y-%m-%d")
        hi = max(r["date"] for r in dated).strftime("%Y-%m-%d")
        lines.append("المدى الزمني المعروف: %s ← %s" % (lo, hi))
    missing_url = 0
    for i, r in enumerate(rows, 1):
        head = "%d)" % i
        if r["date_raw"]:
            head += " [%s]" % r["date_raw"][:10]
        if r["type"]:
            head += " (%s)" % r["type"]
        caption = re.sub(r"\s+", " ", r["caption"])
        if len(caption) > 80:
            caption = caption[:79] + "…"
        lines.append("%s %s" % (head, caption or "(بلا كابشن)"))
        if r["url"]:
            lines.append("   %s" % r["url"])
        else:
            missing_url += 1
            lines.append("   (بلا رابط في البيانات)")
        if r["tags"]:
            lines.append("   هاشتاغ في الكابشن: %d" % r["tags"])
    if missing_url:
        lines.append("⚠️ %d عنصراً بلا رابط — الفهرس ناقص بقدر بياناته."
                     % missing_url)
    lines.append(_footer("فهرس من بيانات أعطيتنا إياها (روابط/أرشيف)؛ "
                         "لا نجلب منشورات من حسابك ولا ندخل إليه."))
    return "\n".join(lines)


# ------------------------------------------- 30: رادار تغيير البروفايل

def _fingerprint(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        data = value
    else:
        data = unicodedata.normalize("NFC", _s(value)).strip().encode("utf-8")
    if not data:
        return None
    return hashlib.sha256(data).hexdigest()[:16]


def profile_snapshot(username="", display_name="", bio="", photo_url="",
                     photo_bytes=None, followers=None,
                     platform="instagram", taken_at=""):
    """30 — لقطة بروفايل عام ببصمات hash فقط.

    لا نخزن نص البايو: بصمته وطوله فقط. بصمة الصورة من بايتاتها إن
    أعطاها المنسق (photo_bytes)، وإلا من رابطها — وتغيّر الرابط وحده
    قد يعني إعادة رفع نفس الصورة، والبطاقة تقول ذلك. taken_at يمرره
    المنسق (لا ساعة خفية هنا، حتى تبقى اللقطة قابلة للاختبار).
    """
    try:
        followers = int(followers) if followers is not None else None
    except (TypeError, ValueError):
        followers = None
    return {
        "platform": _s(platform).lower() or "instagram",
        "username": _s(username).strip().lstrip("@"),
        "taken_at": _s(taken_at),
        "display_name_fp": _fingerprint(display_name),
        "bio_fp": _fingerprint(bio),
        "bio_len": len(_s(bio)),
        "photo_fp": _fingerprint(
            photo_bytes if photo_bytes is not None else photo_url),
        "photo_source": ("bytes" if photo_bytes is not None
                         else "url" if _s(photo_url).strip() else "none"),
        "followers": followers,
    }


_SNAPSHOT_FIELDS_AR = {
    "username": "اسم المستخدم", "display_name_fp": "الاسم الظاهر",
    "bio_fp": "البايو", "photo_fp": "صورة البروفايل",
    "followers": "عدد المتابعين",
}


def snapshot_diff(old, new):
    """30 — مقارنة لقطتين: ما تغيّر وما ثبت، بلا نصوص خام."""
    old, new = old or {}, new or {}
    changed, unchanged, details = [], [], {}
    for field in ("username", "display_name_fp", "bio_fp", "photo_fp",
                  "followers"):
        before, after = old.get(field), new.get(field)
        if before is None and after is None:
            continue
        if before != after:
            changed.append(field)
            details[field] = {"old": before, "new": after}
        else:
            unchanged.append(field)
    delta = None
    if isinstance(old.get("followers"), int) \
            and isinstance(new.get("followers"), int):
        delta = new["followers"] - old["followers"]
    return {
        "platform": new.get("platform") or old.get("platform"),
        "username": new.get("username") or old.get("username"),
        "old_taken_at": old.get("taken_at", ""),
        "new_taken_at": new.get("taken_at", ""),
        "changed": changed,
        "changed_ar": [_SNAPSHOT_FIELDS_AR[f] for f in changed],
        "unchanged": unchanged,
        "details": details,
        "followers_delta": delta,
        "bio_len_old": old.get("bio_len"), "bio_len_new": new.get("bio_len"),
        "photo_source": new.get("photo_source") or old.get("photo_source"),
        "any_change": bool(changed),
    }


def snapshot_card(diff):
    lines = ["📡 رادار تغيير البروفايل — @%s"
             % (diff.get("username") or "0"),
             "حقول متغيرة: %d · حقول ثابتة: %d · طول البايو "
             "%s ← %s حرفًا · فرق المتابعين: %s"
             % (len(diff.get("changed") or []),
                len(diff.get("unchanged") or []),
                diff.get("bio_len_old") or 0,
                diff.get("bio_len_new") or 0,
                diff.get("followers_delta")
                if diff.get("followers_delta") is not None
                else 0)]
    if diff.get("old_taken_at") or diff.get("new_taken_at"):
        lines.append("من %s إلى %s"
                     % (diff.get("old_taken_at") or "0",
                        diff.get("new_taken_at") or "0"))
    if not diff.get("any_change"):
        lines.append("✅ لا تغيير في الحقول المرصودة بين اللقطتين.")
    else:
        lines.append("تغيّر: %s" % "، ".join(diff["changed_ar"]))
        for field in diff["changed"]:
            d = diff["details"][field]
            if field == "followers":
                lines.append("  المتابعون: %s ← %s (%+d)"
                             % (d["old"], d["new"],
                                diff["followers_delta"] or 0))
            elif field == "username":
                lines.append("  اسم المستخدم: @%s ← @%s"
                             % (d["old"], d["new"]))
            elif field == "bio_fp":
                lines.append("  البايو: بصمة %s ← %s (الطول %s ← %s)"
                             % (d["old"], d["new"], diff.get("bio_len_old"),
                                diff.get("bio_len_new")))
            else:
                lines.append("  %s: بصمة %s ← %s"
                             % (_SNAPSHOT_FIELDS_AR[field],
                                d["old"], d["new"]))
    if diff.get("unchanged"):
        lines.append("ثابت: %s" % "، ".join(
            _SNAPSHOT_FIELDS_AR[f] for f in diff["unchanged"]))
    if diff.get("photo_source") == "url":
        lines.append("⚠️ بصمة الصورة من رابطها لا محتواها؛ تغيّرها قد "
                     "يعني إعادة رفع الصورة نفسها.")
    lines.append(_footer("نقارن بصمات hash للبيانات العامة فقط، بلا "
                         "حفظ نص البايو؛ التغيّر إشارة للمراجعة لا "
                         "دليل اختراق بذاته."))
    return "\n".join(lines)


# ------------------------------------------- 33: فاحص الهاشتاغ

# أمثلة وردت تاريخياً في قوائم صحفية/تسويقية عن وسوم قيّدها إنستغرام
# أو حظرها في فترات سابقة (نحو 2018–2023). ليست قائمة رسمية من
# المنصة، ولا شاملة، وبعضها رُفع قيده لاحقاً — البطاقة تقول هذا صراحة
# والحكم النهائي بحث الوسم داخل التطبيق نفسه.
BANNED_HASHTAG_EXAMPLES = frozenset("""
alone attractive date dating dm followforfollow happythanksgiving
iphonegraphy italiano kansas like losangeles master models mustfollow
nasty newyears overnight petite popular pushups snapchat snowstorm
streetphoto think workflow instababe
""".split())


def _normalize_tags(tags):
    if isinstance(tags, str):
        raw = re.findall(r"#?([^\s#,]+)", tags)
    else:
        raw = [_s(t).strip().lstrip("#") for t in (tags or [])]
    return [t for t in raw if t]


def hashtag_check(tags):
    """33 — فحص وسوم: مقيّد تاريخياً (أمثلة)، مكرر، ميت شكلياً.

    «ميت» هنا حكم شكلي معلن فقط: أرقام فقط، حرف واحد، أطول من 30،
    أو رموز غير صالحة — لا نعرف حجم أي وسم فعلياً بلا بيانات منصة.
    """
    normalized = _normalize_tags(tags)
    counts = Counter(t.lower() for t in normalized)
    items, seen = [], set()
    for tag in normalized:
        low = tag.lower()
        flags = []
        if low in BANNED_HASHTAG_EXAMPLES:
            flags.append("banned_example")
        if counts[low] > 1 and low in seen:
            flags.append("duplicate")
        seen.add(low)
        if tag.isdigit():
            flags.append("numeric_only")
        if len(tag) == 1:
            flags.append("too_short")
        if len(tag) > 30:
            flags.append("too_long")
        if not re.fullmatch(r"[\w\u0600-\u06FF]+", tag, re.UNICODE):
            flags.append("invalid_chars")
        items.append({"tag": tag, "flags": flags,
                      "ok": not flags})
    flagged = [i for i in items if not i["ok"]]
    return {
        "total": len(items),
        "unique": len(counts),
        "items": items,
        "flagged_count": len(flagged),
        "banned_examples": [i["tag"] for i in items
                            if "banned_example" in i["flags"]],
        "duplicates": sorted(t for t, c in counts.items() if c > 1),
        "over_30_total": len(items) > 30,
        "verdict": ("سليمة شكلياً" if items and not flagged else
                    "لا وسوم" if not items else "فيها ما يُراجَع"),
    }


_FLAG_AR = {
    "banned_example": "⚠️ ورد تاريخياً في قوائم وسوم مقيّدة",
    "duplicate": "🔁 مكرر",
    "numeric_only": "💀 أرقام فقط — لا يبحث عنه أحد",
    "too_short": "💀 حرف واحد — عام بلا معنى",
    "too_long": "💀 أطول من 30 حرفاً — لا يُكتب ولا يُبحث",
    "invalid_chars": "⛔ رموز لا يقبلها الوسم",
}


def hashtag_check_card(result):
    lines = ["🔎 فحص الهاشتاغ — %d وسماً (%d فريداً): %s"
             % (result["total"], result["unique"], result["verdict"])]
    for item in result["items"]:
        if item["ok"]:
            lines.append("  ✅ #%s" % item["tag"])
        else:
            lines.append("  #%s — %s" % (
                item["tag"],
                "؛ ".join(_FLAG_AR[f] for f in item["flags"])))
    lines.append("وسوم سليمة: %d · وسوم عليها ملاحظة: %d · "
                 "مكررة: %d · مقيّدة تاريخيًا: %d"
                 % (result["total"] - result["flagged_count"],
                    result["flagged_count"],
                    len(result["duplicates"]),
                    len(result["banned_examples"])))
    if result["over_30_total"]:
        lines.append("⚠️ أكثر من 30 وسماً في المجموع — حد إنستغرام "
                     "المعروف للمنشور الواحد 30.")
    lines.append(_footer(
        "قائمة «المقيّدة» أمثلة تاريخية من قوائم صحفية/تسويقية "
        "(نحو 2018–2023)، ليست رسمية ولا شاملة وبعضها رُفع قيده؛ "
        "تحقق ببحث الوسم داخل التطبيق. و«الميت» حكم شكلي فقط — "
        "حجم الوسم الحقيقي لا نعرفه بلا بيانات المنصة."))
    return "\n".join(lines)


# ------------------------------------------- 34: مولّد الهاشتاغ

# مجالات معروفة: كلمات مفتاحية في الكابشن -> وسوم واسعة/متوسطة جاهزة.
# قاموس صغير معلن؛ خارج هذه المجالات نشتق من كلمات الكابشن نفسها.
_DOMAIN_TAGS = [
    (("أمن", "سيبراني", "اختراق", "حماية", "security", "cyber",
      "hacking", "password", "كلمات المرور"),
     ["أمن_سيبراني", "Cybersecurity", "InfoSec"],
     ["توعية_أمنية", "حماية_الحسابات", "CyberAwareness"]),
    (("طبخ", "وصفة", "أكل", "مطبخ", "food", "recipe", "cooking"),
     ["طبخ", "Foodie", "وصفات"],
     ["وصفات_سهلة", "مطبخ_عربي", "HomeCooking"]),
    (("سفر", "رحلة", "سياحة", "travel", "trip", "tourism"),
     ["سفر", "Travel", "سياحة"],
     ["رحلات", "وجهات_سياحية", "TravelGram"]),
    (("تعليم", "دراسة", "طلاب", "دورة", "education", "study", "course"),
     ["تعليم", "Education", "تعلم"],
     ["تعليم_عن_بعد", "مهارات", "OnlineLearning"]),
    (("رياضة", "تمرين", "لياقة", "fitness", "gym", "workout"),
     ["رياضة", "Fitness", "لياقة"],
     ["تمارين", "صحة", "GymLife"]),
    (("تصوير", "صورة", "كاميرا", "photography", "photo", "camera"),
     ["تصوير", "Photography", "صور"],
     ["تصوير_فوتوغرافي", "عدسة", "PhotoOfTheDay"]),
    (("أعمال", "تجارة", "مشروع", "تسويق", "business", "marketing",
      "startup"),
     ["ريادة_أعمال", "Business", "تسويق"],
     ["مشاريع_صغيرة", "تسويق_رقمي", "Entrepreneur"]),
    (("برمجة", "كود", "تطوير", "programming", "code", "developer",
      "python"),
     ["برمجة", "Programming", "تقنية"],
     ["مطورين", "تعلم_البرمجة", "CodingLife"]),
]


def _tagify(word):
    word = _s(word).strip().strip("#")
    if re.search(r"[\u0600-\u06FF]", word):
        return re.sub(r"\s+", "_", word)
    parts = re.split(r"[\s\-]+", word)
    return "".join(p[:1].upper() + p[1:] for p in parts if p)


def generate_hashtags(caption, topic=""):
    """34 — وسوم مصنفة واسعة/متوسطة/متخصصة من كلمات الكابشن.

    قاعدة التصنيف معلنة: الواسعة من قاموس مجالات صغير يُفعَّل بكلمات
    كابشنك (أو بديل عام معلن إن لم يُعرف المجال)، المتوسطة كلمات
    الكابشن المفتاحية مفردة، والمتخصصة تراكيب من كلمتين أو كلمة+
    موضوع. المجموع ≤30، وبلا أي وسم من أمثلة المقيدة تاريخياً.
    """
    caption, topic = _s(caption), _s(topic).strip()
    text_low = (caption + " " + topic).lower()
    keywords = _keywords(caption + " " + topic, limit=10)

    broad, medium = [], []
    for triggers, b_tags, m_tags in _DOMAIN_TAGS:
        if any(t in text_low for t in triggers):
            broad += b_tags
            medium += m_tags
    if not broad:
        broad = ["محتوى_عربي", "Explore"]
        if topic:
            broad.insert(0, _tagify(topic))

    medium += [_tagify(k) for k in keywords]
    niche = []
    topic_tag = _tagify(topic) if topic else ""
    for kw in keywords[:5]:
        if topic_tag and _tagify(kw).lower() != topic_tag.lower():
            niche.append("%s_%s" % (_tagify(kw), topic_tag)
                         if re.search(r"[\u0600-\u06FF]", kw + topic)
                         else _tagify(kw) + topic_tag)
    for a, b in zip(keywords, keywords[1:]):
        niche.append("%s_%s" % (_tagify(a), _tagify(b))
                     if re.search(r"[\u0600-\u06FF]", a + b)
                     else _tagify(a) + _tagify(b))

    def clean(seq, taken, cap):
        out = []
        for tag in seq:
            tag = _tagify(tag).strip("_")
            low = tag.lower()
            if (not tag or low in taken or low in BANNED_HASHTAG_EXAMPLES
                    or tag.isdigit() or len(tag) > 30):
                continue
            taken.add(low)
            out.append(tag)
            if len(out) >= cap:
                break
        return out

    taken = set()
    broad = clean(broad, taken, 6)
    medium = clean(medium, taken, 12)
    niche = clean(niche, taken, 12)
    total = len(broad) + len(medium) + len(niche)
    if total > 30:  # قصّ من المتخصصة أولاً
        niche = niche[:max(0, 30 - len(broad) - len(medium))]
        total = len(broad) + len(medium) + len(niche)
    return {"broad": broad, "medium": medium, "niche": niche,
            "total": total, "keywords": keywords, "topic": topic}


def generate_hashtags_card(result):
    lines = ["🏷️ وسوم مقترحة — %d وسماً (الحد المعروف 30) · "
             "واسعة %d · متوسطة %d · متخصصة %d · كلمات "
             "مفتاحية مقاسة %d"
             % (result["total"], len(result["broad"]),
                len(result["medium"]), len(result["niche"]),
                len(result.get("keywords") or []))]
    if result.get("keywords"):
        lines.append("كلمات الكابشن المقاسة: %s"
                     % "، ".join(result["keywords"][:10]))
    for label, key in (("واسعة (انتشار)", "broad"),
                       ("متوسطة (مجال)", "medium"),
                       ("متخصصة (نيش)", "niche")):
        tags = result[key]
        lines.append("%s: %s" % (label,
                     " ".join("#" + t for t in tags) if tags else "—"))
    lines.append("الكل للنسخ:")
    lines.append(" ".join("#" + t for t in
                          result["broad"] + result["medium"]
                          + result["niche"]) or "—")
    lines.append(_footer("مشتقة من كلمات كابشنك وقاموس مجالات صغير؛ "
                         "التصنيف تقديري معلن القاعدة، وحجم أي وسم "
                         "فعلياً يتحقق داخل التطبيق."))
    return "\n".join(lines)


# ------------------------------------------- مساعد: رابط بروفايل عام

_PROFILE_HOSTS = {
    "instagram.com": "instagram", "www.instagram.com": "instagram",
    "m.instagram.com": "instagram",
    "facebook.com": "facebook", "www.facebook.com": "facebook",
    "m.facebook.com": "facebook", "fb.com": "facebook",
    "www.fb.com": "facebook",
}
_IG_RESERVED = frozenset(
    "p reel reels explore stories accounts direct tv guides shop "
    "about legal privacy terms".split())
_FB_RESERVED = frozenset(
    "watch groups events pages marketplace gaming login help "
    "settings sharer dialog".split())
_IG_USER_RE = re.compile(r"^[A-Za-z0-9._]{1,30}$")
_FB_USER_RE = re.compile(r"^[A-Za-z0-9.]{3,50}$")


def parse_profile_url(url):
    """يستخرج (platform, username) من رابط إنستغرام/فيسبوك فقط.

    المضيف يجب أن يطابق القائمة حرفياً — مشابهات مثل
    instagram.com.evil.com أو evilinstagram.com تُرفض. يعيد None لأي
    شيء آخر. روابط المنشورات/الريلز تعيد kind بلا username.
    """
    raw = _s(url).strip()
    if not raw or len(raw) > 2048:
        return None
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parsed = urlparse(raw)
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https"):
        return None
    if parsed.username or parsed.password:
        return None
    host = (parsed.hostname or "").lower().rstrip(".")
    platform = _PROFILE_HOSTS.get(host)
    if platform is None:
        return None
    segments = [unquote(s) for s in parsed.path.split("/") if s]
    if platform == "instagram":
        if not segments:
            return None
        first = segments[0]
        if first.lower() in _IG_RESERVED:
            kind = {"p": "post", "reel": "reel", "reels": "reel",
                    "stories": "story"}.get(first.lower(), "section")
            return {"platform": platform, "username": None, "kind": kind,
                    "code": segments[1] if len(segments) > 1 else None,
                    "url": "https://www.instagram.com/%s/" % first.lower()}
        if not _IG_USER_RE.match(first) or first.startswith(".") \
                or first.endswith(".") or ".." in first:
            return None
        username = first.lower()
        return {"platform": platform, "username": username,
                "kind": "profile", "code": None,
                "url": "https://www.instagram.com/%s/" % username}
    # facebook
    if not segments:
        return None
    first = segments[0]
    if first.lower() == "profile.php":
        m = re.search(r"(?:^|&)id=(\d+)", parsed.query or "")
        return {"platform": platform, "username": None, "kind": "profile_id",
                "code": m.group(1) if m else None,
                "url": "https://www.facebook.com/profile.php"
                       + (("?id=" + m.group(1)) if m else "")}
    if first.lower() in _FB_RESERVED:
        return {"platform": platform, "username": None,
                "kind": first.lower(), "code": None,
                "url": "https://www.facebook.com/%s" % first.lower()}
    if not _FB_USER_RE.match(first) or ".." in first:
        return None
    username = first.lower()
    return {"platform": platform, "username": username, "kind": "profile",
            "code": None, "url": "https://www.facebook.com/%s" % username}


# ------------------------------------------- مساعد: رمز إثبات ملكية

_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # بلا O/0/I/1 الملتبسة


def bio_code(prefix="HARIS", length=6):
    """رمز إثبات ملكية مؤقت: يضعه صاحب الحساب في بايو حسابه العام
    بنفسه، نتحقق من وجوده علناً، ثم يحذفه. لا سر يُرسل إلى البوت."""
    prefix = re.sub(r"[^A-Za-z0-9]", "", _s(prefix)).upper()[:10] or "HARIS"
    length = max(4, min(12, int(length)))
    body = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(length))
    return "%s-%s" % (prefix, body)


def _normalize_code_text(text):
    return re.sub(r"[^A-Z0-9]", "", _s(text).upper())


def code_in_text(code, text):
    """وجود الرمز في النص، بتسامح مع حالة الأحرف والفواصل."""
    needle = _normalize_code_text(code)
    if len(needle) < 6:
        return False
    return needle in _normalize_code_text(text)


def bio_code_card(code):
    return "\n".join([
        "🔑 إثبات ملكية الحساب",
        "ضع هذا الرمز مؤقتاً في بايو حسابك العام كما هو:",
        code,
        "طول الرمز: %d حرفًا · يُحذف من البايو بعد التحقق "
        "من ظهوره علنًا." % len(code),
        _footer("الرمز وحده لا يفتح حسابك ولا يصلح كلمة مرور؛ لا ترسل "
                "لنا كلمة مرورك أو كود تحقق أبداً — لا نطلبهما."),
    ])
