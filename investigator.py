# -*- coding: utf-8 -*-
"""investigator — «🕵️ محقق المخالفات» (bot v12.112).

Ten link-only tools over a PUBLIC Instagram/Facebook account.
Every card carries measured values (counts, names, links, grades
computed from the injected inputs, or a generated file) plus its
source line — including when the platform measurement is blocked
and when every measured count is zero. No card is built from
button answers and no card asks the student anything.

``analyze()`` accepts the rich public measurement the glue can
inject, all of it optional, in the shapes ``social_collect``
already produces plus plain variants:

  state, name, bio, texts, captions, photo_hash   (original)
  profile   {bio, links, created, counts, banned, extra}
  contacts  {emails, masked, phone} or a list
  xon       {state, names, count}        (XposedOrNot breach leg)
  leaks     {pastes, gh} or {count, names} or a list
  bio_links [{url, flags, worst}] / [{url, verdict, score}]
  fingerprint {platform: state}          (exact handle elsewhere)
  similar   [{handle, state}]            (lookalike variants)
  http_status, source, avatar            (url or {url, hash})

Fixed honesty rules, declared on every card:
  * The bot NEVER reports automatically, never closes accounts,
    and never asks for a password/cookie/verification code. The
    student submits the official report himself, once.
  * No mass reporting and no misleading report text: when the
    measured signals are absent or only weak, tool 8 prints the
    measured zero/weak counts and refuses to write a report.
  * Exposed e-mails/phones are masked before they can reach a
    card, a report text, or the evidence PDF.
"""
import csv
import difflib
import hashlib
import io
import json
import math
import os
import re
import unicodedata
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

__all__ = [
    "TOOLS", "CATEGORIES", "CASE_STATUSES", "parse_target",
    "extract_links", "analyze", "severity", "report_texts",
    "appeal_text", "official_routes", "evidence_fingerprint",
    "evidence_pdf", "tool_card", "mask_username",
    "username_analysis", "parse_targets", "aden_now_str",
    "compare_accounts", "evidence_rows", "evidence_csv",
    "evidence_json", "evidence_bundle", "case_reminder",
]

TOOLS = [
    {"no": 1, "name": "كاشف الانتحال العميق"},
    {"no": 2, "name": "كاشف الاحتيال وروابط البايو"},
    {"no": 3, "name": "كاشف السبام والحسابات الوهمية"},
    {"no": 4, "name": "كاشف المحتوى المسروق"},
    {"no": 5, "name": "كاشف التحرش والتهديد"},
    {"no": 6, "name": "درجة خطورة المخالفة /100 وتصنيفها"},
    {"no": 7, "name": "حزمة أدلة PDF+CSV+JSON ببصمات SHA256"},
    {"no": 8, "name": "نص إبلاغ عربي/إنجليزي جاهز"},
    {"no": 9, "name": "روابط الإبلاغ الرسمية وخطواتها"},
    {"no": 10, "name": "متابع قضايا الإبلاغ"},
]

CATEGORIES = {
    "impersonation": {
        "ar": "انتحال شخصية (Impersonation)",
        "en": "Impersonation",
        "policy_ar": "سياسة الانتحال: حساب يتظاهر بأنه شخص أو "
                     "علامة أخرى",
        "policy_en": "Meta impersonation policy: an account "
                     "pretending to be another person or brand"},
    "scam": {
        "ar": "احتيال وخداع (Scam / Fraud)",
        "en": "Scam or fraud",
        "policy_ar": "سياسة الاحتيال: وعود كاذبة بربح أو هدايا "
                     "لاستدراج المال أو البيانات",
        "policy_en": "Meta fraud policy: false promises of "
                     "rewards to obtain money or data"},
    "spam": {
        "ar": "سبام وحساب وهمي (Spam / Fake account)",
        "en": "Spam / fake account",
        "policy_ar": "سياسة السبام والحسابات الوهمية: نشاط آلي "
                     "أو هوية مصطنعة للإزعاج",
        "policy_en": "Meta spam and fake-account policy: "
                     "automated or inauthentic activity"},
    "copyright": {
        "ar": "انتهاك حقوق نشر (Copyright)",
        "en": "Copyright infringement",
        "policy_ar": "سياسة الملكية الفكرية: نشر محتوى مملوك "
                     "لغير الناشر دون إذن",
        "policy_en": "Meta intellectual-property policy: "
                     "content owned by someone else posted "
                     "without permission"},
    "harassment": {
        "ar": "تحرش وتنمّر وتهديد (Harassment / Bullying)",
        "en": "Harassment or bullying",
        "policy_ar": "سياسة التحرش والتنمر: إساءة أو تهديد "
                     "موجه لشخص",
        "policy_en": "Meta harassment and bullying policy: "
                     "abuse or threats directed at a person"},
    "none": {
        "ar": "لا مخالفة مقاسة",
        "en": "No measured violation",
        "policy_ar": "إشارات المخالفة المقاسة في هذا الفحص: 0",
        "policy_en": "Violation signals measured in this scan: 0"},
}

CASE_STATUSES = [
    ("prepared", "📝 مُجهَّزة (لم تُرسل بعد)"),
    ("submitted", "📨 أُرسلت للمنصة"),
    ("under_review", "⏳ قيد مراجعة المنصة"),
    ("accepted", "✅ قبلتها المنصة واتخذت إجراء"),
    ("rejected", "❌ رفضتها المنصة"),
    ("appealed", "↩️ أُرسل اعتراض/تصعيد"),
    ("closed", "🔒 مغلقة"),
]
_STATUS_AR = dict(CASE_STATUSES)

_FOOTER = (
    "\n—\n🕵️ حدّ صادق: البوت لا يبلّغ آليًا ولا يغلق حسابات "
    "ولا يطلب كلمة مرور/كوكيز/كود تحقق أبدًا. البلاغ الرسمي "
    "يرسله صاحب الحساب بنفسه مرة واحدة بأدلة حقيقية.")

_SCAM_PHRASES = [
    "اربح", "ربح مضمون", "هدية مجانية", "جوائز", "جائزة",
    "سحب على", "حوّل مبلغ", "حول مبلغ", "ادفع رسوم", "رسوم الشحن",
    "استثمار مضمون", "ضعف أموالك", "ضاعف أموالك", "ربح يومي",
    "تواصل واتساب للربح", "ارسل بياناتك", "أرسل بياناتك",
    "كود التحقق", "رقم بطاقتك", "بيانات بطاقتك",
    "giveaway", "free iphone", "free money", "double your",
    "guaranteed profit", "send me your", "verification code",
    "claim your prize", "you won", "crypto giveaway",
    "investment opportunity", "dm me to earn", "earn money fast",
    "whatsapp me to", "pay a fee", "shipping fee",
]
_HARASS_PHRASES = [
    "سأقتلك", "ساقتلك", "أقتلك", "اقتلك", "سأفضحك", "سافضحك",
    "أفضحك", "افضحك", "انشر صورك", "أنشر صورك", "سأنشر صورك",
    "انتقم منك", "أنتقم منك", "يا كلب", "يا حيوان", "يا حقير",
    "يا قذر", "لعنك الله", "سأدمرك", "سادمرك",
    "i will kill you", "kill yourself", "kys", "i know where you live",
    "leak your photos", "expose you", "you are worthless",
    "nobody loves you", "go die",
]
_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+|www\.[^\s<>\"')\]]+",
                     re.I)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a",
                       "5": "s", "7": "t", "@": "a", "$": "s"})
_USERNAME_KEYWORDS = ("official", "support", "admin", "verify",
                      "real", "free", "giveaway", "prize", "earn",
                      "winner", "claim", "bonus", "crypto")


def _s(value):
    return str(value or "")


def _num(value, default=0):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def mask_username(username):
    """@ha…st — the stored/displayed form for case records."""
    u = _s(username).lstrip("@")
    if len(u) <= 4:
        return "@" + (u[:1] + "…" if u else "…")
    return f"@{u[:2]}…{u[-2:]}"


def _mask_email(email):
    text = _s(email).strip()
    if "…" in text or "***" in text or "•••" in text:
        return text
    local, _, domain = text.partition("@")
    if not domain:
        return "•••"
    return f"{local[:2]}…@{domain}"


def _mask_phone(raw):
    digits = re.sub(r"\D", "", _s(raw))
    if len(digits) < 4:
        return "•••"
    return f"+{digits[:3]} ••• ••• {digits[-2:]}" \
        if _s(raw).strip().startswith("+") else \
        f"{digits[:1]}•• ••• •{digits[-2:]}"


def _scrub_contacts(text):
    """Mask any raw e-mail inside a quoted public text."""
    return _EMAIL_RE.sub(lambda m: _mask_email(m.group(0)),
                         _s(text))


def parse_target(text, platform_hint=None):
    """Link/@name -> {platform, username, url} or None."""
    raw = _s(text).strip()
    if not raw:
        return None
    if "://" in raw or "/" in raw and "." in raw.split("/")[0]:
        url = raw if "://" in raw else "https://" + raw
        try:
            parts = urlparse(url)
        except Exception:
            return None
        host = (parts.hostname or "").lower()
        for prefix in ("www.", "m.", "mobile.", "old."):
            if host.startswith(prefix):
                host = host[len(prefix):]
                break
        platform = {"instagram.com": "instagram",
                    "facebook.com": "facebook",
                    "fb.com": "facebook"}.get(host)
        if not platform:
            return None
        segs = [s for s in parts.path.split("/") if s]
        username = None
        if platform == "facebook" and segs == ["profile.php"]:
            m = re.search(r"[?&]id=(\d+)", parts.query or "")
            username = m.group(1) if m else None
        elif segs:
            cand = segs[0].lstrip("@").lower()
            if cand not in ("p", "reel", "reels", "stories",
                            "explore", "accounts", "watch",
                            "groups", "events", "pages"):
                username = cand
        if not username or not re.fullmatch(r"[a-z0-9._-]{1,64}",
                                            username):
            return None
        return {"platform": platform, "username": username,
                "url": f"https://www.{platform}.com/{username}"}
    cand = raw.lstrip("@").split()[0].strip("/").lower() \
        if raw.split() else ""
    if platform_hint in ("instagram", "facebook") and \
            re.fullmatch(r"[a-z0-9._-]{1,64}", cand):
        return {"platform": platform_hint, "username": cand,
                "url": f"https://www.{platform_hint}.com/{cand}"}
    return None



def aden_now_str(now=None):
    """Aden (UTC+3) timestamp string for evidence sealing."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    aden = now.astimezone(timezone(timedelta(hours=3)))
    return aden.strftime("%Y-%m-%d %H:%M") + " بتوقيت عدن (UTC+3)"


def parse_targets(text, platform_hint=None, limit=5):
    """All IG/FB links (or @names with hint) in one message.

    Order preserved, duplicates dropped, capped at ``limit`` so a
    queue stays one case per account, never a flood.
    """
    raw = _s(text)
    found, seen = [], set()
    tokens = re.findall(
        r"https?://[^\s<>\"')\]]+|(?:www\.)?"
        r"(?:instagram|facebook|fb)\.com/[^\s<>\"')\]]+|"
        r"@[A-Za-z0-9._-]{1,64}", raw)
    if not tokens and raw.strip():
        tokens = [raw.strip()]
    for tok in tokens:
        target = parse_target(tok.rstrip(".,;:!?"),
                              platform_hint=platform_hint)
        if not target:
            continue
        key = (target["platform"], target["username"])
        if key in seen:
            continue
        seen.add(key)
        found.append(target)
        if len(found) >= max(1, int(limit or 5)):
            break
    return found


def compare_accounts(findings, reference=None,
                     reference_public=None):
    """Measured violating-vs-owner comparison (two-link mode).

    Every value is a similarity percentage, a count, or a 0/1
    match computed from the injected public measurement; absent
    fields measure as explicit zeros with the block declared.
    """
    findings = findings or {}
    ev = findings.get("evidence") or {}
    reference = reference or {}
    reference_public = reference_public or {}
    target = findings.get("target") or {}
    ref_user = _s(reference.get("username"))
    ref_profile = _profile_fields(reference_public)
    ref_name = _s(reference_public.get("name"))
    ref_bio = _s(reference_public.get("bio")) or ref_profile["bio"]
    name = _s(ev.get("name"))
    bio = _s(ev.get("bio"))
    ref_avatar = _avatar_fields(reference_public)
    avatar = ev.get("avatar") or {}
    photo_match = 1 if avatar.get("hash") and \
        ref_avatar["hash"] and \
        avatar["hash"] == ref_avatar["hash"] else 0
    ref_captions = [_s(c) for c in
                    reference_public.get("captions") or []]
    mine = [c for c in (findings.get("_captions") or [])
            if len(_s(c).strip()) >= 20]
    best_caption = 0
    for a in mine:
        for b in ref_captions:
            if len(b.strip()) >= 20:
                best_caption = max(
                    best_caption,
                    round(100 * _similarity(a, b)))
    counts = dict((ev.get("profile") or {}).get("counts") or [])
    ref_counts = dict(ref_profile["counts"])
    rows = [
        ("تشابه اسم المستخدم",
         round(100 * _similarity(target.get("username"),
                                 ref_user)) if ref_user else 0,
         "%"),
        ("تشابه اسم العرض",
         round(100 * _similarity(name, ref_name))
         if name and ref_name else 0, "%"),
        ("تشابه البايو",
         round(100 * _similarity(bio, ref_bio))
         if bio and ref_bio else 0, "%"),
        ("تطابق بصمة صورة البروفايل", photo_match, "/1"),
        ("أعلى تشابه كابشن", best_caption, "%"),
    ]
    lines = [f"• {label}: {value}{unit}"
             for label, value, unit in rows]
    for label in sorted(set(counts) | set(ref_counts)):
        lines.append(
            f"• عدّاد «{label}»: المخالف "
            f"{counts.get(label, 0)} · حسابك "
            f"{ref_counts.get(label, 0)}")
    score = min(100, round(
        rows[0][1] * 0.35 + rows[1][1] * 0.2 +
        rows[2][1] * 0.2 + photo_match * 15 +
        best_caption * 0.1))
    return {"reference_username": ref_user,
            "reference_platform": _s(reference.get("platform")),
            "rows": [{"label": a, "value": b, "unit": c}
                     for a, b, c in rows],
            "lines": lines, "match_score": score,
            "photo_match": photo_match}


def case_reminder(case, now_ts=None):
    """Re-measure reminder from a case's real timestamps."""
    case = case or {}
    now_ts = float(now_ts or datetime.now(timezone.utc)
                   .timestamp())
    updated = float(case.get("updated_ts")
                    or case.get("created_ts") or now_ts)
    age_days = max(0, int((now_ts - updated) // 86400))
    status = _s(case.get("status"))
    due = status in ("submitted", "under_review") and \
        age_days >= 7
    if due:
        text = (f"⏰ إعادة قياس مستحقة: مرّ {age_days} يومًا "
                "على آخر تحديث بلا حسم — أعد قياس الحساب "
                "وقارن الدرجة، ثم حدّث الحالة أو اعترض "
                "بالأدلة نفسها.")
    elif status == "prepared":
        text = (f"📝 القضية مُجهَّزة منذ {age_days} يومًا — "
                "البلاغ الرسمي الواحد بيدك من الأداة 9، "
                "ثم حدّث الحالة هنا.")
    elif status in ("submitted", "under_review"):
        text = (f"⏳ بانتظار المنصة منذ {age_days} يومًا — "
                "إعادة القياس بعد 7 أيام من آخر تحديث.")
    elif status == "rejected":
        text = "↩️ مرفوضة — نص الاعتراض الجاهز أسفل القضية."
    else:
        text = f"آخر تحديث منذ {age_days} يومًا."
    return {"age_days": age_days, "remeasure_due": bool(due),
            "text": text}


def extract_links(texts):
    links = []
    for text in texts or []:
        for m in _URL_RE.findall(_s(text)):
            link = m.rstrip(".,;:!?")
            if not link.lower().startswith("http"):
                link = "https://" + link
            if link not in links:
                links.append(link)
    return links[:5]


def _norm(text):
    text = unicodedata.normalize("NFKC", _s(text)).lower()
    text = text.translate(_LEET)
    return re.sub(r"[^a-z0-9\u0600-\u06FF]+", "", text)


def _similarity(a, b):
    na, nb = _norm(a), _norm(b)
    if not na or not nb:
        return 0.0
    if na == nb:
        return 1.0
    return difflib.SequenceMatcher(None, na, nb).ratio()


def _phrase_hits(texts, phrases):
    joined = "\n".join(_s(t) for t in texts or []).lower()
    return [p for p in phrases if p.lower() in joined]


def username_analysis(username):
    """Numeric pattern analysis of the handle itself.

    Always computable from the link alone, blocked platform or
    not. Declared components sum to ``pattern_score`` /100.
    """
    u = _s(username).lstrip("@").lower()
    length = len(u)
    digits = sum(c.isdigit() for c in u)
    letters = sum(c.isalpha() for c in u)
    dots, underscores = u.count("."), u.count("_")
    separators = dots + underscores + u.count("-")
    runs = [len(m.group(0)) for m in re.finditer(r"(.)\1+", u)]
    max_run = max(runs) if runs else (1 if u else 0)
    _trail = re.search(r"\d+$", u)
    trailing = len(_trail.group(0)) if _trail else 0
    leet = len(re.findall(r"(?<=[a-z._])[013457](?=[a-z])|"
                          r"^[013457](?=[a-z])", u))
    vowels = sum(c in "aeiou" for c in u)
    keywords = [k for k in _USERNAME_KEYWORDS
                if k in u or k in _norm(u)]
    counts = Counter(u)
    entropy = -sum((c / length) * math.log2(c / length)
                   for c in counts.values()) if length else 0.0
    components = []
    if digits >= 6:
        components.append((f"أرقام {digits} (نمط مولّد آليًا)", 25))
    elif digits >= 4:
        components.append((f"أرقام كثيرة ({digits})", 12))
    if length and digits / length >= 0.4 and digits >= 3:
        components.append(
            (f"نسبة الأرقام {round(100 * digits / length)}% "
             "من الاسم", 10))
    if trailing >= 4:
        components.append((f"ذيل رقمي من {trailing} أرقام", 10))
    if max_run >= 4:
        components.append((f"حرف مكرر {max_run} مرات متتالية", 15))
    if separators >= 4:
        components.append((f"فواصل {separators} (نقاط/شرطات)", 12))
    if keywords:
        components.append(
            ("كلمات إغراء/رسمية مزعومة في الاسم: "
             + "، ".join(keywords), 20))
    if leet:
        components.append(
            (f"أرقام تحل محل حروف (leet) عددها {leet}", 10))
    if 0 < length <= 3:
        components.append((f"اسم قصير جدًا ({length} أحرف)", 5))
    return {
        "username": u, "length": length, "letters": letters,
        "digits": digits,
        "digit_ratio_pct": round(100 * digits / length)
        if length else 0,
        "dots": dots, "underscores": underscores,
        "separators": separators, "max_repeat_run": max_run,
        "trailing_digits": trailing, "leet_digits": leet,
        "vowels": vowels,
        "vowel_ratio_pct": round(100 * vowels / letters)
        if letters else 0,
        "keywords": keywords,
        "entropy_bits_per_char": round(entropy, 2),
        "components": [{"label": label, "points": pts}
                       for label, pts in components],
        "pattern_score": max(0, min(100, sum(
            pts for _, pts in components))),
    }


def _username_lines(ua):
    lines = [
        f"تحليل اسم المستخدم @{ua['username']}: الطول "
        f"{ua['length']} حرفًا · حروف {ua['letters']} · أرقام "
        f"{ua['digits']} ({ua['digit_ratio_pct']}%) · نقاط "
        f"{ua['dots']} · شرطات سفلية {ua['underscores']} · "
        f"أطول تكرار {ua['max_repeat_run']} · ذيل رقمي "
        f"{ua['trailing_digits']} · leet {ua['leet_digits']} · "
        f"حروف متحركة {ua['vowels']} "
        f"({ua['vowel_ratio_pct']}%) · إنتروبيا "
        f"{ua['entropy_bits_per_char']} بت/حرف",
        f"درجة نمط الاسم: {ua['pattern_score']}/100 "
        f"({len(ua['components'])} مكوّنًا مقاسًا)",
    ]
    lines += [f"• +{c['points']} {c['label']}"
              for c in ua["components"]]
    return lines


# ------------------------------------------------- rich public intake

def _profile_fields(public):
    profile = public.get("profile")
    profile = profile if isinstance(profile, dict) else {}
    counts = []
    raw_counts = profile.get("counts") or public.get("counts") or []
    if isinstance(raw_counts, dict):
        raw_counts = list(raw_counts.items())
    for item in _as_list(raw_counts):
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            counts.append([_s(item[0]), _num(item[1])])
        elif isinstance(item, dict):
            label = _s(item.get("label") or item.get("name"))
            if label:
                counts.append([label, _num(item.get("value")
                                            or item.get("count"))])
    for key, label in (("followers", "متابِعون"),
                       ("following", "يتابع"),
                       ("posts", "منشورات"),
                       ("posts_count", "منشورات")):
        value = profile.get(key, public.get(key))
        if isinstance(value, (int, float)) and \
                label not in [c[0] for c in counts]:
            counts.append([label, _num(value)])
    created = _s(profile.get("created") or public.get("created")
                 or profile.get("created_at"))
    age_days = None
    if created:
        try:
            day = datetime.fromisoformat(
                created.replace("Z", "+00:00")).date()
            age_days = max(0, (datetime.now(timezone.utc).date()
                               - day).days)
        except ValueError:
            age_days = None
    return {
        "bio": _s(public.get("bio") or profile.get("bio")),
        "links": [_s(x) for x in _as_list(
            profile.get("links") or public.get("links")) if _s(x)],
        "created": created, "age_days": age_days,
        "counts": counts,
        "banned": bool(profile.get("banned")
                       or public.get("banned")),
        "is_private": profile.get("is_private",
                                  public.get("is_private")),
        "is_verified": bool(profile.get("is_verified")
                            or public.get("is_verified")),
    }


def _contacts_fields(public):
    raw = public.get("contacts")
    emails, phones, masked = [], [], []
    phone_flag = False
    if isinstance(raw, dict):
        masked = [_mask_email(x) for x in _as_list(
            raw.get("masked")) if _s(x)]
        emails = [_s(x) for x in _as_list(
            raw.get("emails") or raw.get("email")) if _s(x)]
        phones = [_s(x) for x in _as_list(
            raw.get("phones") or raw.get("phone_numbers"))
            if _s(x)]
        phone_flag = bool(raw.get("phone")) and not phones
        for key in ("whatsapp", "telegram"):
            for item in _as_list(raw.get(key)):
                if _s(item):
                    masked.append(f"{key}: {_s(item)[:40]}")
    elif isinstance(raw, (list, tuple)):
        for item in raw:
            text = _s(item.get("value") if isinstance(item, dict)
                      else item)
            if "@" in text:
                emails.append(text)
            elif sum(c.isdigit() for c in text) >= 7:
                phones.append(text)
            elif text:
                masked.append(text[:40])
    shown = list(masked)
    for email in emails:
        m = _mask_email(email)
        if m not in shown:
            shown.append(m)
    for phone in phones:
        m = _mask_phone(phone)
        if m not in shown:
            shown.append(m)
    total = len(shown) + (1 if phone_flag else 0)
    return {"emails_masked": [_mask_email(e) for e in emails]
            or [m for m in masked if "@" in m],
            "phones_masked": [_mask_phone(p) for p in phones],
            "phone_exposed": bool(phones or phone_flag),
            "shown": shown, "total": total}


def _xon_fields(public):
    raw = public.get("xon")
    if not isinstance(raw, dict):
        return {"state": "not_checked", "count": 0, "names": []}
    names = [_s(n) for n in _as_list(raw.get("names")) if _s(n)]
    return {"state": _s(raw.get("state")) or "down",
            "count": _num(raw.get("count"), len(names))
            if raw.get("count") is not None else len(names),
            "names": names[:20]}


def _leak_leg(value):
    """(typed, plain, names) from one pastes/gh collector result."""
    if not value:
        return 0, 0, []
    findings = value[0] if isinstance(value, (list, tuple)) \
        and value and isinstance(value[0], (list, tuple)) \
        else value
    typed = plain = 0
    names = []
    for item in _as_list(findings):
        if isinstance(item, dict):
            if item.get("type"):
                typed += 1
                names.append(_s(item.get("type")))
            else:
                plain += 1
            for key in ("name", "title", "source"):
                if item.get(key):
                    names.append(_s(item[key])[:60])
                    break
        elif _s(item):
            plain += 1
            names.append(_s(item)[:60])
    return typed, plain, names


def _leaks_fields(public):
    raw = public.get("leaks")
    typed = plain = 0
    names = []
    checked = []
    if isinstance(raw, dict) and ("pastes" in raw or "gh" in raw):
        for key in ("pastes", "gh"):
            if raw.get(key) is not None:
                checked.append(key)
            t, p, n = _leak_leg(raw.get(key))
            typed += t
            plain += p
            names += n
    elif isinstance(raw, dict):
        names = [_s(n) for n in _as_list(
            raw.get("names") or raw.get("breaches")) if _s(n)]
        total = _num(raw.get("count"), len(names)) \
            if raw.get("count") is not None else len(names)
        typed = _num(raw.get("typed"), total)
        plain = _num(raw.get("plain"), max(0, total - typed))
        checked = ["leaks"]
    elif isinstance(raw, (list, tuple)):
        typed, plain, names = _leak_leg(raw)
        checked = ["leaks"]
    return {"typed": typed, "plain": plain,
            "total": typed + plain, "names": names[:20],
            "checked_legs": checked}


_GRADE_SCORE = {"danger": 90, "high": 90, "caution": 60,
                "warn": 60, "warning": 60, "info": 30,
                "ok": 10, "safe": 10, "clean": 10}
_GRADE_AR = {"danger": "خطر", "high": "خطر عالٍ",
             "caution": "اشتباه", "warn": "تحذير",
             "warning": "تحذير", "info": "ملاحظة",
             "ok": "سليم ظاهريًا", "safe": "سليم ظاهريًا",
             "clean": "سليم ظاهريًا"}


def _bio_links_fields(public, link_results, bio, texts):
    merged, order = {}, []
    raw_items = _as_list(public.get("bio_links")) + \
        _as_list(link_results)
    for item in raw_items:
        if isinstance(item, str):
            item = {"url": item}
        if not isinstance(item, dict):
            continue
        url = _s(item.get("url") or item.get("link")).strip()
        if not url:
            continue
        grade = _s(item.get("worst") or item.get("verdict")
                   or item.get("level")).lower() or "info"
        flags = []
        for flag in _as_list(item.get("flags")):
            if isinstance(flag, dict):
                flags.append({"level": _s(flag.get("level")),
                              "text": _s(flag.get("text"))})
            elif _s(flag):
                flags.append({"level": "", "text": _s(flag)})
        entry = {
            "url": url,
            "host": _s(item.get("final_host"))
            or (urlparse(url).hostname or ""),
            "grade": grade,
            "grade_ar": _GRADE_AR.get(grade, grade),
            "grade_score": _GRADE_SCORE.get(grade, 30),
            "score": item.get("score")
            if isinstance(item.get("score"), (int, float))
            else None,
            "risk_score": item.get("risk_score")
            if isinstance(item.get("risk_score"), (int, float))
            else None,
            "flags": flags,
        }
        if url in merged:
            old = merged[url]
            if entry["grade_score"] > old["grade_score"]:
                merged[url] = entry
        else:
            merged[url] = entry
            order.append(url)
    for url in extract_links([bio] + list(texts or [])):
        if url not in merged:
            merged[url] = {"url": url,
                           "host": urlparse(url).hostname or "",
                           "grade": "info", "grade_ar": "ملاحظة",
                           "grade_score": 30, "score": None,
                           "risk_score": None, "flags": []}
            order.append(url)
    links = [merged[u] for u in order][:10]
    return {
        "links": links, "total": len(links),
        "danger": sum(1 for x in links
                      if x["grade"] in ("danger", "high")),
        "caution": sum(1 for x in links
                       if x["grade"] in ("caution", "warn",
                                         "warning")),
        "ok": sum(1 for x in links
                  if x["grade"] in ("ok", "safe", "clean")),
        "max_grade_score": max([x["grade_score"] for x in links]
                               or [0]),
    }


def _fingerprint_fields(public):
    raw = public.get("fingerprint")
    found, missing, unknown = [], [], []
    hash_value = ""
    if isinstance(raw, dict) and raw and all(
            isinstance(v, str) for v in raw.values()):
        for platform, state in raw.items():
            bucket = found if state == "found" else \
                missing if state == "not_found" else unknown
            bucket.append(_s(platform))
    elif isinstance(raw, dict):
        hash_value = _s(raw.get("sha256") or raw.get("hash")
                        or raw.get("value"))
        for key, bucket in (("found", found),
                            ("not_found", missing),
                            ("missing", missing),
                            ("unknown", unknown)):
            bucket += [_s(x) for x in _as_list(raw.get(key))
                       if _s(x)]
    elif isinstance(raw, str):
        hash_value = raw
    elif isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, dict):
                platform = _s(item.get("platform"))
                state = _s(item.get("state") or item.get("status"))
                bucket = found if state in ("found", "taken",
                                            "exists") else \
                    missing if state in ("not_found", "free") \
                    else unknown
                if platform:
                    bucket.append(platform)
    return {"found": found, "not_found": missing,
            "unknown": unknown,
            "checked": len(found) + len(missing) + len(unknown),
            "hash": hash_value}


def _similar_fields(public, username):
    found, unknown, checked = [], [], 0
    for item in _as_list(public.get("similar")):
        if isinstance(item, str):
            item = {"handle": item, "state": "found"}
        if not isinstance(item, dict):
            continue
        handle = _s(item.get("handle") or item.get("username")
                    or item.get("name")).lstrip("@")
        if not handle:
            continue
        checked += 1
        state = _s(item.get("state") or item.get("status")
                   or "found").lower()
        sim = item.get("similarity")
        sim_pct = round(100 * float(sim)) \
            if isinstance(sim, (int, float)) and sim <= 1 else \
            _num(sim) if isinstance(sim, (int, float)) else \
            round(100 * _similarity(handle, username))
        entry = {"handle": handle, "state": state,
                 "similarity_pct": sim_pct,
                 "platform": _s(item.get("platform"))}
        if state in ("found", "taken", "exists"):
            found.append(entry)
        elif state not in ("not_found", "free", "missing"):
            unknown.append(entry)
    found.sort(key=lambda e: -e["similarity_pct"])
    return {"found": found, "unknown": unknown,
            "checked": checked,
            "max_similarity_pct": max(
                [e["similarity_pct"] for e in found] or [0])}


def _avatar_fields(public):
    raw = public.get("avatar") or public.get("photo_url") \
        or public.get("profile_pic_url") or ""
    url, hash_value = "", _s(public.get("photo_hash")
                            or public.get("avatar_hash"))
    if isinstance(raw, dict):
        url = _s(raw.get("url") or raw.get("src"))
        hash_value = hash_value or _s(raw.get("sha256")
                                      or raw.get("hash"))
    else:
        url = _s(raw)
    return {"url": url, "hash": hash_value,
            "present": 1 if (url or hash_value) else 0}


def _evidence(public, target, link_results, name, bio, texts,
              captions):
    profile = _profile_fields(public)
    bio = bio or profile["bio"]
    contacts = _contacts_fields(public)
    xon = _xon_fields(public)
    leaks = _leaks_fields(public)
    bio_links = _bio_links_fields(public, link_results, bio,
                                  texts)
    fingerprint = _fingerprint_fields(public)
    similar = _similar_fields(public, target.get("username"))
    avatar = _avatar_fields(public)
    return {
        "state": _s(public.get("state")) or "unknown",
        "http_status": _num(public.get("http_status")
                            or public.get("status_code")),
        "source": _s(public.get("source"))
        or "قياس عام مُدخل إلى المحقق",
        "name": name, "name_len": len(name),
        "bio_len": len(bio), "bio": _scrub_contacts(bio)[:300],
        "texts_count": len([t for t in texts if _s(t).strip()]),
        "texts_chars": sum(len(_s(t)) for t in texts),
        "captions_count": len(captions),
        "captions_chars": sum(len(c) for c in captions),
        "profile": profile, "contacts": contacts, "xon": xon,
        "leaks": leaks, "bio_links": bio_links,
        "fingerprint": fingerprint, "similar": similar,
        "avatar": avatar,
    }


def _detector(score, signals, metrics):
    return {"score": max(0, min(100, int(round(score)))),
            "signals": list(signals), "metrics": list(metrics),
            "measured": True}


def analyze(target, public=None, reference=None,
            reference_public=None, link_results=None):
    """Run detectors 1–5 over the injected public measurement.

    Rich fields (profile/contacts/xon/leaks/bio_links/
    fingerprint/similar/http_status/source/avatar) feed the
    scores and the evidence metrics whenever the glue supplies
    them; absent fields measure as explicit zeros, and the
    username pattern is always measured from the link itself.
    """
    target = target or {}
    public = public or {}
    reference_public = reference_public or {}
    measured = public.get("state") == "found"
    profile = _profile_fields(public)
    name = _s(public.get("name")
              or (public.get("profile") or {}).get("name")
              if isinstance(public.get("profile"), dict)
              else public.get("name"))
    bio = _s(public.get("bio")) or profile["bio"]
    texts = [name, bio] + [_s(t) for t in public.get("texts")
                           or []]
    captions = [_s(c) for c in public.get("captions")
                or (public.get("profile") or {}).get("captions")
                or []] if isinstance(public.get("profile"),
                                     dict) else \
        [_s(c) for c in public.get("captions") or []]
    username = _s(target.get("username"))
    ua = username_analysis(username)
    ev = _evidence(public, target, link_results, name, bio,
                   texts, captions)
    fp, sim, contacts = ev["fingerprint"], ev["similar"], \
        ev["contacts"]
    xon, leaks, links = ev["xon"], ev["leaks"], ev["bio_links"]

    # 1 — impersonation: reference comparison + similar cluster
    signals, score = [], 0
    ref_user = _s((reference or {}).get("username"))
    ref_sim = round(100 * _similarity(username, ref_user)) \
        if ref_user else 0
    ref_profile = _profile_fields(reference_public)
    ref_name = _s(reference_public.get("name"))
    ref_bio = _s(reference_public.get("bio")) or ref_profile["bio"]
    name_sim = round(100 * _similarity(name, ref_name)) \
        if name and ref_name else 0
    bio_sim = round(100 * _similarity(bio, ref_bio)) \
        if bio and ref_bio else 0
    ref_avatar = _avatar_fields(reference_public)
    photo_match = 1 if ev["avatar"]["hash"] and \
        ref_avatar["hash"] and \
        ev["avatar"]["hash"] == ref_avatar["hash"] else 0
    if ref_user:
        if username.lower() == ref_user.lower() and \
                target.get("platform") == \
                (reference or {}).get("platform"):
            signals.append("هذا هو حسابك المرجعي نفسه — لا "
                           "انتحال من النفس")
        elif ref_sim >= 75:
            score += 45
            signals.append(
                f"اسم مستخدم شديد الشبه بحسابك @{ref_user} "
                f"(تشابه {ref_sim}% بعد تطبيع الأرقام "
                "والرموز الشبيهة بالحروف)")
        elif ref_sim >= 55:
            score += 25
            signals.append(
                f"اسم مستخدم قريب من حسابك @{ref_user} "
                f"(تشابه {ref_sim}%)")
        if name_sim >= 80:
            score += 25
            signals.append(f"اسم العرض «{name}» يطابق اسم "
                           f"عرض حسابك تقريبًا (تشابه {name_sim}%)")
        if bio_sim >= 70:
            score += 20
            signals.append(f"نص البايو منسوخ من بايو حسابك "
                           f"بنسبة تشابه {bio_sim}%")
        if photo_match:
            score += 30
            signals.append("بصمة صورة البروفايل مطابقة لصورة "
                           "حسابك (تطابق 1/1)")
    close_similar = [e for e in sim["found"]
                     if e["similarity_pct"] >= 80]
    if close_similar:
        pts = min(24, 8 * len(close_similar))
        score += pts
        signals.append(
            f"أسماء مشابهة موجودة فعلًا على المنصة "
            f"({len(close_similar)} بتشابه 80% فأكثر، +{pts}): "
            + "، ".join(f"@{e['handle']} "
                        f"({e['similarity_pct']}%)"
                        for e in close_similar[:5]))
    elif sim["found"]:
        pts = 10 if len(sim["found"]) >= 3 else 5
        score += pts
        signals.append(
            f"أسماء مشابهة موجودة فعلًا ({len(sim['found'])} "
            f"من {sim['checked']} متغيّرًا مفحوصًا، +{pts}): "
            + "، ".join("@" + e["handle"]
                        for e in sim["found"][:5]))
    if len(fp["found"]) >= 6 and len(sim["found"]) >= 2:
        score += 10
        signals.append(
            f"الاسم نفسه موجود على {len(fp['found'])} منصات "
            f"مع {len(sim['found'])} أسماء مشابهة — عنقود "
            "هوية واسع (+10)")
    imp_metrics = [
        f"حساب مرجعي مسجل: {1 if ref_user else 0}"
        + (f" (@{ref_user})" if ref_user else "")
        + f" · تشابه اسم المستخدم معه: {ref_sim}%",
        f"تشابه اسم العرض: {name_sim}% · تشابه البايو: "
        f"{bio_sim}% · تطابق بصمة الصورة: {photo_match}/1",
        f"أسماء مشابهة موجودة: {len(sim['found'])} من "
        f"{sim['checked']} متغيّرًا مفحوصًا · أعلى تشابه "
        f"{sim['max_similarity_pct']}%"
        + (" · الموجودة: " + "، ".join(
            f"@{e['handle']} ({e['similarity_pct']}%)"
            for e in sim["found"][:8]) if sim["found"] else ""),
        f"الاسم نفسه على منصات أخرى: موجود على "
        f"{len(fp['found'])} من {fp['checked']} منصة مفحوصة"
        + (" (" + "، ".join(fp["found"][:12]) + ")"
           if fp["found"] else "")
        + f" · غير موجود على {len(fp['not_found'])} · "
        f"تعذّر قياس {len(fp['unknown'])}",
        f"صورة بروفايل مقاسة: {ev['avatar']['present']}/1"
        + (f" · رابطها {ev['avatar']['url']}"
           if ev["avatar"]["url"] else "")
        + (f" · بصمتها {ev['avatar']['hash'][:16]}…"
           if ev["avatar"]["hash"] else ""),
        f"اسم العرض المقاس: «{name}» ({len(name)} حرفًا) · "
        f"طول البايو {len(bio)} حرفًا",
    ]
    imp = _detector(score, signals, imp_metrics)

    # 2 — scam: phrases + bio-link grades + exposed contacts
    signals, score = [], 0
    hits = _phrase_hits(texts + captions, _SCAM_PHRASES)
    if hits:
        score += min(45, 15 * len(hits))
        signals.append(f"عبارات إغراء/طلب مال أو بيانات "
                       f"({len(hits)}): " + "، ".join(hits[:6]))
    link_points = 0
    for link in links["links"]:
        if link["grade"] in ("danger", "high"):
            link_points += 40
            signals.append(
                f"رابط بايو بدرجة {link['grade_ar']} "
                f"({link['grade_score']}/100): {link['url']} "
                f"← الوجهة {link['host']}")
        elif link["grade"] in ("caution", "warn", "warning"):
            link_points += 20
            signals.append(
                f"رابط بايو عليه علامات اشتباه "
                f"({link['grade_score']}/100): {link['url']}")
        if isinstance(link["risk_score"], (int, float)):
            if link["risk_score"] >= 70:
                link_points += 25
                signals.append(
                    f"درجة خطر رابط البايو {link['host']}: "
                    f"{link['risk_score']}/100")
            elif link["risk_score"] >= 40:
                link_points += 10
        for flag in link["flags"]:
            if flag["level"] == "high" and flag["text"]:
                signals.append("• " + flag["text"])
    score += min(60, link_points)
    if (hits or links["danger"]) and contacts["total"]:
        score += 5
        signals.append(
            f"جهات تواصل مكشوفة بجانب إشارات الاحتيال "
            f"({contacts['total']}): "
            + "، ".join(contacts["shown"][:4]))
    if leaks["typed"]:
        pts = min(15, 5 * leaks["typed"])
        score += pts
        signals.append(
            f"ذُكر المعرّف في مواد تسريب مصنّفة "
            f"({leaks['typed']} نتيجة، +{pts})")
    scam_metrics = [
        f"عبارات إغراء مقاسة في {ev['texts_count']} نصًا "
        f"و{ev['captions_count']} كابشنًا: {len(hits)}"
        + (" (" + "، ".join(hits[:8]) + ")" if hits else ""),
        f"روابط بايو مقاسة: {links['total']} · خطر "
        f"{links['danger']} · اشتباه {links['caution']} · "
        f"سليمة ظاهريًا {links['ok']} · أعلى درجة "
        f"{links['max_grade_score']}/100",
    ]
    for link in links["links"][:6]:
        extra = f" · درجة مُدخلة {link['score']}/100" \
            if link["score"] is not None else ""
        scam_metrics.append(
            f"• {link['url']} — {link['grade_ar']} "
            f"({link['grade_score']}/100){extra}")
    scam_metrics += [
        f"جهات تواصل مكشوفة: {contacts['total']}"
        + (" (" + "، ".join(contacts["shown"][:5]) + ")"
           if contacts["shown"] else "")
        + f" · هاتف مكشوف: {1 if contacts['phone_exposed'] else 0}",
        f"تسريب بريد مكشوف (XposedOrNot): الحالة "
        f"{xon['state']} · العدد {xon['count']}"
        + (" · " + "، ".join(xon["names"][:6])
           if xon["names"] else ""),
        f"ذكر المعرّف في التسريبات: مصنّف {leaks['typed']} · "
        f"عام {leaks['plain']} · المجموع {leaks['total']}"
        + (" · " + "، ".join(leaks["names"][:6])
           if leaks["names"] else ""),
    ]
    scam = _detector(score, signals, scam_metrics)

    # 3 — spam / fake: username pattern always + profile shape
    signals, score = [], ua["pattern_score"]
    for comp in ua["components"]:
        signals.append(f"+{comp['points']} {comp['label']}")
    if measured and not bio and not name:
        score += 10
        signals.append("لا اسم عرض ولا بايو في السطح المقاس "
                       "(0 حرفًا و0 حرفًا) — حساب فارغ "
                       "الملامح (+10)")
    counts = dict(profile["counts"])
    followers = counts.get("متابِعون")
    following = counts.get("يتابع")
    if isinstance(followers, int) and isinstance(following, int) \
            and following >= 1000 and followers <= 10:
        score += 15
        signals.append(f"يتابع {following} ومتابِعوه "
                       f"{followers} — نسبة متابعة آلية (+15)")
    if profile["age_days"] is not None and \
            profile["age_days"] < 30:
        score += 10
        signals.append(f"عمر الحساب المقاس "
                       f"{profile['age_days']} يومًا فقط (+10)")
    if profile["banned"]:
        score += 30
        signals.append("المنصة تعلن الحساب محظورًا (banned=1) "
                       "(+30)")
    spam_metrics = _username_lines(ua) + [
        f"اسم عرض {len(name)} حرفًا · بايو {len(bio)} حرفًا · "
        f"نصوص {ev['texts_count']} · كابشنات "
        f"{ev['captions_count']}",
        "أرقام علنية مقاسة: " + (
            " · ".join(f"{label} {value}"
                       for label, value in profile["counts"])
            if profile["counts"] else "0 رقمًا في القياس المُدخل"),
        f"تاريخ إنشاء مقاس: {profile['created'] or '0'} · "
        f"العمر بالأيام: "
        f"{profile['age_days'] if profile['age_days'] is not None else 0}"
        f" · محظور: {1 if profile['banned'] else 0} · "
        f"موثّق: {1 if profile['is_verified'] else 0}",
        f"وجود الاسم عبر المنصات: {len(fp['found'])}/"
        f"{fp['checked']} · أسماء مشابهة موجودة: "
        f"{len(sim['found'])}/{sim['checked']}",
    ]
    spam = _detector(score, signals, spam_metrics)

    # 4 — stolen content vs reference captions/texts
    signals, score = [], 0
    ref_captions = [_s(c) for c in
                    reference_public.get("captions") or []]
    mine = [c for c in captions if len(c.strip()) >= 20]
    theirs = [c for c in [ref_bio] + ref_captions
              if len(c.strip()) >= 20]
    pairs = len(mine) * len(theirs)
    best = 0.0
    for a in mine:
        for b in theirs:
            best = max(best, _similarity(a, b))
    best_pct = round(100 * best)
    if best >= 0.85:
        score += 55
        signals.append(f"كابشن عام منسوخ من محتواك بنسبة "
                       f"تشابه {best_pct}%")
    elif best >= 0.6:
        score += 30
        signals.append(f"تشابه نصي عالٍ مع محتواك "
                       f"({best_pct}%) في {pairs} زوجًا مقارنًا")
    if photo_match:
        score += 20
        signals.append("بصمة صورة البروفايل مطابقة لصورتك "
                       "(تطابق 1/1، +20)")
    stolen_metrics = [
        f"كابشنات مقاسة للحساب: {len(captions)} "
        f"({ev['captions_chars']} حرفًا) · كابشنات مرجعية: "
        f"{len(ref_captions)} · أزواج مقارنة: {pairs}",
        f"أعلى تشابه نصي مقاس: {best_pct}% · تشابه البايو: "
        f"{bio_sim}% · تطابق بصمة الصورة: {photo_match}/1",
        f"روابط في بروفايل الحساب: {len(profile['links'])}"
        + (" (" + "، ".join(profile["links"][:4]) + ")"
           if profile["links"] else ""),
    ]
    stolen = _detector(score, signals, stolen_metrics)

    # 5 — harassment / threats in public texts
    hits_h = _phrase_hits(texts + captions, _HARASS_PHRASES)
    signals, score = [], 0
    if hits_h:
        score += min(70, 25 * len(hits_h))
        signals.append(f"عبارات تهديد/إساءة "
                       f"({len(hits_h)}): "
                       + "، ".join(hits_h[:6]))
        if contacts["total"]:
            score += 10
            signals.append(
                f"جهات تواصل مكشوفة بجانب التهديد "
                f"({contacts['total']}) — خطر نشر بيانات (+10)")
    harass_metrics = [
        f"نصوص مفحوصة: {ev['texts_count']} "
        f"({ev['texts_chars']} حرفًا) · كابشنات "
        f"{ev['captions_count']} ({ev['captions_chars']} حرفًا)",
        f"عبارات تهديد/إساءة مقاسة: {len(hits_h)}"
        + (" (" + "، ".join(hits_h[:8]) + ")" if hits_h else ""),
        f"جهات تواصل مكشوفة في السطح: {contacts['total']}"
        + (" (" + "، ".join(contacts["shown"][:4]) + ")"
           if contacts["shown"] else ""),
    ]
    harass = _detector(score, signals, harass_metrics)

    findings = {
        "target": target, "measured": measured,
        "state": ev["state"], "http_status": ev["http_status"],
        "source": ev["source"], "evidence": ev,
        "username_analysis": ua,
        "metrics": {
            "platforms_found": len(fp["found"]),
            "platforms_checked": fp["checked"],
            "similar_found": len(sim["found"]),
            "similar_checked": sim["checked"],
            "bio_links": links["total"],
            "bio_links_danger": links["danger"],
            "bio_links_caution": links["caution"],
            "contacts_exposed": contacts["total"],
            "xon_count": xon["count"],
            "leaks_total": leaks["total"],
            "leaks_typed": leaks["typed"],
            "texts": ev["texts_count"],
            "captions": ev["captions_count"],
            "avatar_present": ev["avatar"]["present"],
            "username_pattern_score": ua["pattern_score"],
        },
        "detectors": {"impersonation": imp, "scam": scam,
                      "spam": spam, "copyright": stolen,
                      "harassment": harass},
    }
    findings["_captions"] = captions
    findings["comparison"] = compare_accounts(
        findings, reference=reference,
        reference_public=reference_public) if ref_user else None
    findings["severity"] = severity(findings)
    findings["fingerprint"] = evidence_fingerprint(findings)
    return findings


_CAPS = {"impersonation": 35, "scam": 30, "harassment": 20,
         "copyright": 10, "spam": 5}


def severity(findings):
    detectors = (findings or {}).get("detectors") or {}
    table, total = [], 0
    for key, cap in _CAPS.items():
        det = detectors.get(key) or {}
        raw = int(det.get("score") or 0)
        earned = round(raw * cap / 100)
        total += earned
        table.append({"key": key, "cap": cap, "raw": raw,
                      "earned": earned, "measured": True,
                      "signals": len(det.get("signals") or [])})
    strongest = max(table, key=lambda t: t["earned"])
    category = strongest["key"] if strongest["earned"] > 0 \
        else "none"
    score = min(100, total)
    if score >= 60:
        grade = "🔴 خطورة عالية — إشارات مخالفة قوية مقاسة"
    elif score >= 35:
        grade = "🟠 خطورة متوسطة — إشارات تستحق بلاغًا موثقًا"
    elif score >= 15:
        grade = "🟡 إشارات ضعيفة — راقب ووثّق قبل الإبلاغ"
    elif score > 0:
        grade = "🟢 إشارات هامشية — لا تكفي وحدها لبلاغ"
    else:
        grade = "⚪ لا إشارات مخالفة مقاسة في السطح العام"
    return {"score": score, "grade": grade, "category": category,
            "table": table,
            "signals_total": sum(t["signals"] for t in table)}


def _signal_lines(findings):
    lines = []
    for key, det in (findings.get("detectors") or {}).items():
        for sig in det.get("signals") or []:
            lines.append(f"[{CATEGORIES[key]['en']}] {sig}")
    return lines


def _source_line(findings):
    ev = findings.get("evidence") or {}
    state = findings.get("state") or ev.get("state") or "unknown"
    state_ar = {"found": "ظاهر علنًا",
                "not_found": "غير موجود علنًا"}.get(
                    state, "محجوب من المنصة")
    fp = findings.get("fingerprint") or \
        evidence_fingerprint(findings)
    return (f"المصدر: {findings.get('source') or ev.get('source') or 'قياس عام مُدخل'}"
            f" · حالة القياس: {state} ({state_ar})"
            f" · HTTP {findings.get('http_status') or ev.get('http_status') or 0}"
            f" · بصمة الفحص SHA256: {fp[:16]}…")


def _metrics_summary(findings):
    m = findings.get("metrics") or {}
    ev = findings.get("evidence") or {}
    fp = ev.get("fingerprint") or {}
    sim = ev.get("similar") or {}
    return [
        f"منصات الاسم موجود عليها: {m.get('platforms_found', 0)}"
        f"/{m.get('platforms_checked', 0)}"
        + (" (" + "، ".join((fp.get("found") or [])[:12]) + ")"
           if fp.get("found") else ""),
        f"أسماء مشابهة موجودة: {m.get('similar_found', 0)}"
        f"/{m.get('similar_checked', 0)}"
        + (" (" + "، ".join(
            "@" + e["handle"] for e in
            (sim.get("found") or [])[:8]) + ")"
           if sim.get("found") else ""),
        f"روابط بايو: {m.get('bio_links', 0)} · خطر "
        f"{m.get('bio_links_danger', 0)} · اشتباه "
        f"{m.get('bio_links_caution', 0)}",
        f"جهات مكشوفة: {m.get('contacts_exposed', 0)} · "
        f"تسريب بريد (XposedOrNot): {m.get('xon_count', 0)} · "
        f"ذكر في تسريبات: {m.get('leaks_total', 0)} "
        f"(مصنّف {m.get('leaks_typed', 0)})",
        f"نصوص مقاسة: {m.get('texts', 0)} · كابشنات: "
        f"{m.get('captions', 0)} · صورة بروفايل: "
        f"{m.get('avatar_present', 0)}/1 · درجة نمط الاسم: "
        f"{m.get('username_pattern_score', 0)}/100",
    ]


def report_texts(findings, reference=None, when=None):
    """(arabic, english) report text, or (None, None) when the
    measured signals are absent or only weak — the measured
    counts still print on tool 8, a misleading text never does.
    """
    sev = findings.get("severity") or severity(findings)
    signals = _signal_lines(findings)
    strongest_raw = max([r["raw"] for r in sev["table"]]
                        or [0])
    if sev["category"] == "none" or not signals or \
            (sev["score"] < 15 and not (
                strongest_raw >= 50
                and sev["category"] != "spam")):
        return None, None
    target = findings.get("target") or {}
    cat = CATEGORIES[sev["category"]]
    when = when or datetime.now(timezone.utc).strftime(
        "%Y-%m-%d %H:%M UTC")
    fp = findings.get("fingerprint") or \
        evidence_fingerprint(findings)
    ref_line_ar = ref_line_en = ""
    if reference and reference.get("username"):
        ref_line_ar = (f"\nحسابي الأصلي: "
                       f"@{reference['username']} على "
                       f"{reference.get('platform', '')}")
        ref_line_en = (f"\nMy original account: "
                       f"@{reference['username']} on "
                       f"{reference.get('platform', '')}")
    metrics = _metrics_summary(findings)
    ar = (f"بلاغ عن حساب مخالف — {cat['ar']}\n"
          f"الحساب المُبلَّغ عنه: {target.get('url', '')} "
          f"(@{target.get('username', '')})"
          f"{ref_line_ar}\n"
          f"تاريخ الرصد: {when}\n"
          f"درجة خطورة المخالفة المقاسة: {sev['score']}/100\n"
          f"السياسة المنتهكة: {cat['policy_ar']}\n"
          "الأدلة المرصودة في السطح العام للحساب:\n"
          + "\n".join(f"- {s}" for s in signals[:10])
          + "\nأعداد مقاسة مرافقة:\n"
          + "\n".join(f"- {s}" for s in metrics)
          + f"\nبصمة SHA256 لبيانات الفحص: {fp}"
          + "\nأطلب مراجعة الحساب واتخاذ الإجراء المناسب وفق "
            "سياسات ميتا. الأدلة محفوظة لديّ بروابطها "
            "وتوقيتاتها وبصمتها الرقمية.")
    en = (f"Report of a violating account — {cat['en']}\n"
          f"Reported account: {target.get('url', '')} "
          f"(@{target.get('username', '')})"
          f"{ref_line_en}\n"
          f"Observed on: {when}\n"
          f"Measured violation severity: {sev['score']}/100\n"
          f"Policy violated: {cat['policy_en']}\n"
          "Evidence observed on the account's public surface:\n"
          + "\n".join(f"- {s}" for s in signals[:10])
          + f"\nSHA256 fingerprint of the scan data: {fp}"
          + "\nPlease review this account and take appropriate "
            "action under Meta policies. I have preserved the "
            "evidence with links, timestamps and a digital "
            "fingerprint.")
    return ar, en


def appeal_text(case):
    case = case or {}
    cat = CATEGORIES.get(case.get("category") or "none",
                         CATEGORIES["none"])
    return (
        "نص اعتراض/تصعيد جاهز (يُلصق في نموذج الاعتراض الرسمي):\n"
        f"أعترض على رفض بلاغي عن الحساب "
        f"{case.get('target_url', '')} بتصنيف {cat['ar']} "
        f"ودرجة مقاسة {case.get('score', 0)}/100. "
        "الأدلة المرصودة في السطح العام ما تزال قائمة بروابطها "
        "وتوقيتاتها، وأطلب إعادة مراجعة بشرية وفق "
        f"{cat['policy_ar']}. ملف الأدلة وبصمته الرقمية "
        "محفوظان لديّ وأرفقهما عند الطلب.\n"
        "Appeal: I dispute the rejection of my report about "
        f"{case.get('target_url', '')} ({cat['en']}). The "
        "public evidence remains available with links and "
        "timestamps; please escalate for human review under "
        f"{cat['policy_en']}.")


def official_routes(platform, category):
    """Official Meta report routes + in-app steps per category."""
    platform = platform if platform in ("instagram", "facebook") \
        else "instagram"
    cat = category if category in CATEGORIES else "none"
    if platform == "instagram":
        base = "https://help.instagram.com/"
        forms = {
            "impersonation":
                "https://help.instagram.com/370054663112398",
            "copyright":
                "https://help.instagram.com/contact/552695131608132",
        }
        steps = [
            "افتح حساب المخالف داخل تطبيق إنستغرام",
            "اضغط ⋯ أعلى صفحته ثم «إبلاغ» (Report)",
            "حدد «الإبلاغ عن الحساب» ثم نوع المخالفة الأقرب "
            "لتصنيف المحقق",
            "الصق نص الإبلاغ الجاهز من الأداة 8 في خانة الشرح، "
            "وأرفق لقطات الأدلة",
            "أرسل مرة واحدة، ثم سجّل القضية في الأداة 10 "
            "وتابع حالتها",
        ]
    else:
        base = "https://www.facebook.com/help/"
        forms = {
            "impersonation":
                "https://www.facebook.com/help/contact/295309487309948",
            "copyright":
                "https://www.facebook.com/help/contact/1758255661104383",
        }
        steps = [
            "افتح حساب/صفحة المخالف داخل تطبيق فيسبوك",
            "اضغط ⋯ بجانب اسمه ثم «البحث عن الدعم أو الإبلاغ»",
            "حدد نوع المخالفة الأقرب لتصنيف المحقق وأكمل "
            "النموذج الرسمي",
            "الصق نص الإبلاغ الجاهز من الأداة 8 في خانة الشرح، "
            "وأرفق لقطات الأدلة",
            "أرسل مرة واحدة، ثم سجّل القضية في الأداة 10 "
            "وتابع حالتها",
        ]
    routes = [{"label": "مركز مساعدة المنصة الرسمي", "url": base}]
    if cat in forms:
        routes.insert(0, {"label": "نموذج الإبلاغ الرسمي لهذا "
                                   "التصنيف", "url": forms[cat]})
    return {"routes": routes, "steps": steps,
            "category": cat, "platform": platform}


def evidence_fingerprint(findings, when=None):
    """SHA256 over the canonical scan data (target, evidence
    counts/names/links, detector scores and signals, severity).
    """
    ev = findings.get("evidence") or {}
    payload = {
        "target": findings.get("target") or {},
        "state": findings.get("state") or ev.get("state") or "",
        "http_status": findings.get("http_status") or 0,
        "source": findings.get("source") or ev.get("source")
        or "",
        "metrics": findings.get("metrics") or {},
        "username_analysis": findings.get("username_analysis")
        or {},
        "evidence": {
            k: ev.get(k) for k in (
                "name", "bio", "profile", "contacts", "xon",
                "leaks", "bio_links", "fingerprint", "similar",
                "avatar")},
        "detectors": {
            k: {"score": v.get("score"),
                "signals": v.get("signals") or []}
            for k, v in (findings.get("detectors")
                         or {}).items()},
        "severity": {k: (findings.get("severity") or {}).get(k)
                     for k in ("score", "category")},
        "signals": _signal_lines(findings),
        "when": when or "",
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                     default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()



def evidence_rows(findings, reference=None, when=None):
    """Numbered measured-evidence table; each row self-hashed."""
    findings = findings or {}
    target = findings.get("target") or {}
    sev = findings.get("severity") or severity(findings)
    rows = []

    def add(category, item, measured, source):
        raw = json.dumps(
            {"category": category, "item": item,
             "measured": measured, "source": source,
             "target": target.get("url", "")},
            ensure_ascii=False, sort_keys=True).encode("utf-8")
        rows.append({
            "id": len(rows) + 1, "category": category,
            "item": item, "measured": _s(measured),
            "source": _s(source),
            "sha256": hashlib.sha256(raw).hexdigest()})

    add("case", "الحساب المرصود",
        f"@{target.get('username', '')} "
        f"({target.get('platform', '')}) {target.get('url', '')}",
        "رابط أرسله صاحب القضية")
    add("case", "درجة خطورة المخالفة",
        f"{sev['score']}/100 — {sev['grade']}",
        "جدول بنود معلن في الأداة 6")
    add("case", "التصنيف الأقوى",
        CATEGORIES[sev["category"]]["ar"],
        "أعلى مساهمة كاشف مقاسة")
    add("case", "ختم الرصد", when or aden_now_str(),
        "توقيت عدن UTC+3")
    for line in _metrics_summary(findings):
        add("metrics", "عدد مقاس", line,
            findings.get("source") or "قياس عام مُدخل")
    for key, det in (findings.get("detectors") or {}).items():
        add(key, f"درجة {CATEGORIES[key]['ar']}",
            f"{det.get('score', 0)}/100 · إشارات "
            f"{len(det.get('signals') or [])}",
            "كاشف المحقق من القياس العام")
        for sig in det.get("signals") or []:
            add(key, "إشارة مرصودة", sig,
                "نص/رابط عام مقاس")
    comp = findings.get("comparison")
    if comp:
        add("comparison", "درجة تطابق المخالف مع حسابك",
            f"{comp['match_score']}/100",
            "مقارنة رابطين: اسم/عرض/بايو/صورة/كابشن")
        for line in comp["lines"]:
            add("comparison", "بند مقارنة", line.lstrip("• "),
                "قياس عام للرابطين")
    routes = official_routes(target.get("platform"),
                             sev["category"])
    for route in routes["routes"]:
        add("official", route["label"], route["url"],
            "رابط رسمي للمنصة")
    return rows


def evidence_csv(findings, reference=None, when=None):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["id", "category", "item", "measured",
                     "source", "sha256"])
    for row in evidence_rows(findings, reference, when):
        writer.writerow([row["id"], row["category"],
                         row["item"], row["measured"],
                         row["source"], row["sha256"]])
    return out.getvalue().encode("utf-8-sig")


def evidence_json(findings, reference=None, when=None):
    findings = findings or {}
    sev = findings.get("severity") or severity(findings)
    payload = {
        "tool": "investigator", "version": "v12.112",
        "sealed_aden": when or aden_now_str(),
        "target": findings.get("target") or {},
        "reference": ({"username": reference.get("username"),
                       "platform": reference.get("platform")}
                      if reference else None),
        "severity": {"score": sev["score"],
                     "grade": sev["grade"],
                     "category": sev["category"],
                     "table": sev["table"]},
        "metrics": findings.get("metrics") or {},
        "comparison": findings.get("comparison"),
        "evidence_rows": evidence_rows(findings, reference,
                                       when),
        "fingerprint_sha256": findings.get("fingerprint")
        or evidence_fingerprint(findings),
        "honesty": "No automatic or mass reporting; the "
                   "account owner submits one official "
                   "report himself.",
    }
    return json.dumps(payload, ensure_ascii=False,
                      indent=2).encode("utf-8")


def evidence_bundle(findings, reference=None, when=None):
    """[(filename, bytes, caption)] PDF + CSV + JSON."""
    when = when or aden_now_str()
    pdf = evidence_pdf(findings, reference, when)
    csv_data = evidence_csv(findings, reference, when)
    json_data = evidence_json(findings, reference, when)
    return [
        ("violation-evidence.pdf", pdf,
         "🕵️ ملف أدلة المخالفة — ملخص قضية وجدول أدلة "
         "وبصمات SHA256 وختم عدن"),
        ("violation-evidence.csv", csv_data,
         "🕵️ جدول الأدلة المقاسة CSV — كل صف ببصمته"),
        ("violation-evidence.json", json_data,
         "🕵️ بيانات القضية والأدلة JSON ببصمة الفحص"),
    ]


def _evidence_lines(findings, reference=None, when=None):
    when = when or aden_now_str()
    target = findings.get("target") or {}
    sev = findings.get("severity") or severity(findings)
    cat = CATEGORIES[sev["category"]]
    ua = findings.get("username_analysis") or \
        username_analysis(target.get("username"))
    rows = evidence_rows(findings, reference, when)
    lines = [
        "ملف أدلة — محقق المخالفات v12.112",
        "== ملخص القضية ==",
        f"الحساب المرصود: @{target.get('username', '')} "
        f"({target.get('platform', '')})",
        f"الرابط: {target.get('url', '')}",
        f"ختم الرصد: {when}",
        _source_line(findings),
        f"درجة خطورة المخالفة: {sev['score']}/100 — "
        f"{sev['grade']}",
        f"التصنيف: {cat['ar']}",
        f"السياسة: {cat['policy_ar']}",
        f"صفوف أدلة مقاسة في الجدول: {len(rows)}",
        "",
        "== جدول الأدلة المقاسة (كل صف ببصمته) ==",
    ]
    for row in rows:
        lines.append(
            f"{row['id']}. [{row['category']}] {row['item']}: "
            f"{row['measured']} | المصدر: {row['source']} | "
            f"SHA256: {row['sha256'][:16]}…")
    lines += ["", "== أعداد مقاسة =="]
    lines += [f"- {s}" for s in _metrics_summary(findings)]
    lines += ["", "== تحليل اسم المستخدم =="]
    lines += _username_lines(ua)
    lines += ["", "== جدول الدرجة المعلن =="]
    for row in sev["table"]:
        lines.append(
            f"• {CATEGORIES[row['key']]['ar']}: "
            f"{row['earned']}/{row['cap']} "
            f"(درجة الكاشف {row['raw']}/100 · إشارات "
            f"{row.get('signals', 0)})")
    comp = findings.get("comparison")
    if comp:
        lines += ["", "== مقارنة المخالف بحساب صاحب القضية ==",
                  f"حسابك: @{comp['reference_username']} "
                  f"({comp['reference_platform']}) · درجة "
                  f"التطابق {comp['match_score']}/100"]
        lines += comp["lines"]
    lines += ["", "== قياسات كل كاشف =="]
    for key, det in (findings.get("detectors") or {}).items():
        lines.append(f"[{CATEGORIES[key]['ar']}] "
                     f"{det.get('score', 0)}/100")
        lines += [f"- {s}" for s in det.get("metrics") or []]
    lines += ["", "== الإشارات المرصودة =="]
    signals = _signal_lines(findings)
    lines += [f"- {s}" for s in signals] or \
        ["- إشارات مخالفة مقاسة: 0 في هذا الفحص."]
    routes = official_routes(target.get("platform"),
                             sev["category"])
    lines += ["", "== روابط الإبلاغ الرسمية =="]
    lines += [f"- {r['label']}: {r['url']}"
              for r in routes["routes"]]
    lines += [f"{i}. {step}" for i, step in
              enumerate(routes["steps"], 1)]
    ar, en = report_texts(findings, reference, when)
    lines += ["", "== نص الإبلاغ الجاهز =="]
    if ar:
        lines += ["— العربية —", ar, "", "— English —", en]
    else:
        lines.append(
            f"لا نص بلاغ: إشارات مقاسة "
            f"{sev.get('signals_total', 0)} ودرجة "
            f"{sev['score']}/100 لا تكفي لبلاغ صادق.")
    if reference and reference.get("username"):
        lines += ["", f"الحساب المرجعي لصاحب القضية: "
                      f"@{reference['username']}"]
    lines += ["", "بصمة SHA256 لبيانات الفحص:",
              evidence_fingerprint(findings, when or ""),
              "",
              "حدّ صادق: هذا الملف توثيق رصد عام، لا قرار "
              "منصة. البلاغ الرسمي الواحد يرسله صاحب الحساب "
              "بنفسه، والمنصة وحدها تقرر الإجراء. لا بلاغ "
              "آلي ولا جماعي."]
    return lines


def _wrap_lines(lines, width=88):
    out = []
    for raw in lines:
        text = _s(raw)
        if len(text) <= width:
            out.append(text)
            continue
        while len(text) > width:
            cut = text.rfind(" ", 0, width)
            if cut < width // 2:
                cut = width
            out.append(text[:cut].rstrip())
            text = text[cut:].lstrip()
        if text:
            out.append(text)
    return out


def _pdf_via_image(lines):
    """Readable Arabic PDF rendered with Pillow + the bundled
    font, wrapped in a minimal PDF — used when reportlab or
    the reshaper stack is absent, so tool 7 always ships a
    real file instead of an apology."""
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        return None
    font_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "assets", "IBMPlexSansArabic-Regular.ttf")
    if not os.path.exists(font_path):
        return None
    try:
        font = ImageFont.truetype(font_path, 21)
        title_font = ImageFont.truetype(font_path, 29)
    except Exception:
        return None
    wrapped = _wrap_lines(lines, 78)
    per_page = 44
    pages = []
    for start in range(0, max(1, len(wrapped)), per_page):
        chunk = wrapped[start:start + per_page]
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
    objects = []
    kids = []
    next_id = 3
    page_ids = []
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
                        + str(len(jpeg)).encode() + b" >>\nstream\n"
                        + jpeg + b"\nendstream"))
        content = (f"q 595 0 0 842 0 0 cm /Im{img_id} Do Q"
                   .encode())
        objects.append((page_id,
                        b"<< /Type /Page /Parent 2 0 R "
                        b"/MediaBox [0 0 595 842] /Resources "
                        b"<< /XObject << /Im" + str(img_id).encode()
                        + b" " + str(img_id).encode()
                        + b" 0 R >> >> /Contents "
                        + str(next_id).encode() + b" 0 R >>"))
        objects.append((next_id,
                        b"<< /Length " + str(len(content)).encode()
                        + b" >>\nstream\n" + content
                        + b"\nendstream"))
        next_id += 1
    objects.append((1, b"<< /Type /Catalog /Pages 2 0 R >>"))
    objects.append((2, b"<< /Type /Pages /Kids ["
                    + " ".join(kids).encode()
                    + b"] /Count " + str(len(pages)).encode()
                    + b" >>"))
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = {}
    for obj_id, body in sorted(objects):
        offsets[obj_id] = out.tell()
        out.write(f"{obj_id} 0 obj\n".encode() + body
                  + b"\nendobj\n")
    xref = out.tell()
    size = max(offsets) + 1
    out.write(f"xref\n0 {size}\n".encode())
    out.write(b"0000000000 65535 f \n")
    for obj_id in range(1, size):
        out.write(f"{offsets.get(obj_id, 0):010d} 00000 n \n"
                  .encode())
    out.write(b"trailer\n<< /Size " + str(size).encode()
              + b" /Root 1 0 R >>\nstartxref\n"
              + str(xref).encode() + b"\n%%EOF\n")
    return out.getvalue()


def _pdf_minimal(lines):
    """Last-resort valid PDF with the ASCII-safe facts."""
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
        (5, b"<< /Length " + str(len(stream)).encode()
            + b" >>\nstream\n" + stream + b"\nendstream"),
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = {}
    for obj_id, body in objects:
        offsets[obj_id] = out.tell()
        out.write(f"{obj_id} 0 obj\n".encode() + body
                  + b"\nendobj\n")
    xref = out.tell()
    out.write(b"xref\n0 6\n0000000000 65535 f \n")
    for obj_id in range(1, 6):
        out.write(f"{offsets[obj_id]:010d} 00000 n \n".encode())
    out.write(b"trailer\n<< /Size 6 /Root 1 0 R >>\n"
              b"startxref\n" + str(xref).encode() + b"\n%%EOF\n")
    return out.getvalue()


def evidence_pdf(findings, reference=None, when=None):
    """Arabic evidence PDF bytes — always a real file."""
    lines = _evidence_lines(findings, reference, when)
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.pdfgen import canvas
        import arabic_reshaper
        from bidi.algorithm import get_display
        font_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "assets", "IBMPlexSansArabic-Regular.ttf")
        if os.path.exists(font_path):
            pdfmetrics.registerFont(TTFont("InvArabic", font_path))
            buffer = io.BytesIO()
            page_w, page_h = A4
            pdf = canvas.Canvas(buffer, pagesize=A4)
            pdf.setTitle("Violation Evidence File")
            y = page_h - 50
            for raw in _wrap_lines(lines, 95):
                if y < 50:
                    pdf.showPage()
                    y = page_h - 50
                pdf.setFont("InvArabic", 12)
                shaped = get_display(
                    arabic_reshaper.reshape(raw)) if raw else ""
                pdf.drawRightString(page_w - 45, y, shaped)
                y -= 20
            pdf.showPage()
            pdf.save()
            return buffer.getvalue()
    except Exception:
        pass
    return _pdf_via_image(lines) or _pdf_minimal(lines)


def _detector_card(title, det, findings):
    target = findings.get("target") or {}
    lines = [f"🕵️ {title}",
             f"الحساب: @{target.get('username', '')} "
             f"({target.get('platform', '')}) · "
             f"{target.get('url', '')}",
             f"📏 مقاس: الدرجة المحسوبة {det['score']}/100 · "
             f"إشارات مقاسة {len(det.get('signals') or [])} · "
             f"بنود قياس {len(det.get('metrics') or [])}",
             "قياسات فعلية:"]
    lines += [f"• {s}" for s in det.get("metrics") or []]
    if det.get("signals"):
        lines.append("الإشارات المرصودة:")
        lines += [f"• {s}" for s in det["signals"]]
    else:
        lines.append("إشارات مخالفة في هذا الكاشف: 0 — "
                     "الدرجة والأعداد أعلاه هي النتيجة المقاسة.")
    comp = findings.get("comparison")
    if comp and "الانتحال" in title:
        lines.append(
            f"مقارنة رابطين — حسابك "
            f"@{comp['reference_username']}: درجة التطابق "
            f"{comp['match_score']}/100")
        lines += comp["lines"]
    lines.append(_source_line(findings))
    return "\n".join(lines) + _FOOTER


def tool_card(tool_no, ctx):
    """{card, document?} for tools 1–10 from injected context.

    ctx: {findings, reference, cases, when}
    """
    ctx = ctx or {}
    findings = ctx.get("findings") or {}
    if not findings.get("detectors"):
        target = findings.get("target") or ctx.get("target") \
            or {}
        findings = analyze(target, public=ctx.get("public"),
                           reference=ctx.get("reference"))
    reference = ctx.get("reference")
    when = ctx.get("when")
    detectors = findings.get("detectors") or {}
    sev = findings.get("severity") or severity(findings)
    target = findings.get("target") or {}
    fp = findings.get("fingerprint") or \
        evidence_fingerprint(findings)

    if tool_no in (1, 2, 3, 4, 5):
        key = {1: "impersonation", 2: "scam", 3: "spam",
               4: "copyright", 5: "harassment"}[tool_no]
        name = next(t["name"] for t in TOOLS
                    if t["no"] == tool_no)
        return {"card": _detector_card(
            f"{tool_no}. {name}",
            detectors.get(key) or _detector(0, [], []),
            findings)}

    if tool_no == 6:
        lines = [f"🕵️ 6. درجة خطورة المخالفة: "
                 f"{sev['score']}/100",
                 f"📏 مقاس: {sev['score']}/100 من جدول بنود "
                 f"معلن · إشارات {sev.get('signals_total', 0)}",
                 sev["grade"],
                 f"الحساب: @{target.get('username', '')} · "
                 f"{target.get('url', '')}",
                 f"التصنيف الأقوى: "
                 f"{CATEGORIES[sev['category']]['ar']} · "
                 f"إشارات مقاسة: {sev.get('signals_total', 0)}",
                 "جدول معلن — مساهمة كل كاشف من سقفه:"]
        for row in sev["table"]:
            lines.append(
                f"• {CATEGORIES[row['key']]['ar']}: "
                f"{row['earned']}/{row['cap']} "
                f"(درجة الكاشف {row['raw']}/100 · إشارات "
                f"{row.get('signals', 0)})")
        lines.append("أعداد مقاسة مرافقة:")
        lines += [f"• {s}" for s in _metrics_summary(findings)]
        lines.append(f"بصمة SHA256 لبيانات الفحص: {fp}")
        lines.append(_source_line(findings))
        return {"card": "\n".join(lines) + _FOOTER}

    if tool_no == 7:
        when7 = when or aden_now_str()
        docs = evidence_bundle(findings, reference, when7)
        rows = evidence_rows(findings, reference, when7)
        card = ("🕵️ 7. حزمة أدلة PDF+CSV+JSON\n"
                f"الحساب: @{target.get('username', '')} · "
                f"{target.get('url', '')}\n"
                f"📏 مقاس: صفوف أدلة {len(rows)} · ملفات "
                f"مولدة {len(docs)} · درجة {sev['score']}/100 "
                f"· إشارات {sev.get('signals_total', 0)}\n"
                f"ختم الرصد: {when7}\n"
                + "\n".join(f"• {s}" for s in
                            _metrics_summary(findings))
                + f"\nبصمة SHA256 لبيانات الفحص: {fp}\n"
                + "\n".join(
                    f"• {name}: {len(data)} بايت · SHA256 "
                    f"{hashlib.sha256(data).hexdigest()[:16]}…"
                    for name, data, _cap in docs)
                + "\n" + _source_line(findings)
                + "\nأُرسلت الحزمة كمستندات — احفظها مع "
                  "لقطاتك، والبلاغ الرسمي الواحد بيدك.")
        return {"card": card + _FOOTER,
                "document": docs[0], "documents": docs}

    if tool_no == 8:
        ar, en = report_texts(findings, reference, when)
        if not ar:
            lines = ["🕵️ 8. نص الإبلاغ",
                     f"📏 مقاس: درجة {sev['score']}/100 · "
                     f"إشارات {sev.get('signals_total', 0)} · "
                     "نص بلاغ مولّد: 0",
                     f"الحساب: @{target.get('username', '')} · "
                     f"{target.get('url', '')}",
                     f"درجة الخطورة المحسوبة: {sev['score']}/100"
                     f" · التصنيف: "
                     f"{CATEGORIES[sev['category']]['ar']}"
                     f" · إشارات مقاسة: "
                     f"{sev.get('signals_total', 0)}",
                     "أعداد مقاسة في هذا الفحص:"]
            lines += [f"• {s}"
                      for s in _metrics_summary(findings)]
            lines += [
                "لن أكتب نص بلاغ مضللًا على إشارات بهذا "
                "الحجم. النتيجة المقاسة أعلاه هي الحكم: "
                "راقب الحساب، وعند ظهور مخالفة موثقة بلقطة "
                "ورابط أعد الفحص فيخرج النص من إشاراته.",
                f"بصمة SHA256 لبيانات الفحص: {fp}",
                _source_line(findings)]
            return {"card": "\n".join(lines) + _FOOTER}
        return {"card": "🕵️ 8. نص إبلاغ جاهز للنسخ\n"
                        f"📏 مقاس: نصان مولّدان (عربي/إنجليزي) · "
                        f"الدرجة {sev['score']}/100 · إشارات "
                        f"{sev.get('signals_total', 0)}\n\n"
                        "— العربية —\n" + ar +
                        "\n\n— English —\n" + en + "\n"
                        + _source_line(findings) + _FOOTER}

    if tool_no == 9:
        routes = official_routes(target.get("platform"),
                                 sev["category"])
        lines = ["🕵️ 9. روابط الإبلاغ الرسمية وخطواتها",
                 f"📏 مقاس: روابط رسمية "
                 f"{len(routes['routes'])} · خطوات "
                 f"{len(routes['steps'])} · درجة "
                 f"{sev['score']}/100",
                 f"الحساب: @{target.get('username', '')} · "
                 f"{target.get('url', '')}",
                 f"التصنيف: {CATEGORIES[sev['category']]['ar']}"
                 f" · الدرجة {sev['score']}/100 · إشارات "
                 f"{sev.get('signals_total', 0)} · روابط رسمية: "
                 f"{len(routes['routes'])}"]
        for route in routes["routes"]:
            lines.append(f"🔗 {route['label']}: {route['url']}")
        lines.append("الخطوات داخل التطبيق:")
        lines += [f"{i}. {s}" for i, s in
                  enumerate(routes["steps"], 1)]
        if sev["category"] == "none":
            lines.append("⚠️ إشارات مقاسة: 0 — الروابط أعلاه "
                         "بأعدادها لمعرفتك عند ظهور مخالفة "
                         "حقيقية موثقة، والبلاغ بلا دليل "
                         "يُضعف حسابك عند المنصة.")
        lines.append(_source_line(findings))
        return {"card": "\n".join(lines) + _FOOTER}

    if tool_no == 10:
        cases = ctx.get("cases") or []
        by_status = Counter(_s(c.get("status"))
                            for c in cases
                            if isinstance(c, dict))
        lines = ["🕵️ 10. متابع قضايا الإبلاغ",
                 f"📏 مقاس: قضايا مسجلة {len(cases)} · "
                 f"حالات مميزة {len(by_status)} · درجة الفحص "
                 f"الحالي {sev['score']}/100",
                 f"قضايا مسجلة: {len(cases)}"
                 + (" · " + " · ".join(
                     f"{_STATUS_AR.get(k, k)}: {v}"
                     for k, v in sorted(by_status.items()))
                    if by_status else " · كل الحالات: 0"),
                 f"فحصك الحالي: @{target.get('username', '')} · "
                 f"الدرجة {sev['score']}/100 · التصنيف "
                 f"{CATEGORIES[sev['category']]['ar']} · "
                 f"إشارات {sev.get('signals_total', 0)}"]
        lines += [f"• {s}" for s in _metrics_summary(findings)]
        for case in cases:
            lines.append(
                f"• قضية {_s(case.get('id'))[:8]} — "
                f"{mask_username(case.get('target_username'))} "
                f"({case.get('platform', '')}) — "
                f"{CATEGORIES.get(case.get('category') or 'none', CATEGORIES['none'])['ar']} — "
                f"الدرجة {case.get('score', 0)}/100 — "
                f"{_STATUS_AR.get(case.get('status'), case.get('status', ''))}")
            reminder = case_reminder(
                case, now_ts=ctx.get("now_ts"))
            lines.append(
                f"  ↳ عمر آخر تحديث {reminder['age_days']} "
                f"يومًا · إعادة قياس مستحقة: "
                f"{1 if reminder['remeasure_due'] else 0} — "
                f"{reminder['text']}")
            if case.get("status") == "rejected":
                lines.append(appeal_text(case))
        lines.append(f"بصمة SHA256 لبيانات الفحص الحالي: {fp}")
        lines.append(_source_line(findings))
        return {"card": "\n".join(lines) + _FOOTER}

    return {"card": f"❌ رقم أداة {tool_no} خارج نطاق المحقق "
                    f"(1–10) · أدوات متاحة: {len(TOOLS)}\n"
                    + _source_line(findings) + _FOOTER}
