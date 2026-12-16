# -*- coding: utf-8 -*-
"""investigator — «🕵️ محقق المخالفات» (bot v12.107).

Ten link-only tools that examine a PUBLIC Instagram/Facebook account
the student believes violates Meta policy: impersonation, scam,
spam/fake, stolen content, harassment/threats, a declared severity
score + Meta-policy category, an Arabic evidence PDF with SHA256,
ready-to-copy Arabic/English report text, official report routes
with in-bot steps, and a case tracker card.

Fixed honesty rules, declared on every card:
  * The bot NEVER reports automatically, never closes accounts, and
    never asks for a password/cookie/verification code. The student
    submits the official report himself from his own account.
  * No mass reporting, no encouragement of false reports: when no
    violation signals are measured, the tools say so plainly and
    refuse to generate a misleading report text.
  * Results come only from what was actually measured publicly
    (the glue injects the public measurement + /link analysis of
    bio links). A blocked platform measurement is declared, never
    filled with invented data. No raw storage happens here; the
    module is pure computation over injected dicts.
"""
import difflib
import hashlib
import io
import json
import os
import re
import unicodedata
from datetime import datetime, timezone
from urllib.parse import urlparse

__all__ = [
    "TOOLS", "CATEGORIES", "CASE_STATUSES", "parse_target",
    "extract_links", "analyze", "severity", "report_texts",
    "appeal_text", "official_routes", "evidence_fingerprint",
    "evidence_pdf", "tool_card", "mask_username",
]

TOOLS = [
    {"no": 1, "name": "كاشف الانتحال العميق"},
    {"no": 2, "name": "كاشف الاحتيال وروابط البايو"},
    {"no": 3, "name": "كاشف السبام والحسابات الوهمية"},
    {"no": 4, "name": "كاشف المحتوى المسروق"},
    {"no": 5, "name": "كاشف التحرش والتهديد"},
    {"no": 6, "name": "درجة خطورة المخالفة /100 وتصنيفها"},
    {"no": 7, "name": "ملف أدلة PDF ببصمة SHA256"},
    {"no": 8, "name": "نص إبلاغ عربي/إنجليزي جاهز"},
    {"no": 9, "name": "روابط الإبلاغ الرسمية وخطواتها"},
    {"no": 10, "name": "متابع قضايا الإبلاغ"},
]

# Meta-policy categories (language Meta itself uses in its forms).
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
        "policy_ar": "لم تُقَس إشارات مخالفة في السطح العام",
        "policy_en": "No violation signals measured on the "
                     "public surface"},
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
    "ولا يطلب كلمة مرور/كوكيز/كود تحقق أبدًا. أنت ترسل البلاغ "
    "الرسمي بنفسك من حسابك، مرة واحدة وبأدلة حقيقية — لا "
    "إبلاغ جماعي ولا بلاغات كاذبة.")

_SCAM_PHRASES = [
    # Arabic giveaway / money-lure phrases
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
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a",
                       "5": "s", "7": "t", "@": "a", "$": "s"})


def _s(value):
    return str(value or "")


def mask_username(username):
    """@ha…st — the stored/displayed form for case records."""
    u = _s(username).lstrip("@")
    if len(u) <= 4:
        return "@" + (u[:1] + "…" if u else "…")
    return f"@{u[:2]}…{u[-2:]}"


def parse_target(text, platform_hint=None):
    """Link/@name -> {platform, username, url} or None.

    Accepts instagram.com/<name>, facebook.com/<name> (incl.
    profile.php?id=), or a bare @name when platform_hint is given.
    """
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


def _detector(score, signals, measured=True, note=""):
    return {"score": max(0, min(100, int(round(score)))),
            "signals": list(signals), "measured": bool(measured),
            "note": note}


def analyze(target, public=None, reference=None,
            reference_public=None, link_results=None):
    """Run detectors 1–5 over injected public measurement.

    target: {platform, username, url}
    public: {state, name, bio, texts, captions} or None (blocked)
    reference: student's own {platform, username} or None
    reference_public: same shape as public for the reference
    link_results: [{url, verdict, flags:[{level,text}], final_host}]
                  from the bot's /link analysis of bio links
    """
    target = target or {}
    public = public or {}
    measured = public.get("state") == "found"
    name = _s(public.get("name"))
    bio = _s(public.get("bio"))
    texts = [name, bio] + [_s(t) for t in public.get("texts") or []]
    captions = [_s(c) for c in public.get("captions") or []]
    username = _s(target.get("username"))

    # 1 — impersonation vs the student's reference account
    signals, score = [], 0
    ref_user = _s((reference or {}).get("username"))
    if ref_user:
        sim = _similarity(username, ref_user)
        if username.lower() == ref_user.lower() and \
                target.get("platform") == \
                (reference or {}).get("platform"):
            signals.append("هذا هو حسابك المرجعي نفسه — لا "
                           "انتحال من النفس")
        elif sim >= 0.75:
            score += 45
            signals.append(
                f"اسم مستخدم شديد الشبه بحسابك @{ref_user} "
                f"(تشابه {int(sim * 100)}% بعد تطبيع الأرقام "
                "والرموز الشبيهة بالحروف)")
        elif sim >= 0.55:
            score += 25
            signals.append(
                f"اسم مستخدم قريب من حسابك @{ref_user} "
                f"(تشابه {int(sim * 100)}%)")
        ref_name = _s((reference_public or {}).get("name"))
        if name and ref_name and _similarity(name, ref_name) >= 0.8:
            score += 25
            signals.append(f"اسم العرض «{name}» يطابق اسم "
                           "عرض حسابك تقريبًا")
        ref_bio = _s((reference_public or {}).get("bio"))
        if bio and ref_bio and _similarity(bio, ref_bio) >= 0.7:
            score += 20
            signals.append("نص البايو منسوخ من بايو حسابك "
                           "بنسبة عالية")
        photo = _s(public.get("photo_hash"))
        ref_photo = _s((reference_public or {}).get("photo_hash"))
        if photo and ref_photo and photo == ref_photo:
            score += 30
            signals.append("بصمة صورة البروفايل مطابقة لصورة "
                           "حسابك")
        imp = _detector(score, signals, measured=True,
                        note="" if measured else
                        "القياس العام محجوب: قِيس الاسم وحده، "
                        "والبايو/الصورة غير مقاسين")
    else:
        imp = _detector(
            0, [], measured=False,
            note="لا حساب مرجعي مسجل لك في القلعة — سجّل حسابك "
                 "بالرابط في /castle لتقاس المقارنة، أو قارن "
                 "بنفسك: هل الاسم/الصورة/البايو يقلّدك؟")

    # 2 — scam: phrases + bio-link reputation from /link
    signals, score = [], 0
    hits = _phrase_hits(texts + captions, _SCAM_PHRASES)
    if hits:
        score += min(45, 15 * len(hits))
        signals.append("عبارات إغراء/طلب مال أو بيانات في السطح "
                       "العام: " + "، ".join(hits[:6]))
    for res in link_results or []:
        verdict = res.get("verdict")
        host = res.get("final_host") or res.get("url") or ""
        if verdict == "danger":
            score += 40
            signals.append(f"رابط البايو يقود لنطاق خطر مقاس "
                           f"بفحص الروابط: {host}")
        elif verdict == "caution":
            score += 20
            signals.append(f"رابط البايو عليه علامات اشتباه "
                           f"مقاسة بفحص الروابط: {host}")
        for flag in res.get("flags") or []:
            if flag.get("level") == "high":
                signals.append("• " + _s(flag.get("text")))
    scam = _detector(score, signals, measured=measured or
                     bool(link_results),
                     note="" if measured else
                     "القياس العام محجوب من المنصة: البايو غير "
                     "مقاس، فلا حكم على عباراته")

    # 3 — spam / fake username patterns (username always known)
    signals, score = [], 0
    u = username.lower()
    digits = sum(c.isdigit() for c in u)
    if digits >= 6:
        score += 25
        signals.append(f"اسم المستخدم يحمل {digits} أرقامًا — "
                       "نمط حسابات مولّدة آليًا غالبًا")
    elif digits >= 4:
        score += 12
        signals.append(f"أرقام كثيرة في اسم المستخدم ({digits})")
    if re.search(r"(.)\1{3,}", u):
        score += 15
        signals.append("حرف مكرر 4 مرات فأكثر في اسم المستخدم")
    if u.count(".") + u.count("_") >= 4:
        score += 12
        signals.append("نقاط/شرطات سفلية كثيرة في اسم المستخدم")
    if re.search(r"(official|support|admin|verify|real|free|"
                 r"giveaway|prize|earn)", u):
        score += 20
        signals.append("كلمة إغراء/رسمية مزعومة داخل اسم "
                       "المستخدم نفسه")
    if measured and not bio and not name:
        score += 10
        signals.append("لا اسم عرض ولا بايو في السطح المقاس — "
                       "حساب فارغ الملامح")
    spam = _detector(score, signals, measured=True,
                     note="" if measured else
                     "قِيس نمط الاسم فقط؛ بقية الملامح محجوبة "
                     "مع القياس العام")

    # 4 — stolen content vs reference captions/texts
    signals, score = [], 0
    ref_texts = [_s(t) for t in
                 (reference_public or {}).get("captions") or []]
    ref_texts += [_s((reference_public or {}).get("bio"))]
    mine = [c for c in captions if len(c.strip()) >= 20]
    theirs = [c for c in ref_texts if len(c.strip()) >= 20]
    if mine and theirs:
        best = 0.0
        for a in mine:
            for b in theirs:
                best = max(best, _similarity(a, b))
        if best >= 0.85:
            score += 55
            signals.append(f"كابشن عام منسوخ من محتواك بنسبة "
                           f"تشابه {int(best * 100)}%")
        elif best >= 0.6:
            score += 30
            signals.append(f"تشابه نصي عالٍ مع محتواك "
                           f"({int(best * 100)}%) يستحق مراجعة "
                           "عينك قبل الإبلاغ")
        stolen = _detector(score, signals, measured=True)
    else:
        stolen = _detector(
            0, [], measured=False,
            note="لا كابشنات عامة مقاسة للطرفين — المحتوى "
                 "المسروق يُثبت بلقطات المنشورات الأصلية "
                 "والمسروقة وروابطها، جهّزها قبل بلاغ حقوق "
                 "النشر")

    # 5 — harassment / threats in public texts
    hits = _phrase_hits(texts + captions, _HARASS_PHRASES)
    signals, score = [], 0
    if hits:
        score += min(70, 25 * len(hits))
        signals.append("عبارات تهديد/إساءة في السطح العام: "
                       + "، ".join(hits[:6]))
    harass = _detector(score, signals, measured=measured,
                       note="" if measured else
                       "القياس العام محجوب: نصوص الحساب غير "
                       "مقاسة، فلا حكم عليها")

    findings = {"target": target, "measured": measured,
                "state": public.get("state") or "unknown",
                "detectors": {"impersonation": imp, "scam": scam,
                              "spam": spam, "copyright": stolen,
                              "harassment": harass}}
    findings["severity"] = severity(findings)
    return findings


# Declared severity table: each detector contributes up to its cap;
# the score is the capped sum, category = strongest detector.
_CAPS = {"impersonation": 35, "scam": 30, "harassment": 20,
         "copyright": 10, "spam": 5}


def severity(findings):
    detectors = (findings or {}).get("detectors") or {}
    table, total = [], 0
    for key, cap in _CAPS.items():
        det = detectors.get(key) or {}
        raw = int(det.get("score") or 0)
        earned = round(raw * cap / 100) if det.get("measured") \
            else 0
        total += earned
        table.append({"key": key, "cap": cap, "raw": raw,
                      "earned": earned,
                      "measured": bool(det.get("measured"))})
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
            "table": table}


def _signal_lines(findings):
    lines = []
    for key, det in (findings.get("detectors") or {}).items():
        for sig in det.get("signals") or []:
            lines.append(f"[{CATEGORIES[key]['en']}] {sig}")
    return lines


def report_texts(findings, reference=None, when=None):
    """(arabic, english) ready report text, or (None, None) when
    no violation signals were measured — never a misleading text."""
    sev = findings.get("severity") or severity(findings)
    signals = _signal_lines(findings)
    if sev["category"] == "none" or not signals:
        return None, None
    target = findings.get("target") or {}
    cat = CATEGORIES[sev["category"]]
    when = when or datetime.now(timezone.utc).strftime(
        "%Y-%m-%d %H:%M UTC")
    ref_line_ar = ref_line_en = ""
    if reference and reference.get("username"):
        ref_line_ar = (f"\nحسابي الأصلي: "
                       f"@{reference['username']} على "
                       f"{reference.get('platform', '')}")
        ref_line_en = (f"\nMy original account: "
                       f"@{reference['username']} on "
                       f"{reference.get('platform', '')}")
    ar = (f"بلاغ عن حساب مخالف — {cat['ar']}\n"
          f"الحساب المُبلَّغ عنه: {target.get('url', '')} "
          f"(@{target.get('username', '')})"
          f"{ref_line_ar}\n"
          f"تاريخ الرصد: {when}\n"
          f"السياسة المنتهكة: {cat['policy_ar']}\n"
          "الأدلة المرصودة في السطح العام للحساب:\n"
          + "\n".join(f"- {s}" for s in signals[:10])
          + "\nأطلب مراجعة الحساب واتخاذ الإجراء المناسب وفق "
            "سياسات ميتا. الأدلة محفوظة لديّ بروابطها "
            "وتوقيتاتها وبصمتها الرقمية.")
    en = (f"Report of a violating account — {cat['en']}\n"
          f"Reported account: {target.get('url', '')} "
          f"(@{target.get('username', '')})"
          f"{ref_line_en}\n"
          f"Observed on: {when}\n"
          f"Policy violated: {cat['policy_en']}\n"
          "Evidence observed on the account's public surface:\n"
          + "\n".join(f"- {s}" for s in signals[:10])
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
        "نص اعتراض/تصعيد جاهز (انسخه في نموذج الاعتراض الرسمي):\n"
        f"أعترض على رفض بلاغي عن الحساب "
        f"{case.get('target_url', '')} بتصنيف {cat['ar']}. "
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
    """Official Meta report routes + in-bot steps per category."""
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
            "اضغط ⋯ أعلى صفحته ← «إبلاغ» (Report)",
            "اختر «الإبلاغ عن الحساب» ثم نوع المخالفة الأقرب "
            "لتصنيف المحقق",
            "الصق نص الإبلاغ الجاهز من الأداة 8 إن طلب النموذج "
            "شرحًا، وأرفق لقطات الأدلة",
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
            "اضغط ⋯ بجانب اسمه ← «البحث عن الدعم أو الإبلاغ»",
            "اختر نوع المخالفة الأقرب لتصنيف المحقق وأكمل "
            "الأسئلة",
            "الصق نص الإبلاغ الجاهز من الأداة 8 إن طلب النموذج "
            "شرحًا، وأرفق لقطات الأدلة",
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
    payload = {
        "target": findings.get("target") or {},
        "severity": {k: (findings.get("severity") or {}).get(k)
                     for k in ("score", "category")},
        "signals": _signal_lines(findings),
        "when": when or "",
    }
    raw = json.dumps(payload, ensure_ascii=False,
                     sort_keys=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def evidence_pdf(findings, reference=None, when=None):
    """Arabic evidence PDF bytes, or None if libs/font missing."""
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.pdfgen import canvas
        import arabic_reshaper
        from bidi.algorithm import get_display
    except ImportError:
        return None
    font_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "assets", "IBMPlexSansArabic-Regular.ttf")
    if not os.path.exists(font_path):
        return None
    try:
        pdfmetrics.registerFont(TTFont("InvArabic", font_path))
    except Exception:
        return None
    when = when or datetime.now(timezone.utc).strftime(
        "%Y-%m-%d %H:%M UTC")
    target = findings.get("target") or {}
    sev = findings.get("severity") or severity(findings)
    cat = CATEGORIES[sev["category"]]
    lines = [
        "ملف أدلة — محقق المخالفات",
        f"الحساب المرصود: @{target.get('username', '')} "
        f"({target.get('platform', '')})",
        f"الرابط: {target.get('url', '')}",
        f"تاريخ الرصد: {when}",
        f"درجة خطورة المخالفة: {sev['score']}/100 — "
        f"{sev['grade']}",
        f"التصنيف: {cat['ar']}",
        f"السياسة: {cat['policy_ar']}",
        "",
        "جدول الدرجة المعلن (مساهمة كل كاشف من سقفه):",
    ]
    for row in sev["table"]:
        lines.append(
            f"• {CATEGORIES[row['key']]['ar']}: "
            f"{row['earned']}/{row['cap']}"
            + ("" if row["measured"] else " (غير مقاس)"))
    lines += ["", "الإشارات المرصودة:"]
    signals = _signal_lines(findings)
    lines += [f"- {s}" for s in signals] or \
        ["- لا إشارات مخالفة مقاسة في السطح العام."]
    if reference and reference.get("username"):
        lines += ["", f"الحساب المرجعي للطالب: "
                      f"@{reference['username']}"]
    lines += ["", "بصمة SHA256 لهذا الملف (محسوبة من محتواه):",
              evidence_fingerprint(findings, when),
              "",
              "حدّ صادق: هذا الملف توثيق رصد عام، لا قرار "
              "منصة. البلاغ الرسمي يرسله الطالب بنفسه من "
              "حسابه، والمنصة وحدها تقرر الإجراء."]
    buffer = io.BytesIO()
    page_w, page_h = A4
    pdf = canvas.Canvas(buffer, pagesize=A4)
    pdf.setTitle("Violation Evidence File")
    y = page_h - 50
    for raw in lines:
        chunks = [raw[i:i + 95]
                  for i in range(0, len(raw), 95)] or [""]
        for chunk in chunks:
            if y < 50:
                pdf.showPage()
                y = page_h - 50
            pdf.setFont("InvArabic", 12)
            shaped = get_display(
                arabic_reshaper.reshape(chunk)) if chunk else ""
            pdf.drawRightString(page_w - 45, y, shaped)
            y -= 20
    pdf.showPage()
    pdf.save()
    return buffer.getvalue()


def _detector_card(title, det, findings):
    target = findings.get("target") or {}
    lines = [f"🕵️ {title}",
             f"الحساب: @{target.get('username', '')} "
             f"({target.get('platform', '')})",
             f"الدرجة: {det['score']}/100"
             + ("" if det["measured"] else " (غير مقاس كاملًا)")]
    if det["signals"]:
        lines.append("الإشارات المرصودة:")
        lines += [f"• {s}" for s in det["signals"]]
    else:
        lines.append("لا إشارات مخالفة مقاسة في هذا الكاشف — "
                     "وهذا يُقال بصدق ولا يُختلق غيره.")
    if det.get("note"):
        lines.append("ℹ️ " + det["note"])
    if not findings.get("measured"):
        lines.append("⚠️ القياس العام للمنصة محجوب الآن "
                     "(state=" + _s(findings.get("state")) +
                     ") — النتيجة من الاسم/الروابط فقط حيث "
                     "ذُكر، وأعد المحاولة لاحقًا لقياس أكمل.")
    return "\n".join(lines) + _FOOTER


def tool_card(tool_no, ctx):
    """{card, document?} for tools 1–10 from injected context.

    ctx: {findings, reference, cases, when}
    """
    findings = ctx.get("findings") or {}
    reference = ctx.get("reference")
    when = ctx.get("when")
    detectors = findings.get("detectors") or {}
    sev = findings.get("severity") or severity(findings)
    target = findings.get("target") or {}

    if tool_no in (1, 2, 3, 4, 5):
        key = {1: "impersonation", 2: "scam", 3: "spam",
               4: "copyright", 5: "harassment"}[tool_no]
        name = next(t["name"] for t in TOOLS
                    if t["no"] == tool_no)
        return {"card": _detector_card(
            f"{tool_no}. {name}", detectors.get(key) or
            _detector(0, [], False), findings)}

    if tool_no == 6:
        lines = [f"🕵️ 6. درجة خطورة المخالفة: "
                 f"{sev['score']}/100",
                 sev["grade"],
                 f"التصنيف الأقوى: "
                 f"{CATEGORIES[sev['category']]['ar']}",
                 "جدول معلن — مساهمة كل كاشف من سقفه:"]
        for row in sev["table"]:
            lines.append(
                f"• {CATEGORIES[row['key']]['ar']}: "
                f"{row['earned']}/{row['cap']} "
                f"(درجة الكاشف {row['raw']}/100"
                + ("" if row["measured"] else "، غير مقاس")
                + ")")
        if sev["category"] == "none":
            lines.append("لا إشارات مخالفة مقاسة — لا بلاغ "
                         "يُبنى على لا شيء. راقب الحساب ووثّق "
                         "أي جديد بلقطات وروابط.")
        return {"card": "\n".join(lines) + _FOOTER}

    if tool_no == 7:
        fp = evidence_fingerprint(findings, when or "")
        pdf = evidence_pdf(findings, reference, when)
        card = ("🕵️ 7. ملف أدلة PDF\n"
                f"الحساب: @{target.get('username', '')}\n"
                f"الدرجة: {sev['score']}/100 — "
                f"{CATEGORIES[sev['category']]['ar']}\n"
                f"بصمة SHA256: {fp}\n"
                + ("أُرسل الملف كمستند — احفظه مع لقطاتك."
                   if pdf else
                   "تعذّر توليد PDF في هذه البيئة (مكتبات/"
                   "خط) — البصمة والبطاقات أعلاه توثيقك "
                   "المؤقت، وأعد المحاولة."))
        result = {"card": card + _FOOTER}
        if pdf:
            result["document"] = (
                "violation-evidence.pdf", pdf,
                "🕵️ ملف أدلة المخالفة ببصمة SHA256")
        return result

    if tool_no == 8:
        ar, en = report_texts(findings, reference, when)
        if not ar:
            return {"card": "🕵️ 8. نص الإبلاغ\n"
                            "لا إشارات مخالفة مقاسة في السطح "
                            "العام، فلن أكتب نص بلاغ مضللًا. "
                            "إن رأيت مخالفة بعينك داخل "
                            "الحساب (منشور/رسالة) وثّقها "
                            "بلقطة ورابط ثم أعد الفحص أو "
                            "أبلغ من التطبيق مباشرة."
                            + _FOOTER}
        return {"card": "🕵️ 8. نص إبلاغ جاهز للنسخ\n\n"
                        "— العربية —\n" + ar +
                        "\n\n— English —\n" + en + _FOOTER}

    if tool_no == 9:
        routes = official_routes(target.get("platform"),
                                 sev["category"])
        lines = ["🕵️ 9. روابط الإبلاغ الرسمية وخطواتها",
                 f"التصنيف: {CATEGORIES[sev['category']]['ar']}"]
        for route in routes["routes"]:
            lines.append(f"🔗 {route['label']}: {route['url']}")
        lines.append("الخطوات داخل التطبيق:")
        lines += [f"{i}. {s}" for i, s in
                  enumerate(routes["steps"], 1)]
        if sev["category"] == "none":
            lines.append("⚠️ لا إشارات مقاسة: لا ترسل بلاغًا "
                         "بلا دليل — الروابط أعلاه لمعرفتك "
                         "عند ظهور مخالفة حقيقية موثقة.")
        return {"card": "\n".join(lines) + _FOOTER}

    if tool_no == 10:
        cases = ctx.get("cases") or []
        lines = ["🕵️ 10. متابع قضايا الإبلاغ"]
        if not cases:
            lines.append("لا قضايا مسجلة بعد. بعد فحص حساب "
                         "مخالف اضغط «📁 سجّل قضية» فتُحفظ "
                         "هنا بحالتها وتاريخها.")
        for case in cases:
            lines.append(
                f"• قضية {case.get('id', '')[:8]} — "
                f"{mask_username(case.get('target_username'))} "
                f"({case.get('platform', '')}) — "
                f"{CATEGORIES.get(case.get('category') or 'none', CATEGORIES['none'])['ar']} — "
                f"الدرجة {case.get('score', 0)}/100 — "
                f"{_STATUS_AR.get(case.get('status'), case.get('status', ''))}")
            if case.get("status") == "rejected":
                lines.append(appeal_text(case))
            elif case.get("status") in ("submitted",
                                        "under_review"):
                lines.append("⏰ تذكير متابعة: إن مرّت 7 أيام "
                             "بلا رد، حدّث الحالة هنا وجهّز "
                             "اعتراضك بالأدلة نفسها.")
        return {"card": "\n".join(lines) + _FOOTER}

    return {"card": "❌ أداة غير معروفة في محقق المخالفات."
                    + _FOOTER}
