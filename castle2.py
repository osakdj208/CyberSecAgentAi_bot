#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
castle2.py — محرك «القلعة الثانية: حماية البيانات»
⚪ الشبح الأبيض 25 (حماية وقائية وخصوصية) + 🔴 الشبح الأحمر 25 (تدقيق وطوارئ).

قاعدة الرابط فقط (قرار محمد وطلابه 2026-12-16، v12.106):
  مدخل وحيد إلزامي: رابط الحساب أو @name + «✅ هذا حسابي» — به وحده
  تعمل الخمسون كلها (قياس عام في ctx["public"] + أسئلة أزرار + حساب
  محلي). أرشيف ميتا الرسمي تعميق اختياري فقط: إن رُفع يُحلَّل في
  القلعة الأولى ويُحذف الخام ولا يصل هنا إلا ملخص مقنّع، وإن لم يُرفع
  تعمل كل أداة بنتيجة رابط صادقة تعلن أن البيانات الخاصة العميقة لا
  تظهر من رابط. لا لقطات ولا ملفات متفرقة ولا كلمات
مرور ولا أكواد تحقق تُطلب في أي بطاقة أبدًا. أدوات الإعدادات تتحول إلى
أسئلة أزرار (QUESTIONS)، وأدوات «الملف/اللقطة» في المواصفة الأصلية أُعيدت
صياغتها لتشتق من الأرشيف/الرابط العام، وكل بطاقة منها تعلن اشتقاقها.
ما يتعذر قياسه يُعلن بصدق مع إرشاد قسم التصدير المناسب.

العقد البرمجي (يعتمد عليه الغراء في bot.py):
  TOOLS = [{"no":1..50, "name":str, "wing":"white"|"red",
            "source":"archive"|"link"|"buttons"|"mixed"}, ...]
  QUESTIONS = {tool_no: [(key, question_ar, [(label, value), ...]), ...]}
  summarize_facts(facts, now=None) -> dict  # ملخص مقنّع JSON-serializable
  tool_result(no, ctx) -> {"card": str,
                           "document": (filename, bytes, caption) | None}
      ctx = {"account": dict|None, "summary": dict|None, "prev": dict|None,
             "answers": dict, "public": dict|None, "now": float}
      answers إما مسطّحة {key: value} أو مجمّعة {tool_no: {key: value}}
      (المفاتيح مسبوقة برقم الأداة فلا تصادم في الشكل المسطّح).
  exposure_score(summary, answers=None, public=None)
      -> {"score": int, "items": [...], "card": str}
  encrypt_report(text) -> (bytes|None, passphrase_or_reason_ar)

stdlib فقط (+ castle_archive للتقنيع وcastle_core للـPDF، باستيراد محمي
اختياري — غيابهما لا يكسر الوحدة). لا شبكة، لا كتابة على القرص.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import shutil
import subprocess
import time
from collections import Counter
from datetime import datetime, timezone

try:  # تقنيع القلعة الأولى نفسه — مصدر واحد للحقيقة، بلا دورة استيراد
    from castle_archive import mask_email as _ca_mask_email
    from castle_archive import mask_ip as _ca_mask_ip
    from castle_archive import mask_phone as _ca_mask_phone
    from castle_archive import scrub_text as _ca_scrub
except Exception:  # pragma: no cover - بدائل محلية مكافئة
    _ca_mask_email = _ca_mask_phone = _ca_mask_ip = _ca_scrub = None

__all__ = ["TOOLS", "QUESTIONS", "summarize_facts", "tool_result",
           "exposure_score", "encrypt_report"]

# ── كتالوج الخمسين (الأسماء من المواصفة، الأبيض 1-25 والأحمر 26-50) ──
_TOOLS_RAW = [
    (1, "مولد عبارات مرور قوية", "buttons"),
    (2, "خطة مدير كلمات مرور", "buttons"),
    (3, "مدقق بريد استرداد", "mixed"),
    (4, "كاشف بريد مؤقت/مهجور مرتبط", "archive"),
    (5, "خريطة حسابات مرتبطة بميتا", "mixed"),
    (6, "جرد أذونات تطبيقات", "archive"),
    (7, "مدقق مشاركة موقع", "buttons"),
    (8, "مدقق مزامنة جهات اتصال", "buttons"),
    (9, "كاشف جهات اتصال مرفوعة", "archive"),
    (10, "مدقق ظهور رقم/بريد في البحث", "buttons"),
    (11, "مدقق من يجد/يراسل/يعلق", "buttons"),
    (12, "مدقق خصوصية قصص", "buttons"),
    (13, "مدقق وسم ومراجعة", "buttons"),
    (14, "قائمة كلمات حظر تعليقات جاهزة", "buttons"),
    (15, "قائمة حظر مخصصة لمجاله", "mixed"),
    (16, "مدقق رسائل ومجموعات", "mixed"),
    (17, "كاشف عضويات مجموعات قديمة/حساسة", "archive"),
    (18, "كاشف صفحات معجب بها تكشف اهتمامات", "mixed"),
    (19, "فاحص بيانات وصفية ملفات + نسخة نظيفة", "archive"),
    (20, "فاحص ملف/نص قبل مشاركته", "archive"),
    (21, "كاشف بيانات شخصية في لقطة OCR", "mixed"),
    (22, "مموّه لقطات (أرقام/نصوص حساسة)", "mixed"),
    (23, "مولد هوية بديلة آمنة للاشتراكات", "buttons"),
    (24, "مدقق إعدادات إعلانات وتتبع خارج ميتا", "mixed"),
    (25, "بطاقة خصوصية شخصية PDF", "mixed"),
    (26, "فرق أرشيفين أجهزة/دول", "mixed"),
    (27, "تغيير وسائل استرداد بين أرشيفين", "mixed"),
    (28, "خط زمني هجوم محتمل", "archive"),
    (29, "كاشف سفر مستحيل بين دخولين", "archive"),
    (30, "شذوذ وقت الدخول إحصائيًا", "archive"),
    (31, "جهاز جديد بعد تغيير كلمة مرور", "archive"),
    (32, "محاولات دخول فاشلة من أرشيف", "archive"),
    (33, "خط زمني إشعارات أمان لقطات", "archive"),
    (34, "تطبيقات بصلاحيات خطرة مرتبة", "archive"),
    (35, "خريطة سطح هجوم الحساب", "mixed"),
    (36, "درجة تعرض بيانات /100", "mixed"),
    (37, "بيانات اتصال مكشوفة عبر منصات", "mixed"),
    (38, "رادار تسريب بريد موسع", "mixed"),
    (39, "ربط هوية عبر إعادة استخدام اسم/بريد", "mixed"),
    (40, "نطاقات روابط استرداد/تصيد في رسائل أرشيف", "archive"),
    (41, "كاشف دعم مزيف لقطة", "archive"),
    (42, "غرفة طوارئ اختراق + ملف قضية", "buttons"),
    (43, "خطة احتواء مرتبة زمنيًا", "mixed"),
    (44, "رسالة تحذير متابعين عربي/إنجليزي", "mixed"),
    (45, "حزمة أدلة PDF ببصمات ملفات", "archive"),
    (46, "بصمة أدلة SHA256 وختم زمني", "mixed"),
    (47, "مدقق اكتمال/قدم نسخة أرشيف", "archive"),
    (48, "تشفير ملف حساس بمفتاح لمرة واحدة", "mixed"),
    (49, "مدمر بيانات وصفية دفعات", "archive"),
    (50, "خطة حذف بيانات من معلنين/وسطاء ومتابعة حالة", "mixed"),
]
TOOLS = [{"no": n, "name": name,
          "wing": "white" if n <= 25 else "red", "source": src}
         for n, name, src in _TOOLS_RAW]
_TOOL = {t["no"]: t for t in TOOLS}

_YN = [("نعم", "yes"), ("لا", "no"), ("لا أعرف", "unknown")]
QUESTIONS = {
    2: [("t2_manager", "هل تستخدم مدير كلمات مرور حاليًا؟", _YN),
        ("t2_reuse", "هل تعيد استخدام كلمة مرور واحدة في أكثر من حساب؟", _YN),
        ("t2_2fa_app", "هل التحقق بخطوتين بتطبيق مصادقة مفعّل لحسابك؟", _YN)],
    3: [("t3_email_access", "هل تستطيع الدخول الآن إلى بريد الاسترداد؟", _YN),
        ("t3_email_2fa", "هل بريد الاسترداد نفسه محمي بتحقق بخطوتين؟", _YN),
        ("t3_email_shared", "هل بريد الاسترداد مشترك مع شخص آخر؟", _YN)],
    5: [("t5_linked_fb_ig", "هل حسابا فيسبوك وإنستغرام مرتبطان في مركز الحسابات؟", _YN),
        ("t5_whatsapp_same", "هل واتساب على الرقم نفسه المرتبط بالحساب؟", _YN)],
    7: [("t7_location_services", "هل إذن الموقع مفعّل للتطبيق في إعدادات الهاتف؟", _YN),
        ("t7_location_stories", "هل تضيف ملصق موقع إلى قصصك أو منشوراتك؟", _YN),
        ("t7_live_location", "هل شاركت موقعك المباشر في رسائل من قبل؟", _YN)],
    8: [("t8_contacts_sync", "هل مزامنة جهات الاتصال مفعّلة في التطبيق؟", _YN),
        ("t8_contacts_permission", "هل إذن جهات الاتصال ممنوح للتطبيق في الهاتف؟", _YN)],
    10: [("t10_find_by_phone", "من يستطيع العثور عليك برقم هاتفك؟",
          [("الجميع", "everyone"), ("جهات اتصالي", "contacts"),
           ("لا أحد", "nobody"), ("لا أعرف", "unknown")]),
         ("t10_find_by_email", "من يستطيع العثور عليك ببريدك؟",
          [("الجميع", "everyone"), ("جهات اتصالي", "contacts"),
           ("لا أحد", "nobody"), ("لا أعرف", "unknown")]),
         ("t10_search_engine", "هل يظهر حسابك في محركات البحث خارج التطبيق؟", _YN)],
    11: [("t11_who_message", "من يستطيع مراسلتك مباشرة؟",
          [("الجميع", "everyone"), ("المتابَعون فقط", "following"),
           ("لا أحد تقريبًا", "nobody"), ("لا أعرف", "unknown")]),
         ("t11_who_comment", "من يستطيع التعليق على منشوراتك؟",
          [("الجميع", "everyone"), ("المتابِعون", "followers"),
           ("المتابَعون فقط", "following"), ("لا أعرف", "unknown")]),
         ("t11_who_mention", "من يستطيع الإشارة إليك (@) في المنشورات؟",
          [("الجميع", "everyone"), ("المتابَعون فقط", "following"),
           ("لا أحد", "nobody"), ("لا أعرف", "unknown")])],
    12: [("t12_story_audience", "من يشاهد قصصك؟",
          [("الجميع", "everyone"), ("المتابِعون", "followers"),
           ("الأصدقاء المقربون", "close"), ("لا أعرف", "unknown")]),
         ("t12_story_reply", "من يستطيع الرد على قصصك؟",
          [("الجميع", "everyone"), ("المتابَعون فقط", "following"),
           ("لا أحد", "nobody"), ("لا أعرف", "unknown")]),
         ("t12_story_share", "هل يمكن مشاركة قصصك إلى قصص الآخرين؟", _YN)],
    13: [("t13_tag_who", "من يستطيع وسمك في الصور والمنشورات؟",
          [("الجميع", "everyone"), ("المتابَعون فقط", "following"),
           ("لا أحد", "nobody"), ("لا أعرف", "unknown")]),
         ("t13_tag_review", "هل مراجعة الوسوم يدويًا قبل ظهورها مفعّلة؟", _YN),
         ("t13_mention_review", "هل تراجع الإشارات إليك قبل ظهورها؟", _YN)],
    15: [("t15_field", "ما مجال حسابك الأقرب؟",
          [("تعليم وأمن سيبراني", "security"), ("تجارة وبيع", "commerce"),
           ("تقنية وألعاب", "tech"), ("رياضة وترفيه", "sport"),
           ("عام", "general")])],
    16: [("t16_group_add", "من يستطيع إضافتك إلى مجموعات؟",
          [("الجميع", "everyone"), ("الأصدقاء", "friends"),
           ("لا أحد", "nobody"), ("لا أعرف", "unknown")]),
         ("t16_message_requests", "هل تصلك طلبات مراسلة مزعجة كثيرًا؟", _YN),
         ("t16_read_receipts", "هل إيصالات القراءة مفعّلة في رسائلك؟", _YN)],
    24: [("t24_off_meta", "هل نشاطك خارج ميتا (Off-Facebook Activity) قيد التتبع؟",
          [("نعم يُتتبع", "yes"), ("أوقفته", "no"), ("لا أعرف", "unknown")]),
         ("t24_ad_personalization", "هل الإعلانات المخصصة من المعلنين مفعّلة؟", _YN),
         ("t24_location_ads", "هل إعلانات الموقع الدقيق مفعّلة؟", _YN)],
    35: [("t35_2fa", "هل التحقق بخطوتين مفعّل على الحساب؟", _YN),
         ("t35_backup_codes", "هل رموز النسخ الاحتياطي محفوظة خارج الهاتف؟", _YN)],
    36: [("t36_2fa", "هل التحقق بخطوتين مفعّل على الحساب؟", _YN),
         ("t36_password_reuse", "هل كلمة مرور الحساب مستخدمة في مكان آخر؟", _YN)],
    42: [("t42_hacked_now", "هل الاختراق يحدث الآن أو حدث قريبًا؟",
          [("نعم، الآن/قريبًا", "yes"), ("اشتباه فقط", "suspect"),
           ("لا، استعداد فقط", "no")]),
         ("t42_still_access", "هل ما زلت تستطيع الدخول إلى حسابك؟", _YN),
         ("t42_email_access", "هل تستطيع الدخول إلى بريد الاسترداد؟", _YN),
         ("t42_2fa", "هل التحقق بخطوتين مفعّل؟", _YN),
         ("t42_money_asked", "هل طُلب مال أو رموز من متابعيك باسمك؟", _YN)],
    43: [("t43_still_access", "هل ما زلت تستطيع الدخول إلى حسابك؟", _YN),
         ("t43_email_access", "هل تستطيع الدخول إلى بريد الاسترداد؟", _YN)],
    50: [("t50_meta", "حالة حذف/إيقاف بياناتك عند ميتا والمعلنين؟",
          [("تم", "done"), ("قيد التنفيذ", "pending"), ("لم أبدأ", "none")]),
         ("t50_google", "حالة إعدادات إعلانات جوجل؟",
          [("تم", "done"), ("قيد التنفيذ", "pending"), ("لم أبدأ", "none")]),
         ("t50_brokers", "حالة وسطاء البيانات (Acxiom وغيرهم)؟",
          [("تم", "done"), ("قيد التنفيذ", "pending"), ("لم أبدأ", "none")])],
}


# v12.106: أسئلة أزرار للأدوات التي كانت أرشيفية — بالرابط وحده تعمل
QUESTIONS.update({
    4: [("t4_temp_email", "هل بريد حسابك من خدمة مؤقتة أو قديم لا تدخله؟", _YN),
        ("t4_email_current", "هل بريدك الحالي حديث وتدخله بانتظام؟", _YN)],
    6: [("t6_apps_login", "هل تدخل لتطبيقات/مواقع بحساب إنستا أو فيسبوك؟", _YN),
        ("t6_apps_reviewed", "هل راجعت التطبيقات المرتبطة في آخر 6 أشهر؟", _YN)],
    9: [("t9_contacts_uploaded", "هل رفعت جهات اتصالك للتطبيق من قبل؟", _YN),
        ("t9_sync_on", "هل مزامنة جهات الاتصال مفعّلة الآن؟", _YN)],
    17: [("t17_old_groups", "هل أنت في مجموعات قديمة لا تتابعها؟", _YN),
         ("t17_sensitive_groups", "هل عضوياتك تكشف اهتمامات حساسة؟", _YN)],
    18: [("t18_liked_pages", "هل صفحاتك المعجب بها ظاهرة للعامة؟", _YN),
         ("t18_interests_sensitive", "هل تكشف إعجاباتك اهتمامات خاصة؟", _YN)],
    19: [("t19_photo_location", "هل صورك تحمل موقع GPS من الكاميرا؟", _YN),
         ("t19_share_original", "هل تشارك صورك الأصلية كما هي؟", _YN)],
    20: [("t20_check_before_share", "هل تفحص ملفاتك قبل مشاركتها؟", _YN),
         ("t20_sensitive_docs", "هل شاركت مستندات فيها بيانات شخصية؟", _YN)],
    21: [("t21_shot_numbers", "هل تنشر لقطات فيها أرقام أو بريد؟", _YN),
         ("t21_shot_check", "هل تراجع اللقطة قبل نشرها؟", _YN)],
    22: [("t22_blur_numbers", "هل تموّه الأرقام في لقطاتك قبل النشر؟", _YN),
         ("t22_shot_sensitive", "هل في لقطاتك عناوين أو رموز ظاهرة؟", _YN)],
    25: [("t25_privacy_review", "هل راجعت إعدادات خصوصيتك هذا العام؟", _YN)],
    26: [("t26_new_device", "هل ظهر جهاز غريب في نشاط حسابك؟", _YN),
         ("t26_new_country", "هل رأيت دخولًا من دولة لا تعرفها؟", _YN)],
    27: [("t27_recovery_changed", "هل تغيّر بريد/رقم الاسترداد دون علمك؟", _YN),
         ("t27_recovery_current", "هل وسائل استردادك الحالية بيدك؟", _YN)],
    28: [("t28_alerts", "هل وصلتك تنبيهات دخول لم تفعله؟", _YN),
         ("t28_changes", "هل تغيّر شيء في حسابك دون علمك؟", _YN)],
    29: [("t29_travel", "هل سافرت أو استخدمت VPN مؤخرًا؟", _YN),
         ("t29_foreign_login", "هل رأيت دخولًا من مكان بعيد عنك؟", _YN)],
    30: [("t30_night_login", "هل رأيت نشاط دخول في أوقات نومك؟", _YN),
         ("t30_regular_hours", "هل أوقات دخولك منتظمة عادة؟", _YN)],
    31: [("t31_pw_changed", "هل غيّرت كلمة مرورك مؤخرًا؟", _YN),
         ("t31_new_device_after", "هل ظهر جهاز جديد بعد التغيير؟", _YN)],
    32: [("t32_failed_alerts", "هل وصلتك محاولات دخول فاشلة؟", _YN),
         ("t32_2fa_on", "هل التحقق بخطوتين مفعّل؟", _YN)],
    33: [("t33_security_alerts", "هل تصلك إشعارات أمان من المنصة؟", _YN),
         ("t33_alerts_reviewed", "هل تراجع كل إشعار أمان يصلك؟", _YN)],
    34: [("t34_risky_apps", "هل منحت تطبيقات صلاحيات واسعة؟", _YN),
         ("t34_apps_pruned", "هل حذفت التطبيقات غير المستخدمة؟", _YN)],
    37: [("t37_contact_public", "هل بريدك/رقمك ظاهر في بايو حساباتك؟", _YN),
         ("t37_same_contact", "هل تستعمل البريد نفسه في كل حساباتك؟", _YN)],
    38: [("t38_email_reused", "هل بريدك مستعمل في مواقع كثيرة؟", _YN),
         ("t38_breach_alert", "هل وصلك تنبيه تسريب من قبل؟", _YN)],
    39: [("t39_same_username", "هل اسم مستخدمك نفسه في كل المنصات؟", _YN),
         ("t39_same_photo", "هل صورتك نفسها في كل حساباتك؟", _YN)],
    40: [("t40_phish_msgs", "هل وصلتك روابط «تحقق/استرداد» في رسائل؟", _YN),
         ("t40_clicked", "هل ضغطت رابطًا كهذا من قبل؟", _YN)],
    41: [("t41_fake_support", "هل راسلك «دعم» يطلب كلمة مرور أو رمزًا؟", _YN),
         ("t41_official_only", "هل تتواصل مع الدعم من التطبيق فقط؟", _YN)],
    44: [("t44_warn_followers", "هل حذّرت متابعيك من انتحال/اختراق؟", _YN)],
    45: [("t45_evidence_saved", "هل حفظت أدلة أي حادثة (لقطات/روابط)؟", _YN),
         ("t45_reported", "هل بلّغت المنصة رسميًا؟", _YN)],
    46: [("t46_evidence_hash", "هل تريد بصمة زمنية لأدلتك الحالية؟", _YN)],
    47: [("t47_archive_old", "هل عندك نسخة أرشيف قديمة من حسابك؟", _YN),
         ("t47_backup_recent", "هل نسخت بياناتك احتياطيًا هذا العام؟", _YN)],
    48: [("t48_sensitive_file", "هل عندك ملف حساس تريد تشفير تقريره؟", _YN)],
    49: [("t49_batch_clean", "هل تنظّف بيانات صورك قبل مشاركتها دائمًا؟", _YN),
         ("t49_location_off", "هل موقع الكاميرا متوقف في هاتفك؟", _YN)],
})

# إرشاد قسم التصدير عند غياب البيانات (أسماء أقسام «تنزيل معلوماتك»)
_EXPORT_HINT = {
    3: "«المعلومات الشخصية»", 4: "«المعلومات الشخصية» و«جهات الاتصال»",
    5: "«المعلومات الشخصية» و«الصفحات/المجموعات»",
    6: "«التطبيقات ومواقع الويب»", 9: "«جهات الاتصال»",
    15: "«المعلومات الإعلانية»", 17: "«المجموعات»",
    18: "«المعلومات الإعلانية» و«الصفحات»",
    19: "«المنشورات» و«الأماكن» و«الأمان وتسجيل الدخول»",
    20: "«التعليقات» و«المنشورات»", 21: "«المعلومات الشخصية» و«المنشورات»",
    22: "«المعلومات الشخصية» و«المنشورات»",
    25: "«المعلومات الشخصية» و«الأمان وتسجيل الدخول»",
    26: "«الأمان وتسجيل الدخول» في الأرشيفين",
    27: "«المعلومات الشخصية» في الأرشيفين",
    28: "«الأمان وتسجيل الدخول» و«المعلومات الشخصية»",
    29: "«الأمان وتسجيل الدخول» (نشاط تسجيل الدخول)",
    30: "«الأمان وتسجيل الدخول» (نشاط تسجيل الدخول)",
    31: "«الأمان وتسجيل الدخول» و«المعلومات الشخصية»",
    32: "«الأمان وتسجيل الدخول»", 33: "«الأمان وتسجيل الدخول»",
    34: "«التطبيقات ومواقع الويب»",
    35: "«الأمان وتسجيل الدخول» و«التطبيقات» و«المعلومات الإعلانية»",
    36: "كل الأقسام الخفيفة المحددة في دليل القلعة",
    37: "«المعلومات الشخصية»", 38: "«المعلومات الشخصية»",
    39: "«المعلومات الشخصية» و«المتابِعون والمتابَعون»",
    40: "«الرسائل»", 41: "«الرسائل»",
    43: "«الأمان وتسجيل الدخول»", 45: "كل الأقسام الخفيفة المحددة في الدليل",
    46: "كل الأقسام الخفيفة المحددة في الدليل",
    47: "كل الأقسام الخفيفة المحددة في الدليل",
    48: "كل الأقسام الخفيفة المحددة في الدليل",
    49: "كل الأقسام الخفيفة المحددة في الدليل",
    50: "«المعلومات الإعلانية» (المعلنون والاهتمامات)",
}

# نطاقات بريد مؤقت/مهجور معروفة (قائمة مرجعية معلنة، ليست شاملة)
_DISPOSABLE_DOMAINS = {
    "mailinator.com", "tempmail.com", "temp-mail.org", "10minutemail.com",
    "guerrillamail.com", "yopmail.com", "throwawaymail.com", "getnada.com",
    "sharklasers.com", "maildrop.cc", "dispostable.com", "fakeinbox.com",
    "mintemail.com", "mohmal.com", "tempinbox.com", "burnermail.io",
    "mail.tm", "1secmail.com", "emailondeck.com", "spamgourmet.com",
}
_OLD_DOMAINS = {"hotmail.com", "yahoo.com", "aol.com", "msn.com", "live.com",
                "ymail.com", "rocketmail.com", "inbox.com"}
_OFFICIAL_DOMAINS = {
    "facebook.com", "instagram.com", "meta.com", "whatsapp.com",
    "messenger.com", "fb.com", "meta.ai", "threads.net", "oculus.com",
    "workplace.com", "business.facebook.com", "accountscenter.facebook.com",
    "accountscenter.instagram.com", "help.instagram.com",
    "help.facebook.com",
}
_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly",
               "shorturl.at", "is.gd", "ow.ly", "buff.ly", "rebrand.ly",
               "s.id", "lnkd.in", "qr.ae", "t.ly"}
_RISKY_TLDS = {"xyz", "top", "click", "loan", "work", "gq", "ml", "cf", "tk",
               "buzz", "rest", "fit", "icu", "cam", "sbs", "cfd", "bond"}
_SUSPICIOUS_WORDS = ("verify", "verification", "secure", "security",
                     "support", "helpdesk", "recovery", "recover", "login",
                     "signin", "account", "update", "confirm", "unlock",
                     "suspended", "appeal", "copyright", "violation",
                     "instagram", "facebook", "meta", "whatsapp", "free",
                     "gift", "prize", "winner", "bonus", "claim")
_LOOKALIKES = ("instagrarn", "faceb00k", "facebok", "instaqram", "rnicrosoft",
               "g00gle", "paypa1", "whatsap", "whats-app", "meta-verify",
               "ig-verify", "fb-security", "instagram-support",
               "facebook-support", "meta-support", "accounts-center")

# مراكز دول شائعة (خط عرض، خط طول) لحساب مسافة تقريبية — أداة 29
_COUNTRIES = {
    "yemen": (15.55, 47.57), "اليمن": (15.55, 47.57),
    "saudi arabia": (23.89, 45.08), "السعودية": (23.89, 45.08),
    "egypt": (26.82, 30.80), "مصر": (26.82, 30.80),
    "united arab emirates": (24.23, 53.85), "الإمارات": (24.23, 53.85),
    "uae": (24.23, 53.85), "qatar": (25.35, 51.18), "قطر": (25.35, 51.18),
    "kuwait": (29.31, 47.48), "الكويت": (29.31, 47.48),
    "oman": (21.51, 55.92), "عُمان": (21.51, 55.92), "عمان": (21.51, 55.92),
    "bahrain": (26.07, 50.56), "البحرين": (26.07, 50.56),
    "jordan": (30.59, 36.24), "الأردن": (30.59, 36.24),
    "lebanon": (33.85, 35.86), "لبنان": (33.85, 35.86),
    "syria": (34.80, 38.99), "سوريا": (34.80, 38.99),
    "iraq": (33.22, 43.68), "العراق": (33.22, 43.68),
    "turkey": (38.96, 35.24), "تركيا": (38.96, 35.24),
    "sudan": (12.86, 30.22), "السودان": (12.86, 30.22),
    "libya": (26.34, 17.23), "ليبيا": (26.34, 17.23),
    "algeria": (28.03, 1.66), "الجزائر": (28.03, 1.66),
    "morocco": (31.79, -7.09), "المغرب": (31.79, -7.09),
    "tunisia": (33.89, 9.56), "تونس": (33.89, 9.56),
    "palestine": (31.95, 35.30), "فلسطين": (31.95, 35.30),
    "iran": (32.43, 53.69), "إيران": (32.43, 53.69),
    "pakistan": (30.38, 69.35), "باكستان": (30.38, 69.35),
    "india": (20.59, 78.96), "الهند": (20.59, 78.96),
    "indonesia": (-0.79, 113.92), "إندونيسيا": (-0.79, 113.92),
    "malaysia": (4.21, 101.98), "ماليزيا": (4.21, 101.98),
    "china": (35.86, 104.20), "الصين": (35.86, 104.20),
    "japan": (36.20, 138.25), "اليابان": (36.20, 138.25),
    "united kingdom": (55.38, -3.44), "بريطانيا": (55.38, -3.44),
    "uk": (55.38, -3.44), "germany": (51.17, 10.45),
    "ألمانيا": (51.17, 10.45), "france": (46.23, 2.21),
    "فرنسا": (46.23, 2.21), "netherlands": (52.13, 5.29),
    "هولندا": (52.13, 5.29), "spain": (40.46, -3.75),
    "إسبانيا": (40.46, -3.75), "italy": (41.87, 12.57),
    "إيطاليا": (41.87, 12.57), "russia": (61.52, 105.32),
    "روسيا": (61.52, 105.32), "ukraine": (48.38, 31.17),
    "أوكرانيا": (48.38, 31.17), "united states": (37.09, -95.71),
    "usa": (37.09, -95.71), "أمريكا": (37.09, -95.71),
    "canada": (56.13, -106.35), "كندا": (56.13, -106.35),
    "brazil": (-14.24, -51.93), "البرازيل": (-14.24, -51.93),
    "ethiopia": (9.15, 40.49), "إثيوبيا": (9.15, 40.49),
    "kenya": (-0.02, 37.91), "كينيا": (-0.02, 37.91),
    "somalia": (5.15, 46.20), "الصومال": (5.15, 46.20),
    "djibouti": (11.59, 43.15), "جيبوتي": (11.59, 43.15),
    "eritrea": (15.18, 39.78), "إريتريا": (15.18, 39.78),
    "nigeria": (9.08, 8.68), "نيجيريا": (9.08, 8.68),
    "bangladesh": (23.68, 90.36), "بنغلاديش": (23.68, 90.36),
    "philippines": (12.88, 121.77), "الفلبين": (12.88, 121.77),
    "vietnam": (14.06, 108.28), "فيتنام": (14.06, 108.28),
    "thailand": (15.87, 100.99), "تايلاند": (15.87, 100.99),
    "australia": (-25.27, 133.78), "أستراليا": (-25.27, 133.78),
}

# كلمات عبارات المرور (أداة 1) — قوائم معلنة الحجم لحساب البتات بصدق
_WORDS_AR = (
    "قمر شمس بحر نهر جبل صحراء وادي غيمة مطر برق رعد ثلج ريح نار تراب حجر "
    "شجرة وردة نخلة زيتون قهوة شاي خبز عسل تمر عنب تفاح ليمون برتقال رمان "
    "حصان جمل صقر حمامة ذئب ثعلب غزال أسد نمر فيل زرافة سلحفاة فراشة نحلة "
    "كتاب قلم دفتر باب نافذة جسر طريق مدينة قرية سوق ميناء سفينة قطار طائرة "
    "نجمة كوكب فجر غروب ليل صباح مساء ربيع خريف شتاء صيف حلم أمل نور ظل "
    "ذهب فضة نحاس حديد زجاج خشب ورق قماش مفتاح قفل صندوق مرآة شمعة مصباح "
    "سيف درع رمح قوس سهم راية برج قلعة حصن سور خندق بوابة ساحة حديقة بئر "
    "عين قلب روح عقل صوت صدى لحن أغنية قصيدة حكاية سر كنز خريطة بوصلة"
).split()
_WORDS_EN = (
    "river mountain ocean desert forest island valley meadow harbor bridge "
    "castle tower garden market village temple lighthouse anchor compass "
    "lantern mirror candle window kettle basket hammer velvet copper "
    "silver golden marble crystal amber ivory cedar willow maple oak pine "
    "falcon eagle wolf fox deer bear tiger zebra panda otter beaver "
    "comet meteor lunar solar eclipse horizon thunder lightning rainbow "
    "breeze monsoon glacier volcano canyon cliff waterfall lagoon reef "
    "poet painter singer dancer writer hunter sailor farmer baker tailor "
    "puzzle riddle secret treasure journey voyage quest legend myth saga "
    "morning evening autumn winter spring summer twilight midnight dawn "
    "apple grape lemon peach melon berry almond walnut honey coffee"
).split()

# قائمة حظر جاهزة (أداة 14) — احتيال/إزعاج عربي وإنجليزي
_BLOCKLIST_READY = [
    "اربح الآن", "ربحت جائزة", "مبروك ربحت", "اضغط الرابط", "رابط الهدية",
    "هدية مجانية", "استثمار مضمون", "ربح مضمون", "تداول مضمون", "حوّل الآن",
    "ارسل المال", "بطاقة هدية", "كود التحقق", "أرسل الكود", "حسابك سيُغلق",
    "سيتم إغلاق حسابك", "تحقق من حسابك", "وثّق حسابك", "الدعم الفني الرسمي",
    "فريق الدعم", "استرداد الحساب", "زيادة متابعين", "متابعين مجانا",
    "لايكات مجانا", "شراء متابعين", "وظيفة من المنزل", "دخل يومي",
    "قرض فوري", "بدون ضمانات", "عرض ينتهي اليوم", "آخر فرصة",
    "free followers", "buy followers", "you won", "claim your prize",
    "gift card", "send money", "crypto giveaway", "double your bitcoin",
    "investment guaranteed", "work from home earn", "dm me for promo",
    "check my bio link", "link in bio earn", "verify your account",
    "account suspended", "confirm your identity", "official support team",
    "whatsapp me now", "telegram me", "cash app", "forex signals",
    "binary options", "make money online fast", "100% profit",
]

# وسطاء/معلنون بروابط رسمية معروفة (أداة 50)
_BROKERS = [
    ("ميتا — نشاط خارج فيسبوك", "https://www.facebook.com/off_facebook_activity",
     "امسح النشاط وأوقف ربطه مستقبلًا من مركز الحسابات."),
    ("ميتا — تفضيلات الإعلانات", "https://www.facebook.com/adpreferences",
     "أوقف الإعلانات من المعلنين الذين رفعوا بياناتك."),
    ("إنستغرام — إعدادات الإعلانات", "https://accountscenter.instagram.com/ads/",
     "راجع المعلنين ونشاط التطبيقات والمواقع المرتبطة."),
    ("جوجل — مركز الإعلانات", "https://myadcenter.google.com/",
     "أوقف تخصيص الإعلانات واحذف اهتماماتك المحفوظة."),
    ("أمازون — تفضيلات الإعلانات", "https://www.amazon.com/adprefs",
     "أوقف الإعلانات القائمة على الاهتمامات."),
    ("مايكروسوفت — الخصوصية", "https://account.microsoft.com/privacy",
     "امسح سجل النشاط وبيانات الإعلانات."),
    ("آبل — الخصوصية", "https://privacy.apple.com/",
     "اطلب نسخة بياناتك أو حذفها من حساب آبل."),
    ("Acxiom (وسيط بيانات)", "https://www.acxiom.com/privacy/",
     "من صفحة الخصوصية اطلب الإلغاء (Opt-Out) من قوائم التسويق."),
    ("Epsilon (وسيط بيانات)", "https://www.epsilon.com/privacy-policy",
     "من سياسة الخصوصية اطلب إلغاء الاشتراك التسويقي."),
    ("Experian (بيانات ائتمانية/تسويقية)", "https://www.experian.com/privacy/",
     "من مركز الخصوصية اطلب الإلغاء من العروض التسويقية."),
    ("LiveRamp (ربط هويات إعلاني)", "https://liveramp.com/privacy/",
     "من صفحة الخصوصية قدّم طلب حذف/إلغاء."),
    ("Nielsen (قياس جمهور)", "https://www.nielsen.com/legal/privacy-principles/",
     "من مبادئ الخصوصية اطلب إلغاء القياس."),
    ("Criteo (إعادة استهداف)", "https://www.criteo.com/privacy/",
     "من صفحة الخصوصية أوقف إعادة الاستهداف الإعلاني."),
    ("Taboola (إعلانات محتوى)", "https://www.taboola.com/privacy-policy",
     "من سياسة الخصوصية أوقف الإعلانات المخصصة."),
    ("Outbrain (إعلانات محتوى)", "https://www.outbrain.com/privacy/",
     "من صفحة الخصوصية أوقف التخصيص الإعلاني."),
]


# ── تقنيع وتنظيف (من castle_archive إن توفر، وإلا مكافئ محلي) ────────
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"\+?\d[\d\s\-()]{7,}\d")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _mask_email(v):
    v = str(v or "").strip()
    if "*" in v:
        return _scrub(v)[:80]
    if _ca_mask_email:
        return _ca_mask_email(v)
    if "@" not in v:
        return "***"
    local, _, domain = v.partition("@")
    return f"{local[:2] if len(local) > 2 else local[:1]}***@{domain}"


def _mask_phone(v):
    v = str(v or "").strip()
    if "*" in v:
        return _scrub(v)[:40]
    if _ca_mask_phone:
        return _ca_mask_phone(v)
    digits = re.sub(r"\D", "", v)
    return f"+{digits[:3]}***{digits[-2:]}" if len(digits) > 7 else "***"


def _mask_ip(v):
    v = str(v or "").strip()
    if not v or "*" in v:
        return v[:40]
    if _ca_mask_ip:
        return _ca_mask_ip(v)
    p = v.split(".")
    return f"{p[0]}.***.***.{p[3]}" if len(p) == 4 else "***"


def _scrub(v):
    if v is None:
        return ""
    if _ca_scrub:
        return _ca_scrub(str(v))
    text = _EMAIL_RE.sub(lambda m: _mask_email(m.group(0)), str(v))
    text = _IP_RE.sub(lambda m: _mask_ip(m.group(0)), text)

    def _ph(m):
        digits = re.sub(r"\D", "", m.group(0))
        return m.group(0) if len(digits) < 9 else _mask_phone(m.group(0))
    return _PHONE_RE.sub(_ph, text)


def _clean(v, limit=160):
    return _scrub(str(v or "").strip())[:limit]


def _lst(v):
    return v if isinstance(v, list) else []


def _dicts(v):
    return [x for x in _lst(v) if isinstance(x, dict)]


def _ts(v):
    if isinstance(v, (int, float)) and v > 0:
        n = float(v)
        if n > 1e12:
            n /= 1000.0
        return int(n) if n < 4102444800 else None
    if isinstance(v, str) and v.strip().isdigit():
        return _ts(int(v.strip()))
    return None


def _fmt_ts(ts):
    ts = _ts(ts)
    if not ts:
        return "غير معروف"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime(
        "%Y-%m-%d %H:%M UTC")


def _fmt_date(ts):
    ts = _ts(ts)
    if not ts:
        return "غير معروف"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


def _domain_of_masked(masked):
    m = re.search(r"@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})", str(masked or ""))
    return m.group(1).lower() if m else ""


def _hash_name(name):
    norm = str(name or "").strip().lstrip("@").lower()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16] if norm else ""


def _domain_pairs(value, cap=200):
    """Counter/dict/list -> [[domain, count], ...] مرتبة تنازليًا ومسقوفة."""
    counter = Counter()
    if isinstance(value, dict):
        for k, c in value.items():
            d = _clean(k, 120).lower()
            if d:
                try:
                    counter[d] += int(c)
                except (TypeError, ValueError):
                    counter[d] += 1
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                d = _clean(item[0], 120).lower()
                if d:
                    try:
                        counter[d] += int(item[1])
                    except (TypeError, ValueError):
                        counter[d] += 1
            elif isinstance(item, str) and item.strip():
                counter[_clean(item, 120).lower()] += 1
    return [[d, c] for d, c in counter.most_common(cap)]


def _mask_id(v):
    v = _clean(v, 80)
    if not v or "*" in v:
        return v
    return f"{v[:2]}***{v[-2:]}" if len(v) > 6 else "***"


# ── summarize_facts: ملخص مقنّع فقط، بلا خام أبدًا ───────────────────
def summarize_facts(facts, now=None):
    """facts القلعة الأولى -> ملخص مقنّع JSON-serializable يُحفظ بدل الخام.

    لا بريد/هاتف خام، لا نص رسائل/تعليقات/بحث/كابشنات — عدّادات وأعلام
    ونطاقات وبصمات فقط. كل قائمة مسقوفة، والعدّادات في counts هي المجاميع
    الحقيقية قبل السقف.
    """
    f = facts if isinstance(facts, dict) else {}
    uploaded = _ts(now) or int(time.time())
    ms = f.get("message_stats") if isinstance(f.get("message_stats"), dict) else {}

    logins = []
    for x in _dicts(f.get("logins")):
        logins.append({"ts": _ts(x.get("ts")),
                       "country": _clean(x.get("country") or x.get("location"), 60),
                       "device": _clean(x.get("device"), 80),
                       "ip_masked": _mask_ip(x.get("ip_masked") or x.get("ip"))})
    logins.sort(key=lambda x: x["ts"] or 0)
    logins = logins[-500:]

    devices = [{"name": _clean(x.get("name") or x.get("device"), 80),
                "last_seen_ts": _ts(x.get("last_seen_ts") or x.get("ts")),
                "id_masked": _mask_id(x.get("id_masked") or x.get("id"))}
               for x in _dicts(f.get("devices"))][:200]
    sessions = [{"ts": _ts(x.get("ts") or x.get("last_active_ts")),
                 "device": _clean(x.get("device") or x.get("name"), 80),
                 "location": _clean(x.get("location") or x.get("country"), 60),
                 "ip_masked": _mask_ip(x.get("ip_masked") or x.get("ip")),
                 "current": bool(x.get("current"))}
                for x in _dicts(f.get("sessions"))][:200]
    apps = [{"name": _clean(x.get("name"), 100),
             "added_ts": _ts(x.get("added_ts") or x.get("ts"))}
            for x in _dicts(f.get("apps")) if _clean(x.get("name"), 100)][:500]
    advertisers = [_clean(x, 100) for x in _lst(f.get("advertisers"))
                   if _clean(x, 100)][:500]
    ad_interests = [_clean(x, 100) for x in _lst(f.get("ad_interests"))
                    if _clean(x, 100)][:300]
    pages = [{"name": _clean(x.get("name"), 120),
              "kind": _clean(x.get("kind"), 30),
              "role": _clean(x.get("role"), 40)}
             for x in _dicts(f.get("pages_groups_admin"))][:200]
    checkins = [{"place": _clean(x.get("place") or x.get("location"), 120),
                 "ts": _ts(x.get("ts"))}
                for x in _dicts(f.get("checkins"))][:500]
    profile_changes = [{"ts": _ts(x.get("ts")),
                        "field": _clean(x.get("field"), 60),
                        "old": _clean(x.get("old"), 120),
                        "new": _clean(x.get("new"), 120)}
                       for x in _dicts(f.get("profile_changes"))][-200:]

    recovery_in = f.get("recovery") if isinstance(f.get("recovery"), dict) else {}
    recovery = {
        "emails_masked": [_mask_email(x) for x in
                          _lst(recovery_in.get("emails_masked") or
                               recovery_in.get("emails"))][:20],
        "phones_masked": [_mask_phone(x) for x in
                          _lst(recovery_in.get("phones_masked") or
                               recovery_in.get("phones"))][:20],
    }
    contacts = []
    for x in _dicts(f.get("contacts_history"))[:200]:
        raw = str(x.get("masked") or x.get("value") or "")
        masked = (_mask_email(raw) if "@" in raw else
                  _mask_phone(raw) if re.search(r"\d{5,}", raw) else
                  _clean(raw, 60))
        contacts.append({"kind": _clean(x.get("kind"), 30), "masked": masked})

    posts = _dicts(f.get("posts"))
    hashtags = Counter()
    mentions = 0
    caption_flags = {"with_email": 0, "with_phone": 0, "with_links": 0}
    for p in posts:
        for tag in _lst(p.get("hashtags")):
            t = _clean(tag, 60).lstrip("#")
            if t:
                hashtags[t] += 1
        mentions += len(_lst(p.get("mentions")))
        caption = str(p.get("caption") or "")
        if _EMAIL_RE.search(caption):
            caption_flags["with_email"] += 1
        if any(len(re.sub(r"\D", "", m.group(0))) >= 9
               for m in _PHONE_RE.finditer(caption)):
            caption_flags["with_phone"] += 1
        if re.search(r"https?://|www\.", caption, re.I):
            caption_flags["with_links"] += 1
    posts_meta = {
        "count": len(posts),
        "with_location": sum(1 for p in posts if p.get("location")),
        "hashtags_top": [[t, c] for t, c in hashtags.most_common(50)],
        "mentions_count": mentions,
        "caption_flags": caption_flags,
    }

    comments = _dicts(f.get("comments"))
    c_links = c_email = c_phone = 0
    for c in comments:
        text = str(c.get("text") or "")
        if re.search(r"https?://|www\.", text, re.I):
            c_links += 1
        if _EMAIL_RE.search(text):
            c_email += 1
        if any(len(re.sub(r"\D", "", m.group(0))) >= 9
               for m in _PHONE_RE.finditer(text)):
            c_phone += 1
    comments_meta = {"count": len(comments), "with_links": c_links,
                     "with_contact_flags": c_email + c_phone,
                     "with_email": c_email, "with_phone": c_phone}

    def _hashes(names, cap=5000):
        seen, out = set(), []
        for n in _lst(names):
            h = _hash_name(n)
            if h and h not in seen:
                seen.add(h)
                out.append(h)
                if len(out) >= cap:
                    break
        return out

    failed = [{"ts": _ts(x.get("ts")),
               "country": _clean(x.get("country") or x.get("location"), 60),
               "device": _clean(x.get("device"), 80)}
              for x in _dicts(f.get("failed_logins") or
                              f.get("login_attempts"))][-200:]

    counts = {
        "logins": len(_lst(f.get("logins"))), "devices": len(_lst(f.get("devices"))),
        "sessions": len(_lst(f.get("sessions"))), "apps": len(_lst(f.get("apps"))),
        "advertisers": len(_lst(f.get("advertisers"))),
        "ad_interests": len(_lst(f.get("ad_interests"))),
        "followers": len(_lst(f.get("followers"))),
        "following": len(_lst(f.get("following"))),
        "pending": len(_lst(f.get("pending_requests"))),
        "blocked": len(_lst(f.get("blocked"))),
        "pages_groups_admin": len(_lst(f.get("pages_groups_admin"))),
        "checkins": len(_lst(f.get("checkins"))),
        "comments": len(comments), "posts": len(posts),
        "searches": len(_lst(f.get("searches"))),
        "stories": len(_lst(f.get("stories"))),
        "highlights": len(_lst(f.get("highlights"))),
        "tagged_posts": len(_lst(f.get("tagged_posts"))),
        "tagged_photos": len(_lst(f.get("tagged_photos"))),
        "contacts_history": len(_lst(f.get("contacts_history"))),
        "profile_changes": len(_lst(f.get("profile_changes"))),
        "conversations": int(ms.get("conversations") or 0),
        "messages": int(ms.get("messages") or 0),
        "recovery_emails": len(recovery["emails_masked"]),
        "recovery_phones": len(recovery["phones_masked"]),
        "failed_logins": len(failed),
        "shared_domains": len(_domain_pairs(f.get("shared_domains"), 100000)),
        "message_domains": len(_domain_pairs(ms.get("domains"), 100000)),
    }
    username = _clean(f.get("username"), 60).lstrip("@")
    return {
        "counts": counts,
        "logins": logins, "devices": devices, "sessions": sessions,
        "apps": apps, "advertisers": advertisers,
        "ad_interests": ad_interests, "pages_groups_admin": pages,
        "checkins": checkins,
        "shared_domains": _domain_pairs(f.get("shared_domains")),
        "message_domains": _domain_pairs(ms.get("domains")),
        "recovery": recovery, "contacts_history": contacts,
        "profile_changes": profile_changes,
        "posts_meta": posts_meta, "comments_meta": comments_meta,
        "searches_meta": {"count": len(_lst(f.get("searches")))},
        "message_meta": {"conversations": counts["conversations"],
                         "messages": counts["messages"],
                         "first_ts": _ts(ms.get("first_ts")),
                         "last_ts": _ts(ms.get("last_ts")),
                         "sent_by_me": int(ms.get("sent_by_me") or 0)},
        "followers_hashes": _hashes(f.get("followers")),
        "following_hashes": _hashes(f.get("following")),
        "failed_logins": failed,
        "archive_meta": {
            "platform": _clean(f.get("platform") or "meta", 30),
            "username": username,
            "created_ts": _ts(f.get("created_ts")),
            "files_seen": int(f.get("files_seen") or 0),
            "json_files_parsed": int(f.get("json_files_parsed") or 0),
            "uploaded_ts": uploaded,
        },
    }


# ── مساعدات سياق وبطاقات ─────────────────────────────────────────────
def _summary(ctx):
    s = (ctx or {}).get("summary")
    return s if isinstance(s, dict) and s else None


def _prev(ctx):
    s = (ctx or {}).get("prev")
    return s if isinstance(s, dict) and s else None


def _public(ctx):
    p = (ctx or {}).get("public")
    return p if isinstance(p, dict) and p else None


def _account(ctx):
    a = (ctx or {}).get("account")
    return a if isinstance(a, dict) else {}


def _now(ctx):
    n = (ctx or {}).get("now")
    return float(n) if isinstance(n, (int, float)) and n > 0 else time.time()


def _username(ctx):
    for src in (_account(ctx), (_summary(ctx) or {}).get("archive_meta") or {},
                _public(ctx) or {}):
        u = _clean(src.get("username"), 60).lstrip("@")
        if u:
            return u
    return ""


def _platform(ctx):
    for src in (_account(ctx), (_summary(ctx) or {}).get("archive_meta") or {},
                _public(ctx) or {}):
        p = _clean(src.get("platform"), 30).lower()
        if p:
            return {"instagram": "إنستغرام", "facebook": "فيسبوك"}.get(p, p)
    return ""


def _head(no, ctx):
    t = _TOOL[no]
    icon = "⚪" if t["wing"] == "white" else "🔴"
    lines = [f"{icon} {no}. {t['name']}"]
    user, plat = _username(ctx), _platform(ctx)
    if user:
        lines.append(f"👤 @{user}" + (f" — {plat}" if plat else ""))
    return lines


def _counts(summary):
    c = (summary or {}).get("counts")
    return c if isinstance(c, dict) else {}


def _cnt(summary, key):
    try:
        return int(_counts(summary).get(key) or 0)
    except (TypeError, ValueError):
        return 0


def _ans(ctx, no, key, default=None):
    """إجابة زر: تدعم الشكل المسطّح والمجمّع برقم الأداة."""
    answers = (ctx or {}).get("answers")
    if not isinstance(answers, dict):
        return default
    if key in answers:
        return answers[key]
    for group_key in (no, str(no)):
        group = answers.get(group_key)
        if isinstance(group, dict) and key in group:
            return group[key]
    return default


def _ans_any(ctx, pairs, default=None):
    for no, key in pairs:
        v = _ans(ctx, no, key)
        if v is not None:
            return v
    return default


def _answers_lines(ctx, no):
    """سطور تعرض إجابات المستخدم الحالية أو تدعوه للأزرار أسفل البطاقة."""
    questions = QUESTIONS.get(no) or []
    if not questions:
        return []
    answered = []
    for key, question, options in questions:
        value = _ans(ctx, no, key)
        if value is not None:
            label = next((lab for lab, val in options if val == value),
                         str(value))
            answered.append(f"• {question} ← {label}")
    if not answered:
        return ["", "👇 لم تُجب بعد — أجب بالأزرار أسفل البطاقة وستُبنى "
                "النتيجة على إجاباتك فورًا."]
    lines = ["", "📝 إجاباتك الحالية:"] + answered
    if len(answered) < len(questions):
        lines.append("👇 أكمل بقية الأسئلة بالأزرار أسفل البطاقة لنتيجة أدق.")
    return lines


def _no_archive_card(no, ctx, what, extra=None):
    """نتيجة وضع الرابط (v12.106): الأداة تعمل بالرابط وحده — قياس
    عام + إجابات أزرار + خطة معلنة. البيانات الخاصة العميقة لا تظهر
    من رابط، والأرشيف تعميق اختياري لا شرط أبدًا."""
    lines = _head(no, ctx)
    public = ctx.get("public") or {}
    state = public.get("state")
    if state == "found":
        lines.append("🌐 القياس العام: الحساب ظاهر علنًا من رابطه.")
    elif state == "not_found":
        lines.append("🌐 القياس العام: لم يظهر الحساب علنًا بهذا "
                     "الاسم (خاص أو غير موجود بهذه الصيغة).")
    else:
        lines.append("🌐 القياس العام: المنصة لم تُجب من عنوان "
                     "الخادم الآن (جدار دخول/حظر) — أكمل من "
                     "إجاباتك بالأزرار، ولا حكم مختلق.")
    lines.append(f"📋 نتيجة بالرابط: بيانات {what} الخاصة العميقة "
                 "لا تظهر من رابط — لا أختلقها. نتيجتك هنا مبنية "
                 "على القياس العام وإجاباتك، وخطتك:")
    lines.append("1) راجع هذا الجانب من إعدادات حسابك داخل التطبيق "
                 "(الأمان/الخصوصية) وصحّح ما تجده غريبًا.")
    lines.append("2) فعّل التحقق بخطوتين وإشعارات تسجيل الدخول، "
                 "واحذف أي جهاز/تطبيق لا تعرفه.")
    lines.append("3) أعد تشغيل الأداة بعد الإصلاح وقارن إجاباتك.")
    lines += _answers_lines(ctx, no)
    hint = _EXPORT_HINT.get(no)
    lines.append("🗂️ تعميق اختياري: إن أردت أرقامًا عميقة من "
                 "بياناتك الرسمية، زر «تعميق النتيجة بأرشيفي "
                 "(اختياري)» في القلعة"
                 + (f" — اختر قسم {hint} بصيغة JSON." if hint
                    else ".")
                 + " ليس شرطًا لعمل الأداة.")
    if extra:
        lines += extra
    return "\n".join(lines)


def _public_contacts(public):
    """بيانات اتصال مكشوفة في السطح العام — مقنّعة دائمًا، عدّادات فقط."""
    emails, phones = [], []
    if not public:
        return emails, phones
    for key in ("emails_masked", "emails", "email"):
        for v in _lst(public.get(key)) or (
                [public.get(key)] if isinstance(public.get(key), str) else []):
            emails.append(_mask_email(v))
    for key in ("phones_masked", "phones", "phone"):
        for v in _lst(public.get(key)) or (
                [public.get(key)] if isinstance(public.get(key), str) else []):
            phones.append(_mask_phone(v))
    for key in ("bio", "display_name", "external_url", "website", "about"):
        text = str(public.get(key) or "")
        emails += [_mask_email(m.group(0)) for m in _EMAIL_RE.finditer(text)]
        phones += [_mask_phone(m.group(0)) for m in _PHONE_RE.finditer(text)
                   if len(re.sub(r"\D", "", m.group(0))) >= 9]
    return sorted(set(emails)), sorted(set(phones))


def _is_private(public, account=None):
    for src in (public or {}, account or {}):
        for key in ("is_private", "private"):
            if isinstance(src.get(key), bool):
                return src[key]
    return None


def _suspicious_domain(domain):
    """(درجة اشتباه, أسباب) لنطاق واحد — قواعد معلنة لا صندوق أسود."""
    d = str(domain or "").lower().strip().strip(".")
    if not d:
        return 0, []
    if d in _OFFICIAL_DOMAINS or any(d.endswith("." + o)
                                     for o in _OFFICIAL_DOMAINS):
        return 0, ["رسمي"]
    score, reasons = 0, []
    if d in _SHORTENERS:
        score += 2
        reasons.append("رابط مختصر يخفي الوجهة")
    if d.startswith("xn--") or ".xn--" in d:
        score += 3
        reasons.append("نطاق مُرمّز (punycode) قد يقلّد اسمًا معروفًا")
    if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", d):
        score += 4
        reasons.append("عنوان IP بدل اسم نطاق")
    tld = d.rsplit(".", 1)[-1]
    if tld in _RISKY_TLDS:
        score += 2
        reasons.append(f"امتداد عالي الإساءة (.{tld})")
    hits = [w for w in _SUSPICIOUS_WORDS if w in d]
    if hits:
        score += min(4, len(hits))
        reasons.append("كلمات استدراج: " + "، ".join(hits[:3]))
    if any(w in d for w in _LOOKALIKES):
        score += 4
        reasons.append("يشبه اسم منصة معروفة مع تحريف")
    if d.count("-") >= 2:
        score += 1
        reasons.append("شرطات كثيرة في الاسم")
    if re.search(r"\d{4,}", d):
        score += 1
        reasons.append("أرقام طويلة في الاسم")
    return score, reasons


def _bar(n, top, width=10):
    if top <= 0:
        return "·" * width
    filled = max(1, round(width * n / top)) if n else 0
    return "█" * filled + "·" * (width - filled)


# ── درجة التعرض (36) ─────────────────────────────────────────────────
def exposure_score(summary, answers=None, public=None):
    """درجة تعرض /100 ببنود مفسرة. الأعلى = مكشوف أكثر.

    كل بند له حد أقصى معلن ومجموع الحدود 100. البند غير المقاس (لا أرشيف
    ولا رابط ولا إجابة) يُعلن «غير مقاس» ولا يضيف نقاطًا وهمية، وتُعرض
    تغطية القياس بجانب الدرجة دائمًا.
    """
    s = summary if isinstance(summary, dict) and summary else None
    pub = public if isinstance(public, dict) and public else None
    ctx = {"summary": s, "public": pub, "answers": answers or {}}
    items = []

    def add(key, name, points, maximum, reason, measured=True):
        items.append({"key": key, "name": name,
                      "points": int(max(0, min(points, maximum))),
                      "max": maximum, "reason": reason,
                      "measured": bool(measured)})

    private = _is_private(pub)
    if private is None:
        add("public_account", "حساب عام مفتوح", 0, 10,
            "غير مقاس: لا بيانات سطح عام بعد", measured=False)
    elif private:
        add("public_account", "حساب عام مفتوح", 0, 10, "الحساب خاص")
    else:
        add("public_account", "حساب عام مفتوح", 10, 10,
            "الحساب عام: المحتوى والمتابِعون مكشوفون لأي زائر")

    emails, phones = _public_contacts(pub)
    if pub is None:
        add("bio_contacts", "بيانات اتصال في البايو", 0, 10,
            "غير مقاس: لا بيانات سطح عام بعد", measured=False)
    else:
        pts = min(10, 6 * len(emails) + 6 * len(phones))
        add("bio_contacts", "بيانات اتصال في البايو", pts, 10,
            f"بريد مكشوف {len(emails)}، رقم مكشوف {len(phones)} (مقنّعة هنا)")

    two_fa = _ans_any(ctx, [(36, "t36_2fa"), (42, "t42_2fa"),
                            (35, "t35_2fa"), (2, "t2_2fa_app")])
    if two_fa is None:
        add("two_fa", "غياب التحقق بخطوتين", 0, 15,
            "غير مقاس: أجب عن سؤال التحقق بخطوتين بالأزرار", measured=False)
    elif two_fa == "yes":
        add("two_fa", "غياب التحقق بخطوتين", 0, 15, "مفعّل حسب إجابتك")
    elif two_fa == "no":
        add("two_fa", "غياب التحقق بخطوتين", 15, 15,
            "غير مفعّل: كلمة مرور واحدة تكفي لاختراقك")
    else:
        add("two_fa", "غياب التحقق بخطوتين", 8, 15, "لا تعرف حالته")

    reuse = _ans_any(ctx, [(36, "t36_password_reuse"), (2, "t2_reuse")])
    if reuse is None:
        add("reuse", "إعادة استخدام كلمة المرور", 0, 10,
            "غير مقاس: أجب بالأزرار", measured=False)
    else:
        add("reuse", "إعادة استخدام كلمة المرور",
            10 if reuse == "yes" else 4 if reuse == "unknown" else 0, 10,
            "مستخدمة في مكان آخر" if reuse == "yes" else
            "غير مؤكد" if reuse == "unknown" else "فريدة حسب إجابتك")

    if s is None:
        for key, name, maximum in (
                ("recovery", "ضعف وسائل الاسترداد", 10),
                ("sessions_devices", "جلسات وأجهزة كثيرة", 10),
                ("apps", "تطبيقات مرتبطة", 8),
                ("advertisers", "معلنون واهتمامات", 7),
                ("location", "بصمات موقع", 10),
                ("contact_flags", "بيانات اتصال في تعليقات/كابشنات", 5),
                ("suspicious_domains", "نطاقات مشبوهة في الرسائل", 5)):
            add(key, name, 0, maximum,
                "غير مقاس: لا ملخص أرشيف بعد", measured=False)
    else:
        rec = s.get("recovery") or {}
        n_emails = len(_lst(rec.get("emails_masked")))
        n_phones = len(_lst(rec.get("phones_masked")))
        domains = [_domain_of_masked(x) for x in _lst(rec.get("emails_masked"))]
        disposable = [d for d in domains if d in _DISPOSABLE_DOMAINS]
        pts = 0
        reasons = []
        if n_emails == 0 and n_phones == 0:
            pts += 10
            reasons.append("لا وسيلة استرداد في الأرشيف")
        elif n_emails + n_phones == 1:
            pts += 5
            reasons.append("وسيلة استرداد واحدة = نقطة فشل واحدة")
        if disposable:
            pts += 5
            reasons.append(f"بريد مؤقت مرتبط: {', '.join(disposable)}")
        add("recovery", "ضعف وسائل الاسترداد", pts, 10,
            "؛ ".join(reasons) or f"بريد {n_emails} ورقم {n_phones} مقنّعة")

        n_sess, n_dev = _cnt(s, "sessions"), _cnt(s, "devices")
        pts = min(10, max(0, n_sess - 2) + max(0, n_dev - 2))
        add("sessions_devices", "جلسات وأجهزة كثيرة", pts, 10,
            f"جلسات {n_sess}، أجهزة {n_dev} (أول جلستين/جهازين بلا نقاط)")

        n_apps = _cnt(s, "apps")
        add("apps", "تطبيقات مرتبطة", min(8, n_apps), 8,
            f"{n_apps} تطبيقًا مرتبطًا (نقطة لكل تطبيق حتى 8)")

        n_adv, n_int = _cnt(s, "advertisers"), _cnt(s, "ad_interests")
        pts = min(7, n_adv // 20 + n_int // 10)
        add("advertisers", "معلنون واهتمامات", pts, 7,
            f"معلنون {n_adv}، اهتمامات {n_int}")

        pm = s.get("posts_meta") or {}
        n_loc = int(pm.get("with_location") or 0)
        n_check = _cnt(s, "checkins")
        pts = min(10, n_loc + n_check)
        add("location", "بصمات موقع", pts, 10,
            f"منشورات بموقع {n_loc}، تسجيلات حضور {n_check}")

        cm = s.get("comments_meta") or {}
        flags = int(cm.get("with_contact_flags") or 0)
        cap = (pm.get("caption_flags") or {})
        cap_flags = int(cap.get("with_email") or 0) + int(cap.get("with_phone") or 0)
        add("contact_flags", "بيانات اتصال في تعليقات/كابشنات",
            min(5, flags + cap_flags), 5,
            f"أعلام اتصال في تعليقات {flags} وكابشنات {cap_flags} (بلا نصوص)")

        suspicious = [d for d, _c in _lst(s.get("message_domains"))
                      if _suspicious_domain(d)[0] >= 4]
        add("suspicious_domains", "نطاقات مشبوهة في الرسائل",
            min(5, len(suspicious)), 5,
            f"{len(suspicious)} نطاقًا عالي الاشتباه في روابط الرسائل")

    score = sum(i["points"] for i in items)
    measured_max = sum(i["max"] for i in items if i["measured"])
    coverage = round(measured_max / 100 * 100)
    if score >= 70:
        grade = "🔴 تعرّض عالٍ جدًا"
    elif score >= 45:
        grade = "🟠 تعرّض عالٍ"
    elif score >= 25:
        grade = "🟡 تعرّض متوسط"
    else:
        grade = "🟢 تعرّض منخفض"
    lines = [f"🎯 درجة التعرض: {score}/100 — {grade}",
             f"📏 تغطية القياس: {coverage}% من البنود مقاسة فعلًا؛ "
             f"غير المقاس لا يضيف نقاطًا ولا يُخفى.", ""]
    for i in sorted(items, key=lambda x: -x["points"]):
        mark = f"{i['points']}/{i['max']}" if i["measured"] else "غير مقاس"
        lines.append(f"• {i['name']}: {mark} — {i['reason']}")
    worst = [i for i in items if i["measured"] and i["points"] > 0]
    if worst:
        lines += ["", "🛠️ ابدأ بالأعلى نقاطًا أعلاه؛ كل بند له أداة في "
                      "القلعة تعالجه بالأزرار."]
    return {"score": int(score), "items": items, "coverage": coverage,
            "grade": grade, "card": "\n".join(lines)}


# ── تشفير تقرير (48) ─────────────────────────────────────────────────
def encrypt_report(text):
    """openssl enc AES-256-CBC + PBKDF2 بمفتاح مولّد يُعرض مرة واحدة.

    يرجع (bytes, passphrase) أو (None, سبب عربي) عند تعذر openssl.
    فك التشفير: openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000
    """
    openssl = shutil.which("openssl")
    if not openssl:
        return None, "أداة openssl غير متوفرة على الخادم حاليًا."
    passphrase = "-".join(secrets.token_hex(3) for _ in range(4))
    env = dict(os.environ)
    env["CASTLE2_PW"] = passphrase
    try:
        proc = subprocess.run(
            [openssl, "enc", "-aes-256-cbc", "-salt", "-pbkdf2",
             "-iter", "200000", "-pass", "env:CASTLE2_PW"],
            input=str(text or "").encode("utf-8"),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"تعذر تشغيل openssl ({type(exc).__name__})."
    if proc.returncode != 0 or not proc.stdout:
        return None, "فشل التشفير على الخادم؛ لم يُنتج أي ملف."
    return proc.stdout, passphrase


# ── أدوات الشبح الأبيض 1-13 ──────────────────────────────────────────
def _t01(ctx):
    lines = _head(1, ctx)
    lines.append("عبارات مولّدة الآن بعشوائية تشفيرية (secrets) — لا تُحفظ "
                 "عندنا، وكل ضغطة تولّد غيرها:")
    symbols = "!@#$%&*?"
    for label, words, n_words in (("🇾🇪 عربية", _WORDS_AR, 6),
                                  ("🇬🇧 إنجليزية", _WORDS_EN, 6),
                                  ("🔀 مختلطة", _WORDS_AR + _WORDS_EN, 6)):
        chosen = [secrets.choice(words) for _ in range(n_words)]
        digit = secrets.randbelow(100)
        symbol = secrets.choice(symbols)
        phrase = "-".join(chosen) + f"-{digit:02d}{symbol}"
        bits = (n_words * math.log2(len(words)) + math.log2(100)
                + math.log2(len(symbols)))
        lines.append(f"\n{label} ({len(words)} كلمة في القائمة):")
        lines.append(f"`{phrase}`")
        lines.append(f"💪 القوة ≈ {bits:.0f} بت — تخمينها عمليًا مستحيل "
                     f"بمعدلات الهجوم الحالية.")
    lines += ["", "📌 اختر واحدة لحسابك الأهم (البريد أولًا)، واحفظها في "
                  "مدير كلمات مرور (الأداة 2) لا في صورة ولا ملاحظة مكشوفة.",
              "لا تعيد استخدامها في أي حساب آخر، ولو قصّرتها قلّت البتات "
              "بنحو 7 لكل كلمة تحذفها."]
    return "\n".join(lines), None


def _t02(ctx):
    s = _summary(ctx)
    lines = _head(2, ctx)
    manager = _ans(ctx, 2, "t2_manager")
    reuse = _ans(ctx, 2, "t2_reuse")
    if manager == "yes":
        lines.append("✅ عندك مدير كلمات مرور — خطتك الآن تدقيق لا تأسيس:")
        steps = ["راجع قائمة «كلمات مكررة/ضعيفة» داخل المدير وغيّرها بدءًا بالبريد.",
                 "فعّل قفل المدير ببصمة/وجه + قفل تلقائي بعد دقيقة.",
                 "صدّر نسخة احتياطية مشفرة من المدير واحفظها خارج الهاتف.",
                 "خزّن رموز النسخ الاحتياطي للتحقق بخطوتين داخل المدير نفسه."]
    else:
        lines.append("خطة تأسيس في جلسة واحدة (~30 دقيقة):")
        steps = ["اختر مديرًا معروفًا مفتوح المصدر أو مدمجًا بنظام هاتفك "
                 "(مثل Bitwarden أو مدير آبل/جوجل المدمج) وثبّته من المتجر الرسمي فقط.",
                 "أنشئ عبارة رئيسية من الأداة 1 — هي الوحيدة التي تحفظها عن ظهر قلب.",
                 "ابدأ بالبريد الأساسي: غيّر كلمته لعبارة مولّدة وخزّنها في المدير.",
                 "ثم حسابات التواصل والمال، حسابًا واحدًا في كل جلسة حتى تنتهي القائمة.",
                 "فعّل التحقق بخطوتين بتطبيق مصادقة لكل حساب أثناء مروره."]
    lines += [f"{i}. {step}" for i, step in enumerate(steps, 1)]
    if reuse == "yes":
        lines.append("\n⚠️ إجابتك: تعيد استخدام كلمة مرور — تسريب موقع واحد "
                     "يفتح البقية. ابدأ بتغيير المكررة قبل أي شيء آخر.")
    if s:
        lines.append(f"\n📊 من أرشيفك: {_cnt(s, 'apps')} تطبيقًا مرتبطًا "
                     f"و{_cnt(s, 'advertisers')} معلنًا يعرفون حسابك — "
                     f"كل تطبيق مرتبط حسابٌ يستحق كلمة فريدة في المدير.")
    lines += _answers_lines(ctx, 2)
    return "\n".join(lines), None


def _recovery_lines(s):
    rec = (s or {}).get("recovery") or {}
    emails = _lst(rec.get("emails_masked"))
    phones = _lst(rec.get("phones_masked"))
    lines = [f"📧 بريد استرداد ({len(emails)}): " +
             ("، ".join(emails) if emails else "لا شيء في الأرشيف")]
    lines.append(f"📱 أرقام استرداد ({len(phones)}): " +
                 ("، ".join(phones) if phones else "لا شيء في الأرشيف"))
    return lines, emails, phones


def _t03(ctx):
    s = _summary(ctx)
    lines = _head(3, ctx)
    if s:
        rec_lines, emails, phones = _recovery_lines(s)
        lines += rec_lines
        domains = [_domain_of_masked(e) for e in emails]
        if len(emails) + len(phones) == 0:
            lines.append("🔴 لا وسيلة استرداد في الأرشيف: نسيان كلمة المرور "
                         "قد يعني فقدان الحساب نهائيًا. أضف بريدًا تملكه "
                         "من إعدادات الحساب داخل التطبيق.")
        elif len(emails) + len(phones) == 1:
            lines.append("🟠 وسيلة واحدة فقط = نقطة فشل واحدة. أضف وسيلة "
                         "ثانية مستقلة (بريد آخر أو رقم تملكه).")
        else:
            lines.append("🟢 أكثر من وسيلة استرداد — جيد، بشرط أن تملكها كلها الآن.")
        disposable = [d for d in domains if d in _DISPOSABLE_DOMAINS]
        if disposable:
            lines.append(f"🔴 نطاق بريد مؤقت مرتبط: {', '.join(disposable)} "
                         f"— استبدله فورًا (الأداة 4).")
        old = [d for d in domains if d in _OLD_DOMAINS]
        if old:
            lines.append(f"🟡 نطاق بريد قديم ({', '.join(old)}): تأكد أنك "
                         f"ما زلت تدخله وأن تحققه بخطوتين مفعّل.")
    else:
        lines.append("لا ملخص أرشيف بعد لقراءة وسائل الاسترداد المقنّعة؛ "
                     "النتيجة الآن من إجاباتك فقط.")
        lines.append(f"💡 قسم التصدير المناسب: {_EXPORT_HINT[3]}.")
    if _ans(ctx, 3, "t3_email_access") == "no":
        lines.append("🔴 إجابتك: لا تستطيع دخول بريد الاسترداد — هذا أخطر "
                     "بند: غيّر بريد الاسترداد من داخل التطبيق وأنت داخل "
                     "حسابك الآن قبل أن تُقفل خارجه.")
    if _ans(ctx, 3, "t3_email_2fa") == "no":
        lines.append("🟠 بريد الاسترداد بلا تحقق بخطوتين: من يخترق البريد "
                     "يسترد كل حساباتك. فعّله اليوم.")
    if _ans(ctx, 3, "t3_email_shared") == "yes":
        lines.append("🟠 بريد مشترك: أي شريك فيه يستطيع استرداد حسابك. "
                     "انقل الاسترداد لبريد شخصي.")
    lines += _answers_lines(ctx, 3)
    return "\n".join(lines), None


def _t04(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(4, ctx, "بريد مرتبط"), None
    lines = _head(4, ctx)
    rec = s.get("recovery") or {}
    found = []
    for masked in _lst(rec.get("emails_masked")):
        domain = _domain_of_masked(masked)
        if domain in _DISPOSABLE_DOMAINS:
            found.append((masked, "مؤقت/مهجور معروف"))
        elif domain in _OLD_DOMAINS:
            found.append((masked, "نطاق قديم — تحقق من ملكيتك الحالية"))
    history = [c for c in _dicts(s.get("contacts_history"))
               if "@" in str(c.get("masked") or "")]
    for c in history:
        domain = _domain_of_masked(c["masked"])
        if domain in _DISPOSABLE_DOMAINS:
            found.append((c["masked"], "مؤقت ظهر في تاريخ جهات الاتصال"))
    if found:
        lines.append("⚠️ بريد يستحق الاستبدال أو التحقق:")
        lines += [f"• {m} — {why}" for m, why in found]
        lines.append("\nاستبدله من إعدادات الحساب داخل التطبيق ببريد تملكه "
                     "ومحمي بتحقق بخطوتين، ثم احذف القديم من وسائل الاسترداد.")
    else:
        lines.append("✅ لا بريد مؤقت معروف في وسائل الاسترداد ولا في تاريخ "
                     "جهات الاتصال المقنّع.")
        lines.append(f"فُحصت نطاقات {_cnt(s, 'recovery_emails')} بريد استرداد "
                     f"و{len(history)} بريدًا تاريخيًا ضد قائمة مرجعية من "
                     f"{len(_DISPOSABLE_DOMAINS)} نطاقًا مؤقتًا معروفًا — "
                     f"القائمة ليست شاملة لكل النطاقات المؤقتة في العالم.")
    return "\n".join(lines), None


def _t05(ctx):
    s, pub = _summary(ctx), _public(ctx)
    lines = _head(5, ctx)
    plat = _platform(ctx) or "ميتا"
    lines.append(f"🗺️ خريطة الارتباط حول حسابك ({plat}):")
    if s:
        pages = _dicts(s.get("pages_groups_admin"))
        groups = [p for p in pages if "group" in str(p.get("kind")).lower()
                  or "مجموعة" in str(p.get("kind"))]
        page_list = [p for p in pages if p not in groups]
        lines.append(f"• صفحات تديرها: {len(page_list)}" +
                     (": " + "، ".join(p['name'] for p in page_list[:5])
                      if page_list else ""))
        lines.append(f"• مجموعات تديرها/تشرف عليها: {len(groups)}" +
                     (": " + "، ".join(p['name'] for p in groups[:5])
                      if groups else ""))
        lines.append(f"• تطبيقات مرتبطة بحسابك: {_cnt(s, 'apps')} "
                     f"(تفاصيلها في الأداة 6)")
        rec_lines, _e, _p = _recovery_lines(s)
        lines += ["• " + rec_lines[0], "• " + rec_lines[1]]
        lines.append(f"• معلنون رفعوا بياناتك: {_cnt(s, 'advertisers')}")
    else:
        lines.append("لا ملخص أرشيف بعد — الخريطة من إجاباتك والسطح العام فقط.")
    if pub and pub.get("external_url"):
        lines.append(f"• رابط خارجي في البايو: {_clean(pub['external_url'], 100)}")
    if _ans(ctx, 5, "t5_linked_fb_ig") == "yes":
        lines.append("⚠️ فيسبوك وإنستغرام مرتبطان: اختراق أحدهما يهدد الآخر، "
                     "لكن مركز الحسابات يسهّل تأمينهما معًا — فعّل التحقق "
                     "بخطوتين وراجع الجلسات من مكان واحد.")
    if _ans(ctx, 5, "t5_whatsapp_same") == "yes":
        lines.append("📌 واتساب على الرقم نفسه: فعّل التحقق بخطوتين داخل "
                     "واتساب (PIN) حتى لا يُسرق الرقم بخطوة واحدة.")
    lines.append("\nراجع الخريطة الرسمية من: الإعدادات ← مركز الحسابات ← "
                 "حساباتك، واحذف أي حساب لا تعرفه.")
    lines += _answers_lines(ctx, 5)
    return "\n".join(lines), None


_APP_RISK_WORDS = ("follower", "follow", "like", "quiz", "game", "free",
                   "gift", "prize", "vpn", "cleaner", "booster", "spy",
                   "tracker", "who viewed", "profile viewer", "متابع",
                   "لايك", "مسابقة", "هدية", "مجاني")


def _app_risk(app, now):
    name = str(app.get("name") or "").lower()
    score, reasons = 0, []
    hits = [w for w in _APP_RISK_WORDS if w in name]
    if hits:
        score += 3
        reasons.append("اسم يوحي بخدمة متابعين/جوائز: " + "، ".join(hits[:2]))
    added = _ts(app.get("added_ts"))
    if added:
        years = (now - added) / (365.25 * 86400)
        if years >= 3:
            score += 2
            reasons.append(f"مرتبط منذ {years:.0f} سنوات — غالبًا منسي")
        elif years >= 1:
            score += 1
            reasons.append("مرتبط منذ أكثر من سنة")
    else:
        reasons.append("لا تاريخ ربط في الأرشيف")
    return score, reasons


def _t06(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(6, ctx, "تطبيقات مرتبطة"), None
    lines = _head(6, ctx)
    apps = _dicts(s.get("apps"))
    if not apps:
        lines.append("✅ لا تطبيقات مرتبطة في الأرشيف — سطح هجوم أصغر. "
                     "إن ربطت تطبيقًا لاحقًا سيظهر هنا بعد أرشيف جديد.")
        return "\n".join(lines), None
    now = _now(ctx)
    ranked = sorted((( _app_risk(a, now), a) for a in apps),
                    key=lambda x: -x[0][0])
    lines.append(f"🔌 {len(apps)} تطبيقًا مرتبطًا بحسابك. الأرشيف يعطي "
                 f"الأسماء وتواريخ الربط لا نص الأذونات، فالترتيب هنا "
                 f"بمؤشرات الاسم والقدم:")
    for (score, reasons), app in ranked[:20]:
        mark = "🔴" if score >= 3 else "🟡" if score >= 1 else "🟢"
        when = _fmt_date(app.get("added_ts"))
        lines.append(f"{mark} {app.get('name')} — رُبط {when}"
                     + (f" ({'؛ '.join(reasons)})" if reasons else ""))
    if len(apps) > 20:
        lines.append(f"… و{len(apps) - 20} تطبيقًا آخر أقل خطورة بالمؤشرات.")
    lines.append("\n✂️ الإلغاء من: الإعدادات ← التطبيقات ومواقع الويب ← "
                 "احذف كل ما لا تستخدمه اليوم. كل تطبيق محذوف باب مغلق.")
    return "\n".join(lines), None


def _t07(ctx):
    s = _summary(ctx)
    lines = _head(7, ctx)
    if s:
        pm = s.get("posts_meta") or {}
        n_loc = int(pm.get("with_location") or 0)
        checkins = _dicts(s.get("checkins"))
        lines.append(f"📍 من أرشيفك: {n_loc} منشورًا بموقع من "
                     f"{int(pm.get('count') or 0)}، و{len(checkins)} "
                     f"تسجيل حضور.")
        places = Counter(c["place"] for c in checkins if c.get("place"))
        for place, count in places.most_common(5):
            lines.append(f"• {place}: {count} مرة")
        if n_loc or checkins:
            lines.append("⚠️ مواقعك المنشورة ترسم خريطة عاداتك (بيت/عمل/مقهى). "
                         "احذف الموقع من المنشورات القديمة، وانشر الموقع "
                         "بعد مغادرة المكان لا أثناء وجودك فيه.")
        else:
            lines.append("✅ لا بصمات موقع في منشوراتك ولا تسجيلات حضورك بالأرشيف.")
    else:
        lines.append("لا ملخص أرشيف بعد — الحكم من إجاباتك فقط.")
    if _ans(ctx, 7, "t7_location_services") == "yes":
        lines.append("🟠 إذن الموقع مفعّل للتطبيق: اجعله «أثناء الاستخدام» "
                     "أو أوقفه من إعدادات الهاتف ← الخصوصية ← الموقع.")
    if _ans(ctx, 7, "t7_live_location") == "yes":
        lines.append("🟠 شاركت موقعًا مباشرًا من قبل: راجع محادثاتك وأوقف "
                     "أي مشاركة ما زالت حية، واجعلها بمدة قصيرة مستقبلًا.")
    lines += _answers_lines(ctx, 7)
    return "\n".join(lines), None


def _t08(ctx):
    s = _summary(ctx)
    lines = _head(8, ctx)
    if s:
        n = _cnt(s, "contacts_history")
        lines.append(f"👥 تاريخ جهات اتصال في أرشيفك: {n} سجلًا مقنّعًا "
                     f"(تفاصيله في الأداة 9).")
        if n:
            lines.append("وجود سجلات يعني أن جهات اتصال رُفعت في وقت ما؛ "
                         "إيقاف المزامنة اليوم لا يحذف ما رُفع سابقًا — "
                         "احذف جهات الاتصال المرفوعة من إعدادات الحساب "
                         "(مركز الحسابات ← معلوماتك وأذوناتك).")
    else:
        lines.append("لا ملخص أرشيف بعد — الحكم من إجاباتك فقط.")
    if _ans(ctx, 8, "t8_contacts_sync") == "yes":
        lines.append("🟠 المزامنة مفعّلة: أوقفها من إعدادات التطبيق ← "
                     "جهات الاتصال، فأرقام أصدقائك ليست بياناتك لتشاركها.")
    if _ans(ctx, 8, "t8_contacts_permission") == "yes":
        lines.append("📌 إذن جهات الاتصال ممنوح في الهاتف: اسحبه من "
                     "إعدادات الهاتف ← التطبيقات ← الأذونات إن لم تحتجه.")
    lines += _answers_lines(ctx, 8)
    return "\n".join(lines), None


def _t09(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(9, ctx, "جهات اتصال مرفوعة"), None
    lines = _head(9, ctx)
    contacts = _dicts(s.get("contacts_history"))
    if not contacts:
        lines.append("✅ لا سجلات جهات اتصال مرفوعة في الأرشيف. إن كانت "
                     "المزامنة مفعّلة في هاتفك فقد تُرفع لاحقًا — الأداة 8 "
                     "تفحص إعدادها بأزرار.")
        return "\n".join(lines), None
    kinds = Counter(c.get("kind") or "غير مصنف" for c in contacts)
    lines.append(f"👥 {len(contacts)} سجل جهة اتصال في تاريخ الأرشيف "
                 f"(مقنّعة دائمًا، لا أسماء ولا أرقام كاملة عندنا):")
    for kind, count in kinds.most_common():
        lines.append(f"• {kind}: {count}")
    lines.append("أمثلة مقنّعة: " +
                 "، ".join(c["masked"] for c in contacts[:8] if c.get("masked")))
    lines.append("\n🧹 الحذف من: مركز الحسابات ← معلوماتك وأذوناتك ← "
                 "جهات الاتصال المرفوعة ← حذف الكل، ثم أوقف المزامنة (أداة 8).")
    return "\n".join(lines), None


def _settings_verdict(ctx, no, rules):
    """rules: [(key, bad_value, warning_ar)] -> سطور تحذير حسب الإجابات."""
    lines = []
    for key, bad, warning in rules:
        if _ans(ctx, no, key) == bad:
            lines.append(warning)
    return lines


def _t10(ctx):
    s, pub = _summary(ctx), _public(ctx)
    lines = _head(10, ctx)
    lines += _settings_verdict(ctx, 10, [
        ("t10_find_by_phone", "everyone",
         "🔴 أي شخص يجدك برقم هاتفك: غيّرها إلى «لا أحد» أو «جهات اتصالي» "
         "من الإعدادات ← الخصوصية ← كيفية العثور عليك."),
        ("t10_find_by_email", "everyone",
         "🔴 أي شخص يجدك ببريدك: قيّدها كما في الرقم."),
        ("t10_search_engine", "yes",
         "🟠 حسابك يظهر في محركات البحث: أوقف «السماح لمحركات البحث "
         "بربط حسابك» من إعدادات الخصوصية إن أردت الظل.")])
    emails, phones = _public_contacts(pub)
    if emails or phones:
        lines.append(f"⚠️ سطحك العام نفسه يعرض بريدًا {emails} ورقمًا "
                     f"{phones} (مقنّعة هنا) — البحث عنه لا يحتاج إعدادات.")
    if s:
        rec_lines, _e, _p = _recovery_lines(s)
        lines.append("وسائل الاسترداد المرتبطة (مقنّعة):")
        lines += rec_lines
    if not _ans(ctx, 10, "t10_find_by_phone"):
        lines.append("إعدادات «من يجدك» لا تظهر في الأرشيف ولا الرابط "
                     "العام، فتُقاس بأزرارك فقط — بصدق لا تخمين.")
    lines += _answers_lines(ctx, 10)
    return "\n".join(lines), None


def _t11(ctx):
    lines = _head(11, ctx)
    lines += _settings_verdict(ctx, 11, [
        ("t11_who_message", "everyone",
         "🟠 الجميع يراسلك مباشرة: اجعلها «المتابَعون فقط» وستذهب البقية "
         "لطلبات الرسائل حيث تراجعها بهدوء."),
        ("t11_who_comment", "everyone",
         "🟡 الجميع يعلق: مع قائمة الحظر (أداة 14) يخف الإزعاج، أو قيّد "
         "التعليق للمتابِعين."),
        ("t11_who_mention", "everyone",
         "🟡 الجميع يشير إليك: الإشارات باب انتحال وإزعاج؛ قيّدها "
         "للمتابَعين من إعدادات الخصوصية ← الإشارات.")])
    pub = _public(ctx)
    private = _is_private(pub)
    if private is False:
        lines.append("📌 حسابك عام: «الجميع» هنا تعني الإنترنت كله فعلًا.")
    elif private is True:
        lines.append("✅ حسابك خاص: دائرة الوصول أضيق أصلًا، والإعدادات "
                     "أعلاه تضبط من داخل الدائرة.")
    lines.append("المسار: الإعدادات ← الخصوصية ← الرسائل/التعليقات/الإشارات.")
    lines += _answers_lines(ctx, 11)
    return "\n".join(lines), None


def _t12(ctx):
    s = _summary(ctx)
    lines = _head(12, ctx)
    if s:
        lines.append(f"⭕ في أرشيفك: {_cnt(s, 'stories')} قصة و"
                     f"{_cnt(s, 'highlights')} هايلايت محفوظ.")
        if _cnt(s, "highlights"):
            lines.append("📌 الهايلايت قصص دائمة: راجعها بعين اليوم — ما كان "
                         "عابرًا صار واجهة دائمة قد تحمل موقعًا أو وجوهًا.")
    lines += _settings_verdict(ctx, 12, [
        ("t12_story_audience", "everyone",
         "🟠 قصصك للجميع: اجعلها للمتابِعين أو الأصدقاء المقربين، فالقصص "
         "تكشف يومك لحظة بلحظة."),
        ("t12_story_reply", "everyone",
         "🟡 الجميع يرد على قصصك: قيّد الردود للمتابَعين."),
        ("t12_story_share", "yes",
         "🟡 قصصك قابلة للمشاركة لقصص الآخرين: أوقفها من إعدادات القصة "
         "إن أردت بقاءها في دائرتك.")])
    lines.append("المسار: الإعدادات ← الخصوصية ← القصة.")
    lines += _answers_lines(ctx, 12)
    return "\n".join(lines), None


def _t13(ctx):
    s = _summary(ctx)
    lines = _head(13, ctx)
    if s:
        lines.append(f"🏷️ وُسمت في {_cnt(s, 'tagged_posts')} منشورًا و"
                     f"{_cnt(s, 'tagged_photos')} صورة حسب الأرشيف.")
        if _cnt(s, 'tagged_posts') + _cnt(s, 'tagged_photos'):
            lines.append("راجع الموسوم بعين اليوم: صور قديمة بمواقع أو "
                         "أشخاص لم تعد تريدهم على واجهتك تُزال وسمها من "
                         "المنشور نفسه.")
    lines += _settings_verdict(ctx, 13, [
        ("t13_tag_who", "everyone",
         "🟠 الجميع يوسمك: قيّد الوسم للمتابَعين من الإعدادات ← الخصوصية "
         "← المنشورات والإشارات."),
        ("t13_tag_review", "no",
         "🔴 مراجعة الوسوم مطفأة: أي وسم يظهر على حسابك فورًا. فعّل "
         "«مراجعة الوسوم يدويًا» اليوم."),
        ("t13_mention_review", "no",
         "🟡 لا تراجع الإشارات: فعّل مراجعتها حتى لا تُستدرج لمنشورات "
         "احتيال باسمك.")])
    lines += _answers_lines(ctx, 13)
    return "\n".join(lines), None


# ── أدوات الشبح الأبيض 14-25 ─────────────────────────────────────────
def _t14(ctx):
    lines = _head(14, ctx)
    lines.append(f"🚫 {len(_BLOCKLIST_READY)} عبارة احتيال/إزعاج جاهزة "
                 f"(عربي وإنجليزي) للصقها في «الكلمات المخفية» — التعليقات "
                 f"والرسائل المحتوية عليها تُخفى تلقائيًا.")
    lines.append("أمثلة: " + "، ".join(_BLOCKLIST_READY[:8]) + " …")
    lines.append("\nالمسار: الإعدادات ← الخصوصية ← الكلمات المخفية ← "
                 "إدارة الكلمات والعبارات المخصصة ← الصق القائمة من الملف "
                 "المرفق (كل عبارة في سطر، أو مفصولة بفواصل حسب التطبيق).")
    lines.append("⚠️ لا تضع كلمات عادية من مجالك (مثل «رابط» وحدها) حتى لا "
                 "تُخفى تعليقات طلابك الحقيقية — القائمة مضبوطة على عبارات "
                 "احتيال كاملة لهذا السبب.")
    doc = ("castle2-blocklist-ready.txt",
           ("\n".join(_BLOCKLIST_READY) + "\n").encode("utf-8"),
           "قائمة كلمات حظر جاهزة — الصقها في الكلمات المخفية")
    return "\n".join(lines), doc


_FIELD_WORDS = {
    "security": ["اختراق حسابك مضمون", "استرجاع حساب مخترق بمقابل",
                 "أداة اختراق مجانية", "ثغرة إنستغرام جديدة", "بيع حسابات مخترقة",
                 "فك حظر حسابك بمقابل", "توثيق حساب بمقابل", "شارة زرقاء للبيع"],
    "commerce": ["سعر الجملة واتساب", "توصيل مجاني اليوم فقط",
                 "ادفع عربون الآن", "منتج أصلي بسعر خيالي", "خصم 90%",
                 "اطلب عبر الرابط فقط", "تحويل بنكي مباشر خصم"],
    "tech": ["شحن شدات مجانا", "جواهر فري فاير مجانا", "هاك لعبة مجاني",
             "حسابات نتفليكس مجانية", "اشتراك بريميوم مجاني", "مولد بطاقات"],
    "sport": ["بث مباشر مجاني رابط", "توقعات مباريات مضمونة",
              "رهان مضمون الربح", "تذاكر مباراة بسعر خاص"],
    "general": ["عرض خاص لك وحدك", "هديتك بانتظارك", "تم اختيارك فائزًا"],
}


def _t15(ctx):
    s = _summary(ctx)
    lines = _head(15, ctx)
    field = _ans(ctx, 15, "t15_field") or "general"
    words = list(_BLOCKLIST_READY[:20]) + list(_FIELD_WORDS.get(field, []))
    username = _username(ctx)
    if username:
        words += [f"{username} official", f"{username} support",
                  f"{username} الرسمي", f"دعم {username}",
                  f"{username} giveaway", f"{username} هدايا"]
    if s:
        interests = _lst(s.get("ad_interests"))[:8]
        for interest in interests:
            words.append(f"ربح من {interest}")
            words.append(f"{interest} مجانا")
        if interests:
            lines.append("🎯 بُنيت أيضًا على اهتماماتك الإعلانية في الأرشيف "
                         f"({', '.join(interests[:4])}…) لأن المحتال يستهدفك "
                         f"بما تحبه.")
    lines.append(f"🚫 قائمتك المخصصة: {len(words)} عبارة لمجالك"
                 + (f" واسم حسابك @{username} ضد الانتحال" if username else "")
                 + ". الملف المرفق جاهز للصق في الكلمات المخفية.")
    lines.append("راجعها بعد شهر: احذف ما أخفى تعليقًا حقيقيًا، وأضف "
                 "عبارات المحتالين الجدد الذين يصلونك.")
    lines += _answers_lines(ctx, 15)
    doc = ("castle2-blocklist-custom.txt",
           ("\n".join(dict.fromkeys(words)) + "\n").encode("utf-8"),
           "قائمة حظر مخصصة لمجالك وحسابك")
    return "\n".join(lines), doc


def _t16(ctx):
    s = _summary(ctx)
    lines = _head(16, ctx)
    if s:
        mm = s.get("message_meta") or {}
        lines.append(f"✉️ رسائلك في الأرشيف: {int(mm.get('conversations') or 0)} "
                     f"محادثة، {int(mm.get('messages') or 0)} رسالة "
                     f"(أعداد فقط — لا نصوص عندنا أبدًا).")
        domains = _lst(s.get("message_domains"))
        risky = [(d, c) for d, c in domains if _suspicious_domain(d)[0] >= 4]
        if risky:
            lines.append(f"⚠️ {len(risky)} نطاقًا عالي الاشتباه في روابط "
                         f"رسائلك — تفاصيله في الأداتين 40 و41.")
        else:
            lines.append("✅ لا نطاقات عالية الاشتباه في روابط رسائلك بالمؤشرات.")
    lines += _settings_verdict(ctx, 16, [
        ("t16_group_add", "everyone",
         "🟠 الجميع يضيفك لمجموعات: اجعلها «الأصدقاء» أو «لا أحد» من "
         "إعدادات الخصوصية ← المجموعات، فمجموعات الاحتيال تبدأ بإضافة."),
        ("t16_message_requests", "yes",
         "🟡 طلبات مزعجة كثيرة: فعّل تصفية طلبات الرسائل الأشد، وقائمة "
         "الحظر (14) تخفي عبارات الاحتيال قبل وصولها."),
        ("t16_read_receipts", "yes",
         "📌 إيصالات القراءة مفعّلة: إطفاؤها يمنحك وقتًا للرد دون ضغط "
         "«رآها ولم يرد» — قرار راحة لا أمن.")])
    lines += _answers_lines(ctx, 16)
    return "\n".join(lines), None


def _t17(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(17, ctx, "عضويات مجموعات"), None
    lines = _head(17, ctx)
    pages = _dicts(s.get("pages_groups_admin"))
    groups = [p for p in pages if "group" in str(p.get("kind")).lower()
              or "مجموعة" in str(p.get("kind"))]
    if not groups:
        lines.append("لا مجموعات تديرها/تشرف عليها في ملخص الأرشيف. بصدق: "
                     "الملخص يحمل مجموعات الإدارة لا كل عضوياتك العادية، "
                     "فراجع قائمة مجموعاتك من داخل التطبيق بعين «هل ما "
                     "زلت أنتمي هنا؟» وغادر ما مات أو صار غريبًا عنك.")
        return "\n".join(lines), None
    lines.append(f"👥 {len(groups)} مجموعة في ملخصك (إدارة/إشراف):")
    for g in groups[:25]:
        lines.append(f"• {g.get('name')}" +
                     (f" — {g.get('role')}" if g.get("role") else ""))
    lines.append("\nبصدق: الأرشيف لا يعطي تاريخ انضمامك هنا فلا حكم «قديمة» "
                 "مختلق. راجع كل مجموعة: إن لم تدخلها منذ شهور أو تغيّر "
                 "موضوعها، غادرها — عضويتك الظاهرة جزء من بصمتك.")
    return "\n".join(lines), None


def _t18(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(18, ctx, "اهتمامات وصفحات"), None
    lines = _head(18, ctx)
    interests = _lst(s.get("ad_interests"))
    pages = [p for p in _dicts(s.get("pages_groups_admin"))
             if "group" not in str(p.get("kind")).lower()]
    lines.append("بصدق: ملخص الأرشيف لا يحمل قائمة «صفحات أعجبتني» كاملة، "
                 "فيُقاس كشف اهتماماتك من مرآتين حقيقيتين فيه:")
    lines.append(f"\n🎯 اهتمامات إعلانية استنتجتها ميتا عنك "
                 f"({len(interests)}):")
    lines += [f"• {x}" for x in interests[:20]] or ["• لا شيء في الأرشيف"]
    if len(interests) > 20:
        lines.append(f"… و{len(interests) - 20} اهتمامًا آخر.")
    lines.append(f"\n📄 صفحات مرتبطة بك إدارةً ({len(pages)}): " +
                 ("، ".join(p['name'] for p in pages[:8]) or "لا شيء"))
    lines.append(f"\n📣 {_cnt(s, 'advertisers')} معلنًا رفعوا بياناتك — كل "
                 f"واحد يعرف عنك شيئًا (الأداة 50 لخطة الحذف).")
    lines.append("من يقرأ اهتماماتك يرسم شخصيتك وعادات شرائك ومواضيعك "
                 "الحساسة. امسح الاهتمامات من تفضيلات الإعلانات، وأوقف "
                 "نشاط خارج ميتا (الأداة 24).")
    return "\n".join(lines), None


def _t19(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(19, ctx, "بيانات وصفية"), None
    lines = _head(19, ctx)
    lines.append("🔁 إعادة صياغة داخل قاعدة المدخلين: لا ملفات متفرقة "
                 "تُفحص؛ البيانات الوصفية تُقرأ من أرشيفك نفسه — مواقع "
                 "منشوراتك وحضورك وأجهزتك ودول دخولك.")
    pm = s.get("posts_meta") or {}
    checkins = _dicts(s.get("checkins"))
    devices = _dicts(s.get("devices"))
    countries = Counter(x["country"] for x in _dicts(s.get("logins"))
                        if x.get("country"))
    lines.append(f"\n📍 منشورات بموقع: {int(pm.get('with_location') or 0)} "
                 f"من {int(pm.get('count') or 0)}")
    lines.append(f"📌 تسجيلات حضور: {len(checkins)}" +
                 (": " + "، ".join(c['place'] for c in checkins[:5]
                                   if c.get('place')) if checkins else ""))
    lines.append(f"📱 أجهزة معروفة: {len(devices)}" +
                 (": " + "، ".join(d['name'] for d in devices[:5]
                                   if d.get('name')) if devices else ""))
    lines.append(f"🌍 دول دخول: {len(countries)}" +
                 (": " + "، ".join(f"{c} ({n})" for c, n in
                                   countries.most_common(5)) if countries else ""))
    lines.append(f"🏷️ هاشتاغات عليا: " +
                 ("، ".join(f"#{t}" for t, _c in _lst(pm.get('hashtags_top'))[:6])
                  or "لا شيء") +
                 f" — وإشارات لأشخاص: {int(pm.get('mentions_count') or 0)}")
    lines += ["", "🧼 «النسخة النظيفة» عمليًا داخل حسابك:",
              "1. احذف الموقع من المنشورات القديمة (تعديل ← إزالة الموقع).",
              "2. أوقف حفظ الموقع الدقيق في الكاميرا قبل التصوير للنشر.",
              "3. راجع تسجيلات الحضور واحذف ما يدل على بيتك/عملك.",
              "4. أسماء أجهزتك ظاهرة في جلساتك — سمِّها أسماء لا تكشفك."]
    return "\n".join(lines), None


def _t20(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(20, ctx, "نصوص في الأرشيف"), None
    lines = _head(20, ctx)
    lines.append("🔁 إعادة صياغة داخل قاعدة المدخلين: تُفحص نصوصك الموجودة "
                 "أصلًا في أرشيفك (تعليقات وكابشنات) بأعلام عدّ فقط — لا "
                 "نص خام يُعرض ولا شيء جديد يُطلب منك — لتتعلم ما يتسرب "
                 "منك عادةً قبل مشاركة أي نص قادم.")
    cm = s.get("comments_meta") or {}
    pm = s.get("posts_meta") or {}
    cap = pm.get("caption_flags") or {}
    lines.append(f"\n💬 تعليقاتك ({int(cm.get('count') or 0)}): روابط في "
                 f"{int(cm.get('with_links') or 0)}، أعلام بريد "
                 f"{int(cm.get('with_email') or 0)}، أعلام رقم "
                 f"{int(cm.get('with_phone') or 0)}.")
    lines.append(f"📝 كابشنات منشوراتك ({int(pm.get('count') or 0)}): روابط "
                 f"في {int(cap.get('with_links') or 0)}، أعلام بريد "
                 f"{int(cap.get('with_email') or 0)}، أعلام رقم "
                 f"{int(cap.get('with_phone') or 0)}.")
    total_flags = (int(cm.get("with_contact_flags") or 0)
                   + int(cap.get("with_email") or 0)
                   + int(cap.get("with_phone") or 0))
    if total_flags:
        lines.append(f"⚠️ {total_flags} موضعًا نشرت فيه بيانات اتصال أو ما "
                     f"يشبهها. قبل مشاركة أي نص: ابحث فيه عن @ وأرقام "
                     f"طويلة وروابط مختصرة، واحذفها أو قنّعها.")
    else:
        lines.append("✅ لا أعلام بيانات اتصال في تعليقاتك وكابشناتك — عادة "
                     "نظيفة، حافظ عليها.")
    risky = [d for d, _c in _lst(s.get("shared_domains"))
             if _suspicious_domain(d)[0] >= 4]
    if risky:
        lines.append(f"⚠️ شاركت روابط من {len(risky)} نطاقًا عالي الاشتباه "
                     f"({', '.join(risky[:4])}) — راجع ما شاركته قبل إعادة نشره.")
    return "\n".join(lines), None


def _exposed_findings(ctx):
    """بنود مكشوفة من العام + الأرشيف (لأدوات 21/22/37)."""
    s, pub = _summary(ctx), _public(ctx)
    findings = []
    emails, phones = _public_contacts(pub)
    if emails:
        findings.append(("البايو العام", f"بريد مكشوف {emails}"))
    if phones:
        findings.append(("البايو العام", f"رقم مكشوف {phones}"))
    if pub and pub.get("external_url"):
        findings.append(("البايو العام",
                         f"رابط خارجي: {_clean(pub['external_url'], 90)}"))
    if _is_private(pub) is False:
        findings.append(("الحساب", "عام مفتوح لأي زائر"))
    if s:
        pm = s.get("posts_meta") or {}
        if int(pm.get("with_location") or 0):
            findings.append(("المنشورات",
                             f"{int(pm['with_location'])} منشورًا بموقع"))
        if _cnt(s, "checkins"):
            places = [c["place"] for c in _dicts(s.get("checkins"))[:3]
                      if c.get("place")]
            findings.append(("تسجيلات الحضور",
                             f"{_cnt(s, 'checkins')} تسجيلًا"
                             + (": " + "، ".join(places) if places else "")))
        cm = s.get("comments_meta") or {}
        if int(cm.get("with_contact_flags") or 0):
            findings.append(("التعليقات",
                             f"{int(cm['with_contact_flags'])} علم بيانات اتصال"))
        if _cnt(s, "pages_groups_admin"):
            findings.append(("صفحات/مجموعات",
                             f"تدير {_cnt(s, 'pages_groups_admin')} — دورك ظاهر"))
        if _cnt(s, "advertisers"):
            findings.append(("المعلنون",
                             f"{_cnt(s, 'advertisers')} معلنًا رفعوا بياناتك"))
    return findings


def _t21(ctx):
    lines = _head(21, ctx)
    lines.append("🔁 إعادة صياغة داخل قاعدة المدخلين: بدل فحص صورة، تُجمع "
                 "بياناتك الشخصية المكشوفة من سطحك العام وأرشيفك معًا.")
    findings = _exposed_findings(ctx)
    if not findings:
        if _summary(ctx) or _public(ctx):
            lines.append("✅ لا بيانات شخصية مكشوفة بالمؤشرات المقاسة: لا "
                         "بريد/رقم في البايو، لا مواقع منشورات، لا أعلام "
                         "اتصال في تعليقاتك.")
        else:
            lines.append("لا رابط عام ولا ملخص أرشيف بعد — لا شيء يُقاس. "
                         "المدخلان في القلعة يفعّلان هذه الأداة.")
            lines.append(f"💡 قسم التصدير المناسب: {_EXPORT_HINT[21]}.")
        return "\n".join(lines), None
    lines.append(f"\n🔎 {len(findings)} موضع كشف:")
    lines += [f"• {where}: {what}" for where, what in findings]
    lines.append("\nكل بند له علاج في أداته: البايو (37)، المواقع (19)، "
                 "التعليقات (20)، المعلنون (50). والأداة 22 ترتّب خطة الإخفاء.")
    return "\n".join(lines), None


def _t22(ctx):
    lines = _head(22, ctx)
    lines.append("🔁 إعادة صياغة داخل قاعدة المدخلين: بدل تمويه صورة، خطة "
                 "إخفاء/تمويه دقيقة — أين بالضبط في حسابك، وبأي صيغة مقنّعة.")
    findings = _exposed_findings(ctx)
    s, pub = _summary(ctx), _public(ctx)
    emails, phones = _public_contacts(pub)
    steps = []
    if emails or phones:
        steps.append("البايو: احذف البريد/الرقم المكشوف واستبدله بزر تواصل "
                     "داخل التطبيق أو بريد مخصص للعمل لا بريد الاسترداد.")
    if s:
        pm = s.get("posts_meta") or {}
        if int(pm.get("with_location") or 0):
            steps.append(f"المنشورات ({int(pm['with_location'])} بموقع): "
                         f"تعديل كل منشور ← إزالة الموقع، بدءًا بالأقرب لبيتك.")
        if _cnt(s, "checkins"):
            steps.append(f"تسجيلات الحضور ({_cnt(s, 'checkins')}): احذفها "
                         f"من سجل النشاط، فهي خريطة عاداتك.")
        cm = s.get("comments_meta") or {}
        if int(cm.get("with_contact_flags") or 0):
            steps.append("التعليقات ذات أعلام الاتصال: احذف التعليق أو "
                         "عدّله؛ الرقم المنشور يبقى في لقطات الآخرين.")
        rec = s.get("recovery") or {}
        if _lst(rec.get("emails_masked")):
            steps.append("عند مشاركة أي إثبات: قنّع بريدك هكذا "
                         f"{_lst(rec['emails_masked'])[0]} ورقمك بأول 3 "
                         f"أرقام وآخر رقمين فقط — لا كاملًا أبدًا.")
    if _is_private(pub) is False:
        steps.append("الحساب عام: إن لم يكن النشر العام مقصودًا، اجعله "
                     "خاصًا — أكبر تمويه بخطوة واحدة.")
    if not steps:
        lines.append("✅ لا مواضع كشف مقاسة تحتاج تمويهًا الآن"
                     + ("." if (s or pub) else " — ولا بيانات بعد للحكم."))
        if not (s or pub):
            lines.append(f"💡 قسم التصدير المناسب: {_EXPORT_HINT[22]}.")
        return "\n".join(lines), None
    lines.append("\n🎭 خطة الإخفاء بالترتيب:")
    lines += [f"{i}. {step}" for i, step in enumerate(steps, 1)]
    lines.append("\nقاعدة التمويه الذهبية: ما نُشر كاملًا مرة يبقى عند غيرك؛ "
                 "التمويه يمنع القادم لا يمحو الماضي.")
    return "\n".join(lines), None


def _t23(ctx):
    lines = _head(23, ctx)
    words = ["falcon", "harbor", "cedar", "orbit", "velvet", "compass",
             "lantern", "meadow", "quartz", "willow", "amber", "cipher"]
    handles = []
    for _ in range(3):
        handles.append(f"{secrets.choice(words)}.{secrets.choice(words)}"
                       f"{secrets.randbelow(900) + 100}")
    lines.append("🎭 هوية اشتراكات منفصلة عن هويتك الحقيقية — للخدمات التي "
                 "لا تحتاج اسمك الفعلي (وحيث تسمح شروطها بذلك):")
    lines.append("\nأسماء مستخدم مقترحة (مولّدة الآن، لا تحمل اسمك):")
    lines += [f"• @{h}" for h in handles]
    lines.append(f"• بريد مخصص للاشتراكات وحده، أو عنوان فرعي بعلامة + "
                 f"مثل name+shop@… إن دعمه بريدك — تسريب واحد لا يلوث "
                 f"بريدك الأساسي وتستطيع تتبع مصدره.")
    lines.append("• صورة رمزية مولّدة/رمزية لا صورتك الشخصية.")
    lines.append("• عبارة مرور فريدة من الأداة 1، محفوظة في المدير (أداة 2).")
    lines.append("• لا تربطها برقم هاتفك الأساسي إن أمكن، ولا بنفس اسم "
                 "المستخدم في حساباتك المعروفة (الأداة 39 تشرح الربط).")
    username = _username(ctx)
    if username:
        lines.append(f"\n⚠️ حسابك الحالي @{username} معروف لمتابعيك؛ الهوية "
                     f"البديلة تنفع فقط إن لم تشارك معه اسمًا ولا صورة ولا رقمًا.")
    return "\n".join(lines), None


def _t24(ctx):
    s = _summary(ctx)
    lines = _head(24, ctx)
    if s:
        lines.append(f"📣 من أرشيفك: {_cnt(s, 'advertisers')} معلنًا رفعوا "
                     f"بياناتك، و{_cnt(s, 'ad_interests')} اهتمامًا إعلانيًا "
                     f"مستنتجًا عنك.")
        top = _lst(s.get("advertisers"))[:6]
        if top:
            lines.append("أمثلة معلنين: " + "، ".join(top))
    lines += _settings_verdict(ctx, 24, [
        ("t24_off_meta", "yes",
         "🔴 نشاطك خارج ميتا يُربط بحسابك: امسحه وأوقف الربط من "
         "facebook.com/off_facebook_activity أو مركز الحسابات."),
        ("t24_ad_personalization", "yes",
         "🟡 إعلانات مخصصة من معلنين: أوقف «الإعلانات بناءً على بيانات "
         "المعلنين» من تفضيلات الإعلانات."),
        ("t24_location_ads", "yes",
         "🟠 إعلانات موقع دقيق: أوقفها من إعدادات الموقع في التطبيق والهاتف.")])
    lines.append("\nالمسار: مركز الحسابات ← تفضيلات الإعلانات + معلوماتك "
                 "وأذوناتك ← نشاطك خارج ميتا.")
    lines.append("الأداة 50 خطة حذف أوسع عند المعلنين والوسطاء أنفسهم.")
    lines += _answers_lines(ctx, 24)
    return "\n".join(lines), None


def _privacy_card_text(ctx):
    s, pub = _summary(ctx), _public(ctx)
    exp = exposure_score(s, (ctx or {}).get("answers"), pub)
    lines = [f"🪪 بطاقة خصوصية شخصية — @{_username(ctx) or 'حسابي'}"
             + (f" ({_platform(ctx)})" if _platform(ctx) else ""),
             f"📅 {_fmt_date(_now(ctx))}", ""]
    lines.append(exp["card"])
    if s:
        lines += ["", "📊 أرقام أرشيفك:"]
        for key, label in (("sessions", "جلسات"), ("devices", "أجهزة"),
                           ("apps", "تطبيقات مرتبطة"),
                           ("advertisers", "معلنون"),
                           ("followers", "متابِعون"), ("following", "متابَعون"),
                           ("checkins", "تسجيلات حضور"),
                           ("blocked", "محظورون")):
            lines.append(f"• {label}: {_cnt(s, key)}")
        rec_lines, _e, _p = _recovery_lines(s)
        lines += ["", "🛟 وسائل الاسترداد (مقنّعة):"] + rec_lines
    findings = _exposed_findings(ctx)
    if findings:
        lines += ["", "🔎 مواضع كشف:"] + [f"• {w}: {x}" for w, x in findings]
    lines += ["", "قواعد ثابتة: لا كلمة مرور ولا كود تحقق يُرسل لأي أحد "
                  "أبدًا، والتحقق بخطوتين بتطبيق مصادقة، وعبارة مرور فريدة "
                  "لكل حساب في مدير كلمات مرور."]
    return "\n".join(lines), exp


def _t25(ctx):
    lines = _head(25, ctx)
    lines.append("🔁 بطاقة خصوصيتك مبنية من ملخص أرشيفك وسطحك العام "
                 "وإجاباتك — PDF إن توفرت مكتباته على الخادم، وإلا نص "
                 "كامل بنفس المحتوى بصدق.")
    text, _exp = _privacy_card_text(ctx)
    lines += ["", text]
    pdf_bytes = None
    try:
        from castle_core import pdf_report
        s = _summary(ctx) or {}
        meta = s.get("archive_meta") or {}
        pdf_bytes = pdf_report(
            {"username": _username(ctx), "platform": meta.get("platform")},
            None, [{"title": "بطاقة خصوصية شخصية", "body": text}])
    except Exception:
        pdf_bytes = None
    if pdf_bytes:
        doc = ("castle2-privacy-card.pdf", pdf_bytes,
               "بطاقة خصوصيتك الشخصية PDF")
        lines.append("\n📎 المرفق: بطاقتك PDF جاهزة للحفظ أو الطباعة.")
    else:
        doc = ("castle2-privacy-card.txt", text.encode("utf-8"),
               "بطاقة خصوصيتك الشخصية (نص — تعذر PDF على الخادم)")
        lines.append("\n📎 المرفق: بطاقتك نصًا كاملًا (تعذر توليد PDF "
                     "العربي على الخادم حاليًا، والمحتوى نفسه).")
    return "\n".join(lines), doc


# ── أدوات الشبح الأحمر 26-38 ─────────────────────────────────────────
def _need_prev(no, ctx, what):
    if not _summary(ctx):
        return _no_archive_card(no, ctx, what)
    if not _prev(ctx):
        lines = _head(no, ctx)
        lines.append(f"عندك ملخص أرشيف واحد فقط؛ {what} يحتاج ملخصين "
                     f"للمقارنة (حالي وسابق).")
        lines.append("💡 صدّر أرشيفًا جديدًا من قسم «أرشيف ميتا» في القلعة "
                     f"بعد فترة، وسيُحفظ الحالي سابقًا تلقائيًا. قسم "
                     f"التصدير المناسب: {_EXPORT_HINT.get(no, '')}.")
        return "\n".join(lines)
    return None


def _device_names(s):
    names = {d["name"] for d in _dicts((s or {}).get("devices"))
             if d.get("name")}
    names |= {x["device"] for x in _dicts((s or {}).get("logins"))
              if x.get("device")}
    return names


def _countries(s):
    return {x["country"] for x in _dicts((s or {}).get("logins"))
            if x.get("country")}


def _t26(ctx):
    missing = _need_prev(26, ctx, "فرق الأرشيفين")
    if missing:
        return missing, None
    s, prev = _summary(ctx), _prev(ctx)
    lines = _head(26, ctx)
    for label, new_set, old_set in (
            ("📱 أجهزة", _device_names(s), _device_names(prev)),
            ("🌍 دول دخول", _countries(s), _countries(prev))):
        added, removed = sorted(new_set - old_set), sorted(old_set - new_set)
        lines.append(f"\n{label}: كانت {len(old_set)} وصارت {len(new_set)}")
        lines.append("➕ جديدة: " + ("، ".join(added) if added else "لا شيء"))
        lines.append("➖ اختفت: " + ("، ".join(removed) if removed else "لا شيء"))
        if added and "أجهزة" in label:
            lines.append("⚠️ جهاز جديد لم يكن في الأرشيف السابق: إن لم يكن "
                         "جهازك، عاملْه كاختراق — غيّر كلمة المرور وأنهِ "
                         "الجلسات (أداة 43).")
        if added and "دول" in label:
            lines.append("⚠️ دولة دخول جديدة: إن لم تسافر ولم تستخدم VPN، "
                         "راجع جلساتك فورًا.")
    for key, label in (("sessions", "جلسات"), ("apps", "تطبيقات"),
                       ("followers", "متابِعون"), ("following", "متابَعون"),
                       ("advertisers", "معلنون")):
        delta = _cnt(s, key) - _cnt(prev, key)
        lines.append(f"• {label}: {_cnt(prev, key)} ← {_cnt(s, key)} "
                     f"({delta:+d})")
    new_followers = (set(_lst(s.get("followers_hashes")))
                     - set(_lst(prev.get("followers_hashes"))))
    lost_followers = (set(_lst(prev.get("followers_hashes")))
                      - set(_lst(s.get("followers_hashes"))))
    lines.append(f"👥 بصمات المتابِعين: {len(new_followers)} جديد، "
                 f"{len(lost_followers)} غادر (بصمات فقط — لا أسماء محفوظة).")
    return "\n".join(lines), None


def _t27(ctx):
    missing = _need_prev(27, ctx, "مقارنة وسائل الاسترداد")
    if missing:
        return missing, None
    s, prev = _summary(ctx), _prev(ctx)
    lines = _head(27, ctx)
    for label, key in (("📧 بريد الاسترداد", "emails_masked"),
                       ("📱 أرقام الاسترداد", "phones_masked")):
        new_set = set(_lst((s.get("recovery") or {}).get(key)))
        old_set = set(_lst((prev.get("recovery") or {}).get(key)))
        added, removed = sorted(new_set - old_set), sorted(old_set - new_set)
        lines.append(f"\n{label}:")
        lines.append("➕ أُضيف: " + ("، ".join(added) if added else "لا شيء"))
        lines.append("➖ حُذف: " + ("، ".join(removed) if removed else "لا شيء"))
        if added:
            lines.append("🚨 وسيلة استرداد جديدة لم تكن سابقًا: إن لم تضفها "
                         "أنت، فهذا توقيع مخترق يثبّت نفسه — احذفها وغيّر "
                         "كلمة المرور فورًا (أداة 43).")
    changes = [c for c in _dicts(s.get("profile_changes"))
               if any(w in str(c.get("field", "")).lower()
                      for w in ("email", "phone", "بريد", "هاتف", "رقم"))]
    if changes:
        lines.append("\n🔄 تغييرات بريد/رقم في ملفك الحالي:")
        lines += [f"• {_fmt_date(c.get('ts'))} — {c.get('field')}: "
                  f"{c.get('old') or '—'} ← {c.get('new') or '—'}"
                  for c in changes[-10:]]
    if not changes:
        lines.append("\nلا تغييرات بريد/رقم مسجلة في تغييرات الملف بالأرشيف الحالي.")
    return "\n".join(lines), None


def _security_events(s):
    """أحداث أمان مشتقة من الملخص: (ts, icon, text) مرتبة زمنيًا."""
    events = []
    if not s:
        return events
    for c in _dicts(s.get("profile_changes")):
        if c.get("ts"):
            events.append((c["ts"], "🔄",
                           f"تغيير {c.get('field')}: {c.get('old') or '—'} "
                           f"← {c.get('new') or '—'}"))
    seen_devices, seen_countries = set(), set()
    for login in sorted(_dicts(s.get("logins")), key=lambda x: x.get("ts") or 0):
        if not login.get("ts"):
            continue
        device, country = login.get("device"), login.get("country")
        if device and device not in seen_devices:
            seen_devices.add(device)
            events.append((login["ts"], "📱", f"أول دخول من جهاز: {device}"
                           + (f" ({country})" if country else "")))
        if country and country not in seen_countries:
            seen_countries.add(country)
            events.append((login["ts"], "🌍", f"أول دخول من دولة: {country}"))
    for app in _dicts(s.get("apps")):
        if app.get("added_ts"):
            events.append((app["added_ts"], "🔌",
                           f"رُبط تطبيق: {app.get('name')}"))
    for failed in _dicts(s.get("failed_logins")):
        if failed.get("ts"):
            events.append((failed["ts"], "⛔",
                           "محاولة دخول فاشلة"
                           + (f" من {failed['country']}" if failed.get("country") else "")))
    meta = s.get("archive_meta") or {}
    if meta.get("created_ts"):
        events.append((meta["created_ts"], "🎂", "إنشاء الحساب"))
    events.sort(key=lambda e: e[0])
    return events


def _t28(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(28, ctx, "أحداث حساب"), None
    lines = _head(28, ctx)
    events = _security_events(s)
    if not events:
        lines.append("لا أحداث مؤرخة في الملخص (تغييرات/دخول/تطبيقات) لبناء "
                     "خط زمني. قسم التصدير الأهم: «الأمان وتسجيل الدخول».")
        return "\n".join(lines), None
    lines.append("🕰️ أحداث حسابك مرتبة — ابحث عن تتابع مشبوه: جهاز أو دولة "
                 "جديدة يليها تغيير بريد/رقم أو ربط تطبيق غريب:")
    for ts, icon, text in events[-30:]:
        lines.append(f"{icon} {_fmt_date(ts)} — {text}")
    if len(events) > 30:
        lines.append(f"… عُرضت آخر 30 من {len(events)} حدثًا.")
    # تتابع مشبوه: تغيير ملف خلال 48 ساعة بعد أول جهاز/دولة
    suspicious = []
    for i, (ts, icon, text) in enumerate(events):
        if icon in ("📱", "🌍"):
            for ts2, icon2, text2 in events[i + 1:]:
                if ts2 - ts > 48 * 3600:
                    break
                if icon2 == "🔄":
                    suspicious.append((ts, text, text2))
    if suspicious:
        lines.append("\n🚨 تتابعات تستحق التحقيق (تغيير ملف خلال 48 ساعة "
                     "من جهاز/دولة جديدة):")
        lines += [f"• {_fmt_date(ts)}: {a} ثم {b}"
                  for ts, a, b in suspicious[:5]]
    else:
        lines.append("\n✅ لا تتابع مشبوه بالمؤشر: لا تغيير ملف قريب من "
                     "أول ظهور جهاز/دولة.")
    return "\n".join(lines), None


def _haversine_km(a, b):
    lat1, lon1 = map(math.radians, a)
    lat2, lon2 = map(math.radians, b)
    dlat, dlon = lat2 - lat1, lon2 - lon1
    h = (math.sin(dlat / 2) ** 2
         + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2)
    return 6371 * 2 * math.asin(math.sqrt(h))


def _country_coord(name):
    return _COUNTRIES.get(str(name or "").strip().lower())


def _t29(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(29, ctx, "سجل دخول"), None
    lines = _head(29, ctx)
    logins = [x for x in _dicts(s.get("logins"))
              if x.get("ts") and x.get("country")]
    logins.sort(key=lambda x: x["ts"])
    if len(logins) < 2:
        lines.append("أقل من دخولين مؤرخين بدولة في الملخص — لا سفر يُحسب.")
        return "\n".join(lines), None
    impossible, suspicious, checked, unknown = [], [], 0, set()
    for prev_login, login in zip(logins, logins[1:]):
        c1, c2 = prev_login["country"], login["country"]
        if c1 == c2:
            continue
        a, b = _country_coord(c1), _country_coord(c2)
        if not a or not b:
            unknown.add(c1 if not a else c2)
            continue
        checked += 1
        dist = _haversine_km(a, b)
        hours = max((login["ts"] - prev_login["ts"]) / 3600, 1 / 60)
        speed = dist / hours
        entry = (prev_login, login, dist, hours, speed)
        if speed > 900:
            impossible.append(entry)
        elif speed > 500:
            suspicious.append(entry)
    lines.append(f"✈️ فُحص {checked} انتقالًا بين دول مختلفة من "
                 f"{len(logins)} دخولًا. المسافة بين مراكز الدول تقريبية، "
                 f"و900 كم/سا أسرع من طائرة ركاب.")
    if unknown:
        lines.append(f"دول بلا إحداثيات في قائمتنا المرجعية ولم تُحسب: "
                     f"{', '.join(sorted(unknown)[:6])}")
    for label, entries in (("🚨 سفر مستحيل", impossible),
                           ("🟠 سرعة مشبوهة (طيران ممكن نظريًا)", suspicious)):
        if entries:
            lines.append(f"\n{label} ({len(entries)}):")
            for p, login, dist, hours, speed in entries[:10]:
                lines.append(
                    f"• {p['country']} {_fmt_ts(p['ts'])} ← "
                    f"{login['country']} {_fmt_ts(login['ts'])}: "
                    f"≈{dist:,.0f} كم في {hours:.1f} ساعة = {speed:,.0f} كم/سا")
    if not impossible and not suspicious:
        lines.append("✅ لا سفر مستحيل ولا سرعات مشبوهة بين دخولاتك.")
    else:
        lines.append("\nإن لم يكن VPN أو سفرًا حقيقيًا: عامل الدخول الأبعد "
                     "كاختراق محتمل وابدأ خطة الاحتواء (أداة 43).")
    return "\n".join(lines), None


def _t30(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(30, ctx, "سجل دخول"), None
    lines = _head(30, ctx)
    logins = [x for x in _dicts(s.get("logins")) if x.get("ts")]
    if len(logins) < 20:
        lines.append(f"عندك {len(logins)} دخولًا مؤرخًا؛ الشذوذ الإحصائي "
                     f"يحتاج 20 على الأقل حتى لا يكون الحكم ضجيجًا. "
                     f"أرشيف أحدث بقسم «الأمان وتسجيل الدخول» يغذيه.")
        return "\n".join(lines), None
    hours = Counter(datetime.fromtimestamp(x["ts"], tz=timezone.utc).hour
                    for x in logins)
    total = len(logins)
    expected = total / 24
    lines.append(f"📊 {total} دخولًا موزعة على ساعات UTC (الأرشيف لا يحمل "
                 f"منطقتك الزمنية، فالساعة هنا مرجعية للمقارنة لا ساعتك "
                 f"المحلية). المتوقع لو توزعت بالتساوي: {expected:.1f}/ساعة.")
    top = hours.most_common(3)
    lines.append("أكثر ساعات دخولك: " +
                 "، ".join(f"{h:02d}:00 ({c})" for h, c in top))
    # درجة z ثنائية الحدين تقريبًا لكل ساعة
    anomalies = []
    for login in logins:
        hour = datetime.fromtimestamp(login["ts"], tz=timezone.utc).hour
        count = hours[hour]
        share = count / total
        if count <= max(1, total * 0.02):
            z = (count - expected) / math.sqrt(expected * (1 - 1 / 24))
            anomalies.append((z, login, hour, count, share))
    anomalies.sort(key=lambda x: x[0])
    if anomalies:
        lines.append(f"\n🟠 {len(anomalies)} دخولًا في ساعات نادرة عندك "
                     f"(≤2% من دخولاتك) — راجعها:")
        for z, login, hour, count, share in anomalies[:10]:
            lines.append(f"• {_fmt_ts(login['ts'])} — ساعة {hour:02d} UTC "
                         f"فيها {count} دخولات فقط ({share:.0%})، "
                         f"z≈{z:.1f}"
                         + (f"، {login['country']}" if login.get("country") else "")
                         + (f"، {login['device']}" if login.get("device") else ""))
        lines.append("دخول وحيد في ساعة نومك من دولة غريبة = إنذار؛ دخولك "
                     "أنت بسهرة استثنائية = طبيعي. أنت الحكم الأخير.")
    else:
        lines.append("✅ لا دخولات في ساعات نادرة إحصائيًا — إيقاعك منتظم.")
    return "\n".join(lines), None


def _t31(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(31, ctx, "تغييرات ملف ودخول"), None
    lines = _head(31, ctx)
    pw_changes = [c for c in _dicts(s.get("profile_changes"))
                   if c.get("ts") and any(
                       w in str(c.get("field", "")).lower()
                       for w in ("password", "كلمة المرور", "كلمة السر"))]
    if not pw_changes:
        lines.append("بصدق: أرشيف ميتا غالبًا لا يسجّل تغيير كلمة المرور "
                     "في تغييرات الملف، وملخصك لا يحمل أي تغيير كلمة مرور "
                     "مؤرخ — فلا مقارنة تُختلق.")
        devices = _dicts(s.get("devices"))
        if devices:
            lines.append(f"\n📱 أجهزتك المعروفة ({len(devices)}) وآخر ظهورها "
                         f"لمراجعتك اليدوية:")
            for d in sorted(devices, key=lambda x: -(x.get("last_seen_ts") or 0))[:10]:
                lines.append(f"• {d.get('name')} — آخر ظهور "
                             f"{_fmt_date(d.get('last_seen_ts'))}")
        lines.append("\nالقاعدة العملية: بعد أي تغيير كلمة مرور، أنهِ كل "
                     "الجلسات من الإعدادات ← الأمان ← أماكن تسجيل الدخول، "
                     "فالجهاز الغريب يموت مع جلسته.")
        return "\n".join(lines), None
    logins = sorted(_dicts(s.get("logins")), key=lambda x: x.get("ts") or 0)
    for change in pw_changes[-3:]:
        ts = change["ts"]
        before = {x["device"] for x in logins
                  if x.get("ts") and x["ts"] < ts and x.get("device")}
        after = [x for x in logins if x.get("ts")
                 and ts <= x["ts"] <= ts + 7 * 86400]
        new_devices = sorted({x["device"] for x in after
                              if x.get("device") and x["device"] not in before})
        lines.append(f"\n🔑 تغيير كلمة مرور {_fmt_ts(ts)}:")
        lines.append(f"• دخولات في 7 أيام بعده: {len(after)}")
        if new_devices:
            lines.append(f"🚨 أجهزة جديدة ظهرت بعده: {', '.join(new_devices)}"
                         f" — إن لم تكن أجهزتك فالمخترق نجا من تغييرك؛ "
                         f"أنهِ الجلسات وفعّل التحقق بخطوتين.")
        else:
            lines.append("✅ لا أجهزة جديدة في الأسبوع التالي للتغيير.")
    return "\n".join(lines), None


def _t32(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(32, ctx, "محاولات دخول"), None
    lines = _head(32, ctx)
    failed = _dicts(s.get("failed_logins"))
    if not failed:
        lines.append("بصدق: ملخص أرشيفك لا يحمل سجل محاولات دخول فاشلة — "
                     "ميتا لا تصدّرها عادة في «تنزيل معلوماتك»، فلا رقم "
                     "يُختلق هنا.")
        lines.append("\nأين تراها حية: الإعدادات ← مركز الحسابات ← كلمة "
                     "المرور والأمان ← نشاط تسجيل الدخول، وفعّل «تنبيهات "
                     "تسجيل الدخول» لتصلك المحاولات الغريبة فورًا.")
        lines.append("درعك الأقوى ضد المحاولات: عبارة مرور فريدة (أداة 1) "
                     "+ تحقق بخطوتين بتطبيق مصادقة — عندها حتى كلمة مرور "
                     "مسربة لا تكفي.")
        return "\n".join(lines), None
    lines.append(f"⛔ {len(failed)} محاولة دخول فاشلة في ملخصك:")
    countries = Counter(x["country"] for x in failed if x.get("country"))
    if countries:
        lines.append("الدول: " + "، ".join(f"{c} ({n})" for c, n in
                                            countries.most_common(6)))
    for x in sorted(failed, key=lambda y: y.get("ts") or 0)[-10:]:
        lines.append(f"• {_fmt_ts(x.get('ts'))}"
                     + (f" — {x['country']}" if x.get("country") else "")
                     + (f" — {x['device']}" if x.get("device") else ""))
    lines.append("\nمحاولات كثيرة متقاربة = تخمين آلي. غيّر كلمة المرور "
                 "لعبارة فريدة وفعّل التحقق بخطوتين وتنبيهات الدخول.")
    return "\n".join(lines), None


def _t33(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(33, ctx, "أحداث أمان"), None
    lines = _head(33, ctx)
    lines.append("🔁 إعادة صياغة داخل قاعدة المدخلين: خط زمني أحداث أمان "
                 "مشتق من أرشيفك نفسه (تغييرات ملف، أول جهاز/دولة، ربط "
                 "تطبيقات، محاولات فاشلة إن وجدت) — بلا أي مدخل إضافي.")
    events = _security_events(s)
    if not events:
        lines.append("لا أحداث أمان مؤرخة في الملخص بعد.")
        return "\n".join(lines), None
    for ts, icon, text in events[-25:]:
        lines.append(f"{icon} {_fmt_ts(ts)} — {text}")
    if len(events) > 25:
        lines.append(f"… آخر 25 من {len(events)} حدثًا.")
    lines.append("\nقارن التواريخ بذاكرتك: أي حدث لا تتذكره هو بداية تحقيقك، "
                 "وخطة الاحتواء في الأداة 43.")
    return "\n".join(lines), None


def _t34(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(34, ctx, "تطبيقات مرتبطة"), None
    lines = _head(34, ctx)
    apps = _dicts(s.get("apps"))
    if not apps:
        lines.append("✅ لا تطبيقات مرتبطة — لا صلاحيات خارجية على حسابك.")
        return "\n".join(lines), None
    now = _now(ctx)
    ranked = sorted(((_app_risk(a, now), a) for a in apps),
                    key=lambda x: (-x[0][0], x[1].get("added_ts") or 0))
    lines.append("⚠️ ترتيب بمؤشرات معلنة (اسم يوحي بمتابعين/جوائز + قدم "
                 "الربط) لأن الأرشيف لا يصدّر نص أذونات كل تطبيق:")
    for (score, reasons), app in ranked[:20]:
        mark = "🔴" if score >= 3 else "🟠" if score >= 2 else \
            "🟡" if score >= 1 else "🟢"
        lines.append(f"{mark} [{score}] {app.get('name')} — رُبط "
                     f"{_fmt_date(app.get('added_ts'))}"
                     + (f"؛ {'؛ '.join(reasons)}" if reasons else ""))
    dangerous = [a for (score, _r), a in ranked if score >= 3]
    if dangerous:
        lines.append(f"\n✂️ ابدأ بإلغاء {len(dangerous)} تطبيقًا أحمر من "
                     f"الإعدادات ← التطبيقات ومواقع الويب.")
    lines.append("تطبيق لا تتذكره = صلاحية لا تحتاجها. الإلغاء لا يحذف "
                 "حسابك ولا محتواك.")
    return "\n".join(lines), None


def _t35(ctx):
    s, pub = _summary(ctx), _public(ctx)
    lines = _head(35, ctx)
    if not s and not pub:
        return _no_archive_card(35, ctx, "سطح حساب"), None
    nodes = []
    if s:
        rec = s.get("recovery") or {}
        nodes = [
            ("🛟 وسائل استرداد", len(_lst(rec.get("emails_masked")))
             + len(_lst(rec.get("phones_masked"))), "مفتاح الحساب كله"),
            ("🟢 جلسات نشطة", _cnt(s, "sessions"), "أبواب مفتوحة الآن"),
            ("📱 أجهزة معروفة", _cnt(s, "devices"), "بصمات دخول محفوظة"),
            ("🔌 تطبيقات مرتبطة", _cnt(s, "apps"), "صلاحيات خارجية"),
            ("📣 معلنون", _cnt(s, "advertisers"), "يعرفون عنك بيانات"),
            ("🎯 اهتمامات إعلانية", _cnt(s, "ad_interests"), "ملف شخصيتك"),
            ("📄 صفحات/مجموعات تديرها", _cnt(s, "pages_groups_admin"),
             "سمعة وصلاحيات"),
            ("👥 متابِعون", _cnt(s, "followers"), "جمهور يصله الانتحال"),
            ("📍 تسجيلات حضور", _cnt(s, "checkins"), "خريطة عادات"),
            ("🔗 نطاقات رسائل", _cnt(s, "message_domains"),
             "روابط وصلتك/شاركتها"),
        ]
    top = max((n for _l, n, _d in nodes), default=0)
    lines.append("🗺️ سطح هجوم حسابك — كل عقدة باب أو معلومة:")
    for label, n, desc in nodes:
        lines.append(f"{label}: {n} {_bar(n, top)} ({desc})")
    emails, phones = _public_contacts(pub)
    if emails or phones:
        lines.append(f"⚠️ بايو مكشوف: بريد {emails} رقم {phones}")
    if _is_private(pub) is False:
        lines.append("⚠️ الحساب عام: كل عقدة أعلاه مرئية جزئيًا للغرباء.")
    two_fa = _ans_any(ctx, [(35, "t35_2fa"), (36, "t36_2fa"), (42, "t42_2fa")])
    if two_fa == "no":
        lines.append("🚨 بلا تحقق بخطوتين: كل هذا السطح تحرسه كلمة مرور واحدة.")
    elif two_fa == "yes":
        lines.append("✅ التحقق بخطوتين مفعّل: السطح واسع لكن بابه مقفل بقفلين.")
    lines.append("\nتقليص السطح: جلسات أقل (43)، تطبيقات أقل (34)، "
                 "معلنون أقل (50)، مواقع أقل (19).")
    lines += _answers_lines(ctx, 35)
    return "\n".join(lines), None


def _t36(ctx):
    s, pub = _summary(ctx), _public(ctx)
    lines = _head(36, ctx)
    exp = exposure_score(s, (ctx or {}).get("answers"), pub)
    lines.append(exp["card"])
    if not s:
        lines.append(f"\n💡 بنود الأرشيف غير مقاسة بعد؛ قسم التصدير: "
                     f"{_EXPORT_HINT[36]} من قسم «أرشيف ميتا» في القلعة.")
    lines += _answers_lines(ctx, 36)
    return "\n".join(lines), None


def _t37(ctx):
    s, pub = _summary(ctx), _public(ctx)
    lines = _head(37, ctx)
    if not s and not pub:
        return _no_archive_card(37, ctx, "بيانات اتصال"), None
    emails, phones = _public_contacts(pub)
    lines.append("🌐 مكشوف على سطحك العام:")
    lines.append(f"• بريد: {emails or 'لا شيء مكشوف'}")
    lines.append(f"• رقم: {phones or 'لا شيء مكشوف'}")
    if pub and pub.get("external_url"):
        lines.append(f"• رابط خارجي: {_clean(pub['external_url'], 90)}")
    if s:
        rec_lines, rec_emails, rec_phones = _recovery_lines(s)
        lines.append("\n🔐 مرتبط بحسابك في الأرشيف (مقنّع، غير معروض علنًا "
                     "بالضرورة):")
        lines += rec_lines
        overlap = [e for e in emails if e in rec_emails]
        if overlap:
            lines.append(f"🚨 بريد الاسترداد نفسه مكشوف علنًا ({overlap}): "
                         f"المخترق يعرف نصف مفتاحك. انقل الاسترداد لبريد "
                         f"لا تنشره.")
        history = _dicts(s.get("contacts_history"))
        if history:
            lines.append(f"• تاريخ جهات اتصال مقنّع: {len(history)} سجلًا "
                         f"(أداة 9).")
    lines.append("\nقاعدة: بريد الاسترداد سرّي ككلمة المرور؛ للنشر العام "
                 "بريد عمل منفصل تمامًا.")
    return "\n".join(lines), None


def _t38(ctx):
    s, pub = _summary(ctx), _public(ctx)
    lines = _head(38, ctx)
    lines.append("📡 رادار تسريب صادق: القلعة لا تخزّن بريدك الخام أبدًا، "
                 "لذلك لا تستطيع سؤال قواعد التسريبات عن بريدك مباشرة — "
                 "وحدّ الفحص هذا معلن لا مخفي.")
    domains = []
    if s:
        rec = s.get("recovery") or {}
        domains = [_domain_of_masked(e) for e in _lst(rec.get("emails_masked"))]
        lines.append(f"\nتحليل نطاقات استردادك المقنّعة: "
                     f"{', '.join(domains) or 'لا بريد في الأرشيف'}")
        disposable = [d for d in domains if d in _DISPOSABLE_DOMAINS]
        old = [d for d in domains if d in _OLD_DOMAINS]
        if disposable:
            lines.append(f"🔴 نطاق مؤقت ({', '.join(disposable)}): بريد "
                         f"مؤقت قد يقرأه غيرك — استبدله قبل أي فحص تسريب.")
        if old:
            lines.append(f"🟡 نطاق قديم ({', '.join(old)}): حسابات قديمة "
                         f"أكثر عرضة لتسريبات متراكمة عبر السنين.")
        if domains and not disposable and not old:
            lines.append("🟢 نطاقات استردادك من مزودين رئيسيين حاليين.")
    emails, _phones = _public_contacts(pub)
    if emails:
        lines.append(f"⚠️ بريد مكشوف في بايوك {emails}: كل قاعدة تسريب "
                     f"ستربطه بحسابك بسهولة.")
    lines += ["", "🔎 فحص التسريب الفعلي بيدك أنت فقط:",
              "1. افتح haveibeenpwned.com بنفسك وأدخل بريدك هناك مباشرة "
              "(لا ترسله لأي بوت أو شخص).",
              "2. إن ظهر في تسريب: غيّر كلمة مرور ذلك البريد وكل حساب "
              "يشاركها، وفعّل التحقق بخطوتين.",
              "3. كرر الفحص كل بضعة أشهر، وفعّل تنبيهات الموقع لبريدك."]
    if not s:
        lines.append(f"\n💡 لتحليل نطاقات استردادك: قسم التصدير "
                     f"{_EXPORT_HINT[38]}.")
    return "\n".join(lines), None


# ── أدوات الشبح الأحمر 39-50 ─────────────────────────────────────────
def _t39(ctx):
    s, pub = _summary(ctx), _public(ctx)
    lines = _head(39, ctx)
    username = _username(ctx)
    factors = []
    if username:
        factors.append(f"اسم مستخدم واحد معروف @{username} — إن استخدمته "
                       f"نفسه في منصات أخرى فربط هوياتك بحثٌ واحد.")
        if re.search(r"(19|20)\d{2}$", username):
            factors.append("اسم المستخدم ينتهي بما يشبه سنة — قد يكشف "
                           "سنة ميلادك أو تخرجك.")
        if re.fullmatch(r"[a-z]+\.[a-z]+\d*", username.lower()):
            factors.append("اسم المستخدم بصيغة اسم.اسم — يربطك باسمك الحقيقي.")
    if pub and pub.get("display_name") and username:
        display = _clean(pub["display_name"], 60)
        tokens = [t for t in re.split(r"\W+", display.lower()) if len(t) > 2]
        if any(t in username.lower() for t in tokens):
            factors.append(f"اسمك الظاهر «{display}» يتداخل مع اسم المستخدم "
                           f"— ربط مباشر بين الهوية والاسم.")
    emails, phones = _public_contacts(pub)
    if emails or phones:
        factors.append(f"بيانات اتصال مكشوفة {emails + phones} تربط حسابك "
                       f"بكل خدمة سجلت بها نفس البريد/الرقم.")
    if s:
        rec = s.get("recovery") or {}
        domains = [_domain_of_masked(e) for e in _lst(rec.get("emails_masked"))]
        if domains:
            factors.append(f"بريد استرداد على {', '.join(domains)} — إن كان "
                           f"بريدك نفسه في كل مكان، فتسريب واحد يرسم خريطتك.")
        if _cnt(s, "pages_groups_admin"):
            factors.append(f"تدير {_cnt(s, 'pages_groups_admin')} صفحة/مجموعة "
                           f"— دورك فيها يربط هويتك بمجتمعها.")
        interests = _lst(s.get("ad_interests"))[:4]
        if interests:
            factors.append(f"اهتماماتك الإعلانية ({', '.join(interests)}) "
                           f"بصمة ذوق تتعرف عليك عبر المنصات.")
    if not factors:
        lines.append("لا عوامل ربط مقاسة بعد — يحتاج رابطًا عامًا أو ملخص أرشيف.")
        lines.append(f"💡 قسم التصدير المناسب: {_EXPORT_HINT[39]}.")
        return "\n".join(lines), None
    lines.append("🧩 عوامل تربط هويتك عبر المنصات:")
    lines += [f"• {f}" for f in factors]
    lines.append("\nفك الربط: اسم مستخدم مختلف لكل منصة حساسة، بريد "
                 "استرداد لا يُنشر، وهوية اشتراكات منفصلة (أداة 23).")
    return "\n".join(lines), None


def _domain_risk_lines(pairs, limit=15):
    ranked = []
    for domain, count in pairs:
        score, reasons = _suspicious_domain(domain)
        if score >= 3:
            ranked.append((score, domain, count, reasons))
    ranked.sort(key=lambda x: (-x[0], -x[2]))
    lines = []
    for score, domain, count, reasons in ranked[:limit]:
        mark = "🔴" if score >= 6 else "🟠" if score >= 4 else "🟡"
        lines.append(f"{mark} {domain} ×{count} — {'؛ '.join(reasons)}")
    return ranked, lines


def _t40(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(40, ctx, "روابط رسائل"), None
    lines = _head(40, ctx)
    pairs = [(str(d), int(c)) for d, c in _lst(s.get("message_domains"))]
    if not pairs:
        lines.append("لا نطاقات روابط في رسائل أرشيفك — إما لا روابط أو قسم "
                     "«الرسائل» لم يُصدَّر. قسم التصدير المناسب: «الرسائل».")
        return "\n".join(lines), None
    ranked, risk_lines = _domain_risk_lines(pairs)
    official = [(d, c) for d, c in pairs if _suspicious_domain(d)[1] == ["رسمي"]]
    lines.append(f"🔗 {len(pairs)} نطاقًا في روابط رسائلك "
                 f"({sum(c for _d, c in pairs)} رابطًا).")
    if official:
        lines.append("✅ نطاقات رسمية: " +
                     "، ".join(f"{d} ×{c}" for d, c in official[:6]))
    if ranked:
        lines.append(f"\n⚠️ {len(ranked)} نطاقًا مشبوهًا بمؤشرات معلنة "
                     f"(كلمات استدراج/امتداد خطر/تقليد منصة/رابط مختصر):")
        lines += risk_lines
        lines.append("\nروابط «استرداد/تحقق/دعم» من غير النطاقات الرسمية "
                     "تصيّد حتى يثبت العكس. لا تفتحها، واحذف المحادثة "
                     "وأبلغ عن المرسل داخل التطبيق.")
    else:
        lines.append("✅ لا نطاقات مشبوهة بالمؤشرات في روابط رسائلك.")
    return "\n".join(lines), None


def _t41(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(41, ctx, "روابط رسائل"), None
    lines = _head(41, ctx)
    lines.append("🔁 إعادة صياغة داخل قاعدة المدخلين: أنماط الدعم المزيف "
                 "تُقرأ من نطاقات روابط رسائل أرشيفك — فالمحتال يترك "
                 "نطاقه أثرًا حتى لو حذفت المحادثة.")
    pairs = [(str(d), int(c)) for d, c in _lst(s.get("message_domains"))]
    fake = []
    for domain, count in pairs:
        d = domain.lower()
        score, reasons = _suspicious_domain(d)
        impersonates = any(w in d for w in
                           ("support", "helpdesk", "verify", "security",
                            "instagram", "facebook", "meta", "whatsapp"))
        if impersonates and _suspicious_domain(d)[1] != ["رسمي"]:
            fake.append((score, domain, count, reasons))
    fake.sort(key=lambda x: -x[0])
    if fake:
        lines.append(f"\n🎭 {len(fake)} نطاقًا ينتحل صفة دعم/منصة:")
        for score, domain, count, reasons in fake[:12]:
            lines.append(f"🔴 {domain} ×{count} — {'؛ '.join(reasons)}")
        lines.append("\nميتا لا تراسلك من نطاقات كهذه أبدًا. الدعم الحقيقي "
                     "داخل التطبيق فقط: الإعدادات ← المساعدة، وإشعارات "
                     "الأمان الرسمية تظهر في مركز الحسابات لا في رسائل غرباء.")
    else:
        lines.append("\n✅ لا نطاقات تنتحل دعمًا أو منصة في روابط رسائلك.")
        lines.append("احفظ القاعدة: أي «دعم» يطلب كودًا أو مالًا أو ضغط "
                     "رابط تحقق من رسالة خاصة = محتال، مهما بدا الشعار مقنعًا.")
    return "\n".join(lines), None


def _case_file_text(ctx):
    s = _summary(ctx)
    lines = [f"ملف قضية حساب @{_username(ctx) or 'غير معروف'}"
             + (f" — {_platform(ctx)}" if _platform(ctx) else ""),
             f"أُنشئ: {_fmt_ts(_now(ctx))}", ""]
    if s:
        meta = s.get("archive_meta") or {}
        lines.append(f"إنشاء الحساب: {_fmt_date(meta.get('created_ts'))}")
        rec_lines, _e, _p = _recovery_lines(s)
        lines += rec_lines
        lines.append(f"جلسات: {_cnt(s, 'sessions')}، أجهزة: "
                     f"{_cnt(s, 'devices')}، تطبيقات: {_cnt(s, 'apps')}")
        recent = sorted(_dicts(s.get("logins")),
                        key=lambda x: -(x.get("ts") or 0))[:8]
        if recent:
            lines.append("\nآخر دخولات معروفة:")
            lines += [f"- {_fmt_ts(x.get('ts'))} — {x.get('country') or '?'}"
                      f" — {x.get('device') or '?'} — {x.get('ip_masked') or ''}"
                      for x in recent]
        events = _security_events(s)
        if events:
            lines.append("\nآخر أحداث أمان:")
            lines += [f"- {_fmt_ts(ts)} {icon} {text}"
                      for ts, icon, text in events[-10:]]
    else:
        lines.append("لا ملخص أرشيف مرفق بعد — الملف من إجابات الطوارئ فقط.")
    for key, question, options in QUESTIONS[42]:
        value = _ans(ctx, 42, key)
        if value is not None:
            label = next((lab for lab, val in options if val == value), value)
            lines.append(f"{question} {label}")
    return "\n".join(lines)


def _t42(ctx):
    lines = _head(42, ctx)
    hacked = _ans(ctx, 42, "t42_hacked_now")
    access = _ans(ctx, 42, "t42_still_access")
    email_access = _ans(ctx, 42, "t42_email_access")
    if hacked == "yes":
        lines.append("🚨 غرفة الطوارئ مفتوحة. نفّذ بالترتيب، خطوة واحدة "
                     "في كل مرة:")
        steps = []
        if access == "yes":
            steps += ["غيّر كلمة المرور الآن من داخل التطبيق لعبارة فريدة "
                      "(أداة 1) — لا من أي رابط وصلك.",
                      "أنهِ كل الجلسات الأخرى: الإعدادات ← الأمان ← أماكن "
                      "تسجيل الدخول ← تسجيل خروج من الكل.",
                      "راجع بريد/رقم الاسترداد واحذف ما لا تعرفه (أداة 27).",
                      "فعّل التحقق بخطوتين بتطبيق مصادقة واحفظ رموز النسخ."]
        elif access == "no":
            steps += ["استخدم «نسيت كلمة المرور» من شاشة دخول التطبيق "
                      "الرسمي فقط، واختر الاسترداد ببريدك/رقمك.",
                      "إن غيّر المخترق وسائل الاسترداد: من شاشة الدخول "
                      "اختر «تحتاج مساعدة؟» واتبع استرداد الهوية الرسمي "
                      "داخل التطبيق.",
                      "لا تدفع لأي «وسيط استرجاع» — كلهم محتالون."]
        else:
            steps.append("أجب عن أسئلة الأزرار أسفل البطاقة لتتفرع الخطة "
                         "على حالتك بالضبط.")
        if email_access == "no":
            steps.append("بريد الاسترداد خارج يدك: أمّنه أولًا من مزوده "
                         "الرسمي، فهو مفتاح كل حساباتك.")
        if _ans(ctx, 42, "t42_money_asked") == "yes":
            steps.append("طُلب مال باسمك: انشر تحذير المتابعين فورًا "
                         "(أداة 44) من أي قناة تملكها.")
        steps.append("وثّق كل شيء بملف القضية المرفق وشاركه مع الدعم "
                     "الرسمي داخل التطبيق عند الحاجة.")
        lines += [f"{i}. {step}" for i, step in enumerate(steps, 1)]
    elif hacked == "suspect":
        lines.append("🟠 اشتباه فقط — تحقق قبل الذعر:")
        lines += ["1. راجع نشاط تسجيل الدخول داخل التطبيق: جهاز/دولة لا تعرفهما؟",
                  "2. شغّل أدوات 28 و29 و30 على أرشيفك لخط زمني وسفر مستحيل وشذوذ وقت.",
                  "3. إن وجدت ما لا تعرفه: غيّر كلمة المرور وأنهِ الجلسات "
                  "وفعّل التحقق بخطوتين — الاحتياط أرخص من العلاج."]
    else:
        lines.append("🟢 استعداد قبل الحاجة — جهّز الآن وأنت هادئ:")
        lines += ["1. تحقق بخطوتين بتطبيق مصادقة + رموز نسخ محفوظة خارج الهاتف.",
                  "2. بريد استرداد تملكه ومحمي وحده بتحقق بخطوتين (أداة 3).",
                  "3. عبارة مرور فريدة في مدير كلمات مرور (أداتا 1 و2).",
                  "4. أرشيف حديث في القلعة حتى تعمل أدوات الأحمر وقت الحاجة."]
    lines += _answers_lines(ctx, 42)
    doc = ("castle2-case-file.txt", _case_file_text(ctx).encode("utf-8"),
           "ملف قضية حسابك — وثّق به عند الدعم الرسمي")
    return "\n".join(lines), doc


def _t43(ctx):
    s = _summary(ctx)
    lines = _head(43, ctx)
    access = _ans(ctx, 43, "t43_still_access")
    lines.append("🧯 خطة احتواء مرتبة زمنيًا"
                 + (f" — من أرشيفك: {_cnt(s, 'sessions')} جلسة، "
                    f"{_cnt(s, 'devices')} جهازًا، {_cnt(s, 'apps')} تطبيقًا."
                    if s else " (بلا ملخص أرشيف بعد، خطة عامة مضبوطة بإجاباتك)."))
    phases = [
        ("⏱️ أول 15 دقيقة — أوقف النزيف", [
            "غيّر كلمة المرور من داخل التطبيق الرسمي لعبارة فريدة (أداة 1)."
            if access != "no" else
            "استرد الحساب من شاشة دخول التطبيق الرسمي فقط (أداة 42).",
            "أنهِ كل الجلسات الأخرى من إعدادات الأمان.",
            "راجع بريد/رقم الاسترداد واحذف الغريب فورًا."]),
        ("🕐 أول ساعة — أغلق الأبواب", [
            "فعّل التحقق بخطوتين بتطبيق مصادقة واحفظ رموز النسخ خارج الهاتف.",
            "ألغِ التطبيقات المرتبطة المشبوهة (أداة 34).",
            "راجع المنشورات/الرسائل المرسلة باسمك واحذف الاحتيالي منها.",
            "انشر تحذير المتابعين (أداة 44)."]),
        ("📅 أول يوم — نظّف الآثار", [
            "راجع من تتابعهم ومن يحظرك الحساب — المخترق يعبث بالقوائم.",
            "راجع إعدادات الخصوصية كلها بأدوات الأبيض 7-13 و16.",
            "أمّن بريد الاسترداد وحده: كلمة فريدة + تحقق بخطوتين."]),
        ("🗓️ أول أسبوع — امنع العودة", [
            "صدّر أرشيفًا جديدًا وقارنه بالسابق (أداتا 26 و27).",
            "راجع درجة تعرضك (أداة 36) وعالج أعلى بنودها.",
            "حدّث قائمة الحظر (أداة 15) بعبارات ما وصلك أثناء الحادثة."]),
    ]
    for title, steps in phases:
        lines.append(f"\n{title}:")
        lines += [f"• {step}" for step in steps]
    if _ans(ctx, 43, "t43_email_access") == "no":
        lines.append("\n🚨 بريد الاسترداد خارج يدك يسبق كل ما سبق: استرده "
                     "من مزوده الرسمي أولًا.")
    lines += _answers_lines(ctx, 43)
    return "\n".join(lines), None


def _t44(ctx):
    lines = _head(44, ctx)
    username = _username(ctx) or "حسابي"
    date = _fmt_date(_now(ctx))
    lines.append("📣 رسالتا تحذير جاهزتان للنسخ — عدّل الاسم/التاريخ إن لزم:")
    lines.append(f"\n🇾🇪 عربي:\n«تنبيه مهم ⚠️ أنا صاحب حساب @{username}. "
                 f"إن وصلكم طلب مال أو روابط أو أكواد باسمي فهو احتيال — "
                 f"لا أطلب مالًا ولا أكوادًا أبدًا. لا تضغطوا أي رابط، "
                 f"وأبلغوا عن الحساب المرسل. شكرًا لحمايتكم أنفسكم. ({date})»")
    lines.append(f"\n🇬🇧 English:\n\"Important warning ⚠️ I am the owner of "
                 f"@{username}. If you receive requests for money, links, "
                 f"or codes in my name, it is a scam — I never ask for "
                 f"money or codes. Do not click any link, and report the "
                 f"sender. Thank you for staying safe. ({date})\"")
    lines.append("\n📌 انشرها منشورًا مثبّتًا وقصة، وكررها بعد يومين؛ "
                 "المحتال يستغل أول ساعات الارتباك.")
    return "\n".join(lines), None


def _canonical_summary(s):
    return json.dumps(s or {}, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _t45(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(45, ctx, "أدلة أرشيف"), None
    lines = _head(45, ctx)
    lines.append("🔁 إعادة صياغة داخل قاعدة المدخلين: حزمة أدلة من ملخص "
                 "أرشيفك المقنّع ببصمات SHA256 لكل قسم — الخام حُذف بعد "
                 "التحليل فلا بصمات ملفات أصلية تُدّعى.")
    sections = []
    for key in ("counts", "logins", "devices", "sessions", "apps",
                "advertisers", "recovery", "profile_changes",
                "message_domains", "archive_meta"):
        payload = json.dumps(s.get(key), ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        sections.append((key, digest))
        lines.append(f"• {key}: sha256:{digest[:16]}…")
    bundle_lines = [f"حزمة أدلة حساب @{_username(ctx) or 'غير معروف'}",
                    f"أُنشئت: {_fmt_ts(_now(ctx))}", ""]
    bundle_lines += [f"{key}  sha256:{digest}" for key, digest in sections]
    bundle_lines += ["", "ملخص الأرشيف المقنّع كاملًا:",
                     json.dumps(s, ensure_ascii=False, indent=1, sort_keys=True)]
    doc = ("castle2-evidence-bundle.txt",
           "\n".join(bundle_lines).encode("utf-8"),
           "حزمة أدلة ببصمات SHA256 لكل قسم")
    lines.append("\n📎 المرفق: الحزمة كاملة ببصماتها والملخص المقنّع. أي "
                 "تعديل لاحق في قسم يغيّر بصمته فيُكشف.")
    return "\n".join(lines), doc


def _t46(ctx):
    s = _summary(ctx)
    lines = _head(46, ctx)
    if not s:
        lines.append("لا ملخص أرشيف بعد لبصمه. البصمة تُحسب على ملخصك "
                     "المقنّع فور وصوله من قسم «أرشيف ميتا».")
        lines.append(f"💡 قسم التصدير المناسب: {_EXPORT_HINT[46]}.")
        return "\n".join(lines), None
    digest = hashlib.sha256(_canonical_summary(s)).hexdigest()
    meta = s.get("archive_meta") or {}
    lines.append("🔏 بصمة ملخص أرشيفك المقنّع (SHA256):")
    lines.append(f"`{digest}`")
    lines.append(f"🕰️ ختم زمني: رُفع الملخص {_fmt_ts(meta.get('uploaded_ts'))}، "
                 f"وحُسبت البصمة {_fmt_ts(_now(ctx))}.")
    lines.append(f"👤 الحساب: @{meta.get('username') or _username(ctx)} — "
                 f"{meta.get('platform') or ''}، ملفات شوهدت "
                 f"{meta.get('files_seen', 0)}، JSON حُلّل "
                 f"{meta.get('json_files_parsed', 0)}.")
    lines.append("\nاحفظ البصمة خارج هاتفك؛ أي تغيير في الملخص لاحقًا "
                 "يغيّرها كليًا، فهي إثبات سلامة لا محتوى.")
    return "\n".join(lines), None


def _t47(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(47, ctx, "أرشيف"), None
    lines = _head(47, ctx)
    lines.append("🔁 مدقق اكتمال/قدم أرشيفك من بياناته الوصفية وعدّاداته:")
    meta = s.get("archive_meta") or {}
    uploaded = _ts(meta.get("uploaded_ts"))
    if uploaded:
        age_days = max(0, (_now(ctx) - uploaded) / 86400)
        freshness = ("🟢 حديث" if age_days <= 30 else
                     "🟡 بدأ يقدم" if age_days <= 90 else "🔴 قديم")
        lines.append(f"📅 عمر الملخص: {age_days:.0f} يومًا ({freshness}) — "
                     f"رُفع {_fmt_date(uploaded)}.")
        if age_days > 90:
            lines.append("صدّر أرشيفًا جديدًا؛ أدوات الأحمر تقرأ الماضي "
                         "البعيد لا حاضرك.")
    lines.append(f"🗂️ ملفات شوهدت: {meta.get('files_seen', 0)}، ملفات JSON "
                 f"حُلّلت: {meta.get('json_files_parsed', 0)}.")
    sections = [("logins", "سجل دخول"), ("devices", "أجهزة"),
                ("sessions", "جلسات"), ("apps", "تطبيقات"),
                ("advertisers", "معلنون"), ("ad_interests", "اهتمامات"),
                ("followers", "متابِعون"), ("following", "متابَعون"),
                ("posts", "منشورات"), ("comments", "تعليقات"),
                ("messages", "رسائل"), ("checkins", "حضور"),
                ("contacts_history", "جهات اتصال"),
                ("profile_changes", "تغييرات ملف")]
    present = [(k, label) for k, label in sections if _cnt(s, k) > 0]
    missing = [label for k, label in sections if _cnt(s, k) == 0]
    pct = round(len(present) / len(sections) * 100)
    lines.append(f"\n📊 اكتمال الأقسام: {len(present)}/{len(sections)} "
                 f"({pct}%) {_bar(len(present), len(sections))}")
    lines.append("حاضر: " + "، ".join(label for _k, label in present))
    if missing:
        lines.append("غائب/فارغ: " + "، ".join(missing))
        lines.append("الغائب إما فارغ فعلًا في حسابك أو لم يُختر عند "
                     "التصدير؛ عند التصدير القادم اختر الأقسام الخفيفة "
                     "المحددة في دليل القلعة كلها بصيغة JSON.")
    return "\n".join(lines), None


def _t48(ctx):
    lines = _head(48, ctx)
    lines.append("🔁 إعادة صياغة داخل قاعدة المدخلين: يُشفَّر تقريرك نفسه "
                 "(بطاقة خصوصيتك ودرجة تعرضك) بمفتاح لمرة واحدة — لا "
                 "ملفات منك تُطلب.")
    text, _exp = _privacy_card_text(ctx)
    data, passphrase_or_reason = encrypt_report(text)
    if data is None:
        lines.append(f"⚠️ تعذر التشفير: {passphrase_or_reason}")
        lines.append("تقريرك النصي متاح من الأداة 25، واحفظه في مكان آمن "
                     "حتى يعود التشفير.")
        return "\n".join(lines), None
    lines.append("🔐 تقريرك مشفر بـ AES-256-CBC مع PBKDF2 (200 ألف تكرار).")
    lines.append(f"\n🗝️ مفتاح فك التشفير — يظهر مرة واحدة فقط، انسخه الآن "
                 f"واحفظه منفصلًا عن الملف:\n`{passphrase_or_reason}`")
    lines.append("\nفك التشفير على أي جهاز فيه openssl:")
    lines.append("`openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 "
                 "-in castle2-report.enc -out report.txt`")
    lines.append("ثم أدخل المفتاح عند الطلب. من يملك الملف وحده لا يقرأ "
                 "شيئًا، ومن يملك المفتاح وحده لا يملك شيئًا.")
    doc = ("castle2-report.enc", data,
           "تقريرك مشفرًا — المفتاح في البطاقة مرة واحدة")
    return "\n".join(lines), doc


_RAW_PATTERNS = [
    ("بريد خام", re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")),
    ("IP كامل", _IP_RE),
]


def _clean_summary_copy(value, stats):
    if isinstance(value, dict):
        return {k: _clean_summary_copy(v, stats) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean_summary_copy(v, stats) for v in value]
    if isinstance(value, str):
        cleaned = value
        for label, pattern in _RAW_PATTERNS:
            def _repl(m, label=label):
                if "*" in m.group(0):
                    return m.group(0)
                stats[label] = stats.get(label, 0) + 1
                return (_mask_email(m.group(0)) if label == "بريد خام"
                        else _mask_ip(m.group(0)))
            cleaned = pattern.sub(_repl, cleaned)
        return cleaned
    return value


def _t49(ctx):
    s = _summary(ctx)
    if not s:
        return _no_archive_card(49, ctx, "ملخص أرشيف"), None
    lines = _head(49, ctx)
    lines.append("🔁 إعادة صياغة داخل قاعدة المدخلين: منظف ملخص أرشيفك "
                 "المقنّع وإثبات ما حُذف/قُنّع منه — دفعات البيانات "
                 "الوصفية عندنا هي هذا الملخص وحده، والخام حُذف بعد التحليل.")
    stats = {}
    cleaned = _clean_summary_copy(s, stats)
    total = sum(stats.values())
    if total:
        lines.append(f"\n🧹 وُجد وقُنّع {total} موضعًا خامًا تسلل للملخص:")
        lines += [f"• {label}: {count}" for label, count in stats.items()]
    else:
        lines.append("\n✅ فُحص الملخص كاملًا: لا بريد خام ولا IP كامل — "
                     "التقنيع عند التلخيص كان محكمًا، وهذا إثبات الفحص.")
    lines.append(f"📊 حجم الملخص: {len(_canonical_summary(s))} بايت، "
                 f"بصمته قبل التنظيف "
                 f"sha256:{hashlib.sha256(_canonical_summary(s)).hexdigest()[:16]}… "
                 f"وبعده "
                 f"sha256:{hashlib.sha256(_canonical_summary(cleaned)).hexdigest()[:16]}…")
    doc = ("castle2-summary-clean.json",
           json.dumps(cleaned, ensure_ascii=False, indent=1,
                      sort_keys=True).encode("utf-8"),
           "ملخص أرشيفك بعد التنظيف والفحص")
    lines.append("📎 المرفق: نسخة الملخص النظيفة JSON لمن أراد أرشفتها عنده.")
    return "\n".join(lines), doc


def _t50(ctx):
    s = _summary(ctx)
    lines = _head(50, ctx)
    if s:
        advertisers = _lst(s.get("advertisers"))
        lines.append(f"📣 {_cnt(s, 'advertisers')} معلنًا رفعوا بياناتك "
                     f"و{_cnt(s, 'ad_interests')} اهتمامًا مستنتجًا — "
                     f"الخطة تبدأ من عندهم ثم الوسطاء.")
        if advertisers:
            lines.append("أمثلة من معلنيك: " + "، ".join(advertisers[:6]))
    else:
        lines.append("لا ملخص أرشيف بعد لعدّ معلنيك؛ الخطة والروابط تعمل "
                     "من إجاباتك، وقسم التصدير المناسب: «المعلومات الإعلانية».")
    status_labels = {"done": "✅ تم", "pending": "⏳ قيد التنفيذ",
                     "none": "⬜ لم يبدأ"}
    groups = [("t50_meta", "ميتا والمعلنون"), ("t50_google", "جوجل"),
              ("t50_brokers", "وسطاء البيانات")]
    lines.append("\n📋 حالة متابعتك:")
    for key, label in groups:
        value = _ans(ctx, 50, key)
        lines.append(f"• {label}: {status_labels.get(value, 'غير مجاب بعد')}")
    lines.append("\n🗑️ خطة الحذف بروابط رسمية معروفة (نفّذ مجموعة في كل جلسة):")
    for name, url, action in _BROKERS:
        lines.append(f"• {name}: {url}\n  {action}")
    lines.append("\n⚠️ الحذف عند الوسطاء قد يستغرق أسابيع ويحتاج تأكيدًا "
                 "بالبريد؛ سجّل حالتك بالأزرار أسفل البطاقة لتتابعها هنا. "
                 "ولا تدفع لخدمات «حذف بيانات» مجهولة — الروابط الرسمية "
                 "أعلاه مجانية.")
    lines += _answers_lines(ctx, 50)
    return "\n".join(lines), None


# ── الموزّع ──────────────────────────────────────────────────────────
_HANDLERS = {
    1: _t01, 2: _t02, 3: _t03, 4: _t04, 5: _t05, 6: _t06, 7: _t07,
    8: _t08, 9: _t09, 10: _t10, 11: _t11, 12: _t12, 13: _t13,
    14: _t14, 15: _t15, 16: _t16, 17: _t17, 18: _t18, 19: _t19,
    20: _t20, 21: _t21, 22: _t22, 23: _t23, 24: _t24, 25: _t25,
    26: _t26, 27: _t27, 28: _t28, 29: _t29, 30: _t30, 31: _t31,
    32: _t32, 33: _t33, 34: _t34, 35: _t35, 36: _t36, 37: _t37,
    38: _t38, 39: _t39, 40: _t40, 41: _t41, 42: _t42, 43: _t43,
    44: _t44, 45: _t45, 46: _t46, 47: _t47, 48: _t48, 49: _t49,
    50: _t50,
}


def tool_result(no, ctx):
    """بطاقة أداة 1..50 (+ مستند اختياري) من سياق المدخلين والأزرار.

    لا استثناء يخرج منها: أي خلل داخلي يتحول لبطاقة صادقة تسميه.
    """
    ctx = ctx if isinstance(ctx, dict) else {}
    try:
        no = int(no)
    except (TypeError, ValueError):
        no = 0
    handler = _HANDLERS.get(no)
    if handler is None:
        return {"card": "⚠️ رقم أداة غير معروف في القلعة الثانية "
                        "(الأدوات 1-50).", "document": None}
    try:
        card, document = handler(ctx)
    except Exception as exc:  # صدق بدل انهيار صامت
        card = "\n".join(_head(no, ctx) + [
            f"⚠️ تعذرت هذه الأداة بخلل داخلي ({type(exc).__name__}). "
            f"بياناتك سليمة؛ جرّب أداة أخرى وأبلغ المشرف برقم الأداة {no}."])
        document = None
    card = _scrub(str(card))
    if document is not None:
        filename, data, caption = document
        if not isinstance(data, (bytes, bytearray)) or not data:
            document = None
        else:
            document = (str(filename), bytes(data), _scrub(str(caption)))
    return {"card": card, "document": document}
