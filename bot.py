#!/usr/bin/env python3
"""
CYBER SECURITY AI AGENT - Telegram Bot
======================================
Telegram front-end for the existing Next.js + FastAPI engine project.

Design (mirrors the web app's safety model in docs/ADMIN-APPROVAL.md):
- Anyone who can open the bot may *submit* a scan request (public IPv4 only).
- Nothing is scanned on submission. Every request stays `pending`.
- Only the admin (ADMIN_TELEGRAM_ID) can approve/reject, via inline buttons.
- On approval the bot mints a short-lived, IP-bound HMAC permit in exactly
  the format the engine verifies (engine/main.py: valid_dynamic_permit),
  then calls the engine's /scans/intel endpoint with the bearer token.
- The engine remains the final guard: AUTHORIZED_CIDRS allowlist, global-IP
  check, bounded Nmap profile (top 10-100 TCP ports, no NSE/exploits).

Stdlib only: no pip installs needed. Config comes from environment variables
(see .env.example). Secrets are never hard-coded and never logged.
"""
import base64
import datetime
import hashlib
import hmac
import html
import html.parser
import http.client
import ipaddress
import json
import os
import random
import re
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid

# ---------------------------------------------------------------- config
TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
ADMIN_ID = int(os.environ.get("ADMIN_TELEGRAM_ID", "0") or 0)
ENGINE_URL = os.environ.get("ENGINE_URL", "").rstrip("/")
ENGINE_TOKEN = os.environ.get("ENGINE_API_TOKEN", "")
PERMIT_SECRET = os.environ.get("SCAN_APPROVAL_SECRET", "")
DB_PATH = os.environ.get("BOT_DB_PATH", os.path.join(os.path.dirname(__file__), "bot.db"))
# v12.28 (D1): when DATABASE_URL is set (owner pastes the Supabase
# session-pooler string into the service env himself), the storage
# layer uses Postgres; otherwise the local sqlite file above, exactly
# as before. The value itself is a secret: never logged anywhere.
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
APPROVAL_TTL_HOURS = 24          # same as the web workflow
PERMIT_TTL_MS = 5 * 60 * 1000    # permit is minted at scan time, short-lived
BOT_MODE = os.environ.get("BOT_MODE", "poll").strip().lower()
WEBHOOK_BASE = os.environ.get("WEBHOOK_BASE", "").rstrip("/")
BOT_VERSION = "v12.51"

CATALOG_NOTE = (
    "الموصّلات الجاهزة فعلياً: (1) فحص IP: Nmap محدود + استخبارات IP سلبية، "
    "بملفي منافذ يختارهما طالب الفحص قبل الاعتماد ويُربطان في تصريح "
    "الأدمن: ⚡ سريع (أهم 100 منفذ) أو 🔬 موسّع (أهم 1000 منفذ بمهلة "
    "قصوى 300 ثانية تُعلن نتيجتها بصدق إن انتهت). "
    "(2) فحص موقع شامل: كشف ثغرات Nuclei بقوالب مقيدة + فحص TLS عميق + "
    "ترويسات أمان HTTP + سجلات DNS. "
    "(3) فحص موقع عميق: قوالب CVE الكاملة على دفعات + زحف Katana لاكتشاف "
    "الصفحات والروابط + بحث ساكن عن أصل الخادم خلف Cloudflare + فحص اختياري "
    "بجلسة حساب اختبار. "
    "(4) فحص خادم الأصل مباشرة بهوية الموقع + بصمة مرور متفق عليها لعبور "
    "جدران الحماية بتصريح المالك. "
    "(5) بطاقة حساب تيليجرام: بطاقة معلومات عامة لأي حساب أو قناة أو مجموعة "
    "عامة (الاسم والنوع وعدد الأعضاء والوصف العام + تقدير تقريبي لتاريخ "
    "الإنشاء من نطاق المعرف الرقمي) — بيانات منشورة علناً فقط. ومع تفعيل "
    "البحث العميق (حساب تيليجرام مخصص): الرقم الرقمي لأي معرف عام + علامات "
    "تيليجرام الرسمية (موثّق/احتيالي/مزيّف) + عدد صور الملف ومجموعة النقاش "
    "المرتبطة بالقناة. "
    "(6) بطاقة رقم هاتف: بيانات الترقيم العالمية لأي رقم بالصيغة الدولية "
    "(الدولة والمشغّل المسجل لنطاق الرقم ونوع الخط والصلاحية) + الحسابات "
    "العامة المرتبطة بالرقم: تيليجرام عبر اكتشافه الرسمي (يظهر فقط من سمح "
    "بالعثور عليه برقمه في إعداداته)؛ واتساب وسيغنال لا يوفران تحققاً "
    "عاماً موثوقاً من الأرقام فلا تُعرض لهما نتائج مختلقة. "
    "(7) تقييم شامل لمنظومة (EASM): من نطاق واحد — اكتشاف ساكن للنطاقات "
    "الفرعية، فحص منافذ لأهم الخوادم، تقييم ويب (Nuclei + TLS + ترويسات) "
    "لأهم المواقع الحية، بصمات تقنية، تدقيق أمان بريد (SPF/DKIM/DMARC)، "
    "ودرجة أمان موحدة 0-100 بخصومات معلنة الأسباب وأولويات إصلاح. "
    "(8) فحص موحّد: طلب واحد يجمع نطاقاً + رابط متجر (بطاقة التطبيق "
    "العامة من صفحته) + ملف APK أو رابطه المباشر، باعتماد واحد "
    "وتقرير مدمج واحد ودرجة موحّدة (منظومة ٦٠٪ + تطبيق ٤٠٪). "
    "(9) تحليل تطبيق أندرويد ثابت (ضمن الفحص الموحّد): هوية وصلاحيات "
    "خطيرة ومكوّنات مكشوفة وأعلام خطرة (تصحيح/HTTP واضح/نسخ احتياطي) "
    "وأنماط أسرار مدمجة وروابط ومكتبات وشهادة توقيع — بلا تثبيت أو "
    "تشغيل، وبتصريح مرتبط ببصمة SHA-256 للملف نفسه. "
    "(10) فحص تبعيات مشروع (SCA): ملف قفل تبعيات "
    "(requirements.txt/Pipfile.lock/package-lock.json/yarn.lock/go.mod/"
    "Gemfile.lock/composer.lock) يُطابَق مع OSV.dev — ثغرات معروفة "
    "بدرجات CVSS وأول إصدار مُصلِح، وبتصريح مرتبط ببصمة الملف. "
    "وداخل التقييم الشامل أيضاً: كشف استيلاء النطاقات الفرعية، تدقيق "
    "DNS عميق (AXFR/DNSSEC/CAA)، فحص API وGraphQL، تعدين JavaScript، "
    "وكشف التخزين السحابي المكشوف (S3/GCS/Azure). ويدعم التقييم الشامل "
    "بصمة مرور اختيارية (ترويسة تعريف تُرفق بكل طلباته إلى مضيفي الهدف "
    "— كما تشترط برامج المكافآت)، وينبّه تلقائياً عند اكتشاف Wildcard "
    "DNS حتى لا تُقرأ أسماء الصدى كخدمات حقيقية. "
    "(11) بحث عميق موحّد في أي عنوان IP (بطاقة فورية): منظمة وASN "
    "وبادئة معلنة وظهور توجيه BGP وأول ظهور مسجل وتوقيع RPKI، اسم "
    "عكسي PTR، تسجيل ملكية RDAP وبريد الإساءة، انكشاف العنوان في "
    "فهرس Shodan (منافذ وخدمات بإصداراتها وثغرات مرتبطة بها)، فحص "
    "قوائم تهديد عامة (Feodo C2 وSSLBL وblocklist.de وSpamhaus "
    "DROP)، مؤشرات تصنيف (Tor من القائمة الرسمية، بروكسي/استضافة/"
    "جوال من ip-api، وGreyNoise)، نطاقات مستضافة على العنوان، "
    "وسمعة بريد DNSBL — استخبارات سلبية من سجلّات عامة فقط، بلا أي "
    "فحص نشط (الفحص المباشر يبقى بموافقة الأدمن). "
    "(12) ركن التدريب: أدلة إرشادية لمسارات ألعاب OverTheWire "
    "التعليمية العامة — Bandit لمهارات لينكس وسطر الأوامر (مستويات "
    "٠–٩)، وNatas لأساسيات أمن الويب، وKrypton لأساسيات التشفير "
    "الكلاسيكي: هدف كل مستوى ومفهومه والأوامر الجديرة بالتعلّم + "
    "تتبّع تقدّم لكل لعبة يُصرّح به المستخدم بنفسه — إرشاد ومحتوى "
    "فقط: البوت لا يتصل بخوادم الألعاب ولا ينفّذ أي أمر ولا يطلب "
    "أو يخزّن أي كلمة مرور (تظهر فقط بيانات الدخول العامة التي "
    "ينشرها OverTheWire نفسه لبداية كل لعبة). "
    "(13) مكتبة الأوامر: مرجع عربي قابل للتصفّح في ست فئات "
    "(ملفات ومجلدات، عرض النصوص، بحث وتصفية، شبكات واتصال، ضغط "
    "وترميز، صلاحيات ونظام) — لكل أمر شرح مبسّط ومثال حيّ وتنبيه "
    "عند الحاجة، محتوى ثابت فقط بلا أي تنفيذ. "
    "(14) بطاقة تقدّمي: ملخص المستخدم من سجلات البوت المحفوظة "
    "فقط — تقدّمه في ألعاب التدريب وعدد طلبات فحصه وحالاتها "
    "وتاريخ أول طلب — بلا أي أرقام مختلقة. "
    "(15) بطاقة نطاق فورية: لأي نطاق من السجلّات العامة فقط — "
    "بيانات التسجيل RDAP (المسجّل وتاريخا الإنشاء والانتهاء "
    "والحالة)، صورة DNS عبر DNS-over-HTTPS (A/AAAA/NS/MX/SOA/CAA)، "
    "ملخّص أمان البريد، وأساسيات شهادة TLS من سجلّات شفافية "
    "crt.sh — بلا أي اتصال بالموقع نفسه، وفشل أي مصدر يُعلن كما "
    "هو ولا يُستبدل بتخمين. "
    "(16) تدقيق بريد مستقل: لأي نطاق من DNS العام عبر DoH — "
    "خوادم MX، سجل SPF بحكم واضح (غائب/خطير ‎+all/لين/صارم)، "
    "DMARC وسياسته ونسبة تطبيقه، مفاتيح DKIM بين المحددات "
    "الشائعة (مع تنبيه أن الغياب من القائمة ليس نفياً قاطعاً)، "
    "وMTA-STS/TLS-RPT، وحكم عام ختامي. "
    "(17) بطاقة TLS عميقة: قياس نشط خفيف ومحدود (حفنة مصافحات TLS "
    "مهذّبة بمهلات صارمة) لإعدادات TLS العامة لأي مضيف: البروتوكولات "
    "المفعّلة (1.0–1.3)، التشفير المتفاوَض عليه، تفاصيل الشهادة "
    "(المصدِر والأسماء البديلة والصلاحية وحجم المفتاح والتوقيع "
    "الذاتي وتطابق الاسم)، حالة سلسلة الثقة، وجود HSTS، ودرجة "
    "حرفية من A+ إلى F بقواعد معلنة في الشيفرة — وكل بند يتعذّر "
    "قياسه يُعلَن «تعذّر الفحص» ولا يُخمَّن أبداً. "
    "(18) بصمة التقنيات: زيارة واحدة مهذّبة لصفحة الموقع العامة: "
    "الخادم، نظام إدارة المحتوى (والإصدار فقط إن كان معلناً في "
    "الصفحة نفسها)، الأطر ولغات البرمجة، مكتبات JavaScript، أدوات "
    "التحليل والتتبّع، وشبكات CDN — كل كشف موسوم بنوع دليله "
    "(ترويسة/وسم تعريف/مسار/كوكيز)، وغياب الدليل لا يعني غياب "
    "التقنية. "
    "(19) محلّل JWT محلي: فكّ ترميز أي رمز JWT يلصقه المستخدم "
    "وتدقيقه محلياً بالكامل (الخوارزمية، المُصدِر والجمهور، أزمنة "
    "الإصدار والانتهاء وحالتها الحية، وأسماء حقول حساسة) — بلا أي "
    "اتصال شبكي وبلا محاولة كسر أو تزوير، والرمز لا يُخزَّن ولا "
    "يُسجَّل ولا يظهر في أي رد إلا مقنّعاً. ومن v12.32 تدقيق جنائي: "
    "مطابقة توقيع HMAC بقاموس صغير (57) من الأسرار الشائعة "
    "المنشورة فقط — المطابقة إثبات ضعف، وعدمها لا يعني قوة — "
    "وتنبيهات kid وjku/x5u. "
    "(20) منهج الفهم والحماية (داخل ركن التدريب): ثمانية دروس "
    "عربية، واحد لكل عائلة هجومية كبرى (التصيّد، هجمات كلمات "
    "المرور، سرقة الاعتماد واختطاف الجلسات، التنصّت والرجل في "
    "الوسط، حقن الويب، تجاوز ضوابط الوصول، تصعيد الصلاحيات، "
    "الأنفاق والتمحور)، وكل درس بأربع طبقات: سيناريو آلية "
    "الهجوم مرحلة بمرحلة على مستوى المفهوم والبروتوكول، وما "
    "يراه المدافع من مؤشرات وسجلّات، والحماية العملية "
    "والتحصين (وأوامر الكشف والإدارة الدفاعية مكتوبة كاملة)، "
    "وأين يتدرّب الطالب بيديه في المختبرات المشروعة — بلا أي "
    "تعليمات تشغيل هجومية أو أوامر أدوات هجوم أو حمولات، "
    "والتقدّم فيها بالترتيب 1–8 يُصرّح به الطالب بنفسه. "
    "(21) كشف تسرّب المفاتيح: فحص محدود للملفات العامة المنشورة "
    "لأي موقع — الصفحة الرئيسية وملفات JS المرتبطة بها على المضيف "
    "نفسه فقط (15 ملفاً كحدّ أقصى) — بحثاً عن أنماط أسرار مكشوفة "
    "بخمسٍ وعشرين عائلة أنماط معلنة: مفاتيح AWS وGoogle/Firebase "
    "وStripe وGitHub وSlack وSendGrid وTwilio وMailgun، المفاتيح "
    "الخاصة، رموز JWT، روابط قواعد البيانات ببيانات اعتماد، "
    "وبيانات Authorization والأسرار المثبّتة في الكود، وسلاسل "
    "اتصال Azure وحسابات خدمة GCP ورموز npm وPyPI وHeroku "
    "وDigitalOcean وCloudflare وVault ومفاتيح age وبيانات "
    "الاعتماد داخل الروابط — مع "
    "استبعاد القيم النائبة (example/dummy/your-/test…) بقاعدة "
    "مفروضة بالاختبارات. ومنذ v12.16 تُجلب أيضاً خرائط مصدر "
    "ملفات JS على المضيف نفسه (حتى ~2MB للخريطة) ويُفحص الكود "
    "المصدري المسترجع منها بالعائلات نفسها — وخريطة تحمل "
    "محتوى مصدرياً نتيجة بحدّ ذاتها لأنها تنشر الكود الأصلي "
    "كاملاً. ومنذ v12.17 تُفحص أيضاً حتى 8 سكربتات خارجية "
    "تحمّلها الصفحة من مضيفات أخرى (وخرائط مصدرها)، ونتائجها "
    "تحت عنوان «من ملفات خارجية» وكل نتيجة باسم مضيف ملفها — "
    "إسناداً صادقاً: التسرّب في ملف المزوّد الذي تستدعيه "
    "الصفحة لا في ملفات الموقع نفسه. كشف فقط: البوت لا "
    "يجرّب أي مفتاح ولا "
    "يستخدمه ولا يتحقّق من صلاحيته، والقيم لا تظهر إلا مقنّعة "
    "(أول 4 + آخر 4) ولا تُخزَّن ولا تُسجَّل أبداً. "
    "(22) تسرّبات GitHub العامة: بحث في فهارس كود عامة مفتوحة "
    "(Sourcegraph وgrep.app) عن أي نطاق — النطاق وحده ومقترناً "
    "بكلمات سرّية (api_key وsecret وpassword وtoken وconfig)، "
    "بحدّ أقصى ستة استعلامات لكل مصدر وعشرين نتيجة — كل نتيجة "
    "بمستودعها وملفها وسطرها، والأسرار المطابقة لأنماط كشف "
    "التسرّب (نفس عائلات البند 21) تظهر مقنّعة فقط (أول 4 + "
    "آخر 4) ولا تُخزَّن ولا تُجرَّب، ومقتطفات الكود الخام لا "
    "تُعرض أبداً. بحث GitHub الرسمي في الكود يتطلب مصادقة ولا "
    "يستخدم البوت أي رمز وصول شخصي — مستودعات GitHub العامة "
    "مشمولة عبر فهرس Sourcegraph العام لها، وفشل أي مصدر "
    "يُعلن كما هو ولا تُختلق نتائج. "
    "(23) بطاقة الترويسات وCORS/CSP العميقة: تحليل الردّ "
    "الحقيقي لأي موقع — سياسة CSP مفكّكة توجيهاً توجيهاً "
    "(unsafe-inline وunsafe-eval والنجوم وdata: والغياب)، "
    "ثلاثة مجسّات CORS مهذّبة بترويسة Origin (نطاق غريب وأصل "
    "فارغ ونطاق فرعي) تكشف الانعكاس والاعتماد مع النجمة، "
    "HSTS وX-Content-Type-Options وX-Frame-Options "
    "وReferrer-Policy وPermissions-Policy وترويسات العزل، "
    "وتدقيق أعلام كل كوكي (Secure وHttpOnly وSameSite — "
    "الأسماء فقط، القيم لا تُقرأ أبداً) — ودرجة حرفية A+ "
    "إلى F بقواعد سقف معلنة في الشيفرة، وكل مجسّ يفشل يُعلن "
    "«تعذّر الفحص» ولا يُخمَّن. "
    "(24) محلّل PCAP: تحليل محلي خالص (مكتبة قياسية فقط، بلا "
    "أدوات خارجية) لملف التقاط شبكة ‎.pcap/.pcapng‎ حتى "
    "‎15MB‎: عدد الحزم ومدتها وحجمها، توزيع البروتوكولات "
    "(TCP/UDP/ICMP)، أكثر العناوين حديثاً وأكثر منافذ "
    "الوجهة، استعلامات DNS الفريدة، مضيفات وطرائق HTTP بنص "
    "صريح، وأسماء خوادم TLS من ‎SNI‎ في ‎ClientHello‎ — "
    "ومؤشرات وصفية موسومة صراحة أنها ليست أحكاماً (بروتوكولات "
    "نص صريح كـFTP وTelnet، مصادقة ‎HTTP Basic‎، نسبة ‎HTTP‎ "
    "غير المشفّر، كثرة العناوين الخارجية). الملف يُحلَّل في "
    "الذاكرة ويُحذف فوراً: لا يُخزَّن ولا يُرفع لأي طرف ولا "
    "يُسجَّل، والملفات التالفة أو غير المدعومة تُرفض برسالة "
    "صادقة. "
    "(25) كشف الملفات الحساسة المكشوفة: جسّ محدود لـ48 مسار "
    "انكشاف معروفاً على مضيف واحد (‎.env‎ و‎.git‎ و‎.svn‎ "
    "و‎.hg‎ ونسخ احتياطية ‎zip/tar.gz/SQL‎ ونسخ إعدادات ‎PHP‎ "
    "احتياطية و‎phpinfo‎ وحالة الخادم وبيانات اعتماد ‎AWS‎ "
    "وملفات سجلّات)، يُقاس أولاً ضدّ خطّ أساس ‎soft-404‎ من "
    "مسار وهمي عشوائي: لا يُعلَن «مكشوف مؤكد» إلا بتوقيع "
    "محتوى حقيقي (بصمة أرشيف، صيغة ‎.env‎/‎Git‎، أو نمط سرّي "
    "من عائلات البند 21 مقنّعاً)، والردّ ‎200‎ المختلف بلا "
    "توقيع يُوسم «يُشتبه» بثقة منخفضة صراحة، والمطابق لخطّ "
    "الأساس ليس مكشوفاً. حدّ قراءة ‎64KB‎ لكل ردّ، والتحويل "
    "خارج المضيف يُبطل الجسّ، ولا يُستخدَم أي سرّ ولا "
    "يُخزَّن. ومنذ v12.34 مجموعتان إضافيتان بنفس الانضباط "
    "(المجموع 70 مساراً): 13 مسار لوحات دخول لا تُؤكَّد إلا "
    "بنموذج دخول حقيقي في الصفحة (حقل كلمة مرور + علامة "
    "دخول) وتُعرض وضعاً لا اختراقاً، و9 مسارات فهرسة "
    "مجلدات لا تُؤكَّد إلا بتوقيع فهرسة تلقائية (Index of) "
    "مع عدّ العناصر الظاهرة و5 أسماء كحدّ أقصى — وهاتان "
    "المجموعتان توقيع أو لا شيء: الردّ 200 العادي عندهما "
    "ليس حتى «يُشتبه». ومنذ v12.36 تُشتقّ أيضاً نسخ "
    "احتياطية من اسم المضيف نفسه (حتى 16 مرشّحاً: "
    "‏<label>.zip/.tar.gz/.sql/.bak و<domain>.zip "
    "وwww.zip وbackup-<label>.zip… مكرّرات الجداول "
    "الثابتة محذوفة) بنفس توقيعات المحتوى — وملف "
    "‎.DS_Store‎ لم يعد بصمة فقط: محلّل بنيوي مصغّر "
    "لصيغة buddy allocator يقرأ أسماء الملفات "
    "والمجلدات التي يكشفها (حتى 30 اسماً)، وتعذّر "
    "القراءة يُعلَن صراحة لا يُخفى. "
    "(26) كشف تسرّب الأرشيف: بحث في فهرس ‎CDX‎ لأرشيف "
    "الإنترنت (‎web.archive.org‎) عن ملفات النطاق المؤرشفة "
    "من أنواع ‎JS/JSON/.env‎ (استعلام عام مُجمَّع لكل "
    "رابط + استعلام ‎.env‎ موجّه بتاريخ كامل، حتى 25 "
    "ملفاً)، تُحسَم أحدث نسخة معروفة لكل ملف عبر خدمة "
    "التوافر، وتُجلب بصيغتها الخام (‎id_‎) وتُفحص بعائلات "
    "أنماط البند 21 نفسها — كل نتيجة بملفها الأصلي وتاريخ "
    "نسختها المؤرشفة وسطرها وقيمتها المقنّعة فقط. التغطية "
    "جزئية بطبيعتها ومصرّح بها، وتعذّر الوصول إلى الأرشيف "
    "يُعلن صراحة ولا تُختلق نتائج، وأي سرّ مؤرشف يجب "
    "تدويره لأن حذف الملف الحيّ لا يمحو الأرشيف. ومنذ "
    "v12.20 تؤرّخ كل نتيجة بـ«أول ظهور علني معروف» — "
    "أقدم نسخة للملف نفسه في الفهرس وعمر الانكشاف منذها "
    "بأشهره — في البطاقة وفي قسم الأرشيف من التقرير "
    "الشامل، وما تعذّر تأريخه يُحصى ويُعرض بلا تاريخ. "
    "(27) تقرير الانكشاف الشامل: من نطاق واحد — اكتشاف "
    "النطاقات الفرعية من سجلّات الشهادات (المضيف الرئيسي + "
    "حتى 8 فرعية بأولوية معلنة)، وعلى كل مضيف: كشف مفاتيح "
    "(البند 21 بخمسٍ وعشرين عائلة) وملفات مكشوفة (البند 25 "
    "بـ48 مساراً) وترويسات وCORS/CSP (البند 23)، وعلى "
    "الرئيسي أيضاً: تسرّبات GitHub (22) والأرشيف (26) وقياس "
    "TLS العميق (17) وبصمة التقنيات (18) وتدقيق البريد "
    "(16) — وأقسام مدمجة (v12.15): حكم ملكية وسمعة للعنوان "
    "الأول لكل مضيف، وكشف استيلاء النطاقات الفرعية ببصمات "
    "المزوّدات وتوقيعات «غير مُدّعى» (كشف فقط — لا حجز "
    "أبداً)، وفحص أسرار في سجلّات TXT (رموز تحقق الملكية "
    "ليست أسراراً وتُصنَّف كما هي) مع تنبيهات انتهاء "
    "الشهادات، وسمعة النطاق الرئيسي في قوائم الحظر "
    "Spamhaus DBL وSURBL وURIBL باستعلامات DNS حقيقية "
    "(رفض القائمة عبر المحلّل العام يُعلَن «تعذّر "
    "الاستعلام» ولا يُقرأ نظافةً) — تقرير واحد موحّد "
    "بدرجة انكشاف /100 بقواعد خصم "
    "وسقوف فئات معلنة في متن التقرير نفسه، والنتائج مرتبة "
    "بالخطورة عبر كل المضيفات، وكل مكوّن يتعذّر يُستبعد من "
    "الدرجة ويُذكَر باسمه صراحة ولا يُملأ مكانه بصفر. "
    "(28) تسرّب الأخطاء: ثلاثة مجسّات GET مهذّبة (الرئيسية "
    "+ مسار غير موجود عشوائي + معامل مصفوفة ?a[]=1) "
    "تُنقَّب ردودها الحقيقية عن توقيعات إفصاح معلومات: "
    "تتبّعات استثناء (Python وPHP وJava و.NET وNode) "
    "ورسائل أخطاء SQL (MySQL وPostgreSQL وSQL Server "
    "وOracle) وصفحات تصحيح (Django DEBUG ومصحّح Werkzeug "
    "وLaravel/Whoops وRails — رصد نصّي فقط، لا تفاعل مع "
    "أي وحدة تحكّم تصحيح أبداً) ومسارات ملفات داخلية "
    "مطلقة ولافتات إصدار مفصّلة في أجساد الأخطاء، وكل "
    "نتيجة بخطورتها وإصلاحها؛ وصفحة خطأ مخصّصة بلا توقيع "
    "نظيفة كما هي — وقسمها مدمج في تقرير الانكشاف (27) "
    "للمضيف الرئيسي بسقف فئة 20. "
    "(29) أسرار أسماء النطاقات (قسم داخل تقرير الانكشاف "
    "27 فقط): تُفحص وسوم كل اسم مضيف مكتشف بأنماط الأسرار "
    "الخمس والعشرين وبحدس شكل الرمز (وسم سداسي/عشوائي "
    "طويل ≥20 حرفاً بخلط حروف وأرقام، أو مفردة اعتماد "
    "بجانب سلسلة طويلة) — لأن الأسماء علنية في سجلّات "
    "الشهادات فالسرّ داخل اسم مضيف مكشوف بحكم البناء؛ "
    "النتائج ضمن فئة الأسرار في الدرجة، والوسم المطابق "
    "مقنّع دائماً ولا يظهر كاملاً أبداً، والأسماء البشرية "
    "العادية (api وmail وdev) صامتة بالتصميم. "
    "(30) كاشف الروابط المشبوهة: لأي رابط يلصقه المستخدم "
    "— فكّ سلسلة تحويلاته حتى الوجهة النهائية (حتى 8 "
    "قفزات، ترويسات فقط: البوت لا يفتح الصفحة ولا ينفّذ "
    "محتواها أبداً)، وتحليل خداع الاسم ساكناً (تشابه مع "
    "علامات كبرى موثّقة بما فيه التبديلات الرقمية "
    "والمسافة الكتابية، حروف Punycode ومزج الأبجديات، "
    "حيلة @ داخل العنوان، عناوين IP حرفية، خدمات "
    "الاختصار، كلمات طُعم في النطاقات الفرعية، والامتدادات "
    "الرخيصة مجتمعةً مع علامات أخرى)، وعمر النطاق النهائي "
    "من RDAP، ومصافحة TLS خفيفة، وسمعة النطاق في قوائم "
    "الحظر الثلاث (نفس آلية البند 27) — حكم واحد "
    "(🟢/🟡/🔴) بأسبابه المقاسة سطرًا سطرًا وتذييل صدق "
    "ثابت: الحكم من علامات قابلة للقياس فقط، والنظيف "
    "ظاهرياً قد يخفي محتوى ضاراً لا يُرى بلا فتح كامل. "
    "(31) محلّل رسائل الاحتيال: تحليل محلي خالص لنصّ "
    "رسالة يلصقه المستخدم — لا يغادر النصّ جهاز البوت "
    "ولا يُخزَّن ولا تُفتح أي روابط فيه (تُحلَّل ساكناً "
    "بآلية البند 30 فقط): عائلات علامات هندسة اجتماعية "
    "بأوزان معلنة في الشيفرة (طلب رمز/كلمة مرور 4، "
    "ادّعاء جهة رسمية أو مالية 3، إغراء بجائزة 3، دفع "
    "عبر قناة شخصية 3، ضغط واستعجال 2، دفع لاتصال برقم "
    "الرسالة 2، ورابط بخداع بنيوي حتى 4) بمعجمين عربي "
    "وإنجليزي موثّقين، وكل علامة مقتبسة بنصّها الحرفي "
    "مع شرحها، ودرجة وحكم (🟢/🟡/🔴)، وكتلة «ماذا "
    "تفعل» ثابتة، وتذييل صدق: علامات لغوية وسلوكية "
    "فقط — النظيف ليس ضماناً والموسوم ليس إدانة "
    "نهائية. "
    "(32) كشف اختراق كلمات المرور: فحص كلمة يرسلها "
    "المستخدم في تدفّق مخصص عبر قاعدة Have I Been "
    "Pwned بتقنية k-anonymity: بصمة SHA-1 تُحسب محلياً "
    "ولا يغادر جهاز البوت إلا أول 5 أحرف منها، ومطابقة "
    "الباقي محلية — وقواعد صارمة مختبَرة آلياً: الكلمة "
    "لا تُسجَّل ولا تُخزَّن ولا تظهر في أي ردّ أبداً، "
    "وإدخالات الحشو (عدّاد 0) ليست نتائج، والتوجيه "
    "والحكم كلاهما يأمران المستخدم بحذف رسالته، "
    "وتعذّر الوصول إلى القاعدة يُعلَن «لا حكم» ولا "
    "يُخمَّن. الحكم عند الظهور: ظهرت N مرة + تغيير "
    "فوري في كل مكان؛ وعند الغياب تنبيه أن الغياب من "
    "القاعدة لا يعني القوة. "
    "(33) الذاكرة الدائمة (D1): طبقة تخزين البوت نفسها "
    "صارت تعمل بواجهتين بالسلوك ذاته تماماً — قاعدة "
    "Postgres دائمة (Supabase، باتصال مجمّع الجلسات) حين "
    "يضبط مالك البوت متغيّر DATABASE_URL في بيئة الخدمة "
    "بنفسه، أو الملف المحلي المؤقت كما كان قبلاً عند غياب "
    "المتغيّر أو تعذّر الاتصال (مع تنبيه صريح في السجلّ "
    "وسطر حالة يراه المشرف في بطاقة تقدّمه). الجداول "
    "والأعمدة والمعاني مطابقة 1:1 بين الواجهتين، والبيانات "
    "المحلية القديمة لا تُرحَّل (قاعدة مؤقتة قد تكون فارغة "
    "أصلاً). كلمة مرور القاعدة لا تعيش إلا داخل قيمة "
    "المتغيّر التي لصقها المالك بيده، وتدويرها = تحديث "
    "المتغيّر وإعادة النشر. وهذه هي البنية التي ستُبنى "
    "عليها لاحقاً أدوات الرادار والدرع ولوحات الشرف — "
    "ليست جزءاً من هذه النسخة. "
    "(34) شهادات الشبح: إحصاء جهات إصدار شهادات "
    "النطاق من سجلّات الشفافية العامة (عدد الشهادات "
    "لكل جهة وأقرب/أحدث إصدار والأسماء المغطّاة)، ثم "
    "قياس حلّ الأسماء المغطّاة في DNS اليوم (حتى 25 "
    "اسماً عبر DNS-over-HTTPS بسجلّات A/AAAA/CNAME): "
    "الاسم الذي صدرت له شهادة ولم يعد يحلّ «اسم شبح» "
    "يُعرض بجهة إصدار آخر شهاداته وتاريخ صدورها، "
    "والشهادة ما زالت ضمن صلاحيتها لاسم ميت تُميَّز "
    "🔴 كخطر حقيقي يستحق الإلغاء، وفشل استعلام DNS "
    "«تعذّر تحقق» لا يُحكم به على أي اسم. "
    "(35) واجهات الزومبي: أجيال واجهات API من "
    "خريطة الكود المنشور (v12.29) مجمّعة بالعائلة "
    "والإصدار؛ وحين تتعايش نسختان لعائلة واحدة "
    "تُجسّ جذور الإصدارات الأقدم فقط (GET واحد لكل "
    "جذر، حتى 4): جذر يجيب بغير 404/410 «زومبي» "
    "🟡 — حقيقة صيانة تستحق المراجعة لأن الإصدارات "
    "القديمة تفوتها إصلاحات الأحدث، لا حكم ثغرة؛ "
    "و404/410 «ميت فعلاً»، وفشل الاتصال «تعذّر "
    "قياسه» لا يُحكم به. قسم أيضاً في تقرير "
    "الانكشاف الشامل للمضيف الرئيسي. "
    "(36) ظلال DNS: ثلاثة فحوص على أسماء النطاق "
    "في شهاداته العامة (حتى 25 اسماً): مضيفات شبح "
    "لا تحلّ في DNS اليوم، وسجلات CNAME معلّقة "
    "هدفها غير موجود أصلاً (NXDOMAIN أو بلا عنوان "
    "— مكمّلة لفحص الاستيلاء الذي يسأل عن الادّعاء "
    "لا الوجود)، وأسماء تحلّ إلى عناوين خاصة/داخلية "
    "في DNS عام (تسريب بنية). حكم الموت يشترط "
    "دليل حالة DNS، وفشل الاستعلام «تعذّر تحقق» "
    "لا يُحكم به. بطاقة مستقلة وأقسام في تقرير "
    "الانكشاف الشامل. "
    "(37) أرشيف لم يمت: روابط مؤرشفة في أرشيف "
    "الإنترنت من أنواع حسّاسة موثّقة (ملفات بيئة "
    "وإعدادات، نسخ احتياطية وتفريغات، مستندات "
    "وجداول، مادة مفاتيح، صفحات دخول/إدارة) تُفحص "
    "حيّاً واحداً واحداً (حتى 15): مؤرشفة وحيّها "
    "يجيب 404/410 = «ماتت حيّة وبقيت مؤرشفة» "
    "بتاريخ أرشفتها وخط إصلاح صادق (الإزالة تُطلب "
    "من archive.org نفسه)؛ والحيّ 200 لا يُدرج، "
    "وتعذّر الوصول «تعذّر تحقق» يُحصى ولا يُحكم "
    "به. المحتوى والأسرار اختصاص /archive، وإن "
    "سبق رصد سرّ في نسخة يُشار إليه بلا إعادة "
    "قيم. بطاقة مستقلة وقسم في تقرير الانكشاف. "
    "(38) المقبرة الرقمية: تقرير عائلة «شبح "
    "الظل» الموحّد لنطاق واحد — يجمع قياسات "
    "شهادات الشبح وواجهات الزومبي وظلال DNS "
    "وأرشيف لم يمت (كل قسم بأدلّة عائلته "
    "نفسها، وشهادات crt.sh تُجلب مرة واحدة "
    "وجالب DNS واحد بذاكرة يغذّي المستهلِكَين) "
    "في تقرير واحد بـ«درجة ظل» /100 قواعدها "
    "منشورة: تبدأ من 100؛ شبح بشهادة حية −10 "
    "(سقف 40)، سجلّ معلّق −5 (20)، زومبي −5 "
    "(20)، مؤرشف لم يمت −5 (−10 بسرّ، سقف 20)، "
    "شبح عادي −2 (10)، عنوان خاص بعام −2 "
    "(10)؛ الأشباح تُحسب مرة واحدة عبر "
    "المصدرين، والمكوّن المتعذّر يُستبعد "
    "ويُسمّى وتُوسم الدرجة «من المكوّنات "
    "المكتملة فقط». ويُختم بقائمة «أول ما "
    "يُدفن» مرتبة بالقاعدة من النتائج نفسها: "
    "شهادات حية لأموات ← سجلات معلّقة ← "
    "أرشيف حسّاس ← زومبي ← أشباح ← عناوين "
    "خاصة. "
    "بقية أدوات الكتالوج في المشروع الأصلي "
    "(ZAP الكامل، Trivy، YARA وغيرها) ما زالت «مخططاً لها» ولم تُبنَ بعد — "
    "(39) تقرير PDF للعميل: تقرير الانكشاف الشامل نفسه "
    "(البند 27) مولّداً كملف PDF منسّق بخط عربي مضمّن "
    "ويصلك مستنداً: كتلة عنوان (النطاق والتاريخ والدرجة "
    "بقواعدها المعلنة وحاشية «من المكوّنات المكتملة فقط» "
    "عند الجزئية)، والنتائج مجمّعة بالخطورة مع المضيف "
    "والمصدر والدليل المقنّع والإصلاح، والمكوّنات "
    "المتعذّرة مذكورة باسمها وأخطائها، وملاحظات الصدق "
    "محفوظة بنصّها — الملف عرضٌ للقياس نفسه لا قياس "
    "جديد، فلا يُجمَّل ولا يُحذف منه تعذّر. "
    "(40) شجرة عائلة النطاق: صورة نسب كاملة لنطاق "
    "من جلب crt.sh واحد — كل اسم صدرت له شهادة تحته "
    "عبر الزمن (حتى 60 اسماً مع إعلان القصّ، الأقدم "
    "أولاً ومجموعة بسنة أول ظهور) مع أول شهادة وآخر "
    "شهادة وجهات الإصدار لكل اسم من سجلّات الشفافية "
    "نفسها، وحالة اليوم لما حتى 25 اسماً بالأقدمية "
    "بقاعدة حلّ الظلال نفسها (حيّ / شبح / تعذّر "
    "التحقق) والباقي موسوم «لم يُقَس اليوم»، وترويسة "
    "ملخص (أسماء عبر الزمن، أحياء اليوم، أشباح، جهات "
    "إصدار). صورة إحصائية لا فحص، و«أول شهادة» أقدم "
    "ما في السجلّات العامة لا تاريخ الإنشاء الفعلي. "
    "(41) مواعيد قادمة + خطة الإصلاح: تقويم مواعيد "
    "حقيقية فقط لنطاق — انتهاء تسجيله من RDAP "
    "وانتهاء شهادة كل مضيف بقياس TLS فعلي ونهاية "
    "دعم المنتجات المكشوفة بإصدارات معلنة من "
    "endoflife.date — مرتبة بالأقرب مع أيام متبقية "
    "ووسم «انتهى» والمصادر المتعذّرة مسمّاة؛ "
    "وتقرير الانكشاف نفسه يُختم بـ«خطة إصلاح "
    "مرتبة»: نتائجه نفسها معاد ترتيبها (الخطورة "
    "أولاً ثم الجهد الأقل) بجهد تقديري بقاعدة "
    "معلنة لكل نوع (إبطال مفتاح = فوري، إصلاح "
    "إعداد = سريع، محتوى/عمليات = متوسط، تقاعد "
    "بنية = مشروع) وكل خانة موسومة «تقدير». "
    "(42) مبارزة النطاقات: نطاقان يُقاسان بجمع "
    "الانكشاف نفسه تسلسلياً (كلٌّ بحدّه الزمني "
    "المعتاد) ثم مقارنة على المقاس فقط: الدرجتان "
    "جنباً إلى جنب، وجدول فئات بعدد النتائج "
    "المسجّلة بالخطورة من بنى الجمعين نفسيهما، "
    "وفروق حاسمة مولّدة من الأرقام (فئة مكشوفة "
    "لدى طرف ونظيفة لدى الآخر، أو تفاوت العالية)، "
    "وحكم يسمّي الأفضل وضعاً على الفئات المقاسة "
    "فقط — مع تحفّظ البيانات الجزئية متى تعذّر أي "
    "مكوّن لدى أي طرف، و«تعادل على المقاس» عند "
    "تساوي الدرجتين. فشل جمع طرف يُبلَّغ كما هو "
    "ويُعرض قياس الطرف السليم وحده — لا مقارنة "
    "تُختلق أبداً. "
    "(43) اختبرني: اختبار دفاعي تفاعلي في ركن "
    "التدريب — جلسة من 10 أسئلة تُسحب بلا تكرار من "
    "بنك 48 سؤالاً أصلياً بأربعة خيارات لكل سؤال، "
    "عبر مواضيع منهج الفهم والحماية الثمانية (تصيّد "
    "وكلمات مرور وجلسات وشبكات وويب ووصول وصلاحيات "
    "وتجزئة شبكة) — فهم وحماية فقط كبقية المنهج: لا "
    "أسئلة تنفيذ ولا أدوات هجوم. بعد كل إجابة تصحيح "
    "فوري وشرح من سطر والنتيجة الجارية، وفي النهاية "
    "درجة وتقدير ودروس المنهج المقابلة لمواضيع "
    "أخطائك لمراجعتها. أفضل نتيجتك تُحفظ في سجلّ "
    "تقدّمك عبر طبقة التخزين نفسها (فتدوم مع "
    "الذاكرة الدائمة D1 حين تعمل)؛ ولوحة صدارة بين "
    "المستخدمين لا توجد بعد — تأتي مع مزايا "
    "المجتمع، ولا تُختلق أرقامها هنا. "
    "(44) صيّاد الانتحال: إحصاء أسماء مشابهة "
    "لعلامتك من سجلّات عامة فقط — مرشّحون مولّدون "
    "من وسم نطاقك بقواعد تحوير معلنة (حذف حرف "
    "وتكراره وقلب متجاورين وبدائل بصرية o/0 وl/1 "
    "وi/1 وa/4 وe/3 وs/5 وrn/m، وإدخال شرطات) "
    "ونفس الاسم بامتدادات موثّقة (com وnet وorg "
    "وio وco وapp وxyz وtop وclick) ولواحق "
    "دعم/أمان على .com، بسقف 120 مرشّحاً وما "
    "تجاوزه يُحصى ويُعلن «لم يُعايَن». الوجود "
    "فقط ما يُقاس: شهادة في crt.sh (استعلام واحد "
    "بالوسم يشمل أيضاً أسماء أخرى تحمله، تُعرض "
    "حتى 30) أو حلّ DNS باستعلام A واحد — لا "
    "زيارة ولا لمس لأي اسم، وفشل أي مصدر يُعلن "
    "ولا يُحكم به. والتأطير ثابت في البطاقة: "
    "الوجود ليس إثبات انتحال، بل قائمة مراقبة "
    "وتحقق، وطرق الاعتراض المعتادة (بلاغ المسجّل "
    "وUDRP) مذكورة كمعلومة. "
    "(45) ملف المهاجم: إعادة عرض سردية لجمع "
    "تقرير الانكشاف الشامل نفسه — بلا فحص جديد "
    "ولا قياس إضافي — بترتيب نظرة مهاجم في أول "
    "خمس دقائق، عبر جدول تقسيم معلن يضع كل فئة "
    "من فئات الجمع الأربع والعشرين في قسم واحد "
    "بالضبط: ① «أول ما يراه» (البصمة وTLS "
    "والبريد والسمعة وملكية المضيفات والاكتشاف "
    "ومعلومات الجمع)، ② «أين يدخل» (الملفات "
    "واللوحات المكشوفة وواجهات الزومبي والتوائم "
    "والاستيلاء وخريطة API والدلاء وسجلّات "
    "البريد/DNS)، ③ «ما قد يسرّبه» (المفاتيح "
    "وأسرار الأسماء والأرشيف وتسرّبات GitHub "
    "والأخطاء والأشباح والظلال وأسماء الشهادات "
    "وأسرار DNS)، ④ «ما يستغله أولاً» (ثغرات "
    "CVE المؤكدة ثم الترويسات، بترتيب الخطورة)، "
    "⑤ «ما يزعجه» (الفئات التي اكتملت مكوّناتها "
    "كلها بلا أي نتيجة بأي خطورة — قوة مقاسة لا "
    "مدح). القسم الفارغ يطبع «لا شيء مقاس هنا»، "
    "والمكوّنات المتعذّرة تُسمّى غيابَ قياس لا "
    "نظافة، والأدلة مقنّعة كما يحملها الجمع "
    "حرفياً، والخاتمة تصرّح أن الملف إعادة عرض "
    "للتقرير المسجّل نفسه في /exposure لا فحص "
    "منفصل. "
    "(46) عين شودان: النظرة الخارجية لهدف من "
    "تعداد شودان العام عبر مفتاح API الخاص "
    "بمالك البوت — المفتاح يعيش في بيئة الخدمة "
    "فقط (SHODAN_API_KEY) يضيفه المالك بيده في "
    "لوحة Render، ولا يُطلب في المحادثة ولا "
    "يُسجَّل ولا يظهر في أي بطاقة، ويمرّ فقط "
    "داخل سلسلة استعلام طلبات api.shodan.io. "
    "بلا مفتاح تجيب البطاقة بحالة «غير مهيّأة "
    "بعد» الصريحة: ما ستعرضه حين التفعيل وخطوات "
    "التهيئة الثلاث — بلا بيانات نائبة أبداً. "
    "ومعه: النطاق يُحلّ عبر DNS البوت (حتى 3 "
    "عناوين تُعايَن والباقي يُحصى ويُعلن) أو "
    "العنوان المباشر، ويُعرض سجلّ شودان كما "
    "نشره: المنظمة والمزوّد والموقع وأسماء "
    "مرتبطة وآخر تحديث، والخدمات المرئية "
    "بمنتجاتها وإصداراتها (حتى 25)، والثغرات "
    "التي يربطها شودان نفسه بالمضيف موسومة "
    "«حسب بيانات شودان» مع إحالة إلى /cve "
    "للتحقق من نطاق الإصدارات. أخطاؤه بأسمائها: "
    "401 مفتاح مرفوض، و429 حدّ خطة، و«لا "
    "معلومات» صفر صادق (تعدادهم لم يمسح "
    "العنوان) لا فشل، والعنوان غير العام لا "
    "يُستعلم عنه أصلاً. "
    "(47) خدمات الظل: إحصاء خدمات "
    "نطاق من تعداد شودان عبر بحث واحد "
    "(hostname:) بالمفتاح نفسه وحالة "
    "التهيئة المشتركة مع العين — إجمالي "
    "شودان نفسه معلناً برقمه، وأول صفحة "
    "فقط تُعرض (لا مطاردة لصفحات أخرى)، "
    "وتوزيع منافذها محسوب منها وموسوم "
    "بها، وقائمة مراقبة من جدول منافذ "
    "معلن: قواعد البيانات (27017 و9200 "
    "و6379 و5984 و11211) والوصول عن "
    "بُعد (3389 و5900 و5901) وواجهات "
    "الإدارة المحتملة (8080 و8443 "
    "و9000) وخدمات الملفات (21 و445 "
    "و139) — كل خدمة مراقبة بعنوانها "
    "ولافتتها وتاريخ مشاهدة شودان لها، "
    "بحدّ عرض 20. البحث يستهلك أرصدة "
    "استعلام ورفضُ الخطة (أرصدة/عضوية) "
    "يُعلن «البحث غير متاح على خطة "
    "المفتاح» مع تسمية العين بديلاً "
    "عاملاً — لا يُلبَس ثوب نتيجة "
    "فارغة أبداً، والصفر الحقيقي من "
    "شودان يُقال كما هو. "
    "هذا البوت يعرض الجاهز فقط بصدق."
)

# ---------------------------------------------------------------- storage
# v12.28 (D1 — persistent memory): db() is the single entry point every
# storage call site uses. It returns a connection-like object with the
# exact interface the call sites were written against (context manager,
# execute(sql, params) -> cursor with fetchone/fetchall/rowcount, rows
# readable by column name). Two backends:
#   * sqlite — the local ephemeral file (DB_PATH). Chosen when
#     DATABASE_URL is unset, OR when it is set but Postgres cannot be
#     reached at selection time. Behaviour is byte-for-byte the
#     pre-v12.28 behaviour (same DDL, same migrations).
#   * postgres — Supabase Postgres via the session pooler, when
#     DATABASE_URL is set and reachable. Connections are short-lived:
#     one per db() block, committed and closed at block exit.
# Backend selection happens once per process, at the first db() call
# (main() forces it at boot via storage_init()). A failed Postgres
# selection falls back to sqlite for the rest of the process with a
# loud log line — the bot never crashes over storage.
_STORAGE_STATE = {"backend": None, "fallback_reason": None}

_PG_SCHEMA_VERSION = "1"
_PG_DDL = (
    """CREATE TABLE IF NOT EXISTS scan_requests(
           id TEXT PRIMARY KEY, user_id BIGINT, username TEXT,
           ip TEXT, auth_ref TEXT, top_ports INTEGER,
           status TEXT, created_at DOUBLE PRECISION,
           expires_at DOUBLE PRECISION, result TEXT, error TEXT,
           proof_file_id TEXT, proof_text TEXT,
           kind TEXT DEFAULT 'ip', deep INTEGER DEFAULT 0,
           origin_ip TEXT, store_link TEXT, apk_ref TEXT,
           ports_profile TEXT DEFAULT 'quick')""",
    """CREATE TABLE IF NOT EXISTS tg_updates(
           update_id BIGINT PRIMARY KEY, payload TEXT,
           processed INTEGER DEFAULT 0, received_at DOUBLE PRECISION)""",
    """CREATE TABLE IF NOT EXISTS training_progress(
           user_id BIGINT, game TEXT DEFAULT 'bandit',
           level INTEGER DEFAULT 0, updated_at DOUBLE PRECISION,
           PRIMARY KEY (user_id, game))""",
    """CREATE TABLE IF NOT EXISTS bot_meta(
           key TEXT PRIMARY KEY, value TEXT)""",
    "INSERT INTO bot_meta (key, value) VALUES ('schema_version', '"
    + _PG_SCHEMA_VERSION + "') ON CONFLICT (key) DO NOTHING",
)


def _pg_connect():
    """One short-lived psycopg (v3) connection to the pooler URL.
    sslmode comes from the URL itself (the Supabase pooler string
    carries it); rows come back as dicts, mirroring sqlite3.Row
    name-based access at every call site."""
    import psycopg
    import psycopg.rows
    return psycopg.connect(DATABASE_URL,
                           row_factory=psycopg.rows.dict_row,
                           connect_timeout=10)


def _pg_init_schema(conn):
    """Idempotent DDL: mirrors the sqlite schema 1:1 (same table and
    column names and semantics) in its final migrated form, plus the
    bot_meta table holding the schema version. Safe to run on every
    selection: every statement is IF NOT EXISTS / ON CONFLICT."""
    for stmt in _PG_DDL:
        conn.execute(stmt)
    conn.commit()


def _pg_translate(sql):
    """Translate the closed set of sqlite idioms the call sites use
    into Postgres. Placeholders ? -> %s (no SQL string in this file
    carries a literal '?' or '%'); INSERT OR IGNORE and the single
    INSERT OR REPLACE (training_progress upsert) get their ON
    CONFLICT forms."""
    out = sql.strip()
    if out.startswith("INSERT OR IGNORE INTO"):
        out = ("INSERT INTO" + out[len("INSERT OR IGNORE INTO"):]
               + " ON CONFLICT DO NOTHING")
    elif out.startswith("INSERT OR REPLACE INTO training_progress"):
        out = ("INSERT INTO training_progress"
               " (user_id, game, level, updated_at) VALUES (?,?,?,?)"
               " ON CONFLICT (user_id, game) DO UPDATE SET"
               " level=EXCLUDED.level, updated_at=EXCLUDED.updated_at")
    return out.replace("?", "%s")


class _PgConn:
    """Connection-like wrapper handed to call sites when the Postgres
    backend is active. Opens its psycopg connection lazily on first
    execute, commits on clean block exit, rolls back on error, and
    always closes — one short-lived connection per db() block."""

    def __init__(self):
        self._conn = None

    def _ensure(self):
        if self._conn is None:
            self._conn = _pg_connect()
        return self._conn

    def execute(self, sql, params=()):
        conn = self._ensure()
        try:
            return conn.execute(_pg_translate(sql), tuple(params))
        except Exception:
            try:
                conn.rollback()
            finally:
                conn.close()
                self._conn = None
            raise

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        conn, self._conn = self._conn, None
        if conn is not None:
            try:
                if exc_type is None:
                    conn.commit()
                else:
                    conn.rollback()
            finally:
                conn.close()
        return False


def _storage_select():
    """Choose the backend once per process. DATABASE_URL unset ->
    sqlite. Set -> try one Postgres connection + schema init; any
    failure -> sqlite for the rest of the process, loudly logged."""
    if _STORAGE_STATE["backend"] is not None:
        return _STORAGE_STATE["backend"]
    if not DATABASE_URL:
        _STORAGE_STATE["backend"] = "sqlite"
        return "sqlite"
    try:
        conn = _pg_connect()
        try:
            _pg_init_schema(conn)
        finally:
            conn.close()
    except Exception as exc:
        _STORAGE_STATE["backend"] = "sqlite"
        _STORAGE_STATE["fallback_reason"] = type(exc).__name__
        print("STORAGE WARNING: DATABASE_URL is set but Postgres is "
              "unreachable (" + type(exc).__name__ + ") — falling back "
              "to the LOCAL ephemeral sqlite database for this process. "
              "Stored data will NOT persist across restarts until the "
              "connection is fixed and the service redeploys.")
        return "sqlite"
    _STORAGE_STATE["backend"] = "postgres"
    print("STORAGE: persistent Postgres backend active (D1).")
    return "postgres"


def storage_status():
    """(backend, fallback_reason) for the admin-visible status line."""
    return _storage_select(), _STORAGE_STATE["fallback_reason"]


def storage_init():
    """Force backend selection at boot so a Postgres failure is loud
    in the deploy log at startup, not discovered on first use."""
    backend, reason = storage_status()
    if backend == "postgres":
        print("Storage backend: postgres (persistent, D1)")
    elif reason:
        print("Storage backend: sqlite (local ephemeral) — "
              "POSTGRES FALLBACK, reason: " + reason)
    else:
        print("Storage backend: sqlite (local ephemeral) — "
              "DATABASE_URL not set")
    return backend


def db():
    if _storage_select() == "postgres":
        return _PgConn()
    return _db_sqlite()


def _db_sqlite():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """CREATE TABLE IF NOT EXISTS scan_requests(
               id TEXT PRIMARY KEY, user_id INTEGER, username TEXT,
               ip TEXT, auth_ref TEXT, top_ports INTEGER,
               status TEXT, created_at REAL, expires_at REAL,
               result TEXT, error TEXT,
               proof_file_id TEXT, proof_text TEXT)"""
    )
    try:
        conn.execute("ALTER TABLE scan_requests ADD COLUMN kind TEXT DEFAULT 'ip'")
    except sqlite3.OperationalError:
        pass  # column already exists (v2 databases)
    try:
        conn.execute("ALTER TABLE scan_requests ADD COLUMN deep INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass  # column already exists (v3 databases)
    try:
        conn.execute("ALTER TABLE scan_requests ADD COLUMN origin_ip TEXT")
    except sqlite3.OperationalError:
        pass  # column already exists (v4 databases)
    try:
        conn.execute("ALTER TABLE scan_requests ADD COLUMN store_link TEXT")
    except sqlite3.OperationalError:
        pass  # column already exists (v6 databases)
    try:
        conn.execute("ALTER TABLE scan_requests ADD COLUMN apk_ref TEXT")
    except sqlite3.OperationalError:
        pass  # column already exists (v6 databases)
    try:
        conn.execute("ALTER TABLE scan_requests ADD COLUMN"
                     " ports_profile TEXT DEFAULT 'quick'")
    except sqlite3.OperationalError:
        pass  # column already exists (v12.5 databases)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS tg_updates(
               update_id INTEGER PRIMARY KEY, payload TEXT,
               processed INTEGER DEFAULT 0, received_at REAL)"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS training_progress(
               user_id INTEGER, game TEXT DEFAULT 'bandit',
               level INTEGER DEFAULT 0, updated_at REAL,
               PRIMARY KEY (user_id, game))"""
    )
    _migrate_training_progress(conn)
    return conn


def _migrate_training_progress(conn):
    """v12.4: training_progress is keyed per game. v12.3 rows were
    Bandit-only (user_id PRIMARY KEY, no game column); carry them over
    as game='bandit' so nobody loses declared progress."""
    cols = [r[1] for r in conn.execute("PRAGMA table_info(training_progress)")]
    if "game" in cols:
        return
    conn.execute(
        "ALTER TABLE training_progress RENAME TO training_progress_v123")
    conn.execute(
        """CREATE TABLE training_progress(
               user_id INTEGER, game TEXT DEFAULT 'bandit',
               level INTEGER DEFAULT 0, updated_at REAL,
               PRIMARY KEY (user_id, game))""")
    conn.execute(
        "INSERT OR IGNORE INTO training_progress"
        " (user_id, game, level, updated_at)"
        " SELECT user_id, 'bandit', level, updated_at"
        " FROM training_progress_v123")
    conn.execute("DROP TABLE training_progress_v123")


def enqueue_update(update):
    """Store a Telegram update delivered by the engine's webhook endpoint."""
    with db() as c:
        c.execute(
            "INSERT OR IGNORE INTO tg_updates VALUES (?,?,0,?)",
            (update["update_id"], json.dumps(update), time.time()),
        )


def fetch_unprocessed(limit=20):
    with db() as c:
        rows = c.execute(
            "SELECT update_id, payload FROM tg_updates WHERE processed=0"
            " ORDER BY update_id ASC LIMIT ?",
            (limit,),
        ).fetchall()
    return [(r["update_id"], r["payload"]) for r in rows]


def mark_processed(update_id):
    with db() as c:
        c.execute("UPDATE tg_updates SET processed=1 WHERE update_id=?", (update_id,))


def webhook_secret() -> str:
    """Shared with the engine (main.py derives it identically). Derived from
    SCAN_APPROVAL_SECRET so no extra env var is needed; never logged."""
    if not PERMIT_SECRET:
        raise RuntimeError("SCAN_APPROVAL_SECRET is not configured")
    return hmac.new(PERMIT_SECRET.encode(), b"telegram-webhook-v1",
                    hashlib.sha256).hexdigest()


def save_request(req):
    with db() as c:
        c.execute(
            "INSERT INTO scan_requests (id, user_id, username, ip, auth_ref,"
            " top_ports, status, created_at, expires_at, result, error,"
            " proof_file_id, proof_text, kind, deep, origin_ip,"
            " store_link, apk_ref, ports_profile)"
            " VALUES (?,?,?,?,?,?,?,?,?,NULL,NULL,?,?,?,?,?,?,?,?)",
            (req["id"], req["user_id"], req["username"], req["ip"],
             req["auth_ref"], req["top_ports"], req["status"],
             req["created_at"], req["expires_at"],
             req.get("proof_file_id"), req.get("proof_text"),
             req.get("kind", "ip"), req.get("deep", 0),
             req.get("origin_ip"), req.get("store_link"),
             req.get("apk_ref"), req.get("ports_profile", "quick")),
        )


def get_request(rid):
    with db() as c:
        row = c.execute("SELECT * FROM scan_requests WHERE id=?", (rid,)).fetchone()
    return dict(row) if row else None


def list_requests(user_id, limit=10):
    with db() as c:
        rows = c.execute(
            "SELECT * FROM scan_requests WHERE user_id=? ORDER BY created_at DESC LIMIT ?",
            (user_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def transition(rid, from_status, to_status, result=None, error=None):
    """Atomically move a request between states (mirrors transitionPendingRequest)."""
    with db() as c:
        cur = c.execute(
            "UPDATE scan_requests SET status=?, result=COALESCE(?,result), error=COALESCE(?,error)"
            " WHERE id=? AND status=?",
            (to_status, result, error, rid, from_status),
        )
        return cur.rowcount == 1


# ---------------------------------------------------------------- security helpers
def validate_target(value: str) -> str:
    """Same rules as the web validator + engine: literal, globally routable IPv4/IPv6."""
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        raise ValueError("الهدف يجب أن يكون عنوان IP حرفياً (لا تُقبل أسماء النطاقات).")
    if not address.is_global:
        raise ValueError("تُقبل فقط عناوين IP العامة القابلة للتوجيه عالمياً.")
    return str(address)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def create_scan_permit(ip: str, request_id: str, expires_ms: int,
                       ports_profile: str = "quick") -> str:
    """Byte-compatible with app/lib/approval-store.ts createScanPermit().
    v12.5: the ports profile chosen by the requester (quick = top-100,
    extended = top-1000) is bound into the signed payload, so it cannot
    be altered after the admin approved it; the engine's
    valid_dynamic_permit() requires the scan request to match it."""
    if not PERMIT_SECRET:
        raise RuntimeError("SCAN_APPROVAL_SECRET is not configured")
    payload = _b64url(json.dumps(
        {"ip": ip, "id": request_id, "exp": expires_ms,
         "ports": ports_profile},
        separators=(",", ":")).encode())
    signature = _b64url(hmac.new(
        PERMIT_SECRET.encode(), payload.encode(), hashlib.sha256).digest())
    return payload + "." + signature


HOST_RE = re.compile(r"^(?=.{4,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


def validate_host(value: str) -> str:
    """Domain target for the web-assessment flow: a real domain name, never
    an IP literal (those use the IP flow) and never a URL with a path."""
    host = (value or "").strip().lower()
    for prefix in ("https://", "http://"):
        if host.startswith(prefix):
            host = host[len(prefix):]
    host = host.split("/")[0].split(":")[0].rstrip(".")
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass
    if is_ip:
        raise ValueError("هذا عنوان IP — استخدم «طلب فحص جديد» لفحص العناوين.")
    if not HOST_RE.match(host):
        raise ValueError("أرسل اسم نطاق صحيحاً (مثال: example.com).")
    return host


def resolve_host_ips(host: str):
    """Resolve at approval time; the web permit binds this exact address set,
    and the engine re-resolves and requires its set to be a subset of it."""
    import socket
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except Exception:
        raise ValueError("النطاق لا يُحلّ إلى أي عنوان (فشل DNS).")
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise ValueError("النطاق لا يُحلّ إلى أي عنوان (فشل DNS).")
    for ip in ips:
        if not ipaddress.ip_address(ip).is_global:
            raise ValueError("النطاق يشير إلى عنوان غير عام — مرفوض حمايةً للشبكات الداخلية.")
    return ips


def create_web_permit(host: str, ips, request_id: str, expires_ms: int) -> str:
    """Host + resolved-address-set bound permit; verified by the engine's
    valid_web_permit(). Same HMAC scheme as create_scan_permit()."""
    if not PERMIT_SECRET:
        raise RuntimeError("SCAN_APPROVAL_SECRET is not configured")
    payload = _b64url(json.dumps(
        {"host": host, "ips": list(ips), "kind": "web",
         "id": request_id, "exp": expires_ms},
        separators=(",", ":")).encode())
    signature = _b64url(hmac.new(
        PERMIT_SECRET.encode(), payload.encode(), hashlib.sha256).digest())
    return payload + "." + signature


# ---------------------------------------------------------------- engine client
def engine_call(method, path, body=None, permit=None, timeout=120):
    if not ENGINE_URL or not ENGINE_TOKEN:
        raise RuntimeError("المحرك غير مربوط بعد: ENGINE_URL / ENGINE_API_TOKEN غير مضبوطة.")
    headers = {"Authorization": f"Bearer {ENGINE_TOKEN}", "Content-Type": "application/json"}
    if permit:
        headers["X-Scan-Approval"] = permit
    req = urllib.request.Request(
        ENGINE_URL + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:500]
        raise RuntimeError(f"المحرك رفض الطلب ({exc.code}): {detail}") from exc


def run_approved_scan(req):
    profile = req.get("ports_profile") or "quick"
    permit = create_scan_permit(req["ip"], req["id"],
                                int(time.time() * 1000) + PERMIT_TTL_MS,
                                ports_profile=profile)
    return engine_call("POST", "/scans/intel", body={
        "target_ip": req["ip"],
        "authorization_reference": req["auth_ref"],
        "confirm_authorized": True,
        "top_ports": req["top_ports"],
        "ports_profile": profile,
    }, permit=permit, timeout=360 if profile == "extended" else 120)


def format_report(req, result) -> str:
    lines = [f"✅ اكتمل الفحص للهدف {result.get('target', req['ip'])}",
             f"المرجع: {req['auth_ref']}  |  الملف: {result.get('profile','')}"]
    summary = result.get("summary") or {}
    if summary:
        lines.append(f"المنافذ المرصودة: {summary.get('ports_observed','?')} "
                     f"| المفتوحة: {summary.get('open_ports','?')}")
    if result.get("ports_timed_out"):
        lines.append("⏱️ انتهت مهلة الفحص الموسّع (300 ثانية) قبل اكتمال "
                     "مسح المنافذ — لا نتائج منافذ مؤكدة في هذا التقرير؛ "
                     "غياب النتيجة ليس دليلاً أن المنافذ مغلقة.")
    ports = [p for p in (result.get("ports") or []) if p.get("state") == "open"]
    if ports:
        lines.append("\nالمنافذ المفتوحة:")
        for p in ports[:50]:
            svc = " ".join(x for x in [p.get("service"), p.get("product"), p.get("version")] if x)
            lines.append(f"• {p.get('port')}/{p.get('protocol')} — {svc}")
    passive = result.get("passive") or {}
    geo = passive.get("geo") or {}
    if geo:
        lines.append("\nمعلومات عامة: " + "، ".join(f"{k}: {v}" for k, v in geo.items()))
    rdns = (passive.get("reverse_dns") or {}).get("hostname")
    if rdns:
        lines.append(f"DNS العكسي: {rdns}")
    for warning in (passive.get("warnings") or [])[:5]:
        lines.append(f"⚠️ {warning}")
    if (req.get("ports_profile") or "quick") == "extended":
        lines.append("\nالحدود: فحص موسّع بأشهر 1000 منفذ TCP (بمهلة قصوى "
                     "300 ثانية)، بلا استغلال ولا سكربتات اقتحامية.")
    else:
        lines.append("\nالحدود: فحص محدود بأشهر 100 منفذ TCP، بلا استغلال ولا سكربتات اقتحامية.")
    return "\n".join(lines)


def create_origin_permit(host: str, ip: str, request_id: str, expires_ms: int) -> str:
    """Host + origin-IP bound permit; verified by the engine's
    check_origin_target(). Same HMAC scheme as create_web_permit()."""
    if not PERMIT_SECRET:
        raise RuntimeError("SCAN_APPROVAL_SECRET is not configured")
    payload = _b64url(json.dumps(
        {"host": host, "ip": ip, "kind": "origin",
         "id": request_id, "exp": expires_ms},
        separators=(",", ":")).encode())
    signature = _b64url(hmac.new(
        PERMIT_SECRET.encode(), payload.encode(), hashlib.sha256).digest())
    return payload + "." + signature


def run_approved_origin_scan(req):
    permit = create_origin_permit(req["ip"], req["origin_ip"], req["id"],
                                  int(time.time() * 1000) + PERMIT_TTL_MS)
    deep = bool(req.get("deep"))
    cookie = AUTH_SECRETS.pop(req["id"], None)  # one-shot: dropped at use
    pass_pair = PASS_SECRETS.pop(req["id"], None)
    return engine_call("POST", "/scans/origin", body={
        "target_host": req["ip"],
        "origin_ip": req["origin_ip"],
        "authorization_reference": req["auth_ref"],
        "confirm_authorized": True,
        "deep": deep,
        "auth_cookie": cookie,
        "pass_header_name": pass_pair[0] if pass_pair else None,
        "pass_header_value": pass_pair[1] if pass_pair else None,
    }, permit=permit, timeout=1500 if deep else 900)


def _attach_gated_trio(result, target):
    """v12.37: the gated trio rides the admin-approved
    flows only — his signed approval is the
    authorization. Best-effort but honest: a failure
    attaches an explicit not-ok marker so the report
    says the trio could not run instead of silently
    omitting it; a non-dict engine result is left
    untouched."""
    if not isinstance(result, dict):
        return
    try:
        result["gated_trio"] = gated_trio_collect(target)
    except Exception:
        result["gated_trio"] = {"ok": False, "host": target}


def run_approved_web_scan(req):
    ips = resolve_host_ips(req["ip"])
    permit = create_web_permit(req["ip"], ips, req["id"],
                               int(time.time() * 1000) + PERMIT_TTL_MS)
    deep = bool(req.get("deep"))
    cookie = AUTH_SECRETS.pop(req["id"], None)  # one-shot: dropped at use
    pass_pair = PASS_SECRETS.pop(req["id"], None)
    result = engine_call("POST", "/scans/web", body={
        "target_host": req["ip"],
        "authorization_reference": req["auth_ref"],
        "confirm_authorized": True,
        "deep": deep,
        "auth_cookie": cookie,
        "pass_header_name": pass_pair[0] if pass_pair else None,
        "pass_header_value": pass_pair[1] if pass_pair else None,
    }, permit=permit, timeout=1500 if deep else 900)
    _attach_gated_trio(result, req["ip"])
    return result


def create_full_permit(host: str, ips, request_id: str, expires_ms: int) -> str:
    """Domain + resolved-address-set bound permit for the full
    attack-surface assessment; verified by the engine's
    valid_full_permit(). Same HMAC scheme as create_web_permit()."""
    if not PERMIT_SECRET:
        raise RuntimeError("SCAN_APPROVAL_SECRET is not configured")
    payload = _b64url(json.dumps(
        {"host": host, "ips": list(ips), "kind": "full",
         "id": request_id, "exp": expires_ms},
        separators=(",", ":")).encode())
    signature = _b64url(hmac.new(
        PERMIT_SECRET.encode(), payload.encode(), hashlib.sha256).digest())
    return payload + "." + signature


def run_approved_full_scan(req):
    ips = resolve_host_ips(req["ip"])
    permit = create_full_permit(req["ip"], ips, req["id"],
                                int(time.time() * 1000) + PERMIT_TTL_MS)
    pass_pair = PASS_SECRETS.pop(req["id"], None)  # one-shot, as web/origin
    result = engine_call("POST", "/scans/full", body={
        "target_host": req["ip"],
        "authorization_reference": req["auth_ref"],
        "confirm_authorized": True,
        "pass_header_name": pass_pair[0] if pass_pair else None,
        "pass_header_value": pass_pair[1] if pass_pair else None,
    }, permit=permit, timeout=1800)
    _attach_gated_trio(result, req["ip"])
    return result


def parse_store_link(text):
    """Recognize a public app-store link and extract its identity.
    Returns {"store", "package"|"app_id", "url"} or None."""
    t = (text or "").strip()
    if "play.google.com/store/apps/details" in t:
        m = re.search(r"[?&]id=([A-Za-z0-9._]+)", t)
        if m:
            return {"store": "google_play", "package": m.group(1), "url": t}
    if "apps.apple.com" in t:
        m = re.search(r"/id(\d+)", t)
        if m:
            return {"store": "app_store", "app_id": m.group(1), "url": t}
    return None


def parse_store_page(page, info):
    """Public store card from the page's Open Graph tags — the same
    technique as the t.me public page reader."""
    title = _meta_content(page, "og:title") or ""
    for suffix in (" - Apps on Google Play", " App - App Store",
                   " - App Store", " on the App Store"):
        if title.endswith(suffix):
            title = title[: -len(suffix)]
            break
    description = _meta_content(page, "og:description") or ""
    return {"status": "ready", "store": info["store"],
            "package": info.get("package"), "app_id": info.get("app_id"),
            "title": title.strip()[:160],
            "description": description.strip()[:280]}


def fetch_store_card(info):
    try:
        req = urllib.request.Request(
            info["url"], headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=12) as resp:
            # Play pages are ~1.3MB and place their og: tags near the
            # end; a small read cap silently yields an empty card.
            page = resp.read(2097152).decode("utf-8", "replace")
        return parse_store_page(page, info)
    except Exception:
        return {"status": "unavailable"}


def create_apk_permit(sha256: str, request_id: str, expires_ms: int) -> str:
    """File-bound permit: the engine re-hashes the uploaded bytes and
    requires an exact SHA-256 match, so an approval can never be
    replayed against a different file."""
    if not PERMIT_SECRET:
        raise RuntimeError("SCAN_APPROVAL_SECRET is not configured")
    payload = _b64url(json.dumps(
        {"sha256": sha256, "kind": "apk",
         "id": request_id, "exp": expires_ms},
        separators=(",", ":")).encode())
    signature = _b64url(hmac.new(
        PERMIT_SECRET.encode(), payload.encode(), hashlib.sha256).digest())
    return payload + "." + signature


def download_apk_bytes(apk):
    """Fetch the app file the requester supplied: from Telegram (their
    upload, Bot API cap ~20MB) or from their direct link (cap 60MB).
    Bytes live in memory only for the analysis hand-off."""
    if apk.get("type") == "file":
        info = tg("getFile", file_id=apk["file_id"])
        path = (info.get("result") or {}).get("file_path")
        if not path:
            raise RuntimeError("تعذّر جلب مسار الملف من تيليجرام.")
        url = f"https://api.telegram.org/file/bot{TOKEN}/{path}"
        cap = 21 * 1024 * 1024
    else:
        url = apk["url"]
        cap = 60 * 1024 * 1024
    request = urllib.request.Request(
        url, headers={"User-Agent": "CyberSecurityAI-Agent/0.9"})
    with urllib.request.urlopen(request, timeout=120) as resp:
        data = resp.read(cap + 1)
    if len(data) > cap:
        raise RuntimeError("حجم ملف التطبيق يتجاوز الحد المسموح للتحليل.")
    if len(data) < 1024:
        raise RuntimeError("الملف المحمّل صغير جداً ولا يبدو ملف تطبيق.")
    return data


def engine_apk_call(data: bytes, permit: str):
    if not ENGINE_URL or not ENGINE_TOKEN:
        raise RuntimeError("المحرك غير مربوط بعد: ENGINE_URL / ENGINE_API_TOKEN غير مضبوطة.")
    request = urllib.request.Request(
        ENGINE_URL + "/scans/apk", data=data, method="POST",
        headers={"Authorization": f"Bearer {ENGINE_TOKEN}",
                 "X-Scan-Approval": permit,
                 "Content-Type": "application/octet-stream"})
    try:
        with urllib.request.urlopen(request, timeout=600) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:400]
        raise RuntimeError(f"محرك التطبيقات رفض الملف ({exc.code}): {detail}") from exc


SCA_SUPPORTED_NAMES = ("requirements.txt", "pipfile.lock",
                       "package-lock.json", "yarn.lock", "go.mod",
                       "gemfile.lock", "composer.lock")


def create_sca_permit(sha256: str, request_id: str, expires_ms: int) -> str:
    """Same file-bound permit pattern as the APK engine: the SCA
    engine re-hashes the uploaded bytes and requires an exact match."""
    if not PERMIT_SECRET:
        raise RuntimeError("SCAN_APPROVAL_SECRET is not configured")
    payload = _b64url(json.dumps(
        {"sha256": sha256, "kind": "sca",
         "id": request_id, "exp": expires_ms},
        separators=(",", ":")).encode())
    signature = _b64url(hmac.new(
        PERMIT_SECRET.encode(), payload.encode(), hashlib.sha256).digest())
    return payload + "." + signature


def download_dep_bytes(file_id):
    info = tg("getFile", file_id=file_id)
    path = (info.get("result") or {}).get("file_path")
    if not path:
        raise RuntimeError("تعذّر جلب مسار الملف من تيليجرام.")
    url = f"https://api.telegram.org/file/bot{TOKEN}/{path}"
    request = urllib.request.Request(
        url, headers={"User-Agent": "CyberSecurityAI-Agent/0.12"})
    with urllib.request.urlopen(request, timeout=60) as resp:
        data = resp.read(10 * 1024 * 1024 + 1)
    if len(data) > 10 * 1024 * 1024:
        raise RuntimeError("حجم ملف التبعيات يتجاوز حد التحليل (10MB).")
    return data


def engine_sca_call(data: bytes, filename: str, permit: str):
    if not ENGINE_URL or not ENGINE_TOKEN:
        raise RuntimeError("المحرك غير مربوط بعد: ENGINE_URL / ENGINE_API_TOKEN غير مضبوطة.")
    request = urllib.request.Request(
        ENGINE_URL + "/scans/sca", data=data, method="POST",
        headers={"Authorization": f"Bearer {ENGINE_TOKEN}",
                 "X-Scan-Approval": permit,
                 "X-Dependency-Filename": filename,
                 "Content-Type": "application/octet-stream"})
    try:
        with urllib.request.urlopen(request, timeout=300) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:400]
        raise RuntimeError(f"محرك التبعيات رفض الملف ({exc.code}): {detail}") from exc


def sca_analyze(filename: str, data: bytes):
    digest = hashlib.sha256(data).hexdigest()
    permit = create_sca_permit(digest, uuid.uuid4().hex[:12],
                               int((time.time() + 600) * 1000))
    return engine_sca_call(data, filename, permit)


def format_sca_report(result) -> str:
    if result.get("status") == "unavailable":
        return ("📦 تعذّر إكمال فحص التبعيات: قاعدة OSV.dev لم تُجب. "
                "حاول لاحقاً — لم تُحتسب أي نتيجة.")
    lines = [f"📦 فحص تبعيات المشروع — {result.get('filename')}",
             f"النظام البيئي: {result.get('ecosystem')} | "
             f"حزم مفحوصة: {result.get('packages_checked')}"]
    if result.get("status") == "empty" or not result.get("packages_checked"):
        lines.append("لم أجد أي تبعية مثبّتة بإصدار دقيق داخل الملف. "
                     "أرسل ملف قفل (lockfile) لا ملف متطلبات بمديات.")
        return "\n".join(lines)
    score = result.get("score") or {}
    lines.append(f"\n🏆 درجة التبعيات: {score.get('score', '?')}/100 "
                 f"({score.get('grade', '')})")
    counts = result.get("counts") or {}
    shown = [f"{k}: {v}" for k, v in counts.items() if v]
    lines.append(f"إجمالي الثغرات المعروفة: {result.get('total_vulns', 0)}"
                 + (f" ({'، '.join(shown)})" if shown else ""))
    vulnerable = result.get("vulnerable") or []
    if not vulnerable:
        lines.append("\n✅ لا ثغرات معروفة في OSV.dev لهذه الإصدارات "
                     "المثبّتة وقت الفحص.")
    for pkg in vulnerable[:12]:
        lines.append(f"\n▸ {pkg.get('name')} @ {pkg.get('version')}")
        for v in (pkg.get("vulns") or [])[:4]:
            head = f"  • {v.get('id')} — {v.get('severity')}"
            if v.get("cvss") is not None:
                head += f" (CVSS {v['cvss']})"
            lines.append(head)
            if v.get("summary"):
                lines.append(f"    {v['summary']}")
            if v.get("fixed"):
                lines.append(f"    أول إصدار مُصلِح معلن: {v['fixed'][0]}")
    if len(vulnerable) > 12:
        lines.append(f"\n… و{len(vulnerable) - 12} حزمة ضعيفة أخرى لم "
                     "تُعرض بالتفصيل.")
    if result.get("details_capped"):
        lines.append("تنبيه: تجاوز عدد الثغرات سقف جلب التفاصيل (25) — "
                     "العرض التفصيلي جزئي، والعدّ الإجمالي كامل.")
    lines.append("\nالمصدر: OSV.dev (قاعدة الثغرات المفتوحة) وقت الفحص. "
                 "الفحص على الإصدارات المثبّتة بدقة فقط.")
    return "\n".join(lines)


def run_approved_unified_scan(req):
    """Unified run: the full attack-surface assessment of the domain,
    the public store card, and — since Phase B — the static analysis
    of the supplied app file itself."""
    bundle = {"full": run_approved_full_scan(req), "store": None,
              "apk": None, "apk_analysis": None}
    if req.get("store_link"):
        info = parse_store_link(req["store_link"])
        bundle["store"] = (fetch_store_card(info) if info
                           else {"status": "unavailable"})
    if req.get("apk_ref"):
        try:
            bundle["apk"] = json.loads(req["apk_ref"])
        except Exception:
            bundle["apk"] = None
    if bundle["apk"]:
        try:
            data = download_apk_bytes(bundle["apk"])
            sha = hashlib.sha256(data).hexdigest()
            permit = create_apk_permit(
                sha, req["id"], int(time.time() * 1000) + PERMIT_TTL_MS)
            bundle["apk_analysis"] = engine_apk_call(data, permit)
        except Exception as exc:
            bundle["apk_analysis"] = {"status": "failed",
                                      "error": str(exc)[:300]}
    return bundle


SEV_AR = {"critical": "حرجة", "high": "عالية", "medium": "متوسطة",
          "low": "منخفضة", "info": "معلومة", "unknown": "غير مصنفة"}


def format_web_report(req, result, origin_ip=None) -> str:
    host = result.get("target", req["ip"])
    title = (f"🎯 اكتمل فحص خادم الأصل {origin_ip} للموقع {host}" if origin_ip
             else f"✅ اكتمل فحص الموقع {host}")
    lines = [f"{title} ({'🔬 عميق' if result.get('deep') else '⚡ سريع'})",
             f"المرجع: {req['auth_ref']}  |  الملف: {result.get('profile','')}"]
    ips = result.get("resolved_ips") or []
    if ips:
        lines.append("العناوين: " + "، ".join(ips))
    dnsr = result.get("dns") or {}
    records = dnsr.get("records") or {}
    if dnsr.get("status") == "ready":
        lines.append("\n🌐 سجلات DNS:")
        for rtype in ("A", "AAAA", "MX", "NS"):
            vals = records.get(rtype) or []
            if vals:
                lines.append(f"• {rtype}: " + "، ".join(vals[:4]))
    elif dnsr:
        lines.append("\n🌐 سجلات DNS: غير متاحة في هذه النسخة من المحرك.")
    http = result.get("http") or {}
    if http.get("status") == "ready":
        lines.append(f"\n🔗 HTTP: الحالة {http.get('http_status')} عبر {http.get('scheme')} — {http.get('final_url')}")
        if http.get("server"):
            lines.append(f"الخادم: {http['server']}")
        lines.append(f"ترويسات الأمان ({http.get('score','?')}):")
        for h in http.get("present") or []:
            lines.append(f"  ✅ {h}")
        for h in http.get("missing") or []:
            lines.append(f"  ❌ {h}")
        for c in (http.get("cookies") or [])[:5]:
            flags = c.get("flags") or {}
            bad = [k for k, v in flags.items() if not v]
            if bad:
                lines.append(f"  ⚠️ كوكيز {c.get('name')}: ينقصه {'، '.join(bad)}")
    tls = result.get("tls") or {}
    if tls.get("status") == "ready":
        issuer = (tls.get("issuer") or {}).get("organizationName") \
            or (tls.get("issuer") or {}).get("commonName") or "?"
        lines.append(f"\n🔐 TLS: {tls.get('tls_version')} | الشهادة من {issuer} | "
                     f"تنتهي {tls.get('not_after')} (بعد {tls.get('days_left')} يوم)")
        legacy = [k for k, v in (tls.get("legacy_protocols") or {}).items() if v]
        if legacy:
            lines.append("  ⚠️ بروتوكولات قديمة مدعومة: " + "، ".join(legacy))
        else:
            lines.append("  ✅ لا بروتوكولات TLS قديمة (1.0/1.1)")
    nuc = result.get("nuclei") or {}
    lines.append("\n🛡️ فحص الثغرات (Nuclei):")
    if nuc.get("status") == "ready":
        counts = nuc.get("counts") or {}
        if counts:
            lines.append("النتائج: " + "، ".join(
                f"{SEV_AR.get(k, k)}: {v}" for k, v in counts.items()))
        else:
            lines.append("لا نتائج ضمن القوالب المحدودة — لم يُرصد شيء.")
        for f in (nuc.get("findings") or [])[:25]:
            lines.append(f"• [{SEV_AR.get(f.get('severity'), f.get('severity'))}] "
                         f"{f.get('name')} — {f.get('matched_at')}")
    else:
        lines.append(f"الحالة: {nuc.get('status')} — {nuc.get('note','')}")
    batches = nuc.get("batches") or []
    if len(batches) > 1:
        lines.append("دفعات الفحص: " + "، ".join(
            f"{b.get('label')}: {b.get('total')}" for b in batches
            if b.get("status") == "ready"))
    crawl = result.get("crawl") or {}
    if crawl.get("status") == "ready":
        lines.append(f"\n🕷️ الزحف العميق: اكتُشفت {crawl.get('total')} صفحة/رابط")
        for u in (crawl.get("notable") or [])[:8]:
            lines.append(f"  • {u}")
    origin = result.get("origin") or {}
    if origin.get("status") == "ready":
        lines.append(f"\n🎯 أصل الخادم (بحث ساكن عبر {origin.get('subdomains_checked')} نطاقاً فرعياً):")
        cands = origin.get("candidates") or []
        if cands:
            for c in cands:
                mark = "يخدم الموقع فعلياً ✅" if c.get("serves_site") else "مرشح غير مؤكد"
                lines.append(f"  • {c.get('ip')} (عبر {'، '.join(c.get('via_subdomains') or [])}) — {mark}")
        else:
            lines.append("  لا مرشحين — الأصل مخفي جيداً خلف الواجهة.")
    if result.get("authenticated"):
        lines.append("\n🔑 أُجري الفحص بجلسة حساب اختبار زوّدها المالك لهذا الفحص (لم تُحفظ).")
    if result.get("pass_used"):
        lines.append("🚪 مرّ الفاحص ببصمة مرور متفق عليها مع المالك (قاعدة سماح في جدار الحماية).")
    if origin_ip:
        lines.append("ملاحظة: طبقات الويب أعلاه كما يخدمها الخادم الأصلي مباشرة؛ "
                     "ولفحص منافذ وخدمات نفس الخادم استخدم «طلب فحص جديد» على عنوان الأصل.")
    trio_section = format_gated_trio_section(
        result.get("gated_trio"))
    if trio_section:
        lines.append(trio_section)
    lines.append("\nالحدود: كشف فقط بقوالب مقيدة (بلا استغلال ولا وسوم اقتحامية)، "
                 "ونتائج الماسح تقارير أولية يراجعها الأدمن قبل أي إجراء.")
    return "\n".join(lines)


HIDDEN_KIND_AR = {
    "git_head": "مستودع Git مكشوف (رأس المستودع)",
    "git_config": "مستودع Git مكشوف (إعداداته)",
    "env": "ملف بيئة (.env) بأسرار مكشوفة",
    "archive": "أرشيف نسخة احتياطية مكشوف",
    "sql": "تفريغ قاعدة بيانات مكشوف",
    "config": "نسخة احتياطية من ملف إعدادات مكشوفة",
    "svn": "بيانات مستودع SVN مكشوفة",
    "hg": "بيانات مستودع Mercurial مكشوفة",
    "status": "صفحة حالة الخادم مكشوفة",
    "dsstore": "ملف .DS_Store مكشوف",
}


def format_full_report(req, result) -> str:
    base = result.get("base_domain", req["ip"])
    score = result.get("score") or {}
    lines = [f"🏢 اكتمل التقييم الشامل للمنظومة {base}",
             f"المرجع: {req['auth_ref']}  |  الملف: {result.get('profile','')}"]
    if result.get("elapsed_seconds") is not None:
        lines.append(f"مدة التقييم: {result['elapsed_seconds']} ثانية")
    if result.get("pass_used"):
        lines.append("🚪 مرّ الفاحص ببصمة مرور (ترويسة تعريف أُرفقت بكل "
                     "طلبات التقييم الموجّهة إلى مضيفي الهدف).")
    if result.get("scan_profile") == "light":
        lines.append("⚖️ وضع التشغيل: خفيف — حدود مخفّضة عمداً على قدر "
                     "الخادم الحالي لضمان اكتمال الفحص؛ كل المحركات "
                     "عملت، واتساع التغطية في هذا التشغيل أقل.")
    lines.append(f"\n🏆 درجة الأمان الإجمالية: {score.get('score', '?')}/100 "
                 f"({score.get('grade', '')})")
    deductions = score.get("deductions") or []
    if deductions:
        lines.append("أسباب الخصم:")
        for d in deductions[:8]:
            lines.append(f"  −{d.get('points')}: {d.get('label')}")
    priorities = result.get("priorities") or []
    if priorities:
        lines.append("\n🚨 أولويات الإصلاح:")
        for i, p in enumerate(priorities[:8], 1):
            lines.append(f"{i}. {p}")
    discovery = result.get("discovery") or {}
    subs = discovery.get("subdomains_found") or []
    lines.append(f"\n🔭 الاكتشاف: {len(subs)} نطاقاً فرعياً مكتشفاً ساكناً، "
                 f"و{len(discovery.get('hosts_assessed') or [])} مضيفاً قُيّم فعلياً")
    for s in subs[:15]:
        lines.append(f"  • {s}")
    if len(subs) > 15:
        lines.append(f"  … و{len(subs) - 15} أخرى")
    wildcard = discovery.get("wildcard") or {}
    if wildcard.get("detected"):
        lines.append("  ⚠️ تنبيه Wildcard DNS: هذا النطاق يردّ على أي اسم "
                     "مخترع (صدى عند: "
                     f"{', '.join(wildcard.get('ips') or [])}) — بعض الأسماء "
                     "المكتشفة بالتخمين قد تكون صدى تلقائياً لا خدمات "
                     "حقيقية؛ الاعتماد على المضيفين المقيّمين فعلياً أدناه.")
    email = result.get("email") or {}
    if email.get("status") == "ready":
        lines.append("\n📧 أمان البريد:")
        if not email.get("has_mx"):
            lines.append("  لا سجلات MX — النطاق لا يستقبل بريداً (بنود "
                         "SPF/DMARC لا تنطبق عملياً)")
        spf = email.get("spf") or {}
        if spf.get("present"):
            strength = {"strict": "صارم (-all)", "softfail": "لين (~all)",
                        "weak": "ضعيف الإنهاء"}.get(spf.get("strength"),
                                                    spf.get("strength"))
            lines.append(f"  SPF: موجود — {strength}")
        elif email.get("has_mx"):
            lines.append("  SPF: ❌ غائب — أي شخص يستطيع إرسال بريد منتحلاً نطاقك")
        dmarc = email.get("dmarc") or {}
        if dmarc.get("present"):
            lines.append(f"  DMARC: موجود — السياسة p={dmarc.get('policy')}")
        elif email.get("has_mx"):
            lines.append("  DMARC: ❌ غائب — لا حماية من انتحال النطاق")
        dkim = email.get("dkim") or {}
        if dkim.get("found"):
            lines.append(f"  DKIM: مفاتيح معلنة للمحددات: {', '.join(dkim['found'])}")
        elif email.get("has_mx"):
            lines.append(f"  DKIM: لم يُعثر على مفاتيح بين {dkim.get('selectors_checked')} "
                         "محدداً شائعاً فُحص")
    dns_audit = result.get("dns_audit") or {}
    if dns_audit.get("status") == "ready":
        lines.append("\n🛡️ تدقيق DNS العميق:")
        axfr = dns_audit.get("axfr") or {}
        if axfr.get("vulnerable"):
            bad = [a for a in axfr.get("attempts") or [] if a.get("allowed")]
            lines.append("  ⚠️ نقل المنطقة AXFR مفتوح عند: " +
                         "، ".join(f"{a.get('nameserver')} "
                                   f"({a.get('records')} سجلاً)"
                                   for a in bad) +
                         " — خريطة DNS كاملة مكشوفة لأي شخص")
        else:
            lines.append("  نقل المنطقة AXFR: مرفوض من كل خوادم الأسماء "
                         "المفحوصة ✅")
        dnssec = dns_audit.get("dnssec") or {}
        lines.append("  DNSSEC: " + ("موقّع ✅" if dnssec.get("signed")
                                     else "غير موقّع (ملاحظة تصليب، ليست ثغرة)"))
        caa = dns_audit.get("caa") or {}
        if caa.get("present"):
            lines.append("  CAA: موجود — " + "؛ ".join(caa.get("records") or []))
        else:
            lines.append("  CAA: غائب — أي هيئة شهادات تستطيع إصدار شهادات "
                         "لهذا النطاق")
    takeover = result.get("takeover") or {}
    if takeover.get("status") == "ready":
        findings = takeover.get("findings") or []
        lines.append("\n🎯 فحص الاستيلاء على النطاقات الفرعية:")
        if findings:
            for f in findings:
                if f.get("verdict") == "confirmed":
                    lines.append(f"  🔴 مؤكد: {f.get('host')} ← "
                                 f"{f.get('service')} غير مُدّعاة "
                                 f"({f.get('cname_target')}) — أي شخص يستطيع "
                                 "حجزها وانتحال الاسم")
                else:
                    lines.append(f"  🟠 محتمل: {f.get('host')} ← "
                                 f"{f.get('service')} "
                                 f"({f.get('cname_target')}) — الهدف لا يُحلّ، "
                                 "راجِع ملكية الخدمة")
        else:
            lines.append(f"  لا نطاقات معلّقة قابلة للاستيلاء بين "
                         f"{takeover.get('checked', 0)} اسماً بأسماء مستعارة "
                         "فُحصت ✅")
    cloud = result.get("cloud") or {}
    if cloud.get("status") == "ready":
        lines.append("\n☁️ فحص التخزين السحابي المكشوف:")
        exposed = cloud.get("exposed") or []
        if exposed:
            for b in exposed:
                lines.append(f"  🔴 مفتوح للعامة: {b.get('name')} "
                             f"({b.get('provider')}) — {b.get('url')} "
                             "قائمة الملفات قابلة للقراءة دون مصادقة")
        else:
            lines.append(f"  لا مخازن مكشوفة بين "
                         f"{cloud.get('candidates_checked', 0)} اسماً "
                         "مشتقاً من النطاق فُحص على S3 وGCS وAzure ✅")
        if cloud.get("private_existing"):
            lines.append(f"  (وُجدت {cloud['private_existing']} مخازن "
                         "موجودة لكنها خاصة — ليست ثغرة، معلومة فقط)")
    vc = result.get("version_cves") or {}
    if vc.get("status") == "ready" and vc.get("checked"):
        lines.append("\n🧬 مطابقة الإصدارات مع CVE (قاعدة NVD):")
        for prod in vc.get("products") or []:
            top = (prod.get("top") or [{}])[0]
            lines.append(f"  ▸ {prod.get('product')} {prod.get('version')} "
                         f"({prod.get('source')}): {prod.get('total')} "
                         f"ثغرة مؤكدة التطابق — أخطرها {top.get('id')} "
                         f"(CVSS {top.get('cvss')})")
            for v in (prod.get("top") or [])[1:3]:
                lines.append(f"    • {v.get('id')} (CVSS {v.get('cvss')})")
        if vc.get("clean"):
            lines.append("  إصدارات فُحصت ولا ثغرات منطبقة عليها: " +
                         "، ".join(vc["clean"]))
        if vc.get("unmatched"):
            lines.append("  تعذّرت مطابقة: " + "، ".join(vc["unmatched"]) +
                         " (لم تُحتسب لها أي نتيجة)")
        lines.append("  تنبيه: المطابقة على رقم الإصدار المعلن — توزيعات "
                     "لينكس قد ترقّع ثغرة دون تغيير الرقم (backport)، "
                     "فتحقّق من سجلّ التوزيعة قبل الجزم النهائي.")
    hosts = result.get("hosts") or []
    if hosts:
        lines.append("\n🖥️ المضيفون المقيّمون:")
    for h in hosts:
        http = h.get("http") or {}
        head = f"\n▸ {h.get('host')} ({'، '.join(h.get('ips') or [])})"
        lines.append(head)
        if http.get("status") == "ready":
            lines.append(f"  HTTP {http.get('http_status')} عبر {http.get('scheme')} "
                         f"| ترويسات الأمان: {http.get('score', '?')}")
        else:
            lines.append("  HTTP: لا خدمة ويب مستجيبة")
        tech = (h.get("tech") or {}).get("hints") or []
        for hint in tech[:3]:
            lines.append(f"  🔧 {hint}")
        tls = h.get("tls") or {}
        if tls.get("status") == "ready":
            legacy = [k for k, v in (tls.get("legacy_protocols") or {}).items() if v]
            lines.append(f"  TLS: {tls.get('tls_version')} | تنتهي الشهادة بعد "
                         f"{tls.get('days_left')} يوم"
                         + (f" | ⚠️ قديمة: {', '.join(legacy)}" if legacy else ""))
        nuc = h.get("nuclei") or {}
        if nuc.get("status") == "ready":
            counts = nuc.get("counts") or {}
            if counts:
                lines.append("  نتائج Nuclei: " + "، ".join(
                    f"{SEV_AR.get(k, k)}: {v}" for k, v in counts.items()))
                for f in (nuc.get("findings") or [])[:5]:
                    lines.append(f"    • [{SEV_AR.get(f.get('severity'), f.get('severity'))}] "
                                 f"{f.get('name')} — {f.get('matched_at')}")
            else:
                lines.append("  نتائج Nuclei: لا شيء ضمن القوالب المحدودة")
        elif nuc.get("status") == "skipped_budget":
            lines.append("  نتائج Nuclei: تخطّت ميزانية الوقت (مُعلن، غير مُسقط بصمت)")
        elif nuc.get("status") not in ("skipped", None):
            lines.append(f"  نتائج Nuclei: {nuc.get('status')}")
        api = h.get("api") or {}
        if api.get("status") == "ready":
            for doc in api.get("openapi") or []:
                lines.append(f"  📡 وثائق API مكشوفة: {doc.get('path')} "
                             f"({doc.get('title') or 'بلا عنوان'} — "
                             f"{doc.get('endpoints')} نقطة نهاية معلنة)")
            for page in api.get("doc_pages") or []:
                lines.append(f"  📡 صفحة وثائق API منشورة: {page}")
            for g in api.get("graphql") or []:
                if g.get("introspection"):
                    lines.append(f"  🧬 GraphQL عند {g.get('path')}: "
                                 "الاستبطان مفعّل ⚠️ — مخطط الواجهة كاملاً "
                                 "مكشوف لأي شخص")
                else:
                    lines.append(f"  🧬 GraphQL عند {g.get('path')}: "
                                 "الاستبطان مغلق ✅")
        js = h.get("js") or {}
        if js.get("status") == "ready" and js.get("files_checked"):
            lines.append(f"  🧪 JavaScript: فُحصت {js.get('files_checked')} "
                         "ملفات من نفس المضيف")
            for s in (js.get("secrets") or [])[:5]:
                lines.append(f"    ⚠️ سرّ محتمل ({s.get('type')}) في "
                             f"{s.get('where')}: {s.get('preview')}")
            if js.get("internal_addresses"):
                lines.append("    ⚠️ عناوين داخلية مكشوفة: " +
                             ", ".join(js["internal_addresses"][:5]))
            if js.get("api_endpoints"):
                lines.append(f"    نقاط API مستخرجة: "
                             f"{len(js['api_endpoints'])} "
                             f"(مثال: {js['api_endpoints'][0]})")
        hidden = h.get("hidden") or {}
        if hidden.get("status") == "ready" and hidden.get("findings"):
            lines.append("  🗂️ محتوى حسّاس مكشوف (مُتحقق من توقيع محتواه):")
            for f in hidden["findings"][:6]:
                lines.append(f"    🔴 {f.get('path')} — "
                             f"{HIDDEN_KIND_AR.get(f.get('kind'), 'ملف حسّاس مكشوف')}")
    ports_by_ip = result.get("ports_by_ip") or []
    if ports_by_ip:
        lines.append("\n🔌 المنافذ (أشهر 100 لكل خادم):")
    for entry in ports_by_ip:
        open_ports = [p for p in (entry.get("ports") or [])
                      if p.get("state") == "open"]
        if entry.get("error"):
            lines.append(f"  {entry['ip']}: تعذّر فحص المنافذ ({entry['error']})")
        elif open_ports:
            lines.append(f"  {entry['ip']}:")
            for p in open_ports[:12]:
                svc = " ".join(x for x in [p.get("service"), p.get("product"),
                                           p.get("version")] if x)
                lines.append(f"    • {p.get('port')}/{p.get('protocol')} — {svc}")
        else:
            lines.append(f"  {entry['ip']}: لا منافذ مفتوحة ضمن المفحوص")
    if result.get("scan_profile") == "light":
        bounds_txt = ("حتى 6 مضيفين تُقاس طبقاتهم، 2 منهم بفحص Nuclei "
                      "كامل، وعنوانان بفحص منافذ (الوضع الخفيف)")
    elif result.get("scan_profile") == "full":
        bounds_txt = ("حتى 10 مضيفين تُقاس طبقاتهم، 3 منهم بفحص Nuclei "
                      "كامل، و4 عناوين بفحص منافذ")
    else:
        bounds_txt = ("حتى 10 مضيفين تُقاس طبقاتهم، 3 منهم بفحص Nuclei "
                      "كامل، و4 عناوين بفحص منافذ")
    trio_section = format_gated_trio_section(
        result.get("gated_trio"))
    if trio_section:
        lines.append(trio_section)
    lines.append("\nالحدود: اكتشاف ساكن (شهادات + كلمات شائعة محلولة فعلياً)، "
                 f"حدود معلنة: {bounds_txt} — والمتجاوز يُعلن متخطّى لا يُحذف "
                 "بصمت. تدقيق DNS العميق يجرّب نقل المنطقة من خوادم أسماء "
                 "النطاق نفسه فقط، وأحكام الاستيلاء موسومة بقوة دليلها "
                 "(مؤكد/محتمل). الدرجة هيورستيك شفاف: كل خصم مسبّب في التقرير.")
    return "\n".join(lines)


def format_unified_report(req, bundle) -> str:
    lines = ["🧩 التقرير الموحّد — منظومة + تطبيق",
             f"المرجع: {req['auth_ref']}"]
    store = bundle.get("store")
    if store and store.get("status") == "ready":
        lines.append("\n📱 بطاقة التطبيق من المتجر (بيانات عامة منشورة):")
        if store.get("title"):
            lines.append(f"  الاسم: {store['title']}")
        if store.get("package"):
            lines.append(f"  الحزمة: {store['package']}")
        if store.get("app_id"):
            lines.append(f"  معرف المتجر: {store['app_id']}")
        if store.get("description"):
            lines.append(f"  الوصف: {store['description']}")
    elif req.get("store_link"):
        lines.append("\n📱 بطاقة التطبيق: تعذّر جلب صفحة المتجر وقت الفحص "
                     "(يُعاد جلبها في أي فحص لاحق).")
    apk = bundle.get("apk")
    ana = bundle.get("apk_analysis")
    full_score = ((bundle.get("full") or {}).get("score") or {}).get("score")
    if ana and ana.get("status") == "completed" and full_score is not None:
        merged = round(0.6 * full_score + 0.4 * ana["score"]["score"])
        lines.append(f"\n🧮 الدرجة الموحّدة: {merged}/100 "
                     "(منظومة ٦٠٪ + تطبيق ٤٠٪)")
    if ana and ana.get("status") == "completed":
        app = ana.get("app") or {}
        lines.append("\n📱 تحليل التطبيق (ثابت — بلا تثبيت أو تشغيل):")
        lines.append(f"  التطبيق: {app.get('app_name')} | الحزمة: "
                     f"{app.get('package')} | الإصدار: "
                     f"{app.get('version_name')}")
        lines.append(f"  SDK: الهدف {app.get('target_sdk')} / الأدنى "
                     f"{app.get('min_sdk')} | بصمة الملف: "
                     f"{(ana.get('sha256') or '')[:16]}…")
        perms = ana.get("permissions") or {}
        lines.append(f"  الصلاحيات: {perms.get('total')} "
                     f"(خطيرة: {len(perms.get('dangerous') or [])})")
        for p in (perms.get("dangerous") or [])[:6]:
            lines.append(f"    ⚠️ {p.split('.')[-1]}")
        comp = ana.get("components") or {}
        lines.append(f"  المكوّنات: {comp.get('activities')} نشاطاً، "
                     f"{comp.get('services')} خدمة، "
                     f"{comp.get('receivers')} مستقبِلاً، "
                     f"{comp.get('providers')} مزوّداً")
        for name in (comp.get("exported_open") or [])[:6]:
            lines.append(f"    🔓 مكشوف بلا حماية: {name}")
        flags = ana.get("flags") or {}
        if flags.get("debuggable"):
            lines.append("  🚨 التطبيق قابل للتصحيح (debuggable)!")
        if flags.get("cleartext_traffic"):
            lines.append("  ⚠️ حركة HTTP الواضحة مسموحة في التطبيق")
        if flags.get("allow_backup"):
            lines.append("  ⚠️ النسخ الاحتياطي مسموح (بيانات قابلة للاستخراج)")
        secrets = ana.get("secrets") or []
        if secrets:
            lines.append("  🔑 أنماط أسرار مدمجة محتملة (مرشحات للتحقق، "
                         "تُعرض مختصرة فقط):")
            for s in secrets[:6]:
                lines.append(f"    • {s.get('type')} في {s.get('where')} "
                             f"({s.get('preview')})")
        urls = ana.get("urls") or {}
        if urls.get("total"):
            lines.append(f"  الروابط داخل الكود: {urls['total']} "
                         f"(واضحة HTTP: {len(urls.get('cleartext') or [])})")
            for d, c in (urls.get("top_domains") or [])[:4]:
                lines.append(f"    • {d} (×{c})")
        if ana.get("sdks"):
            lines.append("  مكتبات/خدمات مكتشفة: "
                         + "، ".join(ana["sdks"][:8]))
        cert = ana.get("certificate") or {}
        if cert:
            lines.append(f"  شهادة التوقيع: {cert.get('subject', '')[:70]} "
                         f"| تنتهي {cert.get('not_after')}"
                         + (" | توقيع ذاتي" if cert.get("self_signed") else ""))
        lines.append(f"  🏆 درجة التطبيق: {ana['score']['score']}/100 "
                     f"({ana['score']['grade']})")
        for d in (ana["score"].get("deductions") or [])[:5]:
            lines.append(f"    −{d.get('points')}: {d.get('label')}")
    elif apk:
        if ana and ana.get("status") == "failed":
            lines.append(f"\n📦 ملف التطبيق: تعذّر تحليله — "
                         f"{ana.get('error')}")
        elif apk.get("type") == "file":
            size = apk.get("size")
            size_txt = (f"{size / 1_000_000:.1f}MB" if size
                        else "حجم غير معروف")
            lines.append(f"\n📦 ملف التطبيق مستلم مع الطلب: "
                         f"{apk.get('name')} ({size_txt}).")
        else:
            lines.append(f"\n📦 رابط ملف التطبيق مستلم مع الطلب: "
                         f"{apk.get('url')}.")
    lines.append("\n" + format_full_report(req, bundle["full"]))
    if ana and ana.get("status") == "completed":
        lines.append("\nالدرجة الموحّدة: ٦٠٪ درجة المنظومة + ٤٠٪ درجة "
                     "التطبيق. تحليل التطبيق ثابت فقط (لا تثبيت ولا "
                     "تشغيل)، وأنماط الأسرار مرشحات يعاينها المالك.")
    else:
        lines.append("\nملاحظة: هذا التقرير بلا تحليل تطبيق مكتمل — "
                     "الدرجة أعلاه درجة المنظومة فقط.")
    return "\n".join(lines)


def send_long(chat_id, text, reply_markup=None):
    """Send a long report as consecutive messages (Telegram caps ~4096)."""
    chunks, current = [], ""
    for line in text.split("\n"):
        if len(current) + len(line) + 1 > 3800:
            chunks.append(current)
            current = line
        else:
            current = current + "\n" + line if current else line
    if current:
        chunks.append(current)
    for i, chunk in enumerate(chunks):
        send(chat_id, chunk, reply_markup if i == len(chunks) - 1 else None)


# ---------------------------------------------------------------- telegram api
# Two modes:
# - Direct: TELEGRAM_BOT_TOKEN in env (normal VPS deployment).
# - Connector: TELEGRAM_API_HELPER points to the custom.telegram-bot helper;
#   the token lives in the Secure Vault and is swapped in on egress, so this
#   process never sees the real token.
HELPER = os.environ.get("TELEGRAM_API_HELPER", "")


def tg(method, **params):
    http_timeout = params.pop("_http_timeout", 130)
    if HELPER:
        out = subprocess.run(
            [sys.executable, HELPER, method, json.dumps(params)],
            capture_output=True, text=True, timeout=140)
        if out.returncode != 0:
            raise RuntimeError(f"telegram helper failed: {out.stderr.strip()[:300]}")
        return json.loads(out.stdout)
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{TOKEN}/{method}",
        data=json.dumps(params).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=http_timeout) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:300]
        raise RuntimeError(f"telegram HTTP {exc.code}: {body}") from exc


def send(chat_id, text, reply_markup=None):
    payload = {"chat_id": chat_id, "text": text[:4000]}
    if reply_markup:
        payload["reply_markup"] = reply_markup
    return tg("sendMessage", **payload)


def kb(rows):
    return {"inline_keyboard": [[{"text": t, "callback_data": d} for t, d in row] for row in rows]}


MAIN_KB = kb([
    [("🔎 طلب فحص جديد", "new_scan")],
    [("🌐 فحص موقع شامل", "web_scan")],
    [("🎯 فحص خادم الأصل", "origin_scan")],
    [("🏢 تقييم شامل لمنظومة", "full_scan")],
    [("🧩 فحص موحّد (موقع + تطبيق)", "uni_scan")],
    [("📦 فحص تبعيات مشروع (SCA)", "sca_scan")],
    [("🪪 بطاقة حساب تيليجرام", "tg_card")],
    [("📱 بطاقة رقم هاتف", "phone_card")],
    [("🔍 بحث عميق في IP", "ip_deep")],
    [("🌐 بطاقة نطاق فورية", "domain_card")],
    [("📧 تدقيق بريد", "email_audit")],
    [("🏅 بطاقة TLS عميقة", "tls_card"), ("👆 بصمة التقنيات", "tech_card")],
    [("🎫 محلّل JWT", "jwt_tool")],
    [("🔑 كشف تسرّب المفاتيح", "secrets_card")],
    [("🔎 تسرّبات GitHub", "gh_leaks")],
    [("🧾 ملفات مكشوفة", "exposed_files")],
    [("🐛 تسرّب الأخطاء", "errors_card")],
    [("🕰️ تسرّب الأرشيف", "archive_leaks")],
    [("🛡️ تقرير الانكشاف الشامل", "exposure_report")],
    [("📄 تقرير PDF للعميل", "pdfreport_card")],
    [("🔗 كاشف الروابط", "link_check")],
    [("💬 محلّل الرسائل", "scam_check")],
    [("🔑 كشف اختراق كلمات المرور", "pwned_check")],
    [("🪣 الدلاء السحابية", "buckets_card")],
    [("🐳 أسرار Docker", "docker_card")],
    [("📋 صيد مواقع اللصق", "pastes_card")],
    [("📦 حزم العلامة", "packages_card")],
    [("🗺️ خريطة واجهات API", "apimap_card")],
    [("👯 التوائم المكشوفة", "twins_card")],
    [("🧬 ثغرات معروفة", "cve_card")],
    [("🛡️ تدقيق CSRF والجلسات", "csrf_card")],
    [("🪦 شهادات الشبح", "ghostcerts_card")],
    [("🧟 واجهات الزومبي", "zombie_card")],
    [("🌑 ظلال DNS", "shadows_card")],
    [("🗑️ أرشيف لم يمت", "undead_card")],
    [("⚰️ المقبرة الرقمية", "graveyard_card")],
    [("🏺 شجرة عائلة النطاق", "tree_card")],
    [("🔮 مواعيد قادمة", "forecast_card")],
    [("⚔️ مبارزة النطاقات", "duel_card")],
    [("🎭 صيّاد الانتحال", "impersonate_card")],
    [("📋 ملف المهاجم", "dossier_card")],
    [("👁️ عين شودان", "shodan_card")],
    [("🕶️ خدمات الظل", "shadowservices_card")],
    [("🛡️ ترويسات عميقة", "headers_card")],
    [("📦 محلّل PCAP", "pcap_tool")],
    [("🎓 ركن التدريب", "training")],
    [("📚 مكتبة الأوامر", "library"), ("📊 بطاقة تقدّمي", "my_progress")],
    [("📋 طلباتي", "my_requests"), ("🩺 حالة المحرك", "health")],
    [("🧰 كتالوج الأدوات", "catalog")],
])

# per-user conversation state (in-memory; durable data lives in SQLite)
STATE = {}

# One-shot test-account session cookies for deep web scans, keyed by
# request id. MEMORY ONLY: never written to the DB, disk, or logs, and
# dropped the moment the approved scan runs (or the request dies).
AUTH_SECRETS = {}

# One-shot CDN pass fingerprints (owner-agreed WAF allowlist header),
# keyed by request id: (header_name, header_value). Same memory-only
# lifecycle as AUTH_SECRETS: never persisted, dropped at use or rejection.
PASS_SECRETS = {}


# ---------------------------------------------------------------- training
# Training corner (bot v12.3): a guidance-only path through the public
# OverTheWire Bandit wargame, mirroring OverTheWire's own public per-level
# documentation (goal + commands worth learning). The bot NEVER connects
# to the game server, never executes commands, and never asks for,
# receives, or stores any password: the player connects from their own
# terminal and uses each level password inside the game only. The sole
# credential shown is bandit0/bandit0, which OverTheWire itself publishes
# as the game's public entry point. Progress is a self-declared level
# counter per user (SQLite) — no secrets are involved anywhere.

TRAINING_HOST = "bandit.labs.overthewire.org"
TRAINING_PORT = 2220

TRAINING_LEVELS = [
    {
        "title": "الدخول وقراءة ملف",
        "goal": "سجّل الدخول إلى خادم اللعبة عبر SSH بحساب bandit0، ثم اقرأ "
                "ملف «readme» في المجلد الرئيسي — فيه كلمة مرور المستوى التالي.",
        "concept": "الاتصال الآمن بخادم بعيد عبر SSH، واستعراض الملفات وقراءتها.",
        "commands": ["ssh bandit0@bandit.labs.overthewire.org -p 2220",
                     "ls", "cat readme"],
    },
    {
        "title": "ملف اسمه شرطة",
        "goal": "كلمة المرور في ملف اسمه «-» (شرطة واحدة) في المجلد الرئيسي.",
        "concept": "اسم ملف يبدو كخيار من خيارات الأمر؛ سبقُ الاسم بمساره "
                   "«./» يفرّق بين الاسم والخيار.",
        "commands": ["ls", "cat ./-"],
    },
    {
        "title": "اسم فيه مسافات",
        "goal": "كلمة المرور في ملف اسمه «spaces in this filename».",
        "concept": "الأسماء ذات المسافات: علامتا التنصيص، أو شرطة عكسية قبل "
                   "كل مسافة، أو الإكمال التلقائي بزر Tab.",
        "commands": ["ls", 'cat "spaces in this filename"',
                     "cat spaces\\ in\\ this\\ filename"],
    },
    {
        "title": "الملف المخفي",
        "goal": "كلمة المرور في ملف مخفي داخل مجلد «inhere».",
        "concept": "الملفات المخفية تبدأ بنقطة ولا تظهر في العرض العادي؛ "
                   "خيار «-a» يُظهر الكل، وأمر «cd» للتنقّل بين المجلدات.",
        "commands": ["cd inhere", "ls -a", "cat <اسم الملف المخفي>"],
    },
    {
        "title": "الملف المقروء الوحيد",
        "goal": "مجلد «inhere» مليء بالملفات، وكلمة المرور في الملف الوحيد "
                "المقروء بشرياً (نصّي) بينها.",
        "concept": "أمر «file» يميّز نوع كل ملف: نص ASCII مقروء مقابل بيانات "
                   "ثنائية لا تُقرأ.",
        "commands": ["cd inhere", "ls", "file *", "cat <الملف النصي>"],
    },
    {
        "title": "البحث بالخصائص",
        "goal": "كلمة المرور في ملف داخل «inhere» بخصائص محددة: مقروء، حجمه "
                "1033 بايتاً بالضبط، وغير قابل للتنفيذ.",
        "concept": "البحث بالخصائص مع «find»: الحجم والنوع والأذونات مرشّحات "
                   "تختصر مئات الملفات إلى واحد.",
        "commands": ["find inhere -type f -readable -size 1033c ! -executable",
                     "cat <الملف المطابق>"],
    },
    {
        "title": "البحث على الخادم كله",
        "goal": "كلمة المرور في ملف بمكان ما على الخادم كله: مالكه المستخدم "
                "bandit7 ومجموعته bandit6 وحجمه 33 بايتاً.",
        "concept": "«find» من جذر النظام مع مرشّحات المالك والمجموعة والحجم، "
                   "وإسكات رسائل الأذونات بـ«2>/dev/null».",
        "commands": ["find / -type f -user bandit7 -group bandit6 -size 33c 2>/dev/null",
                     "cat <الملف المطابق>"],
    },
    {
        "title": "البحث داخل النص",
        "goal": "كلمة المرور في ملف «data.txt» على السطر المجاور لكلمة "
                "«millionth».",
        "concept": "«grep» يبحث داخل محتوى الملفات ويطبع السطور المطابقة فقط.",
        "commands": ["grep millionth data.txt"],
    },
    {
        "title": "السطر الفريد",
        "goal": "ملف «data.txt» مليء بسطور مكررة، وكلمة المرور هي السطر "
                "الوحيد الذي يظهر مرة واحدة فقط.",
        "concept": "الفرز بـ«sort» ثم كشف الفريد بـ«uniq»، موصولَين بخط "
                   "أنابيب «|» يمرّر ناتج أمر إلى الذي يليه.",
        "commands": ["sort data.txt | uniq -u"],
    },
    {
        "title": "سلاسل في ملف ثنائي",
        "goal": "في ملف «data.txt» سلاسل نصية مقروءة قليلة وسط بيانات "
                "ثنائية، وكلمة المرور إحداها وتسبقها علامات «=» متتالية.",
        "concept": "«strings» يستخرج السلاسل النصية من ملف ثنائي، و«grep» "
                   "يرشّحها بعلامة مميزة.",
        "commands": ["strings data.txt | grep ==="],
    },
]


def training_get_level(user_id, game="bandit"):
    """Self-declared progress in one game: how many levels the user
    completed (= the level they are currently on). 0 for a new or
    unknown user."""
    if not user_id:
        return 0
    with db() as c:
        row = c.execute(
            "SELECT level FROM training_progress WHERE user_id=? AND game=?",
            (user_id, game)).fetchone()
    return int(row["level"]) if row else 0


def _training_total(game):
    """Steps in a track: levels for the wargames, lessons for the
    academy curriculum (v12.7, game='academy')."""
    if game == "academy":
        return len(ACADEMY_LESSONS)
    if game == "quiz":
        return QUIZ_SESSION_LEN
    return len(TRAINING_GAMES[game]["levels"])


def training_set_level(user_id, level, game="bandit"):
    total = _training_total(game)
    level = max(0, min(int(level), total))
    with db() as c:
        c.execute(
            "INSERT OR REPLACE INTO training_progress"
            " (user_id, game, level, updated_at) VALUES (?,?,?,?)",
            (user_id, game, level, time.time()))
    return level


def training_mark_done(user_id, level, game="bandit"):
    """Mark level `level` as completed; progress only moves forward."""
    return training_set_level(
        user_id, max(training_get_level(user_id, game), int(level) + 1), game)


def training_kb():
    return kb([
        [("📖 دليل المستويات", "tr_levels"), ("📈 تقدّمي", "tr_progress")],
        [("🌐 Natas — أمن الويب", "tg_home:natas"),
         ("🔐 Krypton — التشفير", "tg_home:krypton")],
        [("🎓 منهج الفهم والحماية", "academy")],
        [("🎓 اختبرني", "quiz_start")],
        [("📊 بطاقة تقدّمي", "my_progress")],
        [("🏠 القائمة الرئيسية", "main_menu")],
    ])


def training_levels_kb():
    rows = []
    for i in range(0, len(TRAINING_LEVELS), 2):
        row = [(f"المستوى {i}", f"tr_level:{i}")]
        if i + 1 < len(TRAINING_LEVELS):
            row.append((f"المستوى {i + 1}", f"tr_level:{i + 1}"))
        rows.append(row)
    rows.append([("🎓 ركن التدريب", "training")])
    return kb(rows)


def training_level_kb(level):
    return kb([
        [("✅ أنجزت هذا المستوى", f"tr_done:{level}")],
        [("📖 كل المستويات", "tr_levels"), ("🎓 ركن التدريب", "training")],
    ])


def training_progress_kb(current):
    rows = []
    if current < len(TRAINING_LEVELS):
        rows.append([(f"▶️ افتح المستوى {current}", f"tr_level:{current}")])
    rows.append([("🔁 إعادة تعيين تقدّمي", "tr_reset")])
    rows.append([("🎓 ركن التدريب", "training")])
    return kb(rows)


def training_home_text(user_id):
    current = training_get_level(user_id)
    if current >= len(TRAINING_LEVELS):
        progress_line = "🏆 تقدّمك: أكملت كل المستويات العشرة — أحسنت!"
    elif current:
        progress_line = (f"📈 تقدّمك: أكملت {current} من "
                         f"{len(TRAINING_LEVELS)} — مستواك الحالي: {current}")
    else:
        progress_line = "📈 تقدّمك: لم تبدأ بعد — ابدأ بالمستوى ٠."
    return (
        "🎓 ركن التدريب — مسار OverTheWire Bandit\n\n"
        "لعبة حربية تعليمية عامة ومجانية من OverTheWire: سلسلة مستويات "
        "على خادم لينكس حقيقي، كل مستوى يعلّمك مهارة سطر أوامر جديدة "
        "(SSH، الملفات المخفية، البحث بالخصائص، grep، الأنابيب…). "
        "كلمة مرور كل مستوى مخبّأة في الخادم نفسه، وبها تدخل المستوى "
        "التالي.\n\n"
        "دوري هنا إرشادي فقط: أريك هدف كل مستوى ومفهومه والأوامر "
        "الجديرة بالتعلّم، وأتتبّع تقدّمك الذي تُصرّح به بنفسك. "
        "أنا لا أتصل بخادم اللعبة أبداً، ولا أنفّذ أي أمر، ولا أطلب "
        "منك أو أخزّن أي كلمة مرور — اللعب كله يجري من طرفيتك أنت.\n\n"
        "🔌 بيانات الاتصال العامة (ينشرها OverTheWire نفسه):\n"
        f"المضيف: {TRAINING_HOST}\n"
        f"المنفذ: {TRAINING_PORT}\n"
        "أول حساب: bandit0 وكلمة مروره bandit0 (نقطة الدخول العامة "
        "للعبة)، والأمر:\n"
        f"ssh bandit0@{TRAINING_HOST} -p {TRAINING_PORT}\n\n"
        "وفي الركن أيضاً مساران إرشاديان بنفس الحدود: 🌐 Natas "
        "لأساسيات أمن الويب و🔐 Krypton لأساسيات التشفير الكلاسيكي "
        "— زرّاهما في الأسفل. وفي الركن أيضاً 🎓 «منهج الفهم "
        "والحماية»: ثمانية دروس في آليات عائلات الهجوم الكبرى "
        "وكيف تُرصد وتُصدّ — زرّه في الأسفل.\n\n"
        + progress_line)


def training_level_text(level):
    item = TRAINING_LEVELS[level]
    commands = "\n".join(f"• {c}" for c in item["commands"])
    return (
        f"🎓 Bandit — المستوى {level}: {item['title']}\n\n"
        f"🎯 الهدف: {item['goal']}\n\n"
        f"💡 المفهوم الجديد: {item['concept']}\n\n"
        f"⌨️ أوامر جديرة بالتعلّم:\n{commands}\n\n"
        "نفّذها بنفسك داخل جلستك على خادم اللعبة؛ كلمة مرور المستوى "
        "التالي تبقى عندك في ملاحظاتك الخاصة — لا ترسلها إلى البوت.")


def training_progress_text(user_id):
    current = training_get_level(user_id)
    total = len(TRAINING_LEVELS)
    if current >= total:
        return ("📈 تقدّمك في Bandit: 🏆 أكملت المستويات العشرة كلها "
                "(٠–٩). راجع أي مستوى من الدليل متى شئت.")
    title = TRAINING_LEVELS[current]["title"]
    return (f"📈 تقدّمك في Bandit: أكملت {current} من {total} مستويات.\n"
            f"مستواك الحالي: {current} — {title}.\n"
            "التقدّم يُحفظ كما تُصرّح به بنفسك بزر «أنجزت هذا المستوى» "
            "في صفحة كل مستوى.")


# ------------------------------------------------------- more games (v12.4)
# Two more guidance-only OverTheWire paths next to Bandit, under the
# exact same limits: the bot never connects, never executes, and never
# asks for, receives, or stores any password. The only credentials
# shown are the games' own publicly published entry points (natas0 /
# natas0, and the Base64 string OverTheWire itself prints on the
# Krypton level-0 page, which decodes to the krypton1 entry password).
# Level content mirrors OverTheWire's public per-level documentation:
# goal + concept + commands worth learning — never a level password.

NATAS_LEVELS = [
    {
        "title": "كلمة المرور في مصدر الصفحة",
        "goal": "كلمة مرور المستوى التالي مكتوبة داخل كود HTML للصفحة "
                "نفسها (في تعليق داخل المصدر).",
        "concept": "«عرض مصدر الصفحة» أول خطوة في فحص أي صفحة ويب: ما "
                   "يصل إلى المتصفح يقرأه أي زائر.",
        "commands": ["Ctrl+U لعرض المصدر في المتصفح",
                     "curl -u natas0:natas0 http://natas0.natas.labs.overthewire.org"],
    },
    {
        "title": "حين تُعطَّل القائمة",
        "goal": "كلمة المرور في مصدر الصفحة أيضاً، لكن جافاسكربت تعطّل "
                "قائمة الزر الأيمن التي تفتح المصدر عادة.",
        "concept": "تعطيل واجهة المستخدم لا يحمي المحتوى: المصدر يبقى "
                   "متاحاً دائماً عبر أدوات المتصفح أو curl.",
        "commands": ["اكتب view-source: قبل العنوان في شريط المتصفح",
                     "أو اجلب الصفحة بـ curl كما في المستوى السابق"],
    },
    {
        "title": "مجلد الملفات المكشوف",
        "goal": "في الصفحة ملف صورة، وتصفّح مجلد الملفات الذي جاءت منه "
                "يكشف ملفاً نصياً فيه كلمة المرور.",
        "concept": "قوائم المجلدات المكشوفة (Directory Listing) تسرّب "
                   "أسماء الملفات ومحتوياتها لأي زائر.",
        "commands": ["افتح مسار /files/ في المتصفح",
                     "curl -u <المستخدم>:<كلمة المرور> <رابط المستوى>/files/"],
    },
    {
        "title": "خريطة الممنوعات",
        "goal": "ملف robots.txt في جذر الموقع يدلّ على مجلد «سرّي» ممنوع "
                "على العناكب — داخله ملف فيه كلمة المرور.",
        "concept": "robots.txt يعلن للعناكب ما يجب تجنّبه، فيعلن في "
                   "الوقت نفسه لأي قارئ أين ينظر.",
        "commands": ["افتح /robots.txt في المتصفح",
                     "ثم افتح المسار الممنوع المذكور فيه"],
    },
    {
        "title": "من أين جئت؟",
        "goal": "الصفحة ترفض الدخول إلا إذا جئت من عنوان محدد تخبرك به "
                "هي نفسها — عدّل ترويسة Referer لتطابقه.",
        "concept": "ترويسة Referer يرسلها المتصفح ويمكن تزويرها بأدوات "
                   "مثل curl؛ لذلك لا تصلح أساساً للحماية.",
        "commands": ["curl -e <العنوان المطلوب> -u <المستخدم>:<كلمة المرور> <رابط المستوى>"],
    },
    {
        "title": "كوكي «مسجّل الدخول»",
        "goal": "الصفحة تقول إنك «مستخدم عادي» بناءً على كوكي اسمها "
                "loggedin قيمتها 0 — اجعلها 1.",
        "concept": "الكوكيز بيانات محفوظة عند العميل؛ حين يثق بها الخادم "
                   "دون تحقق يستطيع الزائر تعديلها بأدوات المطور.",
        "commands": ["أدوات المطور ← Application ← Cookies ثم عدّل القيمة",
                     "curl -b loggedin=1 -u <المستخدم>:<كلمة المرور> <رابط المستوى>"],
    },
    {
        "title": "السرّ داخل الكود",
        "goal": "نموذج يطلب «سرّاً»، وكود الصفحة معروض وفيه ملف مضمّن "
                "(includes/secret.inc) يحمل السرّ نفسه.",
        "concept": "عرض كود المصدر للزوار يكشف ملفات مضمّنة ومسارات "
                   "داخلية كان يجب أن تبقى على الخادم.",
        "commands": ["افتح رابط «view sourcecode» في الصفحة",
                     "ثم افتح مسار الملف المضمّن المذكور في الكود"],
    },
    {
        "title": "معامل يفتح الملفات",
        "goal": "صفحتا home وabout تُعرضان عبر معامل page=، وكلمة المرور "
                "في ملف النظام /etc/natas_webpass/natas8 — اجعل المعامل "
                "يشير إليه.",
        "concept": "تضمين الملفات المحلية (LFI): تمرير مسار ملف إلى "
                   "معامل يُضمَّن في الصفحة دون تحقق يفتح ملفات الخادم.",
        "commands": ["جرّب ?page=home ثم ?page=about ولاحظ تغيّر المحتوى",
                     "ثم ?page=/etc/natas_webpass/natas8"],
    },
    {
        "title": "فكّ الترميز المتسلسل",
        "goal": "نموذج «سرّ» آخر وكوده معروض: السرّ مخزّن بعد ترميزه "
                "بتسلسل معلن (عكس النص ثم Base64 ثم Hex) — فكّ السلسلة "
                "بالترتيب العكسي.",
        "concept": "الترميز ليس تشفيراً: أي سلسلة ترميزات معروفة الخطوات "
                   "تُفكّ خطوة بخطوة، ولا سرّية فيها.",
        "commands": ["اقرأ دالة encodeSecret في الكود المعروض",
                     "xxd -r -p لفك الـHex", "base64 -d لفك Base64",
                     "rev لعكس النص"],
    },
]

KRYPTON_LEVELS = [
    {
        "title": "فكّ Base64",
        "goal": "صفحة اللعبة تنشر سلسلة Base64؛ فكّ ترميزها لتحصل على "
                "كلمة مرور الدخول إلى krypton1 عبر SSH.",
        "concept": "Base64 صيغة ترميز للنقل لا تشفير؛ تُفكّ بأمر واحد "
                   "ومتاح للجميع.",
        "commands": ["echo S1JZUFRPTklTR1JFQVQ= | base64 -d",
                     "ssh krypton1@krypton.labs.overthewire.org -p 2231"],
    },
    {
        "title": "شيفرة الإزاحة ROT13",
        "goal": "في مجلد /krypton/krypton1 ملف شرح وملف «keyfile» فيه "
                "كلمة مرور المستوى التالي مشفّرة بإزاحة أبجدية ثابتة.",
        "concept": "شيفرة قيصر تدوّر الأبجدية بعدد ثابت من المواضع؛ "
                   "أمر tr يدوّر الحروف بالمقابل.",
        "commands": ["cd /krypton/krypton1", "cat README",
                     "cat keyfile | tr 'A-Za-z' 'N-ZA-Mn-za-m'"],
    },
    {
        "title": "المشفّر الجاهز على الخادم",
        "goal": "في /krypton/krypton2 برنامج «encrypt» يشفّر أي نص بشيفرة "
                "قيصر بمفتاح ثابت، وملف كلمة المرور مشفّر بالمفتاح نفسه؛ "
                "أدخل للمشفّر نصاً تعرفه لتستنتج الإزاحة ثم فكّ الملف.",
        "concept": "هجوم النصّ المعروف (Known Plaintext): إدخال الأبجدية "
                   "كاملة إلى المشفّر يكشف إزاحته مباشرة.",
        "commands": ["mkdir /tmp/<اسم-يصعب-تخمينه> ثم cd إليه",
                     "echo ABCDEFGHIJKLMNOPQRSTUVWXYZ | /krypton/krypton2/encrypt",
                     "tr بالإزاحة المعكوسة على ملف كلمة المرور"],
    },
    {
        "title": "تحليل التكرار",
        "goal": "في /krypton/krypton3 عدة ملفات مشفّرة بشيفرة إبدال "
                "أحادية وملف كلمة المرور مشفّر مثلها؛ حلّل تكرار الحروف "
                "في النصوص الكبيرة وقارنه بتكرار الإنجليزية المعروف "
                "لتبني جدول الإبدال.",
        "concept": "تحليل التكرار (Frequency Analysis) يكسر الإبدال "
                   "الأحادي، لأن توزيع الحروف بصمة ثابتة للّغة.",
        "commands": ["cat found1 found2 found3 | fold -w1 | sort | uniq -c | sort -nr",
                     "tr بجدول الإبدال المستنتَج على ملف كلمة المرور"],
    },
    {
        "title": "فيجينير بمفتاح قصير",
        "goal": "النصوص في /krypton/krypton4 مشفّرة بشيفرة فيجينير "
                "بمفتاح طوله 6 أحرف؛ كل عمود سادس شيفرة قيصر مستقلة "
                "تُكسر بتحليل التكرار وحده.",
        "concept": "فيجينير ليست شيفرة واحدة بل عدة شيفرات قيصر متناوبة؛ "
                   "معرفة طول المفتاح تحوّلها إلى مسائل قيصر منفصلة.",
        "commands": ["افصل الأعمدة الستة (بأداة مثل cut أو سكربت قصير)",
                     "حلّل تكرار كل عمود على حدة كما في المستوى السابق"],
    },
    {
        "title": "فيجينير بمفتاح مجهول الطول",
        "goal": "مثل المستوى السابق لكن طول المفتاح غير معروف (بين 3 "
                "و30)؛ حدّد الطول أولاً إحصائياً، ثم اكسر الأعمدة واحداً "
                "واحداً.",
        "concept": "تحديد طول مفتاح فيجينير بمؤشر التطابق (Index of "
                   "Coincidence) قبل تحليل التكرار هو خطوة الكسر "
                   "الكلاسيكية.",
        "commands": ["جرّب أطوالاً مرشّحة وقارن مؤشر التطابق لكل طول",
                     "ثم تحليل تكرار لكل عمود كما تعلّمت"],
    },
]

TRAINING_GAMES = {
    "bandit": {
        "name": "Bandit",
        "levels": TRAINING_LEVELS,
        "level_footer": "نفّذها بنفسك داخل جلستك على خادم اللعبة؛ كلمة "
                        "مرور المستوى التالي تبقى عندك في ملاحظاتك "
                        "الخاصة — لا ترسلها إلى البوت.",
    },
    "natas": {
        "name": "Natas",
        "levels": NATAS_LEVELS,
        "intro": (
            "🌐 مسار OverTheWire Natas — أمن الويب\n\n"
            "لعبة تعليمية عامة من OverTheWire لتعلّم أساسيات أمن تطبيقات "
            "الويب من جهة الخادم: مصدر الصفحات، robots.txt، ترويسات "
            "HTTP، الكوكيز، تضمين الملفات، وفكّ الترميز. كل مستوى صفحة "
            "ويب على عنوانها الخاص باسم مستخدم natasN، وكلمة مرور "
            "المستوى التالي مخبّأة فيها خلف درس بسيط مقصود للتدريب.\n\n"
            "تلعب من متصفحك أنت (أو curl من طرفيتك). دوري إرشادي فقط "
            "كما في Bandit: لا أتصل بخادم اللعبة، ولا أنفّذ شيئاً، ولا "
            "أطلب أو أخزّن أي كلمة مرور.\n\n"
            "🔌 بيانات الدخول العامة (ينشرها OverTheWire نفسه):\n"
            "العنوان: http://natas0.natas.labs.overthewire.org\n"
            "اسم المستخدم: natas0 — كلمة المرور: natas0\n"),
        "level_footer": "نفّذها بنفسك في متصفحك أو طرفيتك؛ كلمة مرور "
                        "المستوى التالي تبقى عندك — لا ترسلها إلى البوت.",
    },
    "krypton": {
        "name": "Krypton",
        "levels": KRYPTON_LEVELS,
        "intro": (
            "🔐 مسار OverTheWire Krypton — التشفير الكلاسيكي\n\n"
            "لعبة تعليمية عامة من OverTheWire في كسر الشيفرات الكلاسيكية "
            "بيدك: Base64، شيفرة قيصر والإبدال، تحليل التكرار، فيجينير، "
            "وتحديد طول المفتاح إحصائياً. ملفات كل مستوى في مجلد "
            "/krypton/ على خادم اللعبة.\n\n"
            "تلعب من طرفيتك أنت عبر SSH. دوري إرشادي فقط كما في "
            "Bandit: لا أتصل بخادم اللعبة، ولا أنفّذ شيئاً، ولا أطلب "
            "أو أخزّن أي كلمة مرور.\n\n"
            "🔌 بيانات الدخول العامة (ينشرها OverTheWire نفسه في صفحة "
            "المستوى ٠):\n"
            "المضيف: krypton.labs.overthewire.org — المنفذ: 2231\n"
            "أول حساب: krypton1، وكلمة مروره منشورة مشفّرةً بـBase64 "
            "في صفحة اللعبة: S1JZUFRPTklTR1JFQVQ= — فكّها بنفسك في "
            "المستوى ٠ من الدليل.\n"
            "ssh krypton1@krypton.labs.overthewire.org -p 2231\n"),
        "level_footer": "نفّذها بنفسك داخل جلستك على خادم اللعبة؛ كلمة "
                        "مرور المستوى التالي تبقى عندك في ملاحظاتك "
                        "الخاصة — لا ترسلها إلى البوت.",
    },
}


def _game_progress_line(game, user_id):
    current = training_get_level(user_id, game)
    total = len(TRAINING_GAMES[game]["levels"])
    if current >= total:
        return f"📈 تقدّمك: 🏆 أكملت كل المستويات الـ{total} — أحسنت!"
    if current:
        return (f"📈 تقدّمك: أكملت {current} من {total} — "
                f"مستواك الحالي: {current}")
    return "📈 تقدّمك: لم تبدأ بعد — ابدأ بالمستوى ٠."


def game_home_text(game, user_id):
    return (TRAINING_GAMES[game]["intro"] + "\n"
            + _game_progress_line(game, user_id))


def game_kb(game):
    return kb([
        [("📖 دليل المستويات", f"tg_levels:{game}"),
         ("📈 تقدّمي", f"tg_progress:{game}")],
        [("🎓 ركن التدريب", "training")],
    ])


def game_levels_kb(game):
    levels = TRAINING_GAMES[game]["levels"]
    rows = []
    for i in range(0, len(levels), 2):
        row = [(f"المستوى {i}", f"tg_level:{game}:{i}")]
        if i + 1 < len(levels):
            row.append((f"المستوى {i + 1}", f"tg_level:{game}:{i + 1}"))
        rows.append(row)
    rows.append([(f"🏠 {TRAINING_GAMES[game]['name']}", f"tg_home:{game}")])
    return kb(rows)


def game_level_kb(game, level):
    return kb([
        [("✅ أنجزت هذا المستوى", f"tg_done:{game}:{level}")],
        [("📖 كل المستويات", f"tg_levels:{game}"),
         (f"🏠 {TRAINING_GAMES[game]['name']}", f"tg_home:{game}")],
    ])


def game_progress_kb(game, current):
    rows = []
    if current < len(TRAINING_GAMES[game]["levels"]):
        rows.append([(f"▶️ افتح المستوى {current}",
                      f"tg_level:{game}:{current}")])
    rows.append([("🔁 إعادة تعيين تقدّمي", f"tg_reset:{game}")])
    rows.append([(f"🏠 {TRAINING_GAMES[game]['name']}", f"tg_home:{game}")])
    return kb(rows)


def game_level_text(game, level):
    g = TRAINING_GAMES[game]
    item = g["levels"][level]
    commands = "\n".join(f"• {c}" for c in item["commands"])
    return (
        f"🎓 {g['name']} — المستوى {level}: {item['title']}\n\n"
        f"🎯 الهدف: {item['goal']}\n\n"
        f"💡 المفهوم الجديد: {item['concept']}\n\n"
        f"⌨️ أوامر جديرة بالتعلّم:\n{commands}\n\n"
        + g["level_footer"])


def game_progress_text(game, user_id):
    g = TRAINING_GAMES[game]
    current = training_get_level(user_id, game)
    total = len(g["levels"])
    if current >= total:
        return (f"📈 تقدّمك في {g['name']}: 🏆 أكملت كل المستويات "
                f"({total}). راجع أي مستوى من الدليل متى شئت.")
    title = g["levels"][current]["title"]
    return (f"📈 تقدّمك في {g['name']}: أكملت {current} من {total} "
            f"مستويات.\nمستواك الحالي: {current} — {title}.\n"
            "التقدّم يُحفظ كما تُصرّح به بنفسك بزر «أنجزت هذا المستوى» "
            "في صفحة كل مستوى.")


# ------------------------------------------------- academy (bot v12.7)
# «منهج الفهم والحماية» — an attack-mechanism & defense curriculum
# inside the Training Corner: 8 lessons, one per attack family, each
# in four layers (the mechanism narrated step by step at the concept /
# protocol level, what the defender sees, practical defense, and where
# to practise hands-on in legitimate labs). Guidance content only,
# under the same limits as the rest of the corner: the bot never
# connects, never executes, and never handles credentials. Progress
# is the student's own self-declared counter, stored with
# game='academy' and advanced strictly in lesson order 1→8.
#
# HARD CONTENT RULE (enforced by tests in test_bot_v127.py): lesson
# texts contain NO operational attack instructions — no attack-tool
# command lines or syntax, no flags for attack tools, no payloads,
# no tool configuration walkthroughs. Attack tools are referred to
# by category. Defensive / detection / admin commands ARE written in
# full in the defense layer, under the same standard as the Command
# Library.

ACADEMY_LAYERS = [
    ("🧩 سيناريو التنفيذ مرحلة بمرحلة", "scenario"),
    ("👀 ما يراه المدافع", "defender"),
    ("🛡️ الحماية العملية", "defense"),
    ("🧪 أين تتمرّن بيدك", "lab"),
]

ACADEMY_LESSONS = [
    {
        "title": "التصيّد والهندسة الاجتماعية",
        "scenario": (
            "الهجوم يستهدف الإنسان لا الجهاز، ويمرّ بخمس مراحل:\n"
            "١) الاستطلاع: يجمع المهاجم معلومات علنية عن الهدف "
            "(أسماء الموظفين ومديريهم من الشبكات المهنية، شكل رسائل "
            "الشركة الحقيقية، المورّدين الذين تتعامل معهم).\n"
            "٢) بناء الطُّعم: نطاق إنترنت مشابه للأصلي باختلاف حرف "
            "واحد أو بنطاق فرعي مضلّل، وصفحة دخول مقلّدة تطابق "
            "الأصلية شكلاً، أو مرفق يبدو فاتورة أو تقريراً.\n"
            "٣) الإيصال: رسالة بريد أو رسالة فورية أو رمز QR أو "
            "مكالمة انتحال (موظف دعم، مدير مستعجل)، برسالة تستثير "
            "الاستعجال أو الخوف أو الطمع — لأن التسرّع يعطّل التدقيق.\n"
            "٤) الحصاد: الضحية تُدخل بياناتها في الصفحة المقلّدة "
            "فتصل إلى المهاجم لحظياً. والجيل الأخطر يستخدم وسيطاً "
            "عكسياً: موقع يمرّر جلستك الحقيقية إلى الخدمة الأصلية "
            "فتدخل فعلياً بنجاح — لكن الوسيط يلتقط ملفات تعريف "
            "الجلسة بعد المصادقة، فيتجاوز بذلك حتى المصادقة "
            "الثنائية القائمة على الرموز.\n"
            "٥) الاستغلال: دخول فوري بالجلسة المسروقة، ثم تصيّد "
            "داخلي من الحساب المخترق نفسه لأنه موثوق لدى الزملاء.\n"
            "ينجح لأنه يخاطب العادات البشرية: الثقة بالسلطة، وضغط "
            "الوقت، وصعوبة تمييز نطاق مقلّد على شاشة هاتف صغيرة."),
        "defender": (
            "ما يراه المدافع حول هذا الهجوم:\n"
            "• ترويسات البريد: رسائل تفشل في فحوص SPF وDKIM وDMARC "
            "أو يختلف فيها عنوان «الرد إلى» عن المرسل الظاهر، "
            "ومرسلون من نطاقات سُجّلت قبل أيام.\n"
            "• سجلّات بوابة البريد والويب: روابط إلى نطاقات مشابهة "
            "لنطاق المؤسسة أو لنطاقات خدمات معروفة، وزيارات قصيرة "
            "متكررة لصفحة دخول مقلّدة.\n"
            "• بلاغات المستخدمين — أثمن مؤشر وأسرعه غالباً: موظف "
            "واحد يبلّغ عن رسالة مريبة قد يكشف حملة كاملة.\n"
            "• بعد النجاح: تسجيل دخول من بلد أو جهاز غير معتاد "
            "للحساب مباشرة بعد فتح الرسالة، وقواعد إعادة توجيه "
            "بريد جديدة ينشئها الحساب المخترق لإخفاء الردود."),
        "defense": (
            "الحماية العملية طبقات:\n"
            "• مصادقة ثنائية مقاومة للتصيّد: مفاتيح أمان عتادية "
            "ومفاتيح المرور (Passkeys بمعيار FIDO2) — لأنها تربط "
            "المصادقة بالنطاق الحقيقي فلا تعمل في صفحة مقلّدة "
            "مهما أُتقنت، خلافاً لرموز الرسائل والتطبيقات.\n"
            "• على نطاقك أنت: انشر SPF وDKIM وفعّل DMARC بسياسة "
            "الرفض (p=reject) حتى لا ينتحل أحد بريد مؤسستك — "
            "بطاقة النطاق وتدقيق البريد في بوتنا يعرضان حالة هذه "
            "السجلّات لأي نطاق.\n"
            "• زرّ إبلاغ عن التصيّد داخل بريد الموظفين، وثقافة "
            "تكافئ المبلّغ لا تعاقبه، وتدريب توعية بمحاكاة داخلية "
            "مصرّح بها من إدارة المؤسسة.\n"
            "• عادة شخصية ذهبية: لا تُدخل بيانات دخول من رابط "
            "وصلك؛ افتح التطبيق أو الموقع الرسمي بنفسك. ومدير "
            "كلمات المرور حليفك: لا يقترح كلمة المرور في نطاق "
            "مقلّد لأنه يطابق النطاق حرفياً."),
        "lab": (
            "أين تتمرّن بيدك بشكل مشروع:\n"
            "• غرف الهندسة الاجتماعية والتصيّد في منصات "
            "المختبرات التعليمية (مثل TryHackMe) — بيئات معزولة "
            "مصممة للتدريب.\n"
            "• محاكاة توعية داخل مؤسستك أنت وبتصريح إدارتها "
            "الكتابي فقط، بهدف تدريب الموظفين لا إحراجهم.\n"
            "• ولأساسيات صفحات الويب التي تُبنى بها الصفحات "
            "المقلّدة: مسار Natas في ركن التدريب عندنا."),
    },
    {
        "title": "هجمات كلمات المرور: التخمين الحيّ وكسر التجزئات",
        "scenario": (
            "مساران مختلفان تماماً:\n"
            "أ) التخمين الحيّ ضد خدمة تسجيل الدخول نفسها. أبطأ "
            "صوره «الرشّ»: تجربة كلمة مرور شائعة واحدة (مثل "
            "كلمات الموسم والسنة) على حسابات كثيرة دفعة واحدة، "
            "لأن محاولة واحدة لكل حساب لا تطلق أقفال الحماية. "
            "وأخبثها «الحشو»: أخذ أزواج بريد وكلمات مرور من "
            "اختراقات سابقة معلنة وتجربتها كما هي على خدمات "
            "أخرى — ينجح لأن كثيرين يعيدون استخدام كلمة المرور "
            "نفسها في كل مكان.\n"
            "ب) الكسر خارج الخط: هنا المهاجم حصل أصلاً على ملف "
            "تجزئات (من قاعدة بيانات مخترقة)، فيعمل على جهازه "
            "دون أن يلمس الضحية: قواميس كلمات حقيقية مسرّبة، "
            "وقواعد تحوير تحاكي عادات البشر (أول حرف كبير، "
            "وإلحاق سنة أو رمز)، وأقنعة أنماط، بسرعة مليارات "
            "المحاولات بالثانية على بطاقات الرسوميات. التجزئة "
            "السريعة غير المملّحة (كأسر MD5 وNTLM) تنهار أمام "
            "هذا، بينما خوارزميات التجزئة الحديثة البطيئة "
            "المملّحة (مثل bcrypt وArgon2) صُمّمت لتجعل كل "
            "محاولة مكلفة فتصمد.\n"
            "الفرق الجوهري: التخمين الحيّ يُرصد ويُقفل، أما "
            "الكسر خارج الخط فصامت تماماً ولا يظهر عند الضحية."),
        "defender": (
            "ما يراه المدافع:\n"
            "• في سجلّات المصادقة: موجات فشل دخول (في ويندوز "
            "الحدث 4625، وفي لينكس أسطر «Failed password» في "
            "سجلّ المصادقة)، ثم نجاح وحيد بعد سلسلة فشل — توقيع "
            "كلاسيكي.\n"
            "• في الرشّ: فشل واحد لكل حساب لكن عبر مئات الحسابات "
            "من مصدر واحد في زمن قصير، وارتفاع جماعي في أقفال "
            "الحسابات.\n"
            "• في الحشو: نجاحات دخول من بلدان وأجهزة لم يستخدمها "
            "أصحاب الحسابات قط، فور صدور تسريب جديد لخدمة "
            "مشهورة.\n"
            "• راقب بنفسك على خوادمك: أسطر الفشل في سجلّ "
            "المصادقة وأحداث 4625 المتكررة أول ما يجب أن يلفت "
            "نظرك في أي مراجعة صباحية."),
        "defense": (
            "الحماية العملية:\n"
            "• مصادقة ثنائية للجميع — تهزم الحشو والرشّ حتى لو "
            "صحّت كلمة المرور.\n"
            "• سياسة قفل وتأخير تصاعدي بعد محاولات فاشلة، "
            "وتنبيه آلي عند تجاوز عتبة فشل. في ويندوز تُضبط "
            "عتبة القفل من سياسات الحساب، ويمكنك مراجعة أحداث "
            "الفشل بأمر المدافع:\n"
            "Get-WinEvent -LogName Security | Where-Object Id -eq 4625\n"
            "• في لينكس، راقب وقيّد خدمة الدخول عن بُعد:\n"
            "grep \"Failed password\" /var/log/auth.log | tail -20\n"
            "وأدوات مثل Fail2ban تحظر المصدر آلياً بعد عدد من "
            "المحاولات.\n"
            "• للمستخدم: عبارة مرور طويلة وفريدة لكل خدمة عبر "
            "مدير كلمات مرور، فتنهار قيمة أي تسريب.\n"
            "• للمطوّر: لا تخزّن كلمات المرور إلا بتجزئة بطيئة "
            "مملّحة حديثة، واحظر عند التسجيل كلمات المرور "
            "الظاهرة في التسريبات المعروفة."),
        "lab": (
            "أين تتمرّن بيدك بشكل مشروع:\n"
            "• غرف هجمات كلمات المرور والدفاع عنها في منصات "
            "المختبرات (TryHackMe وغيرها) على حسابات تدريبية "
            "تخصّ المختبر نفسه.\n"
            "• مختبرك المنزلي: آلة افتراضية تملكها، جرّب عليها "
            "محاولات دخول فاشلة بنفسك وراقب كيف تظهر في "
            "سجلّاتها — فهم المؤشرات من جهة المدافع أولاً.\n"
            "• ومسار Bandit في ركن التدريب عندنا يبني أساس "
            "لينكس الذي تقرأ به هذه السجلّات."),
    },
    {
        "title": "سرقة بيانات الاعتماد واختطاف الجلسات",
        "scenario": (
            "يبدأ هذا الهجوم بعد موطئ قدم أول على جهاز واحد، "
            "وهدفه التحرّك بلا كسر كلمات مرور جديدة:\n"
            "١) حصاد الذاكرة: نظام التشغيل يُبقي في ذاكرة عملية "
            "المصادقة موادَّ الجلسات المسجّلة حالياً (تجزئات "
            "وتذاكر دخول) ليعمل تسجيل الدخول الأحادي. من يقرأ "
            "تلك الذاكرة بصلاحية عالية يحصد مواد كل من سجّل "
            "دخوله على الجهاز — ومن هنا خطر دخول المسؤولين إلى "
            "محطات عمل عادية.\n"
            "٢) حصاد المخازن: قواعد بيانات الاعتماد المحلية "
            "ومتصفحات تحفظ كلمات مرور وملفات تعريف جلسات.\n"
            "٣) تمرير التجزئة: بروتوكولات مصادقة شبكية قديمة "
            "تقبل التجزئة نفسها إثباتاً للهوية بدل كلمة المرور "
            "الأصلية — فالمهاجم «يمرّر» التجزئة المسروقة إلى "
            "جهاز آخر فيُقبَل كأنه صاحبها، دون أن يعرف كلمة "
            "المرور يوماً.\n"
            "٤) تمرير التذكرة وسرقة الجلسة: تذاكر Kerberos "
            "وملفات تعريف جلسات المتصفح تُسرق وتُستخدَم من "
            "جهاز المهاجم فتُفتح الخدمات مباشرة.\n"
            "الخلاصة المفاهيمية: في هذه العائلة، التجزئة "
            "والتذكرة وملف الجلسة «مفاتيح» بحد ذاتها — سرقتها "
            "كسرقة المفتاح لا كنسخ القفل."),
        "defender": (
            "ما يراه المدافع:\n"
            "• أحداث دخول شبكي ناجحة (في ويندوز: الحدث 4624 "
            "من النوع 3 أو 9) لحسابات على أجهزة لا تستخدمها "
            "عادة، وتحققّات NTLM (الحدث 4776) من محطات غير "
            "متوقعة.\n"
            "• غياب مريب للفشل: لا موجات 4625 هنا، لأن المهاجم "
            "لا يخمّن — يسرق ويمرّر، فيبدو دخوله «شرعياً».\n"
            "• عمليات تقرأ ذاكرة عملية المصادقة — ترصدها أدوات "
            "الحماية الطرفية (EDR) وتسجّلها أدوات مراقبة "
            "العمليات (مثل Sysmon بحدث الوصول إلى العمليات).\n"
            "• حسابات إدارية تسجّل دخولها إلى محطات عمل عادية "
            "ثم تظهر جلستها بعدها من جهاز آخر."),
        "defense": (
            "الحماية العملية:\n"
            "• فعّل حماية عملية المصادقة في ويندوز (Credential "
            "Guard وعزل LSASS) حتى لا تُقرأ مواد الجلسات من "
            "الذاكرة، وعطّل بروتوكولات المصادقة القديمة "
            "والتخزين الصريح للبيانات القابلة للعكس.\n"
            "• انضباط إداري: حسابات المسؤولين لا تسجّل دخولها "
            "إلا من محطات إدارة مخصصة ومحصّنة، وحساب منفصل "
            "تماماً للبريد والتصفح اليومي.\n"
            "• كلمات مرور فريدة لكل جهاز للمسؤول المحلي "
            "(حلول مثل LAPS) حتى لا تفتح سرقة جهازٍ الشبكةَ "
            "كلها.\n"
            "• راقب كمدافع:\n"
            "Get-WinEvent -LogName Security | Where-Object Id -in 4624,4776\n"
            "وراجع «نوع الدخول» ومصدره: نجاحات شبكية لحسابات "
            "إدارية من محطات عادية هي أول ما يُسأل عنه.\n"
            "• مصادقة حديثة ومفاتيح أمان حيث أمكن، وتقليل "
            "صلاحيات الجميع إلى الحد الأدنى."),
        "lab": (
            "أين تتمرّن بيدك بشكل مشروع:\n"
            "• غرف Active Directory الدفاعية والهجومية في "
            "منصات المختبرات (TryHackMe) — شبكات تدريبية "
            "معزولة أُعدّت لهذا.\n"
            "• مختبر منزلي خاص بك: نطاق تجريبي من آلات "
            "افتراضية تملكها، تطبّق فيه التحصينات وتراقب "
            "الأحداث بنفسك.\n"
            "• ومسارا Bandit وKrypton في ركن التدريب عندنا "
            "يبنيان أساس التعامل مع الأنظمة والتجزئات نظرياً."),
    },
    {
        "title": "التنصّت والرجل في الوسط",
        "scenario": (
            "المهاجم هنا يجلس «بين» طرفين يظنّ كلٌّ منهما أنه "
            "يكلّم الآخر:\n"
            "١) تسميم جداول الجيران (ARP) على الشبكة المحلية: "
            "بروتوكول ARP يربط العناوين بلا أي تحقق، فيعلن "
            "المهاجم مراراً أن عنوان بوابة الشبكة عند جهازه "
            "هو، فتوجَّه إليه حركة الأجهزة ويمرّرها بعد قراءتها "
            "أو تعديلها.\n"
            "٢) تسميم بروتوكولات اكتشاف الأسماء المحلية "
            "(LLMNR وNBT-NS): حين يفشل DNS في حلّ اسم، تسأل "
            "الأجهزة شبكتها المحلية بثّاً «من يعرف هذا الاسم؟» "
            "فيردّ المهاجم «أنا هو» — فتتصل به الضحية وتبدأ "
            "مصادقة شبكية يلتقط منها تجزئة قابلة للكسر لاحقاً.\n"
            "٣) نقطة وصول لاسلكية وهمية باسم شبكة معروفة، "
            "وانتحال خادم DNS لتوجيه الأسماء إلى عناوينه.\n"
            "٤) محاولة خفض الاتصال المشفّر إلى غير مشفّر حيث "
            "تسمح الخدمة بذلك، ليقرأ المحتوى صراحة.\n"
            "كلها تستغل بروتوكولات قديمة صُمّمت لشبكات موثوقة "
            "صغيرة، وما زالت مفعّلة افتراضياً."),
        "defender": (
            "ما يراه المدافع:\n"
            "• تغيّرات متكررة ومريبة في جدول ARP: عنوان البوابة "
            "يرتبط بعنوان عتادي (MAC) يتغيّر أو يتكرر لجهازين. "
            "قارن بنفسك على جهازك:\n"
            "arp -a\n"
            "• في محلّلات الحركة (Wireshark) تنبيهات عناوين "
            "عتادية مكررة واستجابات ARP بلا طلبات.\n"
            "• أجهزة تحلّ أسماء داخلية إلى محطات عمل بدل "
            "الخوادم، واستجابات اكتشاف أسماء محلية من أجهزة "
            "لا ينبغي أن تجيب.\n"
            "• شكاوى مستخدمين من تحذيرات شهادات أو صفحات دخول "
            "«مختلفة قليلاً» على شبكة بعينها."),
        "defense": (
            "الحماية العملية:\n"
            "• عطّل LLMNR وNBT-NS عبر سياسات المجموعة في شبكات "
            "ويندوز — إغلاقهما يقطع مسار التسميم الأشهر، واعتمد "
            "على DNS وحده.\n"
            "• على المبدّلات المُدارة: فعّل فحص ARP الديناميكي "
            "(Dynamic ARP Inspection) ومراقبة DHCP (DHCP "
            "Snooping) حتى لا تُقبل إعلانات ARP الكاذبة.\n"
            "• HTTPS فقط مع HSTS على خدماتك، وتحقّق من تحذيرات "
            "الشهادات لا تتجاوزها أبداً — التحذير هو الإنذار "
            "المصمم لهذا الهجوم.\n"
            "• على الشبكات العامة: شبكة افتراضية خاصة (VPN) "
            "موثوقة، ولا تُدخل بيانات حساسة عبر شبكة لا تعرف "
            "صاحبها.\n"
            "• كمدافع، راقب جدول ARP للخوادم الحساسة وقارنه "
            "بخط أساس، وفعّل تنبيهات أدوات مراقبة الشبكة عند "
            "تغيّر MAC البوابة."),
        "lab": (
            "أين تتمرّن بيدك بشكل مشروع:\n"
            "• مختبرك المنزلي: آلتان افتراضيتان على شبكة معزولة "
            "تملكها + محلّل حركة Wireshark — اقرأ الترافيك "
            "وحلّل إعلانات ARP بنفسك.\n"
            "• عيّنات الالتقاط التدريبية الرسمية المنشورة على "
            "موقع Wireshark للتدريب على قراءة الحركة دون لمس "
            "أي شبكة حقيقية.\n"
            "• غرف أساسيات الشبكات والتحليل في منصات "
            "المختبرات (TryHackMe)."),
    },
    {
        "title": "الحقن في تطبيقات الويب",
        "scenario": (
            "فكرة أمّ واحدة بثلاثة أوجه: التطبيق يخلط «بيانات» "
            "المستخدم بـ«أوامر» المفسّر لأنه يثق بالمدخلات:\n"
            "• حقن قواعد البيانات (SQLi): حقل بحث أو دخول "
            "يُدرج نصّه داخل استعلام قاعدة البيانات كما هو. "
            "حين يغيّر المهاجم بنية النص بعلامات الاستعلام "
            "نفسها، يتغيّر منطق الاستعلام: تجاوز لشرط الدخول، "
            "أو استخراج تدريجي للمحتوى سؤالاً بسؤال عبر ردود "
            "«صح/خطأ» أو عبر فروق زمن الاستجابة — استخراج "
            "أعمى حرفاً حرفاً دون أن يرى البيانات مباشرة.\n"
            "• البرمجة عبر المواقع (XSS): نصّ من مستخدم يُعرض "
            "في صفحة مستخدم آخر دون ترميز، فيعمل داخل متصفح "
            "الضحية بصلاحيات جلستها: أفعال باسمها أو سرقة "
            "جلستها. قد يكون مخزّناً (تعليق/ملف شخصي يصيب كل "
            "زائر) أو منعكساً (رابط ملغوم).\n"
            "• حقن الأوامر: تطبيق يستدعي أوامر نظام لمعالجة "
            "مدخل (تحويل ملف، اختبار اتصال) فيفصل المهاجم "
            "بأدوات الربط في الصدفة أمراً إضافياً من عنده.\n"
            "الجذر واحد: بيانات دخلت قناة الأوامر."),
        "defender": (
            "ما يراه المدافع:\n"
            "• في سجلّات التطبيق وقاعدة البيانات: أخطاء بنية "
            "استعلامات متكررة، وطلبات تحمل في معاملاتها كلمات "
            "من لغة الاستعلام وعلامات تنصيص غير معتادة.\n"
            "• موجات ردود خطأ 500 على مسار واحد، وفروق زمن "
            "استجابة بنمط منتظم مريب (علامة الاستخراج الأعمى "
            "بالتوقيت).\n"
            "• تنبيهات جدار تطبيقات الويب (WAF)، وتقارير "
            "مستخدمين عن محتوى غريب يظهر في الصفحات (وجه "
            "XSS المخزّن).\n"
            "• راجع كمدافع سجلّات خادم الويب عن المسارات "
            "المشتبه بها:\n"
            "grep -i \"error\" /var/log/apache2/error.log | tail -30"),
        "defense": (
            "الحماية العملية للمطوّر والمسؤول:\n"
            "• استعلامات مُعاملة (Prepared Statements) في كل "
            "تعامل مع قاعدة البيانات — تفصل البيانات عن بنية "
            "الاستعلام فصلاً بنيوياً، وهي الإصلاح الجذري لا "
            "الترقيع.\n"
            "• تحقّق من المدخلات بقوائم السماح (ما الشكل "
            "المقبول؟) لا بقوائم المنع، وترميز المخرجات حسب "
            "سياق عرضها (HTML/رابط/برنامج) ضد XSS، وتجنّب "
            "بناء أوامر نظام من مدخلات — استخدم مكتبات آمنة "
            "بدل الصدفة.\n"
            "• أقل صلاحية لحساب قاعدة بيانات التطبيق: حساب "
            "لا يقرأ إلا جداوله ولا يملك صلاحيات إدارة.\n"
            "• WAF طبقة إضافية مفيدة للرصد والتخفيف، لا بديل "
            "عن الإصلاح في الشيفرة.\n"
            "• اختبر تطبيقاتك أنت بأدوات الفحص المصرح بها "
            "في مختبرك، وراجع سجلّات الأخطاء دورياً — "
            "الأخطاء الصامتة هي أول رسائل الاستكشاف."),
        "lab": (
            "أين تتمرّن بيدك بشكل مشروع:\n"
            "• أكاديمية PortSwigger لأمن الويب: مختبرات "
            "رسمية لكل عائلة حقن، تتدرج من الأساسيات إلى "
            "المتقدم، في بيئة مصممة للكسر والتعليم.\n"
            "• مسار Natas في ركن التدريب عندنا لأساسيات "
            "أمن الويب من جهة الخادم.\n"
            "• تطبيقات تدريبية ضعيفة عمداً (مثل DVWA وJuice "
            "Shop) تثبّتها على جهازك أو مختبرك المحلي فقط."),
    },
    {
        "title": "تجاوز ضوابط الوصول",
        "scenario": (
            "التطبيق هنا يتحقق جيداً من «من أنت؟» وينسى "
            "السؤال الثاني: «ما المسموح لك به تحديداً؟»\n"
            "• مرجع كائن غير آمن (IDOR): الطلب يحمل معرّفاً "
            "(رقم طلب، رقم ملف، رقم فاتورة) فيغيّره المهاجم "
            "إلى معرّف غيره — والخادم يعرض البيانات لأنه "
            "تحقق من الدخول ولم يتحقق من «الملكية». معرّفات "
            "متسلسلة تجعل الجار التالي معروفاً سلفاً.\n"
            "• التصفّح القسري: مسارات إدارية أو ملفات داخلية "
            "غير مرتبطة من الواجهة لكنها موجودة وبلا حماية "
            "— من يعرف المسار أو يخمّنه يدخل.\n"
            "• التلاعب بالمعاملات: حقول يرسلها العميل ويصدّقها "
            "الخادم (دور المستخدم، سعر المنتج، حالة الطلب) "
            "فيعدّلها المهاجم قبل الإرسال.\n"
            "• وظائف بلا فحص على مستوى الدالة: نقطة نهاية "
            "إدارية تستجيب لأي مستخدم مسجّل لأن الفحص وُضع "
            "في الواجهة فقط وأُخفي الزرّ — والإخفاء ليس "
            "حماية.\n"
            "• رموز جلسة تُقبل بتوقيع ضعيف أو بخوارزمية "
            "بلا تحقق فعلي، فيُعاد تشكيلها بصلاحيات أوسع.\n"
            "الدرس: كل فحص في جهة العميل ديكور؛ الحماية "
            "قرار خادم في كل طلب."),
        "defender": (
            "ما يراه المدافع:\n"
            "• في سجلّات خادم الويب: حسابات عادية تطلب "
            "مسارات إدارية وتنجح (ردود 200 بدل 403)، وطلبات "
            "بمعرّفات متسلسلة سريعة من مستخدم واحد يتصفّح "
            "كائنات ليست له.\n"
            "• أنماط وصول خارج سلوك الحساب: مستخدم يقرأ "
            "مئات السجلّات، أو يصل لملفات خارج قسمه.\n"
            "• راجع كمدافع:\n"
            "grep \"/admin\" /var/log/apache2/access.log\n"
            "واسأل: أيّ هذه الطلبات الناجحة من حسابات غير "
            "إدارية؟\n"
            "• شكاوى «رأيت بيانات غيري» من المستخدمين — "
            "بلاغ واحد منها قضية كاملة لا ملاحظة عابرة."),
        "defense": (
            "الحماية العملية:\n"
            "• فحص صلاحية على الخادم عند كل طلب ولكل كائن: "
            "هل هذا المستخدم مالك هذا السجلّ أو مخوّل له؟ "
            "الدور + الملكية معاً، والإنكار هو الافتراضي.\n"
            "• معرّفات عشوائية غير متسلسلة للكائنات الحساسة "
            "حتى لا يكون «التالي» معروفاً.\n"
            "• لا تثق بأي حقل يصلك من العميل في قرارات "
            "الصلاحية أو الأسعار أو الحالات — أعد حسابها "
            "واشتقاقها خادمياً.\n"
            "• اختبارات صلاحيات آلية في خط تطويرك: لكل "
            "نقطة نهاية، اختبار «مستخدم عادي» و«مالك آخر» "
            "يجب أن يفشلا — وكرّرها مع كل إصدار.\n"
            "• سجّل طلبات الوصول الحساسة وراجعها؛ كشف "
            "التجاوز يبدأ من سجلّ يُقرأ فعلاً."),
        "lab": (
            "أين تتمرّن بيدك بشكل مشروع:\n"
            "• مختبرات ضوابط الوصول في أكاديمية PortSwigger "
            "— سيناريوهات IDOR وصلاحيات واقعية في بيئة "
            "تدريبية.\n"
            "• مسار Natas في ركن التدريب عندنا (مستويات "
            "الكوكيز والمصادر والتضمين تعلّم عقلية «ماذا "
            "يحدث لو غيّرت هذا؟»).\n"
            "• تطبيقك التدريبي المحلي (DVWA ونحوه على "
            "جهازك) لتبني نسخة معيبة ثم تصلحها بنفسك."),
    },
    {
        "title": "تصعيد الصلاحيات",
        "scenario": (
            "المهاجم داخل أصلاً بحساب محدود (أو جلسة تطبيق)، "
            "ويبحث عن الفجوة التي تجعله جذراً/نظاماً:\n"
            "• خدمات تعمل بصلاحيات عالية بينما ملفاتها أو "
            "مجلداتها قابلة للكتابة من حسابات عادية — يعدّل "
            "ما ستنفّذه الخدمة بصلاحيتها.\n"
            "• مهام مجدولة تشغّل سكربتات في مسارات يستطيع "
            "تعديلها.\n"
            "• في لينكس: برامج ببتّ SUID أو صلاحيات sudo "
            "واسعة لبرامج تمنح صدفة أو كتابة ملفات، فيتحول "
            "«المسموح» إلى «الكلي».\n"
            "• أنوية وبرامج قديمة بثغرات معروفة لم تُصحَّح "
            "— نافذة بين الإعلان والترقيع.\n"
            "• كنوز الإهمال: كلمات مرور وبيانات اعتماد "
            "مكتوبة في ملفات إعدادات أو سكربتات على الجهاز "
            "نفسه، وصلاحيات «مؤقتة» مُنحت ونُسيت.\n"
            "تنتشر أدوات فحص آلية لهذه العائلة تمسح الأنماط "
            "المعروفة منهجياً (من فئتها أدوات تدقيق مثل "
            "LinPEAS وWinPEAS) — لكن الفهم اليدوي للأنماط "
            "هو ما يبني المدافع والمهاجم معاً."),
        "defender": (
            "ما يراه المدافع:\n"
            "• عمليات جديدة تعمل بصلاحية النظام وُلدت من "
            "عمليات غير معتادة (تسجّلها أدوات مراقبة "
            "العمليات مثل Sysmon بحدث إنشاء العملية).\n"
            "• تعديلات على خدمات ومهام مجدولة، وإنشاء "
            "حسابات أو إضافتها لمجموعات المسؤولين (في "
            "ويندوز: الحدثان 4728 و4732 لإضافات مجموعات "
            "الأمان).\n"
            "• قراءة جماعية لملفات إعدادات وتجوال استكشافي "
            "في مسارات النظام من حساب عادي.\n"
            "• راجع كمدافع إضافات المسؤولين:\n"
            "Get-WinEvent -LogName Security | Where-Object Id -in 4728,4732"),
        "defense": (
            "الحماية العملية:\n"
            "• التصحيحات بلا تأجيل لأنوية النظام والخدمات "
            "العاملة بصلاحيات عالية أولاً.\n"
            "• راجع الامتيازات دورياً واسأل عن كل واحدة "
            "«لماذا ما زالت؟»: sudo الممنوح، أعضاء مجموعات "
            "الإدارة، بتّات SUID غير اللازمة — أزلها.\n"
            "sudo -l\n"
            "يعرض ما تسمح به سياسة sudo لك — راجعه على "
            "خوادمك كما يراجعه المهاجم.\n"
            "• احمِ مسارات الخدمات والمهام المجدولة من "
            "كتابة غير المسؤولين، ولا تشغّل خدمة بصلاحية "
            "أعلى من حاجتها.\n"
            "• لا بيانات اعتماد في ملفات نصية على الأجهزة؛ "
            "استخدم خزائن أسرار، ودوّر أي سرّ سكن ملفاً.\n"
            "• مراقبة طرفية (EDR) وتنبيه عند إنشاء حسابات "
            "وإضافات مجموعات إدارية."),
        "lab": (
            "أين تتمرّن بيدك بشكل مشروع:\n"
            "• غرف تصعيد الصلاحيات للينكس وويندوز في "
            "منصات المختبرات (TryHackMe) — آلات تدريبية "
            "مزروعة بالأخطاء عمداً.\n"
            "• مختبرك المنزلي: آلة افتراضية تزرع فيها "
            "أخطاء الإعداد بنفسك ثم تكتشفها وتصلحها — "
            "وجهتا الدرس في تجربة واحدة.\n"
            "• ومسار Bandit في ركن التدريب عندنا أساس "
            "لينكس الذي تُبنى عليه هذه المهارة."),
    },
    {
        "title": "الأنفاق والتمحور داخل الشبكة",
        "scenario": (
            "بعد موطئ قدم على جهاز واحد داخل شبكة مقسّمة، "
            "يواجه المهاجم جدراناً داخلية: هدفه الحقيقي في "
            "قطاع لا يصله مباشرة. الحل مفاهيمياً: تحويل "
            "الجهاز المخترق إلى «بوابة»:\n"
            "• إعادة توجيه المنافذ: حركة تصل منفذاً على "
            "الجهاز المخترق فتُمرَّر عبر قناة قائمة إلى "
            "خادم داخلي — كأن المهاجم مدّ كابلاً عبر الجهاز.\n"
            "• أنفاق عبر جلسات مشفّرة قائمة: اتصالات إدارة "
            "بعيدة شرعية الشكل تحمل داخلها حركة إلى شبكة "
            "كاملة، فتبدو للجدر النارية جلسة واحدة بريئة.\n"
            "• وكلاء محليون يجعلون أدوات المهاجم «ترى» "
            "الشبكة الداخلية كما لو كانت شبكتها هي.\n"
            "• أنفاق عبر DNS أو HTTPS حين تُحجب المنافذ "
            "الأخرى: استعلامات DNS تُهرَّب فيها بيانات "
            "مشفّرة لأن DNS غالباً مفتوح بلا تدقيق.\n"
            "ثم يمسح الشبكة من الداخل (حيث الدفاع أضعف "
            "عادة) ويتحرك أفقياً جهازاً بعد جهاز نحو "
            "الخوادم الحساسة."),
        "defender": (
            "ما يراه المدافع:\n"
            "• اتصالات خارجة طويلة الأمد من محطات عمل إلى "
            "عناوين غير معتادة، في أوقات غير معتادة.\n"
            "• استعلامات DNS كثيفة أو طويلة بأنماط تبدو "
            "مشفّرة (أسماء فرعية طويلة عشوائية لنطاق واحد) "
            "— بصمة نفق DNS.\n"
            "• منافذ استماع جديدة على محطات وخوادم لم تكن "
            "في خط الأساس. راجع بنفسك على خوادمك:\n"
            "netstat -ano\n"
            "وقارن باستمرار — الغريب يظهر بالمقارنة.\n"
            "• حركة «شرق-غرب» بين القطاعات الداخلية لا "
            "يبررها عمل معروف، ومسح داخلي من جهاز طرفي."),
        "defense": (
            "الحماية العملية:\n"
            "• تجزئة الشبكة بجدر نارية داخلية: محطات العمل "
            "لا تكلّم الخوادم الحساسة إلا عبر بوابات "
            "مقصودة، حتى لا يكفي اختراق جهاز واحد.\n"
            "• سياسة خروج مقيّدة (Egress): الخوادم لا تتصل "
            "بالإنترنت إلا لوجهات معروفة عبر وكيل مراقب — "
            "معظم الأنفاق تموت هنا.\n"
            "• مراقبة DNS وتصفيته: حلّال داخلي واحد، وحظر "
            "النطاقات حديثة التسجيل، وتنبيه عند أحجام "
            "استعلام شاذة.\n"
            "• خط أساس لمنافذ الاستماع على الخوادم "
            "ومراجعة دورية بأمر netstat أعلاه، وتنبيه عند "
            "أي مستمع جديد.\n"
            "• مصادقة قوية على خدمات الإدارة البعيدة "
            "وتقييد مصادرها — فالنفق الشرعي الشكل يبدأ "
            "غالباً من جلسة إدارة مسروقة."),
        "lab": (
            "أين تتمرّن بيدك بشكل مشروع:\n"
            "• غرف التمحور والشبكات الداخلية في منصات "
            "المختبرات (TryHackMe) — شبكات متعددة الأجهزة "
            "مصممة للتدريب.\n"
            "• مختبرك المنزلي: ثلاث آلات افتراضية على "
            "شبكة معزولة تملكها (محطة + بوابة + خادم "
            "داخلي) — ابنِ التجزئة الصحيحة بنفسك وراقب "
            "الحركة بينها.\n"
            "• وأساسيات الشبكات في مكتبة الأوامر ومسار "
            "Bandit عندنا تبني أرضية هذا الدرس."),
    },
]


def _academy_progress_line(user_id):
    current = training_get_level(user_id, "academy")
    total = len(ACADEMY_LESSONS)
    if current >= total:
        return "📈 تقدّمك: 🏆 أكملت الدروس الثمانية كلها — أحسنت!"
    if current:
        return (f"📈 تقدّمك: أكملت {current} من {total} دروس — "
                f"درسك الحالي: {current + 1}")
    return "📈 تقدّمك: لم تبدأ بعد — ابدأ بالدرس 1."


def academy_home_text(user_id):
    return (
        "🎓 منهج الفهم والحماية — كيف يُنفَّذ وكيف يُصدّ\n\n"
        "ثمانية دروس، واحد لكل عائلة هجومية كبرى، وكل درس بأربع "
        "طبقات: آلية الهجوم مرحلة بمرحلة على مستوى المفهوم "
        "والبروتوكول (لماذا ينجح؟)، ثم ما يراه المدافع من مؤشرات "
        "وسجلّات، ثم الحماية العملية والتحصين خطوة بخطوة، وأخيراً "
        "أين تتمرّن بيدك في المختبرات المشروعة.\n\n"
        "منهج فهم لا وصفات تشغيل: لا تعليمات تنفيذ هجومية ولا "
        "أوامر أدوات هجوم ولا حمولات — أما أوامر الكشف والتحصين "
        "والإدارة الدفاعية فمكتوبة كاملة كما في مكتبة الأوامر، "
        "لأنها أدوات المدافع اليومية.\n\n"
        "تتدرّج الدروس بالترتيب من 1 إلى 8، ولا يُحتسب درس "
        "منجزاً إلا بعد إنجاز ما قبله؛ زر «✅ أنهيت هذا الدرس» "
        "في نهاية كل درس يصرّح به أنت بنفسك، كتقدّم بقية الركن.\n\n"
        + _academy_progress_line(user_id))


def academy_kb(user_id):
    current = training_get_level(user_id, "academy")
    rows = []
    for i in range(0, len(ACADEMY_LESSONS), 2):
        row = []
        for j in (i, i + 1):
            if j >= len(ACADEMY_LESSONS):
                continue
            mark = "✅ " if j < current else ("▶️ " if j == current else "")
            row.append((f"{mark}الدرس {j + 1}", f"ac_lesson:{j}:0"))
        rows.append(row)
    rows.append([("📈 تقدّمي في المنهج", "ac_progress")])
    rows.append([("🎓 ركن التدريب", "training")])
    return kb(rows)


def academy_lesson_text(idx, page):
    lesson = ACADEMY_LESSONS[idx]
    layer_title, key = ACADEMY_LAYERS[page]
    return (
        f"🎓 منهج الفهم والحماية — الدرس {idx + 1} من "
        f"{len(ACADEMY_LESSONS)}: {lesson['title']}\n"
        f"{layer_title} (طبقة {page + 1} من {len(ACADEMY_LAYERS)})\n\n"
        + lesson[key])


def academy_lesson_kb(user_id, idx, page):
    rows = []
    nav = []
    if page > 0:
        nav.append(("⬅️ الطبقة السابقة", f"ac_lesson:{idx}:{page - 1}"))
    if page < len(ACADEMY_LAYERS) - 1:
        nav.append(("الطبقة التالية ➡️", f"ac_lesson:{idx}:{page + 1}"))
    if nav:
        rows.append(nav)
    current = training_get_level(user_id, "academy")
    if page == len(ACADEMY_LAYERS) - 1 and idx == current:
        rows.append([("✅ أنهيت هذا الدرس", f"ac_done:{idx}")])
    rows.append([("📖 كل الدروس", "academy"),
                 ("🎓 ركن التدريب", "training")])
    return kb(rows)


def academy_mark_done(user_id, idx):
    """Ordered completion: only the student's current lesson can be
    marked done; progress advances exactly one lesson at a time and
    never regresses. Returns the new completed count."""
    current = training_get_level(user_id, "academy")
    if idx != current:
        return current
    return training_set_level(user_id, current + 1, "academy")


def academy_progress_text(user_id):
    current = training_get_level(user_id, "academy")
    total = len(ACADEMY_LESSONS)
    if current >= total:
        return ("📈 تقدّمك في منهج الفهم والحماية: 🏆 أكملت الدروس "
                "الثمانية كلها. راجع أي درس من قائمة الدروس متى شئت.")
    title = ACADEMY_LESSONS[current]["title"]
    return (f"📈 تقدّمك في منهج الفهم والحماية: أكملت {current} من "
            f"{total} دروس.\nدرسك الحالي: {current + 1} — {title}.\n"
            "الدروس بالترتيب: أنجز الحالي ليُحتسب الذي يليه، "
            "والتقدّم يُحفظ كما تُصرّح به بنفسك بزر «أنهيت هذا "
            "الدرس» في نهاية كل درس.")


def academy_progress_kb(user_id):
    current = training_get_level(user_id, "academy")
    rows = []
    if current < len(ACADEMY_LESSONS):
        rows.append([(f"▶️ افتح الدرس {current + 1}",
                      f"ac_lesson:{current}:0")])
    rows.append([("🔁 إعادة تعيين تقدّمي", "ac_reset")])
    rows.append([("🎓 منهج الفهم والحماية", "academy")])
    return kb(rows)



# ------------------------------------------------------ command library
# Command Library (bot v12.4): a browsable Arabic reference for the
# shell commands a beginner actually needs. Pure static content: no
# execution, no network, no state — just curated explanations, one
# concrete example each, and a common pitfall where one exists.

LIBRARY_CATEGORIES = [
    {
        "title": "📁 ملفات ومجلدات",
        "commands": [
            {"cmd": "ls",
             "what": "يعرض محتويات المجلد الحالي (أو أي مجلد تحدّده): "
                     "أسماء الملفات والمجلدات الفرعية.",
             "example": "ls -la",
             "pitfall": "الملفات المخفية (التي تبدأ بنقطة) لا تظهر إلا "
                        "بخيار -a، و-l يعرض التفاصيل."},
            {"cmd": "cd",
             "what": "يغيّر مجلد العمل الحالي الذي تُنفَّذ فيه أوامرك.",
             "example": "cd /tmp",
             "pitfall": "«cd ..» يرجع مستوى للأعلى، و«cd» وحدها تعيدك "
                        "إلى مجلدك الرئيسي."},
            {"cmd": "pwd",
             "what": "يطبع المسار الكامل للمجلد الذي أنت فيه الآن.",
             "example": "pwd"},
            {"cmd": "mkdir",
             "what": "ينشئ مجلداً جديداً بالاسم الذي تحدّده.",
             "example": "mkdir -p work/notes",
             "pitfall": "خيار -p ينشئ سلسلة المجلدات الأبوية كلها دفعة "
                        "واحدة ولا يشتكي إن وُجدت."},
            {"cmd": "cp",
             "what": "ينسخ ملفاً إلى اسم أو مكان آخر ويبقي الأصل.",
             "example": "cp file.txt copy.txt",
             "pitfall": "نسخ مجلد كامل يحتاج خيار -r (تكراري)."},
            {"cmd": "mv",
             "what": "ينقل ملفاً إلى مكان آخر، أو يعيد تسميته — النقل "
                     "وإعادة التسمية عملية واحدة.",
             "example": "mv old.txt new.txt"},
            {"cmd": "rm",
             "what": "يحذف ملفاً نهائياً — لا توجد سلة مهملات في سطر "
                     "الأوامر.",
             "example": "rm file.txt",
             "pitfall": "⚠️ لا تراجع بعد الحذف. و«rm -rf» على مجلد "
                        "يحذفه بكل ما فيه: تأكّد من المسار حرفياً قبل "
                        "التنفيذ، ولا تستخدمه أبداً على مجلدات النظام."},
            {"cmd": "file",
             "what": "يخبرك بنوع الملف من محتواه الفعلي، لا من امتداد "
                     "اسمه.",
             "example": "file data.bin"},
            {"cmd": "du",
             "what": "يقدّر حجم الملفات والمجلدات على القرص.",
             "example": "du -sh *",
             "pitfall": "خيار -h يعرض الأحجام بصيغة مقروءة (KB/MB/GB) "
                        "و-s يلخّص كل عنصر في سطر."},
        ],
    },
    {
        "title": "📄 عرض النصوص وقراءتها",
        "commands": [
            {"cmd": "cat",
             "what": "يطبع محتوى ملف كاملاً على الشاشة.",
             "example": "cat readme",
             "pitfall": "للملفات الطويلة استخدم less أو head بدل إغراق "
                        "الشاشة."},
            {"cmd": "less",
             "what": "يعرض الملف صفحة صفحة مع بحث وتنقّل بالأسهم؛ "
                     "مريح للملفات الطويلة.",
             "example": "less big.log",
             "pitfall": "مفتاح q للخروج، و/نص للبحث داخل الملف."},
            {"cmd": "head",
             "what": "يطبع أول أسطر من ملف (10 افتراضياً).",
             "example": "head -n 3 file.txt"},
            {"cmd": "tail",
             "what": "يطبع آخر أسطر من ملف، وخيار -f يتابع ما يُكتب "
                     "فيه لحظياً (مثالي للسجلات).",
             "example": "tail -f app.log"},
            {"cmd": "echo",
             "what": "يطبع نصاً أو قيمة على الشاشة، أو يكتبه في ملف "
                     "بإعادة التوجيه.",
             "example": "echo hello > out.txt",
             "pitfall": "«>» يستبدل محتوى الملف كاملاً؛ «>>» يضيف في "
                        "آخره دون مسح."},
            {"cmd": "wc",
             "what": "يعدّ الأسطر والكلمات والأحرف (البايتات) في ملف "
                     "أو في ناتج أمر.",
             "example": "wc -l data.txt"},
        ],
    },
    {
        "title": "🔎 بحث وتصفية",
        "commands": [
            {"cmd": "grep",
             "what": "يبحث عن نص أو نمط داخل الملفات ويطبع السطور "
                     "المطابقة فقط.",
             "example": "grep millionth data.txt",
             "pitfall": "-i يتجاهل حالة الأحرف، و-r يبحث داخل مجلد "
                        "كامل بكل ملفاته."},
            {"cmd": "find",
             "what": "يبحث عن الملفات بخصائصها: الاسم والحجم والنوع "
                     "والمالك والأذونات.",
             "example": "find . -type f -size 33c",
             "pitfall": "رسائل «Permission denied» تُسكَت بإضافة "
                        "2>/dev/null في آخر الأمر."},
            {"cmd": "sort",
             "what": "يفرز أسطر الإدخال أبجدياً (أو رقمياً بخيار -n).",
             "example": "sort names.txt"},
            {"cmd": "uniq",
             "what": "يتعامل مع الأسطر المكررة المتجاورة: يحذفها أو "
                     "يعدّها أو يعرض الفريدة فقط (-u).",
             "example": "sort data.txt | uniq -u",
             "pitfall": "لا يكتشف التكرار إلا إذا كانت الأسطر متجاورة "
                        "— لذلك يُسبق بـ sort دائماً تقريباً."},
            {"cmd": "tr",
             "what": "يترجم الأحرف حرفاً بحرف (أو يحذفها بخيار -d) في "
                     "الإدخال المارّ عبره.",
             "example": "cat keyfile | tr 'A-Za-z' 'N-ZA-Mn-za-m'",
             "pitfall": "المثال أعلاه هو ROT13 نفسه: تدوير الأبجدية "
                        "13 موضعاً."},
            {"cmd": "strings",
             "what": "يستخرج السلاسل النصية المقروءة من داخل ملف "
                     "ثنائي.",
             "example": "strings data.bin | grep ==="},
            {"cmd": "xxd",
             "what": "يعرض محتوى الملف بصيغة سداسية عشرية (Hex) مع "
                     "النص المقابل، ويعكس التحويل بخيار -r.",
             "example": "xxd file.bin | head"},
        ],
    },
    {
        "title": "🌐 شبكات واتصال",
        "commands": [
            {"cmd": "ssh",
             "what": "يفتح اتصالاً مشفّراً آمناً بخادم بعيد لتسجيل "
                     "الدخول والعمل عليه من طرفيتك.",
             "example": "ssh user@host -p 2220",
             "pitfall": "كلمة المرور لا تظهر أثناء كتابتها أبداً — هذا "
                        "طبيعي ومقصود، أكمل الكتابة واضغط Enter."},
            {"cmd": "scp",
             "what": "ينسخ الملفات بين جهازك وخادم بعيد عبر اتصال SSH "
                     "المشفّر نفسه.",
             "example": "scp file.txt user@host:/tmp/"},
            {"cmd": "nc",
             "what": "«سكين الشبكة السويسرية»: يفتح اتصالات TCP/UDP "
                     "خاماً للاتصال بمنفذ أو الاستماع عليه وإرسال "
                     "البيانات واستقبالها.",
             "example": "nc host 1234",
             "pitfall": "تختلف الخيارات قليلاً بين نسخ nc؛ «nc -h» "
                        "يعرض ما تدعمه نسختك."},
            {"cmd": "curl",
             "what": "يجلب الصفحات والملفات عبر HTTP/HTTPS من سطر "
                     "الأوامر، مع تحكّم كامل بالترويسات والكوكيز "
                     "والبيانات المرسلة.",
             "example": "curl -sI https://example.com",
             "pitfall": "-sI يعرض ترويسات الرد فقط؛ و-u user:pass "
                        "للمصادقة الأساسية، و-e لتعيين Referer."},
        ],
    },
    {
        "title": "🗜️ ضغط وترميز",
        "commands": [
            {"cmd": "tar",
             "what": "يجمع ملفات ومجلدات في أرشيف واحد، وغالباً مضغوطاً "
                     "بـ gzip (اللاحقة .tar.gz أو .tgz).",
             "example": "tar -xzf bundle.tar.gz",
             "pitfall": "تذكّر الحروف: x للفكّ، c للإنشاء، z للضغط، "
                        "f لاسم الملف — والإنشاء: tar -czf out.tgz dir/"},
            {"cmd": "gzip",
             "what": "يضغط ملفاً واحداً في مكانه ويستبدله بنسخة .gz؛ "
                     "والفك بـ gunzip أو gzip -d.",
             "example": "gzip big.log"},
            {"cmd": "base64",
             "what": "يرمّز البيانات بصيغة Base64 أو يفكّ ترميزها "
                     "بخيار -d — ترميز للنقل، وليس تشفيراً ولا حماية.",
             "example": "echo S1JZUFRPTklTR1JFQVQ= | base64 -d"},
        ],
    },
    {
        "title": "🛡️ صلاحيات ونظام",
        "commands": [
            {"cmd": "chmod",
             "what": "يغيّر أذونات ملف: من يستطيع قراءته وكتابته "
                     "وتنفيذه (المالك، المجموعة، غيرهم).",
             "example": "chmod +x script.sh",
             "pitfall": "أذونات واسعة مثل 777 تفتح الملف للجميع قراءة "
                        "وكتابة وتنفيذاً — تجنّبها إلا لسبب واعٍ."},
            {"cmd": "history",
             "what": "يعرض سجل الأوامر التي نفّذتها سابقاً، لتستعيد "
                     "أمراً قديماً بدل إعادة كتابته.",
             "example": "history | grep ssh"},
            {"cmd": "man",
             "what": "يعرض دليل الاستخدام الرسمي لأي أمر: وصفه وكل "
                     "خياراته وأمثلة عليه.",
             "example": "man grep",
             "pitfall": "مفتاح q للخروج من الدليل — واقرأ قبل أن تجرّب "
                        "عشوائياً."},
        ],
    },
]


def library_kb():
    rows = [[(cat["title"], f"lib_cat:{i}")]
            for i, cat in enumerate(LIBRARY_CATEGORIES)]
    rows.append([("🏠 القائمة الرئيسية", "main_menu")])
    return kb(rows)


def library_home_text():
    count = sum(len(c["commands"]) for c in LIBRARY_CATEGORIES)
    return (
        "📚 مكتبة الأوامر\n\n"
        f"مرجع عربي سريع لـ{count} أمراً من أوامر سطر الأوامر التي "
        "يحتاجها المبتدئ فعلاً — نفس الأوامر التي تظهر في أدلة ركن "
        "التدريب. لكل أمر: شرح مبسّط لما يفعله، ومثال حيّ واحد، "
        "وتنبيه عن خطأ شائع عند وجوده.\n\n"
        "المكتبة مرجع للقراءة فقط: البوت لا ينفّذ أي أمر هنا — "
        "التجربة تجري في طرفيتك أنت (وفي مختبرات التدريب المصرّح بها "
        "كألعاب OverTheWire).\n\n"
        "اختر فئة:")


def library_cat_kb(cat_idx):
    cat = LIBRARY_CATEGORIES[cat_idx]
    rows = [[(c["cmd"], f"lib_cmd:{cat_idx}:{i}")]
            for i, c in enumerate(cat["commands"])]
    rows.append([("📚 كل الفئات", "library"),
                 ("🏠 القائمة الرئيسية", "main_menu")])
    return kb(rows)


def library_cat_text(cat_idx):
    cat = LIBRARY_CATEGORIES[cat_idx]
    names = "، ".join(c["cmd"] for c in cat["commands"])
    return (f"📚 مكتبة الأوامر — {cat['title']}\n\n"
            f"أوامر هذه الفئة: {names}\n\nاختر أمراً لعرض شرحه ومثاله:")


def library_cmd_kb(cat_idx):
    return kb([
        [("↩️ أوامر الفئة", f"lib_cat:{cat_idx}"),
         ("📚 كل الفئات", "library")],
        [("🏠 القائمة الرئيسية", "main_menu")],
    ])


def library_cmd_text(cat_idx, cmd_idx):
    cat = LIBRARY_CATEGORIES[cat_idx]
    item = cat["commands"][cmd_idx]
    text = (f"📚 {item['cmd']} — {cat['title']}\n\n"
            f"💡 ماذا يفعل: {item['what']}\n\n"
            f"⌨️ مثال: {item['example']}")
    if item.get("pitfall"):
        text += f"\n\n⚠️ تنبيه: {item['pitfall']}"
    return text


# ------------------------------------------------------- my progress card
# My Progress card (bot v12.4): a summary built ONLY from rows already
# stored in the bot's own SQLite database — per-game training levels,
# and the user's scan-request counts by status with first/last dates.
# Nothing is estimated or invented: a user with no stored requests
# simply sees that stated.

_REQUEST_STATUS_LABELS = [
    ("completed", "✔️ مكتملة"),
    ("pending", "⏳ بانتظار قرار الأدمن"),
    ("approved", "✅ معتمدة"),
    ("scanning", "🔄 قيد الفحص"),
    ("rejected", "🚫 مرفوضة"),
    ("failed", "❌ فاشلة"),
]


def user_request_stats(user_id):
    """Real per-user counts from scan_requests; zeros/None when the
    user has no stored requests."""
    stats = {"total": 0, "by_status": {}, "first_at": None,
             "last_at": None, "username": None}
    if not user_id:
        return stats
    with db() as c:
        rows = c.execute(
            "SELECT status, COUNT(*) AS n FROM scan_requests"
            " WHERE user_id=? GROUP BY status", (user_id,)).fetchall()
        span = c.execute(
            "SELECT MIN(created_at) AS first_at, MAX(created_at) AS last_at"
            " FROM scan_requests WHERE user_id=?", (user_id,)).fetchone()
        urow = c.execute(
            "SELECT username FROM scan_requests WHERE user_id=?"
            " ORDER BY created_at DESC LIMIT 1", (user_id,)).fetchone()
    for r in rows:
        stats["by_status"][r["status"]] = int(r["n"])
        stats["total"] += int(r["n"])
    if span:
        stats["first_at"] = span["first_at"]
        stats["last_at"] = span["last_at"]
    if urow:
        stats["username"] = urow["username"]
    return stats


def _fmt_date(ts):
    if not ts:
        return None
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def progress_card_text(user_id):
    lines = ["📊 بطاقة تقدّمي", ""]
    standing = "👑 مشرف البوت" if (ADMIN_ID and user_id == ADMIN_ID) \
        else "👤 مستخدم"
    lines.append(f"حالة الحساب: {standing}")
    stats = user_request_stats(user_id)
    if stats["username"]:
        lines.append(f"الاسم المسجل في طلباتك: {stats['username']}")
    lines.append("")
    lines.append("🎓 التدريب (تقدّم تُصرّح به بنفسك):")
    for key in ("bandit", "natas", "krypton"):
        g = TRAINING_GAMES[key]
        lvl = training_get_level(user_id, key)
        lines.append(f"• {g['name']}: أكملت {lvl} من {len(g['levels'])}")
    lines.append(f"• منهج الفهم والحماية: أكملت "
                 f"{training_get_level(user_id, 'academy')} من "
                 f"{len(ACADEMY_LESSONS)} دروس")
    lines.append(f"• اختبرني: أفضل نتيجة "
                 f"{training_get_level(user_id, 'quiz')} من "
                 f"{QUIZ_SESSION_LEN}")
    lines.append("")
    if stats["total"]:
        lines.append(f"📋 طلبات الفحص المسجلة: {stats['total']}")
        for status, label in _REQUEST_STATUS_LABELS:
            n = stats["by_status"].get(status)
            if n:
                lines.append(f"• {label}: {n}")
        first = _fmt_date(stats["first_at"])
        if first:
            lines.append(f"أول طلب مسجل: {first}")
    else:
        lines.append("📋 طلبات الفحص: لا توجد طلبات مسجلة لك بعد.")
    lines.append("")
    lines.append("تُبنى هذه البطاقة من سجلات البوت المحفوظة فقط، "
                 "ولا تُقدَّر فيها أي أرقام.")
    if ADMIN_ID and user_id == ADMIN_ID:
        backend, reason = storage_status()
        if backend == "postgres":
            lines.append("🧠 التخزين (للمشرف): قاعدة Postgres "
                         "الدائمة (D1) — البيانات تبقى عبر "
                         "إعادة التشغيل.")
        elif reason:
            lines.append("🧠 التخزين (للمشرف): محلي مؤقت — "
                         "تعذّر الاتصال بـPostgres (" + reason +
                         ") رغم ضبط DATABASE_URL.")
        else:
            lines.append("🧠 التخزين (للمشرف): محلي مؤقت — "
                         "DATABASE_URL غير مضبوط بعد.")
    return "\n".join(lines)


def progress_card_kb():
    return kb([
        [("🎓 ركن التدريب", "training"), ("📋 طلباتي", "my_requests")],
        [("🏠 القائمة الرئيسية", "main_menu")],
    ])


# ---------------------------------------------------------------- tg card
# Public Telegram account card (catalogue item W8): public data only — the
# public t.me preview page plus Bot API getChat for public chats. Telegram
# does not publish real creation dates, so the creation period is an
# approximate range inferred from the numeric ID and always labelled as
# an estimate.

TG_ID_DATE_RANGES = [
    (10_000_000, "2013 – 2014"),
    (50_000_000, "2014 – 2015"),
    (100_000_000, "2015 – 2016"),
    (200_000_000, "2016 – 2017"),
    (400_000_000, "2017 – 2019"),
    (700_000_000, "2019 – 2020"),
    (1_100_000_000, "2020 – 2021"),
    (1_700_000_000, "2021 – 2022"),
    (2_600_000_000, "2022 – 2023"),
    (4_000_000_000, "2023 – 2024"),
]

TG_KIND_LABELS = {"channel": "قناة", "supergroup": "مجموعة خارقة",
                  "group": "مجموعة", "private": "مستخدم", "bot": "بوت"}


def estimate_creation_period(user_id):
    """Approximate account-creation period from the numeric ID range."""
    if not isinstance(user_id, int) or isinstance(user_id, bool) or user_id <= 0:
        return None
    for upper, label in TG_ID_DATE_RANGES:
        if user_id < upper:
            return label
    return "2024 – 2026"


def parse_tg_query(text):
    """Parse a card query: @username / t.me link / bare username / numeric ID.

    Returns ("username", name) or ("id", int) or None."""
    value = (text or "").strip()
    m = re.search(r"(?:https?://)?t\.me/([A-Za-z0-9_]{5,32})", value)
    if m:
        return ("username", m.group(1))
    value = value.lstrip("@").strip()
    if re.fullmatch(r"-?\d{5,20}", value):
        return ("id", int(value))
    if re.fullmatch(r"[A-Za-z0-9_]{5,32}", value):
        return ("username", value)
    return None


def _meta_content(page, prop):
    m = re.search(r'<meta[^>]+property="%s"[^>]+content="([^"]*)"' % prop, page)
    if not m:
        m = re.search(r'<meta[^>]+content="([^"]*)"[^>]+property="%s"' % prop, page)
    return html.unescape(m.group(1)).strip() if m else ""


def parse_tme_page(page):
    """Extract public fields from a t.me/<username> preview page."""
    if not page:
        return {}
    info = {}
    title = _meta_content(page, "og:title")
    if title and title != "Telegram":
        info["name"] = title
    desc = _meta_content(page, "og:description")
    if desc:
        info["description"] = desc
    m = re.search(r'<div class="tgme_page_extra">(.+?)</div>', page, re.S)
    if m:
        extra = re.sub(r"<[^>]+>", " ", m.group(1))
        info["extra"] = re.sub(r"\s+", " ", html.unescape(extra)).strip()
    if "subscribers" in info.get("extra", ""):
        info["kind_hint"] = "channel"
    elif "members" in info.get("extra", ""):
        info["kind_hint"] = "group"
    if "What can this bot do?" in page:
        info["kind_hint"] = "bot"
        m = re.search(r'<div class="tgme_page_description">(.+?)</div>',
                      page, re.S)
        if m:
            about = re.sub(r"<[^>]+>", " ", m.group(1))
            about = re.sub(r"\s+", " ", html.unescape(about)).strip()
            if about:
                info["description"] = about
    return info


def fetch_tme_page(username):
    req = urllib.request.Request(
        f"https://t.me/{username}",
        headers={"User-Agent": "Mozilla/5.0 (compatible; CyberSecAgentBot/1.0)"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.read().decode("utf-8", "replace")
    except Exception:
        return ""


def tg_card_lookup(query, is_admin=False):
    """Build the public Telegram card text for a parsed query."""
    kind, value = query
    username = value if kind == "username" else None
    numeric_id = value if kind == "id" else None
    chat = None
    page_info = {}
    chat_ref = f"@{username}" if username else numeric_id
    try:
        res = tg("getChat", chat_id=chat_ref, _http_timeout=30)
        if res.get("ok"):
            chat = res["result"]
    except Exception:
        chat = None
    if username:
        page_info = parse_tme_page(fetch_tme_page(username))
    if chat:
        numeric_id = chat.get("id", numeric_id)
        username = chat.get("username") or username

    # Deep tier (MTProto, dedicated account): resolves what the Bot API
    # cannot — numeric ID for users, official flags, photo count, linked
    # discussion group. Dormant until TG_API_ID/TG_API_HASH/TG_SESSION
    # are configured; any failure degrades to the public card.
    deep = None
    deep_state = "off"
    try:
        import tgdeep
        if tgdeep.configured():
            deep_state = "on"
            deep = tgdeep.deep_lookup(query)
    except Exception:
        deep = None
    deep_ok = bool(deep) and not deep.get("error")
    if deep_ok:
        numeric_id = deep.get("marked_id") or deep.get("id") or numeric_id
        username = deep.get("username") or username

    name = None
    if chat:
        name = chat.get("title") or " ".join(
            x for x in [chat.get("first_name"), chat.get("last_name")]
            if x) or None
    if not name:
        name = page_info.get("name")
    if deep_ok and deep.get("name"):
        name = deep["name"]

    kind_label = None
    if chat and chat.get("type") in TG_KIND_LABELS:
        kind_label = TG_KIND_LABELS[chat["type"]]
    if page_info.get("kind_hint") == "bot" or (
            username and username.lower().endswith("bot")):
        kind_label = "بوت"
    elif page_info.get("kind_hint") in ("channel", "group"):
        kind_label = TG_KIND_LABELS[page_info["kind_hint"]]
    if not kind_label and username:
        kind_label = "مستخدم"
    if not kind_label and numeric_id is not None and numeric_id < 0:
        kind_label = "قناة/مجموعة (من صيغة المعرف)"
    if deep_ok and deep.get("kind") in (
            "user", "bot", "channel", "supergroup", "group"):
        kind_label = TG_KIND_LABELS[
            {"user": "private"}.get(deep["kind"], deep["kind"])]

    members = None
    if chat and chat.get("type") in ("channel", "supergroup", "group"):
        try:
            res = tg("getChatMemberCount", chat_id=chat["id"],
                     _http_timeout=30)
            if res.get("ok"):
                members = res["result"]
        except Exception:
            members = None

    if deep_ok and deep.get("participants") is not None:
        members = deep["participants"]

    description = None
    if chat and chat.get("description"):
        description = chat["description"]
    elif page_info.get("description"):
        description = page_info["description"]
    if deep_ok and deep.get("about"):
        description = deep["about"]

    deep_lines = []
    if deep_ok:
        if deep.get("verified"):
            deep_lines.append("✔️ موثّق رسمياً من تيليجرام")
        if deep.get("scam"):
            deep_lines.append("⚠️ موسوم «احتيالي» رسمياً من تيليجرام")
        if deep.get("fake"):
            deep_lines.append("⚠️ موسوم «مزيّف» رسمياً من تيليجرام")
        if deep.get("photos") is not None and deep.get("kind") in (
                "user", "bot"):
            deep_lines.append(f"صور الملف الشخصي العامة: {deep['photos']}")
        if deep.get("linked_username"):
            deep_lines.append(
                f"مجموعة النقاش المرتبطة: @{deep['linked_username']}")
        elif deep.get("linked_title"):
            deep_lines.append(
                f"مجموعة النقاش المرتبطة: {deep['linked_title']}")

    state_note = None
    if not deep_lines:
        if deep_state == "on" and deep and deep.get("error") == "flood":
            state_note = ("🔬 البحث العميق مقيّد مؤقتاً من تيليجرام — "
                          "أعد المحاولة بعد دقائق.")
        elif deep_state == "on" and is_admin and deep and deep.get(
                "error") == "session_not_authorized":
            state_note = "🔬 جلسة البحث العميق غير صالحة — تحتاج إعادة تفعيل."
        elif deep_state == "off" and is_admin:
            state_note = "🔬 البحث العميق غير مفعّل بعد (بانتظار خطوة التفعيل)."

    if not name and not chat and not page_info and numeric_id is None:
        msg = ("🪪 لم أجد بيانات عامة لهذا المعرف — قد يكون غير موجود "
               "أو غير عام. البيانات الخاصة لا تُجمع ولا تُعرض أبداً.")
        return msg + ("\n" + state_note if state_note else "")

    lines = ["🪪 بطاقة حساب تيليجرام (بيانات عامة)"]
    if name:
        lines.append(f"الاسم: {name}")
    if username:
        lines.append(f"المعرف: @{username}")
    if numeric_id is not None:
        lines.append(f"المعرف الرقمي: {numeric_id}")
    if kind_label:
        lines.append(f"النوع: {kind_label}")
    if members is not None:
        lines.append(f"الأعضاء/المشتركون: {members:,}")
    elif page_info.get("extra") and any(
            w in page_info["extra"] for w in ("subscribers", "members")):
        lines.append(f"إحصائية عامة: {page_info['extra']}")
    if deep_lines:
        lines.append("🔬 من البحث العميق:")
        lines.extend(deep_lines)
    elif state_note:
        lines.append(state_note)
    if numeric_id is not None and numeric_id > 0:
        period = estimate_creation_period(numeric_id)
        if period:
            lines.append(
                f"تاريخ الإنشاء التقديري: حوالي {period} "
                "(تقدير تقريبي من نطاق المعرف الرقمي — تيليجرام لا ينشر "
                "التاريخ الحقيقي)")
    if description:
        lines.append(f"الوصف العام: {description[:400]}")
    lines.append("المصدر: الصفحة العامة t.me وواجهة تيليجرام الرسمية.")
    return "\n".join(lines)


# ------------------------------------------------- phone card (R1 + R3)
def _phone_type_labels():
    import phonenumbers
    pt = phonenumbers.PhoneNumberType
    return {
        pt.MOBILE: "جوال",
        pt.FIXED_LINE: "ثابت",
        pt.FIXED_LINE_OR_MOBILE: "ثابت أو جوال",
        pt.VOIP: "صوت عبر الإنترنت (VoIP)",
        pt.TOLL_FREE: "رقم مجاني",
        pt.PREMIUM_RATE: "رقم مميز التكلفة",
        pt.SHARED_COST: "رقم مشترك التكلفة",
        pt.PAGER: "بيجر",
        pt.PERSONAL_NUMBER: "رقم شخصي",
        pt.UAN: "رقم خدمة موحد",
        pt.VOICEMAIL: "بريد صوتي",
        pt.UNKNOWN: "غير محدد",
    }


def parse_phone_number(text):
    """Parse a phone number in international format against the global
    numbering plan (libphonenumber data). Pure numbering data — no
    personal information is looked up here. Returns None when the
    number cannot be parsed at all, {"valid": False} when it parses
    but is not a real allocated number."""
    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder
    except Exception:
        return None
    raw = re.sub(r"[\s\-()]+", "", (text or "").strip())
    if raw.startswith("00"):
        raw = "+" + raw[2:]
    if not raw.startswith("+"):
        return None
    try:
        num = phonenumbers.parse(raw, None)
    except Exception:
        return None
    if not phonenumbers.is_valid_number(num):
        return {"valid": False}
    e164 = phonenumbers.format_number(
        num, phonenumbers.PhoneNumberFormat.E164)
    country = (geocoder.description_for_number(num, "ar")
               or geocoder.description_for_number(num, "en") or "")
    oper = (carrier.name_for_number(num, "ar")
            or carrier.name_for_number(num, "en") or "")
    return {"valid": True, "e164": e164, "country": country,
            "carrier": oper,
            "type": _phone_type_labels().get(
                phonenumbers.number_type(num), "غير محدد")}


def phone_card_lookup(text, is_admin=False):
    """Build the phone card: R1 numbering data + R3 public accounts
    discoverable by this number (Telegram's own discovery — only users
    who allow being found by number; WhatsApp and Signal offer no
    reliable public number check, and the card says so honestly)."""
    info = parse_phone_number(text)
    if info is None:
        return ("❌ تعذّرت قراءة الرقم — أرسله بالصيغة الدولية الكاملة "
                "(مثال: +967700000000).")
    if not info.get("valid"):
        return ("❌ الرقم غير صالح وفق خطة الترقيم العالمية — تأكد من "
                "رمز الدولة والرقم ثم أعد المحاولة.")
    lines = ["📱 بطاقة رقم هاتف (بيانات ترقيم عامة)"]
    lines.append(f"الرقم بالصيغة الدولية: {info['e164']}")
    if info.get("country"):
        lines.append(f"الدولة: {info['country']}")
    if info.get("carrier"):
        lines.append(f"المشغّل المسجل لنطاق الرقم: {info['carrier']} "
                     "(قد يختلف إن نُقل الرقم إلى مشغّل آخر)")
    lines.append(f"نوع الخط: {info['type']}")
    lines.append("الحالة: صالح وفق خطة الترقيم العالمية")
    lines.append("🔗 الحسابات العامة المرتبطة بالرقم:")
    tg_res = None
    tg_state = "off"
    try:
        import tgdeep
        if tgdeep.configured():
            tg_state = "on"
            tg_res = tgdeep.phone_lookup(info["e164"])
    except Exception:
        tg_res = None
    if tg_res and tg_res.get("found"):
        who = (f"@{tg_res['username']}" if tg_res.get("username")
               else (tg_res.get("name") or "حساب"))
        extra = (f" — المعرف الرقمي: {tg_res['id']}"
                 if tg_res.get("id") else "")
        lines.append(f"تيليجرام: يوجد حساب عام — {who}{extra}")
        if tg_res.get("verified"):
            lines.append("   ✔️ موثّق رسمياً من تيليجرام")
        if tg_res.get("scam"):
            lines.append("   ⚠️ موسوم «احتيالي» رسمياً من تيليجرام")
        if tg_res.get("fake"):
            lines.append("   ⚠️ موسوم «مزيّف» رسمياً من تيليجرام")
    elif tg_res and tg_res.get("error") == "flood":
        lines.append("تيليجرام: التحقق مقيّد مؤقتاً من تيليجرام — "
                     "أعد المحاولة بعد دقائق.")
    elif (tg_state == "on" and tg_res
          and tg_res.get("error") == "session_not_authorized" and is_admin):
        lines.append("تيليجرام: جلسة البحث غير صالحة — تحتاج إعادة تفعيل.")
    elif tg_state == "on":
        lines.append("تيليجرام: لا حساب قابل للاكتشاف بهذا الرقم — إما "
                     "غير مسجل، أو صاحبه أغلق «العثور عليّ برقمي» في "
                     "إعدادات خصوصيته.")
    elif is_admin:
        lines.append("تيليجرام: يتطلب البحث العميق المفعّل.")
    else:
        lines.append("تيليجرام: التحقق غير متاح حالياً.")
    lines.append("واتساب: لا يوفر تحققاً عاماً موثوقاً من الأرقام — "
                 "صفحته العامة متطابقة للأرقام المسجلة وغير المسجلة "
                 "(تحققنا من ذلك فعلياً)، فلا نتيجة صادقة ممكنة.")
    lines.append("سيغنال: لا يوفر أي تحقق عام من الأرقام — غير متاح "
                 "بأي طريقة رسمية.")
    lines.append("ملاحظة: ظهور أي حساب يقرره صاحبه في إعدادات اكتشافه — "
                 "ما أخفاه صاحبه لا يظهر هنا أبداً.")
    return "\n".join(lines)


def _bot_get_json(url, timeout=12):
    req = urllib.request.Request(
        url, headers={"User-Agent": "CyberSecurityAI-Agent/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def _bot_get_text(url, timeout=12, cap=524288):
    req = urllib.request.Request(
        url, headers={"User-Agent": "CyberSecurityAI-Agent/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read(cap).decode("utf-8", "replace")


_TOR_EXIT_CACHE = {"at": 0.0, "ips": set()}


def _tor_exit_set():
    """Tor's official bulk exit list, cached in memory for an hour."""
    now = time.time()
    if now - _TOR_EXIT_CACHE["at"] > 3600 or not _TOR_EXIT_CACHE["ips"]:
        try:
            text = _bot_get_text(
                "https://check.torproject.org/torbulkexitlist",
                timeout=15)
            ips = {ln.strip() for ln in text.splitlines() if ln.strip()}
            if ips:
                _TOR_EXIT_CACHE.update(at=now, ips=ips)
        except Exception:
            pass
    return _TOR_EXIT_CACHE["ips"]


def _ptr_lookup(ip):
    try:
        import dns.resolver, dns.reversename
        resolver = dns.resolver.Resolver()
        resolver.timeout = 4
        resolver.lifetime = 5
        answers = resolver.resolve(dns.reversename.from_address(ip),
                                   "PTR")
        return str(list(answers)[0]).rstrip(".")
    except Exception:
        return None


_DNSBL_ZONES = [("zen.spamhaus.org", "Spamhaus ZEN"),
                ("bl.spamcop.net", "SpamCop"),
                ("b.barracudacentral.org", "Barracuda"),
                ("dnsbl.sorbs.net", "SORBS")]


def _dnsbl_lookup(ip):
    """Mail-reputation check (IPv4 only). States per list: listed /
    clean / blocked / unknown. Spamhaus answers 127.255.255.x when the
    querying resolver is a public open resolver — that is a refusal,
    never reported as a listing."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version != 4:
        return None
    try:
        import dns.resolver
    except Exception:
        return []
    reversed_ip = ".".join(reversed(ip.split(".")))
    resolver = dns.resolver.Resolver()
    resolver.timeout = 4
    resolver.lifetime = 5
    out = []
    for zone, label in _DNSBL_ZONES:
        try:
            answers = resolver.resolve(f"{reversed_ip}.{zone}", "A")
            codes = [str(a) for a in answers]
            if any(c.startswith("127.255.255.") for c in codes):
                out.append((label, "blocked"))
            else:
                out.append((label, "listed"))
        except dns.resolver.NXDOMAIN:
            out.append((label, "clean"))
        except Exception:
            out.append((label, "unknown"))
    return out


_LIST_CACHES = {}


def _list_cached(name, builder):
    """Hourly in-memory cache for public abuse lists; a failed refresh
    falls back to the last good copy, never to invented data."""
    now = time.time()
    entry = _LIST_CACHES.get(name)
    if entry and now - entry["at"] <= 3600:
        return entry["data"]
    try:
        data = builder()
    except Exception:
        data = None
    if data is not None:
        _LIST_CACHES[name] = {"at": now, "data": data}
        return data
    return entry["data"] if entry else None


def _plain_ip_set(url, skip_prefixes=("#", ";")):
    text = _bot_get_text(url, timeout=20, cap=4194304)
    out = set()
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith(skip_prefixes):
            continue
        try:
            out.add(str(ipaddress.ip_address(ln)))
        except ValueError:
            continue
    return out


def _build_feodo():
    return _plain_ip_set(
        "https://feodotracker.abuse.ch/downloads/ipblocklist.txt")


def _build_blocklistde():
    return _plain_ip_set("https://lists.blocklist.de/lists/all.txt")


def _build_sslbl():
    text = _bot_get_text(
        "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
        timeout=20, cap=1048576)
    out = set()
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split(",")
        if len(parts) > 1:
            try:
                out.add(str(ipaddress.ip_address(parts[1].strip())))
            except ValueError:
                continue
    return out


def _build_drop():
    text = _bot_get_text("https://www.spamhaus.org/drop/drop.txt",
                         timeout=20, cap=1048576)
    nets = []
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith(";"):
            continue
        token = ln.split(";")[0].strip()
        try:
            nets.append(ipaddress.ip_network(token))
        except ValueError:
            continue
    return nets


def threat_list_hits(ip):
    """Passive matching against public abuse lists. Returns
    (hits, checked_names). A hit is a serious, sourced signal;
    absence is reported only for lists actually fetched (an empty
    list still counts as fetched)."""
    hits, checked = [], []
    addr = ipaddress.ip_address(ip)
    feodo = _list_cached("feodo", _build_feodo)
    if feodo is not None:
        checked.append("Feodo C2")
        if ip in feodo:
            hits.append("Feodo Tracker — خوادم تحكّم بوتنت C2 (abuse.ch)")
    sslbl = _list_cached("sslbl", _build_sslbl)
    if sslbl is not None:
        checked.append("SSLBL")
        if ip in sslbl:
            hits.append("SSLBL — شهادات SSL لخوادم بوتنت C2 (abuse.ch)")
    blocklist = _list_cached("blocklistde", _build_blocklistde)
    if blocklist is not None:
        checked.append("blocklist.de")
        if ip in blocklist:
            hits.append("blocklist.de — عنوان رُصد يهاجم خدمات "
                        "(SSH/بريد/ويب) خلال 48 ساعة")
    drop = _list_cached("drop", _build_drop)
    if drop is not None:
        checked.append("Spamhaus DROP")
        if any(addr in net for net in drop):
            hits.append("Spamhaus DROP — كتلة مخطوفة أو مؤجّرة لنشاط "
                        "إجرامي موثّق")
    return hits, checked


def _shodan_internetdb(ip):
    try:
        d = _bot_get_json(f"https://internetdb.shodan.io/{ip}")
        return d if isinstance(d, dict) and d.get("ports") is not None \
            else None
    except Exception:
        return None


def _rdap_info(ip):
    try:
        d = _bot_get_json(f"https://rdap.org/ip/{ip}", timeout=15)
    except Exception:
        return None
    if not isinstance(d, dict):
        return None
    info = {}
    if d.get("name"):
        info["name"] = d["name"]
    for ev in d.get("events") or []:
        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
            info["registered"] = str(ev["eventDate"])[:10]

    def walk(entities):
        for e in entities or []:
            email = None
            vcard = e.get("vcardArray") or []
            if len(vcard) > 1 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if item and item[0] == "email" and len(item) > 3:
                        email = item[3]
            if email and "abuse" in (e.get("roles") or []):
                return email
            found = walk(e.get("entities"))
            if found:
                return found
        return None

    abuse = walk(d.get("entities"))
    if abuse:
        info["abuse"] = abuse
    return info or None


def _rpki_status(asn, prefix):
    try:
        d = _bot_get_json(
            "https://stat.ripe.net/data/rpki-validation/data.json"
            f"?resource=AS{asn}&prefix={prefix}", timeout=20)
        return ((d or {}).get("data") or {}).get("status")
    except Exception:
        return None


def _greynoise(ip):
    try:
        d = _bot_get_json(f"https://api.greynoise.io/v3/community/{ip}")
        return d if isinstance(d, dict) and d.get("ip") else None
    except Exception:
        return None


def _ipinfo_lookup(ip):
    """Second, independent geolocation source (ipinfo.io), used to
    corroborate the primary source — agreement raises confidence,
    disagreement is reported honestly, never hidden."""
    try:
        d = _bot_get_json(f"https://ipinfo.io/{ip}/json", timeout=12)
    except Exception:
        return None
    if not isinstance(d, dict) or d.get("error") or d.get("bogon"):
        return None
    return d if d.get("ip") else None


_CDN_HINTS = ("cloudflare", "akamai", "fastly", "cloudfront",
              "edgecast", "stackpath", "cdn77", "gcore", "keycdn",
              "bunnycdn", "limelight", "edgio")
_HOSTING_HINTS = ("hosting", "datacenter", "data center", "hetzner",
                  "ovh", "digitalocean", "linode", "vultr",
                  "clouvider", "leaseweb", "contabo", "m247",
                  "datacamp", "choopa", "hostinger")


def _ip_ownership_verdict(owner_label, names_blob, flags, shodan_tags):
    """Explicit ownership/usage verdict synthesized from the passive
    signals the card already collects. Attribution is to the
    registered network owner — an organization — never to an
    individual: public registries name networks, not subscribers.
    Returns the verdict lines (without the section header)."""
    blob = (names_blob or "").lower()
    tags = {str(t).lower() for t in (shodan_tags or [])}
    flags = flags or {}
    evidence = 0
    if flags.get("proxy"):
        kind = "🔴 بروكسي/VPN أو خدمة تمويه — الوجه الظاهر ليس وجه المشترك"
        evidence += 1
        if any(h in blob for h in _HOSTING_HINTS):
            evidence += 1
    elif "cdn" in tags or any(h in blob for h in _CDN_HINTS):
        kind = ("شبكة توزيع محتوى (CDN) — عقدة مشتركة تخدم آلاف "
                "المواقع، ليست أصل أيٍّ منها")
        evidence += 1 if "cdn" in tags else 0
        evidence += 1 if any(h in blob for h in _CDN_HINTS) else 0
    elif flags.get("hosting") or any(h in blob for h in _HOSTING_HINTS):
        kind = "استضافة/مركز بيانات — عنوان خادم لا اتصال منزلي"
        evidence += 1 if flags.get("hosting") else 0
        evidence += 1 if any(h in blob for h in _HOSTING_HINTS) else 0
    elif flags.get("mobile"):
        kind = "شبكة جوال — كتلة مشتركين متنقّلين عند مشغّل"
        evidence += 1
    else:
        kind = ("مشغّل اتصالات/مزود إنترنت — كتلة مشتركين "
                "(سكني على الأرجح)")
        if flags.get("status") == "success" and not (
                flags.get("proxy") or flags.get("hosting") or
                flags.get("mobile")):
            # A successful classification lookup that found no
            # proxy/hosting/mobile markers is positive evidence
            # for an ordinary subscriber connection.
            evidence += 1
    confidence = ("عالية" if evidence >= 2 else
                  "متوسطة" if evidence == 1 else "أولية")
    out = []
    if owner_label:
        out.append(f"  المالك المسجّل للكتلة: {owner_label}")
    out.append(f"  نوع العنوان: {kind} (ثقة {confidence})")
    out.append("  النسبة هنا للشبكة المالكة ومؤسستها فقط — السجلّات "
               "العامة لا تربط عنواناً سكنياً أو مشتركاً باسم شخص، "
               "ومن يدّعي ذلك يعتمد بيانات مسرّبة.")
    return out


def ip_deep_lookup(text):
    """Deep passive card for any public IP: identity/ASN/BGP routing
    (RIPEstat), geolocation/ISP (ipwho.is), reverse DNS, classification
    indicators (Tor official list; proxy/hosting/mobile via ip-api),
    domains hosted on the address (public records), and mail
    reputation (DNSBL). An explicit ownership/usage verdict is
    synthesized from these signals (registered network owner +
    address class + confidence), and a second independent
    geolocation source (ipinfo.io) corroborates city/ASN — agreement
    and disagreement are both reported. Attribution is to networks
    and organizations only, never to individual subscribers.
    Public records only — no active probing; port scanning stays
    behind the admin-approval gate as always."""
    try:
        ip = validate_target(text)
    except ValueError as exc:
        return f"❌ {exc}"
    lines = [f"🔍 بطاقة بحث عميق — {ip}"]
    ptr = _ptr_lookup(ip)
    if ptr:
        lines.append(f"الاسم العكسي (PTR): {ptr}")
    basics = None
    owner_org = None
    try:
        got = _bot_get_json(f"https://ipwho.is/{ip}")
        if isinstance(got, dict) and got.get("success"):
            basics = got
    except Exception:
        basics = None
    if basics:
        conn = basics.get("connection") or {}
        loc = "، ".join(x for x in (basics.get("city"),
                                    basics.get("country")) if x)
        if loc:
            lines.append(f"الموقع التقريبي: {loc}")
        org = conn.get("isp") or conn.get("org")
        owner_org = org
        if org:
            lines.append(f"المزوّد/المنظمة: {org}")
        if basics.get("type"):
            lines.append(f"نوع العنوان: {basics['type']}")
    geo2 = _ipinfo_lookup(ip)
    asn = None
    asn_holder = None
    prefix = None
    try:
        ni = (_bot_get_json(
            "https://stat.ripe.net/data/network-info/data.json"
            f"?resource={ip}") or {}).get("data") or {}
        prefix = ni.get("prefix")
        if prefix:
            lines.append(f"بادئة الشبكة المعلنة: {prefix}")
        asns = ni.get("asns") or []
        asn = asns[0] if asns else None
    except Exception:
        asn = None
    if asn:
        holder = announced = None
        try:
            ov = (_bot_get_json(
                "https://stat.ripe.net/data/as-overview/data.json"
                f"?resource=AS{asn}", timeout=20) or {}).get("data") or {}
            holder = ov.get("holder")
        except Exception:
            pass
        asn_holder = holder
        try:
            ap = (_bot_get_json(
                "https://stat.ripe.net/data/announced-prefixes/data.json"
                f"?resource=AS{asn}", timeout=20) or {}).get("data") or {}
            announced = len(ap.get("prefixes") or []) or None
        except Exception:
            pass
        lines.append(f"النظام المستقل: AS{asn}"
                     + (f" — {holder}" if holder else ""))
        if announced:
            lines.append(f"بادئات يعلنها هذا النظام عالمياً: {announced}")
        try:
            rs = (_bot_get_json(
                "https://stat.ripe.net/data/routing-status/data.json"
                f"?resource={ip}", timeout=20) or {}).get("data") or {}
            vis = ((rs.get("visibility") or {}).get("v4") or {})
            if vis.get("ris_peers_seeing") is not None:
                lines.append(
                    f"ظهور التوجيه (BGP): تراه "
                    f"{vis['ris_peers_seeing']} من "
                    f"{vis.get('total_ris_peers', '?')} نقطة مراقبة "
                    "RIPE RIS")
            first_seen = (rs.get("first_seen") or {}).get("time")
            if first_seen:
                lines.append(f"أول ظهور مسجّل لهذا التوجيه: "
                             f"{str(first_seen)[:10]}")
        except Exception:
            pass
        if prefix:
            rpki = _rpki_status(asn, prefix)
            rpki_lines = {
                "valid": "🔐 توقيع التوجيه RPKI: صالح — إعلان هذه "
                         "البادئة من هذا النظام مصرّح تشفيرياً",
                "notfound": "🔐 توقيع التوجيه RPKI: لا شهادة مسجلة "
                            "لهذه البادئة (شائع، ليس خطراً بحد ذاته)",
                "invalid_asn": "🔐 توقيع التوجيه RPKI: 🔴 غير صالح — "
                               "النظام المعلن غير مصرّح له بهذه البادئة!",
                "invalid_length": "🔐 توقيع التوجيه RPKI: 🔴 غير صالح "
                                  "— طول البادئة المعلنة يتجاوز المصرّح",
            }
            if rpki in rpki_lines:
                lines.append(rpki_lines[rpki])
    rdap = _rdap_info(ip)
    if rdap:
        if rdap.get("name"):
            lines.append(f"📜 اسم الشبكة المسجل (RDAP): {rdap['name']}")
        if rdap.get("registered"):
            lines.append(f"تاريخ تسجيل الشبكة: {rdap['registered']}")
        if rdap.get("abuse"):
            lines.append(f"بريد الإبلاغ عن الإساءة: {rdap['abuse']}")
    shodan_tags = []
    shodan = _shodan_internetdb(ip)
    if shodan:
        lines.append("👁️ ما يكشفه العنوان عن نفسه "
                     "(فهرس Shodan — من مسوحاته الدورية):")
        ports = shodan.get("ports") or []
        if ports:
            lines.append("  منافذ مرصودة مفتوحة: " +
                         "، ".join(str(p) for p in ports[:20]))
        cpes = shodan.get("cpes") or []
        products = []
        for cpe in cpes:
            parts = str(cpe).strip("/").split(":")
            if len(parts) >= 4 and parts[1].strip("/") in ("a", "o", "h"):
                label = (parts[2] + " " + parts[3]).replace("_", " ")
                if len(parts) >= 5 and parts[4]:
                    label += " " + parts[4]
                products.append(label)
        if products:
            lines.append("  خدمات/أنظمة مرصودة بإصداراتها: " +
                         "، ".join(products[:8]))
        hostnames = shodan.get("hostnames") or []
        if hostnames:
            lines.append("  أسماء مضيف معروفة: " +
                         "، ".join(hostnames[:6]))
        tags = shodan.get("tags") or []
        shodan_tags = tags
        if tags:
            lines.append("  وسوم Shodan: " + "، ".join(tags[:6]))
        vulns = shodan.get("vulns") or []
        if vulns:
            lines.append(f"🔓 ثغرات مرتبطة بهذا العنوان في فهرس "
                         f"Shodan: {len(vulns)}")
            lines.append("  " + "، ".join(vulns[:10]))
            lines.append("  (مطابقة Shodan الآلية من إصدارات الخدمات "
                         "المرصودة — تحتاج تأكيداً بفحص فعلي قبل الجزم)")
        elif ports:
            lines.append("🔓 لا ثغرات مرتبطة بالعنوان في فهرس Shodan "
                         "حالياً.")
    hits, checked = threat_list_hits(ip)
    if checked:
        lines.append("🛡️ قوائم التهديد العامة:")
        if hits:
            for h in hits:
                lines.append(f"  🔴 مُدرج في: {h}")
        else:
            lines.append("  غير موجود في القوائم المفحوصة: " +
                         "، ".join(checked))
    lines.append("🧭 تصنيف الاتصال:")
    tor_ips = _tor_exit_set()
    if tor_ips:
        lines.append(
            "  Tor: " + ("🔴 عقدة خروج Tor حالياً — بالقائمة الرسمية"
                         if ip in tor_ips else
                         "ليس عقدة خروج Tor في القائمة الرسمية الحالية"))
    else:
        lines.append("  Tor: تعذّر جلب القائمة الرسمية الآن.")
    flags = None
    try:
        flags = _bot_get_json(
            f"http://ip-api.com/json/{ip}?fields=status,proxy,hosting,"
            "mobile")
    except Exception:
        flags = None
    if flags and flags.get("status") == "success":
        marks = []
        if flags.get("proxy"):
            marks.append("🔴 مؤشرات بروكسي/تمويه")
        if flags.get("hosting"):
            marks.append("🟠 استضافة/مركز بيانات")
        if flags.get("mobile"):
            marks.append("📶 شبكة جوال")
        if marks:
            lines.append("  " + "، ".join(marks) +
                         " (قواعد تصنيف ip-api — مؤشرات لا يقين)")
        else:
            lines.append("  لا مؤشرات بروكسي/استضافة/جوال في قواعد "
                         "ip-api — يبدو اتصالاً سكنياً عادياً")
    else:
        lines.append("  تعذّر جلب مؤشرات التصنيف من ip-api الآن.")
    grey = _greynoise(ip)
    if grey:
        cls = {"benign": "حميد", "malicious": "خبيث",
               "unknown": "غير محسوم"}.get(grey.get("classification"),
                                           grey.get("classification"))
        bits = [f"تصنيف GreyNoise: {cls}"]
        if grey.get("riot"):
            bits.append("خدمة معروفة موثوقة (RIOT)")
        if grey.get("noise"):
            bits.append("🔴 يُرصد يمسح الإنترنت جماعياً (Noise)")
        if grey.get("name"):
            bits.append(str(grey["name"]))
        lines.append("  " + " — ".join(bits))
    domains = None
    try:
        raw = _bot_get_text(
            f"https://api.hackertarget.com/reverseiplookup/?q={ip}")
        found = set()
        for ln in raw.splitlines():
            d = ln.strip().lower()
            if HOST_RE.match(d) and not d.endswith(".arpa"):
                found.add(d)
        domains = sorted(found)
    except Exception:
        domains = None
    if domains:
        lines.append(f"🌐 نطاقات مستضافة على هذا العنوان "
                     f"(سجلّات عامة): {len(domains)}")
        for d in domains[:12]:
            lines.append(f"  • {d}")
        if len(domains) > 12:
            lines.append(f"  … و{len(domains) - 12} أخرى")
    elif domains is not None:
        lines.append("🌐 لا نطاقات معروفة على هذا العنوان في سجلّات "
                     "HackerTarget العامة.")
    bl = _dnsbl_lookup(ip)
    if bl is None:
        lines.append("📧 سمعة البريد (DNSBL): القوائم الكبرى تخص "
                     "عناوين IPv4 فقط.")
    elif bl:
        listed = [l for l, s in bl if s == "listed"]
        clean = [l for l, s in bl if s == "clean"]
        blocked = [l for l, s in bl if s == "blocked"]
        if listed:
            lines.append("📧 سمعة البريد: 🔴 مُدرج في " +
                         "، ".join(listed))
        elif clean:
            lines.append("📧 سمعة البريد: غير مُدرج في " +
                         "، ".join(clean))
        else:
            lines.append("📧 سمعة البريد: تعذّر حسمها الآن.")
        if blocked:
            lines.append("  (قوائم رفضت الاستعلام عبر مُحلّل عام: " +
                         "، ".join(blocked) + " — الرفض ليس إدراجاً)")
    owner_label = None
    if rdap and rdap.get("name"):
        owner_label = rdap["name"]
    elif asn_holder:
        owner_label = asn_holder
    elif owner_org:
        owner_label = owner_org
    names_blob = " ".join(str(x) for x in (
        owner_org, asn_holder, (rdap or {}).get("name"),
        (grey or {}).get("name")) if x)
    verdict = _ip_ownership_verdict(owner_label, names_blob, flags,
                                    shodan_tags)
    geo_line = None
    if geo2 and basics:
        city1 = (basics.get("city") or "").strip()
        city2 = (geo2.get("city") or "").strip()
        org2 = geo2.get("org") or ""
        asn2 = None
        if org2.startswith("AS"):
            token = org2.split()[0][2:]
            if token.isdigit():
                asn2 = token
        asn_agree = (asn2 is None or asn is None or
                     asn2 == str(asn))
        if city1 and city2 and city1.lower() == city2.lower() \
                and asn_agree:
            geo_line = ("  🔎 تطابق المصادر: مصدران جغرافيان "
                        "مستقلان (ipwho وipinfo) متفقان على المدينة "
                        "والنظام المستقل — ثقة أعلى بالموقع التقريبي")
        elif city1 and city2 and city1.lower() != city2.lower():
            geo_line = (f"  🔎 تباين المصادر: مصدر جغرافي ثانٍ "
                        f"(ipinfo) يذكر «{city2}» بدل «{city1}» — "
                        "قواعد الموقع تختلف أحياناً، والموقع تقريبي "
                        "دائماً")
    block = ["🧭 حكم الملكية والنوع:"] + verdict
    if geo_line:
        block.append(geo_line)
    lines[1:1] = block
    lines.append("ملاحظة: استخبارات سلبية من سجلّات عامة وفهارس مسح "
                 "عامة لحظة الطلب، بلا أي مسح نشط منّا — فحص المنافذ "
                 "والثغرات الفعلي المباشر يتم من «طلب فحص جديد» "
                 "وبموافقة الأدمن كالمعتاد.")
    return "\n".join(lines)


# ---------------------------------------------------------------- passive domain tools (v12.5)
# Instant domain card + standalone email-security audit. Same doctrine
# as the deep IP card: public-record reads over HTTPS only — RDAP for
# registration data, DNS-over-HTTPS (dns.google) for the DNS picture
# and the mail records, and crt.sh certificate-transparency logs for
# the site's TLS certificate basics. No connection to the target, no
# crawling, no port probing, no engine permit, no approval gate. Every
# source failure is reported as a failure — never dressed up as an
# absent record, and nothing is inferred or fabricated.

def _doh_query(name, rtype):
    """One DNS-over-HTTPS query via Google's public resolver. Returns
    the answer data strings (empty list when the name/record does not
    exist), or None when the lookup itself failed — callers must
    distinguish 'failed' from 'absent'."""
    try:
        d = _bot_get_json(
            f"https://dns.google/resolve?name={name}&type={rtype}")
    except Exception:
        return None
    if not isinstance(d, dict) or "Status" not in d:
        return None
    if d.get("Status") not in (0, 3):  # NOERROR / NXDOMAIN carry answers
        return None
    out = []
    for ans in d.get("Answer") or []:
        data = ans.get("data")
        if isinstance(data, str) and data.strip():
            out.append(data.strip())
    return out


def _doh_txt(name):
    """TXT records with their quoted chunks joined, or None on failure."""
    raw = _doh_query(name, "TXT")
    if raw is None:
        return None
    out = []
    for item in raw:
        chunks = re.findall(r'"([^"]*)"', item)
        out.append("".join(chunks) if chunks else item)
    return out


def _domain_rdap(domain):
    """Registration data from RDAP (registrar, dates, status,
    nameservers). None when the lookup failed or answered empty."""
    try:
        d = _bot_get_json(f"https://rdap.org/domain/{domain}", timeout=15)
    except Exception:
        return None
    if not isinstance(d, dict) or d.get("errorCode"):
        return None
    info = {}
    for ev in d.get("events") or []:
        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
            info["created"] = str(ev["eventDate"])[:10]
        elif ev.get("eventAction") == "expiration" and ev.get("eventDate"):
            info["expires"] = str(ev["eventDate"])[:10]
    if d.get("status"):
        info["status"] = [str(s) for s in d["status"]][:6]
    for ent in d.get("entities") or []:
        if "registrar" in (ent.get("roles") or []):
            vcard = ent.get("vcardArray") or []
            if len(vcard) > 1 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if item and item[0] == "fn" and len(item) > 3:
                        info["registrar"] = str(item[3])[:120]
            break
    ns = [n.get("ldhName") for n in d.get("nameservers") or []
          if isinstance(n, dict) and n.get("ldhName")]
    if ns:
        info["nameservers"] = ns[:6]
    return info or None


def _domain_cert(domain):
    """Most recent certificate for the domain from the crt.sh
    transparency logs — a public-record read; the bot never connects
    to the site itself. None when unavailable or nothing published."""
    try:
        d = _bot_get_json(f"https://crt.sh/?q={domain}&output=json",
                          timeout=20)
    except Exception:
        return None
    if not isinstance(d, list) or not d:
        return None
    latest = max(d, key=lambda e: e.get("not_before") or "")
    info = {}
    if latest.get("issuer_name"):
        info["issuer"] = str(latest["issuer_name"])[:120]
    if latest.get("not_before"):
        info["not_before"] = str(latest["not_before"])[:10]
    if latest.get("not_after"):
        info["not_after"] = str(latest["not_after"])[:10]
    if latest.get("common_name"):
        info["common_name"] = str(latest["common_name"])[:120]
    return info or None


# Same common-selector list the engine's full-assessment email audit
# probes (main.py DKIM_SELECTORS), kept in step deliberately.
DKIM_SELECTORS_BOT = ["google", "selector1", "selector2", "default",
                      "mail", "k1", "s1", "smtp", "dkim", "mandrill",
                      "amazonses", "protonmail", "zoho", "yandex"]

_SPF_VERDICT_LABELS = {
    "ok": "صارم (-all) ✅",
    "softfail": "لين (~all)",
    "weak": "ضعيف الإنهاء",
    "dangerous": "⚠️ خطير — ‎+all‎ يسمح لأي خادم في العالم بالإرسال باسم النطاق",
}


def email_audit_data(domain):
    """Mail-security posture from DoH reads only: MX, SPF, DMARC,
    DKIM (common selectors), MTA-STS, TLS-RPT. Verdict rules mirror
    the engine's email_security(): -all strict, ~all softfail,
    anything else weak — with +all called out as dangerous. Each
    section carries its own state: present / absent / unknown
    (lookup failed) — a failure is never reported as absence."""
    out = {"domain": domain}
    mx_raw = _doh_query(domain, "MX")
    out["mx_failed"] = mx_raw is None
    out["mx"] = sorted(x.rstrip(".") for x in (mx_raw or []))[:6]
    txt = _doh_txt(domain)
    out["txt_failed"] = txt is None
    spf_records = [t for t in (txt or []) if t.lower().startswith("v=spf1")]
    if txt is None:
        out["spf"] = {"state": "unknown"}
    elif spf_records:
        record = spf_records[0]
        low = record.lower()
        if "+all" in low:
            verdict = "dangerous"
        elif "-all" in low:
            verdict = "ok"
        elif "~all" in low:
            verdict = "softfail"
        else:
            verdict = "weak"
        out["spf"] = {"state": "present", "record": record[:250],
                      "verdict": verdict}
    else:
        out["spf"] = {"state": "absent"}
    dmarc_txt = _doh_txt(f"_dmarc.{domain}")
    if dmarc_txt is None:
        out["dmarc"] = {"state": "unknown"}
    else:
        recs = [t for t in dmarc_txt
                if "v=dmarc1" in t.lower().replace(" ", "")]
        if recs:
            record = recs[0]
            m = re.search(r"p\s*=\s*(none|quarantine|reject)",
                          record.lower())
            pm = re.search(r"pct\s*=\s*(\d+)", record.lower())
            out["dmarc"] = {"state": "present", "record": record[:250],
                            "policy": m.group(1) if m else "unknown",
                            "pct": int(pm.group(1)) if pm else 100}
        else:
            out["dmarc"] = {"state": "absent"}
    found, dkim_failed = [], False
    for sel in DKIM_SELECTORS_BOT:
        recs = _doh_txt(f"{sel}._domainkey.{domain}")
        if recs is None:
            dkim_failed = True
        elif recs:
            found.append(sel)
    out["dkim"] = {"found": found, "checked": len(DKIM_SELECTORS_BOT),
                   "failed": dkim_failed}
    sts = _doh_txt(f"_mta-sts.{domain}")
    out["mta_sts"] = None if sts is None else any(
        t.lower().startswith("v=stsv1") for t in sts)
    rpt = _doh_txt(f"_smtp._tls.{domain}")
    out["tls_rpt"] = None if rpt is None else any(
        "v=tlsrptv1" in t.lower().replace(" ", "") for t in rpt)
    return out


def _email_verdict_line(a):
    """One-line overall verdict, consistent with the full-assessment
    email section's wording."""
    if a["mx_failed"] and a["txt_failed"]:
        return ("⚠️ الحكم العام: تعذّر إكمال التدقيق (فشلت استعلامات "
                "DNS) — أعد المحاولة لاحقاً.")
    if not a["mx"] and not a["mx_failed"]:
        return ("ℹ️ الحكم العام: النطاق لا يستقبل بريداً (لا سجلات MX) "
                "— بنود حماية البريد لا تنطبق عملياً.")
    spf = a["spf"]
    spf_key = spf.get("verdict") if spf.get("state") == "present" \
        else spf.get("state")
    dmarc = a["dmarc"]
    dmarc_key = dmarc.get("policy") if dmarc.get("state") == "present" \
        else dmarc.get("state")
    if spf_key == "ok" and dmarc_key in ("reject", "quarantine") \
            and a["dkim"]["found"]:
        return ("🟢 الحكم العام: وضع بريد قوي — SPF صارم وDMARC فعّال "
                "ومفاتيح DKIM معلنة.")
    if spf_key in ("absent", "dangerous") or dmarc_key == "absent":
        return ("🔴 الحكم العام: حماية بريد ضعيفة — النطاق معرّض "
                "لانتحال البريد المرسل باسمه.")
    return ("🟡 الحكم العام: حماية بريد جزئية — بنود ناقصة أو لينة "
            "تستحق التقوية.")


def _email_section_lines(a, detailed=False):
    """SPF / DMARC / DKIM lines shared by the domain card summary and
    the standalone audit (detailed adds records and the MTA-STS /
    TLS-RPT / DKIM-absence caveats)."""
    lines = []
    has_mx = bool(a["mx"])
    spf = a["spf"]
    if spf.get("state") == "unknown":
        lines.append("  SPF: ⚠️ تعذّر الاستعلام الآن (فشل مصدر DNS) — "
                     "لا حكم على هذا البند")
    elif spf.get("state") == "present":
        label = _SPF_VERDICT_LABELS.get(spf.get("verdict"),
                                        spf.get("verdict"))
        lines.append(f"  SPF: موجود — {label}")
        if detailed:
            lines.append(f"    السجل: {spf.get('record')}")
    elif has_mx:
        lines.append("  SPF: ❌ غائب — أي شخص يستطيع إرسال بريد "
                     "منتحلاً نطاقك")
    else:
        lines.append("  SPF: غير موجود (ولا سجلات MX)")
    dmarc = a["dmarc"]
    if dmarc.get("state") == "unknown":
        lines.append("  DMARC: ⚠️ تعذّر الاستعلام الآن — لا حكم على "
                     "هذا البند")
    elif dmarc.get("state") == "present":
        line = f"  DMARC: موجود — السياسة p={dmarc.get('policy')}"
        if dmarc.get("pct", 100) != 100:
            line += f" (تُطبق على {dmarc['pct']}% من الرسائل فقط)"
        lines.append(line)
        if detailed:
            lines.append(f"    السجل: {dmarc.get('record')}")
    elif has_mx:
        lines.append("  DMARC: ❌ غائب — لا حماية من انتحال النطاق")
    else:
        lines.append("  DMARC: غير موجود (ولا سجلات MX)")
    dkim = a["dkim"]
    if dkim["found"]:
        lines.append("  DKIM: مفاتيح معلنة للمحددات: "
                     + ", ".join(dkim["found"]))
    elif has_mx:
        lines.append(f"  DKIM: لم يُعثر على مفاتيح بين "
                     f"{dkim['checked']} محدداً شائعاً فُحص")
        if detailed:
            lines.append("    ملاحظة: الغياب من قائمة المحددات الشائعة "
                         "ليس دليلاً قاطعاً على عدم وجود DKIM "
                         "بمحددات أخرى.")
    if dkim["failed"] and detailed:
        lines.append("    ⚠️ تعذّر استعلام بعض المحددات — نتيجة DKIM "
                     "قد تكون ناقصة.")
    if detailed:
        for key, label in (("mta_sts", "MTA-STS"), ("tls_rpt", "TLS-RPT")):
            val = a.get(key)
            if val is None:
                lines.append(f"  {label}: ⚠️ تعذّر الاستعلام الآن")
            else:
                lines.append(f"  {label}: {'موجود' if val else 'غير موجود'}")
    return lines


def email_audit_lookup(text):
    """Standalone email-security audit card for one domain — passive
    DoH reads only, one verdict per item plus an overall verdict."""
    try:
        domain = validate_host(text)
    except ValueError as exc:
        return f"❌ {exc}"
    a = email_audit_data(domain)
    lines = [f"📧 تدقيق أمان البريد — {domain}"]
    if a["mx_failed"]:
        lines.append("  MX: ⚠️ تعذّر استعلام سجلات MX الآن (فشل مصدر "
                     "DNS) — لا حكم على استقبال البريد")
    elif a["mx"]:
        lines.append("  خوادم الاستقبال (MX):")
        for mx in a["mx"]:
            lines.append(f"    • {mx}")
    else:
        lines.append("  MX: لا سجلات — النطاق لا يستقبل بريداً")
    lines.extend(_email_section_lines(a, detailed=True))
    lines.append(_email_verdict_line(a))
    lines.append("ملاحظة: تدقيق سلبي فوري من سجلات DNS العامة عبر "
                 "DNS-over-HTTPS لحظة الطلب — بلا أي اتصال بخوادم "
                 "النطاق نفسه.")
    return "\n".join(lines)


def domain_card_lookup(text):
    """Instant passive card for one domain: RDAP registration, the
    DNS picture via DoH, a mail-security summary, and the site's TLS
    certificate basics from crt.sh transparency logs."""
    try:
        domain = validate_host(text)
    except ValueError as exc:
        return f"❌ {exc}"
    lines = [f"🌐 بطاقة نطاق فورية — {domain}"]
    rdap = _domain_rdap(domain)
    lines.append("\n📋 التسجيل (RDAP):")
    if rdap is None:
        lines.append("  ⚠️ تعذّر جلب بيانات التسجيل الآن — لا حكم "
                     "على هذا البند.")
    else:
        shown = False
        if rdap.get("registrar"):
            lines.append(f"  المسجّل: {rdap['registrar']}")
            shown = True
        if rdap.get("created"):
            lines.append(f"  تاريخ الإنشاء: {rdap['created']}")
            shown = True
        if rdap.get("expires"):
            lines.append(f"  انتهاء التسجيل: {rdap['expires']}")
            shown = True
        if rdap.get("status"):
            lines.append("  الحالة: " + "، ".join(rdap["status"]))
            shown = True
        if rdap.get("nameservers"):
            lines.append("  خوادم الأسماء: "
                         + "، ".join(rdap["nameservers"]))
            shown = True
        if not shown:
            lines.append("  ورد ردّ RDAP بلا بنود قابلة للعرض.")
    lines.append("\n🧭 صورة DNS (عبر DoH):")
    sections, dns_failed = [], []
    for rtype in ("A", "AAAA", "NS", "MX", "SOA", "CAA"):
        recs = _doh_query(domain, rtype)
        if recs is None:
            dns_failed.append(rtype)
        elif recs:
            shown = [r.rstrip(".") for r in recs[:5]]
            extra = f" (+{len(recs) - 5} أخرى)" if len(recs) > 5 else ""
            sections.append(f"  {rtype}: " + "، ".join(shown) + extra)
    lines.extend(sections)
    if dns_failed:
        lines.append("  ⚠️ تعذّرت استعلامات: " + ", ".join(dns_failed))
    if not sections and not dns_failed:
        lines.append("  لا سجلات ظاهرة في الأنواع الأساسية.")
    a = email_audit_data(domain)
    lines.append("\n📧 أمان البريد (ملخّص — التفاصيل في «تدقيق بريد»):")
    lines.extend(_email_section_lines(a))
    lines.append("  " + _email_verdict_line(a))
    cert = _domain_cert(domain)
    lines.append("\n🔐 شهادة TLS (سجلّات شفافية crt.sh):")
    if cert is None:
        lines.append("  ⚠️ تعذّر جلب بيانات الشهادة الآن، أو لا "
                     "شهادات منشورة لهذا النطاق.")
    else:
        if cert.get("issuer"):
            lines.append(f"  الجهة المصدِرة: {cert['issuer']}")
        if cert.get("common_name"):
            lines.append(f"  الاسم الشائع: {cert['common_name']}")
        if cert.get("not_before") or cert.get("not_after"):
            lines.append(f"  الصلاحية: {cert.get('not_before', '?')} "
                         f"← {cert.get('not_after', '?')}")
    lines.append("\nملاحظة: بطاقة سلبية فورية من سجلّات عامة (RDAP "
                 "وDNS-over-HTTPS وسجلّات شفافية الشهادات) لحظة الطلب "
                 "— بلا أي اتصال بالموقع نفسه؛ الفحص النشط يبقى "
                 "بموافقة الأدمن كالمعتاد.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.6 pack
# Advanced measurement pack (bot v12.6): three instant tools in the
# v12.2/v12.5 card tradition. (1) A deep TLS card: bounded, polite
# handshake probing of a host's PUBLIC TLS configuration (the SSL Labs
# measurement class) with an A+..F grade from a documented rule table.
# (2) A tech fingerprint from ONE polite GET of the public page.
# (3) A JWT analyzer that decodes LOCALLY only — no network, no
# signature attacks, no cracking — and never stores, logs, or echoes
# the token beyond a 10-char mask. Pure stdlib; no subprocess, no
# exploitation or injection of any kind anywhere in this section.

_BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
               "AppleWebKit/537.36 (KHTML, like Gecko) "
               "Chrome/126.0 Safari/537.36")

# ---- minimal X.509 DER reader (stdlib ssl gives no key size and an
# ---- empty dict for unverifiable certs, so the fields are read here)

def _der_read(data, pos):
    """One DER TLV at pos -> (tag, content_bytes, next_pos)."""
    if pos >= len(data):
        raise ValueError("der truncated")
    tag = data[pos]
    pos += 1
    if tag & 0x1F == 0x1F:  # multi-byte tag number
        while pos < len(data) and data[pos] & 0x80:
            pos += 1
        pos += 1
    if pos >= len(data):
        raise ValueError("der truncated")
    first = data[pos]
    pos += 1
    if first & 0x80:
        nbytes = first & 0x7F
        if nbytes == 0 or nbytes > 4 or pos + nbytes > len(data):
            raise ValueError("der bad length")
        length = int.from_bytes(data[pos:pos + nbytes], "big")
        pos += nbytes
    else:
        length = first
    end = pos + length
    if end > len(data):
        raise ValueError("der truncated")
    return tag, data[pos:end], end


def _der_children(content):
    out, pos = [], 0
    while pos < len(content):
        tag, val, pos = _der_read(content, pos)
        out.append((tag, val))
    return out


def _oid_str(content):
    if not content:
        return ""
    parts = [content[0] // 40, content[0] % 40]
    val = 0
    for byte in content[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def _name_parts(name_content):
    """RDNSequence content -> (cn, org, display)."""
    cn = org = None
    names = []
    for tag, set_content in _der_children(name_content):
        if tag != 0x31:  # SET
            continue
        for atag, aval in _der_children(set_content):
            if atag != 0x30:  # SEQUENCE AttributeTypeAndValue
                continue
            pair = _der_children(aval)
            if len(pair) != 2:
                continue
            oid = _oid_str(pair[0][1])
            val = pair[1][1].decode("utf-8", "replace")
            if oid == "2.5.4.3":
                cn = val
            elif oid == "2.5.4.10":
                org = val
            if val:
                names.append(val)
    return cn, org, (org or cn or (", ".join(names) if names else None))


def _cert_time(tag, raw):
    s = raw.decode("ascii", "replace").strip()
    try:
        if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            yy = int(s[0:2])
            year = 2000 + yy if yy < 50 else 1900 + yy
            rest = s[2:]
        else:            # GeneralizedTime YYYYMMDDHHMMSSZ
            year = int(s[0:4])
            rest = s[4:]
        return datetime.datetime(
            year, int(rest[0:2]), int(rest[2:4]), int(rest[4:6]),
            int(rest[6:8]), int(rest[8:10]),
            tzinfo=datetime.timezone.utc)
    except Exception:
        return None


_EC_CURVES = {"1.2.840.10045.3.1.7": ("P-256", 256),
              "1.3.132.0.34": ("P-384", 384),
              "1.3.132.0.35": ("P-521", 521)}


def parse_cert_der(der):
    """Extract the display fields of an X.509 certificate from its DER
    bytes: subject/issuer, validity window, SAN dNSNames, and public
    key type/size. Returns None when the bytes do not parse."""
    try:
        tag, cert_content, _ = _der_read(der, 0)
        if tag != 0x30:
            return None
        top = _der_children(cert_content)
        tbs = _der_children(top[0][1])
        idx = 1 if tbs and tbs[0][0] == 0xA0 else 0  # optional version
        issuer = _name_parts(tbs[idx + 2][1])
        validity = _der_children(tbs[idx + 3][1])
        not_before = _cert_time(validity[0][0], validity[0][1])
        not_after = _cert_time(validity[1][0], validity[1][1])
        subject = _name_parts(tbs[idx + 4][1])
        spki = _der_children(tbs[idx + 5][1])
        alg = _der_children(spki[0][1])
        alg_oid = _oid_str(alg[0][1])
        key_type = key_bits = key_label = None
        if alg_oid == "1.2.840.113549.1.1.1":  # rsaEncryption
            bitstr = spki[1][1]
            _, rsa_content, _ = _der_read(bitstr[1:], 0)
            modulus = _der_children(rsa_content)[0][1]
            key_type = "RSA"
            key_bits = int.from_bytes(modulus, "big").bit_length()
            key_label = f"RSA {key_bits} بت"
        elif alg_oid == "1.2.840.10045.2.1":  # id-ecPublicKey
            curve_oid = _oid_str(alg[1][1]) if len(alg) > 1 else ""
            name, bits = _EC_CURVES.get(curve_oid, ("EC", None))
            key_type, key_bits = "EC", bits
            key_label = f"EC {name}" + (f" ({bits} بت)" if bits else "")
        elif alg_oid == "1.3.101.112":  # Ed25519
            key_type, key_bits, key_label = "Ed25519", 255, "Ed25519"
        sans = []
        for etag, econtent in tbs[idx + 6:]:
            if etag != 0xA3:  # extensions [3]
                continue
            for _, ext_seq in _der_children(econtent):
                for ext in _der_children(ext_seq):
                    parts = _der_children(ext[1])
                    if len(parts) < 2 or _oid_str(parts[0][1]) != "2.5.29.17":
                        continue
                    for gtag, gval in _der_children(
                            _der_children(parts[-1][1])[0][1]):
                        if gtag == 0x82:  # dNSName
                            sans.append(gval.decode("ascii", "replace"))
        return {
            "subject_cn": subject[0], "subject_org": subject[1],
            "subject": subject[2],
            "issuer_cn": issuer[0], "issuer_org": issuer[1],
            "issuer": issuer[2],
            "not_before": not_before, "not_after": not_after,
            "sans": sans, "key_type": key_type, "key_bits": key_bits,
            "key_label": key_label,
            "self_signed": bool(subject[2]) and subject[2] == issuer[2],
        }
    except Exception:
        return None


def _tls_name_matches(host, sans, cn):
    names = list(sans) if sans else ([cn] if cn else [])
    host = (host or "").lower()
    for name in names:
        name = name.lower()
        if name == host:
            return True
        if name.startswith("*."):
            suffix = name[1:]  # ".example.com"
            label = host[:-len(suffix)] if host.endswith(suffix) else ""
            if label and "." not in label:
                return True
    return False


# ---- TLS probing: strict bounds (<=8 connections, 8s each, 45s total)

_TLS_PROBE_TIMEOUT = 8
_TLS_TOTAL_BUDGET = 45
_TLS_PROTOCOLS = [("TLS 1.0", ssl.TLSVersion.TLSv1),
                  ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
                  ("TLS 1.2", ssl.TLSVersion.TLSv1_2),
                  ("TLS 1.3", ssl.TLSVersion.TLSv1_3)]


def _tls_handshake(host, port, version=None, verify=False):
    """One bounded TLS handshake -> {version, cipher, cipher_bits, der}.
    With verify=True the platform trust store + hostname are enforced
    and a verification failure raises SSLCertVerificationError."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if verify:
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_default_certs()
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if version is not None:
        ctx.minimum_version = version
        ctx.maximum_version = version
        try:
            # Client-side leniency only, so old protocol versions can
            # be MEASURED where the local OpenSSL policy would
            # otherwise refuse to even offer them (testssl.sh does
            # the same); it weakens nothing on the server.
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
    with socket.create_connection((host, port),
                                  timeout=_TLS_PROBE_TIMEOUT) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as ssock:
            cipher = ssock.cipher()
            return {"version": ssock.version(),
                    "cipher": cipher[0] if cipher else None,
                    "cipher_bits": cipher[2] if cipher else None,
                    "der": ssock.getpeercert(binary_form=True)}


def _tls_probe_one(host, port, version):
    """One pinned-version probe -> enabled / rejected / failed.
    A handshake rejection means the server does not offer the
    version; a timeout or network error means the item could not be
    measured and is reported as failed — never read as 'disabled'."""
    try:
        result = _tls_handshake(host, port, version=version)
        return {"status": "enabled", "cipher": result["cipher"]}
    except ssl.SSLError:
        return {"status": "rejected"}
    except (ConnectionResetError, BrokenPipeError):
        return {"status": "rejected"}
    except Exception:
        return {"status": "failed"}


def _tls_hsts(host, port=443):
    """One polite HTTPS GET; returns (present, header_value)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(host, port,
                                       timeout=_TLS_PROBE_TIMEOUT,
                                       context=ctx)
    try:
        conn.request("GET", "/", headers={"User-Agent": _BROWSER_UA,
                                          "Accept": "*/*"})
        resp = conn.getresponse()
        value = resp.getheader("Strict-Transport-Security")
        resp.read(1024)
        return value is not None, value
    finally:
        conn.close()


def tls_probe(host, port=443):
    """Assemble the full TLS measurement for one host within the
    strict bounds. Every unmeasurable item stays explicitly unknown."""
    started = time.time()

    def in_budget():
        return time.time() - started < _TLS_TOTAL_BUDGET

    probe = {"host": host,
             "default": {"ok": False},
             "protocols": {},
             "cert": None,
             "verify": {"ok": None},
             "hsts": {"ok": False, "present": None, "value": None}}
    try:
        result = _tls_handshake(host, port)
    except Exception as exc:
        probe["default"] = {"ok": False, "error": type(exc).__name__}
        return probe
    probe["default"] = {"ok": True, "version": result["version"],
                        "cipher": result["cipher"],
                        "cipher_bits": result["cipher_bits"]}
    cert = parse_cert_der(result["der"]) if result.get("der") else None
    if cert:
        now = datetime.datetime.now(datetime.timezone.utc)
        cert["expired"] = bool(cert["not_after"] and cert["not_after"] < now)
        cert["not_yet_valid"] = bool(
            cert["not_before"] and cert["not_before"] > now)
        cert["days_left"] = (
            (cert["not_after"] - now).days if cert["not_after"] else None)
        cert["name_mismatch"] = not _tls_name_matches(
            host, cert["sans"], cert["subject_cn"])
    probe["cert"] = cert
    if in_budget():
        try:
            _tls_handshake(host, port, verify=True)
            probe["verify"] = {"ok": True}
        except ssl.SSLCertVerificationError as exc:
            probe["verify"] = {"ok": False, "message": str(exc)[:160]}
        except Exception:
            probe["verify"] = {"ok": None}
    for name, version in _TLS_PROTOCOLS:
        probe["protocols"][name] = (
            _tls_probe_one(host, port, version) if in_budget()
            else {"status": "failed"})
    if in_budget():
        try:
            present, value = _tls_hsts(host, port)
            probe["hsts"] = {"ok": True, "present": present,
                             "value": value}
        except Exception:
            probe["hsts"] = {"ok": False, "present": None, "value": None}
    return probe


_TLS_GRADE_ORDER = ["F", "D", "C", "B", "A", "A+"]
_TLS_WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT",
                           "MD5", "ADH", "AECDH", "ANON")


def _grade_cap(grade, cap):
    return _TLS_GRADE_ORDER[min(_TLS_GRADE_ORDER.index(grade),
                                _TLS_GRADE_ORDER.index(cap))]


def tls_grade(probe):
    """Grade one tls_probe() result -> (grade or None, flags).

    Rule table (caps combine; the lowest cap wins; F is absolute):
      A+ baseline. No grade at all when the default handshake failed
      (nothing was measured — a grade is never invented).
      * certificate expired or not yet valid            -> F
      * TLS 1.0 still enabled                           -> cap C
      * TLS 1.1 still enabled                           -> cap B
      * weak cipher negotiated on the default handshake -> cap C
      * self-signed certificate                         -> cap D
      * certificate name does not match the host        -> cap D
      * trust chain rejected for another reason         -> cap B
      * RSA key < 1024 bits                             -> cap C
      * RSA key < 2048 bits / EC key < 256 bits         -> cap B
      * certificate fields unreadable                   -> cap B
      * TLS 1.3 not offered (when measurable)           -> cap A
      * HSTS header missing (when measurable)           -> cap A
    Items whose probe failed do not cap anything: unknown is
    reported as unknown, never punished or rewarded."""
    flags = []
    default = probe.get("default") or {}
    if not default.get("ok"):
        return None, flags
    grade = "A+"
    cert = probe.get("cert")
    protos = probe.get("protocols") or {}
    verify = probe.get("verify") or {}
    if cert is None:
        grade = _grade_cap(grade, "B")
        flags.append("تعذّرت قراءة تفاصيل الشهادة من المصافحة")
    else:
        if cert.get("expired"):
            grade = "F"
            flags.append("الشهادة منتهية الصلاحية")
        if cert.get("not_yet_valid"):
            grade = "F"
            flags.append("الشهادة لم تبدأ صلاحيتها بعد")
        if cert.get("self_signed"):
            grade = _grade_cap(grade, "D")
            flags.append("الشهادة موقّعة ذاتياً (لا سلسلة ثقة عامة)")
        if cert.get("name_mismatch"):
            grade = _grade_cap(grade, "D")
            flags.append("اسم الشهادة لا يطابق اسم المضيف")
        bits = cert.get("key_bits")
        if cert.get("key_type") == "RSA" and bits:
            if bits < 1024:
                grade = _grade_cap(grade, "C")
                flags.append(f"مفتاح RSA ضعيف جداً ({bits} بت)")
            elif bits < 2048:
                grade = _grade_cap(grade, "B")
                flags.append(f"مفتاح RSA أصغر من 2048 بت ({bits} بت)")
        if cert.get("key_type") == "EC" and bits and bits < 256:
            grade = _grade_cap(grade, "B")
            flags.append(f"مفتاح EC صغير ({bits} بت)")
    if verify.get("ok") is False and not (
            cert and (cert.get("self_signed") or cert.get("expired")
                      or cert.get("name_mismatch"))):
        grade = _grade_cap(grade, "B")
        flags.append("سلسلة الثقة رفضها متجر ثقة النظام: "
                     + (verify.get("message") or "")[:80])
    if protos.get("TLS 1.0", {}).get("status") == "enabled":
        grade = _grade_cap(grade, "C")
        flags.append("TLS 1.0 القديم ما زال مفعّلاً")
    if protos.get("TLS 1.1", {}).get("status") == "enabled":
        grade = _grade_cap(grade, "B")
        flags.append("TLS 1.1 القديم ما زال مفعّلاً")
    cipher = (default.get("cipher") or "").upper()
    if any(tok in cipher for tok in _TLS_WEAK_CIPHER_TOKENS):
        grade = _grade_cap(grade, "C")
        flags.append(f"التشفير المتفاوَض ضعيف: {default.get('cipher')}")
    if protos.get("TLS 1.3", {}).get("status") == "rejected":
        grade = _grade_cap(grade, "A")
        flags.append("TLS 1.3 غير معروض")
    hsts = probe.get("hsts") or {}
    if hsts.get("ok") and hsts.get("present") is False:
        grade = _grade_cap(grade, "A")
        flags.append("ترويسة HSTS غائبة")
    return grade, flags


def _tls_proto_line(name, info):
    status = (info or {}).get("status")
    if status == "enabled":
        extra = f" — {info['cipher']}" if info.get("cipher") else ""
        return f"  {name}: ✅ مفعّل{extra}"
    if status == "rejected":
        return f"  {name}: ❌ غير مفعّل"
    return f"  {name}: ⚠️ تعذّر الفحص"


def tls_card_lookup(text):
    """Deep TLS card for one host: bounded handshake measurement of
    its public TLS configuration + the documented grade."""
    try:
        host = validate_host(text)
    except ValueError as exc:
        return f"❌ {exc}"
    probe = tls_probe(host)
    lines = [f"🏅 بطاقة TLS عميقة — {host}:443"]
    default = probe["default"]
    if not default.get("ok"):
        lines.append("❌ تعذّر إتمام مصافحة TLS مع المضيف الآن "
                     f"({default.get('error', 'خطأ اتصال')}) — لا درجة "
                     "ولا حكم؛ أعد المحاولة لاحقاً.")
        return "\n".join(lines)
    lines.append("\n🔐 البروتوكولات:")
    for name, _version in _TLS_PROTOCOLS:
        lines.append(_tls_proto_line(name, probe["protocols"].get(name)))
    lines.append("  SSLv3: ⚠️ تعذّر الفحص (أُزيل من مكتبات TLS "
                 "الحديثة — لا يُقاس ولا يُخمَّن)")
    lines.append(f"\n🤝 التفاوض الافتراضي: {default.get('version')}"
                 f" — {default.get('cipher')}"
                 f" ({default.get('cipher_bits')} بت)")
    cert = probe["cert"]
    lines.append("\n📜 الشهادة:")
    if cert is None:
        lines.append("  ⚠️ تعذّرت قراءة تفاصيل الشهادة من المصافحة.")
    else:
        if cert.get("subject"):
            lines.append(f"  المالك (Subject): {cert['subject']}")
        if cert.get("issuer"):
            lines.append(f"  المصدِر: {cert['issuer']}")
        if cert.get("sans"):
            shown = cert["sans"][:6]
            extra = (f" (+{len(cert['sans']) - 6} أخرى)"
                     if len(cert["sans"]) > 6 else "")
            lines.append("  الأسماء البديلة: " + "، ".join(shown) + extra)
        if cert.get("not_before") or cert.get("not_after"):
            fmt = "%Y-%m-%d"
            lines.append(
                "  الصلاحية: "
                f"{cert['not_before'].strftime(fmt) if cert['not_before'] else '؟'}"
                " ← "
                f"{cert['not_after'].strftime(fmt) if cert['not_after'] else '؟'}")
        if cert.get("days_left") is not None:
            if cert["days_left"] < 0:
                lines.append(f"  ⚠️ منتهية منذ {-cert['days_left']} يوماً")
            else:
                lines.append(f"  المتبقي: {cert['days_left']} يوماً")
        if cert.get("key_label"):
            lines.append(f"  المفتاح: {cert['key_label']}")
        lines.append("  التوقيع الذاتي: "
                     + ("نعم ⚠️" if cert.get("self_signed") else "لا"))
        lines.append("  تطابق الاسم مع المضيف: "
                     + ("❌ لا يطابق" if cert.get("name_mismatch")
                        else "✅ يطابق"))
    verify = probe["verify"]
    if verify.get("ok") is True:
        lines.append("  سلسلة الثقة: ✅ موثّقة من متجر ثقة النظام")
    elif verify.get("ok") is False:
        lines.append("  سلسلة الثقة: ❌ مرفوضة — "
                     + (verify.get("message") or "")[:100])
    else:
        lines.append("  سلسلة الثقة: ⚠️ تعذّر فحصها")
    hsts = probe["hsts"]
    lines.append("\n🛡️ HSTS:")
    if not hsts.get("ok"):
        lines.append("  ⚠️ تعذّر الفحص (طلب HTTPS واحد)")
    elif hsts.get("present"):
        lines.append(f"  ✅ موجود: {hsts.get('value')}"[:160])
    else:
        lines.append("  ❌ غائب — لا ترويسة Strict-Transport-Security")
    grade, flags = tls_grade(probe)
    lines.append("\n🏅 الدرجة: " + (grade if grade else "—"))
    if flags:
        lines.append("أسباب الخصم:")
        for flag in flags:
            lines.append(f"  • {flag}")
    else:
        lines.append("لا خصومات: إعدادات TLS قوية بكل البنود المقيسة.")
    lines.append("\nملاحظة: قياس نشط خفيف (٧ اتصالات TLS/HTTPS كحد "
                 "أقصى، بمهلات صارمة) من خادم البوت لحظة الطلب، "
                 "لإعدادات TLS العامة فقط — بلا أي حمولات أو استغلال؛ "
                 "وكل بند تعذّر قياسه معلن كما هو ولا يُخمَّن.")
    return "\n".join(lines)

# ---- tech fingerprint: ONE polite GET of the public page

class _RedirectLimiter(urllib.request.HTTPRedirectHandler):
    max_redirections = 5
    max_repeats = 2


def _tech_fetch(url):
    """One polite GET (browser UA, 15s, <=5 redirects, <=512KB read).
    HTTP error pages are fingerprinted too — their headers and body
    still identify the stack; only transport failures raise."""
    req = urllib.request.Request(url, headers={
        "User-Agent": _BROWSER_UA,
        "Accept": "text/html,application/xhtml+xml,*/*"})
    opener = urllib.request.build_opener(_RedirectLimiter())
    try:
        resp = opener.open(req, timeout=15)
    except urllib.error.HTTPError as exc:
        resp = exc
    with resp:
        raw = resp.read(524289)
        headers = {}
        for key, value in resp.headers.items():
            headers.setdefault(key.lower(), value)
        cookies = "; ".join(resp.headers.get_all("Set-Cookie") or [])
        status = getattr(resp, "status", None) or getattr(
            resp, "code", None)
        return {"final_url": resp.geturl(), "status": status,
                "headers": headers, "cookies": cookies,
                "body": raw.decode("utf-8", "replace"),
                "truncated": len(raw) > 524288}


def _meta_generator(body):
    match = re.search(
        r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)",
        body, re.I)
    if not match:
        match = re.search(
            r"<meta[^>]+content=[\"']([^\"']+)[\"'][^>]+"
            r"name=[\"']generator[\"']", body, re.I)
    return match.group(1).strip() if match else None


def tech_detect(fetched):
    """Rule-based fingerprinting -> [{name, detail, evidence}].
    A version is reported ONLY when the page itself publicly
    exposes it (generator meta or a versioned file name)."""
    headers = fetched.get("headers") or {}
    body = fetched.get("body") or ""
    low = body.lower()
    cookies = fetched.get("cookies") or ""
    found = []

    def add(name, detail, evidence):
        if all(item["name"] != name for item in found):
            found.append({"name": name, "detail": detail,
                          "evidence": evidence})

    server = headers.get("server")
    if server:
        add("الخادم", server, "ترويسة Server")
    if headers.get("cf-ray") or (server or "").lower() == "cloudflare":
        add("CDN/WAF", "Cloudflare", "ترويسة cf-ray/Server")
    if headers.get("x-amz-cf-id") or headers.get("x-amz-cf-pop"):
        add("CDN", "Amazon CloudFront", "ترويسة x-amz-cf-id")
    if headers.get("x-fastly-request-id"):
        add("CDN", "Fastly", "ترويسة x-fastly-request-id")
    powered = headers.get("x-powered-by")
    if powered:
        add("منصة التشغيل", powered, "ترويسة X-Powered-By")
        php = re.search(r"PHP/(\d+\.\d+\.\d+)", powered)
        if php:
            add("اللغة", f"PHP {php.group(1)} (إصدار معلن)",
                "ترويسة X-Powered-By")
    generator = _meta_generator(body)
    if generator:
        add("مولّد الصفحة", generator, "وسم meta generator")
        for cms in ("WordPress", "Joomla", "Drupal", "Ghost", "TYPO3"):
            if generator.lower().startswith(cms.lower()):
                add("نظام إدارة المحتوى", generator,
                    "وسم meta generator (إصدار معلن)")
    if "/wp-content/" in low or "/wp-includes/" in low:
        add("نظام إدارة المحتوى", "WordPress", "مسار wp-content")
    if "wordpress_" in cookies or "wp-settings" in cookies:
        add("نظام إدارة المحتوى", "WordPress", "كوكيز wordpress_")
    if "option=com_" in low or "/media/jui/" in low:
        add("نظام إدارة المحتوى", "Joomla", "مسار/معامل Joomla")
    if ("sites/default/files" in low or "/core/misc/drupal" in low
            or headers.get("x-drupal-cache") is not None
            or (headers.get("x-generator") or "").lower().startswith(
                "drupal")):
        add("نظام إدارة المحتوى", "Drupal", "مسار/ترويسة Drupal")
    if "frontend=" in cookies or "x-magento" in low \
            or headers.get("x-magento-vary"):
        add("نظام إدارة المحتوى", "Magento", "كوكيز/ترويسة Magento")
    if ("cdn.shopify.com" in low or headers.get("x-shopify-stage")
            or headers.get("x-shop-id") or "_shopify_" in cookies):
        add("منصة متجر", "Shopify", "نطاق/ترويسة Shopify")
    if "wixstatic.com" in low or headers.get("x-wix-request-id"):
        add("منصة بناء مواقع", "Wix", "نطاق/ترويسة Wix")
    if "squarespace.com" in low:
        add("منصة بناء مواقع", "Squarespace", "نطاق Squarespace")
    if "prestashop" in cookies.lower() or "prestashop" in low:
        add("نظام إدارة المحتوى", "PrestaShop", "كوكيز/نص الصفحة")
    if "ocssid" in cookies.lower() or "opencart" in low:
        add("نظام إدارة المحتوى", "OpenCart", "كوكيز/نص الصفحة")
    if headers.get("x-aspnet-version"):
        add("إطار عمل", f"ASP.NET {headers['x-aspnet-version']} "
            "(إصدار معلن)", "ترويسة X-AspNet-Version")
    elif "__viewstate" in low or "asp.net_sessionid" in cookies.lower():
        add("إطار عمل", "ASP.NET", "حقول/كوكيز ASP.NET")
    if "laravel_session" in cookies or "xsrf-token" in cookies.lower():
        add("إطار عمل", "Laravel", "كوكيز laravel_session")
    if "csrftoken" in cookies.lower():
        add("إطار عمل", "Django", "كوكيز csrftoken")
    if headers.get("x-runtime"):
        add("إطار عمل", "Ruby on Rails", "ترويسة X-Runtime")
    if powered and "express" in powered.lower():
        add("إطار عمل", "Express (Node.js)", "ترويسة X-Powered-By")
    if "phpsessid" in cookies.lower():
        add("اللغة", "PHP", "كوكيز PHPSESSID")
    if "jsessionid" in cookies.lower():
        add("اللغة", "Java", "كوكيز JSESSIONID")
    if "__next_data__" in low or "/_next/static/" in low:
        add("إطار واجهة", "Next.js", "بنية صفحة Next.js")
    if "window.__nuxt__" in low or "/_nuxt/" in low:
        add("إطار واجهة", "Nuxt", "بنية صفحة Nuxt")
    if "ng-version=" in low:
        add("إطار واجهة", "Angular", "سمة ng-version")
    if re.search(r"react(-dom)?(\.production)?(\.min)?\.js", low):
        add("مكتبة واجهة", "React", "اسم ملف React")
    if re.search(r"vue(\.min)?\.js|__vue__", low):
        add("مكتبة واجهة", "Vue.js", "اسم ملف/بنية Vue")
    jq = re.search(r"jquery[-.](\d+\.\d+\.\d+)(\.min)?\.js", low)
    if jq:
        add("مكتبة JavaScript", f"jQuery {jq.group(1)} (إصدار معلن)",
            "اسم ملف jQuery")
    elif "jquery" in low:
        add("مكتبة JavaScript", "jQuery", "اسم ملف jQuery")
    if "bootstrap" in low and (".css" in low or ".js" in low):
        add("مكتبة واجهة", "Bootstrap", "اسم ملف Bootstrap")
    if "googletagmanager.com/gtm.js" in low or "gtm-" in low:
        add("أداة تتبّع", "Google Tag Manager", "وسم في الصفحة")
    if ("google-analytics.com" in low or "gtag(" in low
            or "googletagmanager.com/gtag" in low):
        add("أداة تحليل", "Google Analytics", "وسم في الصفحة")
    if "connect.facebook.net" in low and "fbq(" in low:
        add("أداة تتبّع", "Meta Pixel", "وسم في الصفحة")
    if "static.hotjar.com" in low:
        add("أداة تحليل", "Hotjar", "وسم في الصفحة")
    if "widget.intercom.io" in low:
        add("أداة تواصل", "Intercom", "وسم في الصفحة")
    if "static.cloudflareinsights.com" in low:
        add("أداة تحليل", "Cloudflare Web Analytics", "وسم في الصفحة")
    return found


def tech_card_lookup(text):
    """Tech fingerprint card from ONE polite GET of the public page."""
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        url = raw[:600]
        host_part = urllib.parse.urlparse(url).hostname or ""
        if not host_part:
            return "❌ أرسل رابطاً صحيحاً أو اسم نطاق (مثال: example.com)."
    else:
        try:
            host_part = validate_host(raw)
        except ValueError as exc:
            return f"❌ {exc}"
        url = "https://" + host_part
    try:
        fetched = _tech_fetch(url)
    except Exception as exc:
        return ("❌ تعذّبت زيارة الصفحة الآن "
                f"({type(exc).__name__}) — لا بصمة ولا تخمين؛ "
                "أعد المحاولة لاحقاً.")
    lines = [f"👆 بصمة التقنيات — {host_part}"]
    lines.append(f"  الصفحة: {fetched['final_url']}"[:200])
    lines.append(f"  حالة HTTP: {fetched['status']}")
    found = tech_detect(fetched)
    if not found:
        lines.append("  لم تُلتقط بصمات تقنية معلنة في هذه الزيارة.")
    for item in found:
        lines.append(f"  • {item['name']}: {item['detail']} "
                     f"[{item['evidence']}]")
    lines.append("\nملاحظة: بصمة من زيارة واحدة مهذّبة للصفحة العامة "
                 "(طلب واحد، بلا زحف) لحظة الطلب؛ كل كشف موسوم "
                 "بدليله، والإصدارات تظهر فقط حين يعلنها الموقع "
                 "نفسه — وغياب دليل على تقنية لا يعني أنها غير "
                 "مستخدمة.")
    return "\n".join(lines)


# ---- secrets leak scan (bot v12.8): bounded measurement of publicly
# ---- served files — the homepage plus its same-host JS files only.
# ---- Detection ONLY: a found value is never used, tested, stored,
# ---- or logged; it is masked (first 4 + last 4 chars) at capture
# ---- time and only the mask ever reaches a card or a test fixture.

_SECRETS_MAX_FILES = 15        # JS files per scan (homepage excluded)
_SECRETS_MAX_EXTERNAL_FILES = 8  # cross-origin scripts (v12.17)
_SECRETS_MAX_BYTES = 768000    # ~750 KB read cap per file
_SECRETS_MAX_SHOWN = 20        # findings rendered per card

_SEV_HIGH = "🔴 عالٍ"
_SEV_MED = "🟠 متوسط"
_SEV_LOW = "🟡 منخفض"
_SEV_INFO = "🔵 معلوماتي"
_SEV_RANK = {_SEV_HIGH: 0, _SEV_MED: 1, _SEV_LOW: 2, _SEV_INFO: 3}

# Placeholder values are NOT leaks: documentation samples, dummies
# and template tokens are excluded by rule (test-enforced).
_SECRETS_PLACEHOLDER_RE = re.compile(
    r"example|sample|dummy|xxxx|your[-_ ]|changeme|change[-_ ]me|"
    r"placeholder|fake|demo|test", re.I)
_SECRETS_STOP_VALUES = {"undefined", "null", "none", "nil", "true",
                         "false", "redacted"}

_SECRET_PATTERNS = [
    {"id": "aws_id",
     "label": "مفتاح وصول AWS (Access Key ID)",
     "re": re.compile(
         r"\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|ALTA|ANPA|ANVA|AROA)"
         r"[0-9A-Z]{16}\b"),
     "sev": _SEV_HIGH, "group": 0,
     "fix": "عطّل مفتاح الوصول هذا ودوّره فوراً من وحدة تحكّم AWS "
            "IAM وراجع سجلّات استخدامه، وقيّد الصلاحيات بالحدّ "
            "الأدنى — وانقل الأسرار إلى متغيّرات بيئة/مدير أسرار."},
    {"id": "aws_secret",
     "label": "سرّ وصول AWS (Secret Access Key)",
     "re": re.compile(
         r"aws_secret(?:_access_key)?\s*[:=]\s*[\"']"
         r"([A-Za-z0-9/+=]{40})[\"']", re.I),
     "sev": _SEV_HIGH, "group": 1,
     "fix": "دوّر سرّ الوصول فوراً من وحدة تحكّم AWS IAM وعطّل "
            "القديم وراجع سجلّات الاستخدام — وانقله إلى متغيّرات "
            "بيئة/مدير أسرار."},
    {"id": "private_key",
     "label": "مفتاح خاص مكشوف (Private Key)",
     "re": re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
     "sev": _SEV_HIGH, "group": 0,
     "fix": "اعتبر هذا المفتاح مخترَقاً: ولّد زوج مفاتيح جديداً "
            "وأبطِل القديم في كل خادم وخدمة تستخدمه، ولا تنشر "
            "المفاتيح الخاصة في أي كود."},
    {"id": "stripe_secret",
     "label": "مفتاح Stripe سرّي حيّ (sk/rk_live)",
     "re": re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,99}\b"),
     "sev": _SEV_HIGH, "group": 0,
     "fix": "دوّر المفتاح فوراً من لوحة Stripe — المفاتيح الحيّة "
            "تمنح وصولاً مالياً — وانقله إلى خادم خلفي عبر "
            "متغيّرات بيئة."},
    {"id": "stripe_pub",
     "label": "مفتاح Stripe للنشر (pk_live)",
     "re": re.compile(r"\bpk_live_[0-9A-Za-z]{16,99}\b"),
     "sev": _SEV_LOW, "group": 0,
     "fix": "مفتاح نشر مُصمَّم للعرض أصلاً؛ تأكّد فقط أنه ليس "
            "مفتاحاً سرّياً (sk_live) وراجع قيود استخدامه في لوحة "
            "Stripe."},
    {"id": "github",
     "label": "رمز وصول GitHub",
     "re": re.compile(
         r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|"
         r"github_pat_[A-Za-z0-9_]{22,255})\b"),
     "sev": _SEV_HIGH, "group": 0,
     "fix": "أبطِل الرمز فوراً من إعدادات GitHub وأصدر بديلاً "
            "بصلاحيات أضيق ومدة أقصر — وانقله إلى متغيّرات "
            "بيئة/أسرار CI."},
    {"id": "slack",
     "label": "رمز Slack",
     "re": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
     "sev": _SEV_HIGH, "group": 0,
     "fix": "أبطِل الرمز من إدارة تطبيق Slack ودوّره وراجع "
            "صلاحيات التطبيق — وانقله إلى متغيّرات بيئة."},
    {"id": "sendgrid",
     "label": "مفتاح SendGrid API",
     "re": re.compile(
         r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
     "sev": _SEV_HIGH, "group": 0,
     "fix": "دوّر مفتاح API من لوحة SendGrid وقيّد صلاحياته "
            "بالإرسال فقط — وانقله إلى متغيّرات بيئة."},
    {"id": "db_uri",
     "label": "رابط قاعدة بيانات ببيانات اعتماد",
     "re": re.compile(
         r"\b(?:mongodb\+srv|mongodb|postgres|postgresql|mysql|"
         r"redis|amqp)://[^\s\"'/:@]+:[^\s\"'@/]+@[^\s\"']{3,}"),
     "sev": _SEV_HIGH, "group": 0,
     "fix": "غيّر كلمة مرور قاعدة البيانات فوراً وأزل بيانات "
            "الاعتماد من الكود وقيّد الوصول الشبكي إلى القاعدة — "
            "واستخدم متغيّرات بيئة."},
    {"id": "google",
     "label": "مفتاح Google API",
     "re": re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
     "sev": _SEV_MED, "group": 0,
     "fix": "قيّد المفتاح من Google Cloud Console (قيود التطبيقات "
            "والواجهات المسموحة) ودوّره إن تعذّر تقييده؛ وإن كان "
            "مفتاح خادم سرّياً فانقله إلى الخلفية."},
    {"id": "jwt",
     "label": "رمز JWT مكشوف",
     "re": re.compile(
         r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\."
         r"[A-Za-z0-9_-]{6,}\b"),
     "sev": _SEV_MED, "group": 0,
     "fix": "تحقّق أن الرمز ليس مفتاحاً عاماً مقصوداً (مثل anon "
            "key)؛ إن كان رمز جلسة أو خدمة فدوّر سرّ التوقيع "
            "واحتفظ به في الخادم فقط."},
    {"id": "twilio",
     "label": "مفتاح Twilio API (SK…)",
     "re": re.compile(r"\bSK[0-9a-f]{32}\b"),
     "sev": _SEV_MED, "group": 0,
     "fix": "دوّر مفتاح API من لوحة Twilio وانقله إلى متغيّرات "
            "بيئة الخادم."},
    {"id": "mailgun",
     "label": "مفتاح Mailgun API",
     "re": re.compile(r"\bkey-[0-9a-f]{32}\b"),
     "sev": _SEV_MED, "group": 0,
     "fix": "دوّر المفتاح من لوحة Mailgun وقيّد استخدامه بنطاق "
            "الإرسال — وانقله إلى متغيّرات بيئة."},
    {"id": "azure_conn",
     "label": "سلسلة اتصال Azure Storage (AccountKey)",
     "re": re.compile(
         r"DefaultEndpointsProtocol=https?;[^\"'\s]{0,240}?"
         r"AccountKey=([A-Za-z0-9+/]{40,}={0,2})", re.I),
     "sev": _SEV_HIGH, "group": 1,
     "fix": "دوّر مفتاح حساب التخزين فوراً من مدخل Azure "
            "(مفاتيح الوصول) وراجع سجلّات الاستخدام — سلاسل "
            "الاتصال تُنشر في الخادم فقط عبر متغيّرات بيئة أو "
            "Azure Key Vault."},
    {"id": "gcp_service_account",
     "label": "حساب خدمة GCP (Service Account JSON)",
     "re": re.compile(
         r"\"private_key_id\"\s*:\s*\"([0-9a-f]{40})\""),
     "sev": _SEV_HIGH, "group": 1,
     "fix": "احذف مفتاح حساب الخدمة هذا من Google Cloud "
            "Console وأصدر بديلاً عند الحاجة فقط — ملف JSON "
            "لحساب الخدمة اعتماد كامل ولا يُنشر في أي كود أو "
            "مجلد عام."},
    {"id": "npm_token",
     "label": "رمز npm (نشر حزم)",
     "re": re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
     "sev": _SEV_HIGH, "group": 0,
     "fix": "أبطِل الرمز فوراً من إعدادات npm واصدر بديلاً "
            "بصلاحيات أضيق (حزم محددة، بلا نشر عند الإمكان) — "
            "رمز النشر يتيح دفع حزم خبيثة باسمك."},
    {"id": "pypi_token",
     "label": "رمز PyPI (نشر حزم)",
     "re": re.compile(r"\bpypi-[A-Za-z0-9_\-]{30,}\b"),
     "sev": _SEV_HIGH, "group": 0,
     "fix": "أبطِل رمز API من إعدادات حساب PyPI وقيّده "
            "بمشروع واحد — رموز النشر هدف رئيسي لهجمات سلسلة "
            "الإمداد."},
    {"id": "heroku",
     "label": "مفتاح Heroku API (HEROKU_API_KEY)",
     "re": re.compile(
         r"HEROKU_API_KEY\s*[:=]\s*[\"']?"
         r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-"
         r"[0-9a-f]{12})[\"']?", re.I),
     "sev": _SEV_HIGH, "group": 1,
     "fix": "دوّر مفتاح API من إعدادات حساب Heroku (إبطال "
            "القديم يوقف أي وصول قائم) وانقله إلى أسرار CI/"
            "متغيّرات بيئة الخادم."},
    {"id": "digitalocean",
     "label": "رمز DigitalOcean API (dop_v1_)",
     "re": re.compile(r"\bdop_v1_[0-9a-f]{64}\b"),
     "sev": _SEV_HIGH, "group": 0,
     "fix": "احذف الرمز فوراً من لوحة DigitalOcean (API ← "
            "Tokens) وأصدر بديلاً بصلاحيات أضيق — وانقله إلى "
            "متغيّرات بيئة."},
    {"id": "cloudflare",
     "label": "رمز Cloudflare API (بسياق Cloudflare)",
     "re": re.compile(
         r"\b(?:cloudflare|cf)_[a-z0-9_]*\s*[:=]\s*[\"']"
         r"([A-Za-z0-9_\-]{30,50})[\"']", re.I),
     "sev": _SEV_MED, "group": 1,
     "fix": "دوّر رمز API من لوحة Cloudflare وقيّده بنطاق "
            "واحد وصلاحيات قراءة/تحرير محددة — وانقله إلى "
            "متغيّرات بيئة."},
    {"id": "vault_token",
     "label": "رمز HashiCorp Vault (hvs./hvb.)",
     "re": re.compile(r"\bhv[bs]\.[A-Za-z0-9_\-]{16,}\b"),
     "sev": _SEV_HIGH, "group": 0,
     "fix": "أبطِل الرمز فوراً بأمر vault token revoke "
            "وراجع سجلّات التدقيق في Vault — رمز خدمة حيّ "
            "يعني وصولاً إلى الأسرار التي يديرها."},
    {"id": "age_key",
     "label": "مفتاح age السرّي (AGE-SECRET-KEY)",
     "re": re.compile(
         r"\bAGE-SECRET-KEY-1"
         r"[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b"),
     "sev": _SEV_HIGH, "group": 0,
     "fix": "اعتبر أي ملف مشفّر بهذا المفتاح مكشوفاً: ولّد "
            "زوج مفاتيح age جديداً وأعد تشفير الملفات الحساسة "
            "به، ولا تنشر المفتاح السرّي في أي كود."},
    {"id": "url_creds",
     "label": "بيانات اعتماد داخل رابط (URL)",
     "re": re.compile(
         r"\b[a-z][a-z0-9+.\-]*://[^\s\"'/:@]{1,64}:"
         r"[^\s\"'@/]{3,64}@[^\s\"']{3,}"),
     "sev": _SEV_MED, "group": 0,
     "fix": "غيّر كلمة المرور الظاهرة في الرابط فوراً وأزل "
            "بيانات الاعتماد من الروابط في الكود — الروابط "
            "تُسجَّل في السجلّات والمتصفحات وتُشارَك بسهولة؛ "
            "استخدم ترويسات مصادقة أو متغيّرات بيئة."},
    {"id": "auth_header",
     "label": "بيانات اعتماد مثبّتة (Authorization)",
     "re": re.compile(
         r"authorization\s*[:=]\s*[\"'](basic|bearer)\s+"
         r"([A-Za-z0-9+/=._\-]{8,})[\"']", re.I),
     "sev": _SEV_MED, "group": 2,
     "fix": "أزل بيانات الاعتماد المثبّتة من الكود ودوّرها "
            "فوراً، واستخدم جلب الرموز عبر خادم وسيط بدل تثبيتها "
            "في الواجهة."},
    {"id": "generic",
     "label": "سرّ مثبّت في الكود",
     "re": re.compile(
         r"\b(api[_-]?key|apikey|client[_-]?secret|secret|"
         r"password|passwd|auth[_-]?token|access[_-]?token)\b"
         r"\s*[:=]\s*[\"']([^\"']{8,128})[\"']", re.I),
     "sev": _SEV_MED, "group": 2,
     "fix": "إن كانت القيمة حقيقية فدوّرها فوراً وانقلها إلى "
            "متغيّرات بيئة/مدير أسرار؛ لا تُثبَّت الأسرار في كود "
            "الواجهة أبداً."},
]


def _secret_is_placeholder(value):
    low = (value or "").strip().lower()
    if low in _SECRETS_STOP_VALUES:
        return True
    if len(set(value)) <= 1:          # "aaaaaaaa", "********"
        return True
    return bool(_SECRETS_PLACEHOLDER_RE.search(value))


def _mask_secret(value):
    """First 4 + last 4 chars only; shorter values mask harder.
    The full value must never survive into a card, a log, or disk."""
    v = value or ""
    if len(v) > 10:
        return v[:4] + "…" + v[-4:]
    if len(v) > 4:
        return v[:2] + "…" + v[-2:]
    return "••••"


def secrets_scan_text(text, source):
    """Scan one file's text -> findings carrying MASKED values only.
    Deduped per (source, masked value, length): the same secret
    matched by a specific family first is not re-reported by the
    generic family."""
    findings = []
    seen = set()
    for fam in _SECRET_PATTERNS:
        group = fam.get("group", 0)
        for match in fam["re"].finditer(text):
            value = match.group(group) or ""
            if not value or _secret_is_placeholder(value):
                continue
            masked = _mask_secret(value)
            dedup = (source, masked, len(value))
            if dedup in seen:
                continue
            seen.add(dedup)
            label, sev = fam["label"], fam["sev"]
            if fam["id"] == "google":
                window = text[max(0, match.start() - 500):
                              match.start() + 200]
                if "firebase" in window.lower():
                    label = "مفتاح Firebase / Google API"
            elif fam["id"] == "generic":
                varname = (match.group(1) or "").lower()
                label = f"سرّ مثبّت في الكود ({varname})"
                if "password" in varname or "passwd" in varname:
                    sev = _SEV_HIGH
            elif fam["id"] == "auth_header":
                if (match.group(1) or "").lower() == "basic":
                    sev = _SEV_HIGH
            findings.append({
                "type": label, "severity": sev, "source": source,
                "line": text.count("\n", 0, match.start(group)) + 1,
                "masked": masked, "fix": fam["fix"]})
    return findings


def _secrets_fetch(url):
    """One polite GET for the secrets scan (browser UA, 12s,
    <=5 redirects, ~750 KB read cap). HTTP error pages are scanned
    too — their public files are equally exposed; only transport
    failures raise."""
    req = urllib.request.Request(url, headers={
        "User-Agent": _BROWSER_UA,
        "Accept": "text/html,application/javascript,*/*"})
    opener = urllib.request.build_opener(_RedirectLimiter())
    try:
        resp = opener.open(req, timeout=12)
    except urllib.error.HTTPError as exc:
        resp = exc
    with resp:
        raw = resp.read(_SECRETS_MAX_BYTES + 1)
        return {"final_url": resp.geturl(),
                "status": getattr(resp, "status", None) or getattr(
                    resp, "code", None),
                "body": raw.decode("utf-8", "replace")}


# ---- Source maps (bot v12.16): a JS file's source map can
# ---- republish the ORIGINAL source code (logic, comments,
# ---- internal paths — and any secret committed into it).
# ---- For every same-host JS file the secrets scan already
# ---- fetched, its map is fetched too (the sourceMappingURL
# ---- trailer when present, else <file>.map), parsed as JSON,
# ---- and every embedded source in sourcesContent is scanned
# ---- with the same 25 families. In v12.16 maps were
# ---- same-host only; since v12.17 a scanned external
# ---- script's map resolves against that script's own host.
# ---- Data-URI trailers are skipped (nothing to fetch).
# ---- A map that parses and carries sourcesContent is
# ---- itself a finding: the full source is public.

_SOURCEMAP_MAX_BYTES = 2 * 1024 * 1024   # ~2 MB read cap per map
_SOURCEMAP_TRAILER_RE = re.compile(
    r"//#\s*sourceMappingURL=([^\s\"']+)")
_SECRETS_DEFAULT_FETCH = _secrets_fetch


def _secrets_fetch_map(url):
    """One polite GET for a source map (browser UA, 12s,
    <=5 redirects, ~2 MB read cap — maps are legitimately
    larger than the JS cap). HTTP error bodies are returned
    too; they simply never parse as maps."""
    req = urllib.request.Request(url, headers={
        "User-Agent": _BROWSER_UA, "Accept": "*/*"})
    opener = urllib.request.build_opener(_RedirectLimiter())
    try:
        resp = opener.open(req, timeout=12)
    except urllib.error.HTTPError as exc:
        resp = exc
    with resp:
        raw = resp.read(_SOURCEMAP_MAX_BYTES + 1)
        return {"final_url": resp.geturl(),
                "status": getattr(resp, "status", None) or getattr(
                    resp, "code", None),
                "body": raw[:_SOURCEMAP_MAX_BYTES].decode(
                    "utf-8", "replace")}


def _sourcemap_url(js_url, js_body, base_netloc):
    """Resolve one JS file's source-map URL -> absolute
    same-host URL, or None (data-URI trailer, non-HTTP
    scheme, or cross-host map — all out of scope here)."""
    candidate = None
    matches = _SOURCEMAP_TRAILER_RE.findall(js_body or "")
    if matches:
        trailer = matches[-1].strip()
        if trailer.lower().startswith("data:"):
            return None
        candidate = urllib.parse.urljoin(js_url, trailer)
    else:
        parts = urllib.parse.urlparse(js_url)
        if not parts.path.endswith(".js"):
            return None
        candidate = urllib.parse.urlunparse(parts._replace(
            path=parts.path + ".map", query=""))
    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme not in ("http", "https"):
        return None
    if parsed.netloc != base_netloc:
        return None
    return candidate


def _sourcemap_parse(body):
    """Parse a source-map body -> (sources, sourcesContent)
    or None when the body is not a JSON source map carrying
    a sources list (a soft-404 HTML page lands here too)."""
    try:
        data = json.loads(body)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    sources = data.get("sources")
    if not isinstance(sources, list):
        return None
    contents = data.get("sourcesContent")
    if not isinstance(contents, list):
        contents = []
    return sources, contents


def _sourcemap_source_label(name):
    """Short display label for one embedded source name
    (webpack:///./src/app.js -> src/app.js)."""
    text = str(name or "")
    if "://" in text:
        text = text.split("://", 1)[1]
    parts = [p for p in text.split("/") if p not in ("", ".", "..")]
    text = "/".join(parts) or str(name or "?")
    return text if len(text) <= 60 else "…" + text[-57:]


def _secrets_short_source(url):
    path = urllib.parse.urlparse(url).path or "/"
    return path if len(path) <= 60 else "…" + path[-57:]


def _secrets_ext_source(url):
    """Display label for a cross-origin script: the external
    host is part of the label, so every finding names the
    vendor host that serves the file (v12.17)."""
    parsed = urllib.parse.urlparse(url)
    text = (parsed.hostname or "?") + (parsed.path or "/")
    return text if len(text) <= 60 else "…" + text[-57:]


def secrets_collect(text, fetch=None, map_fetch=None):
    """Structured secrets scan — the data behind
    secrets_card_lookup: {ok, host, final_url, files_scanned,
    failed, maps_scanned, findings} on success; {ok: False,
    text} carrying the card's exact early-exit message
    otherwise. Since v12.16 each fetched JS file's source map
    is fetched and scanned too (see the source-map block)."""
    fetch = fetch or _secrets_fetch
    if map_fetch is None:
        # The production default fetcher gets the dedicated
        # ~2 MB map fetcher; an injected fetcher (tests, the
        # exposure composition) serves maps as well.
        map_fetch = (_secrets_fetch_map
                     if fetch is _SECRETS_DEFAULT_FETCH else fetch)
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        url = raw[:600]
        host_part = urllib.parse.urlparse(url).hostname or ""
        if not host_part:
            return {"ok": False,
                    "text": "❌ أرسل رابطاً صحيحاً أو اسم نطاق "
                            "(مثال: example.com)."}
    else:
        try:
            host_part = validate_host(raw)
        except ValueError as exc:
            return {"ok": False, "text": f"❌ {exc}"}
        url = "https://" + host_part
    try:
        home = fetch(url)
    except Exception as exc:
        return {"ok": False,
                "text": ("❌ تعذّبت زيارة الصفحة الآن "
                         f"({type(exc).__name__}) — لا فحص ولا "
                         "تخمين؛ أعد المحاولة لاحقاً.")}
    final_url = home["final_url"]
    base_netloc = urllib.parse.urlparse(final_url).netloc
    sources = [("الصفحة الرئيسية", home["body"])]
    srcs = re.findall(r"<script[^>]+src\s*=\s*[\"']([^\"']+)[\"']",
                      home["body"], re.I)
    js_urls = []
    ext_urls = []
    for src in srcs:
        full = urllib.parse.urljoin(final_url, src.strip())
        parsed = urllib.parse.urlparse(full)
        if parsed.scheme not in ("http", "https"):
            continue
        if parsed.netloc == base_netloc:
            if full not in js_urls:
                js_urls.append(full)
        elif full not in ext_urls:
            ext_urls.append(full)
    js_urls = js_urls[:_SECRETS_MAX_FILES]
    ext_urls = ext_urls[:_SECRETS_MAX_EXTERNAL_FILES]
    failed = 0
    files_scanned = 1
    external_scanned = 0
    js_items = []
    for js_url in js_urls:
        try:
            fetched = fetch(js_url)
        except Exception:
            failed += 1
            continue
        files_scanned += 1
        label = _secrets_short_source(js_url)
        sources.append((label, fetched["body"]))
        js_items.append((label, fetched["body"], js_url, None))
    # cross-origin scripts the page loads (v12.17): scanned
    # identically, but every finding is attributed to the
    # external host that serves the file.
    ext_items = []
    for ext_url in ext_urls:
        try:
            fetched = fetch(ext_url)
        except Exception:
            failed += 1
            continue
        external_scanned += 1
        ext_items.append((
            _secrets_ext_source(ext_url), fetched["body"],
            ext_url,
            urllib.parse.urlparse(ext_url).hostname or ""))
    findings = []
    for source_label, body in sources:
        findings.extend(secrets_scan_text(body, source_label))
    for label, body, _url, ext_host in ext_items:
        for found in secrets_scan_text(body, label):
            found["external_host"] = ext_host
            findings.append(found)
    # source maps of every scanned JS file (v12.16; external
    # files' maps resolve against their own host, v12.17)
    maps_scanned = 0
    for _label, js_body, js_url, ext_host in js_items + ext_items:
        file_netloc = urllib.parse.urlparse(js_url).netloc
        map_url = _sourcemap_url(js_url, js_body, file_netloc)
        if not map_url:
            continue
        try:
            map_fetched = map_fetch(map_url)
        except Exception:
            continue
        parsed = _sourcemap_parse(map_fetched["body"])
        if parsed is None:
            continue
        maps_scanned += 1
        map_sources, map_contents = parsed
        map_label = (_secrets_ext_source(map_url) if ext_host
                     else _secrets_short_source(map_url))
        map_findings = []
        has_content = False
        for idx, content in enumerate(map_contents):
            if not isinstance(content, str) or not content.strip():
                continue
            has_content = True
            src_name = (map_sources[idx]
                        if idx < len(map_sources)
                        else f"source[{idx}]")
            src_label = (f"خريطة مصدر: {map_label} ← "
                         f"{_sourcemap_source_label(src_name)}")
            for found in secrets_scan_text(content, src_label):
                if ext_host:
                    found["external_host"] = ext_host
                map_findings.append(found)
        findings.extend(map_findings)
        if has_content:
            expo_finding = {
                "type": "الكود المصدري الكامل منشور علناً "
                        "(خريطة مصدر)",
                "severity": (_SEV_HIGH if map_findings
                             else _SEV_MED),
                "source": map_label, "line": None, "masked": "",
                "kind": "sourcemap",
                "fix": "أزل ملفات خرائط المصدر (.map) من "
                       "النشر العام أو قيّد الوصول إليها — "
                       "خريطة المصدر تعيد بناء الكود المصدري "
                       "الأصلي كاملاً (المنطق والتعليقات "
                       "والمسارات الداخلية)، وابنِ نسخ الإنتاج "
                       "بلا خرائط أو بخرائط منفصلة غير منشورة؛ "
                       "وإن وُجدت أسرار داخلها فدوّرها فوراً."}
            if ext_host:
                expo_finding["external_host"] = ext_host
            findings.append(expo_finding)
    findings.sort(key=lambda item: _SEV_RANK[item["severity"]])
    return {"ok": True, "host": host_part, "final_url": final_url,
            "files_scanned": files_scanned, "failed": failed,
            "external_scanned": external_scanned,
            "maps_scanned": maps_scanned,
            "findings": findings}


def secrets_card_lookup(text):
    """Secrets leak card: homepage + same-host JS files, detection
    only, values masked, nothing stored."""
    res = secrets_collect(text)
    if not res["ok"]:
        return res["text"]
    host_part = res["host"]
    final_url = res["final_url"]
    files_scanned = res["files_scanned"]
    failed = res["failed"]
    findings = res["findings"]
    external_scanned = res.get("external_scanned", 0)
    lines = [f"🔑 كشف تسرّب المفاتيح — {host_part}"]
    lines.append(f"  الصفحة: {final_url}"[:200])
    lines.append(f"  الملفات المفحوصة: "
                 f"{files_scanned + external_scanned} "
                 f"(ملفات النطاق {files_scanned} · خارجية "
                 f"{external_scanned})")
    if res.get("maps_scanned"):
        lines.append(f"  خرائط المصدر المفحوصة: "
                     f"{res['maps_scanned']}")
    if failed:
        lines.append(f"  تعذّر جلب {failed} ملف JS — فُحص ما أمكن "
                     "فقط، والنتيجة جزئية.")
    if not findings:
        lines.append("\n✅ لا تسرّب ظاهر في الملفات العامة "
                     "المفحوصة.")
    else:
        counts = {_SEV_HIGH: 0, _SEV_MED: 0, _SEV_LOW: 0}
        for item in findings:
            counts[item["severity"]] += 1
        lines.append(f"  النتائج: {len(findings)} — "
                     f"🔴 عالٍ: {counts[_SEV_HIGH]} · "
                     f"🟠 متوسط: {counts[_SEV_MED]} · "
                     f"🟡 منخفض: {counts[_SEV_LOW]}")
        ext_count = sum(1 for f in findings
                        if f.get("external_host"))
        if ext_count:
            lines.append(f"  منها من ملفات خارجية: {ext_count}")

        def _blocks(items):
            out = []
            for item in items[:_SECRETS_MAX_SHOWN]:
                out.append("")
                out.append(f"{item['severity']} — {item['type']}")
                src_line = f"  المصدر: {item['source']}"
                if item.get("line"):
                    src_line += f" — السطر {item['line']}"
                out.append(src_line)
                if item.get("masked"):
                    out.append(f"  القيمة (مقنّعة): "
                               f"{item['masked']}")
                out.append(f"  الإصلاح: {item['fix']}")
            extra = len(items) - _SECRETS_MAX_SHOWN
            if extra > 0:
                out.append(f"\n… و{extra} نتيجة إضافية لم تُعرض "
                           "اختصاراً.")
            return out

        internal = [f for f in findings
                    if not f.get("external_host")]
        external = [f for f in findings if f.get("external_host")]
        lines.extend(_blocks(internal))
        if external:
            lines.append("\n🧩 من ملفات خارجية — التسرّب في ملف "
                         "مزوّد تحمّله الصفحة، والمضيف الخارجي "
                         "مذكور في مصدر كل نتيجة:")
            lines.extend(_blocks(external))
    lines.append("\nملاحظة: الكشف يعني وجود نمط سرّي مكشوف في "
                 "ملفات عامة فقط — البوت لا يجرّب أي مفتاح ولا "
                 "يستخدمه ولا يتحقّق من صلاحيته، والقيم تظهر "
                 "مقنّعة ولا تُخزَّن ولا تُسجَّل. الفحص شمل الصفحة "
                 "الرئيسية وملفات JS على المضيف نفسه "
                 "(15 ملفاً كحدّ أقصى) وخرائط مصدرها "
                 "(حتى ~2MB للخريطة)، وحتى 8 ملفات JS خارجية "
                 "تحمّلها الصفحة من مضيفات أخرى لحظة الطلب؛ "
                 "وغياب النتيجة لا يضمن خلوّ بقية الملفات أو "
                 "الخادم من التسرّب.")
    return "\n".join(lines)


# ---- Error-leak card (bot v12.18): three polite GETs — the
# ---- homepage, a random nonexistent path, and the homepage
# ---- with an array-style query parameter (?a[]=1) — and every
# ---- response is mined for information-disclosure signatures:
# ---- framework stack traces, SQL error strings, debug pages,
# ---- absolute internal paths and detailed version banners
# ---- inside error bodies. Debug-page signatures are matched
# ---- as TEXT ONLY: the bot never interacts with any debugger
# ---- console, never sends a PIN, never follows a debugger
# ---- URL. A styled custom error page carrying no signature
# ---- is clean; the honest zero is «لا تسرّب معلومات ظاهر في
# ---- ردود الأخطاء». Internal-path and version-banner
# ---- signatures are only mined from error responses
# ---- (status >= 400) so ordinary page content cannot
# ---- false-positive them, and a path that appears inside an
# ---- already-reported stack trace of the same response is
# ---- not double-counted.

_ERRORS_MAX_BYTES = 256 * 1024

# (id, arabic label, regex, severity, fix, error_only, is_stack)
_ERROR_SIGS = [
    ("django_debug",
     "صفحة تصحيح Django مفعّلة (DEBUG)",
     r"You're seeing this error because you have DEBUG|"
     r"DEBUG = True in your settings|"
     r"Raised during: .*<h1>|Django Version:\s*\d",
     _SEV_HIGH,
     "أغلق DEBUG في الإنتاج (DEBUG=False) وقدّم صفحات خطأ "
     "عامة، وقيّد الوصول لصفحات التصحيح بالشبكة الداخلية.",
     False, False),
    ("werkzeug_debug",
     "مصحّح Werkzeug ظاهر في الردّ",
     r"The debugger caught an exception|"
     r"<title>Werkzeug Debugger|werkzeug\.debugger",
     _SEV_HIGH,
     "عطّل مصحّح Werkzeug في الإنتاج تماماً (لا use_debugger) "
     "— وجوده قد يتيح تنفيذاً عن بُعد إن عُرف رقمه السرّي، "
     "والبوت يكتفي برصد التوقيع ولا يتفاعل معه أبداً.",
     False, False),
    ("python_traceback",
     "تتبّع استثناء Python (Traceback)",
     r"Traceback \(most recent call last\)",
     _SEV_MED,
     "التقط الاستثناءات على مستوى الإطار وقدّم صفحة خطأ "
     "عامة للمستخدم، وسجّل التتبّع في سجلّات الخادم فقط.",
     False, True),
    ("php_fatal",
     "خطأ PHP قاتل مع مسار ملف وسطر",
     r"(?:Fatal error|Parse error|Uncaught (?:Error|Exception|"
     r"Throwable)):[^\n<]{0,160}?\bin\s+/\S+?\.php\s+on line\s+\d+",
     _SEV_MED,
     "اضبط display_errors=Off في الإنتاج وlog_errors=On، "
     "وقدّم صفحة خطأ عامة بدل رسائل PHP الخام.",
     False, True),
    ("php_warning",
     "تحذير PHP مع مسار ملف وسطر",
     r"(?:PHP )?(?:Warning|Notice|Deprecated):[^\n<]{0,160}?"
     r"\bin\s+/\S+?\.php\s+on line\s+\d+",
     _SEV_LOW,
     "اضبط display_errors=Off في الإنتاج؛ التحذيرات تكشف "
     "مسارات الملفات وبنية التطبيق.",
     False, True),
    ("java_stack",
     "تتبّع استثناء Java",
     r"java\.lang\.[\w.]*Exception|"
     r"(?:javax|jakarta)\.servlet\.ServletException|"
     r"\bat\s+(?:com|org|java|javax)\.[\w.$]+\([\w.$]+\.java:\d+\)",
     _SEV_MED,
     "عرّف صفحات خطأ عامة في web.xml/الإطار، ولا تدع حاوية "
     "التطبيق تطبع التتبّع للمستخدم.",
     False, True),
    ("dotnet_error",
     "صفحة خطأ .NET/ASP.NET مفصّلة",
     r"Server Error in '/' Application|"
     r"System\.(?:Web|Data)\.[\w.]*Exception|"
     r"Microsoft \.NET Framework Version:\d|"
     r"ASP\.NET Version:\d",
     _SEV_MED,
     "اضبط customErrors إلى On/RemoteOnly وdebug=false في "
     "الإنتاج، وأخفِ ترويسات الإصدار.",
     False, True),
    ("node_stack",
     "تتبّع استثناء Node.js",
     r"node:internal/|"
     r"\bat\s+(?:Object|Module|process)\.[\w$<>]*\s*\([^)\n]*\.js:\d+:\d+\)",
     _SEV_LOW,
     "عالج الأخطاء بمعالج مركزي يردّ برسالة عامة، ولا تطبع "
     "تتبّع الاستدعاء في الردود.",
     False, True),
    ("laravel_debug",
     "صفحة تصحيح Laravel/Whoops",
     r"Whoops, looks like something went wrong|"
     r"spatie/ignition|Ignition \| Laravel",
     _SEV_MED,
     "اضبط APP_DEBUG=false في الإنتاج؛ صفحة Whoops/Ignition "
     "تكشف الكود والبيئة والمتغيرات.",
     False, False),
    ("rails_debug",
     "صفحة استثناء Rails التطويرية",
     r"Action Controller: Exception caught",
     _SEV_LOW,
     "شغّل Rails ببيئة production (RAILS_ENV=production) "
     "حتى لا تظهر صفحات الاستثناء التطويرية.",
     False, False),
    ("sql_mysql",
     "رسالة خطأ SQL مكشوفة (MySQL/MariaDB)",
     r"You have an error in your SQL syntax|"
     r"mysql_(?:fetch|query|connect)\(|"
     r"check the manual that corresponds to your "
     r"(?:MySQL|MariaDB) server version",
     _SEV_MED,
     "لا تعرض رسائل قاعدة البيانات للمستخدم أبداً: التقطها "
     "وسجّلها داخلياً وردّ برسالة عامة، وراجع الاستعلامات "
     "المعدّة (prepared statements).",
     False, False),
    ("sql_postgres",
     "رسالة خطأ SQL مكشوفة (PostgreSQL)",
     r"pg_query\(\):|PSQLException|"
     r"ERROR:\s+syntax error at or near|"
     r"PostgreSQL query failed",
     _SEV_MED,
     "لا تعرض رسائل قاعدة البيانات للمستخدم أبداً: التقطها "
     "وسجّلها داخلياً وردّ برسالة عامة، وراجع الاستعلامات "
     "المعدّة (prepared statements).",
     False, False),
    ("sql_mssql",
     "رسالة خطأ SQL مكشوفة (SQL Server)",
     r"Microsoft OLE DB Provider for (?:ODBC Drivers|SQL Server)|"
     r"Unclosed quotation mark after the character string|"
     r"System\.Data\.SqlClient\.SqlException",
     _SEV_MED,
     "لا تعرض رسائل قاعدة البيانات للمستخدم أبداً: التقطها "
     "وسجّلها داخلياً وردّ برسالة عامة، وراجع الاستعلامات "
     "المعدّة (prepared statements).",
     False, False),
    ("sql_oracle",
     "رسالة خطأ SQL مكشوفة (Oracle)",
     r"ORA-\d{5}|oci_execute\(\)|Oracle error",
     _SEV_MED,
     "لا تعرض رسائل قاعدة البيانات للمستخدم أبداً: التقطها "
     "وسجّلها داخلياً وردّ برسالة عامة، وراجع الاستعلامات "
     "المعدّة (prepared statements).",
     False, False),
    ("internal_path",
     "مسار ملف داخلي مطلق في ردّ خطأ",
     r"(?<![\w./-])/(?:home|root|srv|var/www|usr/local|opt)/"
     r"[\w.\-/]{2,}|"
     r"[A-Za-z]:\\(?:inetpub|xampp|wamp|wwwroot)\\[\w.\\ \-]*",
     _SEV_LOW,
     "أخفِ المسارات المطلقة من ردود الأخطاء؛ تكشف بنية "
     "الخادم وتسهّل هجمات لاحقة (LFI/رفع ملفات).",
     True, False),
    ("version_banner",
     "لافتة إصدار مفصّلة في صفحة خطأ",
     r"\b(?:Apache|nginx|Microsoft-IIS|PHP|Tomcat|Jetty|"
     r"OpenResty)/\d+\.\d+(?:\.\d+)?",
     _SEV_LOW,
     "أخفِ أرقام الإصدارات من صفحات الخطأ والترويسات "
     "(ServerTokens Prod / server_tokens off) حتى لا "
     "تُستهدف ثغرات إصدار بعينه.",
     True, False),
]
_ERROR_SIGS_COMPILED = [
    (sid, label, re.compile(pat), sev, fix, eonly, stack)
    for sid, label, pat, sev, fix, eonly, stack in _ERROR_SIGS]
_ERROR_PROBE_HOME = "الصفحة الرئيسية"
_ERROR_PROBE_404 = "مسار غير موجود (عشوائي)"
_ERROR_PROBE_ARRAY = "معامل مصفوفة ?a[]=1"


def _errors_fetch(url):
    """One polite GET for the error-leak card ->
    {final_url, status, headers, body}; HTTP error statuses
    are RETURNED (their bodies are the point), transport
    failures raise."""
    req = urllib.request.Request(
        url, headers={"User-Agent": _BROWSER_UA,
                      "Accept": "text/html,*/*"})
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            raw = resp.read(_ERRORS_MAX_BYTES + 1)
            return {"final_url": resp.geturl(),
                    "status": resp.status,
                    "headers": {k.lower(): v for k, v in
                                resp.headers.items()},
                    "body": raw[:_ERRORS_MAX_BYTES].decode(
                        "utf-8", "replace")}
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(_ERRORS_MAX_BYTES + 1)
        except Exception:
            raw = b""
        headers = {}
        if exc.headers is not None:
            headers = {k.lower(): v for k, v in
                       exc.headers.items()}
        return {"final_url": exc.geturl() or url,
                "status": exc.code, "headers": headers,
                "body": raw[:_ERRORS_MAX_BYTES].decode(
                    "utf-8", "replace")}


def errors_scan_response(body, status):
    """Mine ONE response for disclosure signatures ->
    [{id, type, severity, evidence, fix}]. A path inside an
    already-matched stack trace of this same response is
    not double-reported."""
    body = body or ""
    hits = {}
    for sid, label, rx, sev, fix, eonly, stack in \
            _ERROR_SIGS_COMPILED:
        if eonly and (status is None or status < 400):
            continue
        m = rx.search(body)
        if m:
            evidence = re.sub(r"\s+", " ", m.group(0)).strip()
            hits[sid] = {"id": sid, "type": label,
                         "severity": sev,
                         "evidence": evidence[:90],
                         "fix": fix, "stack": stack}
    if "internal_path" in hits and any(
            h["stack"] for h in hits.values()):
        del hits["internal_path"]
    return list(hits.values())


def errors_collect(text, fetch=None):
    """Three polite probes mined for disclosure signatures.
    Returns a dict; ok=False only when NOT ONE probe could
    be fetched (nothing honest to report)."""
    fetch = fetch or _errors_fetch
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        url = raw[:600]
        host = urllib.parse.urlparse(url).hostname or ""
        if not host:
            return {"ok": False,
                    "text": "أرسل رابطاً صحيحاً أو اسم نطاق "
                            "(مثال: example.com)"}
        parsed = urllib.parse.urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
    else:
        try:
            host = validate_host(raw)
        except ValueError as exc:
            return {"ok": False, "text": str(exc)}
        base = "https://" + host
    token = "haris-404-" + uuid.uuid4().hex[:10]
    spec = [(_ERROR_PROBE_HOME, base + "/"),
            (_ERROR_PROBE_404, base + "/" + token),
            (_ERROR_PROBE_ARRAY, base + "/?a[]=1")]
    probes = []
    findings = []
    seen = set()
    home_body = None
    spa = False
    answered = 0
    for label, purl in spec:
        try:
            resp = fetch(purl)
        except Exception:
            probes.append({"label": label, "status": None})
            continue
        answered += 1
        status = resp.get("status")
        body = resp.get("body") or ""
        probes.append({"label": label, "status": status})
        if label == _ERROR_PROBE_HOME:
            home_body = body
        elif (home_body is not None and status == 200
                and body == home_body):
            spa = True
        for hit in errors_scan_response(body, status):
            if hit["id"] in seen:
                continue
            seen.add(hit["id"])
            hit = dict(hit)
            hit["source"] = label
            findings.append(hit)
    if not answered:
        return {"ok": False,
                "text": "تعذّرت زيارة الموقع نفسه — تأكّد من "
                        "الاسم وحاول لاحقاً"}
    findings.sort(key=lambda f: _SEV_RANK.get(f["severity"], 9))
    return {"ok": True, "host": host, "base": base,
            "probes": probes, "findings": findings,
            "spa": spa}


def errors_card_lookup(text):
    """Instant error-leak card: three polite probes, real
    responses, signature-level findings only."""
    res = errors_collect(text)
    if not res["ok"]:
        return f"❌ {res['text']}."
    host = res["host"]
    lines = [f"🐛 تسرّب الأخطاء — {host}",
             f"الموقع: {res['base']}",
             "المجسّات المرسلة: 3 طلبات GET مهذّبة (الرئيسية "
             "+ مسار غير موجود + معامل مصفوفة):"]
    for probe in res["probes"]:
        st = probe["status"]
        lines.append(
            f"• {probe['label']}: "
            + (f"HTTP {st}" if st is not None
               else "تعذّر الجلب"))
    if res["spa"]:
        lines.append("ℹ️ الموقع يردّ بصفحته الرئيسية نفسها "
                     "لأي مسار (سلوك تطبيقات SPA) — وقّع ما "
                     "فيها مرة واحدة فقط.")
    findings = res["findings"]
    if findings:
        lines.append(f"\n⚠️ النتائج: {len(findings)}")
        for item in findings:
            lines.append(
                f"\n{item['severity']} {item['type']}\n"
                f"المصدر: مجسّ «{item['source']}»\n"
                f"الدليل (مقتطف من الردّ نفسه): "
                f"{item['evidence']}\n"
                f"الإصلاح: {item['fix']}")
    else:
        lines.append("\n✅ لا تسرّب معلومات ظاهر في ردود "
                     "الأخطاء: لا تتبّعات استثناء ولا رسائل "
                     "قواعد بيانات ولا صفحات تصحيح ولا مسارات "
                     "داخلية ولا لافتات إصدار في الردود الثلاثة.")
    lines.append(
        "\nℹ️ كيف يعمل: البوت يطلب الصفحة الرئيسية ومساراً "
        "غير موجود عشوائياً والرئيسية بمعامل مصفوفة (?a[]=1)، "
        "ويقرأ الردود الحقيقية بحثاً عن توقيعات إفصاح معروفة. "
        "توقيعات صفحات التصحيح تُرصد نصّياً فقط — البوت لا "
        "يتفاعل مع أي وحدة تحكّم تصحيح ولا يفتحها ولا يجرّب "
        "أي رقم سرّي. صفحة خطأ مخصّصة أنيقة بلا أي توقيع "
        "تُقرأ نظيفة كما هي، وغياب النتيجة يغطي هذه المجسّات "
        "الثلاثة فقط لا كل مداخل الموقع.")
    return "\n".join(lines)


# ---- GitHub public leaks (bot v12.9): search PUBLIC code indexes
# ---- for the queried domain, bare and paired with secret keywords.
# ---- Sources are unauthenticated public indexes verified live at
# ---- build time: Sourcegraph's public GraphQL search (works) and
# ---- grep.app's public API (attempted; its failure is reported,
# ---- never papered over). GitHub's own code-search API requires
# ---- authentication and the bot holds NO personal token, so
# ---- public GitHub repositories are covered through Sourcegraph's
# ---- public index of them. Raw snippets are NEVER rendered: only
# ---- v12.8-masked findings (first 4 + last 4) reach a card, and a
# ---- found value is never used, tested, stored, or logged.

_GHLEAKS_MAX_FINDINGS = 20
_GHLEAKS_PER_QUERY = 10
_GHLEAKS_TIMEOUT = 20
_GHLEAKS_KEYWORDS = ("api_key", "secret", "password", "token",
                     "config")
_GHLEAKS_SG_URL = "https://sourcegraph.com/.api/graphql"
_GHLEAKS_GREPAPP_URL = "https://grep.app/api/search"
_GHLEAKS_SG_QUERY = (
    "query($q:String!){search(query:$q,version:V2){results{"
    "matchCount,results{__typename,... on FileMatch{file{path},"
    "repository{name},lineMatches{preview,lineNumber}}}}}}")


def ghleaks_build_queries(domain):
    """Bounded query set: the bare domain, then the domain paired
    with each secret keyword — six queries per source at most."""
    queries = [domain]
    queries.extend(f"{domain} {kw}" for kw in _GHLEAKS_KEYWORDS)
    return queries


def _ghleaks_sourcegraph(query_text):
    """One Sourcegraph public GraphQL search -> normalized matches
    [{repo, path, lines: [(line_number|None, preview_text)]}].
    Raises on any transport/API failure (honest-failure rule)."""
    q = f"context:global {query_text} count:{_GHLEAKS_PER_QUERY}"
    body = json.dumps({"query": _GHLEAKS_SG_QUERY,
                       "variables": {"q": q}}).encode()
    req = urllib.request.Request(
        _GHLEAKS_SG_URL, data=body, method="POST",
        headers={"Content-Type": "application/json",
                 "User-Agent": _BROWSER_UA,
                 "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=_GHLEAKS_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    if not isinstance(data, dict) or data.get("errors"):
        raise RuntimeError("sourcegraph API error")
    results = (((data.get("data") or {}).get("search") or {})
               .get("results") or {})
    out = []
    for item in results.get("results") or []:
        if item.get("__typename") != "FileMatch":
            continue
        lines = []
        for lm in item.get("lineMatches") or []:
            ln = lm.get("lineNumber")
            lines.append(((ln + 1) if isinstance(ln, int) else None,
                          lm.get("preview") or ""))
        out.append({
            "repo": (item.get("repository") or {}).get("name") or "?",
            "path": (item.get("file") or {}).get("path") or "?",
            "lines": lines})
    return out


def _ghleaks_grepapp(query_text):
    """One grep.app public API search -> normalized matches.
    Raises on any transport/API failure (honest-failure rule)."""
    url = (_GHLEAKS_GREPAPP_URL + "?" +
           urllib.parse.urlencode({"q": query_text}))
    req = urllib.request.Request(
        url, headers={"User-Agent": _BROWSER_UA,
                      "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=_GHLEAKS_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    hits = ((data.get("hits") or {}).get("hits")) or []
    out = []
    for hit in hits[:_GHLEAKS_PER_QUERY]:
        snippet = ((hit.get("content") or {}).get("snippet")) or ""
        text = html.unescape(re.sub(r"<[^>]+>", "", snippet))
        lines = [(None, ln) for ln in text.splitlines() if ln.strip()]
        out.append({
            "repo": ((hit.get("repo") or {}).get("raw")) or "?",
            "path": ((hit.get("path") or {}).get("raw")) or "?",
            "lines": lines})
    return out


def ghleaks_collect(domain, sg_fetch=None, grep_fetch=None):
    """Run the bounded query set over both public indexes.
    Returns (findings, sources): findings carry MASKED values only,
    typed (secret-pattern) findings first; sources maps each index
    name to True (answered) or False (failed — reported, and its
    queries stop at the first failure)."""
    fetchers = (("Sourcegraph", sg_fetch or _ghleaks_sourcegraph),
                ("grep.app", grep_fetch or _ghleaks_grepapp))
    sources = {name: False for name, _ in fetchers}
    dead = set()
    typed, plain = [], []
    seen_typed = set()
    seen_plain = set()
    typed_files = set()
    for query in ghleaks_build_queries(domain):
        for name, fetcher in fetchers:
            if name in dead:
                continue
            try:
                matches = fetcher(query)
                sources[name] = True
            except Exception:
                dead.add(name)
                continue
            for match in matches:
                file_key = (match["repo"], match["path"])
                file_typed = []
                for line_no, line_text in match["lines"]:
                    for found in secrets_scan_text(line_text,
                                                   match["path"]):
                        key = (match["repo"], match["path"],
                               found["masked"], found["type"])
                        if key in seen_typed:
                            continue
                        seen_typed.add(key)
                        file_typed.append({
                            "repo": match["repo"],
                            "path": match["path"], "source": name,
                            "line": line_no, "type": found["type"],
                            "severity": found["severity"],
                            "masked": found["masked"],
                            "fix": found["fix"]})
                if file_typed:
                    typed.extend(file_typed)
                    typed_files.add(file_key)
                elif file_key not in seen_plain:
                    seen_plain.add(file_key)
                    plain.append({
                        "repo": match["repo"], "path": match["path"],
                        "source": name,
                        "line": (match["lines"][0][0]
                                 if match["lines"] else None),
                        "type": None, "severity": None,
                        "masked": None, "fix": None})
        if len(typed) + len(plain) >= _GHLEAKS_MAX_FINDINGS * 2:
            break
    plain = [p for p in plain
             if (p["repo"], p["path"]) not in typed_files]
    typed.sort(key=lambda item: _SEV_RANK[item["severity"]])
    findings = (typed + plain)[:_GHLEAKS_MAX_FINDINGS]
    return findings, sources


def ghleaks_card_lookup(text):
    """GitHub public-leaks card: domain mentions and secret-pattern
    findings in public code indexes, masked, nothing stored."""
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or ""
    try:
        domain = validate_host(raw)
    except ValueError as exc:
        return f"❌ {exc}"
    findings, sources = ghleaks_collect(domain)
    if not any(sources.values()):
        return ("❌ تعذّر الوصول إلى فهارس الكود العامة الآن "
                "(Sourcegraph وgrep.app) — لا فحص ولا تخمين؛ "
                "أعد المحاولة لاحقاً.")
    lines = [f"🔎 تسرّبات GitHub العامة — {domain}"]
    status = []
    for name in ("Sourcegraph", "grep.app"):
        status.append(f"{name}: "
                      + ("أجاب ✓" if sources[name] else "تعذّر ✖"))
    lines.append("  المصادر: " + " · ".join(status))
    typed = [f for f in findings if f["type"]]
    plain = [f for f in findings if not f["type"]]
    if not findings:
        lines.append("\n✅ لا تسرّبات ظاهرة في فهارس الكود العامة "
                     "المفحوصة.")
    else:
        lines.append(f"  النتائج المعروضة: {len(findings)} "
                     f"(منها {len(typed)} بأنماط أسرار معروفة، "
                     f"و{len(plain)} ذِكراً للنطاق في كود عام)")
        for item in typed:
            lines.append("")
            lines.append(f"{item['severity']} — {item['type']}")
            lines.append(f"  المستودع: {item['repo']} "
                         f"[{item['source']}]")
            where = f"  الملف: {item['path']}"
            if item["line"]:
                where += f" — السطر {item['line']}"
            lines.append(where)
            lines.append(f"  القيمة (مقنّعة): {item['masked']}")
            lines.append(f"  الإصلاح: {item['fix']}")
        for item in plain:
            lines.append("")
            lines.append("ℹ️ ذِكر للنطاق في كود عام "
                         "(بلا نمط سرّي مطابق)")
            lines.append(f"  المستودع: {item['repo']} "
                         f"[{item['source']}]")
            where = f"  الملف: {item['path']}"
            if item["line"]:
                where += f" — السطر {item['line']}"
            lines.append(where)
    lines.append("\nملاحظة: الفهارس العامة تغطي جزءاً فقط من "
                 "الكود العام المنشور، وغياب النتيجة ليس ضماناً "
                 "بالخلوّ من التسرّب. بحث GitHub الرسمي في الكود "
                 "يتطلب مصادقة — والبوت لا يستخدم أي رمز وصول "
                 "شخصي؛ مستودعات GitHub العامة مشمولة هنا عبر "
                 "فهرس Sourcegraph العام لها. القيم المعروضة "
                 "مقنّعة (أول 4 + آخر 4) ولا تُخزَّن ولا تُجرَّب "
                 "ولا تُستخدَم، ومقتطفات الكود الخام لا تُعرض "
                 "أبداً.")
    return "\n".join(lines)


# ---- Exposed sensitive files (bot v12.12): bounded probes of
# ---- well-known exposure paths on ONE host, measured against a
# ---- soft-404 baseline (one random nonexistent path probed
# ---- first). A path is «مكشوف مؤكد» only on a content-signature
# ---- match; a bare 200 that merely differs from the baseline is
# ---- labeled «يُشتبه — 200 بلا توقيع محتوى» at low confidence;
# ---- anything byte-identical to the baseline is not exposed.
# ---- At most 64 KB is read from any response, a redirect that
# ---- leaves the host's canonical netlocs voids the probe, and
# ---- a found secret is never used, tested, stored, or logged —
# ---- evidence is masked by the v12.8 families at capture time.

_EXPOSED_MAX_BYTES = 65536     # 64 KB read cap per response
_EXPOSED_TIMEOUT = 10

_EXPOSED_PATHS = [
    ("/.env", "env"), ("/.env.local", "env"),
    ("/.env.production", "env"),
    ("/.git/HEAD", "git_head"), ("/.git/config", "git_config"),
    ("/.gitignore", "plain"),
    ("/.svn/entries", "svn"), ("/.hg/hgrc", "hg"),
    ("/backup.zip", "zip"), ("/backup.tar.gz", "gzip"),
    ("/backup.sql", "sql"), ("/db.sql", "sql"),
    ("/dump.sql", "sql"),
    ("/config.php.bak", "phpbak"), ("/config.bak", "phpbak"),
    ("/wp-config.php.bak", "phpbak"),
    ("/.DS_Store", "dsstore"),
    ("/phpinfo.php", "phpinfo"), ("/info.php", "phpinfo"),
    ("/server-status", "server_status"),
    ("/.aws/credentials", "aws_creds"),
    ("/credentials.txt", "creds"),
    ("/debug.log", "log"), ("/error.log", "log"),
    # ---- v12.14 widening: 24 more servable exposure paths under
    # ---- the SAME signature discipline (baseline-compared,
    # ---- confirmed by content signature only).
    ("/.env.bak", "env"), ("/.env.old", "env"),
    ("/.env.swp", "env"),
    ("/web.config", "webconfig"),
    ("/.htaccess", "htaccess"),
    ("/composer.json", "metadata"), ("/composer.lock", "metadata"),
    ("/package.json", "metadata"),
    ("/actuator/env", "actuator"),
    ("/actuator/configprops", "actuator"),
    ("/elmah.axd", "elmah"), ("/trace.axd", "trace_axd"),
    ("/adminer.php", "adminer"),
    ("/phpmyadmin/", "phpmyadmin"),
    ("/debug/pprof/", "pprof"),
    ("/swagger.json", "api_docs"), ("/openapi.json", "api_docs"),
    ("/config.yml", "config_file"),
    ("/settings.json", "config_file"),
    ("/secrets.json", "config_file"),
    ("/docker-compose.yml", "config_file"),
    ("/application.yml", "config_file"),
    ("/Dockerfile", "dockerfile"),
    ("/backup.tar", "tar"),
]

_EXPOSED_LABELS = {
    "env": "ملف بيئة (.env) مكشوف",
    "git_head": "مستودع Git مكشوف (.git/HEAD)",
    "git_config": "ملف إعدادات Git مكشوف (.git/config)",
    "plain": "ملف (.gitignore)",
    "svn": "بيانات SVN مكشوفة (.svn/entries)",
    "hg": "بيانات Mercurial مكشوفة (.hg/hgrc)",
    "zip": "نسخة احتياطية (ZIP) مكشوفة",
    "gzip": "نسخة احتياطية (tar.gz) مكشوفة",
    "sql": "تفريغ قاعدة بيانات (SQL) مكشوف",
    "phpbak": "نسخة احتياطية من ملف إعدادات PHP مكشوفة",
    "dsstore": "ملف .DS_Store مكشوف",
    "phpinfo": "صفحة phpinfo مكشوفة",
    "server_status": "صفحة حالة الخادم مكشوفة",
    "aws_creds": "ملف بيانات اعتماد AWS مكشوف",
    "creds": "ملف بيانات اعتماد مكشوف",
    "log": "ملف سجلّ مكشوف",
    "webconfig": "ملف إعدادات ويب (web.config) مكشوف",
    "htaccess": "ملف قواعد (.htaccess) مكشوف",
    "metadata": "ملف بيانات مشروع (composer/package) مكشوف",
    "actuator": "نقطة Spring Actuator مكشوفة",
    "elmah": "سجلّ أخطاء ELMAH مكشوف",
    "trace_axd": "تتبّع ASP.NET (trace.axd) مكشوف",
    "adminer": "واجهة Adminer لإدارة قواعد البيانات مكشوفة",
    "phpmyadmin": "واجهة phpMyAdmin مكشوفة",
    "pprof": "نقطة تصحيح Go (pprof) مكشوفة",
    "api_docs": "مخطط API (OpenAPI/Swagger) منشور",
    "config_file": "ملف إعدادات منشور",
    "dockerfile": "ملف Dockerfile منشور",
    "tar": "نسخة احتياطية (tar) مكشوفة",
    "bak": "ملف ‎.bak‎ منشور (نسخة محرّرة من ملف حيّ)",
    "admin_panel": "صفحة دخول/لوحة إدارة منشورة علناً",
    "dir_listing": "قائمة مجلد مفتوحة (فهرسة تلقائية)",
}

_EXPOSED_FIX_DEFAULT = (
    "امنع الوصول العام إلى هذا المسار فوراً: انقله خارج جذر "
    "الويب أو أضف قاعدة رفض صريحة في إعدادات الخادم، ودوّر أي "
    "سرّ كان بداخله — ما نُشر مرة يُعتبَر مخترَقاً.")
_EXPOSED_FIXES = {
    "env": "انقل ملف .env خارج جذر الويب وامنع تقديم أي ملف "
           "يبدأ بـ.env في إعدادات الخادم، ودوّر كل مفتاح "
           "وكلمة مرور بداخله فوراً.",
    "git_head": "أزل مجلد .git من خادم الإنتاج أو امنع أي طلب "
                "يبدأ بـ/.git/ في إعدادات الخادم — انكشافه "
                "يعني انكشاف الكود المصدري كاملاً بتاريخه.",
    "git_config": "أزل مجلد .git من خادم الإنتاج أو امنع أي "
                  "طلب يبدأ بـ/.git/ في إعدادات الخادم، ودوّر "
                  "أي بيانات اعتماد داخل عناوين المستودعات.",
    "zip": "احذف النسخ الاحتياطية من جذر الويب نهائياً وخزّنها "
           "في مكان غير منشور، ودوّر أي سرّ كان داخلها.",
    "gzip": "احذف النسخ الاحتياطية من جذر الويب نهائياً "
            "وخزّنها في مكان غير منشور، ودوّر أي سرّ كان "
            "داخلها.",
    "sql": "احذف ملف التفريغ من جذر الويب فوراً وغيّر كلمات "
           "مرور قواعد البيانات والحسابات الظاهرة فيه — "
           "التفريغ المكشوف نسخة كاملة من بياناتك.",
    "phpbak": "احذف النسخ الاحتياطية من ملفات الإعدادات من "
              "جذر الويب ودوّر كلمات مرور قواعد البيانات "
              "والأسرار الظاهرة فيها.",
    "aws_creds": "دوّر مفاتيح AWS هذه فوراً من وحدة تحكّم IAM "
                 "وراجع سجلّات استخدامها، ولا تضع ملفات بيانات "
                 "الاعتماد داخل أي مجلد منشور أبداً.",
    "webconfig": "انقل ملف web.config خارج أي تقديم عام مباشر "
                 "وراجع قسمَي connectionStrings وappSettings "
                 "فيه ودوّر أي بيانات اعتماد بداخلهما.",
    "actuator": "قيّد نقاط Actuator فوراً: عطّل env/configprops "
                "أو احمِها بمصادقة وصلاحيات شبكية — نقطة /env "
                "تكشف متغيّرات البيئة والأسرار المقنّعة جزئياً "
                "وقد تتيح الاستخراج.",
    "elmah": "احمِ elmah.axd بمصادقة وقاعدة allowRemoteAccess "
             "مغلقة أو احذفه من الإنتاج — سجلّات الأخطاء تكشف "
             "بنية التطبيق ومساراته الداخلية.",
    "trace_axd": "عطّل التتبّع في الإنتاج (trace enabled=false) "
                 "أو قيّده بالمصدر المحلي — صفحة التتبّع تكشف "
                 "طلبات ومتغيّرات الخادم.",
    "adminer": "لا تترك واجهات إدارة قواعد البيانات منشورة "
               "علناً: احمِها بمصادقة قوية وقيّدها بشبكة "
               "الإدارة أو احذف الملف بعد الاستخدام.",
    "phpmyadmin": "قيّد phpMyAdmin بشبكة الإدارة/VPN ولا "
                  "تنشره على الإنترنت العام — هدف دائم لمحاولات "
                  "الدخول.",
    "pprof": "لا تترك /debug/pprof مكشوفاً في الإنتاج: احمِه "
             "بمصادقة أو اربط خادم التصحيح بواجهة محلية فقط — "
             "يكشف بنية العمليات والذاكرة.",
    "tar": "احذف النسخ الاحتياطية من جذر الويب نهائياً "
           "وخزّنها في مكان غير منشور، ودوّر أي سرّ كان "
           "داخلها.",
    "metadata": "انقل ملفات بيانات المشروع (composer.json/"
                "composer.lock/package.json) خارج جذر الويب أو "
                "امنع تقديمها — تكشف التبعيات وإصداراتها "
                "وتسهّل مطابقة الثغرات المعروفة.",
    "api_docs": "إن لم يكن نشر مخطط API مقصوداً علناً، قيّد "
                "الوصول إليه بمصادقة — المخطط الكامل خريطة "
                "جاهزة لكل نقاط الواجهة ومعاملاتها.",
    "config_file": "انقل ملفات الإعدادات خارج جذر الويب أو "
                   "امنع تقديمها صراحة في إعدادات الخادم، "
                   "ودوّر أي سرّ كان بداخلها.",
    "dockerfile": "لا تنشر ملفات بناء الحاويات في جذر الويب "
                  "— تكشف صورة الأساس وخطوات البناء وأسماء "
                  "متغيّرات البيئة المستخدمة.",
    "htaccess": "امنع تقديم أي ملف يبدأ بـ.ht في إعدادات "
                "الخادم (قاعدة افتراضية في Apache يجب ألا "
                "تُلغى) — قواعد الوصول والتوجيه ليست للنشر.",
    "admin_panel": "صفحة الدخول المنشورة ليست ثغرة بحدّ "
                   "ذاتها، لكن تقييد لوحات الإدارة بشبكة "
                   "الإدارة/VPN أو حمايتها بمصادقة متعددة "
                   "العوامل وحدّ معدّل محاولات الدخول يقلّص "
                   "سطح الهجوم كثيراً — ولا تترك لوحات "
                   "(cpanel/manager/console) على الإنترنت "
                   "العام بلا قيود مصدر.",
    "dir_listing": "عطّل الفهرسة التلقائية للمجلدات في "
                   "إعدادات الخادم (Options -Indexes في "
                   "Apache أو autoindex off في nginx) — "
                   "قائمة الملفات الجاهزة خريطة مجانية "
                   "لكل زائر.",
    "bak": "احذف ملفات ‎.bak‎ من جذر الويب فوراً ولا "
           "تحرّر الملفات الحيّة على الخادم نفسه — ملف "
           "‎.bak‎ نسخة طبق الأصل من الأصلي (كود مصدري "
           "أو إعدادات) وقد يحمل أسراراً، ويكشفه أي زائر "
           "يعرف اسم الملف الأصلي.",
}

_EXPOSED_ENV_LINE_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*\s*=\s*\S+", re.M)
_EXPOSED_LOG_LINE_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}"
    r"|\[(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) "
    r"|PHP (?:Fatal error|Warning|Notice)"
    r"|Traceback \(most recent call last\)")


def _exposed_secret_evidence(text):
    """Highest-severity v12.8 finding in the text, rendered as a
    masked evidence string — or None. The raw value never leaves
    secrets_scan_text unmasked."""
    found = secrets_scan_text(text, "exposed")
    if not found:
        return None
    found.sort(key=lambda item: _SEV_RANK[item["severity"]])
    top = found[0]
    return f"{top['type']}: {top['masked']}"


def _exposed_signature(kind, raw, text):
    """Content-signature match for one probed path ->
    (severity, evidence) or None. Signatures are format markers,
    never guesses: magic bytes for archives/.DS_Store, format
    tokens for .env/.git/phpinfo/logs, secret patterns elsewhere."""
    secret_ev = _exposed_secret_evidence(text)
    if kind == "env":
        if secret_ev:
            return _SEV_HIGH, secret_ev
        lines = _EXPOSED_ENV_LINE_RE.findall(text)
        if len(lines) >= 3:
            key, _, value = lines[0].partition("=")
            masked = _mask_secret(value.strip().strip("\"'"))
            return _SEV_HIGH, f"بنية ملف بيئة: {key.strip()}={masked}"
        return None
    if kind == "git_head":
        head = text.strip()
        if head.startswith("ref:"):
            return _SEV_HIGH, head.splitlines()[0][:60]
        if re.fullmatch(r"[0-9a-f]{40}", head):
            return _SEV_HIGH, f"HEAD منفصل عند الالتزام {head[:8]}…"
        return None
    if kind == "git_config":
        if "[core]" in text:
            return _SEV_HIGH, secret_ev or (
                "مقطع [core] — ملف إعدادات مستودع Git كامل")
        return None
    if kind == "svn":
        first = text.strip().splitlines()[0] if text.strip() else ""
        if (first.isdigit() and "\ndir" in text[:200]) or \
                "<entries" in text[:512] or \
                "<wc-entries" in text[:512]:
            return _SEV_MED, "توقيع ملف إدخالات SVN"
        return None
    if kind == "hg":
        if "[paths]" in text or "[ui]" in text:
            return _SEV_MED, "مقطع إعدادات Mercurial ([paths]/[ui])"
        return None
    if kind == "zip":
        if raw[:4] == b"PK\x03\x04":
            return _SEV_HIGH, "بصمة أرشيف ZIP في أوّل البايتات"
        return None
    if kind == "gzip":
        if raw[:2] == b"\x1f\x8b":
            return _SEV_HIGH, "بصمة أرشيف gzip في أوّل البايتات"
        return None
    if kind == "sql":
        low = text.lower()
        for marker in ("insert into", "create table",
                       "-- mysql dump", "postgresql database dump",
                       "create database"):
            if marker in low:
                return _SEV_HIGH, secret_ev or (
                    f"علامة تفريغ قاعدة بيانات: {marker}")
        return None
    if kind == "phpbak":
        if "<?php" in text or "define(" in text or \
                "DB_PASSWORD" in text:
            return _SEV_HIGH, secret_ev or (
                "كود PHP وثوابت إعدادات ظاهرة في النسخة الاحتياطية")
        if secret_ev:
            return _SEV_HIGH, secret_ev
        return None
    if kind == "dsstore":
        if raw[4:8] == b"Bud1":
            names = dsstore_names(raw)
            if names:
                shown = "، ".join(names[:10])
                if len(names) > 10:
                    shown += (f" — و{len(names) - 10} "
                              "اسماً آخر")
                return _SEV_LOW, (
                    f"ملف ‎.DS_Store‎ حقيقي (Bud1) يكشف "
                    f"{len(names)} اسماً من بنية المجلد: "
                    f"{shown}")
            if names is not None:
                return _SEV_LOW, (
                    "ملف ‎.DS_Store‎ حقيقي (Bud1) — "
                    "سجلّاته لم تحمل أسماء مقروءة")
            return _SEV_LOW, (
                "ملف ‎.DS_Store‎ موجود (بصمة Bud1) لكن "
                "تعذّرت قراءة أسمائه")
        return None
    if kind == "bak":
        if secret_ev:
            return _SEV_HIGH, ("سرّ مكشوف داخل ملف "
                                f"‎.bak‎: {secret_ev}")
        if raw[:4] == b"PK\x03\x04" or raw[:2] == b"\x1f\x8b" \
                or raw[257:262] == b"ustar":
            return _SEV_HIGH, ("ملف ‎.bak‎ أرشيف فعلياً "
                                "(بصمة zip/gzip/tar في "
                                "البايتات)")
        stripped = text.lstrip()
        if stripped.startswith("<?php") or \
                "define(" in text[:2000]:
            return _SEV_HIGH, ("محتوى كود/إعداد PHP داخل "
                                "ملف ‎.bak‎")
        if len(_EXPOSED_ENV_LINE_RE.findall(text)) >= 3:
            return _SEV_HIGH, ("بنية ملف إعدادات (أسطر "
                                "KEY=VALUE متعددة) داخل "
                                "ملف ‎.bak‎")
        return None
    if kind == "phpinfo":
        if "PHP Version" in text and ("phpinfo()" in text or
                                      "Configuration" in text):
            return _SEV_MED, "صفحة phpinfo() كاملة التوقيع"
        return None
    if kind == "server_status":
        if "Apache Server Status" in text or "Scoreboard" in text:
            return _SEV_MED, "صفحة حالة خادم (mod_status) ظاهرة"
        return None
    if kind == "aws_creds":
        if "aws_access_key_id" in text.lower() or \
                "[default]" in text:
            return _SEV_HIGH, secret_ev or (
                "ملف بيانات اعتماد AWS بصيغته القياسية")
        if secret_ev:
            return _SEV_HIGH, secret_ev
        return None
    if kind == "creds":
        if secret_ev:
            return _SEV_HIGH, secret_ev
        return None
    if kind == "log":
        if len(_EXPOSED_LOG_LINE_RE.findall(text)) >= 2:
            return _SEV_MED, secret_ev or (
                "أسطر سجلّ مؤرّخة/أخطاء ظاهرة")
        if secret_ev:
            return _SEV_MED, secret_ev
        return None
    # ---- v12.14 kinds: same rule — format signatures only,
    # ---- never a bare 200.
    if kind == "webconfig":
        if secret_ev:
            return _SEV_HIGH, secret_ev
        if "<configuration" in text and (
                "connectionStrings" in text or
                "appSettings" in text or "system.web" in text):
            return _SEV_MED, "ملف إعدادات IIS/ASP.NET بتوقيعه"
        return None
    if kind == "htaccess":
        if secret_ev:
            return _SEV_MED, secret_ev
        if re.search(r"^(?:RewriteEngine|RewriteRule|Require\s|"
                     r"Deny from|Allow from|AuthType|php_value|"
                     r"php_flag|SetEnv|Options\s)", text, re.M):
            return _SEV_LOW, "قواعد .htaccess بتوجيهاتها القياسية"
        return None
    if kind == "metadata":
        try:
            data = json.loads(text)
        except Exception:
            data = None
        if isinstance(data, dict):
            if "packages" in data:
                return _SEV_INFO, "بيانات حزم Composer (composer.lock)"
            if "name" in data and ("require" in data or
                                   "autoload" in data):
                return _SEV_INFO, ("بيانات مشروع Composer "
                                   "(composer.json)")
            if "name" in data and ("scripts" in data or
                                   "dependencies" in data or
                                   "devDependencies" in data):
                return _SEV_INFO, "بيانات مشروع Node (package.json)"
        return None
    if kind == "actuator":
        if secret_ev:
            return _SEV_HIGH, secret_ev
        if '"propertySources"' in text:
            return _SEV_HIGH, ("نقطة Actuator /env — مصادر "
                               "خصائص البيئة ظاهرة")
        if '"configurationProperties"' in text or \
                '"contexts"' in text:
            return _SEV_MED, "نقطة Actuator /configprops ظاهرة"
        return None
    if kind == "elmah":
        if "ELMAH" in text or "Error Log for" in text:
            return _SEV_MED, "صفحة سجلّ أخطاء ELMAH بتوقيعها"
        return None
    if kind == "trace_axd":
        if "Application Trace" in text:
            return _SEV_MED, "صفحة تتبّع ASP.NET بتوقيعها"
        return None
    if kind == "adminer":
        if "Adminer" in text:
            return _SEV_MED, "صفحة دخول Adminer ظاهرة"
        return None
    if kind == "phpmyadmin":
        if "phpMyAdmin" in text:
            return _SEV_MED, "صفحة دخول phpMyAdmin ظاهرة"
        return None
    if kind == "pprof":
        if "/debug/pprof/" in text and "goroutine" in text.lower():
            return _SEV_MED, "فهرس pprof بقوائم ملفات التصحيح"
        return None
    if kind == "api_docs":
        if ('"swagger"' in text or '"openapi"' in text) and \
                '"paths"' in text:
            return _SEV_LOW, "مخطط OpenAPI/Swagger كامل بمساراته"
        return None
    if kind == "config_file":
        if secret_ev:
            return _SEV_HIGH, secret_ev
        try:
            data = json.loads(text)
        except Exception:
            data = None
        if isinstance(data, dict) and len(data) >= 2:
            keys = {str(k).lower() for k in data}
            if any(any(tok in key for tok in
                       _EXPOSED_CONFIG_KEY_TOKENS)
                   for key in keys):
                return _SEV_LOW, ("ملف إعدادات JSON بمفاتيح "
                                  "إعدادات ظاهرة")
        yaml_lines = re.findall(
            r"^[A-Za-z_][\w.\-]*\s*:\s*\S+", text, re.M)
        if len(yaml_lines) >= 3:
            return _SEV_LOW, "ملف إعدادات YAML ببنيته (مفاتيح: قيم)"
        return None
    if kind == "dockerfile":
        if secret_ev:
            return _SEV_MED, secret_ev
        if re.search(r"^FROM\s+\S+", text, re.M) or \
                "WORKDIR" in text or "ENTRYPOINT" in text:
            return _SEV_LOW, "تعليمات بناء Docker ظاهرة"
        return None
    if kind == "tar":
        if raw[257:262] == b"ustar":
            return _SEV_HIGH, "بصمة أرشيف tar (ustar) في البايتات"
        return None
    # ---- v12.34 kinds: login panels and directory
    # ---- listings — content signatures only, as ever.
    if kind == "admin_panel":
        ev = _exposed_panel_evidence(text)
        if ev:
            return _SEV_LOW, ev
        return None
    if kind == "dir_listing":
        ev = _exposed_listing_evidence(text)
        if ev:
            return _SEV_MED, ev
        return None
    return None


_EXPOSED_CONFIG_KEY_TOKENS = (
    "database", "db", "password", "secret", "token", "api",
    "config", "settings", "host", "port", "user", "auth",
    "mail", "redis", "mysql", "postgres", "env", "debug",
    "key", "credential", "connection", "dsn")


# ---- Admin panels & directory listings (bot v12.34):
# ---- a SECOND path set for the exposed-files scan,
# ---- under the SAME discipline (soft-404 baseline
# ---- first, «مؤكد» by content signature only, a bare
# ---- differing 200 stays «يُشتبه»). Panels: a served
# ---- page counts only when it carries a real login
# ---- form — a password field inside a <form> plus a
# ---- login marker — and is reported as posture (a
# ---- public login page is normal for many sites; the
# ---- fix line is restriction advice, NEVER a claim
# ---- of compromise, and no credential is ever tried).
# ---- Listings: a directory counts only when the body
# ---- carries a server autoindex signature; the
# ---- finding reports the entry COUNT plus at most 5
# ---- names (the page is served publicly by the
# ---- target itself; count-first as in v12.24).

_EXPOSED_PANEL_PATHS = [
    ("/admin", "admin_panel"), ("/administrator", "admin_panel"),
    ("/wp-admin", "admin_panel"), ("/wp-login.php", "admin_panel"),
    ("/login", "admin_panel"), ("/panel", "admin_panel"),
    ("/cpanel", "admin_panel"), ("/manager", "admin_panel"),
    ("/console", "admin_panel"), ("/dashboard", "admin_panel"),
    ("/backend", "admin_panel"), ("/user/login", "admin_panel"),
    ("/admin/login", "admin_panel"),
]

_EXPOSED_LISTING_PATHS = [
    ("/", "dir_listing"), ("/uploads/", "dir_listing"),
    ("/files/", "dir_listing"), ("/images/", "dir_listing"),
    ("/static/", "dir_listing"), ("/assets/", "dir_listing"),
    ("/backup/", "dir_listing"), ("/css/", "dir_listing"),
    ("/js/", "dir_listing"),
]

_EXPOSED_PWD_FIELD_RE = re.compile(
    r"<input\b[^>]*\btype\s*=\s*[\"']?password", re.I)
_EXPOSED_LISTING_LINK_RE = re.compile(
    r"<a\b[^>]*\bhref\s*=\s*[\"']([^\"']+)[\"']", re.I)
_EXPOSED_LOGIN_MARKERS = (
    "login", "log in", "log-in", "signin", "sign-in",
    "sign in", "wp-login", "username", "user name",
    "تسجيل الدخول", "دخول المشرف", "اسم المستخدم")


_EXPOSED_SIGNATURE_ONLY_KINDS = {"admin_panel", "dir_listing"}


def _exposed_listing_evidence(text):
    """Autoindex signature -> evidence string with the
    visible entry count and at most 5 names, or None.
    Signatures are the servers' own listing formats:
    Apache/nginx 'Index of /', Apache 'Parent Directory'
    tables, lighttpd 'Directory Listing', IIS
    '[To Parent Directory]'."""
    low = text.lower()
    signature = None
    if "index of /" in low:
        signature = "Index of"
    elif "[to parent directory]" in low:
        signature = "IIS listing"
    elif "parent directory" in low and (
            "last modified" in low or "name" in low
            and "<table" in low):
        signature = "Apache autoindex"
    elif "directory listing" in low and "<a href" in low:
        signature = "lighttpd listing"
    if signature is None:
        return None
    names = []
    for href in _EXPOSED_LISTING_LINK_RE.findall(text):
        href = href.strip()
        if not href or href.startswith(("?", "#", "http://",
                                         "https://", "mailto:")):
            continue
        name = urllib.parse.unquote(href).rstrip("/")
        name = name.rsplit("/", 1)[-1]
        if name in ("", ".", "..", "Parent Directory"):
            continue
        if name not in names:
            names.append(name)
    shown = "، ".join(names[:5]) if names else "—"
    return (f"توقيع فهرسة تلقائية ({signature}) — "
            f"{len(names)} عنصراً ظاهراً في الصفحة "
            f"(منها: {shown})")


def _exposed_panel_evidence(text):
    """Login-panel signature -> evidence or None: a
    password field inside a <form> AND a login marker
    in the served HTML."""
    low = text.lower()
    if "<form" not in low:
        return None
    if not _EXPOSED_PWD_FIELD_RE.search(text):
        return None
    if not any(marker in low
               for marker in _EXPOSED_LOGIN_MARKERS):
        return None
    return ("نموذج دخول حقيقي في الصفحة المخدومة: حقل "
            "كلمة مرور داخل نموذج + علامة دخول "
            "(login/username)")


# ---------------------------------------------------------------- v12.36
# Smart backups + real .DS_Store names (bot v12.36):
# two /exposed expansions. (1) Name-derived backups:
# the fixed tables guess generic names; real leaks
# are usually named after the host itself
# (example.zip, www.zip, backup-example.zip...). A
# bounded candidate set (<=16, deduped against the
# fixed tables) is derived from the host's own
# labels and probed under the same discipline —
# «مؤكد» only by content signature in the first
# bytes (archive magics, SQL headers, or for the new
# «bak» kind: a planted secret / archive magic /
# PHP code / env-file structure). Nothing is ever
# downloaded beyond the shared 64KB read cap and
# nothing is ever extracted. (2) .DS_Store parsing:
# up to v12.35 a Bud1 signature proved the file
# exists but not what it reveals. Below is a minimal
# read-only parser for the documented buddy-
# allocator layout (header -> root block -> block
# address table -> TOC -> DSDB superblock -> B-tree
# nodes -> records), implemented from the format as
# published by the ds_store reference implementation
# (Wim Lewis's allocator format): it extracts the
# record FILENAMES (<=30) — the names are the
# finding, since the server itself serves the file
# publicly. Every read is bounds-checked; any
# structural surprise returns None (present but
# unreadable), never an exception.

_DERIVED_BACKUP_KINDS = ("zip", "gzip", "tar", "sql",
                         "bak")
_DSSTORE_MAX_NAMES = 30


def _derived_backup_paths(host):
    """Backup candidates derived from the host's own
    labels -> [(path, kind)], <=16, deduped against
    the fixed tables. label = first label of the
    domain (host minus a leading www.); domain =
    host minus www."""
    h = (host or "").strip().lower()
    domain = h[4:] if h.startswith("www.") else h
    label = domain.split(".")[0] if domain else ""
    if not label or not domain:
        return []
    raw = [(f"/{label}.zip", "zip"),
           (f"/{label}.tar.gz", "gzip"),
           (f"/{label}.tar", "tar"),
           (f"/{label}.sql", "sql"),
           (f"/{label}.sql.gz", "gzip"),
           (f"/{label}.bak", "bak"),
           (f"/{domain}.zip", "zip"),
           (f"/{domain}.tar.gz", "gzip"),
           ("/www.zip", "zip"),
           ("/site.zip", "zip"),
           ("/backup.zip", "zip"),
           ("/db.sql", "sql"),
           ("/dump.sql", "sql"),
           (f"/backup-{label}.zip", "zip"),
           (f"/{label}-backup.zip", "zip")]
    fixed = {p for p, _ in _EXPOSED_PATHS}
    out, seen = [], set()
    for path, kind in raw:
        if path in fixed or path in seen:
            continue
        seen.add(path)
        out.append((path, kind))
    return out[:16]


def _ds_u32(buf, pos):
    if pos < 0 or pos + 4 > len(buf):
        raise ValueError("u32 out of range")
    return struct.unpack_from(">I", buf, pos)[0]


def dsstore_names(raw):
    """Minimal honest .DS_Store filename parser ->
    [names] (possibly empty) on structural success,
    None when the bytes are not a parseable DS_Store.
    Bounds-checked everywhere; cycle-safe; at most
    _DSSTORE_MAX_NAMES names."""
    try:
        if len(raw) < 36 or raw[0:4] != b"\x00\x00\x00\x01" \
                or raw[4:8] != b"Bud1":
            return None
        root_off = _ds_u32(raw, 8)
        root_size = _ds_u32(raw, 12)
        if _ds_u32(raw, 16) != root_off:
            return None
        # allocator offsets are relative to byte 4
        root = raw[root_off + 4: root_off + 4 + root_size]
        if len(root) < 8:
            return None
        count = _ds_u32(root, 0)
        if count > 8192:
            return None
        pos = 8
        table_bytes = ((count + 255) & ~255) * 4
        if pos + table_bytes > len(root):
            return None
        addrs = [_ds_u32(root, pos + 4 * i)
                 for i in range(count)]
        pos += table_bytes
        toc_count = _ds_u32(root, pos)
        pos += 4
        if toc_count > 256:
            return None
        toc = {}
        for _ in range(toc_count):
            if pos + 1 > len(root):
                return None
            nlen = root[pos]
            pos += 1
            if pos + nlen + 4 > len(root):
                return None
            name = bytes(root[pos:pos + nlen])
            pos += nlen
            toc[name] = _ds_u32(root, pos)
            pos += 4
        dsdb_id = toc.get(b"DSDB")
        if dsdb_id is None:
            return None

        def block_bytes(block_id):
            if block_id >= len(addrs):
                return None
            addr = addrs[block_id]
            off = addr & ~0x1F
            size = 1 << (addr & 0x1F)
            if size > len(raw):
                return None
            chunk = raw[off + 4: off + 4 + size]
            return chunk if len(chunk) == size else None

        sup = block_bytes(dsdb_id)
        if sup is None or len(sup) < 20:
            return None
        root_node = _ds_u32(sup, 0)
        names, seen_blocks, stack = [], set(), [root_node]
        guard = 0
        while stack and len(names) < _DSSTORE_MAX_NAMES:
            guard += 1
            if guard > 512:
                return None
            block_id = stack.pop()
            if block_id in seen_blocks:
                continue
            seen_blocks.add(block_id)
            blk = block_bytes(block_id)
            if blk is None or len(blk) < 8:
                return None
            nxt = _ds_u32(blk, 0)
            cnt = _ds_u32(blk, 4)
            if cnt > 4096:
                return None
            p = 8
            children = []
            for _ in range(cnt):
                if nxt:
                    children.append(_ds_u32(blk, p))
                    p += 4
                nlen = _ds_u32(blk, p)
                p += 4
                if nlen > 1024 or p + 2 * nlen + 8 > len(blk):
                    return None
                name = blk[p:p + 2 * nlen].decode(
                    "utf-16-be", "replace")
                p += 2 * nlen
                typ = blk[p + 4:p + 8]
                p += 8
                names.append(name)
                if typ == b"bool":
                    p += 1
                elif typ in (b"long", b"shor", b"type"):
                    p += 4
                elif typ == b"blob":
                    p += 4 + _ds_u32(blk, p)
                elif typ == b"ustr":
                    p += 4 + 2 * _ds_u32(blk, p)
                elif typ in (b"comp", b"dutc"):
                    p += 8
                else:
                    return None
                if p > len(blk):
                    return None
                if len(names) >= _DSSTORE_MAX_NAMES:
                    break
            if nxt:
                children.append(nxt)
            stack.extend(reversed(children))
        return names[:_DSSTORE_MAX_NAMES]
    except Exception:
        return None


def _exposed_fetch(url):
    """One polite GET for the exposed-files probe (browser UA,
    10s, <=5 redirects, 64 KB read cap). HTTP error responses are
    returned, not raised; only transport failures raise."""
    req = urllib.request.Request(url, headers={
        "User-Agent": _BROWSER_UA, "Accept": "*/*"})
    opener = urllib.request.build_opener(_RedirectLimiter())
    try:
        resp = opener.open(req, timeout=_EXPOSED_TIMEOUT)
    except urllib.error.HTTPError as exc:
        resp = exc
    with resp:
        raw = resp.read(_EXPOSED_MAX_BYTES + 1)
        return {"final_url": resp.geturl(),
                "status": getattr(resp, "status", None) or
                getattr(resp, "code", None),
                "body": raw[:_EXPOSED_MAX_BYTES]}


def exposed_evaluate(path, kind, resp, baseline):
    """One probe response -> finding dict or None (not exposed).
    baseline: {"status", "body", "netlocs"} measured from one
    random nonexistent path on the same host."""
    if resp is None or resp.get("status") != 200:
        return None
    final_netloc = urllib.parse.urlparse(
        resp.get("final_url") or "").netloc
    if final_netloc not in baseline["netlocs"]:
        return None                      # redirect left the host
    body = resp["body"]
    same = baseline["status"] == 200 and body == baseline["body"]
    text = body.decode("utf-8", "replace")
    sig = _exposed_signature(kind, body, text)
    if sig and not same:
        sev, evidence = sig
        return {"path": path, "verdict": "confirmed",
                "label": _EXPOSED_LABELS[kind], "severity": sev,
                "evidence": evidence,
                "fix": _EXPOSED_FIXES.get(kind,
                                          _EXPOSED_FIX_DEFAULT)}
    if same:
        return None
    if kind in _EXPOSED_SIGNATURE_ONLY_KINDS:
        # v12.34 kinds: a differing 200 is the NORMAL
        # state of the web for a login path or a
        # directory — without the content signature
        # there is no finding at all, not even
        # «يُشتبه». The suspected tier stays meaningful
        # only for files that should never serve 200.
        return None
    return {"path": path, "verdict": "suspected",
            "label": _EXPOSED_LABELS[kind], "severity": _SEV_LOW,
            "evidence": "ردّ 200 مختلف عن خطّ الأساس بلا توقيع "
                        "محتوى",
            "fix": _EXPOSED_FIX_DEFAULT}


def exposed_collect(text, fetch=None):
    """Structured exposed-files scan — the data behind
    exposed_card_lookup: {ok, host, base, baseline_status,
    findings, failed} on success; {ok: False, text} carrying the
    card's exact early-exit message otherwise."""
    fetch = fetch or _exposed_fetch
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(raw[:600])
        if not parsed.hostname:
            return {"ok": False,
                    "text": ("❌ أرسل رابطاً صحيحاً أو اسم نطاق "
                             "(مثال: example.com).")}
        host_part = parsed.hostname
        netloc = parsed.netloc
        schemes = [parsed.scheme]
    else:
        try:
            host_part = validate_host(raw)
        except ValueError as exc:
            return {"ok": False, "text": f"❌ {exc}"}
        netloc = host_part
        schemes = ["https", "http"]
    token = uuid.uuid4().hex[:12]
    baseline = None
    used_base = None
    for scheme in schemes:
        candidate = f"{scheme}://{netloc}"
        try:
            probe = fetch(candidate + f"/haris-baseline-{token}")
        except Exception:
            continue
        baseline = probe
        used_base = candidate
        break
    if baseline is None:
        return {"ok": False,
                "text": ("❌ تعذّبت زيارة الموقع الآن — لا فحص "
                         "ولا تخمين؛ أعد المحاولة لاحقاً.")}
    final_netloc = urllib.parse.urlparse(
        baseline.get("final_url") or "").netloc
    netlocs = {n for n in (netloc, final_netloc) if n}
    base_info = {"status": baseline.get("status"),
                 "body": baseline.get("body") or b"",
                 "netlocs": netlocs}
    findings, failed = [], 0
    derived = _derived_backup_paths(host_part)
    all_paths = (_EXPOSED_PATHS + _EXPOSED_PANEL_PATHS
                 + _EXPOSED_LISTING_PATHS + derived)
    for path, kind in all_paths:
        try:
            resp = fetch(used_base + path)
        except Exception:
            failed += 1
            continue
        found = exposed_evaluate(path, kind, resp, base_info)
        if found:
            findings.append(found)
    return {"ok": True, "host": host_part, "base": used_base,
            "baseline_status": base_info["status"],
            "findings": findings, "failed": failed,
            "paths_checked": len(all_paths),
            "derived_checked": len(derived)}


def exposed_card_lookup(text, fetch=None):
    """Exposed sensitive-files card: 48 known exposure paths on
    one host, soft-404-baseline compared, signature-confirmed,
    secrets masked, nothing stored."""
    res = exposed_collect(text, fetch=fetch)
    if not res["ok"]:
        return res["text"]
    host_part = res["host"]
    used_base = res["base"]
    base_status = res["baseline_status"]
    findings = res["findings"]
    failed = res["failed"]
    paths_checked = res.get("paths_checked",
                             len(_EXPOSED_PATHS))
    confirmed = [f for f in findings if f["verdict"] == "confirmed"]
    suspected = [f for f in findings if f["verdict"] == "suspected"]
    confirmed.sort(key=lambda f: _SEV_RANK[f["severity"]])
    lines = [f"🧾 كشف الملفات الحساسة المكشوفة — {host_part}"]
    lines.append(f"  القاعدة: {used_base}")
    lines.append(f"  المسارات المفحوصة: {paths_checked}")
    if base_status == 200:
        lines.append("  خطّ الأساس: الموقع يردّ 200 على المسارات "
                     "الوهمية أيضاً (soft-404) — طُبّقت مقارنة "
                     "المحتوى حرفياً.")
    else:
        lines.append(f"  خطّ الأساس: الموقع يردّ "
                     f"{base_status} على مسار وهمي "
                     "(لا soft-404).")
    if failed:
        lines.append(f"  تعذّر فحص {failed} مساراً (أخطاء نقل) — "
                     "النتيجة جزئية بما أمكن فحصه.")
    if not findings:
        lines.append("\n✅ لا ملفات حساسة مكشوفة في المسارات "
                     "المفحوصة.")
    else:
        lines.append(f"  النتائج: مؤكّد {len(confirmed)} · "
                     f"يُشتبه {len(suspected)}")
        for item in confirmed + suspected:
            lines.append("")
            if item["verdict"] == "confirmed":
                lines.append(f"{item['severity']} — {item['label']}")
            else:
                lines.append("🟡 منخفض — يُشتبه: "
                             f"{item['label']} — 200 بلا توقيع "
                             "محتوى (ثقة منخفضة)")
            lines.append(f"  المسار: {item['path']}")
            lines.append(f"  الدليل: {item['evidence']}")
            lines.append(f"  الإصلاح: {item['fix']}")
    lines.append("\nملاحظة: الفحص شمل مسارات انكشاف معروفة فقط "
                 f"({paths_checked} مساراً) على هذا المضيف "
                 "لحظة الطلب، بحدّ قراءة 64KB لكل ردّ ومقارنةً "
                 "بخطّ أساس من مسار وهمي عشوائي؛ وغياب النتيجة "
                 "لا ينفي وجود ملفات حساسة بأسماء أو مسارات "
                 "أخرى. أي قيمة سرّية تظهر مقنّعة فقط (أول 4 + "
                 "آخر 4) ولا تُستخدَم ولا تُخزَّن ولا تُسجَّل.")
    return "\n".join(lines)


# ---- Archive leak scan (bot v12.13): the Wayback Machine's
# ---- CDX index is queried for the domain's archived JS, JSON
# ---- and .env-like files; the latest known capture of each
# ---- selected file is fetched in raw (id_) form and scanned
# ---- with the v12.8 secret families. CDX collapse keeps the
# ---- EARLIEST capture per URL, so each selected file's latest
# ---- capture is resolved through the availability API (with
# ---- the CDX timestamps — uncollapsed for the targeted .env
# ---- query — as the floor). Detection only: a found value is
# ---- never used, tested, stored, or logged; it is masked at
# ---- capture time. If the archive cannot be reached, the
# ---- card says so — no result is ever invented.

_ARCHIVE_CDX_URL = "https://web.archive.org/cdx/search/cdx"
_ARCHIVE_AVAIL_URL = "https://archive.org/wayback/available"
_ARCHIVE_MAX_FILES = 25        # archived files scanned per card
_ARCHIVE_CDX_LIMIT = 3000      # collapsed index rows per query
_ARCHIVE_CDX_TIMEOUT = 60
_ARCHIVE_AVAIL_TIMEOUT = 10
_ARCHIVE_FETCH_TIMEOUT = 15

_ARCHIVE_ENV_RE = re.compile(r"/\.env(?:\.[\w-]+)?$", re.I)


def archive_parse_cdx(data):
    """Parsed CDX JSON (list of lists, header row first) ->
    normalized row dicts; malformed rows are skipped."""
    rows = []
    if not isinstance(data, list):
        return rows
    for item in data:
        if not isinstance(item, list) or len(item) < 4:
            continue
        ts, original = str(item[0]), str(item[1])
        if not ts.isdigit() or not original:
            continue
        rows.append({"ts": ts, "original": original,
                     "mimetype": str(item[2]),
                     "status": str(item[3])})
    return rows


def _archive_classify(original):
    """Archived file URL -> 'env' | 'js' | 'json' | None, by the
    path's extension (query string ignored)."""
    try:
        path = urllib.parse.urlparse(original).path or ""
    except Exception:
        return None
    low = path.lower()
    if _ARCHIVE_ENV_RE.search(low):
        return "env"
    if low.endswith(".js"):
        return "js"
    if low.endswith(".json"):
        return "json"
    return None


def archive_select(rows, cap=_ARCHIVE_MAX_FILES):
    """Group CDX rows by original URL (status-200 only, JS/JSON/
    .env-like only), keep the latest known timestamp per URL
    ("ts", fetch/ordering semantics) AND the earliest known
    one ("first_ts", read by the v12.20 time machine), order
    .env-like first then most recent, cap the result."""
    by_url = {}
    for row in rows:
        if row.get("status") != "200":
            continue
        kind = _archive_classify(row.get("original") or "")
        if kind is None:
            continue
        cur = by_url.get(row["original"])
        if cur is None:
            by_url[row["original"]] = {
                "original": row["original"], "ts": row["ts"],
                "first_ts": row["ts"], "kind": kind}
        else:
            # "ts" stays the LATEST known capture (fetch and
            # ordering semantics unchanged); "first_ts" tracks
            # the EARLIEST capture of the same URL across all
            # CDX rows — the v12.20 leak time machine reads it.
            if row["ts"] > cur["ts"]:
                cur["ts"] = row["ts"]
            if row["ts"] < cur["first_ts"]:
                cur["first_ts"] = row["ts"]
    items = sorted(
        by_url.values(),
        key=lambda it: (0 if it["kind"] == "env" else 1,
                        -int(it["ts"]) if it["ts"].isdigit()
                        else 0))
    return items[:cap]


def _archive_cdx_query(params):
    url = _ARCHIVE_CDX_URL + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={
        "User-Agent": _BROWSER_UA, "Accept": "application/json"})
    with urllib.request.urlopen(
            req, timeout=_ARCHIVE_CDX_TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def _archive_cdx_fetch(domain):
    """Two bounded CDX queries: the host's whole URL space
    (collapsed per URL — cheap enumeration) plus a targeted
    .env prefix query whose uncollapsed rows carry true
    capture histories. Raises only if BOTH queries fail, i.e.
    the archive is genuinely unreachable."""
    queries = [
        {"url": f"{domain}/*", "output": "json",
         "fl": "timestamp,original,mimetype,statuscode",
         "filter": "statuscode:200", "collapse": "urlkey",
         "limit": str(_ARCHIVE_CDX_LIMIT)},
        {"url": f"{domain}/.env", "matchType": "prefix",
         "output": "json",
         "fl": "timestamp,original,mimetype,statuscode",
         "filter": "statuscode:200", "limit": "200"},
    ]
    rows, answered = [], False
    for params in queries:
        try:
            rows.extend(archive_parse_cdx(
                _archive_cdx_query(params)))
            answered = True
        except Exception:
            continue
    if not answered:
        raise OSError("wayback CDX unreachable")
    return rows


def _archive_avail_fetch(original):
    """Latest known capture timestamp for one URL via the
    availability API -> 'YYYYMMDDHHMMSS' or None."""
    url = _ARCHIVE_AVAIL_URL + "?" + urllib.parse.urlencode(
        {"url": original})
    req = urllib.request.Request(url, headers={
        "User-Agent": _BROWSER_UA, "Accept": "application/json"})
    with urllib.request.urlopen(
            req, timeout=_ARCHIVE_AVAIL_TIMEOUT) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    closest = ((data.get("archived_snapshots") or {})
               .get("closest") or {})
    if closest.get("available") and closest.get("timestamp"):
        return str(closest["timestamp"])
    return None


def _archive_capture_fetch(ts, original):
    """One archived capture in raw (id_) form, ~750 KB cap —
    the file exactly as archived, no Wayback rewriting."""
    url = f"https://web.archive.org/web/{ts}id_/{original}"
    req = urllib.request.Request(url, headers={
        "User-Agent": _BROWSER_UA, "Accept": "*/*"})
    opener = urllib.request.build_opener(_RedirectLimiter())
    try:
        resp = opener.open(req, timeout=_ARCHIVE_FETCH_TIMEOUT)
    except urllib.error.HTTPError as exc:
        resp = exc
    with resp:
        raw = resp.read(_SECRETS_MAX_BYTES + 1)
        return raw[:_SECRETS_MAX_BYTES].decode("utf-8", "replace")


def _archive_fmt_date(ts):
    if ts and len(ts) >= 8 and ts[:8].isdigit():
        return f"{ts[0:4]}-{ts[4:6]}-{ts[6:8]}"
    return ts or "?"


def _archive_age_text(ts, now):
    """Age of a CDX timestamp vs now -> «منذ ~N شهراً» style
    text, or None when the timestamp is unusable (the caller
    then renders NO date — a date is never invented)."""
    if not ts or len(ts) < 8 or not ts[:8].isdigit():
        return None
    year, month, day = int(ts[0:4]), int(ts[4:6]), int(ts[6:8])
    months = (now.year - year) * 12 + (now.month - month)
    if now.day < day:
        months -= 1
    if months < 0:
        return None
    if months == 0:
        return "منذ أقل من شهر"
    if months == 1:
        return "منذ شهر تقريباً"
    if months == 2:
        return "منذ شهرين تقريباً"
    return f"منذ ~{months} شهراً"


def archive_collect(text, cdx_fetch=None, avail_fetch=None,
                    cap_fetch=None, now=None):
    """Structured archive scan — the data behind
    archive_card_lookup: {ok, domain, selected, scanned, failed,
    findings, first_unknown} on success; {ok: False, text}
    carrying the card's exact early-exit message otherwise.
    v12.20: every finding also carries first_seen/age — the
    EARLIEST capture of the same file URL, tracked by
    archive_select as the minimum timestamp across all CDX
    rows for that URL (the collapsed enumeration's per-URL
    row plus the uncollapsed .env history rows), so the
    earliest date comes from the same real index data with
    no extra calls; a URL whose rows carry no usable
    timestamp yields first_seen=None and is counted in
    first_unknown — a date is never invented."""
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or ""
    try:
        domain = validate_host(raw)
    except ValueError as exc:
        return {"ok": False, "text": f"❌ {exc}"}
    cdx_fetch = cdx_fetch or _archive_cdx_fetch
    avail_fetch = avail_fetch or _archive_avail_fetch
    cap_fetch = cap_fetch or _archive_capture_fetch
    try:
        rows = cdx_fetch(domain)
    except Exception:
        return {"ok": False,
                "text": ("❌ تعذّر الوصول إلى الأرشيف "
                         "(web.archive.org) الآن — لا فحص ولا "
                         "تخمين؛ أعد المحاولة لاحقاً.")}
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    selected = archive_select(rows)
    findings, scanned, failed = [], 0, 0
    first_unknown = 0
    for item in selected:
        first_ts = item.get("first_ts") or item["ts"]
        age = _archive_age_text(first_ts, now)
        first_seen = (_archive_fmt_date(first_ts)
                      if age is not None else None)
        ts = item["ts"]
        try:
            latest = avail_fetch(item["original"])
            if latest and latest > ts:
                ts = latest
        except Exception:
            pass
        try:
            body = cap_fetch(ts, item["original"])
        except Exception:
            failed += 1
            continue
        scanned += 1
        source = _secrets_short_source(item["original"])
        for found in secrets_scan_text(body, source):
            if first_seen is None:
                first_unknown += 1
            findings.append({
                "type": found["type"],
                "severity": found["severity"],
                "masked": found["masked"], "fix": found["fix"],
                "line": found["line"],
                "original": item["original"], "ts": ts,
                "first_seen": first_seen, "age": age})
    findings.sort(key=lambda f: _SEV_RANK[f["severity"]])
    return {"ok": True, "domain": domain, "selected": selected,
            "scanned": scanned, "failed": failed,
            "findings": findings, "first_unknown": first_unknown}


def archive_card_lookup(text, cdx_fetch=None, avail_fetch=None,
                        cap_fetch=None, now=None):
    """Archive leak card: secrets found in the domain's archived
    JS/JSON/.env files (Wayback Machine), masked, nothing
    stored; archive-down is an explicit honest error."""
    res = archive_collect(text, cdx_fetch=cdx_fetch,
                          avail_fetch=avail_fetch,
                          cap_fetch=cap_fetch, now=now)
    if not res["ok"]:
        return res["text"]
    domain = res["domain"]
    selected = res["selected"]
    scanned = res["scanned"]
    failed = res["failed"]
    findings = res["findings"]
    lines = [f"🕰️ كشف تسرّب الأرشيف — {domain}"]
    lines.append("  المصدر: أرشيف الإنترنت (web.archive.org) "
                 "عبر فهرس CDX")
    lines.append(f"  الملفات المؤرشفة المطابقة (JS/JSON/.env): "
                 f"{len(selected)} — فُحص {scanned}")
    if failed:
        lines.append(f"  تعذّر جلب {failed} نسخة مؤرشفة — "
                     "النتيجة جزئية بما أمكن فحصه.")
    if not findings:
        lines.append("\n✅ لا تسرّب ظاهر في النسخ المؤرشفة "
                     "المفحوصة.")
        if not selected:
            lines.append("  (لم يُعثر في الفهرس على ملفات "
                         "JS/JSON/.env مؤرشفة لهذا النطاق ضمن "
                         "حدود البحث.)")
    else:
        counts = {_SEV_HIGH: 0, _SEV_MED: 0, _SEV_LOW: 0}
        for item in findings:
            counts[item["severity"]] += 1
        lines.append(f"  النتائج: {len(findings)} — "
                     f"🔴 عالٍ: {counts[_SEV_HIGH]} · "
                     f"🟠 متوسط: {counts[_SEV_MED]} · "
                     f"🟡 منخفض: {counts[_SEV_LOW]}")
        for item in findings[:_SECRETS_MAX_SHOWN]:
            lines.append("")
            lines.append(f"{item['severity']} — {item['type']}")
            original = item["original"]
            if len(original) > 140:
                original = original[:137] + "…"
            lines.append(f"  الملف: {original}")
            lines.append(f"  النسخة المؤرشفة: "
                         f"{_archive_fmt_date(item['ts'])} "
                         "(أحدث نسخة معروفة)")
            if item.get("first_seen"):
                lines.append(
                    f"  ⏳ أول ظهور علني معروف لهذا الملف: "
                    f"{item['first_seen']} ({item['age']}) — "
                    "الملف مكشوف منذ ذلك التاريخ على الأقل")
            lines.append(f"  السطر {item['line']} — القيمة "
                         f"(مقنّعة): {item['masked']}")
            lines.append(f"  الإصلاح: {item['fix']}")
        extra = len(findings) - _SECRETS_MAX_SHOWN
        if extra > 0:
            lines.append(f"\n… و{extra} نتيجة إضافية لم تُعرض "
                         "اختصاراً.")
        if res.get("first_unknown"):
            lines.append(
                f"⏳ تعذّر تحديد أول ظهور لـ"
                f"{res['first_unknown']} نتيجة من فهرس "
                "الأرشيف — تُعرض بلا تاريخ ولا يُخترع لها "
                "واحد.")
    lines.append("\nملاحظة: تغطية أرشيف الإنترنت جزئية بطبيعتها "
                 "(ملفات JS/JSON/.env المؤرشفة فقط، حتى "
                 f"{_ARCHIVE_MAX_FILES} ملفاً، بأحدث نسخة معروفة "
                 "لكل ملف) — وغياب النتيجة لا يضمن خلوّ الأرشيف "
                 "أو الموقع من التسرّب. أي سرّ يظهر هنا يجب "
                 "تدويره فوراً: حذف الملف من الموقع الحيّ لا "
                 "يمحو النسخ المؤرشفة، والمفتاح المنشور مرة "
                 "يبقى مخترَقاً ما لم يُدوَّر. وكلما طال زمن "
                 "الانكشاف — «أول ظهور علني معروف» أعلاه، وهو "
                 "أقدم نسخة في الفهرس للملف نفسه — وجب التدوير "
                 "الفوري واعتبار السرّ مخترقاً منذ ذلك "
                 "التاريخ. القيم مقنّعة "
                 "(أول 4 + آخر 4) ولا تُخزَّن ولا تُجرَّب ولا "
                 "تُستخدَم.")
    return "\n".join(lines)


# ---- Deep headers / CORS / CSP card (bot v12.10): analysis of
# ---- the REAL response of one polite GET, plus up to three benign
# ---- CORS probe GETs carrying Origin headers (no preflight, no
# ---- body data, no credentials). Every check is measured from
# ---- the actual response; a failed probe is reported as
# ---- «تعذّر الفحص», never guessed. Cookie VALUES are never read
# ---- or shown — names and flags only. Grade A+..F by a
# ---- documented cap table (caps combine, lowest wins, unknown
# ---- never punished or rewarded) in the TLS card's style.

_HEADERS_GRADE_ORDER = ["F", "D", "C", "B", "A", "A+"]


def _headers_cap(grade, cap):
    if cap is None:
        return grade
    return _HEADERS_GRADE_ORDER[
        min(_HEADERS_GRADE_ORDER.index(grade),
            _HEADERS_GRADE_ORDER.index(cap))]


def _parse_csp(value):
    """CSP header value -> {directive: [source, ...]} (lowercased
    directive names; sources kept verbatim)."""
    directives = {}
    for part in (value or "").split(";"):
        tokens = part.split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = tokens[1:]
    return directives


def _csp_effective(directives, name):
    """Effective source list for a directive: its own list, else
    default-src's, else None (no restriction declared)."""
    if name in directives:
        return directives[name]
    return directives.get("default-src")


def _hcheck(sev, text, fix, cap=None):
    return {"severity": sev, "text": text, "fix": fix, "cap": cap}


def headers_analyze(base, cors_probes):
    """Pure analysis. base = {final_url, scheme, status, headers}
    with headers {lower-name: [values]}; cors_probes = list of
    {kind, origin, acao, acac, error}. Returns {grade, csp: [...],
    cors: [...], other: [...], cookies: [...], findings: [...]} —
    every entry a check dict {severity, text, fix, cap}."""
    headers = base["headers"]
    scheme = base["scheme"]
    findings = []
    sections = {"csp": [], "cors": [], "other": [], "cookies": []}

    def add(section, check):
        sections[section].append(check)
        findings.append(check)

    # ---------- CSP ----------
    csp_values = headers.get("content-security-policy") or []
    if not csp_values:
        add("csp", _hcheck(
            _SEV_MED, "ترويسة Content-Security-Policy غائبة",
            "أضف سياسة CSP تقيّد مصادر السكربتات والأنماط "
            "والإطارات — هي خطّ الدفاع الأقوى ضد XSS.",
            cap="B"))
        directives = {}
    else:
        directives = _parse_csp(csp_values[0])
        script = _csp_effective(directives, "script-src")
        if script is None:
            add("csp", _hcheck(
                _SEV_MED,
                "لا script-src ولا default-src — السكربتات بلا "
                "قيود CSP",
                "عرّف default-src وscript-src بقائمة مصادر "
                "صريحة.", cap="B"))
        else:
            lowered = [s.lower() for s in script]
            has_mitigation = any(
                s.startswith("'nonce-") or s.startswith("'sha")
                for s in lowered)
            if "*" in script:
                add("csp", _hcheck(
                    _SEV_HIGH,
                    "script-src تسمح بأي مصدر (*) — الحماية "
                    "شكلية",
                    "استبدل * بقائمة نطاقات السكربتات الموثوقة "
                    "فقط.", cap="D"))
            if "'unsafe-inline'" in lowered:
                if has_mitigation:
                    add("csp", _hcheck(
                        _SEV_LOW,
                        "script-src فيها unsafe-inline مع "
                        "nonce/hash — المتصفحات الحديثة تتجاهل "
                        "unsafe-inline حينها غالباً",
                        "احذف unsafe-inline واعتمد على الـnonce/"
                        "الـhash فقط."))
                else:
                    add("csp", _hcheck(
                        _SEV_HIGH,
                        "script-src تسمح بالسكربتات المضمّنة "
                        "(unsafe-inline) بلا nonce/hash",
                        "أزل unsafe-inline واستخدم nonce أو "
                        "تجزئات sha256 للسكربتات المضمّنة "
                        "المشروعة.", cap="C"))
            if "'unsafe-eval'" in lowered:
                add("csp", _hcheck(
                    _SEV_MED,
                    "script-src تسمح بـeval (unsafe-eval)",
                    "أزل unsafe-eval وأعد كتابة مواضع eval/"
                    "new Function في الكود.", cap="B"))
            if "data:" in lowered:
                add("csp", _hcheck(
                    _SEV_MED,
                    "script-src تسمح بمصادر data:",
                    "أزل data: من مصادر السكربتات — تتيح حقن "
                    "كود عبر روابط بيانات.", cap="B"))
        if "default-src" not in directives:
            add("csp", _hcheck(
                _SEV_LOW,
                "default-src غير معرّفة — لا شبكة أمان لبقية "
                "التوجيهات",
                "عرّف default-src 'self' أساساً وافتح ما تحتاجه "
                "فقط لكل توجيه."))
        obj = _csp_effective(directives, "object-src")
        if obj is None or "'none'" not in [s.lower() for s in obj]:
            add("csp", _hcheck(
                _SEV_LOW,
                "object-src ليست 'none' — محتوى الإضافات "
                "(plugins) غير مقيّد",
                "ضع object-src 'none' ما لم تحتج إضافات "
                "متصفح قديمة فعلاً."))
        if "frame-ancestors" not in directives:
            add("csp", _hcheck(
                _SEV_LOW,
                "frame-ancestors غير معرّفة في CSP",
                "أضف frame-ancestors 'self' أو 'none' لمنع "
                "تضمين صفحاتك في إطارات غريبة (clickjacking)."))
        if "base-uri" not in directives:
            add("csp", _hcheck(
                _SEV_LOW,
                "base-uri غير معرّفة في CSP",
                "أضف base-uri 'self' لمنع حقن وسم <base> "
                "يحوّل الروابط النسبية."))
        if not sections["csp"]:
            add("csp", _hcheck(
                "✅", "CSP قوية: مصادر السكربتات مقيّدة بلا "
                "unsafe-inline/eval ولا نجوم، والتوجيهات "
                "الأساسية معرّفة", ""))

    # ---------- CORS ----------
    for probe in cors_probes:
        kind = probe["kind"]
        if probe.get("error"):
            add("cors", _hcheck(
                "⚠️", f"مجسّ CORS ({kind}): تعذّر الفحص "
                f"({probe['error']})", ""))
            continue
        acao = probe.get("acao")
        acac = (probe.get("acac") or "").lower() == "true"
        origin = probe["origin"]
        if acao and acao.strip() == origin and acac:
            add("cors", _hcheck(
                _SEV_HIGH,
                f"CORS يعكس أي Origin مع السماح بالاعتماد "
                f"({kind}: {origin}) — أي موقع يستطيع قراءة "
                "ردود المستخدم المسجّل",
                "لا تعكس Origin عشوائياً مع "
                "Access-Control-Allow-Credentials: true — "
                "اعتمد قائمة نطاقات موثوقة صريحة.", cap="D"))
        elif acao and acao.strip() == origin:
            add("cors", _hcheck(
                _SEV_MED,
                f"CORS يعكس Origin الطالب ({kind}: {origin}) "
                "بلا اعتماد — أي موقع يستطيع قراءة الردود "
                "العامة",
                "إن لم تكن واجهة عامة مقصودة، قيّد "
                "Access-Control-Allow-Origin بقائمة موثوقة.",
                cap="B"))
        elif acao and acao.strip() == "*" and acac:
            add("cors", _hcheck(
                _SEV_MED,
                f"CORS بنجمة (*) مع Allow-Credentials ({kind}) "
                "— إعداد متناقض وخطير",
                "النجمة مع الاعتماد تُرفض في المتصفحات لكنها "
                "تكشف قصداً خاطئاً: حدّد نطاقات صريحة.",
                cap="B"))
        elif acao and acao.strip() == "*":
            add("cors", _hcheck(
                _SEV_LOW,
                f"CORS مفتوح بنجمة (*) ({kind}) — الردود "
                "مقروءة من أي موقع بلا اعتماد",
                "مقبول لواجهات عامة مقصودة فقط؛ راجعه إن "
                "كانت الردود تحمل بيانات حساسة."))
        elif acao:
            add("cors", _hcheck(
                "✅", f"CORS مقيّد ({kind}): يردّ "
                f"Allow-Origin محدّداً ({acao[:60]}) لا يعكس "
                "Origin الطالب", ""))
        else:
            add("cors", _hcheck(
                "✅", f"لا ترويسة CORS لـ({kind}) — المتصفح "
                "يمنع القراءة عبر النطاقات افتراضياً", ""))

    # ---------- بقية الترويسات ----------
    hsts = (headers.get("strict-transport-security") or [None])[0]
    if scheme == "https":
        if not hsts:
            add("other", _hcheck(
                _SEV_MED, "HSTS غائبة على موقع HTTPS",
                "أضف Strict-Transport-Security بقيمة max-age "
                "لا تقل عن سنة.", cap="A"))
        else:
            m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
            max_age = int(m.group(1)) if m else 0
            if max_age < 2592000:
                add("other", _hcheck(
                    _SEV_MED,
                    f"HSTS قصيرة العمر (max-age={max_age})",
                    "ارفع max-age إلى 31536000 على الأقل.",
                    cap="B"))
            else:
                extras = []
                if "includesubdomains" in hsts.lower():
                    extras.append("includeSubDomains")
                if "preload" in hsts.lower():
                    extras.append("preload")
                add("other", _hcheck(
                    "✅", "HSTS مفعّلة (max-age="
                    f"{max_age}" +
                    (("، " + "، ".join(extras)) if extras else "")
                    + ")", ""))
    else:
        add("other", _hcheck(
            _SEV_HIGH,
            "الصفحة تُقدَّم عبر HTTP بلا تشفير — الترويسات "
            "الأمنية وحدها لا تحميها",
            "فعّل HTTPS على كامل الموقع وحوّل HTTP إليه.",
            cap="C"))
    xcto = (headers.get("x-content-type-options") or [None])[0]
    if not xcto:
        add("other", _hcheck(
            _SEV_MED, "X-Content-Type-Options غائبة",
            "أضف X-Content-Type-Options: nosniff.", cap="B"))
    elif xcto.strip().lower() != "nosniff":
        add("other", _hcheck(
            _SEV_MED,
            f"X-Content-Type-Options بقيمة غير nosniff "
            f"({xcto[:30]})",
            "اجعلها nosniff تماماً.", cap="B"))
    else:
        add("other", _hcheck(
            "✅", "X-Content-Type-Options: nosniff", ""))
    xfo = (headers.get("x-frame-options") or [None])[0]
    fa = directives.get("frame-ancestors")
    if xfo and xfo.strip().upper() in ("DENY", "SAMEORIGIN"):
        add("other", _hcheck(
            "✅", f"X-Frame-Options: {xfo.strip()}", ""))
    elif fa:
        add("other", _hcheck(
            "✅", "حماية الإطارات عبر CSP frame-ancestors "
            "(X-Frame-Options غائبة لكن CSP تغطي)", ""))
    elif xfo:
        add("other", _hcheck(
            _SEV_LOW,
            f"X-Frame-Options بقيمة غير قياسية ({xfo[:30]})",
            "استخدم DENY أو SAMEORIGIN أو CSP "
            "frame-ancestors."))
    else:
        add("other", _hcheck(
            _SEV_MED,
            "لا X-Frame-Options ولا CSP frame-ancestors — "
            "الصفحات قابلة للتضمين في إطارات غريبة "
            "(clickjacking)",
            "أضف X-Frame-Options: SAMEORIGIN أو "
            "frame-ancestors 'self'.", cap="B"))
    rp = (headers.get("referrer-policy") or [None])[0]
    if not rp:
        add("other", _hcheck(
            _SEV_LOW, "Referrer-Policy غائبة",
            "أضف Referrer-Policy: strict-origin-when-cross-"
            "origin أو أقوى.", cap="A"))
    else:
        add("other", _hcheck(
            "✅", f"Referrer-Policy: {rp.strip()[:50]}", ""))
    pp = (headers.get("permissions-policy") or [None])[0]
    if not pp:
        add("other", _hcheck(
            _SEV_LOW, "Permissions-Policy غائبة",
            "أضف Permissions-Policy لتعطيل واجهات المتصفح "
            "غير المستخدمة (كاميرا/ميكروفون/موقع…).",
            cap="A"))
    else:
        add("other", _hcheck(
            "✅", "Permissions-Policy موجودة", ""))
    coop = headers.get("cross-origin-opener-policy")
    coep = headers.get("cross-origin-embedder-policy")
    corp = headers.get("cross-origin-resource-policy")
    present = [n for n, v in (("COOP", coop), ("COEP", coep),
                              ("CORP", corp)) if v]
    if present:
        add("other", _hcheck(
            "✅", "ترويسات العزل موجودة: " + "، ".join(present),
            ""))
    else:
        add("other", _hcheck(
            _SEV_LOW,
            "ترويسات العزل (COOP/COEP/CORP) غائبة — "
            "معلومة لا حكم",
            "فكّر في Cross-Origin-Opener-Policy: "
            "same-origin لعزل نوافذ المتصفح."))

    # ---------- الكوكيز (الأسماء والأعلام فقط) ----------
    for raw_cookie in headers.get("set-cookie") or []:
        parts = [p.strip() for p in raw_cookie.split(";")]
        name = parts[0].split("=", 1)[0].strip() or "?"
        flags = {p.split("=", 1)[0].strip().lower()
                 for p in parts[1:]}
        samesite = None
        for p in parts[1:]:
            if p.lower().startswith("samesite="):
                samesite = p.split("=", 1)[1].strip()
        missing = []
        if scheme == "https" and "secure" not in flags:
            missing.append("Secure")
        if "httponly" not in flags:
            missing.append("HttpOnly")
        if samesite is None:
            missing.append("SameSite")
        label = f"كوكي «{name[:40]}»"
        if not missing:
            add("cookies", _hcheck(
                "✅", f"{label}: الأعلام مكتملة"
                + (f" (SameSite={samesite})" if samesite
                   else ""), ""))
        else:
            sev = (_SEV_MED if ("HttpOnly" in missing or
                                "Secure" in missing)
                   else _SEV_LOW)
            add("cookies", _hcheck(
                sev, f"{label}: تنقصه أعلام: "
                + "، ".join(missing),
                "فعّل Secure وHttpOnly وSameSite=Lax على "
                "الأقل لكوكيز الجلسة والمصادقة.",
                cap="B" if sev == _SEV_MED else None))
    if not (headers.get("set-cookie") or []):
        add("cookies", _hcheck(
            "ℹ️", "الردّ لم يضع أي كوكيز — لا تدقيق كوكيز "
            "ينطبق", ""))

    grade = "A+"
    for check in findings:
        grade = _headers_cap(grade, check.get("cap"))
    return {"grade": grade, "sections": sections,
            "findings": findings}


def _headers_fetch(url, origin=None):
    """One polite GET -> {status, final_url, headers} with
    headers {lower-name: [values]}. An Origin header is attached
    when given (CORS probes). HTTP error responses are analyzed
    too — their headers are equally real; only transport
    failures raise."""
    req_headers = {"User-Agent": _BROWSER_UA,
                   "Accept": "text/html,*/*"}
    if origin:
        req_headers["Origin"] = origin
    req = urllib.request.Request(url, headers=req_headers)
    opener = urllib.request.build_opener(_RedirectLimiter())
    try:
        resp = opener.open(req, timeout=12)
    except urllib.error.HTTPError as exc:
        resp = exc
    with resp:
        resp.read(65536)
        headers = {}
        for name, value in resp.headers.items():
            headers.setdefault(name.lower(), []).append(value)
        return {"status": getattr(resp, "status", None) or
                getattr(resp, "code", None),
                "final_url": resp.geturl(), "headers": headers}


def headers_collect(text, fetch=None):
    """Structured headers scan — the data behind
    headers_card_lookup: {ok, host, final_url, status, result}
    on success; {ok: False, text} carrying the card's exact
    early-exit message otherwise."""
    fetch = fetch or _headers_fetch
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        url = raw[:600]
        host_part = urllib.parse.urlparse(url).hostname or ""
        if not host_part:
            return {"ok": False,
                    "text": "❌ أرسل رابطاً صحيحاً أو اسم نطاق "
                            "(مثال: example.com)."}
    else:
        try:
            host_part = validate_host(raw)
        except ValueError as exc:
            return {"ok": False, "text": f"❌ {exc}"}
        url = "https://" + host_part
    try:
        base_fetch = fetch(url)
    except Exception as exc:
        return {"ok": False,
                "text": ("❌ تعذّبت زيارة الصفحة الآن "
                         f"({type(exc).__name__}) — لا بطاقة ولا "
                         "تخمين؛ أعد المحاولة لاحقاً.")}
    final_url = base_fetch["final_url"]
    scheme = urllib.parse.urlparse(final_url).scheme
    base = {"final_url": final_url, "scheme": scheme,
            "status": base_fetch["status"],
            "headers": base_fetch["headers"]}
    probe_origins = [
        ("نطاق غريب", "https://evil-origin-test.example"),
        ("أصل فارغ null", "null"),
        ("نطاق فرعي", f"https://sub.{host_part}"),
    ]
    probes = []
    for kind, origin in probe_origins:
        try:
            got = fetch(final_url, origin=origin)
            hdrs = got["headers"]
            acao = (hdrs.get("access-control-allow-origin")
                    or [None])[0]
            acac = (hdrs.get("access-control-allow-credentials")
                    or [None])[0]
            probes.append({"kind": kind, "origin": origin,
                           "acao": acao, "acac": acac,
                           "error": None})
        except Exception as exc:
            probes.append({"kind": kind, "origin": origin,
                           "acao": None, "acac": None,
                           "error": type(exc).__name__})
    result = headers_analyze(base, probes)
    return {"ok": True, "host": host_part, "final_url": final_url,
            "status": base_fetch["status"], "result": result}


def headers_card_lookup(text):
    """Deep headers card: real response analysis (CSP directive
    by directive, three benign CORS Origin probes, HSTS and the
    standard header set, cookie-flag audit) + A+..F grade."""
    res = headers_collect(text)
    if not res["ok"]:
        return res["text"]
    host_part = res["host"]
    final_url = res["final_url"]
    base = {"status": res["status"]}
    result = res["result"]
    lines = [f"🛡️ بطاقة الترويسات وCORS/CSP العميقة — {host_part}"]
    lines.append(f"  الصفحة: {final_url}"[:200])
    lines.append(f"  حالة HTTP: {base['status']}")
    lines.append(f"  الدرجة العامة: {result['grade']}")
    titles = {"csp": "\n📜 سياسة أمان المحتوى (CSP):",
              "cors": "\n🌐 مشاركة الموارد (CORS):",
              "other": "\n🔒 بقية الترويسات:",
              "cookies": "\n🍪 أعلام الكوكيز (الأسماء فقط):"}
    for section in ("csp", "cors", "other", "cookies"):
        lines.append(titles[section])
        for check in result["sections"][section]:
            lines.append(f"  {check['severity']} {check['text']}")
            if check["fix"]:
                lines.append(f"     الإصلاح: {check['fix']}")
    lines.append("\nملاحظة: قياس من الردّ الحقيقي لطلب GET واحد "
                 "مهذّب + ثلاثة مجسّات CORS بسيطة بترويسة Origin "
                 "فقط (بلا preflight وبلا بيانات وبلا اعتماد) "
                 "لحظة الطلب. قيم الكوكيز لا تُقرأ ولا تظهر — "
                 "الأسماء والأعلام فقط. كل بند تعذّر قياسه يُعلن "
                 "«تعذّر الفحص» ولا يُخمَّن، والدرجة بقواعد سقف "
                 "معلنة في الشيفرة (الأدنى يغلب، والمجهول لا "
                 "يُعاقَب ولا يُكافَأ).")
    return "\n".join(lines)


# ---- Exposure-report additions (bot v12.15): four new real
# ---- sections composed into the v12.14 report — (1) a light
# ---- ownership/reputation verdict for every host's primary
# ---- IP, reusing the deep IP card's own data functions;
# ---- (2) subdomain-takeover detection from CNAME chains and
# ---- provider unclaimed signatures (detection only — nothing
# ---- is ever claimed or registered); (3) DNS TXT records of
# ---- every host scanned with the v12.8 secret families
# ---- (site-verification tokens are classified as such, never
# ---- as secrets) plus certificate-expiry warnings; (4) the
# ---- main domain's standing in the public URI blocklists
# ---- (Spamhaus DBL, SURBL, URIBL) via real DNS-over-HTTPS
# ---- queries. Every verdict comes from an actual response;
# ---- a source that refuses or cannot answer is named as
# ---- «تعذّر الاستعلام» and excluded — a refusal code is
# ---- NEVER read as 'not listed' and never as 'listed'.

def ip_light_collect(ip, get_json=None):
    """Light ownership/reputation verdict for ONE IP — the
    data behind the exposure report's per-host line. Reuses
    the deep IP card's sources in reduced form: ipwho.is
    (org/ASN), RDAP (registered network name), ipinfo.io as
    the independent cross-check, ip-api classification flags
    feeding the card's own _ip_ownership_verdict classifier,
    and threat_list_hits for the public abuse lists. ok is
    True when at least the owner or the address class could
    be determined; total source failure is reported, never
    dressed up."""
    get_json = get_json or _bot_get_json
    out = {"ip": ip, "ok": False, "owner": None, "asn": None,
           "kind": None, "hits": [], "checked": [],
           "agree": None, "error": None}
    basics = None
    try:
        got = get_json(f"https://ipwho.is/{ip}")
        if isinstance(got, dict) and got.get("success"):
            basics = got
    except Exception:
        basics = None
    org = None
    blob_parts = []
    if basics:
        conn = basics.get("connection") or {}
        org = conn.get("isp") or conn.get("org")
        if conn.get("asn"):
            out["asn"] = f"AS{conn['asn']}"
        if basics.get("type"):
            blob_parts.append(str(basics["type"]))
    if org:
        blob_parts.append(org)
    rdap = None
    try:
        rdap = _rdap_info(ip)
    except Exception:
        rdap = None
    if rdap and rdap.get("name"):
        blob_parts.append(str(rdap["name"]))
    out["owner"] = org or (rdap or {}).get("name")
    geo2_name = None
    try:
        geo2 = _ipinfo_lookup(ip)
    except Exception:
        geo2 = None
    if geo2 and geo2.get("org"):
        blob_parts.append(str(geo2["org"]))
        match = re.match(r"AS\d+\s+(.*)", str(geo2["org"]))
        geo2_name = match.group(1) if match else str(geo2["org"])
    if org and geo2_name:
        def _toks(text):
            return {tok for tok in
                    re.split(r"[^a-z0-9]+", text.lower())
                    if len(tok) >= 3}
        out["agree"] = bool(_toks(org) & _toks(geo2_name))
    flags = None
    try:
        flags = get_json(
            f"http://ip-api.com/json/{ip}"
            "?fields=status,proxy,hosting,mobile")
    except Exception:
        flags = None
    answered = bool(basics or rdap or geo2_name or
                    (flags and flags.get("status") == "success"))
    if answered:
        # The classifier's fallback branch guesses a class
        # from zero evidence; it is only meaningful when at
        # least one source actually answered.
        verdict = _ip_ownership_verdict(
            out["owner"], " ".join(blob_parts), flags, [])
        for line in verdict:
            stripped = line.strip()
            if stripped.startswith("نوع العنوان:"):
                out["kind"] = stripped.split(":", 1)[1].strip()
    try:
        hits, checked = threat_list_hits(ip)
        out["hits"], out["checked"] = hits, checked
    except Exception:
        out["hits"], out["checked"] = [], []
    out["ok"] = bool(out["owner"] or out["kind"])
    if not out["ok"]:
        out["error"] = "تعذّبت مصادر ملكية العنوان وسمعته"
    return out


def host_ip_collect(host, doh_query=None, ip_light=None,
                    cache=None):
    """Resolve one host (DoH A/AAAA) and verdict its primary
    IP. The cache is keyed by IP across the whole report, so
    hosts sharing an address are queried once. Resolution
    failure (both record types failed) is distinguished from
    'resolves to nothing' — the first is a named failure,
    the second a plain fact."""
    doh_query = doh_query or _doh_query
    ip_light = ip_light or ip_light_collect
    cache = cache if cache is not None else {}
    a = doh_query(host, "A")
    aaaa = doh_query(host, "AAAA")
    if a is None and aaaa is None:
        return {"ok": False, "ip": None,
                "error": "تعذّب حلّ اسم المضيف عبر DNS"}
    ips = list(a or []) + list(aaaa or [])
    if not ips:
        return {"ok": True, "ip": None, "no_address": True,
                "light": None}
    ip = ips[0]
    if ip in cache:
        light = cache[ip]
    else:
        try:
            light = ip_light(ip)
        except Exception:
            light = None
        cache[ip] = light
    if not light or not light.get("ok"):
        return {"ok": False, "ip": ip,
                "error": (light or {}).get("error") or
                         "تعذّبت مصادر ملكية العنوان"}
    return {"ok": True, "ip": ip, "light": light}


# Site-verification TXT values prove domain control to a
# service; they are public BY DESIGN and are not secrets.
# Mail records (SPF/DMARC/DKIM) belong to the email audit
# and are skipped here entirely.
_TXT_MAIL_PREFIXES = ("v=spf1", "v=dmarc1", "v=dkim1")
_TXT_VERIFICATION_MARKERS = [
    (re.compile(r"^google-site-verification=", re.I), "Google"),
    (re.compile(r"^facebook-domain-verification=", re.I),
     "Meta"),
    (re.compile(r"^apple-domain-verification=", re.I), "Apple"),
    (re.compile(r"^atlassian-domain-verification=", re.I),
     "Atlassian"),
    (re.compile(r"^adobe-idp-site-verification=", re.I),
     "Adobe"),
    (re.compile(r"^yandex-verification[:=]", re.I), "Yandex"),
    (re.compile(r"^zoho-verification=", re.I), "Zoho"),
    (re.compile(r"^mailru-verification[:=]", re.I), "Mail.ru"),
    (re.compile(r"^have-i-been-pwned-verification=", re.I),
     "Have I Been Pwned"),
    (re.compile(r"^_globalsign-domain-verification=", re.I),
     "GlobalSign"),
    (re.compile(r"^docusign=", re.I), "DocuSign"),
    (re.compile(r"^ms=ms[0-9]+", re.I), "Microsoft"),
]


def _txt_classify(value):
    """Classify one TXT value -> ("mail", None) |
    ("verification", vendor) | ("scan", None)."""
    text = (value or "").strip()
    low = text.lower()
    for prefix in _TXT_MAIL_PREFIXES:
        if low.startswith(prefix):
            return "mail", None
    for pattern, vendor in _TXT_VERIFICATION_MARKERS:
        if pattern.search(text):
            return "verification", vendor
    return "scan", None


def cert_expiry_finding(days_left, include_expired=True):
    """Certificate-expiry warning tiers -> (severity, title,
    fix) or None: expired 🔴, <=14 days 🟠, <=30 days 🟡,
    beyond that no finding. For the main host the TLS
    derivation already reports an expired certificate, so
    its caller passes include_expired=False — the same fact
    is never deducted twice."""
    if days_left is None:
        return None
    fix = ("جدّد الشهادة قبل انتهائها وفعّل التجديد "
           "التلقائي (مثل Let's Encrypt) — انتهاء الشهادة "
           "يقطع الموقع ويُعلّمه غير آمن في المتصفحات.")
    if days_left < 0:
        if not include_expired:
            return None
        return (_SEV_HIGH, "شهادة TLS منتهية الصلاحية", fix)
    if days_left <= 14:
        return (_SEV_MED,
                f"شهادة TLS تنتهي خلال {days_left} يوماً", fix)
    if days_left <= 30:
        return (_SEV_LOW,
                f"شهادة TLS تنتهي خلال {days_left} يوماً", fix)
    return None


def _cert_light(host, handshake=None):
    """ONE light TLS handshake -> parsed certificate dict
    (with days_left), or None when the handshake or the
    parse failed. Used for subdomain expiry checks, where
    the full tls_probe (up to 8 connections) per host would
    be too heavy for a multi-host report."""
    handshake = handshake or _tls_handshake
    try:
        result = handshake(host, 443)
    except Exception:
        return None
    cert = parse_cert_der((result or {}).get("der") or b"")
    if not cert:
        return None
    now = datetime.datetime.now(datetime.timezone.utc)
    cert["days_left"] = (
        (cert["not_after"] - now).days
        if cert.get("not_after") else None)
    return cert


# Subdomain-takeover fingerprints, from the public
# can-i-take-over-xyz body of knowledge: a CNAME target
# under one of these providers means the subdomain's fate
# is decided by whether the provider-side resource is still
# claimed. «signatures» are the providers' own unclaimed /
# not-found texts; a provider with an empty signature list
# is fingerprint-only and can never reach the confirmed
# tier. Detection only — the bot NEVER claims, registers,
# or provisions anything on any provider.
_TAKEOVER_PROVIDERS = [
    {"name": "GitHub Pages", "suffixes": ("github.io",),
     "signatures": ("There isn't a GitHub Pages site here",)},
    {"name": "Heroku", "suffixes": ("herokuapp.com",
     "herokudns.com"),
     "signatures": ("No such app", "no-such-app.html")},
    {"name": "Shopify", "suffixes": ("myshopify.com",),
     "signatures": (
         "Sorry, this shop is currently unavailable",)},
    {"name": "Tumblr", "suffixes": ("tumblr.com",),
     "signatures": ("Whatever you were looking for doesn't "
                    "currently exist at this address",)},
    {"name": "WordPress.com", "suffixes": ("wordpress.com",),
     "signatures": ("Do you want to register",)},
    {"name": "Ghost", "suffixes": ("ghost.io",),
     "signatures": ("The thing you were looking for is no "
                    "longer here, or never was",)},
    {"name": "Surge", "suffixes": ("surge.sh",),
     "signatures": ("project not found",)},
    {"name": "Bitbucket", "suffixes": ("bitbucket.io",),
     "signatures": ("Repository not found",)},
    {"name": "Pantheon", "suffixes": ("pantheonsite.io",),
     "signatures": ("404 error unknown site",)},
    {"name": "Zendesk", "suffixes": ("zendesk.com",),
     "signatures": ("Help Center Closed",)},
    {"name": "Help Scout", "suffixes": ("helpscoutdocs.com",),
     "signatures": ("No settings were found for this "
                    "company",)},
    {"name": "AWS S3", "suffixes": ("s3.amazonaws.com",),
     "contains": ("s3-website",),
     "signatures": ("NoSuchBucket",)},
    {"name": "Azure Web Apps",
     "suffixes": ("azurewebsites.net", "cloudapp.net",
                  "trafficmanager.net"),
     "signatures": ()},
    {"name": "Fastly", "suffixes": ("fastly.net",),
     "signatures": ("Fastly error: unknown domain",)},
    {"name": "Netlify",
     "suffixes": ("netlify.app", "netlify.com"),
     "signatures": ()},
    {"name": "Vercel",
     "suffixes": ("vercel.app", "vercel-dns.com"),
     "signatures": ("The deployment could not be found",
                    "DEPLOYMENT_NOT_FOUND")},
    {"name": "Freshdesk", "suffixes": ("freshdesk.com",),
     "signatures": ("There is no helpdesk here",)},
    {"name": "ReadMe", "suffixes": ("readme.io",),
     "signatures": ()},
    {"name": "Webflow",
     "suffixes": ("webflow.io", "proxy-ssl.webflow.com"),
     "signatures": ()},
    {"name": "GitBook", "suffixes": ("gitbook.io",),
     "signatures": ()},
]


def _takeover_provider_for(target):
    """The takeover-fingerprint provider for a CNAME target
    host, or None."""
    name = (target or "").strip().lower().rstrip(".")
    if not name:
        return None
    for prov in _TAKEOVER_PROVIDERS:
        for suffix in prov["suffixes"]:
            if name == suffix or name.endswith("." + suffix):
                return prov
        for frag in prov.get("contains", ()):
            if frag in name:
                return prov
    return None


def _cname_chain(host, doh_query, max_hops=3):
    """CNAME targets hop by hop -> (chain, ok). ok=False
    when a lookup FAILED — distinguished from 'no CNAME',
    which is ([], True)."""
    chain, current = [], host
    for _ in range(max_hops):
        answers = doh_query(current, "CNAME")
        if answers is None:
            return chain, False
        if not answers:
            return chain, True
        target = str(answers[0]).strip().lower().rstrip(".")
        if not target or target in chain:
            return chain, True
        chain.append(target)
        current = target
    return chain, True


def _takeover_http_probe(host):
    """One polite GET of the subdomain itself (HTTPS, then
    HTTP) -> {status, body} or None. Used ONLY to read the
    provider's own unclaimed signature off the response."""
    for scheme in ("https", "http"):
        try:
            got = _secrets_fetch(f"{scheme}://{host}/")
            return {"status": got.get("status"),
                    "body": got.get("body") or ""}
        except Exception:
            continue
    return None


def takeover_collect(host, doh_query=None, fetch=None):
    """Subdomain-takeover verdict for one host ->
    {ok, error, chain, provider, target, verdict,
    signature, probe_failed}. Verdict tiers are honest:
    'confirmed' requires BOTH a provider fingerprint AND
    the provider's unclaimed signature in the host's real
    HTTP response; 'dangling' is a provider CNAME (or a
    chain ending in a name that resolves nowhere) WITHOUT
    that confirmation; anything else is 'none'."""
    doh_query = doh_query or _doh_query
    fetch = fetch or _takeover_http_probe
    out = {"ok": True, "error": None, "chain": [],
           "provider": None, "target": None,
           "verdict": "none", "signature": None,
           "probe_failed": False}
    chain, ok = _cname_chain(host, doh_query)
    if not ok:
        out.update(ok=False,
                   error="تعذّب استعلام CNAME عبر DNS")
        return out
    out["chain"] = chain
    if not chain:
        return out
    out["target"] = chain[-1]
    provider = None
    for hop in chain:
        provider = _takeover_provider_for(hop)
        if provider:
            out["target"] = hop
            break
    if provider:
        out["provider"] = provider["name"]
        signatures = provider.get("signatures") or ()
        if signatures:
            try:
                probe = fetch(host)
            except Exception:
                probe = None
            if probe and probe.get("body"):
                body = probe["body"].lower()
                for sig in signatures:
                    if sig.lower() in body:
                        out["verdict"] = "confirmed"
                        out["signature"] = sig
                        return out
            elif probe is None:
                out["probe_failed"] = True
        out["verdict"] = "dangling"
        return out
    a = doh_query(chain[-1], "A")
    aaaa = doh_query(chain[-1], "AAAA")
    if a is not None or aaaa is not None:
        if not (a or aaaa):
            out["verdict"] = "dangling"
    return out


# Domain URI blocklists, queried as <domain>.<zone> A
# lookups over the bot's DoH path. Return-code semantics
# are each list's published ones; 127.255.255.x is every
# list's refusal/error range (e.g. Spamhaus refuses public
# resolvers) and URIBL additionally answers 127.0.0.1 to
# unregistered resolvers — both are «تعذّر الاستعلام»,
# NEVER a listing and NEVER a clean bill. Verified live at
# build time: SURBL answers fully (its permanent test
# point returns 127.0.0.254, clean names NXDOMAIN); DBL
# answers clean names with NXDOMAIN while listed names
# would surface either as 127.0.1.x listings or as the
# 127.255.255.x refusal; URIBL answered 127.0.0.1 for
# every probe through the public resolver.
_DOMAIN_BLOCKLISTS = (
    {"id": "dbl", "label": "Spamhaus DBL",
     "zone": "dbl.spamhaus.org"},
    {"id": "surbl", "label": "SURBL multi",
     "zone": "multi.surbl.org"},
    {"id": "uribl", "label": "URIBL multi",
     "zone": "multi.uribl.com"},
)

_DBL_MEANINGS = {
    "127.0.1.2": "نطاق سبام موثّق",
    "127.0.1.4": "نطاق تصيّد موثّق",
    "127.0.1.5": "نطاق برمجيات خبيثة موثّق",
    "127.0.1.6": "نطاق تحكّم بوتنت (C&C) موثّق",
    "127.0.1.102": "نطاق شرعي مُساء استخدامه في السبام",
    "127.0.1.103": "نطاق شرعي مُساء استخدامه كمحوّل سبام",
    "127.0.1.104": "نطاق شرعي مُساء استخدامه في برمجيات "
                   "خبيثة",
    "127.0.1.105": "نطاق شرعي مُساء استخدامه في التصيّد",
    "127.0.1.106": "نطاق شرعي مُساء استخدامه كتحكّم بوتنت",
}

_SURBL_BITS = ((2, "WS — مواقع ظهرت في رسائل سبام"),
               (4, "PH — تصيّد واحتيال"),
               (8, "OB — مرسلون مقنّعون"),
               (16, "AB — abuse.ch"),
               (32, "MW — برمجيات خبيثة"),
               (64, "JP"), (128, "CR"))

_URIBL_MEANINGS = {"127.0.0.2": "القائمة السوداء",
                   "127.0.0.4": "القائمة الرمادية",
                   "127.0.0.8": "القائمة الحمراء"}


def _blocklist_decode(list_id, answers):
    """One list's A answers -> (state, detail) with state
    listed | clean | refused. Empty answers are the lists'
    NXDOMAIN: genuinely not listed."""
    codes = [str(a).strip() for a in (answers or [])
             if a and str(a).strip().startswith("127.")]
    if not codes:
        return "clean", ""
    if any(c.startswith("127.255.255.") for c in codes):
        return ("refused",
                "القائمة تردّ برمز رفض/خطأ تجاه محلّل "
                "الاستعلام (سياستها تجاه المحلّلات العامة)")
    if list_id == "dbl":
        listed = [c for c in codes
                  if c.startswith("127.0.1.")]
        if listed:
            return ("listed", "؛ ".join(
                _DBL_MEANINGS.get(c, f"مدرج (الرمز {c})")
                for c in listed))
    elif list_id == "surbl":
        names = []
        for code in codes:
            if not code.startswith("127.0.0."):
                continue
            try:
                last = int(code.rsplit(".", 1)[1])
            except ValueError:
                continue
            if last:
                named = [name for bit, name in _SURBL_BITS
                         if last & bit]
                names.append(" + ".join(named)
                             if named else f"الرمز {code}")
        if names:
            return "listed", "؛ ".join(names)
    elif list_id == "uribl":
        listed = [c for c in codes if c in _URIBL_MEANINGS]
        if listed:
            return ("listed", "؛ ".join(
                _URIBL_MEANINGS[c] for c in listed))
        if "127.0.0.1" in codes:
            return ("refused",
                    "URIBL يردّ 127.0.0.1 للمحلّلات غير "
                    "المسجّلة — لا يُقرأ إدراجاً ولا نظافةً")
    return ("refused",
            f"ردّ غير متوقّع من القائمة ({codes[0]})")


def domain_blocklists_collect(domain, doh_query=None):
    """All three URI blocklists for one domain ->
    {ok, results: [{id, label, zone, state, detail}]}.
    ok is True when at least one list genuinely answered
    (listed or clean); refusals and lookup failures are
    per-list states, never silently dropped."""
    doh_query = doh_query or _doh_query
    results = []
    answered = False
    for entry in _DOMAIN_BLOCKLISTS:
        answers = doh_query(f"{domain}.{entry['zone']}", "A")
        if answers is None:
            results.append({**entry, "state": "failed",
                            "detail": "تعذّر الاستعلام نفسه "
                                      "(فشل مصدر DNS)"})
            continue
        state, detail = _blocklist_decode(entry["id"],
                                          answers)
        if state in ("listed", "clean"):
            answered = True
        results.append({**entry, "state": state,
                        "detail": detail})
    return {"ok": answered, "results": results}


# ---- Unified exposure report (bot v12.14): ONE domain -> the
# ---- whole leak/exposure family composed into a single scored
# ---- report. Hosts: the domain itself plus up to 8 subdomains
# ---- discovered in crt.sh certificate-transparency logs.
# ---- Per host: secrets scan (v12.8), exposed files (v12.12),
# ---- headers/CORS/CSP (v12.10). Main host additionally:
# ---- GitHub public leaks (v12.9), archive leaks (v12.13), TLS
# ---- deep measurement (v12.6), tech fingerprint (v12.6) and
# ---- the email audit (v12.5). Every component runs for real;
# ---- a component that fails is NAMED in the report and
# ---- excluded from the score — never zero-filled, never
# ---- hidden. The score's rules are published in
# ---- exposure_score() and restated in the report footer.

_EXPOSURE_MAX_SUBS = 8
_EXPOSURE_TIME_BUDGET = 540      # soft seconds budget, checked
                                 # between components
_EXPOSURE_DEDUCT = {_SEV_HIGH: 10, _SEV_MED: 5, _SEV_LOW: 2,
                    _SEV_INFO: 0}
_EXPOSURE_CATEGORY_CAPS = {"secrets": 40, "exposed": 40,
                           "headers": 30, "ghleaks": 20,
                           "archive": 20, "tls": 20, "email": 20,
                           "takeover": 30, "reputation": 20,
                           "errors": 20, "buckets": 20,
                           "apimap": 20, "twins": 20,
                           "cve": 20, "certnames": 20,
                           "zombie": 20, "shadows": 20, "undead": 20}
_EXPOSURE_CATEGORY_LABELS = {
    "secrets": "كشف المفاتيح", "exposed": "الملفات المكشوفة",
    "headers": "الترويسات وCORS/CSP", "ghleaks": "تسرّبات GitHub",
    "archive": "تسرّب الأرشيف", "tls": "قياس TLS",
    "email": "تدقيق البريد", "errors": "تسرّب الأخطاء",
    "hostnames": "أسرار أسماء النطاقات",
    "tech": "بصمة التقنيات",
    "discovery": "اكتشاف النطاقات الفرعية",
    "hostip": "ملكية المضيف وسمعة عنوانه",
    "takeover": "الاستيلاء على النطاقات الفرعية",
    "buckets": "الدلاء السحابية المكشوفة",
    "apimap": "خريطة واجهات API",
    "twins": "التوائم المكشوفة",
    "cve": "الثغرات المعروفة (CVE)",
    "dnssec": "أسرار DNS وانتهاء الشهادات",
    "dnsmx": "سجلات MX المعلّقة",
    "certnames": "أسماء داخلية في الشهادات",
    "zombie": "واجهات الزومبي",
    "shadows": "ظلال DNS",
    "undead": "أرشيف لم يمت",
    "reputation": "سمعة النطاق في قوائم الحظر"}
_EXPOSURE_HOST_PRIORITY = (
    "www", "api", "app", "portal", "admin", "mail", "auth",
    "sso", "login", "dashboard", "dev", "staging", "stage",
    "test", "shop", "store", "blog", "cdn", "static", "assets",
    "support", "help", "docs", "vpn", "remote", "webmail")


def _crtsh_entries(domain):
    """Raw crt.sh JSON entries for %.domain -> list, or None
    when the query failed (failure is never dressed as 'no
    subdomains')."""
    try:
        data = _bot_get_json(
            f"https://crt.sh/?q=%25.{domain}&output=json",
            timeout=25)
    except Exception:
        return None
    return data if isinstance(data, list) else None


def exposure_select_hosts(domain, entries):
    """Deterministic host selection -> (hosts, wildcard):
    the domain itself first, then up to _EXPOSURE_MAX_SUBS
    subdomains — priority-label names first (in the published
    priority order), then most-seen in certificates, then
    alphabetical. Wildcard certificates set the flag (their
    names still count as discovered names)."""
    counts = {}
    wildcard = False
    for entry in entries or []:
        names = []
        name_value = entry.get("name_value") or ""
        names.extend(str(name_value).splitlines())
        if entry.get("common_name"):
            names.append(str(entry["common_name"]))
        for name in names:
            name = name.strip().lower().rstrip(".")
            if name.startswith("*."):
                wildcard = True
                name = name[2:]
            if not name or name == domain:
                continue
            if not name.endswith("." + domain):
                continue
            try:
                validate_host(name)
            except ValueError:
                continue
            counts[name] = counts.get(name, 0) + 1

    def sort_key(item):
        name, count = item
        label = name[: -(len(domain) + 1)].split(".")[-1]
        prio = (_EXPOSURE_HOST_PRIORITY.index(label)
                if label in _EXPOSURE_HOST_PRIORITY
                else len(_EXPOSURE_HOST_PRIORITY))
        return (prio, -count, name)

    subs = [name for name, _ in
            sorted(counts.items(), key=sort_key)]
    return [domain] + subs[:_EXPOSURE_MAX_SUBS], wildcard


def exposure_score(findings):
    """Published scoring rules: start at 100; each finding
    deducts by severity (🔴 10, 🟠 5, 🟡 2, 🔵 0) with
    per-category caps across the whole report (secrets 40,
    exposed 40, headers 30, takeover 30, ghleaks 20,
    archive 20, tls 20, email 20, reputation 20, errors 20);
    the floor
    is 0. Failed components contribute nothing — they are
    excluded by construction and named in the report.
    Returns (score, {category: raw_deduction})."""
    per_cat = {}
    for item in findings:
        per_cat[item["category"]] = (
            per_cat.get(item["category"], 0) +
            _EXPOSURE_DEDUCT[item["severity"]])
    total = 0
    for cat, raw in per_cat.items():
        total += min(raw, _EXPOSURE_CATEGORY_CAPS.get(cat, 20))
    return max(0, 100 - total), per_cat


def _exposure_band(score):
    if score >= 90:
        return "انكشاف منخفض"
    if score >= 70:
        return "انكشاف متوسط"
    if score >= 40:
        return "انكشاف مرتفع"
    return "انكشاف حرج"


def tls_exposure_findings(probe):
    """Composition-only derivation of scored findings from a
    tls_probe() result -> list, or None when the default
    handshake failed (nothing measured — the component is
    reported as failed, never scored). HSTS is deliberately
    NOT taken here: the headers category owns it, so the same
    gap is never deducted twice."""
    default = (probe or {}).get("default") or {}
    if not default.get("ok"):
        return None
    findings = []

    def add(sev, text, fix):
        findings.append({"severity": sev, "text": text,
                         "fix": fix})

    cert = probe.get("cert")
    verify = probe.get("verify") or {}
    protos = probe.get("protocols") or {}
    if cert is None:
        add(_SEV_LOW, "تعذّرت قراءة تفاصيل الشهادة من المصافحة",
            "تحقّق أن الخادم يقدّم سلسلة شهادات كاملة في "
            "المصافحة.")
    else:
        if cert.get("expired"):
            add(_SEV_HIGH, "شهادة TLS منتهية الصلاحية",
                "جدّد الشهادة فوراً من جهة الإصدار وأعد نشرها.")
        if cert.get("not_yet_valid"):
            add(_SEV_HIGH, "شهادة TLS لم تبدأ صلاحيتها بعد",
                "صحّح ساعة الخادم أو أعد إصدار الشهادة.")
        if cert.get("name_mismatch"):
            add(_SEV_MED, "اسم الشهادة لا يطابق اسم المضيف",
                "أصدر شهادة باسم المضيف الصحيح أو أضفه إلى "
                "أسماء SAN.")
        if cert.get("self_signed"):
            add(_SEV_MED, "الشهادة موقّعة ذاتياً (لا ثقة عامة)",
                "استخدم شهادة من جهة إصدار عامة موثوقة.")
        bits = cert.get("key_bits")
        if cert.get("key_type") == "RSA" and bits:
            if bits < 1024:
                add(_SEV_MED, f"مفتاح RSA ضعيف جداً ({bits} بت)",
                    "أعد إصدار الشهادة بمفتاح RSA لا يقل عن "
                    "2048 بت.")
            elif bits < 2048:
                add(_SEV_LOW, f"مفتاح RSA أصغر من 2048 بت "
                              f"({bits} بت)",
                    "أعد إصدار الشهادة بمفتاح RSA لا يقل عن "
                    "2048 بت.")
        if cert.get("key_type") == "EC" and bits and bits < 256:
            add(_SEV_LOW, f"مفتاح EC صغير ({bits} بت)",
                "أعد إصدار الشهادة بمفتاح EC لا يقل عن 256 بت.")
    if verify.get("ok") is False and not (
            cert and (cert.get("self_signed") or
                      cert.get("expired") or
                      cert.get("name_mismatch"))):
        add(_SEV_LOW, "سلسلة الثقة رفضها متجر ثقة النظام",
            "راجع اكتمال سلسلة الشهادات الوسيطة على الخادم.")
    if protos.get("TLS 1.0", {}).get("status") == "enabled":
        add(_SEV_MED, "TLS 1.0 القديم ما زال مفعّلاً",
            "عطّل TLS 1.0 — بروتوكول قديم بثغرات معروفة.")
    if protos.get("TLS 1.1", {}).get("status") == "enabled":
        add(_SEV_LOW, "TLS 1.1 القديم ما زال مفعّلاً",
            "عطّل TLS 1.1 واقتصر على TLS 1.2 فأحدث.")
    cipher = (default.get("cipher") or "").upper()
    if any(tok in cipher for tok in _TLS_WEAK_CIPHER_TOKENS):
        add(_SEV_MED, "التشفير المتفاوَض ضعيف: "
                      f"{default.get('cipher')}",
            "عطّل التشفيرات الضعيفة (RC4/3DES/NULL/EXPORT) "
            "في إعدادات الخادم.")
    if protos.get("TLS 1.3", {}).get("status") == "rejected":
        add(_SEV_LOW, "TLS 1.3 غير معروض",
            "فعّل TLS 1.3 إن أمكن — أسرع وأسلم.")
    return findings


def email_exposure_findings(audit):
    """Composition-only derivation from email_audit_data() ->
    (findings, notes), or None when the audit's own DNS
    sources failed wholesale (component failed — named, never
    scored). A domain that receives no mail scores clean:
    mail hardening does not apply to it in practice."""
    if audit.get("mx_failed") and audit.get("txt_failed"):
        return None
    findings, notes = [], []

    def add(sev, text, fix):
        findings.append({"severity": sev, "text": text,
                         "fix": fix})

    has_mx = bool(audit.get("mx"))
    if not has_mx and not audit.get("mx_failed"):
        return findings, notes
    spf = audit.get("spf") or {}
    if spf.get("state") == "unknown":
        notes.append("SPF: تعذّر التحقق (فشل مصدر DNS)")
    elif spf.get("state") == "absent":
        add(_SEV_MED, "سجلّ SPF غائب — انتحال بريد النطاق مفتوح",
            "انشر سجلّ SPF بإنهاء -all يحدّد خوادم إرسالك فقط.")
    elif spf.get("verdict") == "dangerous":
        add(_SEV_HIGH, "SPF خطير: ‎+all‎ يسمح لأي خادم في "
                       "العالم بالإرسال باسم النطاق",
            "غيّر إنهاء SPF إلى -all فوراً — ‎+all‎ يلغي "
            "الحماية كلياً.")
    elif spf.get("verdict") == "softfail":
        add(_SEV_LOW, "SPF لين الإنهاء (~all)",
            "شدّد إنهاء SPF من ~all إلى -all.")
    elif spf.get("verdict") == "weak":
        add(_SEV_LOW, "SPF ضعيف الإنهاء (بلا -all/~all)",
            "أضف إنهاءً صريحاً صارماً (-all) إلى سجلّ SPF.")
    dmarc = audit.get("dmarc") or {}
    if dmarc.get("state") == "unknown":
        notes.append("DMARC: تعذّر التحقق (فشل مصدر DNS)")
    elif dmarc.get("state") == "absent":
        add(_SEV_MED, "سجلّ DMARC غائب — لا حماية من انتحال "
                      "النطاق",
            "انشر سجلّ DMARC بسياسة quarantine أو reject.")
    elif dmarc.get("policy") == "none":
        add(_SEV_LOW, "سياسة DMARC هي none (مراقبة فقط)",
            "ارفع سياسة DMARC تدريجياً إلى quarantine ثم "
            "reject.")
    dkim = audit.get("dkim") or {}
    if dkim.get("failed"):
        notes.append("DKIM: تعذّرت استعلامات بعض المحددات")
    elif not dkim.get("found"):
        add(_SEV_LOW, "لم يُعثر على مفاتيح DKIM بالمحددات "
                      "الشائعة",
            "فعّل توقيع DKIM لدى مزوّد بريدك وانشر مفاتيحه "
            "العامة.")
    if audit.get("mta_sts") is False:
        add(_SEV_LOW, "MTA-STS غير منشورة",
            "انشر سياسة MTA-STS لفرض تشفير نقل البريد.")
    if audit.get("tls_rpt") is False:
        add(_SEV_LOW, "TLS-RPT غير منشورة",
            "انشر سجلّ TLS-RPT لتلقّي تقارير فشل تشفير "
            "البريد.")
    return findings, notes


# ---- Hostname-label secrets (bot v12.19): every hostname
# ---- the report discovers is PUBLIC — it sits in
# ---- certificate-transparency logs for the whole world —
# ---- so a credential embedded in a hostname label is
# ---- exposed by construction. Labels are scanned with
# ---- (a) the v12.8 pattern families and (b) a token-shape
# ---- heuristic gated on length + character mix so human
# ---- names stay silent. Findings join the "secrets"
# ---- scoring category; the matched label is rendered
# ---- MASKED only, including inside the finding's host
# ---- attribution.

_HOST_LABEL_HEX_RE = re.compile(r"^[0-9a-fA-F]{20,}$")
_HOST_LABEL_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,}$")
_HOST_LABEL_VOCAB_RE = re.compile(
    r"^(?:api[-_]?key|apikey|api|key|token|secret|auth|aws|"
    r"cred|private)[-_]([A-Za-z0-9]{12,})$", re.I)
_HOST_LABEL_VOCAB_TAIL_RE = re.compile(
    r"^([A-Za-z0-9]{12,})[-_](?:api[-_]?key|apikey|key|token|"
    r"secret|auth|aws|cred|private)$", re.I)


def _label_token_shape(label):
    """'hex' / 'token' / 'vocab' when a hostname label looks
    like an embedded credential, else None. Human names —
    even long ones — do not mix digits with both letter
    cases at this length, and a bare vocabulary word
    without an adjacent token string stays silent."""
    if _HOST_LABEL_HEX_RE.match(label):
        return "hex"
    if _HOST_LABEL_TOKEN_RE.match(label):
        if (any(c.isdigit() for c in label)
                and any(c.isupper() for c in label)
                and any(c.islower() for c in label)):
            return "token"
    if _HOST_LABEL_VOCAB_RE.match(label) or \
            _HOST_LABEL_VOCAB_TAIL_RE.match(label):
        return "vocab"
    return None


def exposure_raw_names(domain, entries):
    """Original-case names from the CT entries, keyed by
    their lowercased form. Host selection lowercases (DNS
    is case-insensitive), but label scanning must see the
    case as issued — an embedded AKIA-style key is
    uppercase by construction and lowercasing would erase
    the signal."""
    out = {}
    for entry in entries or []:
        names = []
        name_value = entry.get("name_value") or ""
        names.extend(str(name_value).splitlines())
        if entry.get("common_name"):
            names.append(str(entry["common_name"]))
        for name in names:
            name = name.strip().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            low = name.lower()
            if not low or low == domain:
                continue
            if not low.endswith("." + domain):
                continue
            try:
                validate_host(low)
            except ValueError:
                continue
            out.setdefault(low, name)
    return out


def hostname_label_findings(host):
    """Scan one hostname's labels -> findings whose host
    attribution carries the MASKED label (the full label is
    never rendered)."""
    labels = host.split(".")
    out = []
    for idx, label in enumerate(labels[:-1]):  # never the TLD
        if len(label) < 8:
            continue
        masked = _mask_secret(label)
        masked_host = ".".join(
            labels[:idx] + [masked] + labels[idx + 1:])
        fam = secrets_scan_text(label, "hostname-label")
        if fam:
            for hit in fam:
                out.append({
                    "host": masked_host,
                    "label_index": idx,
                    "type": hit["type"] + " — داخل اسم مضيف",
                    "severity": hit["severity"],
                    "evidence": f"الوسم المقنّع: {masked}",
                    "fix": "أعد تسمية المضيف فوراً ودوّر "
                           "الاعتماد المضمّن: الاسم منشور في "
                           "سجلّات الشهادات العامة ويقرأه "
                           "العالم كله، فسرٌّ داخل اسم مضيف "
                           "مكشوف بحكم البناء."})
            continue
        shape = _label_token_shape(label)
        if shape:
            kind = {"hex": "وسم سداسي عشري طويل",
                    "token": "وسم بشكل رمز عشوائي",
                    "vocab": "مفردة اعتماد بجانب سلسلة "
                             "طويلة"}[shape]
            out.append({
                "host": masked_host,
                "label_index": idx,
                "type": f"شكل رمز في اسم مضيف — {kind}",
                "severity": _SEV_LOW,
                "evidence": f"الوسم المقنّع: {masked}",
                "fix": "راجع هذا الاسم: إن كان يحمل رمزاً "
                       "أو مفتاحاً فأعد تسمية المضيف ودوّر "
                       "الاعتماد — الأسماء علنية في سجلّات "
                       "الشهادات. وإن كان معرّفاً عشوائياً "
                       "لخدمة مشروعة فتكفي مراجعته وتوثيق "
                       "ذلك."})
    return out


def exposure_build(domain, deps=None):
    """Run the whole family for one domain -> structured
    report data. deps (tests/proofs) may override any fetcher:
    crtsh_entries, secrets_fetch, exposed_fetch, headers_fetch,
    gh_sg_fetch, gh_grep_fetch, archive_cdx_fetch,
    archive_avail_fetch, archive_cap_fetch, tls_probe,
    tech_fetch, email_data, doh_query, doh_txt, ip_light,
    takeover_fetch, cert_light, errors_fetch, buckets_fetch,
    apimap_fetch, osv_fetch, kev_fetch, doh_raw, clock, budget."""
    deps = deps or {}
    clock = deps.get("clock", time.time)
    budget = deps.get("budget", _EXPOSURE_TIME_BUDGET)
    started = clock()
    components = []
    findings = []
    label_redactions = []
    infos = []
    host_ips = {}
    ip_cache = {}
    reputation_results = []
    main_tls_probe = None
    archive_secret_originals = set()

    def note_component(category, host, ok, error=None,
                       notes=()):
        components.append({
            "category": category,
            "label": _EXPOSURE_CATEGORY_LABELS[category],
            "host": host, "ok": ok, "error": error,
            "notes": list(notes)})

    def over_budget():
        return clock() - started > budget

    budget_error = (f"تجاوز حدّ وقت التقرير ({budget} ثانية)")

    # ---------- host discovery ----------
    entries = None
    discovery_failed = False
    crtsh = deps.get("crtsh_entries", _crtsh_entries)
    try:
        entries = crtsh(domain)
    except Exception:
        entries = None
    if entries is None:
        discovery_failed = True
        hosts, wildcard = [domain], False
        note_component("discovery", domain, False,
                       "تعذّر الاستعلام من crt.sh")
    else:
        hosts, wildcard = exposure_select_hosts(domain, entries)
        note_component("discovery", domain, True)

    def add_finding(category, host, severity, title, source,
                    evidence, fix):
        findings.append({
            "category": category, "host": host,
            "severity": severity, "title": title,
            "source": source, "evidence": evidence or "",
            "fix": fix or ""})

    # ---------- per-host components ----------
    for host in hosts:
        # secrets (v12.8)
        if over_budget():
            note_component("secrets", host, False, budget_error)
        else:
            try:
                res = secrets_collect(
                    host, fetch=deps.get("secrets_fetch"))
            except Exception as exc:
                res = {"ok": False,
                       "error": type(exc).__name__}
            if not res.get("ok"):
                note_component("secrets", host, False,
                               "تعذّب جلب الصفحة الرئيسية")
            else:
                notes = []
                if res["failed"]:
                    notes.append(
                        f"تعذّر جلب {res['failed']} ملف JS — "
                        "نتيجة هذا المكوّن جزئية")
                note_component("secrets", host, True,
                               notes=notes)
                for item in res["findings"]:
                    src = item["source"]
                    if item.get("line"):
                        src += f" — السطر {item['line']}"
                    add_finding(
                        "secrets", host, item["severity"],
                        item["type"], src,
                        item["masked"], item["fix"])
        # exposed files (v12.12)
        if over_budget():
            note_component("exposed", host, False, budget_error)
        else:
            try:
                res = exposed_collect(
                    host, fetch=deps.get("exposed_fetch"))
            except Exception as exc:
                res = {"ok": False,
                       "error": type(exc).__name__}
            if not res.get("ok"):
                note_component("exposed", host, False,
                               "تعذّب قياس خطّ أساس المضيف")
            else:
                notes = []
                if res["failed"]:
                    notes.append(
                        f"تعذّر فحص {res['failed']} مساراً — "
                        "نتيجة هذا المكوّن جزئية")
                note_component("exposed", host, True,
                               notes=notes)
                for item in res["findings"]:
                    title = item["label"]
                    if item["verdict"] == "suspected":
                        title = "يُشتبه: " + title
                    add_finding(
                        "exposed", host, item["severity"],
                        title, item["path"], item["evidence"],
                        item["fix"])
        # headers / CORS / CSP (v12.10)
        if over_budget():
            note_component("headers", host, False, budget_error)
        else:
            try:
                res = headers_collect(
                    host, fetch=deps.get("headers_fetch"))
            except Exception as exc:
                res = {"ok": False,
                       "error": type(exc).__name__}
            if not res.get("ok"):
                note_component("headers", host, False,
                               "تعذّبت زيارة الصفحة")
            else:
                notes = [check["text"]
                         for check in res["result"]["findings"]
                         if check["severity"] == "⚠️"]
                note_component("headers", host, True,
                               notes=notes)
                for check in res["result"]["findings"]:
                    if check["severity"] in (
                            _SEV_HIGH, _SEV_MED, _SEV_LOW):
                        add_finding(
                            "headers", host, check["severity"],
                            check["text"],
                            "ردّ الصفحة الحقيقي ومجسّات CORS",
                            "", check["fix"])

        # host IP ownership / reputation (v12.15)
        if over_budget():
            note_component("hostip", host, False, budget_error)
        else:
            try:
                hi = host_ip_collect(
                    host, doh_query=deps.get("doh_query"),
                    ip_light=deps.get("ip_light"),
                    cache=ip_cache)
            except Exception as exc:
                hi = {"ok": False,
                      "error": type(exc).__name__}
            host_ips[host] = hi
            if not hi.get("ok"):
                note_component(
                    "hostip", host, False,
                    hi.get("error") or "تعذّبت ملكية العنوان")
            else:
                notes = []
                if hi.get("no_address"):
                    notes.append("لا يوجّه إلى أي عنوان حالياً")
                note_component("hostip", host, True,
                               notes=notes)
        # subdomain takeover (v12.15) — subdomains only
        if host != domain:
            if over_budget():
                note_component("takeover", host, False,
                               budget_error)
            else:
                try:
                    tk = takeover_collect(
                        host,
                        doh_query=deps.get("doh_query"),
                        fetch=deps.get("takeover_fetch"))
                except Exception as exc:
                    tk = {"ok": False,
                          "error": type(exc).__name__}
                if not tk.get("ok"):
                    note_component(
                        "takeover", host, False,
                        tk.get("error") or
                        "تعذّب فحص CNAME")
                else:
                    notes = []
                    if tk.get("probe_failed"):
                        notes.append(
                            "تعذّر مجسّ HTTP لتأكيد توقيع "
                            "«غير مُدّعى» — الحكم «معلّق» لهذا "
                            "السبب")
                    note_component("takeover", host, True,
                                   notes=notes)
                    if tk["verdict"] == "confirmed":
                        add_finding(
                            "takeover", host, _SEV_HIGH,
                            "نطاق فرعي قابل للاستيلاء — مؤكد "
                            f"({tk['provider']})",
                            f"CNAME → {tk['target']}",
                            "توقيع المزوّد «غير مُدّعى»: "
                            f"{tk['signature']}",
                            "احذف سجلّ CNAME المعلّق فوراً أو "
                            "أعد ربط الخدمة بحساب تملكه — أي "
                            "شخص يستطيع حجز الخدمة بنفس الاسم "
                            "ووراثة هذا النطاق الفرعي وثقة "
                            "زوّاره.")
                    elif tk["verdict"] == "dangling":
                        if tk.get("provider"):
                            title = ("سجلّ CNAME معلّق نحو "
                                     f"{tk['provider']} بلا "
                                     "تأكيد استيلاء")
                            fix = ("راجع هذا السجلّ: إن كانت "
                                   "الخدمة محذوفة فاحذف "
                                   "السجلّ فهو مرشّح استيلاء "
                                   "مستقبلي، وإن كانت قائمة "
                                   "فتحقّق أن الاسم ما زال "
                                   "مرتبطاً بحسابك.")
                        else:
                            title = ("سلسلة CNAME تنتهي باسم "
                                     "لا يُحلّ (سجلّ معلّق)")
                            fix = ("احذف سجلّ CNAME المعلّق "
                                   "أو صحّح هدفه — السجلّات "
                                   "المعلّقة تُنسى ثم تُستغَلّ.")
                        add_finding(
                            "takeover", host, _SEV_LOW, title,
                            f"CNAME → {tk['target']}", "", fix)

    # ---------- main-host-only components ----------
    host = domain
    # GitHub public leaks (v12.9)
    if over_budget():
        note_component("ghleaks", host, False, budget_error)
    else:
        try:
            gh_findings, gh_sources = ghleaks_collect(
                domain, sg_fetch=deps.get("gh_sg_fetch"),
                grep_fetch=deps.get("gh_grep_fetch"))
        except Exception:
            gh_findings, gh_sources = [], {}
        if not any((gh_sources or {}).values()):
            note_component("ghleaks", host, False,
                           "تعذّر الوصول إلى فهارس الكود العامة")
        else:
            notes = [f"المصدر {name} تعذّر — نتيجة هذا المكوّن "
                     "جزئية"
                     for name, ok in gh_sources.items() if not ok]
            note_component("ghleaks", host, True, notes=notes)
            plain_count = 0
            for item in gh_findings:
                if item["type"]:
                    where = f"{item['repo']} — {item['path']}"
                    if item["line"]:
                        where += f" — السطر {item['line']}"
                    add_finding(
                        "ghleaks", host, item["severity"],
                        item["type"], where, item["masked"],
                        item["fix"])
                else:
                    plain_count += 1
            if plain_count:
                infos.append(
                    f"🔎 {plain_count} ذِكراً للنطاق في كود عام "
                    "بلا نمط سرّي مطابق (تفاصيلها في بطاقة "
                    "/ghleaks)")
    # archive leaks (v12.13)
    if over_budget():
        note_component("archive", host, False, budget_error)
    else:
        try:
            res = archive_collect(
                domain,
                cdx_fetch=deps.get("archive_cdx_fetch"),
                avail_fetch=deps.get("archive_avail_fetch"),
                cap_fetch=deps.get("archive_cap_fetch"))
        except Exception as exc:
            res = {"ok": False, "error": type(exc).__name__}
        if not res.get("ok"):
            note_component("archive", host, False,
                           "تعذّر الوصول إلى أرشيف الإنترنت")
        else:
            notes = []
            if res["failed"]:
                notes.append(
                    f"تعذّر جلب {res['failed']} نسخة مؤرشفة — "
                    "نتيجة هذا المكوّن جزئية")
            if not res["selected"]:
                notes.append("لم يُعثر في الفهرس على ملفات "
                             "مؤرشفة مطابقة ضمن حدود البحث")
            if res.get("first_unknown"):
                notes.append(
                    f"تعذّر تحديد أول ظهور لـ"
                    f"{res['first_unknown']} نتيجة مؤرشفة — "
                    "تُعرض بلا تاريخ ولا يُخترع لها واحد")
            note_component("archive", host, True, notes=notes)
            archive_secret_originals.update(
                item["original"] for item in res["findings"])
            for item in res["findings"]:
                src = (f"{item['original']} — نسخة "
                       f"{_archive_fmt_date(item['ts'])} — "
                       f"السطر {item['line']}")
                if item.get("first_seen"):
                    src += (f" — أول ظهور علني معروف: "
                            f"{item['first_seen']} "
                            f"({item['age']})")
                add_finding(
                    "archive", host, item["severity"],
                    item["type"], src,
                    item["masked"], item["fix"])
    # TLS deep measurement (v12.6)
    if over_budget():
        note_component("tls", host, False, budget_error)
    else:
        tls_fn = deps.get("tls_probe", tls_probe)
        try:
            probe = tls_fn(host)
            main_tls_probe = probe
            tls_found = tls_exposure_findings(probe)
        except Exception:
            tls_found = None
        if tls_found is None:
            note_component("tls", host, False,
                           "تعذّب قياس TLS (المصافحة الأساسية)")
        else:
            note_component("tls", host, True)
            for item in tls_found:
                add_finding("tls", host, item["severity"],
                            item["text"], "مصافحات TLS مقاسة",
                            "", item["fix"])
    # tech fingerprint (v12.6)
    if over_budget():
        note_component("tech", host, False, budget_error)
    else:
        tech_fn = deps.get("tech_fetch", _tech_fetch)
        try:
            fetched = tech_fn("https://" + host)
            detected = tech_detect(fetched)
        except Exception:
            detected = None
        if detected is None:
            note_component("tech", host, False,
                           "تعذّبت زيارة الصفحة")
        else:
            note_component("tech", host, True)
            for item in detected:
                infos.append(
                    f"👆 {item['name']}: {item['detail']} "
                    f"[{item['evidence']}]")
    # email audit (v12.5)
    if over_budget():
        note_component("email", host, False, budget_error)
    else:
        email_fn = deps.get("email_data", email_audit_data)
        try:
            audit = email_fn(domain)
            derived = email_exposure_findings(audit)
        except Exception:
            derived = None
        if derived is None:
            note_component("email", host, False,
                           "تعذّرت استعلامات DNS للبريد")
        else:
            mail_found, mail_notes = derived
            note_component("email", host, True,
                           notes=mail_notes)
            for item in mail_found:
                add_finding("email", host, item["severity"],
                            item["text"], "سجلات DNS العامة",
                            "", item["fix"])

    # dangling MX (v12.35, main domain): an MX host
    # that does not exist or resolves nowhere loses
    # the domain's mail — and a dead provider name
    # may be re-registerable by a stranger. Rides the
    # email category; a failed MX lookup fails the
    # component by name, never a verdict.
    if over_budget():
        note_component("dnsmx", host, False, budget_error)
    else:
        doh_raw_fn = deps.get("doh_raw")
        if doh_raw_fn is None and deps.get("doh_query"):
            doh_raw_fn = _doh_raw_from_plain(
                deps["doh_query"])
        try:
            mxres = dangling_mx_collect(domain,
                                        doh=doh_raw_fn)
        except Exception as exc:
            mxres = {"ok": False,
                     "error": type(exc).__name__}
        if not mxres.get("ok"):
            note_component("dnsmx", host, False,
                           "تعذّرت استعلامات DNS لسجلات MX")
        else:
            mxnotes = []
            if mxres["null_mx"]:
                mxnotes.append(
                    "النطاق يعلن Null MX — لا يستقبل "
                    "بريداً بقراره (RFC 7505)، لا نتيجة")
            elif not mxres["records"]:
                mxnotes.append(
                    "لا سجلات MX — النطاق لا يستقبل بريداً")
            if mxres["unknown"]:
                mxnotes.append(
                    f"تعذّر التحقق من حلّ "
                    f"{len(mxres['unknown'])} مضيف MX — "
                    "لم يُحكَم عليهم")
            note_component("dnsmx", host, True,
                           notes=mxnotes)
            for item in mxres["dangling"]:
                if item["reason"] == "nxdomain":
                    evidence = (f"استعلام DNS عن "
                                f"{item['host']} أعاد "
                                "NXDOMAIN — الاسم غير "
                                "موجود أصلاً")
                else:
                    evidence = (f"استعلاما A/AAAA عن "
                                f"{item['host']} بلا أي "
                                "عنوان — الاسم لا يحلّ "
                                "إلى خادم")
                add_finding(
                    "email", host, _SEV_HIGH,
                    f"سجل MX معلّق: {item['host']} "
                    "لا يستقبل بريد النطاق",
                    "سجلات MX العامة عبر DNS-over-HTTPS",
                    evidence,
                    "احذف سجلّ MX المعلّق أو صحّح هدفه "
                    "إلى خادم بريد يعمل وتملكه — البريد "
                    "الوارد إلى نطاقك يضيع الآن، وإن كان "
                    "الاسم عند مزوّد أُنهيت خدمته فقد "
                    "يستطيع غيرك حجزه واستقبال بريد "
                    "النطاق.")

    # error leak (v12.18, main host only)
    if over_budget():
        note_component("errors", host, False, budget_error)
    else:
        try:
            eres = errors_collect(
                host, fetch=deps.get("errors_fetch"))
        except Exception as exc:
            eres = {"ok": False,
                    "text": type(exc).__name__}
        if not eres.get("ok"):
            note_component("errors", host, False,
                           "تعذّبت مجسّات الأخطاء")
        else:
            enotes = []
            failed_probes = [p for p in eres["probes"]
                             if p["status"] is None]
            if failed_probes:
                enotes.append(
                    f"تعذّر جلب {len(failed_probes)} من "
                    "المجسّات — نتيجة هذا المكوّن جزئية")
            if eres["spa"]:
                enotes.append(
                    "الموقع يردّ بصفحته الرئيسية لأي مسار "
                    "(SPA) — وُقّع ما فيها مرة واحدة")
            note_component("errors", host, True, notes=enotes)
            for item in eres["findings"]:
                add_finding(
                    "errors", host, item["severity"],
                    item["type"],
                    f"مجسّ «{item['source']}» — "
                    f"{eres['base']}",
                    item["evidence"], item["fix"])

    # cloud buckets (v12.24, main domain only): candidate
    # names are derived from the DOMAIN, not per host.
    if over_budget():
        note_component("buckets", host, False, budget_error)
    else:
        try:
            bres = buckets_collect(
                domain, fetch=deps.get("buckets_fetch"))
        except Exception as exc:
            bres = {"ok": False,
                    "error": type(exc).__name__}
        if not bres.get("ok"):
            note_component("buckets", host, False,
                           "تعذّبت مجسّات الدلاء")
        else:
            bnotes = []
            if bres["counts"].get("unknown"):
                bnotes.append(
                    f"تعذّر الحكم على "
                    f"{bres['counts']['unknown']} مجسّاً — "
                    "نتيجة هذا المكوّن جزئية")
            total_probes = sum(bres["checked"].values())
            bnotes.append(
                f"فُحص {total_probes} مجسّاً لأسماء مشتقة "
                f"من «{bres['label']}» على S3 وGCS وAzure")
            note_component("buckets", host, True,
                           notes=bnotes)
            for item in bres["results"]:
                if item["status"] == "listable":
                    add_finding(
                        "buckets", host, _SEV_HIGH,
                        f"دلو تخزين مفتوح الإدراج علناً "
                        f"({item['platform']})",
                        item["name"],
                        f"ملفات ظاهرة في أول صفحة إدراج: "
                        f"{item['count']} (أسماء الملفات لا "
                        "تُعرض أبداً)",
                        _BUCKETS_FIX_PUBLIC)
                elif item["status"] in ("private", "exists"):
                    infos.append(
                        f"🪣 {item['platform']}: "
                        f"«{item['name']}» موجود ومغلق — "
                        "معلومة فقط")

    # API map (v12.29, main host only): endpoints mined
    # from the code the site itself serves — discovery
    # only, no endpoint is ever requested. Tagged
    # endpoints ride as INFO findings («يستحق المراجعة»,
    # deduct 0): a review hint, never a vulnerability.
    if over_budget():
        note_component("apimap", host, False, budget_error)
    else:
        try:
            ares = apimap_collect(
                domain,
                fetch=deps.get("apimap_fetch")
                or deps.get("secrets_fetch"))
        except Exception as exc:
            ares = {"ok": False,
                    "error": type(exc).__name__}
        if not ares.get("ok"):
            note_component("apimap", host, False,
                           "تعذّبت زيارة الصفحة")
        else:
            anotes = [
                f"اكتُشفت {len(ares['endpoints'])} نقطة "
                f"نهاية فريدة في الكود المنشور "
                f"({ares['tagged']} موسومة «يستحق "
                "المراجعة») — اكتشاف فقط، لم تُطلب أي "
                "نقطة ولم يُختبر سلوكها"]
            if ares["failed"]:
                anotes.append(
                    f"تعذّر جلب {ares['failed']} ملف JS — "
                    "نتيجة هذا المكوّن جزئية")
            note_component("apimap", host, True,
                           notes=anotes)
            for item in ares["endpoints"]:
                if item["tags"]:
                    add_finding(
                        "apimap", host, _SEV_INFO,
                        "نقطة API موسومة: " + item["path"],
                        "الكود المنشور (خريطة API)",
                        "وسوم: " + "، ".join(item["tags"]),
                        "راجع أن هذه النقطة محمية بمصادقة "
                        "وتفويض مناسبين قبل الاعتماد عليها "
                        "— الوسم تنبيه مراجعة بالاسم فقط، "
                        "لا حكم ثغرة.")

    # zombie APIs (v12.39, main host only): older API
    # generations discovered by the map whose roots
    # still answer. Liveness rides LOW — a maintenance
    # fact, never a vulnerability.
    if over_budget():
        note_component("zombie", host, False, budget_error)
    else:
        try:
            zres = zombie_collect(
                domain,
                fetch=deps.get("apimap_fetch")
                or deps.get("secrets_fetch"))
        except Exception as exc:
            zres = {"ok": False,
                    "error": type(exc).__name__}
        if not zres.get("ok"):
            note_component("zombie", host, False,
                           "تعذّبت زيارة الصفحة لخريطة API")
        else:
            znotes = []
            if not zres["multi"]:
                znotes.append(
                    "لا أجيال متعددة لواجهات API في "
                    "الكود المنشور")
            unknown = [p for p in zres["probes"]
                       if p["state"] == "unknown"]
            if unknown:
                znotes.append(
                    f"تعذّر قياس {len(unknown)} جذر "
                    "إصدار قديم — لم يُحكم عليه")
            note_component("zombie", host, True,
                           notes=znotes)
            for p in zres["zombies"]:
                add_finding(
                    "zombie", host, _SEV_LOW,
                    f"واجهة API قديمة ما زالت حية: "
                    f"{p['root']} (الأحدث v{p['newest']})",
                    "خريطة API + مجسّ جذر الإصدار",
                    f"GET {p['root']} أجاب HTTP "
                    f"{p['status']} بينما الكود المنشور "
                    f"يستخدم v{p['newest']}",
                    _ZOMBIE_FIX)

    # weak twins (v12.30, main domain): CT siblings with
    # non-production names, header-posture comparison
    # against the production host. Reuses the entries
    # already fetched for discovery — no second crt.sh
    # query. Suite differences ride LOW; auth-signal-only
    # differences and silent twins ride as INFO/notes.
    if over_budget():
        note_component("twins", host, False, budget_error)
    elif discovery_failed:
        note_component("twins", host, False,
                       "تعذّر الاستعلام من crt.sh")
    else:
        try:
            tres = twins_collect(
                domain,
                crtsh_entries=lambda d: entries,
                fetch=deps.get("headers_fetch"))
        except Exception as exc:
            tres = {"ok": False,
                    "error": type(exc).__name__}
        if not tres.get("ok"):
            note_component("twins", host, False,
                           "تعذّبت زيارة المضيف الإنتاجي")
        else:
            tnotes = [
                f"وُجد {tres['twins_total']} توأم بأسماء "
                "غير إنتاجية في سجلّات الشهادات"]
            silent = [t for t in tres["twins"]
                      if not t["reachable"]]
            for t in silent:
                tnotes.append(
                    f"التوأم {t['host']}: موجود في "
                    "الشهادات، لا يردّ حالياً")
            note_component("twins", host, True,
                           notes=tnotes)
            for t in tres["twins"]:
                if not t["reachable"] or not t["diffs"]:
                    continue
                suite_missing = [d["label"]
                                 for d in t["diffs"]
                                 if d["kind"] == "suite"]
                detail = "؛ ".join(d["text"]
                                   for d in t["diffs"])
                if suite_missing:
                    add_finding(
                        "twins", host, _SEV_LOW,
                        f"توأم بحماية أضعف من الإنتاجي: "
                        f"{t['host']}",
                        "مقارنة ترويسات الصفحة الرئيسية",
                        detail,
                        "راجع نشر هذا التوأم علناً: بيئة "
                        "غير إنتاجية مكشوفة يجب أن تحمل "
                        "حماية الإنتاج نفسها على الأقل أو "
                        "تُقيَّد بمصادقة/شبكة خاصة.")
                else:
                    add_finding(
                        "twins", host, _SEV_INFO,
                        f"توأم يختلف عن الإنتاجي في إشارات "
                        f"الباب: {t['host']}",
                        "مقارنة ترويسات الصفحة الرئيسية",
                        detail,
                        "راجع اختلاف إشارات المصادقة/"
                        "الجلسة بين التوأم والإنتاجي.")

    # known CVEs (v12.31, main host only): OSV
    # range-confirmed findings for fingerprinted
    # versions ride by their published severity (KEV-
    # listed ones always HIGH — exploited in the wild);
    # KEV name-only matches ride INFO, labeled as such.
    if over_budget():
        note_component("cve", host, False, budget_error)
    else:
        try:
            cres = cve_collect(
                domain,
                tech_fetch=deps.get("tech_fetch"),
                osv_query=deps.get("osv_fetch"),
                kev_fetch=deps.get("kev_fetch"))
        except Exception as exc:
            cres = {"ok": False,
                    "error": type(exc).__name__}
        if not cres.get("ok"):
            note_component("cve", host, False,
                           "تعذّبت زيارة الصفحة")
        else:
            cnotes = []
            if cres["sources"]["osv"] is False:
                cnotes.append("تعذّر الوصول إلى OSV — "
                              "نتائج OSV غائبة من هذا "
                              "المكوّن")
            if cres["sources"]["kev"] is False:
                cnotes.append("تعذّر الوصول إلى قائمة "
                              "CISA KEV")
            if not cres["products"]:
                cnotes.append("لا بصمات منتجات قابلة "
                              "للمطابقة في هذه الزيارة")
            note_component("cve", host, True, notes=cnotes)
            for item in cres["confirmed"]:
                if item["kev"] or item["severity"] in (
                        "حرجة", "عالية"):
                    sev = _SEV_HIGH
                elif item["severity"] == "متوسطة":
                    sev = _SEV_MED
                elif item["severity"] == "منخفضة":
                    sev = _SEV_LOW
                else:
                    sev = _SEV_MED
                title = item["id"]
                if item["cve"] and \
                        item["cve"] != item["id"]:
                    title += f" ({item['cve']})"
                title += (f" — {item['product']} "
                          f"{item['version']}")
                if item["kev"]:
                    title += " — في KEV (مستغَلة فعلياً)"
                evidence = item["summary"]
                if item["severity"]:
                    evidence = (f"الخطورة المنشورة: "
                                f"{item['severity']}"
                                + (f" — {evidence}"
                                   if evidence else ""))
                fix = (f"رقِّ {item['product']} إلى "
                       f"{item['fixed']} أو أحدث — إصدار "
                       "أصلح هذه الثغرة."
                       if item["fixed"] else
                       f"رقِّ {item['product']} إلى أحدث "
                       "إصدار مصحّح.")
                add_finding(
                    "cve", host, sev, title,
                    "بصمة التقنيات + OSV (تحقّق نطاق "
                    "محلي)", evidence, fix)
            for item in cres["name_only"]:
                add_finding(
                    "cve", host, _SEV_INFO,
                    f"مطابقة اسم فقط في KEV: {item['cve']} "
                    f"({item['kev_product']})",
                    "قائمة CISA KEV",
                    f"بصمتك: {item['product']} — القائمة "
                    "بلا نطاقات إصدارات",
                    "تحقق يدوياً إن كان إصدارك داخل "
                    "النطاق المتأثّر في إشعار الثغرة "
                    "الأصلي.")

    # DNS TXT secrets + certificate expiry (v12.15)
    if over_budget():
        note_component("dnssec", host, False, budget_error)
    else:
        doh_txt_fn = deps.get("doh_txt", _doh_txt)
        cert_light_fn = deps.get("cert_light", _cert_light)
        dns_notes = []
        txt_answered = False
        expiry_answered = False
        seen_vendors = set()
        txt_hosts_done = 0
        for h in hosts:
            if over_budget():
                dns_notes.append(
                    "تجاوز حدّ الوقت — لم تُفحص سجلّات TXT "
                    "لبقية المضيفات")
                break
            try:
                txts = doh_txt_fn(h)
            except Exception:
                txts = None
            if txts is None:
                dns_notes.append(
                    f"تعذّرت سجلّات TXT لـ{h} (فشل مصدر DNS)")
                continue
            txt_answered = True
            txt_hosts_done += 1
            for value in txts:
                kind, vendor = _txt_classify(value)
                if kind == "mail":
                    continue
                if kind == "verification":
                    if (h, vendor) not in seen_vendors:
                        seen_vendors.add((h, vendor))
                        infos.append(
                            f"🔤 {h}: رمز تحقق ملكية ({vendor}) "
                            "في سجلّ TXT — ليس سرّاً")
                    continue
                for found in secrets_scan_text(
                        value, f"TXT {h}"):
                    add_finding(
                        "secrets", h, found["severity"],
                        found["type"], f"سجلّ TXT في {h}",
                        found["masked"], found["fix"])
        main_cert = (main_tls_probe or {}).get("cert")
        if main_cert and main_cert.get("days_left") is not None:
            expiry_answered = True
            ef = cert_expiry_finding(
                main_cert["days_left"], include_expired=False)
            if ef:
                add_finding("tls", host, ef[0], ef[1],
                            "شهادة TLS المقاسة في هذا التقرير",
                            "", ef[2])
        elif not (main_tls_probe and
                  main_tls_probe.get("default", {}).get("ok")):
            dns_notes.append(
                "انتهاء شهادة المضيف الرئيسي: لم تُقرأ (قياس "
                "TLS نفسه متعذّر أو بلا شهادة مقروءة)")
        for h in hosts[1:]:
            if over_budget():
                dns_notes.append(
                    "تجاوز حدّ الوقت — لم تُفحص شهادات بقية "
                    "المضيفات")
                break
            try:
                cert = cert_light_fn(h)
            except Exception:
                cert = None
            if not cert or cert.get("days_left") is None:
                dns_notes.append(
                    f"انتهاء شهادة {h}: تعذّرت قراءتها")
                continue
            expiry_answered = True
            ef = cert_expiry_finding(
                cert["days_left"], include_expired=True)
            if ef:
                add_finding("tls", h, ef[0], ef[1],
                            "شهادة TLS (مصافحة خفيفة واحدة)",
                            "", ef[2])
        if not txt_answered and not expiry_answered:
            note_component(
                "dnssec", host, False,
                "تعذّرت سجلّات TXT وقراءة الشهادات معاً")
        else:
            if not txt_answered:
                dns_notes.append(
                    "سجلّات TXT: تعذّرت لكل المضيفات — هذا "
                    "الجزء مستبعد")
            note_component("dnssec", host, True,
                           notes=dns_notes)
    # hostname-label secrets (v12.19): pure local scan of
    # the discovered names themselves — no network at all.
    if over_budget():
        note_component("hostnames", domain, False,
                       budget_error)
    else:
        note_component("hostnames", domain, True)
        infos.append(
            "🏷️ فُحصت أسماء المضيفات نفسها بحثاً عن أسرار "
            "مضمّنة في وسومها — الأسماء علنية في سجلّات "
            "الشهادات، فأي اعتماد داخل اسم مضيف مكشوف "
            "للعالم بحكم البناء، والوسم المطابق لا يظهر "
            "إلا مقنّعاً.")
        raw_names = exposure_raw_names(domain, entries)
        for h in hosts:
            scan_name = raw_names.get(h, h)
            for item in hostname_label_findings(scan_name):
                idx = item["label_index"]
                for form in {h.split(".")[idx],
                             scan_name.split(".")[idx]}:
                    pair = (form, _mask_secret(form))
                    if pair not in label_redactions:
                        label_redactions.append(pair)
                add_finding(
                    "secrets", item["host"], item["severity"],
                    item["type"],
                    "وسم اسم مضيف (سجلّات الشهادات)",
                    item["evidence"], item["fix"])

    # internal names in certificates (v12.35): names
    # the domain's public certificates publish that
    # carry internal markers — public CT data the
    # owner may not know is public. Pure screening of
    # the entries already fetched; no network.
    if over_budget():
        note_component("certnames", domain, False,
                       budget_error)
    elif discovery_failed:
        note_component("certnames", domain, False,
                       "تعذّر الاستعلام من crt.sh")
    else:
        inames = internal_cert_names(entries)
        cnotes = []
        if inames:
            cnotes.append(
                f"وُجد {len(inames)} اسماً بعلامات "
                "داخلية في سجلّات الشهادات العامة")
        note_component("certnames", domain, True,
                       notes=cnotes)
        if inames:
            shown = "، ".join(inames[:15])
            if len(inames) > 15:
                shown += f" — و{len(inames) - 15} أخرى"
            add_finding(
                "certnames", domain, _SEV_LOW,
                "أسماء داخلية مكشوفة في شهادات عامة",
                "سجلّات الشهادات (crt.sh)",
                f"الأسماء: {shown}",
                "راجع إصدار الشهادات: أسماء داخلية "
                "(intranet/vpn/gitlab…) في شهادات عامة "
                "تُفهرس في سجلّات الشفافية ويراها أي "
                "شخص — أبقِ الشهادات الداخلية على جهة "
                "إصدار داخلية، واعتبر أي نظام بهذه "
                "الأسماء معروفاً للمهاجمين.")

    # DNS shadows (v12.40): ghost hosts, dangling
    # CNAME targets and private addresses in public
    # DNS — over ALL certificated names (<=25), not
    # just the <=9 probed hosts. Entries already
    # fetched; no second crt.sh query. Distinct from
    # takeover (v12.15): existence, not claimedness.
    if over_budget():
        note_component("shadows", domain, False,
                       budget_error)
    elif discovery_failed:
        note_component("shadows", domain, False,
                       "تعذّر الاستعلام من crt.sh")
    else:
        doh_raw_fn = deps.get("doh_raw")
        if doh_raw_fn is None and deps.get("doh_query"):
            doh_raw_fn = _doh_raw_from_plain(
                deps["doh_query"])
        try:
            sres = shadows_collect(domain, doh=doh_raw_fn,
                                   entries=entries)
        except Exception as exc:
            sres = {"ok": False,
                    "error": type(exc).__name__}
        if not sres.get("ok"):
            note_component("shadows", domain, False,
                           "تعذّرت استعلامات DNS للظلال")
        else:
            snotes = [
                f"فُحص {len(sres['checked'])} اسماً من "
                f"الشهادات (من {sres['names_total']})"]
            if sres["unknown"]:
                snotes.append(
                    f"تعذّر التحقق من {sres['unknown']} "
                    "قياساً — لم يُحكم به")
            if sres["unchecked"]:
                snotes.append(
                    f"{sres['unchecked']} اسماً فوق حدّ "
                    "فحص الظلال — لم يُفحص")
            note_component("shadows", domain, True,
                           notes=snotes)
            if sres["ghosts"]:
                shown = "، ".join(
                    sres["ghosts"][:15])
                if len(sres["ghosts"]) > 15:
                    shown += (f" — و{len(sres['ghosts']) - 15}"
                              " أخرى")
                add_finding(
                    "shadows", domain, _SEV_LOW,
                    "مضيفات شبح: أسماء في الشهادات لا "
                    "تحلّ في DNS",
                    "سجلّات الشهادات + DNS-over-HTTPS",
                    f"الأسماء: {shown}",
                    "نظّف دورة حياة الأسماء: أسماء ميتة "
                    "ما زالت في شهاداتك وسجلّاتك ترسم "
                    "خريطة بنية هجرتها لأي قارئ — احذف "
                    "سجلّاتها ووثّق ما أبقيته عمداً.")
            for item in sres["dangling"][:10]:
                reason = ("NXDOMAIN — الاسم غير موجود "
                          "أصلاً"
                          if item["reason"] == "nxdomain"
                          else "الهدف لا يحلّ إلى أي "
                               "عنوان")
                add_finding(
                    "shadows", domain, _SEV_MED,
                    f"سجل CNAME معلّق: {item['name']} "
                    f"← {item['target']}",
                    "سجلات DNS العامة عبر "
                    "DNS-over-HTTPS",
                    f"الهدف {item['target']}: {reason}",
                    "احذف السجلّ المعلّق أو صحّح هدفه "
                    "إلى خدمة تملكها وتعمل — الاسم يخدم "
                    "لا شيء اليوم، وهدفاً غير موجود قد "
                    "يحجزه غيرك غداً فيرث ثقة الاسم.")
            for item in sres["private"][:10]:
                add_finding(
                    "shadows", domain, _SEV_LOW,
                    f"DNS عام يجيب بعنوان خاص: "
                    f"{item['name']}",
                    "سجلات DNS العامة عبر "
                    "DNS-over-HTTPS",
                    "العناوين: " + "، ".join(item["ips"]),
                    "انقل هذه الأسماء إلى DNS داخلي "
                    "(split-horizon) أو احذفها من العام "
                    "— العناوين الداخلية المنشورة ترسم "
                    "خريطة شبكتك الداخلية لأي قارئ.")

    # undead archive (v12.41): sensitive archived
    # pages whose live URL is gone (404/410 today).
    # Existence only — content stays the archive
    # component's job; its secret findings cross-
    # reference here by original URL.
    if over_budget():
        note_component("undead", host, False, budget_error)
    else:
        try:
            ures = undead_collect(
                domain,
                cdx_fetch=deps.get("archive_cdx_fetch"),
                live_fetch=deps.get("secrets_fetch"),
                secret_originals=archive_secret_originals)
        except Exception as exc:
            ures = {"ok": False,
                    "error": type(exc).__name__}
        if not ures.get("ok"):
            note_component("undead", host, False,
                           "تعذّر الوصول إلى أرشيف "
                           "الإنترنت")
        else:
            unotes = []
            if not ures["candidates"]:
                unotes.append(
                    "لا روابط مؤرشفة حسّاسة النوع في "
                    "الفهرس ضمن حدود البحث")
            if ures["unknown"]:
                unotes.append(
                    f"تعذّر التحقق من {ures['unknown']} "
                    "رابطاً مؤرشفاً — لم يُحكم عليه")
            if ures["unchecked"]:
                unotes.append(
                    f"{ures['unchecked']} رابطاً فوق حدّ "
                    "الفحص — لم يُفحص")
            note_component("undead", host, True,
                           notes=unotes)
            for item in ures["undead"]:
                evidence = (
                    f"آخر نسخة مؤرشفة معروفة: "
                    f"{_archive_fmt_date(item['ts'])} — "
                    "الرابط الحيّ يجيب 404/410 اليوم")
                if item["secret_ref"]:
                    evidence += (
                        " — سبق رصد سرّ في نسختها "
                        "المؤرشفة (قسم تسرّب الأرشيف)")
                add_finding(
                    "undead", host, _SEV_MED,
                    "صفحة ماتت حيّة وبقيت مؤرشفة: "
                    + item["kind"],
                    item["original"], evidence,
                    _UNDEAD_FIX)

    # domain blocklist reputation (v12.15)
    if over_budget():
        note_component("reputation", host, False,
                       budget_error)
    else:
        try:
            rep = domain_blocklists_collect(
                domain, doh_query=deps.get("doh_query"))
        except Exception:
            rep = {"ok": False, "results": []}
        reputation_results = rep.get("results") or []
        if not rep.get("ok"):
            note_component(
                "reputation", host, False,
                "كل قوائم الحظر رفضت أو تعذّرت عبر المحلّل "
                "العام — لا حكم سمعة")
        else:
            note_component("reputation", host, True)
            for item in reputation_results:
                if item["state"] == "listed":
                    add_finding(
                        "reputation", host, _SEV_HIGH,
                        "النطاق مدرج في قائمة حظر: "
                        f"{item['label']}",
                        f"استعلام {item['label']} عبر "
                        "DNS-over-HTTPS",
                        item["detail"],
                        "عالج سبب الإدراج أولاً (سبام أو "
                        "تصيّد أو اختراق) ثم اطلب الإزالة من "
                        "موقع القائمة — الإدراج يدمّر وصول "
                        "البريد وسمعة النطاق.")

    # ---------- aggregation ----------
    seen = set()
    unique = []
    for item in findings:
        key = (item["category"], item["host"], item["title"],
               item["evidence"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    findings = unique
    findings.sort(key=lambda f: (
        _SEV_RANK[f["severity"]],
        _EXPOSURE_CATEGORY_LABELS[f["category"]], f["host"],
        f["title"]))
    failed_components = [c for c in components if not c["ok"]]
    partial = bool(failed_components)
    score, per_cat = exposure_score(findings)
    by_ip = {}
    for h, hi in host_ips.items():
        if hi.get("ip"):
            by_ip.setdefault(hi["ip"], []).append(h)
    for h, hi in host_ips.items():
        if hi.get("ip"):
            hi["shared_with"] = [x for x in by_ip[hi["ip"]]
                                 if x != h]
    clean_hosts = []
    for host in hosts:
        host_comps = [c for c in components
                      if c["host"] == host and c["category"] in
                      ("secrets", "exposed", "headers")]
        if len(host_comps) == 3 and all(
                c["ok"] for c in host_comps) and not any(
                f["host"] == host and f["category"] in
                ("secrets", "exposed", "headers", "takeover",
                 "tls") and
                f["severity"] in (_SEV_HIGH, _SEV_MED, _SEV_LOW)
                for f in findings):
            clean_hosts.append(host)
    return {"domain": domain, "hosts": hosts,
            "wildcard": wildcard,
            "discovery_failed": discovery_failed,
            "components": components,
            "failed_components": failed_components,
            "findings": findings, "infos": infos,
            "host_ips": host_ips,
            "reputation": reputation_results,
            "label_redactions": label_redactions,
            "clean_hosts": clean_hosts, "score": score,
            "per_category": per_cat, "partial": partial,
            "elapsed": int(clock() - started)}


def exposure_report(text, deps=None):
    """Unified exposure report card: the whole leak/exposure
    family over one domain and its certificate-transparency
    subdomains, one score, severity-ordered, honest about
    every failure by name."""
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or ""
    try:
        domain = validate_host(raw)
    except ValueError as exc:
        return f"❌ {exc}"
    data = exposure_build(domain, deps=deps)
    lines = [f"🛡️ تقرير الانكشاف الشامل — {domain}"]
    lines.append(f"  المضيفات المفحوصة: {len(data['hosts'])} — "
                 + "، ".join(data["hosts"]))
    if data["wildcard"]:
        lines.append("  ⚠️ توجد شهادة Wildcard (*."
                     f"{domain}) — قد توجد نطاقات فرعية غير "
                     "مكتشفة من السجلّات.")
    done = sum(1 for c in data["components"] if c["ok"])
    lines.append(f"  المكوّنات: اكتمل {done} من "
                 f"{len(data['components'])}")
    lines.append(f"  زمن التنفيذ: {data['elapsed']} ثانية")
    score_line = (f"  درجة الانكشاف: {data['score']}/100 — "
                  f"{_exposure_band(data['score'])}")
    if data["partial"]:
        score_line += " (من المكوّنات المكتملة فقط)"
    lines.append(score_line)
    scored = [f for f in data["findings"]
              if f["severity"] in (_SEV_HIGH, _SEV_MED,
                                   _SEV_LOW)]
    info_findings = [f for f in data["findings"]
                     if f["severity"] == _SEV_INFO]
    if not scored and not info_findings:
        lines.append("\n✅ لا نتائج انكشاف في المكوّنات "
                     "المكتملة.")
    for sev in (_SEV_HIGH, _SEV_MED, _SEV_LOW):
        group = [f for f in scored if f["severity"] == sev]
        if not group:
            continue
        lines.append(f"\n{sev} — {len(group)} نتيجة:")
        for item in group:
            lines.append(
                f"\n{item['severity']} — {item['title']} "
                f"[{_EXPOSURE_CATEGORY_LABELS[item['category']]}]")
            lines.append(f"  المضيف: {item['host']} · "
                         f"المصدر: {item['source']}")
            if item["evidence"]:
                lines.append(f"  الدليل (مقنّع): "
                             f"{item['evidence']}")
            if item["fix"]:
                lines.append(f"  الإصلاح: {item['fix']}")
    if info_findings or data["infos"]:
        lines.append(f"\n{_SEV_INFO} — معلومات:")
        for item in info_findings:
            lines.append(
                f"  • {item['title']} — {item['host']} · "
                f"{item['source']}: {item['evidence']}")
        for info in data["infos"]:
            lines.append(f"  • {info}")
    if data.get("host_ips"):
        lines.append("\n🧭 ملكية المضيفات وسمعة عناوينها "
                     "(العنوان الأول لكل مضيف):")
        for h in data["hosts"]:
            hi = data["host_ips"].get(h)
            if hi is None:
                continue
            if not hi.get("ok"):
                lines.append(
                    f"  • {h}: تعذّر — "
                    f"{hi.get('error') or 'فشل الاستعلام'}")
                continue
            if hi.get("no_address"):
                lines.append(
                    f"  • {h}: لا يوجّه إلى أي عنوان حالياً")
                continue
            light = hi.get("light") or {}
            parts = [f"العنوان {hi['ip']}"]
            if light.get("owner"):
                parts.append(f"المالك: {light['owner']}")
            if light.get("asn"):
                parts.append(light["asn"])
            if light.get("kind"):
                parts.append(f"النوع: {light['kind']}")
            if light.get("hits"):
                parts.append(
                    "🔴 مدرج في قوائم تهديد: " +
                    "؛ ".join(light["hits"]))
            elif light.get("checked"):
                parts.append(
                    "غير مدرج في قوائم التهديد المفحوصة "
                    f"({len(light['checked'])})")
            if light.get("agree") is True:
                parts.append("تطابق مصدرا المالك/الموقع")
            elif light.get("agree") is False:
                parts.append("⚠️ تباين بين مصدري المالك")
            line = f"  • {h}: " + " · ".join(parts)
            if hi.get("shared_with"):
                line += (" · العنوان مشترك مع: " +
                         "، ".join(hi["shared_with"]))
            lines.append(line)
    if data.get("reputation"):
        lines.append("\n🚦 سمعة النطاق في قوائم الحظر "
                     "(استعلامات DNS حقيقية عبر DoH):")
        for item in data["reputation"]:
            if item["state"] == "listed":
                lines.append(
                    f"  🔴 {item['label']}: مُدرج — "
                    f"{item['detail']}")
            elif item["state"] == "clean":
                lines.append(
                    f"  ✅ {item['label']}: غير مدرج")
            else:
                lines.append(
                    f"  ⚠️ {item['label']}: تعذّر الاستعلام "
                    f"— {item['detail']}")
    if data["clean_hosts"]:
        lines.append("\n✅ مضيفات نظيفة (مكوّناتها الثلاثة "
                     "اكتملت بلا نتائج):")
        for host in data["clean_hosts"]:
            lines.append(f"  • {host}")
    notes = [(c, n) for c in data["components"]
             for n in c["notes"]]
    if notes:
        lines.append("\n⚠️ ملاحظات جزئية (معلنة، لا تُخفى):")
        for comp, note in notes:
            lines.append(f"  • {comp['label']} — "
                         f"{comp['host']}: {note}")
    if data["failed_components"]:
        lines.append("\n❌ مكوّنات تعذّرت — مستبعدة من الدرجة "
                     "ومذكورة باسمها:")
        for comp in data["failed_components"]:
            lines.append(f"  • {comp['label']} — "
                         f"{comp['host']}: {comp['error']}")
    plan = exposure_fix_plan(data["findings"])
    if plan:
        lines.append("\n🧾 خطة الإصلاح المرتبة "
                     "(الترتيب: الخطورة أولاً، ثم الجهد "
                     "الأقل — والجهد تقدير بقاعدة معلنة "
                     "لكل نوع نتيجة، لا قياس لوقت أي "
                     "فريق):")
        for i, row in enumerate(plan[:_FIX_PLAN_MAX], 1):
            lines.append(
                f"  {i}. {row['severity']} "
                f"{row['title']} — {row['host']} · "
                f"الجهد التقديري: {row['effort']} "
                "(تقدير)")
        extra = len(plan) - _FIX_PLAN_MAX
        if extra > 0:
            lines.append(f"  …و{extra} نتيجة أخرى "
                         "تُرتَّب بنفس القاعدة.")
    lines.append(
        "\nملاحظة: درجة الانكشاف بقواعد معلنة: تبدأ من 100، "
        "وكل نتيجة 🔴 تخصم 10 و🟠 تخصم 5 و🟡 تخصم 2 "
        "(المعلوماتية 🔵 لا تخصم)، بسقوف لكل فئة على مستوى "
        "التقرير كله (المفاتيح 40، الملفات المكشوفة 40، "
        "الترويسات 30، الاستيلاء على النطاقات الفرعية 30، "
        "تسرّبات GitHub 20، الأرشيف 20، "
        "TLS 20، البريد 20، سمعة النطاق 20، تسرّب "
        "الأخطاء 20)، والمكوّنات "
        "المتعذّرة مستبعدة "
        "من الدرجة ومذكورة باسمها — الدرجة حينها «من "
        "المكوّنات المكتملة فقط». الحدود: حتى 9 مضيفات "
        "(الرئيسي + 8 فرعية من سجلّات الشهادات crt.sh)، "
        "لكل مضيف حتى 15 ملف JS و48 مسار انكشاف و3 مجسّات "
        "CORS، وحتى 25 ملفاً مؤرشفاً للنطاق الرئيسي (فهرس "
        "CDX بطيء بطبيعته وقد يضيف دقيقة أو أكثر)، وحدّ "
        "زمني إجمالي ~9 دقائق تُستبعد بعده المكوّنات "
        "المتبقية باسمها. أقسام v12.15: حكم ملكية خفيف "
        "للعنوان الأول لكل مضيف (يُستعلم مرة واحدة لكل "
        "عنوان فريد)، وفحص CNAME لكل نطاق فرعي ضد بصمات "
        "مزوّدات الاستيلاء (لا «مؤكد» إلا بتوقيع «غير "
        "مُدّعى» في الردّ الحقيقي، والبوت لا يحجز ولا "
        "يسجّل أي خدمة أبداً)، وسجلّات TXT لكل مضيف "
        "تُفحص بأنماط الأسرار (رموز تحقق الملكية تُصنَّف "
        "كما هي — ليست أسراراً)، وانتهاء شهادات المضيفات "
        "(الرئيسي من قياس TLS والفرعية من مصافحة خفيفة "
        "واحدة)، وسمعة النطاق الرئيسي في قوائم الحظر "
        "الثلاث (Spamhaus DBL وSURBL وURIBL) باستعلامات "
        "DNS-over-HTTPS حقيقية — ورفض أي قائمة عبر "
        "المحلّل العام يُعلَن «تعذّر الاستعلام» ولا "
        "يُقرأ نظافةً ولا إدراجاً. ومنذ v12.16 تُفحص "
        "أيضاً خرائط مصدر ملفات JS على كل مضيف (الكود "
        "المصدري المسترجع منها بأنماط الأسرار نفسها، "
        "ووجود خريطة بمحتوى مصدري نتيجة بحدّ ذاته)، "
        "ومنذ v12.17 تدخل سكربتات الطرف الثالث التي "
        "تحمّلها صفحات كل مضيف (حتى 8 ملفات خارجية) في "
        "فحص الأسرار، وكل نتيجة خارجية منسوبة لمضيف "
        "ملفها الخارجي صراحةً. ومنذ v12.18 يُضاف قسم "
        "«تسرّب الأخطاء» للمضيف الرئيسي: ثلاثة مجسّات "
        "GET مهذّبة (الرئيسية + مسار غير موجود + معامل "
        "مصفوفة) تُنقَّب ردودها عن توقيعات إفصاح (تتبّعات "
        "استثناء ورسائل SQL وصفحات تصحيح ومسارات داخلية "
        "ولافتات إصدار في أجساد الأخطاء) — وتوقيعات "
        "التصحيح تُرصد نصّياً فقط دون أي تفاعل مع وحدات "
        "تحكّمها. "
        "ومنذ v12.19 تُفحص أسماء المضيفات نفسها (وسومها) "
        "بأنماط الأسرار وبحدس شكل الرمز، ونتائجها ضمن فئة "
        "الأسرار والوسم المطابق مقنّع دائماً. "
        "ومنذ v12.20 تحمل كل نتيجة أرشيف «أول ظهور علني "
        "معروف» — أقدم نسخة للملف نفسه في الفهرس وعمر "
        "الانكشاف منذها. "
        "كل رقم في هذا التقرير "
        "من تشغيل فعلي لمكوّنات البوت لحظة الطلب، والقيم "
        "السرّية مقنّعة (أول 4 + آخر 4) ولا تُخزَّن ولا "
        "تُجرَّب.")
    rendered = "\n".join(lines)
    # v12.19: a label that produced a hostname finding is
    # masked EVERYWHERE in the report — host lists and
    # section headings included — never rendered in full.
    for label, masked in data.get("label_redactions") or []:
        rendered = rendered.replace(label, masked)
    return rendered


# ---- PCAP analyzer (bot v12.11): a PURE-STDLIB parser for
# ---- pcap / pcapng captures (Ethernet / raw-IP / BSD-loopback
# ---- link layers; IPv4/IPv6; TCP/UDP/ICMP). The uploaded file
# ---- is analyzed IN MEMORY and dropped: never stored, never
# ---- forwarded, never logged. Heuristics are rendered as
# ---- «مؤشرات تستحق الانتباه» — indicators, never verdicts.
# ---- Unsupported or corrupt files get an honest error, never
# ---- a crash and never an invented summary.

_PCAP_MAX_BYTES = 15 * 1024 * 1024
_PCAP_SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 993: "IMAPS", 995: "POP3S", 3389: "RDP",
    8080: "HTTP-alt", 8443: "HTTPS-alt"}
_PCAP_CLEARTEXT_PORTS = {21: "FTP", 23: "Telnet", 110: "POP3",
                         143: "IMAP"}


def _pcap_new_stats():
    return {
        "packets": 0, "bytes": 0, "first_ts": None, "last_ts": None,
        "proto": {"TCP": 0, "UDP": 0, "ICMP": 0, "أخرى": 0,
                  "غير IP": 0},
        "talkers": {},            # ip -> [packets, bytes]
        "dst_ports": {},          # port -> count
        "dns_queries": [], "dns_seen": set(),
        "http_hosts": [], "http_seen": set(),
        "http_methods": {}, "http_packets": 0,
        "tcp_payload_packets": 0, "http_basic_auth": 0,
        "sni": [], "sni_seen": set(),
        "cleartext": set(), "external_ips": set(),
    }


def _pcap_note_packet(stats, ts, length):
    stats["packets"] += 1
    stats["bytes"] += length
    if ts is not None:
        if stats["first_ts"] is None or ts < stats["first_ts"]:
            stats["first_ts"] = ts
        if stats["last_ts"] is None or ts > stats["last_ts"]:
            stats["last_ts"] = ts


def _pcap_talker(stats, ip, length):
    entry = stats["talkers"].setdefault(ip, [0, 0])
    entry[0] += 1
    entry[1] += length


def _pcap_dns_name(msg, offset):
    """Decode a (possibly compressed) DNS name -> (name, next)."""
    labels = []
    jumped = False
    next_offset = None
    hops = 0
    while offset < len(msg) and hops < 128:
        hops += 1
        size = msg[offset]
        if size == 0:
            if next_offset is None:
                next_offset = offset + 1
            break
        if size & 0xC0 == 0xC0:
            if offset + 1 >= len(msg):
                break
            if next_offset is None:
                next_offset = offset + 2
            offset = ((size & 0x3F) << 8) | msg[offset + 1]
            jumped = True
            continue
        if size & 0xC0:
            break
        offset += 1
        label = msg[offset:offset + size]
        if len(label) != size:
            break
        labels.append(label.decode("utf-8", "replace"))
        offset += size
    if next_offset is None:
        next_offset = offset
    return ".".join(labels), (next_offset if not jumped
                              else next_offset)


def _pcap_dns(stats, payload):
    if len(payload) < 12:
        return
    try:
        _id, _flags, qd, _an, _ns, _ar = struct.unpack(
            ">HHHHHH", payload[:12])
    except struct.error:
        return
    offset = 12
    for _ in range(min(qd, 16)):
        name, offset = _pcap_dns_name(payload, offset)
        if offset + 4 > len(payload):
            break
        offset += 4                     # qtype + qclass
        if name and name not in stats["dns_seen"]:
            stats["dns_seen"].add(name)
            stats["dns_queries"].append(name)


def _pcap_tls_sni(payload):
    """Extract the SNI from a TLS ClientHello payload, fully
    bounds-checked; None when absent or malformed."""
    try:
        if len(payload) < 5 or payload[0] != 0x16:
            return None
        pos = 5
        if len(payload) < pos + 4 or payload[pos] != 0x01:
            return None
        pos += 4                        # handshake type + length
        pos += 2 + 32                   # version + random
        if pos >= len(payload):
            return None
        pos += 1 + payload[pos]         # session id
        if pos + 2 > len(payload):
            return None
        cs_len = int.from_bytes(payload[pos:pos + 2], "big")
        pos += 2 + cs_len                 # cipher suites
        if pos >= len(payload):
            return None
        pos += 1 + payload[pos]         # compression methods
        if pos + 2 > len(payload):
            return None
        ext_total = int.from_bytes(payload[pos:pos + 2], "big")
        pos += 2
        end = min(len(payload), pos + ext_total)
        while pos + 4 <= end:
            etype = int.from_bytes(payload[pos:pos + 2], "big")
            elen = int.from_bytes(payload[pos + 2:pos + 4], "big")
            pos += 4
            if etype == 0:              # server_name
                q = pos
                if q + 2 > len(payload):
                    return None
                q += 2                  # server_name_list length
                if q + 3 > len(payload):
                    return None
                q += 1                  # name type (host_name)
                nlen = int.from_bytes(payload[q:q + 2], "big")
                q += 2
                if q + nlen > len(payload):
                    return None
                return payload[q:q + nlen].decode(
                    "utf-8", "replace")
            pos += elen
    except (IndexError, ValueError):
        return None
    return None


_HTTP_METHODS = ("GET ", "POST ", "HEAD ", "PUT ", "DELETE ",
                 "OPTIONS ", "PATCH ", "TRACE ", "CONNECT ")


def _pcap_http(stats, payload):
    """Plaintext HTTP: methods, Host headers, Basic-auth presence.
    Returns True when the payload looked like HTTP."""
    try:
        head = payload[:4096].decode("latin-1")
    except Exception:
        return False
    first = head.split("\r\n", 1)[0] if head else ""
    is_http = False
    for method in _HTTP_METHODS:
        if first.startswith(method):
            stats["http_methods"][method.strip()] = (
                stats["http_methods"].get(method.strip(), 0) + 1)
            is_http = True
            break
    if first.startswith("HTTP/"):
        stats["http_methods"]["ردود"] = (
            stats["http_methods"].get("ردود", 0) + 1)
        is_http = True
    if not is_http:
        return False
    stats["http_packets"] += 1
    for line in head.split("\r\n")[1:]:
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()
            if host and host not in stats["http_seen"]:
                stats["http_seen"].add(host)
                stats["http_hosts"].append(host)
            break
    if "authorization: basic" in head.lower():
        stats["http_basic_auth"] += 1
    return True


def _pcap_transport(stats, proto, src_ip, dst_ip, segment, length):
    if proto in (6, 17) and len(segment) >= (20 if proto == 6
                                             else 8):
        sport, dport = struct.unpack(">HH", segment[:4])
        stats["dst_ports"][dport] = (
            stats["dst_ports"].get(dport, 0) + 1)
        for port in (sport, dport):
            if port in _PCAP_CLEARTEXT_PORTS:
                stats["cleartext"].add(
                    _PCAP_CLEARTEXT_PORTS[port])
        if proto == 6:
            stats["proto"]["TCP"] += 1
            data_offset = (segment[12] >> 4) * 4
            payload = (segment[data_offset:]
                       if 20 <= data_offset <= len(segment)
                       else b"")
            if payload:
                stats["tcp_payload_packets"] += 1
                if not _pcap_http(stats, payload):
                    sni = _pcap_tls_sni(payload)
                    if sni and sni not in stats["sni_seen"]:
                        stats["sni_seen"].add(sni)
                        stats["sni"].append(sni)
        else:
            stats["proto"]["UDP"] += 1
            payload = segment[8:]
            if dport == 53 or sport == 53:
                _pcap_dns(stats, payload)
    elif proto in (1, 58):
        stats["proto"]["ICMP"] += 1
    else:
        stats["proto"]["أخرى"] += 1
    try:
        if ipaddress.ip_address(dst_ip).is_global:
            stats["external_ips"].add(dst_ip)
    except ValueError:
        pass


def _pcap_ip_packet(stats, packet, length):
    """Parse one IP packet (v4/v6) at offset 0 of `packet`."""
    if not packet:
        stats["proto"]["غير IP"] += 1
        return
    version = packet[0] >> 4
    if version == 4 and len(packet) >= 20:
        ihl = (packet[0] & 0x0F) * 4
        if ihl < 20 or len(packet) < ihl:
            stats["proto"]["غير IP"] += 1
            return
        proto = packet[9]
        frag = struct.unpack(">H", packet[6:8])[0]
        src = str(ipaddress.IPv4Address(packet[12:16]))
        dst = str(ipaddress.IPv4Address(packet[16:20]))
        segment = packet[ihl:] if frag & 0x1FFF == 0 else b""
        if frag & 0x1FFF != 0:
            stats["proto"]["أخرى"] += 1
            _pcap_talker(stats, src, length)
            _pcap_talker(stats, dst, length)
            return
    elif version == 6 and len(packet) >= 40:
        proto = packet[6]
        src = str(ipaddress.IPv6Address(packet[8:24]))
        dst = str(ipaddress.IPv6Address(packet[24:40]))
        segment = packet[40:]
        hops = 0
        while proto in (0, 43, 44, 60) and hops < 4 and segment:
            hops += 1
            if proto == 44:             # fragment header
                proto = segment[0]
                segment = segment[8:]
                break
            nxt, hlen = segment[0], segment[1]
            proto = nxt
            segment = segment[(hlen + 1) * 8:]
    else:
        stats["proto"]["غير IP"] += 1
        return
    _pcap_talker(stats, src, length)
    _pcap_talker(stats, dst, length)
    _pcap_transport(stats, proto, src, dst, segment, length)


def _pcap_frame(stats, linktype, frame, length):
    if linktype == 1:                   # Ethernet
        if len(frame) < 14:
            stats["proto"]["غير IP"] += 1
            return
        ethertype = struct.unpack(">H", frame[12:14])[0]
        offset = 14
        if ethertype == 0x8100 and len(frame) >= 18:   # VLAN tag
            ethertype = struct.unpack(">H", frame[16:18])[0]
            offset = 18
        if ethertype in (0x0800, 0x86DD):
            _pcap_ip_packet(stats, frame[offset:], length)
        else:
            stats["proto"]["غير IP"] += 1
    elif linktype in (101, 12, 14):     # raw IP
        _pcap_ip_packet(stats, frame, length)
    elif linktype == 0:                 # BSD loopback
        _pcap_ip_packet(stats, frame[4:], length)
    else:
        stats["proto"]["غير IP"] += 1


_PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
               b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
               b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
               b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000)}


def _pcap_parse_classic(data, stats):
    endian, ts_div = _PCAP_MAGIC[data[:4]]
    if len(data) < 24:
        return "ملف pcap ناقص (ترويسة عامة غير مكتملة)."
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    if linktype not in (0, 1, 12, 14, 101):
        return (f"نوع طبقة الربط ({linktype}) غير مدعوم — "
                "المدعوم: Ethernet والـIP الخام وBSD loopback.")
    offset = 24
    while offset + 16 <= len(data):
        ts_sec, ts_frac, incl, orig = struct.unpack(
            endian + "IIII", data[offset:offset + 16])
        offset += 16
        if incl > len(data) - offset:
            break                       # truncated tail: stop
        frame = data[offset:offset + incl]
        offset += incl
        _pcap_note_packet(stats, ts_sec + ts_frac / ts_div, orig)
        _pcap_frame(stats, linktype, frame, orig)
    return None


def _pcap_parse_ng(data, stats):
    # Byte order comes from the section header's byte-order magic.
    if len(data) < 12:
        return "ملف pcapng ناقص."
    bom = data[8:12]
    if bom == b"\x1a\x2b\x3c\x4d":
        endian = ">"
    elif bom == b"\x4d\x3c\x2b\x1a":
        endian = "<"
    else:
        return "ملف pcapng بترويسة قسم غير صالحة."
    linktypes = {}                      # interface id -> linktype
    tsresol = {}                        # interface id -> divisor
    offset = 0
    while offset + 12 <= len(data):
        btype, blen = struct.unpack(
            endian + "II", data[offset:offset + 8])
        if blen < 12 or offset + blen > len(data):
            break
        body = data[offset + 8:offset + blen - 4]
        if btype == 0x00000001 and len(body) >= 8:      # IDB
            iid = len(linktypes)
            linktypes[iid] = struct.unpack(
                endian + "H", body[:2])[0]
            tsresol[iid] = 1_000_000
            opts = body[8:]
            pos = 0
            while pos + 4 <= len(opts):
                code, olen = struct.unpack(
                    endian + "HH", opts[pos:pos + 4])
                if code == 0:
                    break
                if code == 9 and olen >= 1:             # if_tsresol
                    val = opts[pos + 4]
                    tsresol[iid] = (2 ** (val & 0x7F) if val & 0x80
                                    else 10 ** (val & 0x7F))
                pos += 4 + ((olen + 3) & ~3)
        elif btype == 0x00000006 and len(body) >= 20:   # EPB
            iid, ts_hi, ts_lo, cap, orig = struct.unpack(
                endian + "IIIII", body[:20])
            frame = body[20:20 + cap]
            div = tsresol.get(iid, 1_000_000)
            ts = (((ts_hi << 32) | ts_lo) / div) if div else None
            _pcap_note_packet(stats, ts, orig)
            _pcap_frame(stats, linktypes.get(iid, 1), frame, orig)
        elif btype == 0x00000003 and len(body) >= 4:    # SPB
            orig = struct.unpack(endian + "I", body[:4])[0]
            frame = body[4:]
            _pcap_note_packet(stats, None, orig)
            _pcap_frame(stats, linktypes.get(0, 1), frame, orig)
        offset += blen
    if not linktypes and stats["packets"] == 0:
        return "لم تُوجد كتل وصف واجهات أو حزم في ملف pcapng."
    for lt in linktypes.values():
        if lt not in (0, 1, 12, 14, 101):
            return (f"نوع طبقة الربط ({lt}) غير مدعوم — "
                    "المدعوم: Ethernet والـIP الخام وBSD loopback.")
    return None


def pcap_parse(data):
    """Parse capture bytes -> stats dict, or {'error': msg}.
    Never raises: corrupt input is an honest error."""
    stats = _pcap_new_stats()
    try:
        if len(data) < 4:
            return {"error": "الملف أقصر من أن يكون التقاطاً."}
        if data[:4] in _PCAP_MAGIC:
            error = _pcap_parse_classic(data, stats)
        elif data[:4] == b"\x0a\x0d\x0d\x0a":
            error = _pcap_parse_ng(data, stats)
        else:
            return {"error": "صيغة الملف ليست pcap ولا pcapng "
                             "معروفة (بصمة الملف لا تطابق)."}
        if error:
            return {"error": error}
    except Exception as exc:            # corrupt/truncated input
        return {"error": f"تعذّرت قراءة الملف ({type(exc).__name__})"
                         " — يبدو تالفاً أو مقطوعاً."}
    if stats["packets"] == 0:
        return {"error": "لم تُوجد أي حزمة قابلة للقراءة في "
                         "الملف."}
    return stats


def _pcap_fmt_bytes(count):
    if count >= 1024 * 1024:
        return f"{count / (1024 * 1024):.1f} MB"
    if count >= 1024:
        return f"{count / 1024:.1f} KB"
    return f"{count} B"


def pcap_card(data, filename="capture.pcap"):
    """Render the PCAP summary card from raw bytes (in memory)."""
    stats = pcap_parse(data)
    if "error" in stats:
        return f"❌ محلّل PCAP: {stats['error']}"
    total = stats["packets"]
    lines = [f"📦 تحليل التقاط شبكة — {filename}"[:200]]
    lines.append(f"  حجم الملف: {_pcap_fmt_bytes(len(data))} · "
                 f"الحزم: {total} · "
                 f"الحجم الملتقط: {_pcap_fmt_bytes(stats['bytes'])}")
    if stats["first_ts"] is not None and stats["last_ts"]:
        dur = stats["last_ts"] - stats["first_ts"]
        lines.append(f"  مدة الالتقاط: {dur:.1f} ثانية")
    else:
        lines.append("  مدة الالتقاط: غير معروفة (بلا طوابع زمنية)")
    lines.append("\n📊 توزيع البروتوكولات:")
    for name in ("TCP", "UDP", "ICMP", "أخرى", "غير IP"):
        count = stats["proto"][name]
        if count:
            lines.append(f"  {name}: {count} "
                         f"({count * 100 // total}٪)")
    talkers = sorted(stats["talkers"].items(),
                     key=lambda kv: kv[1][1], reverse=True)[:5]
    if talkers:
        lines.append("\n🗣️ أكثر العناوين حديثاً:")
        for ip, (pkts, byts) in talkers:
            lines.append(f"  {ip}: {pkts} حزمة · "
                         f"{_pcap_fmt_bytes(byts)}")
    ports = sorted(stats["dst_ports"].items(),
                   key=lambda kv: kv[1], reverse=True)[:5]
    if ports:
        lines.append("\n🎯 أكثر منافذ الوجهة:")
        for port, count in ports:
            svc = _PCAP_SERVICE_NAMES.get(port)
            label = f"{port} ({svc})" if svc else str(port)
            lines.append(f"  {label}: {count}")
    if stats["dns_queries"]:
        shown = stats["dns_queries"][:15]
        lines.append(f"\n🔤 استعلامات DNS "
                     f"({len(stats['dns_queries'])} فريدة):")
        for name in shown:
            lines.append(f"  {name}"[:120])
        extra = len(stats["dns_queries"]) - len(shown)
        if extra > 0:
            lines.append(f"  … و{extra} أخرى")
    if stats["http_hosts"] or stats["http_methods"]:
        lines.append("\n🌐 HTTP بنص صريح:")
        if stats["http_methods"]:
            methods = " · ".join(
                f"{m}×{c}" for m, c in
                sorted(stats["http_methods"].items()))
            lines.append(f"  الطلبات/الردود: {methods}")
        for host in stats["http_hosts"][:10]:
            lines.append(f"  مضيف: {host}"[:120])
    if stats["sni"]:
        shown = stats["sni"][:15]
        lines.append(f"\n🔐 أسماء خوادم TLS (SNI) "
                     f"({len(stats['sni'])}):")
        for name in shown:
            lines.append(f"  {name}"[:120])
        extra = len(stats["sni"]) - len(shown)
        if extra > 0:
            lines.append(f"  … و{extra} أخرى")
    notes = []
    if stats["cleartext"]:
        notes.append("بروتوكولات نص صريح حاضرة: " +
                     "، ".join(sorted(stats["cleartext"])) +
                     " — بيانات الاعتماد فيها تعبر الشبكة "
                     "مكشوفة.")
    if stats["http_basic_auth"]:
        notes.append(f"مصادقة HTTP Basic في "
                     f"{stats['http_basic_auth']} طلباً — بيانات "
                     "الاعتماد بترميز Base64 فقط، أي مكشوفة "
                     "عملياً.")
    if stats["http_packets"] and stats["tcp_payload_packets"]:
        share = (stats["http_packets"] * 100 //
                 stats["tcp_payload_packets"])
        notes.append(f"HTTP غير المشفّر يشكّل {share}٪ من حزم "
                     "TCP الحاملة لبيانات.")
    if len(stats["external_ips"]) > 50:
        notes.append(f"عناوين خارجية فريدة كثيرة: "
                     f"{len(stats['external_ips'])} عنواناً "
                     "عاماً — قد يكون طبيعياً لجهاز تصفّح نشط، "
                     "ويستحق المقارنة بسلوك الجهاز المعتاد.")
    if notes:
        lines.append("\n👀 مؤشرات تستحق الانتباه (ليست أحكاماً):")
        for note in notes:
            lines.append(f"  • {note}")
    lines.append("\nملاحظة: حُلّل الملف في الذاكرة وحُذف فوراً — "
                 "لا يُخزَّن ولا يُرفع لأي طرف ولا يُسجَّل. "
                 "المؤشرات ملاحظات وصفية من محتوى الالتقاط نفسه "
                 "وليست أحكام إصابة؛ والتحليل يقتصر على الترويسات "
                 "وأسماء DNS وSNI وHTTP المعلنة في الالتقاط.")
    return "\n".join(lines)


def download_pcap_bytes(file_id):
    """Download one Telegram document for the PCAP analyzer with
    a hard 15 MB cap. The bytes live in memory only."""
    info = tg("getFile", file_id=file_id)
    path = (info.get("result") or {}).get("file_path")
    if not path:
        raise RuntimeError("تعذّر جلب مسار الملف من تيليجرام.")
    url = f"https://api.telegram.org/file/bot{TOKEN}/{path}"
    request = urllib.request.Request(
        url, headers={"User-Agent": "CyberSecurityAI-Agent/0.12"})
    with urllib.request.urlopen(request, timeout=90) as resp:
        data = resp.read(_PCAP_MAX_BYTES + 1)
    if len(data) > _PCAP_MAX_BYTES:
        raise RuntimeError("حجم الالتقاط يتجاوز حد التحليل "
                           "(15MB).")
    return data


# ---- JWT analyzer: LOCAL decode + audit; v12.32 adds the
# ---- forensic layer below (bounded weak-secret verification
# ---- for HMAC algs + header-source audit). The token is a
# ---- secret: it is never stored, never logged, and never
# ---- echoed beyond a mask.

_JWT_SENSITIVE_CLAIMS = {
    "password", "passwd", "pwd", "ssn", "credit_card", "creditcard",
    "card_number", "cardnumber", "cvv", "cvc", "secret", "api_key",
    "apikey", "private_key", "privatekey", "otp", "pin",
    "bank_account", "iban", "auth_token", "refresh_token",
}

# ---- Forensic extension (bot v12.32): the analyzer above
# ---- decodes and audits claims; this layer adds a bounded
# ---- SIGNATURE posture check for HMAC tokens — verification
# ---- against a small bundled dictionary of NOTORIOUS
# ---- PUBLIC secrets (the words every JWT tutorial, default
# ---- config and leaked-config corpus is known to ship:
# ---- exactly 57 entries, listed here in full). The check
# ---- is local, instant and one-directional: a HIT proves
# ---- the issuer's secret is public knowledge (anyone can
# ---- forge its tokens); a MISS proves nothing beyond
# ---- "not one of these 56" and the card says so. No
# ---- general cracking, no wordlists beyond this list, no
# ---- forgery — the token is verified, never re-signed for
# ---- use. Asymmetric algorithms (RS/ES/PS) are out of
# ---- scope by construction: there is no shared secret.

_JWT_WEAK_SECRETS = (
    "", "secret", "password", "changeme", "change-me",
    "your-256-bit-secret", "your-secret", "your_secret",
    "mysecret", "my-secret", "secretkey", "secret-key",
    "secret_key", "jwtsecret", "jwt-secret", "jwt_secret",
    "supersecret", "super-secret", "s3cret", "passw0rd",
    "123456", "12345678", "123456789", "1234567890",
    "qwerty", "letmein", "admin", "default", "test",
    "demo", "key", "private", "token", "auth",
    "keyboard cat", "master", "foobar", "abc123",
    "iloveyou", "trustno1", "welcome", "root",
    "secret123", "shhhhh", "hunter2", "jwt",
    "signing-key", "signingkey", "app-secret", "appsecret",
    "auth-secret", "client-secret", "api-secret",
    "topsecret", "insecure", "guessme", "crackme",
)
_JWT_HMAC_DIGESTS = {"HS256": hashlib.sha256,
                     "HS384": hashlib.sha384,
                     "HS512": hashlib.sha512}


def _jwt_weak_check(alg, signing_input, signature_b64):
    """Verify an HMAC signature against the notorious-
    secrets dictionary -> (state, word): state is 'hit'
    (word = the matched public secret), 'miss', or
    'bad_signature' (undecodable signature segment)."""
    digestmod = _JWT_HMAC_DIGESTS[alg]
    try:
        signature = _jwt_b64decode(signature_b64)
    except Exception:
        return "bad_signature", None
    for word in _JWT_WEAK_SECRETS:
        expected = hmac.new(word.encode("utf-8"),
                            signing_input, digestmod).digest()
        if hmac.compare_digest(expected, signature):
            return "hit", word
    return "miss", None


def _jwt_forensic(header, payload, parts, info):
    """Forensic audit layer -> {lines, weak_state,
    weak_word, hit_flag, jku_flag}. Lines are the card's
    forensic section; the two flags (weak-secret hit,
    external key source) also join the analyze flags.
    Everything is computed locally from the pasted token
    alone; claim VALUES are never read beyond the header
    fields named here (kid/jku/x5u are routing metadata,
    shown as hosts only)."""
    lines = []
    out = {"lines": lines, "weak_state": None,
           "weak_word": None, "hit_flag": None,
           "jku_flag": None}
    alg = str(header.get("alg") or "")
    if alg in _JWT_HMAC_DIGESTS:
        if parts[2] == "":
            out["weak_state"] = "empty"
            lines.append(
                "التوقيع فارغ — لا سرّ يُختبَر؛ الرمز غير "
                "موقّع فعلياً.")
        else:
            signing_input = (parts[0] + "." + parts[1]) \
                .encode("ascii", "ignore")
            state, word = _jwt_weak_check(
                alg, signing_input, parts[2])
            out["weak_state"] = state
            out["weak_word"] = word
            if state == "hit":
                out["hit_flag"] = (
                    "🔴 التوقيع يطابق سرّاً شائعاً منشوراً "
                    f"(«{word}») — سرّ هذا المُصدِر معرفة "
                    "عامة، وأي شخص يستطيع تزوير رموزه")
                lines.append(
                    "🔴 فحص السرّ الشائع: طابَق القاموس — "
                    f"السرّ هو «{word}» نفسه (كلمة منشورة "
                    "في كل قائمة أسرار ضعيفة). دوّر سرّ "
                    "التوقيع فوراً واعتبر كل رموز هذا "
                    "المُصدِر قابلة للتزوير.")
            elif state == "miss":
                lines.append(
                    f"فحص السرّ الشائع: لم يطابق أيّاً من "
                    f"{len(_JWT_WEAK_SECRETS)} سرّاً "
                    "منشوراً في القاموس المحلي الصغير — "
                    "هذا لا يعني أن السرّ قوي؛ يعني فقط "
                    "أنه ليس واحداً من أشهر الأسرار "
                    "المكشوفة.")
            else:
                lines.append(
                    "فحص السرّ الشائع: تعذّر فكّ مقطع "
                    "التوقيع — لا حكم.")
    elif alg.lower() == "none":
        out["weak_state"] = "none_alg"
        lines.append(
            "الخوارزمية none — لا توقيع أصلاً؛ فحص السرّ "
            "لا ينطبق (الخطر في الملاحظات أعلاه).")
    else:
        out["weak_state"] = "not_hmac"
        lines.append(
            f"الخوارزمية {alg or '؟'} غير متماثلة/غير "
            "HMAC — لا سرّ مشترك يُختبَر بقاموس؛ التحقق "
            "يحتاج مفتاح المُصدِر العام.")
    if info.get("kid_present"):
        lines.append(
            "ℹ️ kid موجود في الرأس: توجد عائلات هجمات "
            "حقن عبر kid (مسارات ملفات واستعلامات قواعد "
            "بيانات) حين يقبله الخادم بلا تطهير — معلومة "
            "للمراجعة، لا اختبار يُجرى هنا.")
    for field in ("jku", "x5u"):
        value = header.get(field)
        if value:
            host = urllib.parse.urlparse(
                str(value)).hostname or "؟"
            out["jku_flag"] = (
                f"🟠 رأس التوقيع ({field}) يعتمد مفتاحاً "
                f"من مصدر خارجي: {host} — إن جلب الخادم "
                "المفتاح من هذا العنوان بلا تثبيت، فمن "
                "يملك العنوان يوقّع باسم المُصدِر")
            lines.append(
                f"🟠 {field} يشير إلى مفتاح خارجي "
                f"({host}) — راجع تثبيت مفاتيح المُصدِر "
                "بدل جلبها من رأس الرمز.")
    if header.get("x5c"):
        lines.append(
            "ℹ️ x5c: سلسلة شهادات مضمّنة في الرأس — "
            "التحقق من سلسلتها وربطها بالمُصدِر مسؤولية "
            "الخادم المستقبِل.")
    return out


def _jwt_b64decode(segment):
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _jwt_ts(value):
    """Coerce a JWT numeric-date claim to int seconds, else None."""
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _jwt_fmt_ts(ts):
    return datetime.datetime.fromtimestamp(
        ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def jwt_analyze(token):
    """Decode + audit one JWT entirely locally -> dict with either
    'error' or the audit fields and flags. Claim VALUES are never
    returned except iss/aud (public identifiers by design) and the
    timestamps; sensitive claims are reported by NAME only."""
    text = (token or "").strip()
    parts = text.split(".")
    if len(parts) != 3:
        return {"error": "الرمز ليس JWT صحيح البنية (يجب أن يكون "
                         "ثلاثة أجزاء مفصولة بنقاط)."}
    try:
        header = json.loads(_jwt_b64decode(parts[0]))
        payload = json.loads(_jwt_b64decode(parts[1]))
    except Exception:
        return {"error": "تعذّر فكّ ترميز الترويسة أو الحمولة "
                         "(base64url/JSON غير صالح)."}
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return {"error": "ترويسة أو حمولة JWT ليست كائن JSON."}
    now = int(time.time())
    info = {"masked": text[:10] + "…",
            "alg": header.get("alg"), "typ": header.get("typ"),
            "kid_present": "kid" in header,
            "iss": payload.get("iss"), "aud": payload.get("aud"),
            "sub_present": "sub" in payload,
            "claims": sorted(str(k) for k in payload.keys()),
            "signature_empty": parts[2] == "",
            "flags": []}
    flags = info["flags"]
    alg = header.get("alg")
    if alg is None:
        flags.append("🔴 لا حقل خوارزمية alg في الترويسة")
    elif str(alg).lower() == "none":
        flags.append("🔴 الخوارزمية alg=none — الرمز غير موقّع فعلياً "
                     "وقابل للتزوير إن قبله الخادم")
    if info["signature_empty"]:
        flags.append("🔴 جزء التوقيع فارغ")
    iat = _jwt_ts(payload.get("iat"))
    exp = _jwt_ts(payload.get("exp"))
    nbf = _jwt_ts(payload.get("nbf"))
    info["iat"], info["exp"], info["nbf"] = iat, exp, nbf
    if exp is None:
        flags.append("🟡 لا حقل انتهاء exp — الرمز لا ينتهي "
                     "تلقائياً ويبقى صالحاً ما لم يُلغَ")
    else:
        if exp <= now:
            flags.append(f"🔴 الرمز منتهٍ منذ {_jwt_fmt_ts(exp)}")
        elif exp - now > 366 * 86400:
            flags.append("🟡 صلاحية أطول من سنة من الآن "
                         f"(ينتهي {_jwt_fmt_ts(exp)})")
    if iat is not None and exp is not None \
            and exp - iat > 366 * 86400:
        flags.append("🟡 عمر الرمز الكلي (exp − iat) أطول من سنة")
    if iat is not None and iat - now > 300:
        flags.append("🟡 زمن الإصدار iat في المستقبل")
    if nbf is not None and nbf > now:
        flags.append(f"ℹ️ الرمز غير سارٍ قبل {_jwt_fmt_ts(nbf)} (nbf)")
    sensitive = [k for k in info["claims"]
                 if k.lower() in _JWT_SENSITIVE_CLAIMS]
    info["sensitive_claims"] = sensitive
    if sensitive:
        flags.append("🔴 أسماء حقول حساسة داخل الحمولة: "
                     + "، ".join(sensitive)
                     + " — قيمها لا تُعرض هنا، ووجودها في رمز "
                       "قابل للفكّ بلا تشفير ممارسة خطرة")
    forensic = _jwt_forensic(header, payload, parts, info)
    info["forensic"] = forensic
    if forensic["hit_flag"]:
        flags.append(forensic["hit_flag"])
    if forensic["jku_flag"]:
        flags.append(forensic["jku_flag"])
    return info


def jwt_card_lookup(text):
    """JWT analyzer card: local decode + audit of a pasted token."""
    info = jwt_analyze(text)
    if info.get("error"):
        return f"❌ {info['error']}"
    lines = [f"🎫 تحليل JWT محلي — {info['masked']}"]
    lines.append(f"  الخوارزمية (alg): {info['alg']}")
    lines.append(f"  النوع (typ): {info['typ']}")
    lines.append("  معرّف مفتاح (kid): "
                 + ("موجود" if info["kid_present"] else "غائب"))
    if info["iss"] is not None:
        lines.append(f"  المُصدِر (iss): {info['iss']}")
    aud = info["aud"]
    if aud is not None:
        lines.append("  الجمهور (aud): "
                     + ("، ".join(str(a) for a in aud)
                        if isinstance(aud, list) else str(aud)))
    lines.append("  صاحب الرمز (sub): "
                 + ("موجود (لا يُعرض)" if info["sub_present"]
                    else "غائب"))
    if info["iat"] is not None:
        lines.append(f"  الإصدار (iat): {_jwt_fmt_ts(info['iat'])}")
    if info["exp"] is not None:
        state = ("منتهٍ 🔴" if info["exp"] <= int(time.time())
                 else "سارٍ 🟢")
        lines.append(f"  الانتهاء (exp): {_jwt_fmt_ts(info['exp'])} "
                     f"— {state}")
    else:
        lines.append("  الانتهاء (exp): غائب — بلا انتهاء تلقائي")
    lines.append("  الحقول: " + "، ".join(info["claims"][:20]))
    if info["flags"]:
        lines.append("\n🚩 ملاحظات التدقيق:")
        for flag in info["flags"]:
            lines.append(f"  • {flag}")
    else:
        lines.append("\n✅ لا ملاحظات: بنية وانتهاء سليمان ضمن "
                     "البنود المدقّقة.")
    forensic = info.get("forensic") or {}
    if forensic.get("lines"):
        lines.append("\n🔓 التدقيق الجنائي (v12.32):")
        for line in forensic["lines"]:
            lines.append(f"  • {line}")
    lines.append("\nملاحظة: تحليل محلي بالكامل على خادم البوت — لم "
                 "يُرسَل الرمز لأي جهة، ولم يُخزَّن ولم يُسجَّل، "
                 "ويظهر مقنّعاً فقط. فحص التوقيع الوحيد هو "
                 "مطابقته بقاموس صغير من الأسرار الشائعة "
                 "المنشورة للخوارزميات HMAC فقط — عدم المطابقة "
                 "لا يعني أن السرّ قوي، ولم تُحاوَل أي كسر "
                 "عام أو تزوير أو إعادة توقيع.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.21
# Suspicious-link checker (bot v12.21): the user pastes ONE URL; the
# bot unwraps its HTTP redirect chain (<= 8 hops, HEAD with a GET
# fallback, headers only — the response body is never read and no
# page is ever rendered or executed), then judges the FINAL
# destination with measurable signals only: string-level deception
# analysis (brand lookalikes, homographs, @ trick, IP literals,
# shorteners, subdomain bait), the final domain's RDAP age, a light
# TLS handshake check, and the v12.15 URI-blocklist reputation.
# Every verdict lists its reasons one by one; a link with no
# measured flags is «لا علامات خطر ظاهرة», never «آمن» — the card's
# standing footer says a clean-looking link can still hide harmful
# content the bot cannot see without fully opening it.

_LINK_MAX_HOPS = 8
_LINK_MAX_URL = 2000

# Well-known URL shorteners: the real destination is hidden behind
# the short host until the link is opened.
_LINK_SHORTENERS = frozenset({
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "s.id", "tiny.cc", "rebrand.ly",
    "bl.ink", "short.io", "lnkd.in", "dlvr.it", "qr.ae", "adf.ly",
    "bit.do", "mcaf.ee", "su.pr", "shorturl.at", "trib.al",
    "fold.am", "bc.vc", "twitthis.com", "u.to", "j.mp", "q.gs",
    "po.st", "v.gd", "x.co", "tr.im", "hyperurl.co", "clck.ru",
    "shorte.st", "yourls.org", "gg.gg", "rbgy.me",
})

# Cheap/abused TLDs that show up disproportionately in phishing
# kits. A risky TLD ALONE is an info note, never a verdict input;
# it only counts combined with another deception signal.
_LINK_RISKY_TLDS = frozenset({
    "zip", "mov", "xyz", "top", "click", "link", "buzz", "rest",
    "fit", "fun", "icu", "best", "today", "live", "site", "online",
    "store", "shop", "uno", "quest", "cfd", "sbs", "bond", "win",
    "review", "science", "party", "trade", "date", "faith", "gq",
    "tk", "ml", "cf", "ga", "work", "men", "loan", "kim",
})

# Major brands impersonated by phishing, as (keyword, the brand's
# real registrable domain). A lookalike fires when the keyword
# shows up in a domain that is NOT the brand's own.
_LINK_BRANDS = (
    ("paypal", "paypal.com"), ("apple", "apple.com"),
    ("icloud", "icloud.com"), ("google", "google.com"),
    ("gmail", "gmail.com"), ("microsoft", "microsoft.com"),
    ("outlook", "outlook.com"), ("amazon", "amazon.com"),
    ("facebook", "facebook.com"), ("instagram", "instagram.com"),
    ("whatsapp", "whatsapp.com"), ("telegram", "telegram.org"),
    ("netflix", "netflix.com"), ("binance", "binance.com"),
    ("coinbase", "coinbase.com"), ("chase", "chase.com"),
    ("hsbc", "hsbc.com"), ("barclays", "barclays.com"),
    ("santander", "santander.com"), ("dhl", "dhl.com"),
    ("fedex", "fedex.com"), ("aramex", "aramex.com"),
    ("alrajhi", "alrajhibank.com.sa"), ("alinma", "alinma.com"),
    ("stc", "stc.com.sa"), ("snapchat", "snapchat.com"),
    ("tiktok", "tiktok.com"), ("linkedin", "linkedin.com"),
    ("spotify", "spotify.com"), ("adobe", "adobe.com"),
    ("dropbox", "dropbox.com"), ("ebay", "ebay.com"),
    ("aliexpress", "aliexpress.com"), ("shein", "shein.com"),
    ("noon", "noon.com"), ("steam", "steampowered.com"),
)

# Bait words phishers park in subdomain labels so the eye lands on
# them instead of the real registrable domain.
_LINK_SUBDOMAIN_KEYWORDS = frozenset({
    "login", "signin", "sign-in", "verify", "verification",
    "secure", "account", "accounts", "update", "confirm",
    "billing", "wallet", "support", "helpdesk", "auth",
    "password", "recovery", "unlock", "validate", "security",
})

# Common two-level public suffixes (a documented short list, the
# same simplification class as the rest of this bot's stdlib-only
# tooling): everything left of one of these is the registrable
# domain's main label.
_LINK_TWO_LEVEL_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.sa", "net.sa",
    "org.sa", "gov.sa", "edu.sa", "com.eg", "net.eg", "org.eg",
    "com.ae", "net.ae", "gov.ae", "com.qa", "com.kw", "com.om",
    "com.bh", "com.jo", "com.lb", "co.il", "org.il", "com.au",
    "net.au", "org.au", "co.nz", "com.br", "com.mx", "com.ar",
    "co.in", "com.in", "net.in", "org.in", "co.jp", "com.cn",
    "com.tw", "com.hk", "co.kr", "com.tr", "com.pl", "com.ru",
    "com.ua", "co.za", "com.ng", "com.pk", "com.bd", "com.my",
    "com.sg", "com.ph", "com.vn", "co.id", "com.co", "com.pe",
    "com.ve", "com.cl",
})

_LINK_LEET = str.maketrans({"0": "o", "1": "l", "3": "e",
                            "4": "a", "5": "s", "7": "t",
                            "8": "b", "@": "a", "$": "s",
                            "!": "i"})


def link_registrable(host):
    """(registrable_domain, main_label, subdomain_labels) for a
    host, using the documented two-level suffix list. IP literals
    and single-label hosts return themselves with no subdomains."""
    host = (host or "").strip().lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
        return host, host, []
    except ValueError:
        pass
    labels = [p for p in host.split(".") if p]
    if len(labels) <= 2:
        return host, (labels[0] if labels else host), []
    last_two = ".".join(labels[-2:])
    if last_two in _LINK_TWO_LEVEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:]), labels[-3], labels[:-3]
    return ".".join(labels[-2:]), labels[-2], labels[:-2]


def _link_levenshtein(a, b, cap=2):
    """Bounded Levenshtein distance (early-exit above cap)."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        best = i
        for j, cb in enumerate(b, 1):
            v = min(prev[j] + 1, cur[j - 1] + 1,
                    prev[j - 1] + (0 if ca == cb else 1))
            cur.append(v)
            best = min(best, v)
        if best > cap:
            return cap + 1
        prev = cur
    return prev[-1]


def _link_label_scripts(label):
    """The set of writing systems used by one (decoded) label."""
    scripts = set()
    for ch in label:
        o = ord(ch)
        if ("a" <= ch <= "z") or (0xC0 <= o <= 0x24F):
            scripts.add("latin")
        elif 0x400 <= o <= 0x4FF:
            scripts.add("cyrillic")
        elif 0x370 <= o <= 0x3FF:
            scripts.add("greek")
        elif 0x600 <= o <= 0x6FF or 0x750 <= o <= 0x77F:
            scripts.add("arabic")
        elif 0x590 <= o <= 0x5FF:
            scripts.add("hebrew")
        elif 0x4E00 <= o <= 0x9FFF:
            scripts.add("cjk")
    return scripts


def _link_decoded_host(host):
    """The host with every punycode label IDNA-decoded (labels
    that fail to decode are kept as-is)."""
    out = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                out.append(
                    label.encode("ascii").decode("idna"))
                continue
            except Exception:
                pass
        out.append(label)
    return ".".join(out)


def link_url_flags(url):
    """Pure string-level deception analysis of ONE URL ->
    [{id, level, text}] with level high|warn|info. No network.
    Reused by the scam-message analyzer (v12.22) for the hosts
    of links embedded in pasted text."""
    flags = []

    def add(fid, level, text):
        if fid not in {f["id"] for f in flags}:
            flags.append({"id": fid, "level": level,
                          "text": text})

    parsed = urllib.parse.urlparse(url or "")
    host = (parsed.hostname or "").lower()
    if parsed.scheme and parsed.scheme not in ("http", "https"):
        add("scheme_odd", "warn",
            f"بروتوكول غير معتاد للروابط العامة: "
            f"{parsed.scheme}")
    if parsed.scheme == "http":
        add("scheme_http", "warn",
            "الرابط يعمل بـHTTP غير المشفّر — تُقرأ بياناته "
            "وتُعدَّل في الطريق")
    if not host:
        return flags
    if "@" in parsed.netloc:
        add("at_trick", "high",
            "الرابط يحتوي «@» في عنوانه — كل ما قبلها تمويه "
            "بصري، والمتصفح يتجاهله ويذهب لما بعدها")
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass
    if is_ip:
        add("ip_literal", "warn",
            "الوجهة عنوان IP رقمي مباشرة بلا اسم نطاق — أسلوب "
            "شائع لإخفاء هوية الموقع")
        return flags
    registrable, main_label, subs = link_registrable(host)
    labels = [p for p in host.split(".") if p]
    if host in _LINK_SHORTENERS or registrable in _LINK_SHORTENERS:
        add("shortener", "warn",
            "رابط مختصر — الوجهة الحقيقية مخفية خلف خدمة "
            "الاختصار ولا تظهر إلا بالفتح")
    if any(p.startswith("xn--") for p in labels):
        decoded = _link_decoded_host(host)
        add("punycode", "warn",
            f"الاسم بترميز Punycode ويظهر فعلياً: {decoded}")
        for label in decoded.split("."):
            if len(_link_label_scripts(label)) > 1:
                add("mixed_script", "high",
                    f"الوسم «{label}» يخلط حروفاً من أكثر من "
                    "أبجدية — خداع بصري كلاسيكي (حرف شبيه من "
                    "أبجدية أخرى داخل اسم لاتيني)")
                break
    brand_hit = None
    for keyword, official in _LINK_BRANDS:
        if registrable == official or \
                host == official or host.endswith("." + official):
            brand_hit = None
            break
        leet = main_label.translate(_LINK_LEET)
        if main_label == keyword or keyword in main_label \
                or leet == keyword or keyword in leet:
            brand_hit = (keyword, official,
                         "اسم النطاق نفسه يتضمّن اسم العلامة")
            break
        if len(keyword) >= 5 and main_label != keyword:
            cap = 1 if len(keyword) < 8 else 2
            if _link_levenshtein(main_label, keyword, cap) <= cap:
                brand_hit = (keyword, official,
                             "اسم النطاق قريب كتابياً من اسم "
                             "العلامة بفارق حرف أو حرفين")
                break
        if keyword in subs:
            brand_hit = (keyword, official,
                         "اسم العلامة ظاهر كنطاق فرعي بينما "
                         "النطاق الفعلي مختلف")
            break
        sub_join = ".".join(subs)
        if official in sub_join:
            brand_hit = (keyword, official,
                         "نطاق العلامة الكامل مستعرَض داخل "
                         "النطاقات الفرعية لنطاق آخر")
            break
    if brand_hit:
        add("brand_lookalike", "high",
            f"تشابه مع علامة «{brand_hit[0]}» (نطاقها الرسمي "
            f"{brand_hit[1]}) بينما هذا النطاق هو {registrable}"
            f" — {brand_hit[2]}")
    bait = []
    for sub in subs:
        for token in sub.split("-"):
            if token in _LINK_SUBDOMAIN_KEYWORDS \
                    and token not in bait:
                bait.append(token)
    if bait and not brand_hit:
        add("subdomain_bait", "warn",
            "كلمات طُعم في النطاقات الفرعية ("
            + "، ".join(bait[:4])
            + ") تلفت العين بعيداً عن النطاق الفعلي "
            + registrable)
    if len(labels) >= 5:
        add("deep_subdomains", "warn",
            f"عمق نطاقات فرعية مفرط ({len(labels)} وسوم) — "
            "يُستخدم لدفن النطاق الحقيقي في آخر السلسلة")
    tld = labels[-1] if labels else ""
    if tld in _LINK_RISKY_TLDS:
        if brand_hit or bait:
            add("risky_tld_combo", "warn",
                f"الامتداد .{tld} من الامتدادات الرخيصة الشائعة "
                "في صفحات التصيّد، ويجتمع هنا مع علامات خداع "
                "أخرى")
        else:
            add("risky_tld", "info",
                f"الامتداد .{tld} رخيص وشائع في حملات "
                "التصيّد (معلومة سياق فقط — مواقع شرعية كثيرة "
                "تستخدمه)")
    return flags


class _LinkNoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects are followed MANUALLY, one hop at a time, so
    the chain can be recorded and capped."""

    def redirect_request(self, req, fp, code, msg, headers,
                         newurl):
        return None


def _link_fetch_once(opener, url):
    """One hop: (status, location). HEAD first, GET (headers
    only, body never read) when the server refuses HEAD.
    status None means the hop could not be fetched at all."""
    for method in ("HEAD", "GET"):
        req = urllib.request.Request(
            url, method=method,
            headers={"User-Agent": _BROWSER_UA,
                     "Accept": "text/html,*/*"})
        try:
            with opener.open(req, timeout=10) as resp:
                return resp.status, resp.headers.get("Location")
        except urllib.error.HTTPError as exc:
            location = None
            if exc.headers is not None:
                location = exc.headers.get("Location")
            if exc.code in (405, 501) and method == "HEAD":
                continue
            return exc.code, location
        except Exception:
            return None, None
    return None, None


def _link_fetch_chain(url):
    """Follow the redirect chain manually -> {hops: [{url,
    status}], final_url, exceeded, error}. At most
    _LINK_MAX_HOPS redirects are followed; beyond that the
    chain is reported as exceeded, never silently truncated."""
    opener = urllib.request.build_opener(_LinkNoRedirect)
    hops = []
    current = url
    exceeded = False
    error = False
    for _ in range(_LINK_MAX_HOPS + 1):
        status, location = _link_fetch_once(opener, current)
        hops.append({"url": current, "status": status})
        if status is None:
            error = True
            break
        if status in (301, 302, 303, 307, 308) and location:
            nxt = urllib.parse.urljoin(current, location)
            if len(hops) > _LINK_MAX_HOPS:
                exceeded = True
                break
            current = nxt
            continue
        break
    return {"hops": hops, "final_url": current,
            "exceeded": exceeded, "error": error}


def _link_tls_lookup(host):
    """One light TLS measurement for the link card: the default
    handshake plus a verified one -> {ok, verify}."""
    try:
        _tls_handshake(host, 443)
    except Exception:
        return {"ok": False, "verify": None}
    verify = None
    try:
        _tls_handshake(host, 443, verify=True)
        verify = True
    except ssl.SSLCertVerificationError:
        verify = False
    except Exception:
        verify = None
    return {"ok": True, "verify": verify}


def _link_display_url(url):
    """A URL safe to print: any password in the userinfo is
    masked, and the length is capped."""
    try:
        p = urllib.parse.urlparse(url)
        netloc = p.hostname or ""
        if p.port:
            netloc += f":{p.port}"
        if p.username:
            netloc = (p.username + ":***@" if p.password
                      else p.username + "@") + netloc
        shown = urllib.parse.urlunparse(
            (p.scheme, netloc, p.path, "", p.query, ""))
    except Exception:
        shown = url
    return shown[:160]


def link_collect(text, chain_fetch=None, rdap_lookup=None,
                 blocklists_lookup=None, tls_lookup=None,
                 now=None):
    """Full suspicious-link analysis. Returns {ok: False, text}
    for unusable input, else the measured picture: chain, final
    URL, deception flags, domain age, TLS, blocklist reputation
    and the composed verdict with its reasons."""
    chain_fetch = chain_fetch or _link_fetch_chain
    rdap_lookup = rdap_lookup or _domain_rdap
    blocklists_lookup = blocklists_lookup or \
        domain_blocklists_collect
    tls_lookup = tls_lookup or _link_tls_lookup
    now = now or datetime.datetime.now(datetime.timezone.utc)
    raw = (text or "").strip()
    if not raw or len(raw) > _LINK_MAX_URL:
        return {"ok": False,
                "text": "أرسل رابطاً واحداً صحيحاً (http أو "
                        "https)"}
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https") \
            or not parsed.hostname:
        return {"ok": False,
                "text": "أرسل رابطاً واحداً صحيحاً (http أو "
                        "https)"}
    original_url = raw
    chain = chain_fetch(original_url)
    final_url = chain["final_url"]
    final_parsed = urllib.parse.urlparse(final_url)
    final_host = (final_parsed.hostname or "").lower()
    registrable, _main, _subs = link_registrable(final_host)

    flags = {}
    for source_url in (original_url, final_url):
        for flag in link_url_flags(source_url):
            flags.setdefault(flag["id"], flag)
    flags = list(flags.values())

    def add_flag(fid, level, text_):
        if fid not in {f["id"] for f in flags}:
            flags.append({"id": fid, "level": level,
                          "text": text_})

    hops = chain["hops"]
    redirects = max(0, len(hops) - 1)
    if chain["exceeded"]:
        add_flag("chain_too_long", "warn",
                 f"سلسلة التحويل أطول من حدّ الفحص "
                 f"({_LINK_MAX_HOPS} قفزات) — التحويلات اللانهائية "
                 "تقريباً أسلوب إخفاء معروف")
    elif redirects >= 4:
        add_flag("chain_long", "warn",
                 f"سلسلة تحويل طويلة ({redirects} قفزات) قبل "
                 "الوصول إلى الوجهة")
    schemes = [urllib.parse.urlparse(h["url"]).scheme
               for h in hops]
    if "https" in schemes and "http" in schemes[
            schemes.index("https"):]:
        add_flag("chain_downgrade", "warn",
                 "السلسلة تهبط من HTTPS المشفّر إلى HTTP في "
                 "إحدى قفزاتها")

    age = {"created": None, "days": None}
    try:
        rdap = rdap_lookup(registrable)
    except Exception:
        rdap = None
    if rdap and rdap.get("created"):
        try:
            created = datetime.date.fromisoformat(
                str(rdap["created"])[:10])
            days = (now.date() - created).days
            age = {"created": str(rdap["created"])[:10],
                   "days": days}
            if days < 30:
                add_flag("age_new", "high",
                         f"النطاق حديث جداً — أُنشئ قبل {days} "
                         "يوماً فقط؛ نطاقات التصيّد تُسجَّل "
                         "وتُستخدَم في أيامها الأولى")
            elif days < 180:
                add_flag("age_young", "warn",
                         f"النطاق حديث نسبياً — أُنشئ قبل "
                         f"{days} يوماً")
        except Exception:
            age = {"created": None, "days": None}

    tls = None
    if final_parsed.scheme == "https":
        try:
            tls = tls_lookup(final_host)
        except Exception:
            tls = {"ok": False, "verify": None}
        if tls is not None and not tls.get("ok"):
            add_flag("tls_broken", "warn",
                     "تعذّرت مصافحة TLS مع الوجهة — شهادتها "
                     "معدومة أو مكسورة")
        elif tls is not None and tls.get("verify") is False:
            add_flag("tls_untrusted", "warn",
                     "شهادة TLS للوجهة غير موثوقة (سلسلة ثقة "
                     "مرفوضة أو اسم لا يطابق)")

    blocklists = None
    try:
        blocklists = blocklists_lookup(registrable)
    except Exception:
        blocklists = None
    if blocklists:
        for entry in blocklists.get("results", []):
            if entry.get("state") == "listed":
                add_flag(f"listed_{entry['id']}", "high",
                         f"النطاق مُدرج فعلياً في قائمة "
                         f"{entry['label']}"
                         + (f" — {entry['detail']}"
                            if entry.get("detail") else ""))

    order = {"high": 0, "warn": 1, "info": 2}
    flags.sort(key=lambda f: order.get(f["level"], 3))
    if any(f["level"] == "high" for f in flags):
        verdict = "danger"
    elif any(f["level"] == "warn" for f in flags):
        verdict = "caution"
    else:
        verdict = "ok"
    return {"ok": True, "original_url": original_url,
            "final_url": final_url, "hops": hops,
            "exceeded": chain["exceeded"],
            "error": chain["error"],
            "final_host": final_host,
            "registrable": registrable, "flags": flags,
            "age": age, "tls": tls, "blocklists": blocklists,
            "verdict": verdict}


_LINK_VERDICT_LINES = {
    "danger": "🔴 الحكم: خطر مرجّح — لا تفتح هذا الرابط ولا "
              "تدخل فيه أي بيانات",
    "caution": "🟡 الحكم: احذر — علامات اشتباه مقاسة، لا "
               "تدخل بيانات حساسة عبره",
    "ok": "🟢 الحكم: لا علامات خطر ظاهرة في البنود المقاسة",
}


def link_card_lookup(text, **deps):
    """Instant suspicious-link card: chain unwrap + deception
    analysis + age/TLS/reputation of the final domain."""
    res = link_collect(text, **deps)
    if not res["ok"]:
        return f"❌ {res['text']}."
    lines = ["🔗 كاشف الروابط المشبوهة",
             f"الرابط كما أُرسل: "
             f"{_link_display_url(res['original_url'])}"]
    hops = res["hops"]
    if res["error"] and len(hops) <= 1:
        lines.append("⚠️ تعذّر فتح الرابط نفسه من هنا (قد "
                     "يكون ميتاً أو يحجب الفاحصات) — الحكم "
                     "أدناه من التحليل الساكن وعمر النطاق "
                     "وسمعته فقط.")
    else:
        lines.append(f"\n⛓️ سلسلة التحويل: {len(hops)} محطة")
        for i, hop in enumerate(hops, 1):
            st = hop["status"]
            lines.append(
                f"  {i}. {_link_display_url(hop['url'])}"
                + (f" — HTTP {st}" if st is not None
                   else " — تعذّر الجلب"))
        if res["exceeded"]:
            lines.append("  … وتستمر السلسلة بعد حدّ الفحص.")
        lines.append(f"الوجهة النهائية: "
                     f"{_link_display_url(res['final_url'])}")
    lines.append(f"النطاق النهائي: {res['registrable']}")
    age = res["age"]
    if age.get("created"):
        lines.append(f"عمر النطاق: أُنشئ في {age['created']} "
                     f"(منذ ~{age['days']} يوماً) — RDAP")
    else:
        lines.append("عمر النطاق: تعذّر تحديده من RDAP الآن "
                     "— لا حكم على هذا البند")
    if res["tls"] is not None:
        tls = res["tls"]
        if tls.get("ok") and tls.get("verify") is True:
            lines.append("TLS: مصافحة سليمة وشهادة موثوقة ✅")
        elif tls.get("ok"):
            lines.append("TLS: مصافحة تمت، والتحقق الكامل من "
                         "الشهادة لم يكتمل")
        else:
            lines.append("TLS: تعذّرت المصافحة مع الوجهة")
    blocklists = res["blocklists"]
    if blocklists:
        parts = []
        for entry in blocklists.get("results", []):
            state = entry.get("state")
            if state == "listed":
                parts.append(f"{entry['label']}: مُدرج 🔴")
            elif state == "clean":
                parts.append(f"{entry['label']}: غير مدرج")
            elif state == "refused":
                parts.append(f"{entry['label']}: تعذّر "
                             "الاستعلام (رفض القائمة)")
            else:
                parts.append(f"{entry['label']}: تعذّر "
                             "الاستعلام")
        lines.append("السمعة: " + "؛ ".join(parts))
    lines.append("")
    lines.append(_LINK_VERDICT_LINES[res["verdict"]])
    reasons = [f for f in res["flags"] if f["level"] != "info"]
    notes = [f for f in res["flags"] if f["level"] == "info"]
    if reasons:
        lines.append("الأسباب المقاسة:")
        for flag in reasons:
            icon = "🔴" if flag["level"] == "high" else "🟡"
            lines.append(f"  {icon} {flag['text']}")
    if notes:
        lines.append("ملاحظات سياق:")
        for flag in notes:
            lines.append(f"  ℹ️ {flag['text']}")
    if res["verdict"] == "ok":
        lines.append("فُحص: بنية الرابط والاسم، سلسلة "
                     "التحويل، عمر النطاق، TLS، وقوائم الحظر "
                     "الثلاث.")
    lines.append("\nتنبيه ثابت: الحكم من علامات قابلة للقياس "
                 "فقط (بنية الرابط وسلسلته وعمر النطاق وسمعته) "
                 "— لا يفتح البوت الصفحة ولا ينفّذ محتواها، "
                 "والرابط النظيف ظاهرياً قد يخفي محتوى ضاراً "
                 "لا يُرى بلا فتح كامل. عند الشك: ادخل الموقع "
                 "بكتابة عنوانه الرسمي بنفسك لا من الرابط.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.22
# Scam-message analyzer (bot v12.22): the user pastes the TEXT
# of a suspicious SMS/WhatsApp/email; the analysis is PURELY
# LOCAL rule-based social-engineering detection — nothing is
# sent anywhere and no link is ever fetched (links found in
# the text get only the v12.21 string-level host analysis).
# Marker families carry documented weights; every fired
# marker is quoted verbatim with its explanation, and the
# card ends with a «ماذا تفعل» action block and the standing
# honesty footer: linguistic/behavioural signs only — a
# clean-looking message is not a guarantee and a flagged one
# is not a final conviction.

_SCAM_MAX_TEXT = 4000

# (family id, Arabic label, weight, [(regex, why), ...]).
# Arabic patterns match the raw text; English ones are
# case-insensitive. A family contributes its weight ONCE,
# however many of its markers fire (up to 3 quotes shown).
_SCAM_FAMILIES = (
    ("code_request", "🔑 طلب رمز تحقق أو كلمة مرور", 4, (
        (r"أرسل\s+(?:لنا\s+|إلينا\s+)?(?:(?:رمز|الكود)"
         r"(?:\s+(?:التحقق|التأكيد))?|كلمة المرور|"
         r"الرقم السري)",
         "يطلب إرسال رمز أو سرّ — الجهات الحقيقية لا تطلب "
         "الرموز الواصلة إليك أبداً"),
        (r"(?:رمز|كود)\s+(?:التحقق|التأكيد)",
         "ذكر «رمز التحقق» في سياق طلب — وقود الاحتيال "
         "الأول لاختراق الحسابات"),
        (r"شارك\s+(?:الرمز|الكود|كلمة المرور)",
         "يطلب مشاركة رمز/كلمة مرور"),
        (r"أدخل\s+(?:رمز|كلمة المرور|الرقم السري)",
         "يطلب إدخال رمز أو كلمة مرور عبر الرسالة/الرابط"),
        (r"send\s+(?:us\s+)?(?:the\s+)?(?:code|otp|"
         r"password|pin)\b",
         "يطلب إرسال رمز أو كلمة مرور"),
        (r"verification\s+code|one[- ]time\s+(?:password|"
         r"code)|\bOTP\b",
         "يستدعي رموز التحقق لمرة واحدة — لا تُشارك أبداً"),
    )),
    ("authority", "🏦 ادّعاء جهة رسمية أو مالية", 3, (
        (r"نحن\s+(?:من\s+)?(?:بنك|شركة|إدارة|مؤسسة|فريق)",
         "الرسالة تدّعي أنها جهة رسمية/مالية — الادّعاء "
         "نصّي ولا يثبت الهوية"),
        (r"إدارة\s+(?:الجمارك|الأمن|البنك|الحسابات|"
         r"الاحتيال|المخاطر)",
         "ينتحل إدارة رسمية (جمارك/أمن/بنك)"),
        (r"البنك المركزي|وزارة\s+(?:الداخلية|المالية|"
         r"الصحة|الاتصالات)|شرطة|الجمارك",
         "يستدعي سلطة رسمية لبثّ الخوف والطاعة"),
        (r"بنك\s+(?:اليمن|الكريمي|الأمل|التضامن|سبأ|"
         r"الأهلي|الراجحي|الإنماء|الرياض|قطر)",
         "يذكر بنكاً بعينه ليبدو رسمياً"),
        (r"شركة\s+(?:الشحن|أرامكس|الاتصالات)|خدمة العملاء",
         "ينتحل شركة شحن/اتصالات أو خدمة عملاء"),
        (r"(?:this is|we are|from)\s+(?:the\s+)?(?:bank|"
         r"security department|customer service|customs)",
         "يدّعي بالإنجليزية أنه بنك/جهة رسمية"),
    )),
    ("prize", "🎁 إغراء بجائزة أو مال", 3, (
        (r"ربحت|فزت\s+ب",
         "وعد فوري بفوز لم تشارك فيه غالباً"),
        (r"مبروك",
         "تهنئة بفوز — فاتحة رسائل الجوائز الوهمية "
         "الكلاسيكية"),
        (r"جائزة|جوائز|مكافأة نقدية",
         "يغري بجائزة/مكافأة"),
        (r"استلم\s+(?:جائزتك|أرباحك|هديتك|المبلغ)",
         "يدفعك لـ«استلام» مال غير موجود"),
        (r"السحب\s+(?:الأسبوعي|الشهري|اليومي)",
         "يستند إلى «سحب» دوري لا دليل عليه"),
        (r"you\s+(?:have\s+)?won|congratulations|"
         r"claim\s+your\s+(?:prize|reward)|\bprize\b|"
         r"lottery",
         "وعد فوز/جائزة بالإنجليزية"),
    )),
    ("payment_channel", "💸 دفع عبر قناة شخصية", 3, (
        (r"(?:حوّل|حول|أرسل|ادفع)[^.]{0,30}?(?:حساب\s+"
         r"شخصي|محفظة|حوالة)",
         "يطلب مالاً إلى حساب شخصي/محفظة/حوالة — الجهات "
         "الرسمية لا تتقاضى هكذا"),
        (r"حساب\s+(?:شخصي|باسم\s+\w+)",
         "حساب باسم شخص لا باسم جهة"),
        (r"(?:ادفع|دفع|تسديد|سدّد)\s+رسوم",
         "يطلب «رسوماً» مقدماً — رسوم الإطلاق خدعة "
         "الجوائز الأولى"),
        (r"رسوم\s+(?:الإطلاق|الإفراج|التخليص)",
         "«رسوم إطلاق/إفراج» — لا توجد في أي إجراء حقيقي"),
        (r"pay\s+(?:a\s+)?(?:fee|fees|charges?)\s+(?:to|"
         r"via|through)|personal\s+account|western\s+"
         r"union|money\s?gram",
         "يطلب رسوماً عبر قناة شخصية/حوالة"),
    )),
    ("urgency", "⏰ ضغط واستعجال وتهديد", 2, (
        (r"سيتم\s+(?:إيقاف|إغلاق|تعليق|تجميد|حظر|إلغاء)"
         r"\s+(?:حسابك|بطاقتك|خدمتك|رقمك)",
         "تهديد بإيقاف الحساب — الاستعجال يمنعك من "
         "التفكير والتحقق"),
        (r"خلال\s+\d+\s+(?:ساعة|ساعات|يوم|أيام)",
         "مهلة قصيرة مصطنعة للضغط"),
        (r"آخر\s+(?:فرصة|تحذير|إنذار|محاولة)",
         "«آخر فرصة/تحذير» — ضغط نفسي مقصود"),
        (r"فوراً|فورا|على الفور|تحذير أخير",
         "استعجال صريح: «فوراً»"),
        (r"within\s+\d+\s+hours?|account\s+will\s+be\s+"
         r"(?:closed|suspended|blocked|frozen)|final\s+"
         r"(?:notice|warning)|act\s+now|\burgent\b|"
         r"immediately",
         "تهديد/استعجال بالإنجليزية"),
    )),
    ("phone_lure", "📞 دفع للاتصال برقم في الرسالة", 2, (
        (r"(?:اتصل|راسل|تواصل|راسلنا|اتصل بنا)[^.]{0,30}?"
         r"\+?\d[\d\s\-]{7,}\d",
         "يدفعك للاتصال/المراسلة على رقم من الرسالة نفسها "
         "— أرقام الجهات الحقيقية من موقعها الرسمي فقط"),
        (r"واتساب[^.]{0,30}?\+?\d[\d\s\-]{7,}\d",
         "يحوّل التواصل إلى واتساب رقم غريب — قناة "
         "الاحتيال المفضلة"),
    )),
)

_SCAM_URL_RE = re.compile(
    r"https?://[^\s<>\"'\)\]\}،]+"
    r"|(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|t\.co|"
    r"is\.gd|shorturl\.at|tiny\.cc)/[^\s<>\"'\)\]\}،]+")

# How v12.21 host-deception flags weigh inside a message.
_SCAM_LINK_WEIGHTS = {"brand_lookalike": 4, "mixed_script": 4,
                      "at_trick": 4, "ip_literal": 3,
                      "punycode": 2, "shortener": 2,
                      "scheme_http": 1}

_SCAM_ACTIONS = (
    "لا تضغط أي رابط في الرسالة ولا تفتح أي مرفق.",
    "لا ترسل أي رمز تحقق أو كلمة مرور أو رقم بطاقة — "
    "البنوك والجهات الحقيقية لا تطلبها بالرسائل أبداً.",
    "لا تدفع أي «رسوم» لاستلام جائزة أو إطلاق شحنة.",
    "تحقّق من قناة رسمية مستقلة: افتح تطبيق الجهة أو "
    "موقعها بكتابة عنوانه بنفسك، أو اتصل برقمها المنشور "
    "رسمياً — لا بأرقام الرسالة.",
    "احذف الرسالة وبلّغ عنها في تطبيق المراسلة/البريد.",
    "إن كنت قد أرسلت رمزاً أو بيانات أو مالاً: تواصل "
    "مع بنكك فوراً من رقمه الرسمي وغيّر كلمة مرورك "
    "وفعّل التحقق بخطوتين.",
)


def scam_analyze(text):
    """Pure local social-engineering analysis of pasted
    message text -> {score, verdict, families, urls}.
    Performs NO network access of any kind: links in the
    text are analyzed as strings only (v12.21 host flags)."""
    text = (text or "")[:_SCAM_MAX_TEXT]
    families = []
    score = 0
    for fid, label, weight, patterns in _SCAM_FAMILIES:
        hits = []
        for pattern, why in patterns:
            rx = re.compile(pattern, re.IGNORECASE)
            for m in rx.finditer(text):
                quote = re.sub(r"\s+", " ",
                               m.group(0)).strip()
                if quote and quote not in {
                        h["quote"] for h in hits}:
                    hits.append({"quote": quote[:70],
                                 "why": why})
                if len(hits) >= 3:
                    break
            if len(hits) >= 3:
                break
        if hits:
            families.append({"id": fid, "label": label,
                             "weight": weight, "hits": hits})
            score += weight
    urls = []
    seen = set()
    for m in _SCAM_URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;:!؟?")
        if url in seen:
            continue
        seen.add(url)
        full = url if url.startswith(
            ("http://", "https://")) else "https://" + url
        flags = [f for f in link_url_flags(full)
                 if f["id"] in _SCAM_LINK_WEIGHTS]
        urls.append({"url": url, "flags": flags})
        if len(urls) >= 5:
            break
    link_weight = 0
    for entry in urls:
        for flag in entry["flags"]:
            link_weight = max(
                link_weight,
                _SCAM_LINK_WEIGHTS.get(flag["id"], 0))
    if link_weight:
        families.append({
            "id": "link_risk", "label": "🔗 رابط بخداع في "
                                       "بنيته",
            "weight": link_weight,
            "hits": [{"quote": entry["url"][:70],
                      "why": "؛ ".join(
                          f["text"] for f in entry["flags"])}
                     for entry in urls if entry["flags"]]})
        score += link_weight
    if score >= 7:
        verdict = "danger"
    elif score >= 2:
        verdict = "caution"
    else:
        verdict = "ok"
    return {"score": score, "verdict": verdict,
            "families": families, "urls": urls}


_SCAM_VERDICT_LINES = {
    "danger": "🔴 الحكم: احتيال مرجّح — لا تتفاعل مع هذه "
              "الرسالة إطلاقاً",
    "caution": "🟡 الحكم: علامات اشتباه — تعامل معها "
               "كاحتيال حتى تتحقق من قناة رسمية",
    "ok": "🟢 الحكم: لا علامات احتيال ظاهرة في النص",
}


def scam_card_lookup(text):
    """Instant scam-message card: local marker analysis,
    quoted evidence, and what to do. Nothing is sent
    anywhere; the pasted text is never stored or logged."""
    raw = (text or "").strip()
    if len(raw) < 10:
        return ("❌ أرسل نصّ الرسالة المشبوهة كاملاً "
                "(١٠ أحرف على الأقل).")
    res = scam_analyze(raw)
    lines = ["💬 محلّل رسائل الاحتيال",
             f"درجة العلامات: {res['score']}",
             _SCAM_VERDICT_LINES[res["verdict"]]]
    if res["families"]:
        lines.append("\nالعلامات المرصودة (بالنصّ كما ورد):")
        for fam in res["families"]:
            lines.append(f"\n{fam['label']} "
                         f"(+{fam['weight']}):")
            for hit in fam["hits"]:
                lines.append(f"  • «{hit['quote']}» — "
                             f"{hit['why']}")
    if res["urls"]:
        lines.append("\n🔗 روابط وردت في النص (حُلّلت "
                     "ساكناً فقط — لم تُفتح):")
        for entry in res["urls"]:
            if entry["flags"]:
                lines.append(f"  • {entry['url'][:80]} — "
                             "علامات في بنيته (انظر أعلاه)")
            else:
                lines.append(f"  • {entry['url'][:80]} — "
                             "لا علامات خداع في بنية الرابط "
                             "نفسه")
    elif res["verdict"] != "ok":
        lines.append("\n(لا روابط في النص — الخداع كله في "
                     "الكلام نفسه.)")
    lines.append("\n✅ ماذا تفعل:")
    for i, action in enumerate(_SCAM_ACTIONS, 1):
        lines.append(f"  {i}. {action}")
    lines.append("\nتنبيه ثابت: تحليل علامات لغوية "
                 "وسلوكية محلي بالكامل — لم يغادر النصّ "
                 "جهاز البوت ولم يُخزَّن. رسالة نظيفة "
                 "العلامات ليست ضمان أمان (قد يكون الخداع "
                 "في المكالمة أو المرفق)، ورسالة موسومة "
                 "ليست إدانة نهائية لمرسلها — التحقق من "
                 "قناة رسمية هو الحكم الأخير دائماً.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.23
# Breached-password checker (bot v12.23): Have I Been Pwned
# range API with k-anonymity. The user sends ONE password in
# the dedicated flow; the bot SHA-1-hashes it locally and
# sends ONLY the first 5 hex chars of the hash to
# api.pwnedpasswords.com — the password itself and the rest
# of the hash never leave the bot host, and the suffix match
# happens locally against the returned range. HARD RULES
# (test-enforced): the password is never logged, never
# stored, and never echoed in any reply; the prompt AND the
# verdict both instruct the user to delete their message;
# HIBP padding entries (count 0) are not findings; and when
# HIBP is unreachable the card says so and gives NO verdict.

_PWNED_MAX_PASSWORD = 200
_PWNED_RANGE_URL = "https://api.pwnedpasswords.com/range/"


def _pwned_fetch(prefix):
    """GET the HIBP range for exactly one 5-hex-char prefix.
    By construction this function can only ever transmit the
    prefix — it never receives the password or the full
    hash. Raises on any transport/HTTP failure."""
    if not re.fullmatch(r"[0-9A-F]{5}", prefix or ""):
        raise ValueError("prefix must be 5 hex chars")
    req = urllib.request.Request(
        _PWNED_RANGE_URL + prefix,
        headers={"User-Agent": "HarisAI-Telegram-Bot",
                 "Add-Padding": "true"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.read(2_000_000).decode("utf-8", "replace")


def _pwned_parse(body):
    """HIBP range body -> {suffix: count}. Malformed lines
    are ignored; suffixes are upper-cased."""
    out = {}
    for line in (body or "").splitlines():
        suffix, sep, count = line.partition(":")
        if not sep:
            continue
        suffix = suffix.strip().upper()
        try:
            out[suffix] = int(count.strip())
        except ValueError:
            continue
    return out


def pwned_check(password, fetch=None):
    """k-anonymity breach lookup -> {found, count}. Only
    the first 5 chars of the SHA-1 ever reach the fetch
    function. Padding entries (count 0) are NOT findings.
    Raises whatever the fetch raises."""
    fetch = fetch or _pwned_fetch
    digest = hashlib.sha1(
        (password or "").encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    counts = _pwned_parse(fetch(prefix))
    count = counts.get(suffix)
    found = bool(count and count > 0)
    return {"found": found, "count": count if found else 0}


def pwned_card(password, fetch=None):
    """The /pwned verdict text. The password is used only
    as the hash input inside pwned_check and NEVER appears
    in any returned string, on any path."""
    pw = password or ""
    if not pw.strip():
        return "❌ أرسل كلمة مرور واحدة للفحص."
    if len(pw) > _PWNED_MAX_PASSWORD:
        return ("❌ الرسالة أطول من كلمة مرور معقولة "
                "(الحد ٢٠٠ حرف) — أرسل كلمة المرور وحدها.")
    try:
        res = pwned_check(pw, fetch=fetch)
    except Exception:
        return ("❌ تعذّر الوصول إلى قاعدة Have I Been "
                "Pwned الآن — لا حكم على هذه الكلمة. حاول "
                "لاحقاً.\n🗑️ احذف رسالتك التي فيها كلمة "
                "المرور من المحادثة الآن.")
    lines = ["🔑 كشف اختراق كلمات المرور",
             "كيف فُحصت بأمان: حُسبت بصمة SHA-1 لكلمتك "
             "محلياً، وأُرسلت أول 5 أحرف منها فقط إلى قاعدة "
             "Have I Been Pwned (تقنية k-anonymity)، وقورن "
             "باقي البصمة محلياً — كلمتك نفسها لم تغادر "
             "جهاز البوت، ولم تُخزَّن ولم تُسجَّل."]
    if res["found"]:
        lines.append(
            f"\n⚠️ الحكم: هذه الكلمة مخترقة — ظهرت "
            f"{res['count']:,} مرة في تسريبات موثّقة "
            "تجمعها القاعدة.")
        lines.append("افعل الآن:")
        lines.append("  1. غيّرها فوراً في كل حساب "
                     "تُستخدم فيه — كلمة ظهرت في تسريب "
                     "ستُجرَّب آلياً ضد حساباتك (حشو "
                     "بيانات الاعتماد).")
        lines.append("  2. لا تستخدمها ولا أي تعديل "
                     "بسيط عليها في أي مكان آخر أبداً.")
        lines.append("  3. كلمة فريدة لكل حساب + تحقق "
                     "بخطوتين، ومدير كلمات مرور يحفظها "
                     "عنك.")
    else:
        lines.append("\n✅ الحكم: لم تظهر هذه الكلمة في "
                     "قاعدة التسريبات المعروفة حتى الآن.")
        lines.append("تنبيه صدق: غيابها من هذه القاعدة "
                     "لا يعني أنها قوية — كلمة قصيرة أو "
                     "متوقَّعة قد تكون نظيفة هنا وسهلة "
                     "التخمين معاً. القوة الحقيقية: طول "
                     "(١٤+ حرفاً) وعشوائية وفرادة لكل "
                     "حساب.")
    lines.append("\n🗑️ احذف رسالتك التي فيها كلمة "
                 "المرور من المحادثة الآن — تبقى في "
                 "سجلّ محادثتك ما لم تحذفها بنفسك.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.24
# Cloud storage buckets (bot v12.24): from ONE domain the bot
# derives a bounded list of candidate bucket names (<=40) and
# probes each name's existence/exposure STATUS on the three
# big object stores with plain HTTPS requests. STATUS ONLY:
# for a publicly listable bucket the card reports that it is
# listable plus the NUMBER of entries on the first listing
# page — object names are never rendered and no object is
# ever fetched. Measured semantics (live, from the build
# egress, 2026-12-01): S3 answers 200+ListBucketResult XML
# for a public listing, 403 for an existing private bucket,
# 404 NoSuchBucket for an absent one, and 301 (with the
# region endpoint in the body) for a bucket living in
# another region — the interpreter re-probes that endpoint
# once. GCS answers the same XML semantics (200 listing /
# 403 private / 404 NoSuchBucket). Azure Blob storage
# account names cannot contain hyphens, so only the
# conforming flattened subset is probed; an Azure account
# answers ANY HTTP status when it exists and does not
# resolve/connect at all when it does not — so Azure claims
# stay at the «حساب موجود/غير موجود» level and container
# exposure is never inferred. Candidate names are guesses:
# the honest-zero line and the footer both say that finding
# nothing proves nothing about names not generated.

_BUCKETS_TIMEOUT = 10
_BUCKETS_SOFT_DEADLINE = 150    # seconds per collect; probes
                                # past it are «تعذّر الحكم»
_BUCKETS_MAX_CANDIDATES = 40
_BUCKETS_MAX_BODY = 262144      # 256 KB read cap per probe
_BUCKETS_MAX_SHOWN_PRIVATE = 10
_BUCKETS_WORDS = ("backup", "backups", "assets", "uploads",
                  "files", "data", "media", "static", "images",
                  "docs", "dev", "staging", "prod", "app",
                  "web", "storage", "archive", "logs")
_BUCKETS_CONCAT_WORDS = _BUCKETS_WORDS[:11]
_BUCKETS_PREFIX_WORDS = _BUCKETS_WORDS[:9]
_AZURE_NAME_RE = re.compile(r"^[a-z0-9]{3,24}$")

_BUCKETS_FIX_PUBLIC = (
    "أغلق الإدراج العام فوراً: فعّل حظر الوصول العام "
    "(Public Access Block في S3 / إلغاء الإدراج العام في "
    "GCS) وراجع سياسة الدلو وقوائم ACL — أي شخص في العالم "
    "يستطيع الآن تعداد ملفاتك وتنزيلها بلا أي حساب، وراجع "
    "سجلّات الوصول بحثاً عن قراءات غريبة.")


def buckets_candidates(label):
    """Bounded candidate bucket names from one registrable
    label: the label itself, hyphenated suffix variants for
    the documented word set, concatenated variants for the
    most common words, and hyphenated prefix variants —
    deduped, order-stable, hard-capped at
    _BUCKETS_MAX_CANDIDATES."""
    label = (label or "").strip().lower()
    out, seen = [], set()

    def add(name):
        if (name and name not in seen
                and len(out) < _BUCKETS_MAX_CANDIDATES):
            seen.add(name)
            out.append(name)

    add(label)
    for word in _BUCKETS_WORDS:
        add(f"{label}-{word}")
    for word in _BUCKETS_CONCAT_WORDS:
        add(f"{label}{word}")
    for word in _BUCKETS_PREFIX_WORDS:
        add(f"{word}-{label}")
    return out


def buckets_azure_candidates(candidates):
    """The Azure-conforming subset: account names are 3–24
    lowercase alphanumerics with NO hyphens, so hyphenated
    candidates are flattened (a company that cannot use the
    hyphen registers the flat form) and filtered by the
    naming rule; deduped, order-stable."""
    out, seen = [], set()
    for name in candidates:
        flat = (name or "").replace("-", "")
        if _AZURE_NAME_RE.match(flat) and flat not in seen:
            seen.add(flat)
            out.append(flat)
    return out


class _BucketsNoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects are evidence here (an S3 301 names the
    bucket's region), never something to follow blindly."""

    def redirect_request(self, req, fp, code, msg, headers,
                         newurl):
        return None


def _buckets_fetch(url):
    """One plain HTTPS probe -> {"status": int|None,
    "body": str, "error": str|None}. HTTP statuses are DATA
    (never raised); only transport failures set error."""
    req = urllib.request.Request(
        url, headers={"User-Agent": _BROWSER_UA})
    opener = urllib.request.build_opener(_BucketsNoRedirect())
    try:
        with opener.open(req, timeout=_BUCKETS_TIMEOUT) as resp:
            return {"status": getattr(resp, "status", None)
                    or getattr(resp, "code", None),
                    "body": resp.read(_BUCKETS_MAX_BODY).decode(
                        "utf-8", "replace"),
                    "error": None}
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(_BUCKETS_MAX_BODY).decode(
                "utf-8", "replace")
        except Exception:
            body = ""
        return {"status": exc.code, "body": body,
                "error": None}
    except Exception as exc:
        return {"status": None, "body": "",
                "error": type(exc).__name__}


def _buckets_count_entries(body):
    """Entries on the first listing page — a COUNT only.
    Object names in the XML are never extracted anywhere."""
    return (body or "").count("<Contents>")


def buckets_interpret_s3(name, res, fetch=None, _depth=0):
    """S3 probe result -> {"status", "count", "note"} with
    status in listable|private|absent|unknown. A 301 names
    the region endpoint in its body; it is re-probed ONCE
    and judged by the same rules."""
    if res.get("error") or res.get("status") is None:
        return {"status": "unknown", "count": None,
                "note": "تعذّر الوصول إلى S3"}
    status, body = res["status"], res.get("body") or ""
    if status == 200 and "<ListBucketResult" in body:
        return {"status": "listable",
                "count": _buckets_count_entries(body),
                "note": ""}
    if status == 403:
        return {"status": "private", "count": None, "note": ""}
    if status == 404:
        if "NoSuchBucket" in body:
            return {"status": "absent", "count": None,
                    "note": ""}
        return {"status": "unknown", "count": None,
                "note": "ردّ 404 بلا توقيع NoSuchBucket"}
    if status == 301:
        match = re.search(r"<Endpoint>([^<]+)</Endpoint>",
                          body)
        if match and fetch is not None and _depth == 0:
            endpoint = match.group(1).strip()
            again = buckets_interpret_s3(
                name, fetch(f"https://{endpoint}/"),
                fetch, _depth=1)
            if again["status"] in ("listable", "private"):
                again["note"] = f"المنطقة: {endpoint}"
                return again
        return {"status": "private", "count": None,
                "note": "موجود في منطقة أخرى (301)"}
    return {"status": "unknown", "count": None,
            "note": f"ردّ غير متوقّع: {status}"}


def buckets_interpret_gcs(name, res):
    """GCS probe result -> {"status", "count", "note"}:
    the XML API answers a public listing with 200, a
    private bucket with 403, and an absent one with
    404 NoSuchBucket."""
    if res.get("error") or res.get("status") is None:
        return {"status": "unknown", "count": None,
                "note": "تعذّر الوصول إلى GCS"}
    status, body = res["status"], res.get("body") or ""
    if status == 200 and "<ListBucketResult" in body:
        return {"status": "listable",
                "count": _buckets_count_entries(body),
                "note": ""}
    if status == 403:
        return {"status": "private", "count": None, "note": ""}
    if status == 404:
        return {"status": "absent", "count": None, "note": ""}
    return {"status": "unknown", "count": None,
            "note": f"ردّ غير متوقّع: {status}"}


def buckets_interpret_azure(name, res):
    """Azure probe result -> {"status", "count", "note"}
    with status in exists|absent|unknown ONLY: an existing
    storage account answers some HTTP status at its service
    root, a nonexistent one does not resolve/connect at
    all. Container-level exposure is never inferred."""
    if res.get("error") or res.get("status") is None:
        return {"status": "absent", "count": None,
                "note": "لا استجابة — لا حساب بهذا الاسم "
                        "على الأرجح"}
    return {"status": "exists", "count": None,
            "note": f"أجاب HTTP {res['status']}"}


def buckets_collect(domain, fetch=None, clock=None):
    """Probe the derived candidate names on S3, GCS and
    Azure -> {"ok", "domain", "label", "results", "counts",
    "checked"}. results holds only NON-absent verdicts
    (listable/private/exists/unknown); counts tallies every
    verdict per platform run. Probes past the soft deadline
    are recorded as unknown, never skipped silently."""
    fetch = fetch or _buckets_fetch
    clock = clock or time.time
    started = clock()
    parts = (domain or "").split(".")
    label = parts[-2] if len(parts) >= 2 else (parts[0]
                                               if parts else "")
    candidates = buckets_candidates(label)
    azure_names = buckets_azure_candidates(candidates)
    results = []
    counts = {"listable": 0, "private": 0, "exists": 0,
              "absent": 0, "unknown": 0}

    def run(platform, name, url, interpret):
        if clock() - started > _BUCKETS_SOFT_DEADLINE:
            verdict = {"status": "unknown", "count": None,
                       "note": "تجاوز حدّ وقت الفحص"}
        else:
            try:
                verdict = interpret(name, fetch(url))
            except Exception:
                verdict = {"status": "unknown", "count": None,
                           "note": "تعذّر المجسّ"}
        counts[verdict["status"]] = \
            counts.get(verdict["status"], 0) + 1
        if verdict["status"] != "absent":
            results.append({
                "platform": platform, "name": name,
                "status": verdict["status"],
                "count": verdict["count"],
                "note": verdict["note"]})

    for name in candidates:
        run("AWS S3", name,
            f"https://{name}.s3.amazonaws.com/",
            lambda n, r: buckets_interpret_s3(n, r, fetch))
        run("Google GCS", name,
            f"https://storage.googleapis.com/{name}",
            buckets_interpret_gcs)
    for name in azure_names:
        run("Azure Blob", name,
            f"https://{name}.blob.core.windows.net/",
            buckets_interpret_azure)
    return {"ok": True, "domain": domain, "label": label,
            "results": results, "counts": counts,
            "checked": {"AWS S3": len(candidates),
                        "Google GCS": len(candidates),
                        "Azure Blob": len(azure_names)}}


def buckets_card_lookup(text):
    """Cloud-buckets card: derived candidate names probed on
    the three object stores; status only, entry COUNTS for
    public listings, object names never shown."""
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or ""
    try:
        domain = validate_host(raw)
    except ValueError as exc:
        return f"❌ {exc}"
    res = buckets_collect(domain)
    total = sum(res["checked"].values())
    lines = [f"🪣 الدلاء السحابية المكشوفة — {domain}",
             f"  اشتُقّت {len(buckets_candidates(res['label']))} "
             f"أسماء مرشّحة من «{res['label']}» وفُحصت على "
             f"المنصات الثلاث ({total} مجسّاً): "
             + " · ".join(f"{p}: {n}"
                          for p, n in res["checked"].items())]
    counts = res["counts"]
    lines.append(
        f"  النتائج: مفتوح الإدراج {counts['listable']} · "
        f"موجود ومغلق {counts['private']} · حسابات Azure "
        f"موجودة {counts['exists']} · غير موجود "
        f"{counts['absent']} · تعذّر الحكم {counts['unknown']}")
    public = [r for r in res["results"]
              if r["status"] == "listable"]
    closed = [r for r in res["results"]
              if r["status"] in ("private", "exists")]
    for item in public:
        lines.append("")
        lines.append(f"🔴 دلو مفتوح الإدراج علناً — "
                     f"{item['platform']}: {item['name']}")
        lines.append(f"  ملفات ظاهرة في أول صفحة إدراج: "
                     f"{item['count']} (أسماء الملفات لا "
                     f"تُعرض أبداً ولا يُفتح أي ملف)")
        if item["note"]:
            lines.append(f"  {item['note']}")
        lines.append(f"  الإصلاح: {_BUCKETS_FIX_PUBLIC}")
    if closed:
        lines.append("")
        lines.append("🔵 موجود لكنه مغلق (معلومة — ليس "
                     "ثغرة بحدّ ذاته):")
        for item in closed[:_BUCKETS_MAX_SHOWN_PRIVATE]:
            note = f" — {item['note']}" if item["note"] else ""
            lines.append(f"  • {item['platform']}: "
                         f"{item['name']}{note}")
        if len(closed) > _BUCKETS_MAX_SHOWN_PRIVATE:
            lines.append(f"  • …و{len(closed) - _BUCKETS_MAX_SHOWN_PRIVATE} "
                         "أخرى")
    if not public and not closed:
        lines.append("\n✅ لا دلاء مكتشفة بالأسماء المولّدة "
                     "على المنصات الثلاث.")
    lines.append(
        "\nملاحظة: الأسماء المفحوصة تخمينات مشتقة من اسم "
        "النطاق بقواعد معلنة (الاسم نفسه ولاحقات وسوابق "
        "شائعة) — غياب النتيجة ليس ضماناً بغياب أي دلو باسم "
        "آخر. الفحص حالة فقط: لا يُفتح أي ملف ولا يُنزَّل "
        "أي محتوى، وأسماء الملفات داخل الدلاء المفتوحة لا "
        "تُعرض أبداً — يُذكر عددها فقط. حسابات Azure "
        "تُحسم بدرجة «موجود/غير موجود» فقط لأن خدمتها لا "
        "تكشف حالة الحاويات من الجذر.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.25
# Docker Hub public image config secrets (bot v12.25): the
# user names a Docker Hub namespace or a search keyword;
# the bot finds up to 5 public images via the Hub search
# API, takes each image's `latest` (or first listed) tag,
# obtains the registry's ANONYMOUS pull token, resolves
# manifest -> config blob, and scans the image CONFIG
# METADATA — the Env array and Labels — with the 25
# families. Config metadata only, by construction: layer
# blobs and file contents are never requested (the only
# blob ever fetched is the config digest the manifest
# itself names). Image configs are a real leak channel:
# build-time ENV values (database URLs, cloud keys) are
# world-readable for every public image. Env pairs are
# assignments, so each pair is scanned twice — raw, and
# rendered as KEY="VALUE" — because several families key
# on quoted assignment syntax; findings dedupe on
# (type, masked) per context so the double scan never
# double-reports. Every step is measured: a step that
# fails is named in the card for that image, and if the
# Hub search itself cannot be reached the card says so
# and judges nothing. Measured live from the build
# egress (2026-12-01): Hub search, anonymous token,
# registry manifest index, and config blob all answer.

_DOCKER_MAX_IMAGES = 5
_DOCKER_MAX_BYTES = 2000000     # 2 MB read cap per JSON
_DOCKER_TIMEOUT = 20
_DOCKER_HUB_SEARCH = ("https://hub.docker.com/v2/search/"
                      "repositories/")
_DOCKER_HUB_TAGS = "https://hub.docker.com/v2/repositories/"
_DOCKER_AUTH_URL = "https://auth.docker.io/token"
_DOCKER_REGISTRY = "https://registry-1.docker.io"
_DOCKER_ACCEPT = ", ".join((
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json"))


class _DockerStepError(Exception):
    """A named pipeline step failed for one image."""

    def __init__(self, stage):
        super().__init__(stage)
        self.stage = stage


def _docker_fetch_json(url, headers=None):
    """One JSON GET for the Docker pipeline (browser UA,
    20s, 2 MB cap). Raises on any transport/HTTP/JSON
    failure — callers name the step that failed."""
    req = urllib.request.Request(
        url, headers={"User-Agent": _BROWSER_UA,
                      "Accept": "application/json",
                      **(headers or {})})
    with urllib.request.urlopen(
            req, timeout=_DOCKER_TIMEOUT) as resp:
        return json.loads(
            resp.read(_DOCKER_MAX_BYTES).decode(
                "utf-8", "replace"))


def _docker_registry_repo(repo_name):
    """Hub search names official images bare ('nginx');
    the registry and the Hub repositories API both want
    the 'library/' prefix for them."""
    return (repo_name if "/" in repo_name
            else "library/" + repo_name)


def docker_pick_manifest(index):
    """Manifest-list/index -> one image manifest digest:
    linux/amd64 first, then any concrete platform
    (skipping attestation entries whose platform is
    'unknown'), then simply the first entry. None when
    the list is empty."""
    entries = (index or {}).get("manifests") or []
    if not entries:
        return None
    for entry in entries:
        plat = entry.get("platform") or {}
        if (plat.get("architecture") == "amd64"
                and plat.get("os") == "linux"):
            return entry.get("digest")
    for entry in entries:
        plat = entry.get("platform") or {}
        if plat.get("architecture") not in (None, "unknown"):
            return entry.get("digest")
    return entries[0].get("digest")


def docker_first_tag(repo_name, fetch_json):
    """The image's `latest` tag when it is among the most
    recently updated, else the first listed tag; 'latest'
    blind when the tags call fails (the manifest step
    then judges existence)."""
    reg = _docker_registry_repo(repo_name)
    url = (f"{_DOCKER_HUB_TAGS}{reg}/tags?page_size=10"
           "&ordering=last_updated")
    try:
        data = fetch_json(url)
        names = [t.get("name") for t in
                 (data.get("results") or []) if t.get("name")]
    except Exception:
        names = []
    if "latest" in names:
        return "latest"
    return names[0] if names else "latest"


def docker_config_for(repo_name, tag, fetch_json):
    """Anonymous token -> manifest (resolving a manifest
    list to one image) -> the config blob it names.
    Returns the parsed image config JSON. Raises
    _DockerStepError naming the failed step."""
    reg = _docker_registry_repo(repo_name)
    scope = urllib.parse.urlencode({
        "service": "registry.docker.io",
        "scope": f"repository:{reg}:pull"})
    try:
        tok = fetch_json(f"{_DOCKER_AUTH_URL}?{scope}")
    except Exception:
        raise _DockerStepError("رمز السحب المجهول")
    token = tok.get("token") or tok.get("access_token")
    if not token:
        raise _DockerStepError("رمز السحب المجهول")
    headers = {"Authorization": f"Bearer {token}",
               "Accept": _DOCKER_ACCEPT}
    try:
        doc = fetch_json(
            f"{_DOCKER_REGISTRY}/v2/{reg}/manifests/{tag}",
            headers)
        if "manifests" in doc:
            digest = docker_pick_manifest(doc)
            if not digest:
                raise _DockerStepError("بيان الصورة")
            doc = fetch_json(
                f"{_DOCKER_REGISTRY}/v2/{reg}/manifests/"
                f"{digest}", headers)
    except _DockerStepError:
        raise
    except Exception:
        raise _DockerStepError("بيان الصورة")
    cfg_digest = (doc.get("config") or {}).get("digest")
    if not cfg_digest:
        raise _DockerStepError("بيان الصورة")
    try:
        return fetch_json(
            f"{_DOCKER_REGISTRY}/v2/{reg}/blobs/"
            f"{cfg_digest}", headers)
    except Exception:
        raise _DockerStepError("بيانات إعداد الصورة")


def _docker_scan_config(cfg, image_label):
    """Scan one image config's Env + Labels with the 25
    families -> findings (masked, attributed to
    image:tag + context). Each assignment is scanned raw
    and rendered KEY="VALUE" (see the section header);
    dedupe is per (context, type, masked)."""
    conf = (cfg or {}).get("config") or {}
    findings = []
    seen = set()

    def scan(lines, context):
        source = f"{image_label} — {context}"
        texts = ["\n".join(lines)]
        quoted = []
        for line in lines:
            key, sep, value = line.partition("=")
            if sep:
                quoted.append(f'{key}="{value}"')
        if quoted:
            texts.append("\n".join(quoted))
        for text in texts:
            for found in secrets_scan_text(text, source):
                key = (context, found["type"],
                       found["masked"])
                if key in seen:
                    continue
                seen.add(key)
                findings.append(found)

    env = [e for e in (conf.get("Env") or [])
           if isinstance(e, str)]
    if env:
        scan(env, "متغير بيئة")
    labels = conf.get("Labels") or {}
    if isinstance(labels, dict) and labels:
        scan([f"{k}={v}" for k, v in
              sorted(labels.items())], "وسم (Label)")
    findings.sort(key=lambda f: _SEV_RANK[f["severity"]])
    return findings


def docker_collect(query, fetch_json=None):
    """Hub search -> up to _DOCKER_MAX_IMAGES public
    images -> per-image config scan. Returns {"ok",
    "query", "images": [{repo, tag, ok, stage, findings}]}.
    Raises whatever the Hub search raises (the card then
    declares the search unreachable and judges nothing)."""
    fetch_json = fetch_json or _docker_fetch_json
    q = (query or "").strip()
    url = _DOCKER_HUB_SEARCH + "?" + urllib.parse.urlencode(
        {"query": q, "page_size": _DOCKER_MAX_IMAGES})
    data = fetch_json(url)
    repos = []
    for item in (data.get("results") or []):
        name = item.get("repo_name")
        if name and name not in repos:
            repos.append(name)
        if len(repos) >= _DOCKER_MAX_IMAGES:
            break
    images = []
    for repo in repos:
        entry = {"repo": repo, "tag": None, "ok": False,
                 "stage": None, "findings": []}
        try:
            entry["tag"] = docker_first_tag(repo, fetch_json)
            cfg = docker_config_for(repo, entry["tag"],
                                    fetch_json)
        except _DockerStepError as exc:
            entry["stage"] = exc.stage
        except Exception:
            entry["stage"] = "خطوات السجلّ"
        else:
            entry["ok"] = True
            entry["findings"] = _docker_scan_config(
                cfg, f"{repo}:{entry['tag']}")
        images.append(entry)
    return {"ok": True, "query": q, "images": images}


def docker_card_lookup(text):
    """Docker Hub config-secrets card: public images whose
    config metadata (Env/Labels) matches a known secret
    family — masked, attributed, layers never touched."""
    q = (text or "").strip()
    if len(q) < 2 or len(q) > 100:
        return ("❌ أرسل اسم مساحة Docker Hub أو كلمة بحث "
                "(من حرفين إلى 100 حرف).")
    try:
        res = docker_collect(q)
    except Exception:
        return ("❌ تعذّر الوصول إلى Docker Hub الآن — لا "
                "فحص ولا تخمين؛ أعد المحاولة لاحقاً.")
    lines = [f"🐳 أسرار Docker العامة — «{q}»"]
    images = res["images"]
    if not images:
        lines.append("  لا صور عامة مطابقة في نتائج بحث "
                     "Docker Hub.")
    scanned = [i for i in images if i["ok"]]
    failed = [i for i in images if not i["ok"]]
    total = sum(len(i["findings"]) for i in images)
    lines.append(f"  صور مفحوصة الإعداد: {len(scanned)} من "
                 f"{len(images)} · نتائج بأنماط أسرار: "
                 f"{total}")
    for item in images:
        label = f"{item['repo']}:{item['tag'] or '؟'}"
        if not item["ok"]:
            lines.append(f"\n⚠️ {item['repo']} — تعذّرت "
                         f"خطوة «{item['stage']}»؛ لم "
                         "تُفحص هذه الصورة.")
            continue
        if not item["findings"]:
            lines.append(f"\n✅ {label} — لا أسرار بأنماط "
                         "معروفة في بيانات الإعداد (Env "
                         "والوسوم).")
            continue
        for found in item["findings"]:
            lines.append("")
            lines.append(f"{found['severity']} — "
                         f"{found['type']}")
            lines.append(f"  الصورة: {label}")
            lines.append(f"  الموضع: {found['source']}")
            lines.append(f"  القيمة (مقنّعة): "
                         f"{found['masked']}")
            lines.append(f"  الإصلاح: {found['fix']}")
    lines.append(
        "\nملاحظة: الفحص يغطي بيانات إعداد الصورة الوصفية "
        "فقط (متغيرات البيئة والوسوم في config) — طبقات "
        "الصورة وملفاتها لا تُسحب ولا تُقرأ أبداً، فسرٌّ "
        "مخبّأ داخل ملف في الصورة لا يظهر هنا. بيانات "
        "إعداد أي صورة عامة قابلة للقراءة عالمياً برمز "
        "سحب مجهول — ما وُجد هنا مكشوف للعالم كله قبلك. "
        "القيم مقنّعة ولا تُخزَّن ولا تُجرَّب.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.26
# Paste-site leak hunt (bot v12.26): the third sibling of
# the leak-search family (after /ghleaks and /archive).
# Candidate public paste sources were MEASURED LIVE from
# the build egress (2026-12-01) and only two are wired:
# (1) psbdmp — the pastebin-dump index — wired through
# its own documented API v3 (GET /api/v3/search/<word>,
# JSON dumps with inline text), whose shape was verified
# against the service's own API reference; the service
# announced its own shutdown on that page and is
# unreachable from this egress, so at runtime it is
# attempted and its failure declared in the card, the
# grep.app precedent exactly. (2) The GitHub Gists
# public firehose (GET api.github.com/gists/public) —
# anonymous and answering: the newest 100 public gists
# are sampled, their file contents fetched under a hard
# budget, and only gists that actually mention the query
# are hits — an unrelated secret in an unrelated gist is
# NOT a finding (query-scoping discipline, test-enforced).
# Measured and NOT wired, with reasons recorded in the
# README chapter: pastebin search (redirects to a login
# wall), GitHub code search API (401 anonymous), GitLab
# public snippets (401), gist web search (login wall for
# results). A firehose sample is not an index: the card
# says a clean result means «absent from this sample»,
# never «absent from the internet». Raw paste text is
# never rendered; secret values are masked by the v12.8
# families at capture time and never stored or tried.

_PASTES_MAX_FINDINGS = 20
_PASTES_MAX_DUMPS = 10
_PASTES_GIST_PAGES = 100        # gists in one sample
_PASTES_MAX_RAW = 30            # raw gist files per scan
_PASTES_MAX_FILES_PER_GIST = 3
_PASTES_MAX_TEXT = 204800       # 200 KB scan cap per text
_PASTES_TIMEOUT = 20
_PASTES_PSBDMP_URL = "https://psbdmp.ws/api/v3/search/"
_PASTES_GISTS_URL = ("https://api.github.com/gists/public"
                     "?per_page=100")


def _pastes_get(url, limit):
    """One bounded GET -> body text. Raises on any
    transport/HTTP failure (honest-failure rule)."""
    req = urllib.request.Request(
        url, headers={"User-Agent": _BROWSER_UA,
                      "Accept": "application/json, text/plain"})
    with urllib.request.urlopen(
            req, timeout=_PASTES_TIMEOUT) as resp:
        return resp.read(limit).decode("utf-8", "replace")


def _pastes_psbdmp(query):
    """psbdmp API v3 search -> [{id, date, text}].
    Raises on any failure (the service is currently
    unreachable; the caller declares it)."""
    url = (_PASTES_PSBDMP_URL
           + urllib.parse.quote(query, safe=""))
    data = json.loads(_pastes_get(url, 4000000))
    if not isinstance(data, list):
        raise RuntimeError("psbdmp payload shape")
    out = []
    for item in data[:_PASTES_MAX_DUMPS]:
        if not isinstance(item, dict):
            continue
        out.append({"id": item.get("id") or "?",
                    "date": item.get("time") or None,
                    "text": item.get("text") or ""})
    return out


def _pastes_gists_page():
    """The newest public gists (one anonymous API page)
    -> [{id, url, description, created, files:
    [{name, raw_url}]}]. Raises on any failure."""
    data = json.loads(_pastes_get(_PASTES_GISTS_URL,
                                  4000000))
    if not isinstance(data, list):
        raise RuntimeError("gists payload shape")
    out = []
    for gist in data[:_PASTES_GIST_PAGES]:
        if not isinstance(gist, dict):
            continue
        files = []
        for name, meta in (gist.get("files") or {}).items():
            if isinstance(meta, dict) and meta.get("raw_url"):
                files.append({"name": name,
                              "raw_url": meta["raw_url"]})
        out.append({
            "id": gist.get("id") or "?",
            "url": gist.get("html_url") or "",
            "description": gist.get("description") or "",
            "created": gist.get("created_at") or None,
            "files": files})
    return out


def pastes_collect(query, psbdmp_fetch=None,
                   gists_fetch=None, raw_fetch=None):
    """Run both wired sources for one query -> (findings,
    sources, notes). Findings carry MASKED values only;
    typed (secret-pattern) findings first, plain mentions
    after. sources maps each source name to True/False;
    notes carries partial-coverage lines (e.g. gist files
    that could not be fetched)."""
    psbdmp_fetch = psbdmp_fetch or _pastes_psbdmp
    gists_fetch = gists_fetch or _pastes_gists_page
    raw_fetch = raw_fetch or (
        lambda url: _pastes_get(url, _PASTES_MAX_TEXT))
    q = (query or "").strip()
    q_low = q.lower()
    sources = {"psbdmp": False, "GitHub Gists": False}
    notes = []
    typed, plain = [], []
    seen = set()

    def add_typed(source, where, date, found):
        key = (source, where, found["masked"],
               found["type"])
        if key in seen:
            return
        seen.add(key)
        typed.append({
            "source": source, "where": where,
            "date": date, "type": found["type"],
            "severity": found["severity"],
            "masked": found["masked"],
            "fix": found["fix"]})

    def add_plain(source, where, date):
        key = (source, where, None, None)
        if key in seen:
            return
        seen.add(key)
        plain.append({"source": source, "where": where,
                      "date": date, "type": None,
                      "severity": None, "masked": None,
                      "fix": None})

    # ---- psbdmp: indexed pastebin dumps
    try:
        dumps = psbdmp_fetch(q)
        sources["psbdmp"] = True
    except Exception:
        dumps = None
    if dumps is not None:
        for dump in dumps:
            text = dump["text"][:_PASTES_MAX_TEXT]
            found_any = False
            for found in secrets_scan_text(
                    text, f"psbdmp {dump['id']}"):
                add_typed("psbdmp",
                          f"لصقة {dump['id']}",
                          dump["date"], found)
                found_any = True
            if not found_any:
                add_plain("psbdmp", f"لصقة {dump['id']}",
                          dump["date"])

    # ---- GitHub Gists: live firehose sample
    try:
        gists = gists_fetch()
        sources["GitHub Gists"] = True
    except Exception:
        gists = None
    if gists is not None:
        raw_budget = _PASTES_MAX_RAW
        raw_failed = 0
        # cheap matches first: description/filename hits
        # get their contents fetched before the rest
        ordered = sorted(
            gists,
            key=lambda g: 0 if (q_low in
                                (g["description"] or "")
                                .lower()
                                or any(q_low in f["name"]
                                       .lower()
                                       for f in g["files"]))
            else 1)
        for gist in ordered:
            meta_hit = (q_low in
                        (gist["description"] or "").lower()
                        or any(q_low in f["name"].lower()
                               for f in gist["files"]))
            contents = []
            for meta in gist["files"][
                    :_PASTES_MAX_FILES_PER_GIST]:
                if raw_budget <= 0:
                    break
                raw_budget -= 1
                try:
                    contents.append(
                        (meta["name"],
                         raw_fetch(meta["raw_url"])))
                except Exception:
                    raw_failed += 1
            hit_files = [(n, t) for n, t in contents
                         if q_low in t.lower()]
            if not meta_hit and not hit_files:
                continue
            typed_before = len(typed)
            for name, text in hit_files:
                for found in secrets_scan_text(
                        text[:_PASTES_MAX_TEXT],
                        f"gist {gist['id']}/{name}"):
                    add_typed(
                        "GitHub Gists",
                        f"{gist['url']} — ملف {name}",
                        gist["created"], found)
            if len(typed) == typed_before:
                where = gist["url"] or gist["id"]
                if meta_hit and not hit_files:
                    where += " (ذُكر في الوصف/اسم ملف)"
                add_plain("GitHub Gists", where,
                          gist["created"])
            if len(typed) + len(plain) >= \
                    _PASTES_MAX_FINDINGS * 2:
                break
        if raw_failed:
            notes.append(
                f"تعذّر جلب {raw_failed} ملف Gist — نتيجة "
                "هذا المصدر جزئية")
    typed.sort(key=lambda item: _SEV_RANK[item["severity"]])
    findings = (typed + plain)[:_PASTES_MAX_FINDINGS]
    return findings, sources, notes


def pastes_card_lookup(text):
    """Paste-hunt card: the query's mentions and
    secret-pattern findings in public paste sources —
    masked, snippets never shown."""
    raw = (text or "").strip()
    query = raw
    if raw.startswith(("http://", "https://")):
        query = urllib.parse.urlparse(raw).hostname or raw
    if len(query) < 3 or len(query) > 100:
        return ("❌ أرسل نطاقاً أو كلمة بحث (من 3 إلى "
                "100 حرف).")
    findings, sources, notes = pastes_collect(query)
    if not any(sources.values()):
        return ("❌ تعذّر الوصول إلى مصادر اللصق العامة "
                "الآن (psbdmp وGitHub Gists) — لا فحص ولا "
                "تخمين؛ أعد المحاولة لاحقاً.")
    lines = [f"📋 صيد مواقع اللصق — «{query}»"]
    status = []
    for name in ("psbdmp", "GitHub Gists"):
        status.append(f"{name}: "
                      + ("أجاب ✓" if sources[name]
                         else "تعذّر ✖"))
    lines.append("  المصادر: " + " · ".join(status))
    for note in notes:
        lines.append(f"  ⚠️ {note}")
    typed = [f for f in findings if f["type"]]
    plain = [f for f in findings if not f["type"]]
    if not findings:
        lines.append("\n✅ لا ذِكر للاستعلام في المصادر "
                     "المفحوصة ولا أنماط أسرار مرتبطة "
                     "به.")
    else:
        lines.append(f"  النتائج المعروضة: {len(findings)} "
                     f"(منها {len(typed)} بأنماط أسرار "
                     f"معروفة، و{len(plain)} ذِكراً فقط)")
        for item in typed:
            lines.append("")
            lines.append(f"{item['severity']} — "
                         f"{item['type']}")
            lines.append(f"  المصدر: {item['source']} — "
                         f"{item['where']}")
            if item["date"]:
                lines.append(f"  التاريخ: {item['date']}")
            lines.append(f"  القيمة (مقنّعة): "
                         f"{item['masked']}")
            lines.append(f"  الإصلاح: {item['fix']}")
        for item in plain:
            lines.append("")
            lines.append("ℹ️ ذِكر للاستعلام في لصقة عامة "
                         "(بلا نمط سرّي مطابق)")
            lines.append(f"  المصدر: {item['source']} — "
                         f"{item['where']}")
            if item["date"]:
                lines.append(f"  التاريخ: {item['date']}")
    lines.append(
        "\nملاحظة: psbdmp فهرس تاريخي للصقات Pastebin "
        "المنشورة (أعلنت الخدمة عن توقّفها في صفحتها، "
        "وحالتها معلنة أعلاه في كل بطاقة)، وعيّنة Gists "
        "لحظية من أحدث 100 لصقة عامة — ليست فهرساً: غياب "
        "النتيجة يعني الغياب من المصادر والعينة "
        "المفحوصة فقط، لا من الإنترنت. نصوص اللصقات "
        "الخام لا تُعرض أبداً، والقيم مقنّعة ولا تُخزَّن "
        "ولا تُجرَّب.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.27
# Brand-name packages (bot v12.27): the user names a
# brand or domain; the bot checks the two big public
# package registries for packages carrying that name —
# npm by its real search API, PyPI by exact-name JSON
# lookups over a bounded derived-candidate set (PyPI has
# no public keyword search). Two finding kinds are kept
# strictly DISTINCT in the card: (a) SECRET findings —
# registry text (names, descriptions, readme excerpts,
# PyPI summary/description) matching one of the 25
# families, masked as everywhere in this family; (b)
# NAME-MATCH listings — packages that merely carry the
# brand name, framed honestly as an impersonation
# SURFACE to review, never as proof of impersonation:
# the brand owner may have published them, a namesake
# may be innocent, and only the user can tell which.
# Measured live from the build egress (2026-12-01):
# the npm search API and the PyPI JSON API both answer
# anonymously (PyPI 404 = no such project, a clean
# honest signal). A registry that fails is named in the
# card; if both fail the card judges nothing.

_PACKAGES_MAX_NPM = 10
_PACKAGES_MAX_TEXT = 204800     # 200 KB scan cap per text
_PACKAGES_TIMEOUT = 20
_PACKAGES_NPM_URL = "https://registry.npmjs.org/-/v1/search"
_PACKAGES_PYPI_URL = "https://pypi.org/pypi/"
_PACKAGES_PYPI_SUFFIXES = ("", "-io", "io", "-api", "api",
                           "-py", "py", "-sdk", "sdk",
                           "-cli", "-lab", "lab")


def packages_pypi_candidates(label):
    """The bounded PyPI candidate set derived from one
    brand label: the label itself (bare and hyphen/space
    normalized forms) plus the documented suffix set in
    hyphenated and concatenated spellings — deduped,
    order-stable. PyPI names normalize [-_.] to '-', so
    candidates are generated in normalized space."""
    base = re.sub(r"[-_. ]+", "-", (label or "").lower())
    base = base.strip("-")
    out, seen = [], set()

    def add(name):
        if name and name not in seen:
            seen.add(name)
            out.append(name)

    add(base)
    flat = base.replace("-", "")
    add(flat)
    for suffix in _PACKAGES_PYPI_SUFFIXES:
        if not suffix:
            continue
        if suffix.startswith("-"):
            add(base + suffix)
            add(flat + suffix)
        else:
            add(flat + suffix)
            add(base + "-" + suffix)
    return out


def _packages_get_json(url):
    """One JSON GET for the registries (browser UA, 20s).
    Raises on any transport/HTTP failure."""
    req = urllib.request.Request(
        url, headers={"User-Agent": _BROWSER_UA,
                      "Accept": "application/json"})
    with urllib.request.urlopen(
            req, timeout=_PACKAGES_TIMEOUT) as resp:
        return json.loads(
            resp.read(4000000).decode("utf-8", "replace"))


def _packages_get_json_or_none(url):
    """PyPI exact-name lookup: 404 is a CLEAN 'no such
    project' signal (None), not a failure; every other
    failure raises."""
    try:
        return _packages_get_json(url)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def _packages_scan_into(text, source, out, seen):
    """Scan one registry text with the 25 families,
    appending new findings (deduped per source/type/
    masked across the whole collect)."""
    if not text:
        return
    for found in secrets_scan_text(
            text[:_PACKAGES_MAX_TEXT], source):
        key = (source, found["type"], found["masked"])
        if key in seen:
            continue
        seen.add(key)
        out.append({"source": source, "type": found["type"],
                    "severity": found["severity"],
                    "masked": found["masked"],
                    "fix": found["fix"]})


def packages_collect(query, npm_fetch=None, pypi_fetch=None):
    """Registries -> (secrets, matches, sources).
    secrets: masked family findings in registry text.
    matches: name-carrying packages (name, registry,
    detail) — the impersonation surface, kept distinct.
    sources maps each registry to True/False."""
    npm_fetch = npm_fetch or _packages_get_json
    pypi_fetch = pypi_fetch or _packages_get_json_or_none
    raw = (query or "").strip()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or raw
    if "." in raw:
        parts = raw.split(".")
        label = parts[-2] if len(parts) >= 2 else parts[0]
    else:
        label = raw
    label = label.strip().lower()
    sources = {"npm": False, "PyPI": False}
    secrets, matches = [], []
    seen = set()

    # ---- npm: real keyword search
    try:
        url = _PACKAGES_NPM_URL + "?" + urllib.parse.urlencode(
            {"text": label, "size": _PACKAGES_MAX_NPM})
        data = npm_fetch(url)
        sources["npm"] = True
    except Exception:
        data = None
    if data is not None:
        for obj in (data.get("objects") or []):
            pkg = obj.get("package") or {}
            name = pkg.get("name") or ""
            if not name:
                continue
            author = ((pkg.get("author") or {}).get("name")
                      or (pkg.get("publisher") or {})
                      .get("username") or "")
            downloads = ((obj.get("downloads") or {})
                         .get("monthly"))
            detail = ""
            if downloads is not None:
                detail = f"تنزيلات شهرية: {downloads:,}"
            if author:
                detail = (detail + " · " if detail else "") \
                    + f"الناشر: {author}"
            matches.append({"name": name,
                            "registry": "npm",
                            "detail": detail})
            source = f"npm — حزمة {name}"
            _packages_scan_into(pkg.get("description"),
                                source, secrets, seen)
            _packages_scan_into(name, source, secrets, seen)

    # ---- PyPI: exact-name lookups over the candidate set
    pypi_answered = False
    pypi_failed = False
    for candidate in packages_pypi_candidates(label):
        try:
            data = pypi_fetch(
                f"{_PACKAGES_PYPI_URL}{candidate}/json")
        except Exception:
            pypi_failed = True
            break
        pypi_answered = True
        if data is None:
            continue        # 404: no such project — clean
        info = data.get("info") or {}
        name = info.get("name") or candidate
        author = info.get("author") or ""
        detail = f"الإصدار: {info.get('version') or '؟'}"
        if author:
            detail += f" · المؤلف: {author}"
        matches.append({"name": name, "registry": "PyPI",
                        "detail": detail})
        source = f"PyPI — حزمة {name}"
        _packages_scan_into(info.get("summary"), source,
                            secrets, seen)
        _packages_scan_into(info.get("description"),
                            source, secrets, seen)
    sources["PyPI"] = pypi_answered and not pypi_failed
    secrets.sort(key=lambda f: _SEV_RANK[f["severity"]])
    return secrets, matches, sources


def packages_card_lookup(text):
    """Brand-packages card: secret-pattern findings in
    registry text (masked) kept strictly separate from
    the name-match impersonation surface."""
    raw = (text or "").strip()
    if len(raw) < 2 or len(raw) > 100:
        return ("❌ أرسل اسم علامة أو نطاقاً (من حرفين "
                "إلى 100 حرف).")
    secrets, matches, sources = packages_collect(raw)
    if not any(sources.values()):
        return ("❌ تعذّر الوصول إلى سجلّات الحزم العامة "
                "الآن (npm وPyPI) — لا فحص ولا تخمين؛ "
                "أعد المحاولة لاحقاً.")
    lines = [f"📦 حزم باسم العلامة — «{raw}»"]
    status = []
    for name in ("npm", "PyPI"):
        status.append(f"{name}: "
                      + ("أجاب ✓" if sources[name]
                         else "تعذّر ✖"))
    lines.append("  المصادر: " + " · ".join(status))
    if secrets:
        lines.append(f"\n🔑 أسرار بأنماط معروفة في نصوص "
                     f"السجلّات: {len(secrets)}")
        for found in secrets:
            lines.append("")
            lines.append(f"{found['severity']} — "
                         f"{found['type']}")
            lines.append(f"  الموضع: {found['source']}")
            lines.append(f"  القيمة (مقنّعة): "
                         f"{found['masked']}")
            lines.append(f"  الإصلاح: {found['fix']}")
    else:
        lines.append("\n✅ لا أسرار بأنماط معروفة في "
                     "نصوص السجلّات المفحوصة (أسماء الحزم "
                     "وأوصافها وملخّصاتها).")
    if matches:
        lines.append(f"\n🏷️ حزم تحمل الاسم (سطح انتحال "
                     f"يستحقّ المراجعة — ليست إثبات "
                     f"انتحال): {len(matches)}")
        for item in matches:
            detail = f" — {item['detail']}" \
                if item["detail"] else ""
            lines.append(f"  • [{item['registry']}] "
                         f"{item['name']}{detail}")
    else:
        lines.append("\n✅ لا حزم تحمل هذا الاسم في "
                     "السجلّات المفحوصة.")
    lines.append(
        "\nملاحظة: وجود حزمة باسم علامتك لا يثبت "
        "الانتحال — قد تكون لك، أو لسميٍّ بريء، أو "
        "لمخادع فعلاً؛ المراجعة والحكم لك وحدك، ورفع "
        "شكوى انتحال عند السجلّ قرارك بأدلّتك. فحص "
        "الأسرار يغطي نصوص السجلّ الظاهرة (الاسم "
        "والوصف والملخّص) لا ملفات الحزم نفسها. القيم "
        "مقنّعة ولا تُخزَّن ولا تُجرَّب.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.29
# API map (bot v12.29): mines the homepage HTML and the
# same-host JS files the site itself serves — the exact
# fetch discipline of the secrets scan (polite GETs, <=15
# JS files, ~750 KB per file) — for API endpoint strings:
# fetch()/axios/XHR call arguments, baseURL constants and
# string literals shaped like API paths (/api/…, /v1/…,
# /rest/…, /graphql, absolute URLs). Endpoints are
# normalized before dedup: numeric, UUID, hex and
# ObjectId path segments collapse to {id}/{uuid}, and
# template or named parameters (${userId}, :userId,
# {userId}) keep their name in braces — so /users/123
# and /users/456 are ONE map entry. Entries are grouped
# by API version prefix and tagged when a path segment
# token matches a documented sensitive marker (admin,
# internal, debug, test, dev, backup, config, upload,
# export, auth, token): the tag means «يستحق المراجعة» —
# a review hint, NEVER a vulnerability claim. A path
# qualifies when it is API-shaped (an /api, /rest,
# /graphql or /v<n> segment) or when it appears as the
# argument of a fetch/axios/XHR/baseURL call. Discovery
# only: no discovered endpoint is ever requested in
# this version, and the card says so.

_APIMAP_MAX_ENDPOINTS = 400     # collect cap, all files
_APIMAP_CARD_MAX = 60           # endpoints listed on card
_APIMAP_MARKERS = ("admin", "internal", "debug", "test",
                   "dev", "backup", "config", "upload",
                   "export", "auth", "token")
_APIMAP_STATIC_EXT = (".js", ".css", ".png", ".jpg",
                      ".jpeg", ".gif", ".svg", ".ico",
                      ".woff", ".woff2", ".ttf", ".map",
                      ".html", ".htm", ".xml", ".txt",
                      ".webp", ".avif", ".mp4", ".mp3")
_APIMAP_METHOD_RE = re.compile(
    r"\.(get|post|put|delete|patch|head)\s*\(\s*"
    r"[\"'`]([^\"'`\s]{1,300})[\"'`]", re.I)
_APIMAP_FETCH_RE = re.compile(
    r"\bfetch\s*\(\s*[\"'`]([^\"'`\s]{1,300})[\"'`]")
_APIMAP_OPEN_RE = re.compile(
    r"\.open\s*\(\s*[\"'`](GET|POST|PUT|DELETE|PATCH|"
    r"HEAD|OPTIONS)[\"'`]\s*,\s*"
    r"[\"'`]([^\"'`\s]{1,300})[\"'`]", re.I)
_APIMAP_BASEURL_RE = re.compile(
    r"baseURL\s*[:=]\s*[\"'`]([^\"'`\s]{1,300})[\"'`]")
_APIMAP_URLKEY_RE = re.compile(
    r"\burl\s*:\s*[\"'`]([^\"'`\s]{1,300})[\"'`]")
_APIMAP_STRING_RE = re.compile(
    r"[\"'`]([^\"'`\s]{2,300})[\"'`]")
_APIMAP_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _apimap_normalize(raw, in_call=False):
    """One candidate string -> (normalized_path, host) or
    None. host is set for absolute URLs. Normalization:
    query/fragment dropped; ${name} and :name become
    {name}; all-digit, UUID, >=16-hex and 24-hex segments
    become {id}/{uuid}. A candidate qualifies when
    API-shaped or seen in a call context (in_call)."""
    text = (raw or "").strip()
    if not text or len(text) > 300:
        return None
    if "${" in text:
        def _tmpl(match):
            name = match.group(1).strip()
            if re.fullmatch(r"[A-Za-z_][\w.]*", name):
                return "{" + name.split(".")[-1] + "}"
            return "{param}"
        text = re.sub(r"\$\{([^}]*)\}", _tmpl, text)
    host = None
    if text.startswith(("http://", "https://", "//")):
        parsed = urllib.parse.urlparse(
            text if not text.startswith("//")
            else "https:" + text)
        host = parsed.hostname
        text = parsed.path or "/"
    text = text.split("?")[0].split("#")[0]
    if not text.startswith("/"):
        return None
    if " " in text or "\\" in text or "%" in text:
        return None
    segments = []
    for seg in text.split("/"):
        if not seg:
            continue
        if seg.startswith(":") and len(seg) > 1:
            seg = "{" + seg[1:] + "}"
        elif seg.startswith("{") and seg.endswith("}"):
            pass
        elif seg.isdigit():
            seg = "{id}"
        elif _APIMAP_UUID_RE.match(seg):
            seg = "{uuid}"
        elif re.fullmatch(r"[0-9a-fA-F]{16,}", seg):
            seg = "{id}"
        segments.append(seg)
    if not segments:
        return None
    if segments[-1].lower().endswith(_APIMAP_STATIC_EXT):
        return None
    path = "/" + "/".join(segments)
    if not in_call:
        seg_low = [s.lower() for s in segments]
        qualified = (
            seg_low[0] in ("api", "rest", "graphql")
            or "api" in seg_low or "graphql" in seg_low
            or any(re.fullmatch(r"v\d+", s) for s in seg_low))
        if not qualified:
            return None
    return path, host


def _apimap_group(path):
    """Group key for one normalized path: its v<n> API
    version when present, else GraphQL / API / REST /
    other."""
    segs = [s for s in path.split("/") if s]
    for seg in segs:
        match = re.fullmatch(r"v(\d+)", seg.lower())
        if match:
            return "v" + match.group(1)
    if any(s.lower() == "graphql" for s in segs):
        return "GraphQL"
    if segs and segs[0].lower() == "api":
        return "API بلا إصدار"
    if segs and segs[0].lower() == "rest":
        return "REST"
    return "أخرى"


def _apimap_tags(path):
    """Sensitive-marker tags for one path. Matching is by
    segment token (segments split on - _ .), so «devices»
    never trips «dev» and «latest» never trips «test»."""
    tokens = set()
    for seg in path.split("/"):
        if not seg or seg.startswith("{"):
            continue
        for tok in re.split(r"[-_.]", seg.lower()):
            tokens.add(tok)
    return sorted(m for m in _APIMAP_MARKERS if m in tokens)


def _apimap_extract(text):
    """Mine one file's text -> (candidates, hosts):
    candidates = [(raw, in_call, method_or_None)];
    hosts = every absolute-URL host seen in any string
    (the base-host report)."""
    candidates = []
    hosts = set()
    call_spans = []
    for match in _APIMAP_METHOD_RE.finditer(text):
        candidates.append(
            (match.group(2), True, match.group(1).upper()))
        call_spans.append(match.span())
    for match in _APIMAP_FETCH_RE.finditer(text):
        candidates.append((match.group(1), True, None))
        call_spans.append(match.span())
    for match in _APIMAP_OPEN_RE.finditer(text):
        candidates.append(
            (match.group(2), True, match.group(1).upper()))
        call_spans.append(match.span())
    for regex in (_APIMAP_BASEURL_RE, _APIMAP_URLKEY_RE):
        for match in regex.finditer(text):
            candidates.append((match.group(1), True, None))
            call_spans.append(match.span())
    for match in _APIMAP_STRING_RE.finditer(text):
        start, end = match.span()
        if any(start >= cs and end <= ce
               for cs, ce in call_spans):
            continue    # already captured in a call context
        raw = match.group(1)
        if raw.startswith(("http://", "https://", "//")):
            host = urllib.parse.urlparse(
                raw if not raw.startswith("//")
                else "https:" + raw).hostname
            if host:
                hosts.add(host)
            candidates.append((raw, False, None))
        elif raw.startswith("/"):
            candidates.append((raw, False, None))
    return candidates, hosts


def apimap_collect(text, fetch=None):
    """Structured API map — the data behind
    apimap_card_lookup: {ok, host, final_url,
    files_scanned, failed, endpoints, base_hosts,
    tagged} on success; {ok: False, text} carrying the
    card's exact early-exit message otherwise. Fetches
    the homepage and its same-host JS only (the secrets
    scan's discipline); discovered endpoints are NEVER
    requested."""
    fetch = fetch or _secrets_fetch
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        url = raw[:600]
        host_part = urllib.parse.urlparse(url).hostname or ""
        if not host_part:
            return {"ok": False,
                    "text": "❌ أرسل رابطاً صحيحاً أو اسم نطاق "
                            "(مثال: example.com)."}
    else:
        try:
            host_part = validate_host(raw)
        except ValueError as exc:
            return {"ok": False, "text": f"❌ {exc}"}
        url = "https://" + host_part
    try:
        home = fetch(url)
    except Exception as exc:
        return {"ok": False,
                "text": ("❌ تعذّبت زيارة الصفحة الآن "
                         f"({type(exc).__name__}) — لا خريطة "
                         "ولا تخمين؛ أعد المحاولة لاحقاً.")}
    final_url = home["final_url"]
    base_netloc = urllib.parse.urlparse(final_url).netloc
    sources = [home["body"]]
    srcs = re.findall(r"<script[^>]+src\s*=\s*[\"']([^\"']+)[\"']",
                      home["body"], re.I)
    js_urls = []
    for src in srcs:
        full = urllib.parse.urljoin(final_url, src.strip())
        parsed = urllib.parse.urlparse(full)
        if parsed.scheme not in ("http", "https"):
            continue
        if parsed.netloc == base_netloc and full not in js_urls:
            js_urls.append(full)
    js_urls = js_urls[:_SECRETS_MAX_FILES]
    failed = 0
    files_scanned = 1
    for js_url in js_urls:
        try:
            fetched = fetch(js_url)
        except Exception:
            failed += 1
            continue
        files_scanned += 1
        sources.append(fetched["body"])
    endpoints = {}
    base_hosts = set()
    for body in sources:
        candidates, hosts = _apimap_extract(body)
        base_hosts |= hosts
        for raw_cand, in_call, method in candidates:
            norm = _apimap_normalize(raw_cand, in_call)
            if not norm:
                continue
            path, cand_host = norm
            if cand_host:
                base_hosts.add(cand_host)
            entry = endpoints.get(path)
            if entry is None:
                if len(endpoints) >= _APIMAP_MAX_ENDPOINTS:
                    continue
                entry = {"path": path,
                         "group": _apimap_group(path),
                         "tags": _apimap_tags(path),
                         "methods": set(), "hits": 0}
                endpoints[path] = entry
            entry["hits"] += 1
            if method:
                entry["methods"].add(method)
    result = sorted(
        endpoints.values(),
        key=lambda e: (_apimap_group_order(e["group"]),
                       e["path"]))
    for entry in result:
        entry["methods"] = sorted(entry["methods"])
    return {"ok": True, "host": host_part,
            "final_url": final_url,
            "files_scanned": files_scanned, "failed": failed,
            "endpoints": result,
            "base_hosts": sorted(base_hosts),
            "tagged": sum(1 for e in result if e["tags"])}


def _apimap_group_order(group):
    match = re.fullmatch(r"v(\d+)", group or "")
    if match:
        return (0, int(match.group(1)), "")
    order = {"GraphQL": (1, 0, ""), "API بلا إصدار": (2, 0, ""),
             "REST": (3, 0, ""), "أخرى": (4, 0, "")}
    return order.get(group, (5, 0, group or ""))


def apimap_card_lookup(text):
    """API map card: endpoints mined from the published
    code only — grouped by version, sensitive markers
    tagged «يستحق المراجعة», nothing probed."""
    res = apimap_collect(text)
    if not res["ok"]:
        return res["text"]
    lines = [f"🗺️ خريطة واجهات API — {res['host']}"]
    lines.append(f"  الصفحة: {res['final_url']}"[:200])
    lines.append(f"  الملفات المنقّبة: {res['files_scanned']} "
                 "(الصفحة + JS من نفس المضيف)")
    if res["failed"]:
        lines.append(f"  تعذّر جلب {res['failed']} ملف JS — "
                     "الخريطة جزئية.")
    endpoints = res["endpoints"]
    if not endpoints:
        lines.append("\n✅ لا واجهات مكتشفة في الكود المنشور "
                     "المفحوص (لا مسارات API في الصفحة وملفات "
                     "JS العامة ضمن حدود البحث).")
    else:
        lines.append(f"  نقاط النهاية المكتشفة: "
                     f"{len(endpoints)} فريدة بعد التطبيع "
                     f"(معرّفات رقمية وUUID تندمج في "
                     f"{{id}}/{{uuid}})")
        lines.append(f"  منها موسومة «يستحق المراجعة»: "
                     f"{res['tagged']}")
        shown = endpoints[:_APIMAP_CARD_MAX]
        current = None
        for entry in shown:
            if entry["group"] != current:
                current = entry["group"]
                lines.append(f"\n[{current}]")
            line = f"  • {entry['path']}"
            if entry["methods"]:
                line += " (" + "، ".join(entry["methods"]) + ")"
            if entry["tags"]:
                line += (" ⚠️ يستحق المراجعة: "
                         + "، ".join(entry["tags"]))
            lines.append(line)
        if len(endpoints) > len(shown):
            lines.append(f"\n  …و{len(endpoints) - len(shown)} "
                         "نقطة أخرى لم تُعرض (حدّ البطاقة) — "
                         "المجموع الكلي أعلاه.")
    if res["base_hosts"]:
        hosts = res["base_hosts"][:10]
        lines.append("\n🌐 مضيفات مذكورة في الكود كقواعد "
                     "أو روابط مطلقة: " + "، ".join(hosts))
        if len(res["base_hosts"]) > 10:
            lines.append(f"  …و{len(res['base_hosts']) - 10} "
                         "مضيفاً آخر.")
    lines.append(
        "\nملاحظة: هذه خريطة اكتشاف من الكود الذي يخدّمه "
        "الموقع نفسه علناً (صفحته وملفات JS العامة) — لم "
        "يُطلب أيٌّ من نقاط النهاية المكتشفة ولم يُختبَر "
        "سلوكها، فوجود نقطة هنا لا يعني أنها مفتوحة أو "
        "ضعيفة؛ ووسم «يستحق المراجعة» تنبيه مراجعة لمالك "
        "الموقع (مسارات إدارية/داخلية/حساسة بالاسم) لا "
        "حكم ثغرة. غياب نقطة من الخريطة لا يعني غيابها "
        "من الخادم — الكود المنشور وحده هو المصدر.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.30
# Weak twins (bot v12.30): sibling hosts whose names mark
# them as non-production (dev/staging/test/…) discovered
# from certificate transparency — the same crt.sh
# collection the exposure report uses. For each twin
# (<=8) the bot fetches its homepage HEADERS ONLY (the
# /headers fetcher, one polite GET) and compares the
# protection suite the headers card audits (CSP, HSTS,
# X-Frame-Options, X-Content-Type-Options,
# Referrer-Policy, Permissions-Policy, COOP, CORP) plus
# two auth-ish signals (WWW-Authenticate presence,
# Set-Cookie presence) against the production host (the
# domain itself). Verdicts are comparative facts to
# review — «التوأم X بلا CSP بينما الإنتاجي يفرضها» —
# never a breach claim. A twin that does not answer is
# listed as «موجود في الشهادات، لا يردّ». The marker
# set is documented here and in the README: a name is a
# twin when ANY of its labels (relative to the domain)
# is a marker, or its first label carries a marker as a
# hyphen-separated part (dev-api, api-dev, admin-dev).

_TWINS_MARKERS = ("dev", "dev1", "dev2", "staging",
                  "stage", "test", "testing", "beta",
                  "alpha", "qa", "uat", "demo", "preview",
                  "sandbox", "old", "backup")
_TWINS_MAX = 8
_TWINS_SUITE = (
    ("content-security-policy", "CSP"),
    ("strict-transport-security", "HSTS"),
    ("x-frame-options", "X-Frame-Options"),
    ("x-content-type-options", "X-Content-Type-Options"),
    ("referrer-policy", "Referrer-Policy"),
    ("permissions-policy", "Permissions-Policy"),
    ("cross-origin-opener-policy", "COOP"),
    ("cross-origin-resource-policy", "CORP"))


def _twins_marker(name, domain):
    """The twin marker a name carries -> marker string or
    None. Any relative label equal to a marker counts;
    the first label also counts when a hyphen part is a
    marker (dev-api / api-dev)."""
    if name == domain or not name.endswith("." + domain):
        return None
    rel = name[: -(len(domain) + 1)]
    labels = rel.split(".")
    for label in labels:
        if label in _TWINS_MARKERS:
            return label
    for part in labels[0].split("-"):
        if part in _TWINS_MARKERS:
            return part
    return None


def twins_derive(domain, entries):
    """(twins, production) from raw crt.sh entries:
    twins = [{host, marker}] sorted by name; production
    = the domain plus every non-twin discovered name."""
    names = set()
    for entry in entries or []:
        raw_names = []
        name_value = entry.get("name_value") or ""
        raw_names.extend(str(name_value).splitlines())
        if entry.get("common_name"):
            raw_names.append(str(entry["common_name"]))
        for name in raw_names:
            name = name.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if not name:
                continue
            if name != domain and \
                    not name.endswith("." + domain):
                continue
            try:
                validate_host(name)
            except ValueError:
                continue
            names.add(name)
    twins = []
    production = []
    for name in sorted(names):
        marker = _twins_marker(name, domain)
        if marker:
            twins.append({"host": name, "marker": marker})
        else:
            production.append(name)
    if domain not in production:
        production.insert(0, domain)
    return twins, production


def twins_compare(prod_headers, twin_headers):
    """Comparative differences between the production
    host's headers and a twin's -> list of Arabic fact
    strings. Only PRESENCE is compared (the headers
    card owns value-level grading); the suite is the
    one the headers card audits, plus the two auth-ish
    signals."""
    diffs = []
    for key, label in _TWINS_SUITE:
        prod_has = bool(prod_headers.get(key))
        twin_has = bool(twin_headers.get(key))
        if prod_has and not twin_has:
            diffs.append({"kind": "suite", "label": label,
                          "text": f"بلا {label} بينما "
                                  "الإنتاجي يفرضها"})
        elif twin_has and not prod_has:
            diffs.append({"kind": "suite", "label": label,
                          "text": f"يفرض {label} بينما "
                                  "الإنتاجي لا يفرضها"})
    prod_auth = bool(prod_headers.get("www-authenticate"))
    twin_auth = bool(twin_headers.get("www-authenticate"))
    if prod_auth and not twin_auth:
        diffs.append({"kind": "auth", "label": "مصادقة",
                      "text": "الإنتاجي يطلب مصادقة عند "
                              "الباب (WWW-Authenticate) "
                              "والتوأم لا يطلبها"})
    elif twin_auth and not prod_auth:
        diffs.append({"kind": "auth", "label": "مصادقة",
                      "text": "التوأم يطلب مصادقة عند "
                              "الباب (WWW-Authenticate) "
                              "والإنتاجي لا يطلبها"})
    prod_cookie = bool(prod_headers.get("set-cookie"))
    twin_cookie = bool(twin_headers.get("set-cookie"))
    if prod_cookie != twin_cookie:
        diffs.append({"kind": "auth", "label": "كوكيز",
                      "text": "يختلف عن الإنتاجي في إرسال "
                              "كوكيز جلسة (Set-Cookie) على "
                              "الصفحة الرئيسية"})
    return diffs


def twins_collect(text, crtsh_entries=None, fetch=None):
    """Structured twins scan — the data behind
    twins_card_lookup: {ok, domain, twins, prod_suite}
    on success; {ok: False, text} otherwise. crtsh
    failure is named, never dressed as 'no twins'; a
    production host that does not answer ends the
    comparison honestly (nothing to compare against)."""
    fetch = fetch or _headers_fetch
    if crtsh_entries is None:
        crtsh_entries = _crtsh_entries
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or ""
    try:
        domain = validate_host(raw)
    except ValueError as exc:
        return {"ok": False, "text": f"❌ {exc}"}
    entries = crtsh_entries(domain)
    if entries is None:
        return {"ok": False,
                "text": "❌ تعذّر الاستعلام من crt.sh الآن "
                        "— لا حكم على التوائم؛ غياب الردّ "
                        "ليس غياب توائم. أعد المحاولة لاحقاً."}
    twins, _production = twins_derive(domain, entries)
    try:
        prod = fetch("https://" + domain)
    except Exception as exc:
        return {"ok": False,
                "text": ("❌ تعذّبت زيارة المضيف الإنتاجي "
                         f"({domain}) الآن "
                         f"({type(exc).__name__}) — لا "
                         "مقارنة بلا خطّ أساس؛ أعد المحاولة "
                         "لاحقاً.")}
    prod_headers = prod["headers"]
    prod_suite = sum(1 for key, _label in _TWINS_SUITE
                     if prod_headers.get(key))
    results = []
    for twin in twins[:_TWINS_MAX]:
        item = {"host": twin["host"], "marker": twin["marker"],
                "reachable": False, "status": None,
                "diffs": []}
        try:
            got = fetch("https://" + twin["host"])
            item["reachable"] = True
            item["status"] = got["status"]
            item["diffs"] = twins_compare(prod_headers,
                                          got["headers"])
        except Exception:
            pass
        results.append(item)
    return {"ok": True, "domain": domain, "twins": results,
            "twins_total": len(twins), "prod_suite": prod_suite,
            "prod_status": prod["status"]}


def twins_card_lookup(text):
    """Weak-twins card: CT-discovered non-production
    siblings, header-posture comparison against the
    production host — comparative facts, never a
    breach claim."""
    res = twins_collect(text)
    if not res["ok"]:
        return res["text"]
    domain = res["domain"]
    lines = [f"👯 التوائم المكشوفة — {domain}"]
    lines.append(f"  الإنتاجي ({domain}): يفرض "
                 f"{res['prod_suite']} من "
                 f"{len(_TWINS_SUITE)} ترويسات الحماية "
                 f"المدقّقة (حالة HTTP {res['prod_status']})")
    if not res["twins"]:
        lines.append("\n✅ لا توائم بأسماء غير إنتاجية في "
                     "سجلّات الشهادات العامة ضمن مجموعة "
                     "العلامات الموثّقة (dev/staging/test/"
                     "beta/qa/uat/demo/sandbox… ). غيابها "
                     "من السجلّات لا ينفي وجود مضيفات لم "
                     "تصدر لها شهادات عامة.")
    for item in res["twins"]:
        lines.append("")
        lines.append(f"👯 {item['host']} "
                     f"(علامة: {item['marker']})")
        if not item["reachable"]:
            lines.append("  موجود في الشهادات، لا يردّ "
                         "حالياً — لا مقارنة ممكنة.")
            continue
        lines.append(f"  يردّ (حالة HTTP {item['status']})")
        if not item["diffs"]:
            lines.append("  ✅ نفس حضور ترويسات الحماية "
                         "المدقّقة وإشارات الباب كالإنتاجي "
                         "على الصفحة الرئيسية.")
        for diff in item["diffs"]:
            lines.append(f"  ⚠️ {diff['text']}")
    if res["twins_total"] > len(res["twins"]):
        lines.append(f"\n  …و{res['twins_total'] - len(res['twins'])} "
                     "توأم آخر فوق حدّ الفحص "
                     f"({_TWINS_MAX}) — لم يُفحص.")
    lines.append(
        "\nملاحظة: المقارنة حضورُ ترويسات فقط على الصفحة "
        "الرئيسية لحظة الطلب (قيم الترويسات ودرجاتها في "
        "بطاقة الترويسات العميقة)، والفروق حقائق مقارنة "
        "تستحق مراجعة المالك — توأم أضعف حماية ليس "
        "اختراقاً ولا دليل وصول، لكن بيئات التطوير "
        "والاختبار المنشورة علناً بسطح أوسع من الإنتاج "
        "هدف كلاسيكي. الاكتشاف من سجلّات الشهادات "
        "العامة فقط.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.31
# Known-CVE hunter (bot v12.31): takes the version
# fingerprints the tech card already extracts and checks
# them against REAL vulnerability data — the OSV API
# (no key) for the ecosystems it honestly covers, and
# the CISA KEV catalog matched locally. Honesty rules,
# enforced in code:
# * A vulnerability is «مؤكّدة» only when the
#   fingerprinted version is verified LOCALLY to fall
#   inside an affected range OSV returns (or in its
#   explicit versions list) — never on name presence.
# * A product fingerprinted WITHOUT a version gets
#   «منتج معروف بلا إصدار — لا حكم», never a list of
#   every CVE for that product.
# * KEV's feed carries no version ranges, so KEV
#   name matches are always labeled «مطابقة اسم فقط —
#   تحقق يدوياً», distinct from confirmed matches; a
#   confirmed OSV CVE that is also in KEV gets the
#   «مستغَلة فعلياً» badge instead.
# Measured live at build time (2026-12-01): OSV
# answers for npm/PyPI (jQuery, Django, Next.js
# returned real advisories); an OSV query for
# WordPress core returns an empty result — OSV does
# not carry it in queryable form, so WordPress (like
# nginx/Apache/PHP) is KEV-name-only here, documented,
# not dressed up. The KEV feed answers (1,810 entries
# at measure time).
# Version comparison is numeric-dotted (pre-release
# tails sort before the plain release) — documented
# approximation, applied to OSV's own range events.

_CVE_OSV_URL = "https://api.osv.dev/v1/query"
_CVE_KEV_URL = ("https://www.cisa.gov/sites/default/files/"
                "feeds/known_exploited_vulnerabilities.json")
_CVE_MAX_OSV_QUERIES = 6
_CVE_KEV_PER_PRODUCT = 5
_CVE_CARD_CONFIRMED_MAX = 15
_CVE_CARD_NAMEONLY_MAX = 10
_KEV_CACHE = {"at": 0.0, "entries": None}

# product token (lowercase, from a Server/X-Powered-By
# header) -> (display, kev keywords)
_CVE_SERVER_PRODUCTS = {
    "nginx": ("nginx", ["nginx"]),
    "apache": ("Apache HTTP Server", ["apache"]),
    "openssl": ("OpenSSL", ["openssl"]),
    "openresty": ("OpenResty", ["nginx"]),
    "microsoft-iis": ("Microsoft IIS", ["iis"]),
    "litespeed": ("LiteSpeed", ["litespeed"]),
}
# CMS name -> kev keywords (no OSV mapping: measured
# empty or not carried — see the header comment)
_CVE_CMS_PRODUCTS = {
    "wordpress": ("WordPress", ["wordpress"]),
    "drupal": ("Drupal", ["drupal"]),
    "joomla": ("Joomla", ["joomla"]),
    "ghost": ("Ghost", ["ghost"]),
    "typo3": ("TYPO3", ["typo3"]),
    "magento": ("Magento", ["magento"]),
    "prestashop": ("PrestaShop", ["prestashop"]),
    "opencart": ("OpenCart", ["opencart"]),
}


def _cve_add_product(products, display, version, osv=None,
                     kev=()):
    key = (display, version)
    for existing in products:
        if (existing["product"], existing["version"]) == key:
            if osv and not existing["osv"]:
                existing["osv"] = osv
            for kw in kev:
                if kw not in existing["kev"]:
                    existing["kev"].append(kw)
            return
    products.append({"product": display, "version": version,
                     "osv": osv, "kev": list(kev)})


def _cve_products(detected):
    """tech_detect items -> queryable product records
    [{product, version, osv, kev}]. Versions are taken
    ONLY from what the fingerprint itself discloses."""
    products = []
    for item in detected or []:
        name = item.get("name") or ""
        detail = item.get("detail") or ""
        if name == "الخادم":
            for token, version in re.findall(
                    r"([A-Za-z][\w.-]*)/(\d[\w.-]*)", detail):
                mapped = _CVE_SERVER_PRODUCTS.get(
                    token.lower())
                if mapped:
                    _cve_add_product(products, mapped[0],
                                     version.rstrip(".-"),
                                     kev=mapped[1])
            continue
        php = re.search(r"PHP[/ ](\d+\.\d+(?:\.\d+)?)",
                        detail)
        if php and name in ("منصة التشغيل", "اللغة"):
            _cve_add_product(products, "PHP", php.group(1),
                             kev=["php"])
            continue
        if name in ("نظام إدارة المحتوى", "مولّد الصفحة"):
            for cms_key, (display, kev) in \
                    _CVE_CMS_PRODUCTS.items():
                if detail.lower().startswith(cms_key) or \
                        f" {cms_key}" in detail.lower():
                    ver = re.search(
                        r"(\d+\.\d+(?:\.\d+)?)", detail)
                    _cve_add_product(
                        products, display,
                        ver.group(1) if ver else None,
                        kev=kev)
                    break
            continue
        if name == "مكتبة JavaScript" and \
                detail.lower().startswith("jquery"):
            ver = re.search(r"(\d+\.\d+(?:\.\d+)?)", detail)
            _cve_add_product(
                products, "jQuery",
                ver.group(1) if ver else None,
                osv=("npm", "jquery") if ver else None,
                kev=["jquery"])
            continue
        if name == "إطار عمل":
            if detail.startswith("ASP.NET"):
                ver = re.search(r"(\d+\.\d+(?:\.\d+)?)",
                                detail)
                _cve_add_product(
                    products, "ASP.NET",
                    ver.group(1) if ver else None,
                    kev=[".net", "asp.net"])
            elif detail.startswith("Django"):
                _cve_add_product(products, "Django", None,
                                 kev=["django"])
            elif detail.startswith("Laravel"):
                _cve_add_product(products, "Laravel", None,
                                 kev=["laravel"])
            elif detail.startswith("Ruby on Rails"):
                _cve_add_product(products, "Ruby on Rails",
                                 None, kev=["rails"])
            elif detail.startswith("Express"):
                _cve_add_product(products, "Express", None,
                                 kev=["express"])
            continue
        if name == "إطار واجهة":
            if detail.startswith("Next.js"):
                _cve_add_product(products, "Next.js", None,
                                 kev=["next.js"])
            elif detail.startswith("Nuxt"):
                _cve_add_product(products, "Nuxt", None,
                                 kev=["nuxt"])
            continue
    return products


def _ver_key(version):
    text = str(version or "").strip().split("+")[0]
    if "-" in text:
        core, _pre = text.split("-", 1)
        pre_flag = 0
    else:
        core, pre_flag = text, 1
    parts = []
    for piece in core.split("."):
        match = re.match(r"\d+", piece)
        parts.append(int(match.group(0)) if match else 0)
    return (parts, pre_flag)


def _ver_cmp(a, b):
    ka, kb = _ver_key(a), _ver_key(b)
    pa, pb = ka[0], kb[0]
    size = max(len(pa), len(pb))
    pa = pa + [0] * (size - len(pa))
    pb = pb + [0] * (size - len(pb))
    if pa != pb:
        return -1 if pa < pb else 1
    if ka[1] != kb[1]:
        return -1 if ka[1] < kb[1] else 1
    return 0


def _osv_range_contains(version, events):
    """Sequential OSV range-event walk: affected from
    an introduced event (inclusive, '0' = always) until
    a fixed (exclusive) or last_affected (inclusive)
    boundary passes the version."""
    inside = False
    for event in events or []:
        if "introduced" in event:
            intro = event["introduced"]
            if intro == "0" or _ver_cmp(version, intro) >= 0:
                inside = True
        elif "fixed" in event:
            if _ver_cmp(version, event["fixed"]) >= 0:
                inside = False
        elif "last_affected" in event:
            if _ver_cmp(version, event["last_affected"]) > 0:
                inside = False
    return inside


def _osv_confirm(version, vuln, ecosystem, name):
    """(confirmed, fixed_version) — the version must be
    verified inside an affected entry for THIS package:
    explicit versions list membership, or a range whose
    events contain it. fixed_version is the smallest
    fixed boundary above the version in a containing
    range, when one exists."""
    for affected in vuln.get("affected") or []:
        package = affected.get("package") or {}
        if (package.get("ecosystem") or "").lower() != \
                ecosystem.lower():
            continue
        if (package.get("name") or "").lower() != \
                name.lower():
            continue
        versions = affected.get("versions") or []
        if version in versions:
            return True, None
        for rng in affected.get("ranges") or []:
            events = rng.get("events") or []
            if not _osv_range_contains(version, events):
                continue
            fixed = None
            for event in events:
                if "fixed" in event and \
                        _ver_cmp(event["fixed"], version) > 0:
                    if fixed is None or \
                            _ver_cmp(event["fixed"], fixed) < 0:
                        fixed = event["fixed"]
            return True, fixed
    return False, None


def _cve_severity_word(vuln):
    word = ((vuln.get("database_specific") or {})
            .get("severity") or "").upper()
    if word in ("CRITICAL", "HIGH", "MODERATE", "MEDIUM",
                "LOW"):
        return "متوسطة" if word in ("MODERATE", "MEDIUM") \
            else {"CRITICAL": "حرجة", "HIGH": "عالية",
                  "LOW": "منخفضة"}[word]
    return None


def _osv_query(ecosystem, name, version):
    """One OSV query (POST JSON, no key) -> parsed dict.
    Raises on transport/HTTP failure."""
    body = json.dumps({
        "package": {"name": name, "ecosystem": ecosystem},
        "version": version}).encode("utf-8")
    req = urllib.request.Request(
        _CVE_OSV_URL, data=body,
        headers={"User-Agent": _BROWSER_UA,
                 "Content-Type": "application/json"})
    opener = urllib.request.build_opener()
    with opener.open(req, timeout=20) as resp:
        return json.loads(resp.read(2 * 1024 * 1024)
                          .decode("utf-8", "replace"))


def _kev_feed():
    """The CISA KEV catalog -> list of entries, cached
    in-process for 6 hours (the feed is ~2 MB). Raises
    on failure when no cache exists."""
    now = time.time()
    if _KEV_CACHE["entries"] is not None and \
            now - _KEV_CACHE["at"] < 6 * 3600:
        return _KEV_CACHE["entries"]
    data = _bot_get_json(_CVE_KEV_URL, timeout=45)
    entries = (data or {}).get("vulnerabilities")
    if not isinstance(entries, list):
        raise RuntimeError("KEV feed shape unexpected")
    _KEV_CACHE["entries"] = entries
    _KEV_CACHE["at"] = now
    return entries


def cve_collect(text, tech_fetch=None, osv_query=None,
                kev_fetch=None):
    """Structured known-CVE scan — the data behind
    cve_card_lookup: {ok, host, products, confirmed,
    name_only, no_version, sources} on success;
    {ok: False, text} otherwise."""
    tech_fetch = tech_fetch or _tech_fetch
    osv_query = osv_query or _osv_query
    kev_fetch = kev_fetch or _kev_feed
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        url = raw[:600]
        host_part = urllib.parse.urlparse(url).hostname or ""
        if not host_part:
            return {"ok": False,
                    "text": "❌ أرسل رابطاً صحيحاً أو اسم نطاق "
                            "(مثال: example.com)."}
    else:
        try:
            host_part = validate_host(raw)
        except ValueError as exc:
            return {"ok": False, "text": f"❌ {exc}"}
        url = "https://" + host_part
    try:
        fetched = tech_fetch(url)
    except Exception as exc:
        return {"ok": False,
                "text": ("❌ تعذّبت زيارة الصفحة الآن "
                         f"({type(exc).__name__}) — لا فحص "
                         "ولا تخمين؛ أعد المحاولة لاحقاً.")}
    products = _cve_products(tech_detect(fetched))
    sources = {"osv": None, "kev": None}
    confirmed = []
    seen_ids = set()
    queries = 0
    osv_failures = 0
    for product in products:
        if not product["osv"] or not product["version"]:
            continue
        if queries >= _CVE_MAX_OSV_QUERIES:
            break
        queries += 1
        ecosystem, pkg_name = product["osv"]
        try:
            payload = osv_query(ecosystem, pkg_name,
                                product["version"])
        except Exception:
            osv_failures += 1
            continue
        for vuln in (payload or {}).get("vulns") or []:
            ok, fixed = _osv_confirm(product["version"],
                                     vuln, ecosystem,
                                     pkg_name)
            if not ok or vuln.get("id") in seen_ids:
                continue
            seen_ids.add(vuln["id"])
            cve_alias = next(
                (a for a in vuln.get("aliases") or []
                 if a.startswith("CVE-")), None)
            confirmed.append({
                "id": vuln["id"], "cve": cve_alias,
                "product": product["product"],
                "version": product["version"],
                "severity": _cve_severity_word(vuln),
                "summary": (vuln.get("summary") or "")[:220],
                "fixed": fixed, "kev": False})
    if queries:
        sources["osv"] = osv_failures < queries
    name_only = []
    if products:
        try:
            kev_entries = kev_fetch()
            sources["kev"] = True
        except Exception:
            kev_entries = None
            sources["kev"] = False
        if kev_entries is not None:
            kev_ids = {e.get("cveID") for e in kev_entries}
            for item in confirmed:
                if item["cve"] in kev_ids or \
                        item["id"] in kev_ids:
                    item["kev"] = True
            confirmed_ids = {i["cve"] for i in confirmed} | \
                {i["id"] for i in confirmed}
            for product in products:
                if not product["kev"]:
                    continue
                hits = []
                for entry in kev_entries:
                    haystack = (
                        (entry.get("vendorProject") or "")
                        + " " +
                        (entry.get("product") or "")).lower()
                    if any(kw in haystack
                           for kw in product["kev"]):
                        if entry.get("cveID") in confirmed_ids:
                            continue
                        hits.append(entry)
                for entry in hits[:_CVE_KEV_PER_PRODUCT]:
                    name_only.append({
                        "cve": entry.get("cveID"),
                        "product": product["product"],
                        "kev_product":
                            entry.get("product") or "",
                        "date": entry.get("dateAdded") or "",
                        "total": len(hits)})
    no_version = [p["product"] for p in products
                  if not p["version"]]
    return {"ok": True, "host": host_part,
            "products": products, "confirmed": confirmed,
            "name_only": name_only, "no_version": no_version,
            "sources": sources}


def cve_card_lookup(text):
    """Known-CVE card: OSV range-confirmed findings for
    fingerprinted versions + labeled KEV name matches +
    honest no-verdict lines for version-less products."""
    res = cve_collect(text)
    if not res["ok"]:
        return res["text"]
    lines = [f"🧬 صائد الثغرات المعروفة — {res['host']}"]
    versioned = [p for p in res["products"] if p["version"]]
    if versioned:
        lines.append("  بصمات بإصدارات معلنة: "
                     + "، ".join(
                         f"{p['product']} {p['version']}"
                         for p in versioned))
    else:
        lines.append("  لا بصمات بإصدارات معلنة في هذه "
                     "الزيارة.")
    confirmed = res["confirmed"]
    if confirmed:
        lines.append(f"\n🔴 ثغرات مؤكّدة النطاق لهذه "
                     f"الإصدارات ({len(confirmed)}):")
        for item in confirmed[:_CVE_CARD_CONFIRMED_MAX]:
            head = item["id"]
            if item["cve"] and item["cve"] != item["id"]:
                head += f" ({item['cve']})"
            lines.append(f"\n  • {head} — "
                         f"{item['product']} {item['version']}")
            meta = []
            if item["severity"]:
                meta.append(f"الخطورة: {item['severity']}")
            if item["fixed"]:
                meta.append(f"أُصلحت في {item['fixed']}")
            if item["kev"]:
                meta.append("⚠️ في قائمة CISA KEV — "
                            "مستغَلة فعلياً في البرّية")
            if meta:
                lines.append("    " + " · ".join(meta))
            if item["summary"]:
                lines.append(f"    {item['summary']}")
        if len(confirmed) > _CVE_CARD_CONFIRMED_MAX:
            lines.append(f"\n  …و{len(confirmed) - _CVE_CARD_CONFIRMED_MAX} "
                         "ثغرة مؤكّدة أخرى فوق حدّ العرض.")
    elif res["sources"]["osv"]:
        lines.append("\n✅ لا ثغرات مؤكّدة النطاق في OSV "
                     "للإصدارات المعلنة القابلة للاستعلام.")
    if res["name_only"]:
        lines.append("\n🔵 مطابقات اسم فقط في قائمة CISA "
                     "KEV — تحقّق يدوياً (القائمة بلا نطاقات "
                     "إصدارات، فلا حكم على إصدارك):")
        for item in res["name_only"][:_CVE_CARD_NAMEONLY_MAX]:
            lines.append(f"  • {item['cve']} — "
                         f"{item['kev_product']} "
                         f"(أُضيفت {item['date']}) "
                         f"[بصمتك: {item['product']}]")
    for product in res["no_version"]:
        lines.append(f"\n🔵 {product}: منتج معروف بلا "
                     "إصدار معلن — لا حكم (لا تُعرض ثغرات "
                     "بلا تحقّق نطاق).")
    src = res["sources"]
    status = []
    if src["osv"] is True:
        status.append("OSV: أجاب")
    elif src["osv"] is False:
        status.append("OSV: تعذّر الوصول — نتائج OSV غائبة")
    else:
        status.append("OSV: لا منتجات قابلة للاستعلام "
                      "بإصدار")
    if src["kev"] is True:
        status.append("CISA KEV: أجاب")
    elif src["kev"] is False:
        status.append("CISA KEV: تعذّر الوصول")
    lines.append("\nالمصادر: " + " · ".join(status))
    lines.append(
        "ملاحظة: «مؤكّدة» تعني أن الإصدار المعلن في "
        "بصمة الموقع نفسه وقع داخل نطاق متأثّر نشرته "
        "OSV — تحقّق آلي من النطاق لا اختبار استغلال. "
        "منتجات الخوادم والمنصّات (nginx وApache وPHP "
        "وWordPress…) لا تحملها OSV بصيغة قابلة "
        "للاستعلام بالإصدار (قِيس ذلك حيّاً)، فحصّتها "
        "هنا مطابقات KEV بالاسم فقط كما هي موسومة. "
        "غياب نتيجة ليس ضمان سلامة: البصمة من زيارة "
        "واحدة، وما لا يُعلن إصداره لا يُحكَم عليه.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.33
# CSRF & session posture audit (bot v12.33): fetches the
# homepage plus up to 3 further same-host pages that
# contain forms (discovered from the homepage's own
# links, bounded), parses every form out of the SERVED
# HTML with the stdlib html.parser, and reports posture
# facts only — method, action host, and whether a CSRF
# token field is visible in the HTML as served. Session
# interplay: session-looking cookies (names + flags
# only — cookie values are NEVER read) that carry no
# SameSite attribute while POST forms exist earn a
# posture note. NO form is ever submitted and no request
# body is ever sent anywhere: this is an HTML-level
# audit, and the card states plainly that a token
# injected by JavaScript after load would not be
# visible to it, exactly as it is not visible here.

_CSRF_MAX_FORM_PAGES = 3      # extra form pages beyond home
_CSRF_MAX_CANDIDATES = 8      # same-host links fetched max
_CSRF_MAX_FORMS = 20          # forms reported per card
_CSRF_FETCH_CAP = 262144      # 256 KB read cap per page
_CSRF_SKIP_EXTS = (".jpg", ".jpeg", ".png", ".gif", ".svg",
                   ".ico", ".css", ".js", ".mjs", ".pdf",
                   ".zip", ".gz", ".mp4", ".mp3", ".webp",
                   ".woff", ".woff2", ".xml", ".txt")

# Documented CSRF-token field names (lowercased). A
# hidden input counts as a token when its name is in
# this set, OR contains "csrf"/"xsrf", OR ends with
# "_token"/"-token", OR is exactly "token".
_CSRF_TOKEN_NAMES = {
    "csrf", "_csrf", "csrf_token", "csrftoken", "csrf-token",
    "csrfkey", "csrf_key", "xsrf", "_xsrf", "xsrf_token",
    "authenticity_token", "__requestverificationtoken",
    "csrfmiddlewaretoken", "anticsrf", "__anticsrf",
    "_token", "token", "nonce", "_nonce", "wp_nonce",
    "_wpnonce", "form_token", "formtoken", "security_token",
    "securitytoken", "auth_token", "request_token",
    "validation_token", "org.apache.struts.taglib.html.token",
    "struts.token", "__token__", "cctoken",
}

# Documented session-cookie recognition (names only):
# an exact-name set, plus any cookie whose name — split
# on non-alphanumerics — contains a session token.
_CSRF_SESSION_EXACT = {
    "phpsessid", "asp.net_sessionid", "jsessionid",
    "connect.sid", "sessionid", "session_id", "_session_id",
    "laravel_session", "ci_session", "auth_session",
    "sessid", "sid", "session", "rack.session",
    "x-session-id", "sessionkey",
}
_CSRF_SESSION_TOKENS = {"session", "sess", "sid"}


def _csrf_is_token_name(name):
    """One hidden input name -> True when it matches the
    documented CSRF-token name rules above."""
    n = (name or "").strip().lower()
    if not n:
        return False
    if n in _CSRF_TOKEN_NAMES:
        return True
    if "csrf" in n or "xsrf" in n:
        return True
    if n.endswith(("_token", "-token")):
        return True
    return False


def _csrf_is_session_cookie(name):
    """One cookie NAME (never its value) -> True when it
    looks like a session cookie by the documented rules."""
    n = (name or "").strip().lower()
    if not n:
        return False
    if n in _CSRF_SESSION_EXACT:
        return True
    parts = [p for p in re.split(r"[^a-z0-9]+", n) if p]
    return any(p in _CSRF_SESSION_TOKENS for p in parts)


class _CsrfPageParser(html.parser.HTMLParser):
    """Collect forms (method/action/inputs) and anchor
    hrefs from one served HTML page. Pure parsing — the
    page is never executed."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.links = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self._form = {
                "method": (attrs.get("method") or "get")
                .strip().lower(),
                "action": (attrs.get("action") or "").strip(),
                "inputs": []}
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            self._form["inputs"].append({
                "type": (attrs.get("type") or "text")
                .strip().lower(),
                "name": (attrs.get("name") or "").strip()})
        elif tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"].strip())

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def _csrf_parse_page(body):
    parser = _CsrfPageParser()
    try:
        parser.feed(body or "")
        parser.close()
    except Exception:
        pass
    return parser.forms, parser.links


def _csrf_fetch(url):
    """One polite GET for the CSRF audit -> {status,
    final_url, headers, body} with headers
    {lower-name: [values]} and the body capped at
    _CSRF_FETCH_CAP. HTTP error pages are audited too —
    their served HTML is equally real; only transport
    failures raise."""
    req = urllib.request.Request(url, headers={
        "User-Agent": _BROWSER_UA, "Accept": "text/html,*/*"})
    opener = urllib.request.build_opener(_RedirectLimiter())
    try:
        resp = opener.open(req, timeout=12)
    except urllib.error.HTTPError as exc:
        resp = exc
    with resp:
        raw = resp.read(_CSRF_FETCH_CAP + 1)
        headers = {}
        for name, value in resp.headers.items():
            headers.setdefault(name.lower(), []).append(value)
        return {"status": getattr(resp, "status", None) or
                getattr(resp, "code", None),
                "final_url": resp.geturl(), "headers": headers,
                "body": raw[:_CSRF_FETCH_CAP].decode(
                    "utf-8", "replace")}


def _csrf_cookie_audit(set_cookie_values):
    """Set-Cookie header values -> [{name, samesite,
    secure, httponly, session}] — NAMES AND FLAGS ONLY.
    Cookie values are split off and discarded here; they
    never travel further."""
    out = []
    for raw in set_cookie_values or []:
        parts = [p.strip() for p in raw.split(";")]
        if not parts:
            continue
        name = parts[0].split("=", 1)[0].strip()
        if not name:
            continue
        flags = {p.split("=", 1)[0].strip().lower()
                 for p in parts[1:]}
        samesite = None
        for p in parts[1:]:
            if p.lower().startswith("samesite="):
                samesite = p.split("=", 1)[1].strip()
        out.append({"name": name[:60], "samesite": samesite,
                    "secure": "secure" in flags,
                    "httponly": "httponly" in flags,
                    "session": _csrf_is_session_cookie(name)})
    return out


def _csrf_form_verdict(form, page_url, base_netloc):
    """One parsed form -> a verdict dict: method, action
    display + host, cross-host flag, visible token name
    (or None), and the posture class."""
    action_raw = form["action"]
    if action_raw:
        action_url = urllib.parse.urljoin(page_url, action_raw)
    else:
        action_url = page_url
    parsed = urllib.parse.urlparse(action_url)
    action_host = parsed.netloc or base_netloc
    token = None
    for inp in form["inputs"]:
        if inp["type"] == "hidden" and \
                _csrf_is_token_name(inp["name"]):
            token = inp["name"]
            break
    method = form["method"] if form["method"] in (
        "get", "post") else form["method"]
    if method == "post":
        kind = "protected" if token else "unprotected"
    else:
        kind = "get"
    return {"page": page_url, "method": method,
            "action": action_url, "action_host": action_host,
            "cross_host": bool(parsed.netloc) and
            parsed.netloc != base_netloc,
            "token": token, "kind": kind}


def csrf_collect(text, fetch=None):
    """Structured CSRF/session posture audit — the data
    behind csrf_card_lookup: {ok, host, base, pages,
    forms, cookies, failed} on success; {ok: False, text}
    carrying the card's exact early-exit message
    otherwise."""
    fetch = fetch or _csrf_fetch
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        url = raw[:600]
        host_part = urllib.parse.urlparse(url).hostname or ""
        if not host_part:
            return {"ok": False,
                    "text": "❌ أرسل رابطاً صحيحاً أو اسم نطاق "
                            "(مثال: example.com)."}
    else:
        try:
            host_part = validate_host(raw)
        except ValueError as exc:
            return {"ok": False, "text": f"❌ {exc}"}
        url = "https://" + host_part
    try:
        home = fetch(url)
    except Exception as exc:
        return {"ok": False,
                "text": ("❌ تعذّبت زيارة الصفحة الآن "
                         f"({type(exc).__name__}) — لا بطاقة ولا "
                         "تخمين؛ أعد المحاولة لاحقاً.")}
    base = home["final_url"]
    base_netloc = urllib.parse.urlparse(base).netloc
    cookies = _csrf_cookie_audit(
        home["headers"].get("set-cookie"))
    pages = [{"url": base, "status": home["status"],
              "forms": []}]
    home_forms, links = _csrf_parse_page(home["body"])
    pages[0]["forms"] = home_forms
    # candidate same-host pages from the homepage's links
    candidates, seen = [], {base}
    for href in links:
        if not href or href.startswith(("#", "mailto:",
                                         "tel:", "javascript:")):
            continue
        full = urllib.parse.urljoin(base, href)
        parts = urllib.parse.urlparse(full)
        if parts.scheme not in ("http", "https"):
            continue
        if parts.netloc != base_netloc:
            continue
        clean = urllib.parse.urlunparse(parts._replace(
            fragment=""))
        if clean in seen:
            continue
        if parts.path.lower().endswith(_CSRF_SKIP_EXTS):
            continue
        seen.add(clean)
        candidates.append(clean)
    failed = 0
    form_pages = 0
    for cand in candidates[:_CSRF_MAX_CANDIDATES]:
        if form_pages >= _CSRF_MAX_FORM_PAGES:
            break
        try:
            got = fetch(cand)
        except Exception:
            failed += 1
            continue
        forms, _links = _csrf_parse_page(got["body"])
        if not forms:
            continue
        form_pages += 1
        pages.append({"url": got["final_url"],
                      "status": got["status"],
                      "forms": forms})
    verdicts = []
    for page in pages:
        for form in page["forms"]:
            verdicts.append(_csrf_form_verdict(
                form, page["url"], base_netloc))
    verdicts = verdicts[:_CSRF_MAX_FORMS]
    return {"ok": True, "host": host_part, "base": base,
            "pages": pages, "forms": verdicts,
            "cookies": cookies, "failed": failed,
            "candidates_tried": min(len(candidates),
                                    _CSRF_MAX_CANDIDATES)}


def csrf_card_lookup(text, fetch=None):
    """CSRF & session posture card: forms parsed from the
    served HTML of the homepage + up to 3 same-host form
    pages — token visibility, action hosts, and the
    SameSite/session interplay. Posture only: no form is
    submitted, nothing is forged."""
    res = csrf_collect(text, fetch=fetch)
    if not res["ok"]:
        return res["text"]
    host_part = res["host"]
    forms = res["forms"]
    lines = [f"🛡️ تدقيق CSRF والجلسات — {host_part}"]
    lines.append(f"  الصفحة الأساسية: {res['base']}"[:200])
    lines.append(f"  الصفحات المفحوصة: {len(res['pages'])} "
                 f"(الرئيسية + صفحات نماذج على المضيف نفسه)")
    if res["failed"]:
        lines.append(f"  تعذّر جلب {res['failed']} صفحة مرشّحة "
                     "— النتيجة جزئية بما أمكن فحصه.")
    if not forms:
        lines.append("\n✅ لا نماذج (forms) في الصفحات "
                     "المفحوصة — لا سطح CSRF ظاهر في HTML "
                     "المخدوم.")
    else:
        posts = [f for f in forms if f["method"] == "post"]
        lines.append(f"\n📝 النماذج المكتشفة: {len(forms)} "
                     f"(منها POST: {len(posts)})")
        for i, f in enumerate(forms, 1):
            page_path = urllib.parse.urlparse(
                f["page"]).path or "/"
            lines.append("")
            lines.append(f"  نموذج {i} — صفحة {page_path}")
            lines.append(f"    الطريقة: {f['method'].upper()}"
                         f" · الوجهة: {f['action']}"[:200])
            if f["kind"] == "protected":
                lines.append(
                    f"    ✅ رمز CSRF ظاهر في HTML: حقل مخفي "
                    f"«{f['token']}»")
            elif f["kind"] == "unprotected":
                lines.append(
                    "    🟡 لا رمز CSRF ظاهر في النموذج — "
                    "حقيقة عن HTML المخدوم كما هو (قد يُحقن "
                    "الرمز بجافاسكربت بعد التحميل فلا يظهر "
                    "هنا)")
            else:
                lines.append(
                    "    🔵 نموذج GET — رموز CSRF تخصّ عادة "
                    "طلبات تغيير الحالة (POST) لا GET الآمنة")
            if f["cross_host"]:
                lines.append(
                    f"    🟡 معلومة: وجهة النموذج على مضيف "
                    f"آخر ({f['action_host']}) — راجع أن "
                    "الإرسال عبر المضيفات مقصود.")
    cookies = res["cookies"]
    session_cookies = [c for c in cookies if c["session"]]
    lines.append("\n🍪 كوكيز الجلسة (الأسماء والأعلام فقط):")
    if not cookies:
        lines.append("  الردّ لم يضع أي كوكيز على الصفحة "
                     "الرئيسية — لا تدقيق جلسات ينطبق.")
    elif not session_cookies:
        lines.append("  لا كوكيز بأسماء جلسة معروفة في ردّ "
                     "الصفحة الرئيسية.")
    else:
        for c in session_cookies:
            ss = (f"SameSite={c['samesite']}"
                  if c["samesite"] else "بلا SameSite")
            lines.append(f"  • «{c['name']}»: {ss}")
    has_post = any(f["method"] == "post" for f in forms)
    lacking = [c for c in session_cookies
               if c["samesite"] is None]
    if has_post and lacking:
        names = "، ".join(f"«{c['name']}»" for c in lacking)
        lines.append(
            f"\n🟡 ملاحظة وضع: كوكي جلسة بلا SameSite "
            f"({names}) مع نماذج POST — المتصفحات الحديثة "
            "تطبّق Lax افتراضياً عند الغياب، لكن الإعلان "
            "الصريح (SameSite=Lax أو Strict) هو الوضع "
            "الأسلم والأوضح.")
    lines.append(
        "\nملاحظة: تدقيق على مستوى HTML المخدوم فقط — "
        "النماذج قُرئت من صفحات حقيقية جُلبت بطلبات GET "
        "مهذّبة، ولم يُرسَل أي نموذج ولم يُزوَّر أي طلب "
        "ولم تُقرأ قيم أي كوكيز (الأسماء والأعلام فقط). "
        "«لا رمز ظاهر» حقيقة عن الصفحة كما خُدمت لحظة "
        "الطلب: رمز يُحقن بجافاسكربت بعد التحميل أو يُدار "
        "بآلية مزدوجة الإرسال (Double Submit) بقيم لا "
        "تظهر في HTML لن يظهر هنا — راجع كود التطبيق "
        "للحكم النهائي. الفحص شمل الرئيسية وحتى "
        f"{_CSRF_MAX_FORM_PAGES} صفحات نماذج على المضيف "
        "نفسه اكتُشفت من روابط الرئيسية.")
    return "\n".join(lines)



# ---------------------------------------------------------------- v12.35
# Dangling MX + internal names in certificates (bot
# v12.35): two /exposure sections. (1) Dangling MX:
# the domain's MX hosts are read via DoH (raw, keeping
# the DNS status so NXDOMAIN is distinguishable), and
# each host is then asked for A/AAAA: a host that does
# not exist (NXDOMAIN) or resolves to no address at
# all is a dangling MX — mail to the domain is lost,
# and if the name was a provider hostname whose
# service ended, someone else may be able to register
# it and receive the domain's mail. A lookup FAILURE
# is never read as dangling (the host is «تعذّر
# التحقق», unjudged). A Null MX (RFC 7505) is the
# domain's own declaration that it accepts no mail —
# reported as a note, never a finding. The
# decommissioned-provider sub-check is deliberately
# NOT implemented: there is no citable, maintained
# list of decommissioned mail-provider hostnames we
# can verify at build time, and guessing provider
# life/death from a name would be fabrication; the
# NXDOMAIN/no-address evidence is what DNS itself
# proves, and it is what we report. (2) Internal
# names in certificates: every name published in the
# domain's crt.sh entries (including co-SANs outside
# the domain) is screened against documented
# internal markers — because CT logs are public, an
# internal hostname in a certificate is public data
# the owner may not know they published.

_INTERNAL_NAME_LABELS = {
    "internal", "intranet", "corp", "local", "lan",
    "vpn", "gitlab", "jira", "confluence", "wiki"}
_INTERNAL_NAME_SUFFIXES = (".local", ".lan", ".corp",
                           ".internal", ".intranet",
                           ".home.arpa")
_MX_MAX_HOSTS = 6


def _doh_raw(name, rtype):
    """One DNS-over-HTTPS query via Google's resolver,
    keeping the DNS status -> {"status": int,
    "answers": [data, ...]}, or None when the lookup
    itself failed."""
    try:
        d = _bot_get_json(
            f"https://dns.google/resolve?name={name}"
            f"&type={rtype}")
    except Exception:
        return None
    if not isinstance(d, dict) or "Status" not in d:
        return None
    answers = []
    for ans in d.get("Answer") or []:
        data = ans.get("data")
        if isinstance(data, str) and data.strip():
            answers.append(data.strip())
    return {"status": d.get("Status"), "answers": answers}


def _doh_raw_from_plain(doh_query):
    """Adapt the report's plain doh_query (answer list
    or None, no status) to the raw shape: status is
    None, so dangling is judged on empty answers
    alone — the honest subset of the evidence."""
    def raw(name, rtype):
        answers = doh_query(name, rtype)
        if answers is None:
            return None
        return {"status": None, "answers": list(answers)}
    return raw


def _mx_parse(answers):
    """MX answer data strings ('10 mail.example.com.')
    -> [{pref, host}] sorted by preference."""
    out = []
    for item in answers or []:
        parts = str(item).split()
        if len(parts) >= 2 and parts[0].isdigit():
            pref, host = int(parts[0]), parts[1]
        elif parts:
            pref, host = None, parts[0]
        else:
            continue
        out.append({"pref": pref,
                    "host": host.rstrip(".").lower()})
    out.sort(key=lambda m: (m["pref"] is None,
                            m["pref"] or 0))
    return out


def dangling_mx_collect(domain, doh=None):
    """MX dangling audit -> {ok, null_mx, records,
    dangling, unknown}. Each record carries its state:
    resolves / dangling (+reason) / unknown. ok=False
    only when the MX lookup itself failed — nothing is
    judged then."""
    doh = doh or _doh_raw
    mx = doh(domain, "MX")
    if mx is None:
        return {"ok": False}
    records = _mx_parse(mx["answers"])
    if records and all(not r["host"] for r in records):
        # RFC 7505 Null MX: the domain declares it
        # accepts no mail — a decision, not a defect.
        return {"ok": True, "null_mx": True, "records": [],
                "dangling": [], "unknown": []}
    out, dangling, unknown = [], [], []
    for rec in records[:_MX_MAX_HOSTS]:
        host = rec["host"]
        a = doh(host, "A")
        aaaa = doh(host, "AAAA")
        item = dict(rec)
        if a is None or aaaa is None:
            item["state"] = "unknown"
            unknown.append(host)
        elif a["answers"] or aaaa["answers"]:
            item["state"] = "resolves"
        elif a["status"] == 3 or aaaa["status"] == 3:
            item["state"] = "dangling"
            item["reason"] = "nxdomain"
            dangling.append(item)
        elif a["status"] in (0, None) and \
                aaaa["status"] in (0, None):
            item["state"] = "dangling"
            item["reason"] = "no-address"
            dangling.append(item)
        else:
            item["state"] = "unknown"
            unknown.append(host)
        out.append(item)
    return {"ok": True, "null_mx": False, "records": out,
            "dangling": dangling, "unknown": unknown}


def _is_internal_name(name):
    """One published certificate name -> True when it
    carries a documented internal marker (label token,
    internal suffix, or a non-global IP literal SAN)."""
    n = (name or "").strip().lower().rstrip(".")
    if not n:
        return False
    try:
        ip = ipaddress.ip_address(n)
        return not ip.is_global
    except ValueError:
        pass
    labels = n.split(".")
    if any(label in _INTERNAL_NAME_LABELS
           for label in labels):
        return True
    return n.endswith(_INTERNAL_NAME_SUFFIXES)


def internal_cert_names(entries):
    """All names in crt.sh entries (name_value lines +
    common_name, wildcards stripped) that carry an
    internal marker -> sorted unique list. These
    names are public CT data; reporting them is
    reporting what the certificates themselves
    publish."""
    names = set()
    for entry in entries or []:
        raw = []
        name_value = entry.get("name_value") or ""
        raw.extend(str(name_value).splitlines())
        if entry.get("common_name"):
            raw.append(str(entry["common_name"]))
        for name in raw:
            name = name.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if name and _is_internal_name(name):
                names.add(name)
    return sorted(names)


# ---------------------------------------------------------------- v12.37
# The gated trio (bot v12.37): three ACTIVE checks
# that run ONLY inside the admin-approved assessment
# flows — his signed approval is the authorization,
# so they are deliberately NOT ungated buttons: the
# public cards stay measurement-only. (1) GraphQL
# introspection: a standard introspection POST; a
# full __schema answer is reported as counts only
# (types/queries/mutations) — the schema itself is
# never dumped into the report. (2) Open redirect:
# redirect-shaped parameters found on the homepage's
# own links are re-requested with the value replaced
# by a marker URL on example.com, following NOTHING —
# only the Location header is judged. (3) Credentialed
# CORS deepening: beyond the /headers card's simple
# GET reflection, the gated flow also probes the
# first API endpoint the API map found and sends an
# OPTIONS preflight; 🔴 only when an arbitrary origin
# is reflected together with Allow-Credentials: true
# (headers only — no cookie is ever sent or read).
# CACHE POISONING IS DELIBERATELY NOT IMPLEMENTED:
# the only conclusive detection writes an
# attacker-chosen marker response into a shared
# cache and proves it by having a second, clean
# request served that response — i.e. the check
# itself would store content that third parties may
# then receive. Reflection-only variants prove
# nothing (a reflected header is not a poisoned
# cache). A detection that must harm to prove itself
# is not a measurement; documented drop, per the
# group's honesty doctrine.

_GRAPHQL_INTROSPECTION = {
    "query": "query HarisIntrospection { __schema { "
             "queryType { name } mutationType { name } "
             "types { name } } }"}
_REDIRECT_PARAMS = {
    "url", "next", "redirect", "redirect_url",
    "redirect_uri", "return", "returnurl", "return_url",
    "target", "dest", "destination", "continue", "goto",
    "link", "u", "out", "to"}
_REDIRECT_MARKER = "https://example.com/haris-marker"
_TRIO_ORIGIN = "https://evil.haris-probe.example"
_TRIO_MAX_REDIRECT = 5


class _TrioNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers,
                         newurl):
        return None


def _trio_request(url, method="GET", data=None,
                  headers=None):
    """One bounded request that NEVER follows redirects
    -> {status, headers (lower->[values]), body,
    final_url} or None on transport failure."""
    req = urllib.request.Request(url, data=data,
                                 method=method)
    req.add_header("User-Agent", _BROWSER_UA)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    opener = urllib.request.build_opener(_TrioNoRedirect)

    def read_out(resp):
        body = resp.read(262144)
        hdrs = {}
        for key, value in resp.headers.items():
            hdrs.setdefault(key.lower(), []).append(value)
        return {"status": resp.status, "headers": hdrs,
                "body": body, "final_url": resp.geturl()}

    try:
        with opener.open(req, timeout=12) as resp:
            return read_out(resp)
    except urllib.error.HTTPError as err:
        try:
            return read_out(err)
        except Exception:
            return None
    except Exception:
        return None


def _trio_graphql(base, api_paths, post):
    """Introspection probe -> {state: open/refused/
    absent, ...}. Counts only; schema never stored."""
    candidates = []
    for path in api_paths or []:
        if "graphql" in path and path not in candidates:
            candidates.append(path)
    if "/graphql" not in candidates:
        candidates.append("/graphql")
    answered = False
    for path in candidates[:2]:
        resp = post(base + path)
        if resp is None:
            continue
        if resp["status"] != 404:
            answered = True
        try:
            data = json.loads(resp["body"])
        except Exception:
            data = None
        schema = None
        if isinstance(data, dict):
            inner = data.get("data")
            if isinstance(inner, dict):
                schema = inner.get("__schema")
        if isinstance(schema, dict):
            types = schema.get("types") or []
            return {"state": "open", "path": path,
                    "types": len(types),
                    "query": bool(schema.get("queryType")),
                    "mutation": bool(
                        schema.get("mutationType"))}
    return {"state": "refused" if answered else "absent",
            "tried": candidates[:2]}


def _trio_redirect_candidates(home_url, links):
    """(param, url-with-marker) pairs from the
    homepage's own same-host links, <= the cap."""
    out = []
    home_host = urllib.parse.urlparse(home_url).netloc
    for link in links or []:
        absolute = urllib.parse.urljoin(home_url, link)
        parts = urllib.parse.urlparse(absolute)
        if parts.netloc != home_host or not parts.query:
            continue
        pairs = urllib.parse.parse_qsl(parts.query,
                                       keep_blank_values=True)
        for key, _value in pairs:
            if key.lower() not in _REDIRECT_PARAMS:
                continue
            new_pairs = [(k, _REDIRECT_MARKER if k == key
                          else v) for k, v in pairs]
            new_url = urllib.parse.urlunparse(parts._replace(
                query=urllib.parse.urlencode(new_pairs)))
            out.append((key, new_url))
            if len(out) >= _TRIO_MAX_REDIRECT:
                return out
    return out


def _trio_open_redirect(candidates, fetch):
    """Judge ONLY the Location header; never follow."""
    for param, url in candidates:
        resp = fetch(url)
        if not resp or resp["status"] not in (301, 302, 303,
                                              307, 308):
            continue
        location = (resp["headers"].get("location")
                    or [""])[0]
        if urllib.parse.urlparse(location).hostname == \
                "example.com":
            return {"param": param, "location": location}
    return None


def _trio_cors_verdict(resp):
    if not resp:
        return None
    acao = (resp["headers"].get(
        "access-control-allow-origin") or [""])[0].strip()
    acac = (resp["headers"].get(
        "access-control-allow-credentials")
        or [""])[0].strip().lower()
    if acao == _TRIO_ORIGIN and acac == "true":
        return "critical"
    if acao == _TRIO_ORIGIN:
        return "reflected"
    if acao == "*" and acac == "true":
        return "wildcard_credentials"
    return None


def _trio_cors(url, fetch, options):
    """GET-with-Origin + OPTIONS preflight on one URL
    -> worst verdict found (or None)."""
    verdicts = []
    got = fetch(url, headers={"Origin": _TRIO_ORIGIN})
    verdicts.append(_trio_cors_verdict(got))
    pre = options(url, headers={
        "Origin": _TRIO_ORIGIN,
        "Access-Control-Request-Method": "GET"})
    verdicts.append(_trio_cors_verdict(pre))
    for worst in ("critical", "reflected",
                  "wildcard_credentials"):
        if worst in verdicts:
            return worst
    return None


def gated_trio_collect(host, request=None, page_fetch=None):
    """The gated trio against one approved target ->
    {graphql, redirect, redirect_checked, cors:
    [{where, verdict}], home_ok}. All transports
    injectable; failures land as honest states, never
    exceptions."""
    request = request or _trio_request
    page_fetch = page_fetch or _secrets_fetch

    def get(url, headers=None):
        return request(url, headers=headers)

    def post(url):
        return request(
            url, method="POST",
            data=json.dumps(
                _GRAPHQL_INTROSPECTION).encode(),
            headers={"Content-Type": "application/json"})

    def options(url, headers=None):
        return request(url, method="OPTIONS",
                       headers=headers)

    base = None
    home = None
    for scheme in ("https", "http"):
        candidate = f"{scheme}://{host}"
        home = get(candidate + "/")
        if home is not None:
            base = candidate
            break
    if base is None:
        return {"ok": False, "host": host}
    # API map for a discovered graphql path / API
    # endpoint (existing v12.29 collect, page fetches
    # only — it never requests the endpoints itself).
    api_paths = []
    try:
        api = apimap_collect(host, fetch=page_fetch)
        if api.get("ok"):
            api_paths = [item["path"]
                         for item in api["endpoints"]]
    except Exception:
        api_paths = []
    graphql = _trio_graphql(base, api_paths, post)
    # redirect candidates from the homepage's links
    candidates = []
    try:
        page = page_fetch(base + "/")
        body = page.get("body") or ""
        if isinstance(body, bytes):
            body = body.decode("utf-8", "replace")
        _forms, links = _csrf_parse_page(body)
        candidates = _trio_redirect_candidates(
            page.get("final_url") or (base + "/"), links)
    except Exception:
        candidates = []
    redirect = _trio_open_redirect(candidates, get)
    # credentialed CORS: homepage + first API endpoint
    cors_targets = [("الصفحة الرئيسية", base + "/")]
    if api_paths:
        cors_targets.append(
            ("نقطة API من الخريطة", base + api_paths[0]))
    cors = []
    for where, url in cors_targets:
        verdict = _trio_cors(url, get, options)
        if verdict:
            cors.append({"where": where, "verdict": verdict,
                         "url": url})
    return {"ok": True, "host": host, "base": base,
            "graphql": graphql, "redirect": redirect,
            "redirect_checked": len(candidates),
            "cors": cors}


def format_gated_trio_section(trio):
    """The trio's report section (gated outputs only).
    Empty string when there is nothing to render."""
    if not trio:
        return ""
    lines = ["\n🎯 ثلاثي البوابة — فحوص نشطة داخل "
             "التقييم المعتمد فقط (ليست أزراراً عامة):"]
    if not trio.get("ok"):
        lines.append("  تعذّر تنفيذ الثلاثي على هذا "
                     "الهدف (المضيف لم يُجب).")
        return "\n".join(lines)
    gql = trio["graphql"]
    if gql["state"] == "open":
        lines.append(
            f"  🟠 GraphQL: الاستبطان مفتوح عند "
            f"{gql['path']} — المخطط الكامل متاح لأي "
            f"زائر ({gql['types']} نوعاً"
            + ("، استعلامات" if gql["query"] else "")
            + (" وطفرات" if gql["mutation"] else "")
            + "). أغلق introspection في الإنتاج أو "
              "قيّده بالمصادقة.")
    elif gql["state"] == "refused":
        lines.append("  ✅ GraphQL: النقطة موجودة لكن "
                     "الاستبطان مرفوض/مقيد.")
    else:
        lines.append("  ✅ GraphQL: لا نقطة GraphQL "
                     "مجيبة على المسارات المفحوصة.")
    redir = trio["redirect"]
    if redir:
        lines.append(
            f"  🟠 إعادة توجيه مفتوحة محتملة: المعامل "
            f"«{redir['param']}» يوجّه إلى نطاق خارجي "
            f"({redir['location']}) — حُكم على ترويسة "
            "Location فقط ولم تُتبَع الإعادة.")
    else:
        lines.append(
            f"  ✅ إعادة التوجيه: لا توجيه خارجي في "
            f"{trio['redirect_checked']} معاملاً "
            "مشبوه الشكل فُحص من روابط الصفحة.")
    if trio["cors"]:
        for item in trio["cors"]:
            if item["verdict"] == "critical":
                lines.append(
                    f"  🔴 CORS باعتماد: {item['where']} "
                    "تعكس أي Origin مع "
                    "Access-Control-Allow-Credentials: "
                    "true — مواقع خبيثة تستطيع قراءة "
                    "ردود مصادق عليها باسم الزائر.")
            elif item["verdict"] == "reflected":
                lines.append(
                    f"  🟡 CORS: {item['where']} تعكس أي "
                    "Origin (بلا اعتماد) — راجع قائمة "
                    "الأصول المسموحة.")
            else:
                lines.append(
                    f"  🟡 CORS: {item['where']} تجمع "
                    "‎*‎ مع Allow-Credentials — "
                    "المتصفحات ترفض التركيبة، لكنها "
                    "إعداد يستحق التصحيح.")
    else:
        lines.append("  ✅ CORS العميق: لا انعكاس أصل "
                     "باعتماد في الأسطح المفحوصة "
                     "(رئيسية + أول نقطة API + "
                     "preflight).")
    lines.append("  ملاحظة: تسميم الكاش ليس ضمن "
                 "الثلاثي بقرار موثّق — إثباته "
                 "الحاسم يقتضي تخزين محتوى مختار في "
                 "كاش مشترك قد يصل لغيرك، فلا يُنفَّذ.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.38
# Ghost certificates (bot v12.38): an issuer census over
# the domain's crt.sh certificate-transparency entries,
# plus a ghost layer. The census answers «who issued
# certificates for this domain, how many, when, covering
# which names» — all public CT data. The ghost layer
# then measures, for every certificated name (<=25
# checked), whether the name still resolves TODAY
# (A/AAAA/CNAME via DNS-over-HTTPS): a name that was
# certificated once and resolves nowhere now is a
# «ghost name» — it is listed with the issuer and
# not-before date of its latest certificate (its birth
# certificate, literally). The dangerous combination —
# a certificate STILL WITHIN VALIDITY for a dead name —
# is flagged distinctly: the name is unclaimed in DNS
# while a valid certificate for it exists. A DNS lookup
# failure is «تعذّر التحقق», never a death verdict.
# Census-and-compare over public records only: no
# server is contacted, no name is claimed or touched.

_GHOSTCERTS_MAX_CHECKED = 25
_GHOSTCERTS_MAX_ISSUERS_SHOWN = 10


def _cert_day(value):
    """crt.sh timestamp ('2023-05-01T00:00:00') -> date,
    or None when unparseable (an unparseable date is
    never guessed)."""
    if not value:
        return None
    try:
        return datetime.date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def ghostcerts_census(entries):
    """(census, coverage) from raw crt.sh entries.
    census: [{issuer, count, earliest, latest, names}]
    sorted by count desc then issuer. coverage:
    {name: {issuer, not_before, not_after, live,
    live_until}} — the name's LATEST certificate by
    not_before supplies issuer/dates; live is True when
    ANY covering certificate is within its validity
    window today, and live_until is the latest expiry
    among the live ones. Pure function, no network."""
    issuers = {}
    coverage = {}
    for entry in entries or []:
        issuer = (str(entry.get("issuer_name") or "")
                  .strip() or "جهة إصدار غير مذكورة")
        nb = _cert_day(entry.get("not_before"))
        na = _cert_day(entry.get("not_after"))
        slot = issuers.setdefault(
            issuer, {"issuer": issuer, "count": 0,
                     "earliest": None, "latest": None,
                     "names": set()})
        slot["count"] += 1
        if nb is not None:
            if slot["earliest"] is None or \
                    nb < slot["earliest"]:
                slot["earliest"] = nb
            if slot["latest"] is None or nb > slot["latest"]:
                slot["latest"] = nb
        raw_names = []
        name_value = entry.get("name_value") or ""
        raw_names.extend(str(name_value).splitlines())
        if entry.get("common_name"):
            raw_names.append(str(entry["common_name"]))
        for name in raw_names:
            name = name.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if not name:
                continue
            slot["names"].add(name)
            cov = coverage.setdefault(
                name, {"issuer": None, "not_before": None,
                       "not_after": None, "live": False,
                       "live_until": None})
            if nb is not None and (cov["not_before"] is None
                                   or nb >= cov["not_before"]):
                cov["issuer"] = issuer
                cov["not_before"] = nb
                cov["not_after"] = na
            cov["_certs"] = cov.get("_certs", [])
            cov["_certs"].append((nb, na))
    census = sorted(
        issuers.values(),
        key=lambda s: (-s["count"], s["issuer"]))
    return census, coverage


def _ghostcerts_live(coverage, today):
    """Fill live/live_until on every coverage record
    against `today` (a date). A certificate counts as
    live when both dates parse and today is inside
    [not_before, not_after]."""
    for cov in coverage.values():
        live_until = None
        for nb, na in cov.pop("_certs", []):
            if nb is not None and na is not None \
                    and nb <= today <= na:
                if live_until is None or na > live_until:
                    live_until = na
        cov["live"] = live_until is not None
        cov["live_until"] = live_until


def ghostcerts_resolve(name, doh):
    """One certificated name's DNS state today ->
    'alive' | 'dead' | 'unknown'. Dead requires real
    evidence: A, AAAA and CNAME all answered (status
    NOERROR or NXDOMAIN) with no address/target
    anywhere. Any failed lookup or any unexpected
    status (SERVFAIL…) is 'unknown' — never judged."""
    answered = True
    for rtype in ("A", "AAAA", "CNAME"):
        res = doh(name, rtype)
        if res is None:
            return "unknown"
        if res.get("answers"):
            return "alive"
        if res.get("status") not in (0, 3, None):
            answered = False
    return "dead" if answered else "unknown"


def ghostcerts_collect(text, crtsh_entries=None, doh=None,
                       now=None):
    """Structured ghost-certificates scan — the data
    behind ghostcerts_card_lookup: {ok, domain, census,
    total_certs, names_total, checked, unchecked,
    ghosts, unknown, alive} on success; {ok: False,
    text} otherwise. crt.sh failure is named, never
    dressed as 'no certificates'."""
    if crtsh_entries is None:
        crtsh_entries = _crtsh_entries
    if doh is None:
        doh = _doh_raw
    if now is None:
        now = datetime.datetime.now(
            datetime.timezone.utc).date()
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or ""
    try:
        domain = validate_host(raw)
    except ValueError as exc:
        return {"ok": False, "text": f"❌ {exc}"}
    entries = crtsh_entries(domain)
    if entries is None:
        return {"ok": False,
                "text": "❌ تعذّر الاستعلام من crt.sh الآن "
                        "— لا حكم على الشهادات؛ غياب الردّ "
                        "ليس غياب شهادات. أعد المحاولة "
                        "لاحقاً."}
    census, coverage = ghostcerts_census(entries)
    names = set()
    for name in coverage:
        if name != domain and \
                not name.endswith("." + domain):
            continue
        try:
            validate_host(name)
        except ValueError:
            continue
        names.add(name)
    if domain in coverage:
        names.add(domain)
    _ghostcerts_live(coverage, now)
    names = sorted(names)
    checked = names[:_GHOSTCERTS_MAX_CHECKED]
    ghosts, unknown = [], []
    alive = 0
    for name in checked:
        state = ghostcerts_resolve(name, doh)
        if state == "alive":
            alive += 1
        elif state == "dead":
            cov = coverage[name]
            ghosts.append({
                "name": name, "issuer": cov["issuer"],
                "not_before": cov["not_before"],
                "not_after": cov["not_after"],
                "live": cov["live"],
                "live_until": cov["live_until"]})
        else:
            unknown.append(name)
    ghosts.sort(key=lambda g: (not g["live"], g["name"]))
    return {"ok": True, "domain": domain, "census": census,
            "total_certs": len(entries),
            "names_total": len(names), "checked": checked,
            "unchecked": len(names) - len(checked),
            "ghosts": ghosts, "unknown": unknown,
            "alive": alive}


def ghostcerts_card_lookup(text, crtsh_entries=None,
                           doh=None, now=None):
    """Ghost certificates card: issuer census from
    public CT logs + the names those certificates cover
    that no longer resolve — with live certificates for
    dead names flagged as the real risk."""
    res = ghostcerts_collect(text, crtsh_entries=crtsh_entries,
                             doh=doh, now=now)
    if not res["ok"]:
        return res["text"]
    domain = res["domain"]
    lines = [f"🪦 شهادات الشبح — {domain}"]
    if not res["census"]:
        lines.append("\n✅ لا شهادات منشورة لهذا النطاق في "
                     "سجلّات الشفافية العامة (crt.sh) — "
                     "لا إحصاء ولا أشباح بلا شهادات.")
        return "\n".join(lines)
    lines.append(f"  الشهادات المنشورة في سجلّات الشفافية: "
                 f"{res['total_certs']} شهادة تغطي "
                 f"{res['names_total']} اسماً")
    lines.append("\n📜 إحصاء جهات الإصدار:")
    for slot in res["census"][:_GHOSTCERTS_MAX_ISSUERS_SHOWN]:
        span = ""
        if slot["earliest"] and slot["latest"]:
            span = (f" — إصدارات من {slot['earliest']} "
                    f"إلى {slot['latest']}")
        elif slot["latest"]:
            span = f" — آخر إصدار {slot['latest']}"
        lines.append(f"  • {slot['issuer']}: "
                     f"{slot['count']} شهادة{span} — "
                     f"تغطي {len(slot['names'])} اسماً")
    extra = len(res["census"]) - _GHOSTCERTS_MAX_ISSUERS_SHOWN
    if extra > 0:
        lines.append(f"  …و{extra} جهة إصدار أخرى لم تُعرض.")
    lines.append(f"\n  فُحص حلّ {len(res['checked'])} اسماً "
                 f"في DNS اليوم: {res['alive']} حيّ، "
                 f"{len(res['ghosts'])} شبح، "
                 f"{len(res['unknown'])} تعذّر التحقق منه")
    if res["unchecked"]:
        lines.append(f"  …و{res['unchecked']} اسماً فوق حدّ "
                     f"الفحص ({_GHOSTCERTS_MAX_CHECKED}) — "
                     "لم يُفحص حلّها.")
    if res["unknown"]:
        lines.append("  أسماء تعذّر التحقق منها (فشلت "
                     "استعلامات DNS — لم يُحكم عليها): "
                     + "، ".join(res["unknown"][:10]))
    if not res["ghosts"]:
        lines.append("\n✅ لا أسماء شبح بين الأسماء "
                     "المفحوصة — كل اسم غطّته شهادة ما زال "
                     "يحلّ في DNS اليوم.")
    else:
        lines.append("\n🪦 الأسماء الشبح (صدرت لها شهادات "
                     "ولا تحلّ في DNS اليوم):")
        for g in res["ghosts"]:
            lines.append("")
            lines.append(f"🪦 {g['name']}")
            nb = g["not_before"] or "تاريخ غير مقروء"
            lines.append(f"  آخر شهادة: {g['issuer']} — "
                         f"صدرت {nb}")
            if g["live"]:
                lines.append(
                    "  🔴 شهادة حيّة لاسم ميت: ما زالت "
                    f"صالحة حتى {g['live_until']} بينما "
                    "الاسم لا يوجّه إلى أي خادم — هذا هو "
                    "الخطر الحقيقي: الاسم غير مُدّعى في "
                    "DNS وشهادته سارية.")
            else:
                na = g["not_after"] or "تاريخ غير مقروء"
                lines.append(f"  شهادتها منتهية منذ {na} — "
                             "أثر تاريخي فقط.")
    lines.append(
        "\nملاحظة: الإحصاء من سجلّات شفافية الشهادات "
        "العامة (crt.sh)، والحلّ قيس الآن عبر "
        "DNS-over-HTTPS (A/AAAA/CNAME). الاسم الشبح قد "
        "يكون اسماً أُلغي عمداً وانتهى أمره — لكن الشهادة "
        "الحيّة لاسم ميت تستحق الإلغاء من جهة الإصدار أو "
        "إعادة الاسم إلى سيطرتك، فقد يُعاد إنشاء الاسم "
        "عند مزوّد آخر بينما الشهادة ما زالت صالحة. لا "
        "اتصال بأي خادم في هذا الفحص ولا مطالبة بأي اسم.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.39
# Zombie APIs (bot v12.39): old API versions that are
# still alive. Built on the v12.29 API map: endpoints
# are grouped by FAMILY (the path prefix before the
# version segment) and VERSION (the v<n> segment).
# When one family ships >=2 versions in the site's own
# published code, the bot probes ONLY the version
# ROOTS of the older versions (one benign GET each,
# <=4 probes): a root answering anything but 404/410
# (200/301/401/403 all mean a live surface answers
# there) is a «zombie» — the old generation still
# serves while a newer one exists. 404/410 = «ميتة
# فعلاً», a clean line; a transport failure is
# «تعذّر القياس», never a verdict. The card and the
# /exposure section state plainly: an old version
# still alive is a maintenance fact to review (old
# generations miss newer fixes and stay forgotten in
# attack-surface inventories) — not a vulnerability
# claim. A single-version map is an honest
# «لا أجيال متعددة مكتشفة».

_ZOMBIE_MAX_PROBES = 4
_ZOMBIE_FIX = ("قرّر لكل إصدار قديم حيّ: إمّا إيقافه "
               "نهائياً إن لم يعد له مستهلكون، أو إبقاؤه "
               "على نفس مستوى إصلاحات الأمان كالأحدث — "
               "الإصدارات القديمة المنسيّة سطح هجوم "
               "كلاسيكي لأنها تفوتها الإصلاحات وتغيب عن "
               "جرد الأصول.")


def zombie_versions(endpoints):
    """API families with their versions, from apimap
    endpoints -> [{prefix, versions: {n: {root,
    count}}, newest}] sorted by prefix. Only endpoints
    carrying a v<n> segment count; the family is the
    path prefix BEFORE the version segment and the
    root is prefix + /v<n>/."""
    families = {}
    for entry in endpoints or []:
        path = entry.get("path") or ""
        segs = [s for s in path.split("/") if s]
        for idx, seg in enumerate(segs):
            match = re.fullmatch(r"v(\d+)", seg.lower())
            if not match:
                continue
            version = int(match.group(1))
            prefix = "/" + "/".join(segs[:idx]) \
                if idx else ""
            root = (prefix + f"/v{version}/") or "/"
            fam = families.setdefault(
                prefix, {"prefix": prefix, "versions": {}})
            slot = fam["versions"].setdefault(
                version, {"root": root, "count": 0})
            slot["count"] += 1
            break
    out = []
    for prefix in sorted(families):
        fam = families[prefix]
        fam["newest"] = max(fam["versions"])
        out.append(fam)
    return out


def zombie_collect(text, fetch=None):
    """Structured zombie scan — the data behind
    zombie_card_lookup and the /exposure section:
    {ok, host, families, multi, probes, zombies} on
    success; {ok: False, text} when the API map
    itself failed (its message, unchanged). Probes
    ride the secrets fetcher: HTTP errors come back
    as statuses, transport failures raise."""
    fetch = fetch or _secrets_fetch
    amap = apimap_collect(text, fetch=fetch)
    if not amap["ok"]:
        return {"ok": False, "text": amap["text"]}
    families = zombie_versions(amap["endpoints"])
    multi = [f for f in families
             if len(f["versions"]) >= 2]
    origin = urllib.parse.urlparse(amap["final_url"])
    base = f"{origin.scheme}://{origin.netloc}"
    probes = []
    for fam in multi:
        older = sorted(v for v in fam["versions"]
                       if v < fam["newest"])
        for version in older:
            if len(probes) >= _ZOMBIE_MAX_PROBES:
                break
            root = fam["versions"][version]["root"]
            item = {"prefix": fam["prefix"],
                    "version": version,
                    "newest": fam["newest"], "root": root,
                    "state": "unknown", "status": None}
            try:
                got = fetch(base + root)
                item["status"] = got.get("status")
                if item["status"] in (404, 410):
                    item["state"] = "dead"
                elif item["status"] is not None:
                    item["state"] = "alive"
            except Exception:
                pass
            probes.append(item)
        if len(probes) >= _ZOMBIE_MAX_PROBES:
            break
    zombies = [p for p in probes if p["state"] == "alive"]
    return {"ok": True, "host": amap["host"],
            "families": families, "multi": bool(multi),
            "probes": probes, "zombies": zombies,
            "endpoints": len(amap["endpoints"])}


def zombie_card_lookup(text, fetch=None):
    """Zombie APIs card: API generations discovered in
    the site's own code, with the older generations'
    roots probed for liveness — a maintenance fact to
    review, never a vulnerability claim."""
    res = zombie_collect(text, fetch=fetch)
    if not res["ok"]:
        return res["text"]
    lines = [f"🧟 واجهات الزومبي — {res['host']}"]
    if not res["families"]:
        lines.append("\n✅ لا واجهات بإصدارات مرقّمة "
                     "(v1/v2/…) في الكود المنشور المفحوص "
                     "— لا أجيال أصلاً فلا زومبي.")
        return "\n".join(lines)
    lines.append("  أجيال الواجهات في الكود المنشور:")
    for fam in res["families"]:
        label = fam["prefix"] or "(الجذر)"
        vers = "، ".join(
            f"v{v} ({fam['versions'][v]['count']} نقطة)"
            for v in sorted(fam["versions"]))
        lines.append(f"  • {label}: {vers}")
    if not res["multi"]:
        lines.append("\n✅ لا أجيال متعددة مكتشفة — كل "
                     "عائلة واجهات بإصدار واحد في الكود "
                     "المنشور، فلا إصدارات قديمة تُجسّ.")
    else:
        lines.append("\nمجسّات جذور الإصدارات الأقدم "
                     "(GET واحد لكل جذر):")
        for p in res["probes"]:
            if p["state"] == "alive":
                lines.append(
                    f"  🧟 {p['root']} — حيّ (HTTP "
                    f"{p['status']}) بينما الأحدث "
                    f"v{p['newest']} موجود في الكود")
            elif p["state"] == "dead":
                lines.append(
                    f"  ✅ {p['root']} — ميت فعلاً (HTTP "
                    f"{p['status']})")
            else:
                lines.append(
                    f"  ❔ {p['root']} — تعذّر قياسه "
                    "(فشل الاتصال)؛ لم يُحكم عليه")
        if not res["zombies"]:
            lines.append("\n✅ لا زومبي: كل إصدار قديم "
                         "مكتشف ميت فعلاً أو تعذّر قياسه "
                         "كما هو مذكور.")
    lines.append(
        "\nملاحظة: بقاء إصدار قديم حيّاً حقيقة صيانة "
        "تستحق مراجعة المالك — الإصدارات القديمة تفوتها "
        "إصلاحات الأحدث وتغيب عن جرد سطح الهجوم — وليس "
        "حكم ثغرة: لم يُطلب أي مسار داخل الإصدارات إلا "
        "جذورها، ولم يُختبَر سلوك أي نقطة نهاية.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.40
# DNS shadows (bot v12.40): three census-and-compare
# checks over the domain's certificated names and
# public DNS answers. (1) GHOST HOSTS: names in the
# domain's certificates (<=25 checked — beyond the
# exposure report's <=9 probed hosts) that resolve
# nowhere today. (2) DANGLING RECORDS: names whose
# CNAME target does not exist at all (NXDOMAIN) or
# resolves to nothing — the complement of the v12.15
# takeover check: takeover asks «is the target an
# unclaimed provider service?», this asks «does the
# target exist at all?». (3) PRIVATE ANSWERS: public
# DNS answering A/AAAA with internal addresses —
# RFC1918, loopback, link-local, CGNAT shared
# space, IPv6 ULA, unspecified — internal
# addressing published to the world. The set is an
# explicit network list: documentation ranges
# (TEST-NET-1/2/3, 2001:db8::) are deliberately NOT
# in it — a name pointing at one is broken, but it
# leaks no internal structure, and the codebase's
# fixtures use TEST-NET as the public stand-in. One resolution
# pass per name feeds all three checks; any lookup
# failure makes that name «تعذّر التحقق» for the
# affected check — never judged. A death verdict
# additionally needs DNS STATUS evidence (NXDOMAIN
# or NOERROR): a status-less adapter (the report's
# plain doh_query path) degrades names to
# unverifiable instead of dead — answers alone still
# prove «alive». MX dead hosts are v12.35's and are
# NOT duplicated here.

_SHADOWS_MAX_CHECKED = 25
_SHADOWS_MAX_SHOWN = 15


def _shadows_names(domain, entries):
    """In-domain certificated names, sorted — the
    shadow check's working set (before the cap)."""
    _census, coverage = ghostcerts_census(entries)
    names = set()
    for name in coverage:
        if name != domain and \
                not name.endswith("." + domain):
            continue
        try:
            validate_host(name)
        except ValueError:
            continue
        names.add(name)
    return sorted(names)


def _shadows_state(a, aaaa, cname):
    """Ghost state from three already-fetched raw DoH
    answers — the ghostcerts_resolve semantics: alive
    on any answer; dead only when all three answered
    (NOERROR/NXDOMAIN) empty; anything else unknown."""
    answered = True
    for res in (a, aaaa, cname):
        if res is None:
            return "unknown"
        if res.get("answers"):
            return "alive"
        if res.get("status") not in (0, 3):
            answered = False
    return "dead" if answered else "unknown"


_SHADOWS_PRIVATE_NETS = tuple(
    ipaddress.ip_network(n) for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
        "0.0.0.0/8", "::1/128", "fe80::/10",
        "fc00::/7", "::/128"))


def _shadows_private_ips(*answer_lists):
    """Internal-address IP literals among A/AAAA
    answer data strings (CNAME hops inside an answer
    are hostnames, not IPs — skipped by the parser).
    Membership in the documented internal network
    list decides — documentation ranges are not in
    it, by the decision in this section's header."""
    out = []
    for answers in answer_lists:
        for data in answers or []:
            try:
                ip = ipaddress.ip_address(
                    str(data).strip())
            except ValueError:
                continue
            if any(ip in net
                   for net in _SHADOWS_PRIVATE_NETS) \
                    and str(ip) not in out:
                out.append(str(ip))
    return out


def _shadows_target_state(target, doh):
    """A CNAME target's existence -> 'ok' | 'dangling'
    | 'unknown', with the dangling reason. Dangling
    requires answered evidence: A and AAAA both
    answered, no address and no further CNAME
    anywhere — NXDOMAIN on both is 'nxdomain',
    answered-but-empty is 'no-address'."""
    a = doh(target, "A")
    aaaa = doh(target, "AAAA")
    cname = doh(target, "CNAME")
    if a is None or aaaa is None or cname is None:
        return "unknown", None
    if a.get("answers") or aaaa.get("answers") \
            or cname.get("answers"):
        return "ok", None
    statuses = (a.get("status"), aaaa.get("status"))
    if all(s in (0, 3) for s in statuses):
        if statuses == (3, 3):
            return "dangling", "nxdomain"
        return "dangling", "no-address"
    return "unknown", None


def shadows_collect(text, crtsh_entries=None, doh=None,
                    entries=None):
    """Structured DNS-shadows scan — the data behind
    shadows_card_lookup and the /exposure sections:
    {ok, domain, names_total, checked, unchecked,
    ghosts, dangling, private, unknown} on success;
    {ok: False, text} when crt.sh failed (entries not
    supplied). One A/AAAA/CNAME pass per checked name
    feeds all three checks."""
    if doh is None:
        doh = _doh_raw
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or ""
    try:
        domain = validate_host(raw)
    except ValueError as exc:
        return {"ok": False, "text": f"❌ {exc}"}
    if entries is None:
        if crtsh_entries is None:
            crtsh_entries = _crtsh_entries
        entries = crtsh_entries(domain)
        if entries is None:
            return {"ok": False,
                    "text": "❌ تعذّر الاستعلام من crt.sh "
                            "الآن — لا حكم على الظلال؛ "
                            "غياب الردّ ليس غياب أسماء. "
                            "أعد المحاولة لاحقاً."}
    names = _shadows_names(domain, entries)
    checked = names[:_SHADOWS_MAX_CHECKED]
    ghosts, dangling, private = [], [], []
    unknown = 0
    for name in checked:
        a = doh(name, "A")
        aaaa = doh(name, "AAAA")
        cname = doh(name, "CNAME")
        state = _shadows_state(a, aaaa, cname)
        if state == "dead":
            ghosts.append(name)
        elif state == "unknown":
            unknown += 1
        ips = _shadows_private_ips(
            (a or {}).get("answers"),
            (aaaa or {}).get("answers"))
        if ips:
            private.append({"name": name, "ips": ips})
        for target_raw in (cname or {}).get("answers") or []:
            target = str(target_raw).strip() \
                .rstrip(".").lower()
            if not target or target == name:
                continue
            tstate, reason = _shadows_target_state(
                target, doh)
            if tstate == "dangling":
                dangling.append({"name": name,
                                 "target": target,
                                 "reason": reason})
            elif tstate == "unknown" and state != "unknown":
                unknown += 1
            break
    return {"ok": True, "domain": domain,
            "names_total": len(names), "checked": checked,
            "unchecked": len(names) - len(checked),
            "ghosts": ghosts, "dangling": dangling,
            "private": private, "unknown": unknown}


def shadows_card_lookup(text, crtsh_entries=None,
                        doh=None):
    """DNS shadows card: ghost hosts, dangling CNAME
    records and private addresses in public DNS — three
    measured checks over the domain's certificated
    names, each with its own honest zero."""
    res = shadows_collect(text, crtsh_entries=crtsh_entries,
                          doh=doh)
    if not res["ok"]:
        return res["text"]
    lines = [f"🌑 ظلال DNS — {res['domain']}"]
    lines.append(f"  الأسماء في الشهادات: "
                 f"{res['names_total']} — فُحص "
                 f"{len(res['checked'])}")
    if res["unchecked"]:
        lines.append(f"  …و{res['unchecked']} اسماً فوق "
                     f"حدّ الفحص ({_SHADOWS_MAX_CHECKED}) "
                     "— لم يُفحص.")
    if res["unknown"]:
        lines.append(f"  تعذّر التحقق من "
                     f"{res['unknown']} قياساً (فشلت "
                     "استعلامات DNS) — لم يُحكم به.")
    lines.append("\n👻 مضيفات شبح (في الشهادات، لا تحلّ "
                 "في DNS اليوم):")
    if not res["ghosts"]:
        lines.append("  ✅ لا مضيفات شبح بين الأسماء "
                     "المفحوصة.")
    for name in res["ghosts"][:_SHADOWS_MAX_SHOWN]:
        lines.append(f"  👻 {name}")
    if len(res["ghosts"]) > _SHADOWS_MAX_SHOWN:
        lines.append(f"  …و{len(res['ghosts']) - _SHADOWS_MAX_SHOWN} "
                     "أخرى لم تُعرض.")
    lines.append("\n🔗 سجلات معلّقة (CNAME إلى هدف غير "
                 "موجود أصلاً):")
    if not res["dangling"]:
        lines.append("  ✅ لا سجلات معلّقة بين الأسماء "
                     "المفحوصة.")
    for item in res["dangling"][:_SHADOWS_MAX_SHOWN]:
        reason = ("NXDOMAIN — الاسم غير موجود"
                  if item["reason"] == "nxdomain"
                  else "الهدف لا يحلّ إلى أي عنوان")
        lines.append(f"  🔗 {item['name']} ← "
                     f"{item['target']} ({reason})")
    lines.append("\n🏠 عناوين خاصة في DNS عام (تسريب "
                 "بنية داخلية):")
    if not res["private"]:
        lines.append("  ✅ لا أسماء تحلّ إلى عناوين "
                     "خاصة/داخلية.")
    for item in res["private"][:_SHADOWS_MAX_SHOWN]:
        lines.append(f"  🏠 {item['name']} ← "
                     + "، ".join(item["ips"]))
    lines.append(
        "\nملاحظة: فرق مقصود عن فحص الاستيلاء (v12.15): "
        "الاستيلاء يسأل إن كان هدف السجلّ خدمة مزوّد لم "
        "تُدّعَ بعد؛ الظلال تسأل إن كان الهدف موجوداً "
        "أصلاً. والسجلّ المعلّق خطر مزدوج: الاسم يخدم "
        "لا شيء اليوم، وقد يحجز غيرك هدفه غداً فيرث "
        "الثقة بالاسم. العنوان الخاص في DNS عام يرسم "
        "لأي قارئ خريطة شبكتك الداخلية. القياس من "
        "سجلّات الشهادات العامة واستعلامات DNS فقط.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.41
# The archive that didn't die (bot v12.41): pages the
# site removed — but the Wayback Machine kept. From
# the same CDX enumeration the archive scan uses,
# take archived URLs of SENSITIVE types (the set is
# documented below: environment/config files,
# backups and dumps, documents and spreadsheets,
# key material, login/admin pages) and check each
# against the LIVE site with one benign GET (<=15
# checks): archived copy exists AND the live URL now
# answers 404/410 = «مات حيّاً وبقي مؤرشفاً» —
# listed with its archive date. A live 200 means it
# never died (not listed); an unreachable live check
# is «تعذّر التحقق», counted, never a finding. The
# CONTENT of archived copies is /archive's job
# (v12.13); when the shared archive collect already
# scanned a copy and hit a secret family, this card
# cross-references it («سبق رصد سرّ في نسختها
# المؤرشفة — راجع /archive») without re-printing
# any value. The fix line is honest: deleting from
# the live site does not erase the archive, and
# robots.txt does not retroactively unpublish —
# removal is requested from archive.org itself.

_UNDEAD_MAX_CHECKS = 15
_UNDEAD_BACKUP_EXTS = (".zip", ".tar", ".tgz", ".gz",
                       ".bak", ".old", ".backup",
                       ".sql", ".dump")
_UNDEAD_DOC_EXTS = (".pdf", ".doc", ".docx", ".xls",
                    ".xlsx", ".csv")
_UNDEAD_CONFIG_EXTS = (".config", ".conf", ".ini",
                       ".properties", ".yml", ".yaml",
                       ".key", ".pem", ".p12", ".pfx")
_UNDEAD_LOGIN_SEGS = {"login", "signin", "sign-in",
                      "admin", "wp-login.php",
                      "wp-admin"}
_UNDEAD_FIX = ("المحتوى لم يمت بحذفه من الموقع: "
               "اطلب إزالة النسخ المؤرشفة من "
               "archive.org عبر قنواتهم الرسمية "
               "(طلبات إزالة المحتوى)، ودوّر أي "
               "اعتماد ظهر فيها — واعلم أن robots.txt "
               "يمنع الأرشفة مستقبلاً ولا يمحو ما "
               "أُرشف سلفاً فوراً.")


def _undead_classify(original):
    """Archived URL -> Arabic sensitivity label or
    None. The documented type set: env files (the
    archive classifier's env kind), backups/dumps,
    documents/spreadsheets, config/key material,
    login/admin pages."""
    try:
        path = urllib.parse.urlparse(
            original).path or ""
    except Exception:
        return None
    low = path.lower()
    if _archive_classify(original) == "env":
        return "ملف بيئة/إعدادات (.env)"
    if low.endswith(_UNDEAD_BACKUP_EXTS):
        return "نسخة احتياطية/تفريغ بيانات"
    if low.endswith(_UNDEAD_DOC_EXTS):
        return "مستند/جدول منشور"
    if low.endswith(_UNDEAD_CONFIG_EXTS):
        return "ملف إعدادات/مادة مفاتيح"
    segs = {s for s in low.split("/") if s}
    if segs & _UNDEAD_LOGIN_SEGS:
        return "صفحة دخول/إدارة"
    return None


def undead_candidates(rows):
    """Sensitive archived URLs from CDX rows ->
    [{original, ts (latest capture), kind}] ordered
    env first then most recent — the archive scan's
    ordering discipline."""
    by_url = {}
    for row in rows or []:
        if row.get("status") != "200":
            continue
        kind = _undead_classify(row.get("original") or "")
        if kind is None:
            continue
        cur = by_url.get(row["original"])
        if cur is None:
            by_url[row["original"]] = {
                "original": row["original"],
                "ts": row["ts"], "kind": kind}
        elif row["ts"] > cur["ts"]:
            cur["ts"] = row["ts"]
    items = sorted(
        by_url.values(),
        key=lambda it: (
            0 if it["kind"].startswith("ملف بيئة") else 1,
            -int(it["ts"]) if it["ts"].isdigit() else 0))
    return items


def undead_collect(text, cdx_fetch=None, live_fetch=None,
                   secret_originals=None):
    """Structured undead-archive scan — the data
    behind undead_card_lookup and the /exposure
    section: {ok, domain, candidates, checked,
    unchecked, undead, alive, unknown} on success;
    {ok: False, text} when the archive is
    unreachable. secret_originals (URLs the shared
    archive collect already found secrets in) only
    cross-references — values are never re-read."""
    cdx_fetch = cdx_fetch or _archive_cdx_fetch
    live_fetch = live_fetch or _secrets_fetch
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or ""
    try:
        domain = validate_host(raw)
    except ValueError as exc:
        return {"ok": False, "text": f"❌ {exc}"}
    try:
        rows = cdx_fetch(domain)
    except Exception:
        return {"ok": False,
                "text": ("❌ تعذّر الوصول إلى الأرشيف "
                         "(web.archive.org) الآن — لا "
                         "فحص ولا تخمين؛ أعد المحاولة "
                         "لاحقاً.")}
    candidates = undead_candidates(rows)
    checked = candidates[:_UNDEAD_MAX_CHECKS]
    secret_originals = secret_originals or set()
    undead, alive, unknown = [], 0, 0
    for item in checked:
        try:
            got = live_fetch(item["original"])
            status = got.get("status")
        except Exception:
            status = None
        if status in (404, 410):
            undead.append({
                "original": item["original"],
                "ts": item["ts"], "kind": item["kind"],
                "secret_ref": item["original"]
                in secret_originals})
        elif status is None:
            unknown += 1
        else:
            alive += 1
    return {"ok": True, "domain": domain,
            "candidates": len(candidates),
            "checked": len(checked),
            "unchecked": len(candidates) - len(checked),
            "undead": undead, "alive": alive,
            "unknown": unknown}


def _undead_secret_originals(text, cdx_fetch=None,
                             avail_fetch=None,
                             cap_fetch=None):
    """Cross-reference source for the standalone
    card: the originals the shared archive collect
    found secrets in. Any failure -> empty set (the
    cross-reference is a bonus, never a blocker)."""
    try:
        res = archive_collect(
            text, cdx_fetch=cdx_fetch,
            avail_fetch=avail_fetch, cap_fetch=cap_fetch)
    except Exception:
        return set()
    if not res.get("ok"):
        return set()
    return {f["original"] for f in res["findings"]}


def undead_card_lookup(text, cdx_fetch=None,
                       live_fetch=None, avail_fetch=None,
                       cap_fetch=None):
    """Undead archive card: sensitive pages that died
    on the live site but live on in the Wayback
    Machine — existence only; content is /archive's
    job, cross-referenced when already scanned."""
    probe = undead_collect(text, cdx_fetch=cdx_fetch,
                           live_fetch=live_fetch)
    if not probe["ok"]:
        return probe["text"]
    if probe["undead"]:
        secret_originals = _undead_secret_originals(
            text, cdx_fetch=cdx_fetch,
            avail_fetch=avail_fetch, cap_fetch=cap_fetch)
        for item in probe["undead"]:
            item["secret_ref"] = \
                item["original"] in secret_originals
    domain = probe["domain"]
    lines = [f"🗑️ أرشيف لم يمت — {domain}"]
    lines.append(f"  روابط مؤرشفة حسّاسة النوع: "
                 f"{probe['candidates']} — فُحص حيّاً "
                 f"{probe['checked']} (حيّ اليوم: "
                 f"{probe['alive']}، تعذّر التحقق: "
                 f"{probe['unknown']})")
    if probe["unchecked"]:
        lines.append(f"  …و{probe['unchecked']} رابطاً "
                     f"فوق حدّ الفحص "
                     f"({_UNDEAD_MAX_CHECKS}) — لم يُفحص.")
    if not probe["candidates"]:
        lines.append("\n✅ لا روابط مؤرشفة من الأنواع "
                     "الحسّاسة الموثّقة (بيئة/إعدادات، "
                     "نسخ احتياطية، مستندات، مادة مفاتيح، "
                     "صفحات دخول) في فهرس الأرشيف ضمن "
                     "حدود البحث.")
    elif not probe["undead"]:
        lines.append("\n✅ لا أرشيف لم يمت: كل رابط "
                     "حسّاس مؤرشف ما زال حيّاً على "
                     "الموقع أو تعذّر التحقق منه كما هو "
                     "مذكور — لم يمت شيء وبقي مؤرشفاً.")
    else:
        lines.append("\n🗑️ ماتت حيّة وبقيت مؤرشفة:")
        for item in probe["undead"]:
            original = item["original"]
            if len(original) > 140:
                original = original[:137] + "…"
            lines.append("")
            lines.append(f"🗑️ {original}")
            lines.append(
                f"  النوع: {item['kind']} — آخر نسخة "
                f"مؤرشفة معروفة: "
                f"{_archive_fmt_date(item['ts'])} — "
                "الرابط الحيّ يجيب 404/410 اليوم")
            if item["secret_ref"]:
                lines.append(
                    "  🔴 سبق رصد سرّ في نسختها "
                    "المؤرشفة — راجع /archive للتفاصيل "
                    "المقنّعة ودوّر الاعتماد فوراً.")
            lines.append(f"  الإصلاح: {_UNDEAD_FIX}")
    lines.append(
        "\nملاحظة: الفحص يقيس الوجود فقط — محتوى "
        "النسخ المؤرشفة وأسرارها اختصاص بطاقة "
        "/archive. الأنواع الحسّاسة موثّقة في الشيفرة "
        "والقراءة: ملفات بيئة وإعدادات، نسخ احتياطية "
        "وتفريغات، مستندات وجداول، مادة مفاتيح، "
        "وصفحات دخول/إدارة. حذف الصفحة من موقعك لا "
        "يمحو أرشيفها.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.42
# The digital graveyard (bot v12.42): the Shadow
# Ghost family's unifier. ONE domain -> the four
# family collects (ghost certificates v12.38, zombie
# APIs v12.39, DNS shadows v12.40, undead archive
# v12.41) composed into a single report with a
# «shadow score» /100 whose rules are published in
# the code, the README and the report footer:
#   live-cert ghosts  -10 each, cap 40 (heaviest:
#     a valid certificate for an unclaimed name)
#   dangling records   -5 each, cap 20
#   zombie APIs        -5 each, cap 20
#   undead archive     -5 each (-10 when a secret
#     was already found in the copy), cap 20
#   plain ghosts       -2 each, cap 10
#   private DNS answers -2 each, cap 10
# Floor 0. Ghosts are counted ONCE across the two
# sources that see them (ghostcerts + shadows): the
# union of names, with live-cert status from the
# certificate census when it succeeded. A failed
# component is excluded from the score and NAMED —
# never zero-filled. Sections render each family's
# own evidence; the closing «أول ما يُدفن» list is
# rule-ordered from the findings (live certs ->
# dangling -> undead -> zombies -> ghosts ->
# private answers). Composition only: crt.sh is
# fetched once and one memoizing DoH wrapper feeds
# both DNS consumers.

_GRAVEYARD_DEDUCT = {
    "live_ghosts": (10, 40), "dangling": (5, 20),
    "zombies": (5, 20), "undead": (None, 20),
    "ghosts": (2, 10), "private": (2, 10)}
_GRAVEYARD_LABELS = {
    "ghostcerts": "شهادات الشبح",
    "zombies": "واجهات الزومبي",
    "shadows": "ظلال DNS",
    "undead": "أرشيف لم يمت"}


def graveyard_score(parts):
    """Published shadow-score rules -> (score,
    {category: deduction}). parts: {live_ghosts,
    dangling, zombies, undead (list of secret_ref
    bools), ghosts, private} counts from COMPLETED
    components only."""
    per = {}
    total = 0
    for key in ("live_ghosts", "dangling", "zombies",
                "ghosts", "private"):
        each, cap = _GRAVEYARD_DEDUCT[key]
        ded = min(each * parts.get(key, 0), cap)
        per[key] = ded
        total += ded
    undead_ded = sum(10 if ref else 5
                     for ref in parts.get("undead", []))
    per["undead"] = min(undead_ded,
                        _GRAVEYARD_DEDUCT["undead"][1])
    total += per["undead"]
    return max(0, 100 - total), per


def _graveyard_band(score):
    if score >= 90:
        return "ظلّ خفيف — بقايا قليلة"
    if score >= 70:
        return "ظلّ متوسط"
    if score >= 40:
        return "ظلّ ثقيل"
    return "مقبرة مفتوحة — بقايا كثيرة حيّة الخطر"


def _graveyard_doh_cache(doh):
    """Memoizing DoH wrapper: the ghost census and
    the shadows pass ask many of the same questions;
    one run of the graveyard asks each once."""
    cache = {}

    def wrapped(name, rtype):
        key = (name, rtype)
        if key not in cache:
            cache[key] = doh(name, rtype)
        return cache[key]
    return wrapped


def graveyard_collect(text, crtsh_entries=None,
                      doh=None, fetch=None,
                      cdx_fetch=None, live_fetch=None,
                      avail_fetch=None, cap_fetch=None,
                      now=None):
    """Compose the four Shadow Ghost collects for one
    domain -> {ok, domain, components, ghostcerts,
    zombie, shadows, undead, live_ghosts,
    ghost_names, score, per_category, partial}.
    {ok: False, text} only when the input itself is
    invalid — a failed COMPONENT never fails the
    graveyard; it is excluded and named."""
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or ""
    try:
        domain = validate_host(raw)
    except ValueError as exc:
        return {"ok": False, "text": f"❌ {exc}"}
    if crtsh_entries is None:
        crtsh_entries = _crtsh_entries
    if doh is None:
        doh = _doh_raw
    if isinstance(now, datetime.datetime):
        # the ghost-certificates collect speaks dates
        now = now.date()
    doh = _graveyard_doh_cache(doh)
    try:
        entries = crtsh_entries(domain)
    except Exception:
        entries = None

    def entries_fn(_domain):
        return entries

    components = {}
    gc = ghostcerts_collect(
        domain, crtsh_entries=entries_fn, doh=doh,
        now=now)
    components["ghostcerts"] = gc["ok"]
    zb = zombie_collect(domain, fetch=fetch)
    components["zombies"] = zb["ok"]
    sh = shadows_collect(domain, doh=doh,
                         entries=entries)
    components["shadows"] = sh["ok"]
    un = undead_collect(domain, cdx_fetch=cdx_fetch,
                        live_fetch=live_fetch)
    components["undead"] = un["ok"]
    if un["ok"] and un["undead"]:
        secret_originals = _undead_secret_originals(
            domain, cdx_fetch=cdx_fetch,
            avail_fetch=avail_fetch, cap_fetch=cap_fetch)
        for item in un["undead"]:
            item["secret_ref"] = \
                item["original"] in secret_originals

    live_ghosts = []
    ghost_names = set()
    if gc["ok"]:
        for g in gc["ghosts"]:
            ghost_names.add(g["name"])
            if g["live"]:
                live_ghosts.append(g)
    if sh["ok"]:
        ghost_names.update(sh["ghosts"])
    live_names = {g["name"] for g in live_ghosts}
    parts = {
        "live_ghosts": len(live_ghosts),
        "dangling": len(sh["dangling"]) if sh["ok"] else 0,
        "zombies": len(zb["zombies"]) if zb["ok"] else 0,
        "undead": [u["secret_ref"] for u in un["undead"]]
                  if un["ok"] else [],
        "ghosts": len(ghost_names - live_names),
        "private": len(sh["private"]) if sh["ok"] else 0}
    score, per = graveyard_score(parts)
    return {"ok": True, "domain": domain,
            "components": components,
            "ghostcerts": gc, "zombie": zb,
            "shadows": sh, "undead": un,
            "live_ghosts": live_ghosts,
            "ghost_names": sorted(ghost_names),
            "plain_ghosts": sorted(
                ghost_names - live_names),
            "score": score, "per_category": per,
            "partial": not all(components.values())}


def graveyard_card_lookup(text, crtsh_entries=None,
                          doh=None, fetch=None,
                          cdx_fetch=None, live_fetch=None,
                          avail_fetch=None, cap_fetch=None,
                          now=None):
    """Digital graveyard report: the whole Shadow
    Ghost family for one domain — four sections of
    measured evidence, one published shadow score,
    and the ordered «first to bury» list."""
    res = graveyard_collect(
        text, crtsh_entries=crtsh_entries, doh=doh,
        fetch=fetch, cdx_fetch=cdx_fetch,
        live_fetch=live_fetch, avail_fetch=avail_fetch,
        cap_fetch=cap_fetch, now=now)
    if not res["ok"]:
        return res["text"]
    domain = res["domain"]
    lines = [f"⚰️ المقبرة الرقمية — {domain}"]
    score_line = (f"  درجة الظل: {res['score']}/100 — "
                  f"{_graveyard_band(res['score'])}")
    if res["partial"]:
        score_line += " (من المكوّنات المكتملة فقط)"
    lines.append(score_line)
    failed = [k for k, ok in res["components"].items()
              if not ok]
    for key in failed:
        lines.append(f"  ❌ تعذّر مكوّن "
                     f"{_GRAVEYARD_LABELS[key]} — "
                     "مستبعد من الدرجة ومذكور باسمه.")

    gc = res["ghostcerts"]
    lines.append("\n🪦 شهادات الشبح:")
    if not gc["ok"]:
        lines.append("  تعذّر هذا المكوّن (انظر أعلاه).")
    else:
        lines.append(f"  {gc['total_certs']} شهادة من "
                     f"{len(gc['census'])} جهة إصدار "
                     f"تغطي {gc['names_total']} اسماً؛ "
                     f"أشباح: {len(gc['ghosts'])}")
        for g in gc["ghosts"]:
            nb = g["not_before"] or "تاريخ غير مقروء"
            line = (f"  🪦 {g['name']} — {g['issuer']}، "
                    f"صدرت {nb}")
            if g["live"]:
                line += (f" — 🔴 شهادة حيّة حتى "
                         f"{g['live_until']}")
            lines.append(line)

    zb = res["zombie"]
    lines.append("\n🧟 واجهات الزومبي:")
    if not zb["ok"]:
        lines.append("  تعذّر هذا المكوّن (انظر أعلاه).")
    elif not zb["zombies"]:
        lines.append("  ✅ لا واجهات زومبي — لا أجيال "
                     "متعددة حية الأقدم.")
    else:
        for p in zb["zombies"]:
            lines.append(
                f"  🧟 {p['root']} — حيّ (HTTP "
                f"{p['status']}) بينما الأحدث "
                f"v{p['newest']} في الكود")

    sh = res["shadows"]
    lines.append("\n🌑 ظلال DNS:")
    if not sh["ok"]:
        lines.append("  تعذّر هذا المكوّن (انظر أعلاه).")
    else:
        if not (sh["ghosts"] or sh["dangling"]
                or sh["private"]):
            lines.append("  ✅ لا ظلال: لا أشباح ولا "
                         "سجلات معلّقة ولا عناوين خاصة.")
        for item in sh["dangling"]:
            reason = ("NXDOMAIN"
                      if item["reason"] == "nxdomain"
                      else "بلا عنوان")
            lines.append(f"  🔗 {item['name']} ← "
                         f"{item['target']} ({reason})")
        for item in sh["private"]:
            lines.append(f"  🏠 {item['name']} ← "
                         + "، ".join(item["ips"]))
        extra = [n for n in sh["ghosts"]
                 if n not in
                 {g["name"] for g in gc.get("ghosts", [])}
                 ] if gc["ok"] else sh["ghosts"]
        for name in extra:
            lines.append(f"  👻 {name} (شبح بلا شهادة "
                         "في الإحصاء)")

    un = res["undead"]
    lines.append("\n🗑️ أرشيف لم يمت:")
    if not un["ok"]:
        lines.append("  تعذّر هذا المكوّن (انظر أعلاه).")
    elif not un["undead"]:
        lines.append("  ✅ لا صفحات ميتة حيّة باقية "
                     "في الأرشيف.")
    else:
        for item in un["undead"]:
            original = item["original"]
            if len(original) > 140:
                original = original[:137] + "…"
            line = (f"  🗑️ {original} — "
                    f"{item['kind']}، أُرشف "
                    f"{_archive_fmt_date(item['ts'])}")
            if item["secret_ref"]:
                line += " — 🔴 سبق رصد سرّ في نسختها"
            lines.append(line)

    lines.append("\n⚱️ أول ما يُدفن (بالترتيب):")
    fixes = []
    if res["live_ghosts"]:
        names = "، ".join(g["name"]
                          for g in res["live_ghosts"])
        fixes.append(
            f"  ١. ألغِ الشهادات الحيّة للأسماء "
            f"الميتة من جهات إصدارها: {names}")
    if sh["ok"] and sh["dangling"]:
        names = "، ".join(
            f"{i['name']} ← {i['target']}"
            for i in sh["dangling"])
        fixes.append(
            f"  ٢. احذف السجلات المعلّقة أو صحّح "
            f"أهدافها: {names}")
    if un["ok"] and un["undead"]:
        fixes.append(
            f"  ٣. اطلب إزالة {len(un['undead'])} "
            "رابطاً مؤرشفاً حسّاساً من archive.org "
            "ودوّر أي اعتماد ظهر فيها")
    if zb["ok"] and zb["zombies"]:
        roots = "، ".join(p["root"]
                          for p in zb["zombies"])
        fixes.append(
            f"  ٤. أوقف الواجهات الزومبي أو واكب "
            f"إصلاحاتها: {roots}")
    if res["plain_ghosts"]:
        fixes.append(
            f"  ٥. نظّف {len(res['plain_ghosts'])} "
            "اسم شبح من سجلّات الشهادات وDNS "
            "(حذف/توثيق)")
    if sh["ok"] and sh["private"]:
        fixes.append(
            "  ٦. انقل الأسماء ذات العناوين الخاصة "
            "إلى DNS داخلي (split-horizon)")
    if not fixes:
        lines.append("  ✅ لا شيء يُدفن — المقبرة "
                     "فارغة في المكوّنات المكتملة.")
    lines.extend(fixes)
    lines.append(
        "\nملاحظة: درجة الظل بقواعد معلنة: تبدأ من "
        "100؛ الشبح بشهادة حيّة −10 (سقف 40)، السجلّ "
        "المعلّق −5 (سقف 20)، الواجهة الزومبي −5 "
        "(سقف 20)، الرابط المؤرشف الذي لم يمت −5 "
        "(−10 إن رُصد فيه سرّ، سقف 20)، الشبح العادي "
        "−2 (سقف 10)، والعنوان الخاص في DNS عام −2 "
        "(سقف 10). الأشباح تُحسب مرة واحدة ولو رآها "
        "مصدرين. كل قسم من قياس عائلته نفسه على "
        "سجلّات عامة (شهادات وDNS وأرشيف وكود منشور) "
        "لحظة الطلب — لا مطالبة بأي اسم ولا لمس لأي "
        "شبح.")
    return "\n".join(lines)


CSRF_PROMPT = ("🛡️ تدقيق CSRF والجلسات: أرسل اسم النطاق "
               "أو رابط الصفحة (مثال: example.com) وسأقرأ "
               "النماذج من HTML المخدوم فعلياً — الرئيسية "
               "وحتى 3 صفحات نماذج على المضيف نفسه — "
               "وأعرض لكل نموذج: طريقته ووجهته وهل يظهر "
               "فيه حقل رمز CSRF مخفي باسم معروف، مع "
               "تدقيق أسماء كوكيز الجلسة وأعلام SameSite "
               "فقط (القيم لا تُقرأ أبداً).\nتدقيق وضع "
               "فقط: لا يُرسَل أي نموذج ولا يُزوَّر أي "
               "طلب، و«لا رمز ظاهر» حقيقة عن HTML كما "
               "خُدم — رمز يُحقن بجافاسكربت بعد التحميل "
               "لن يظهر هنا.")
TLS_PROMPT = ("🏅 بطاقة TLS عميقة: أرسل اسم المضيف (مثال: "
              "example.com) وسأقيس إعداداته العامة: البروتوكولات "
              "المفعّلة 1.0–1.3، التشفير المتفاوَض، تفاصيل الشهادة "
              "وثقتها، وHSTS — مع درجة حرفية A+ إلى F بقواعد "
              "معلنة.\nقياس خفيف محدود بمهلات صارمة، لإعدادات "
              "TLS العامة فقط.")
TECH_PROMPT = ("👆 بصمة التقنيات: أرسل اسم النطاق أو رابط الصفحة "
               "العامة (مثال: example.com) وسأزورها مرة واحدة "
               "مهذّبة وأعرض تقنياتها المعلنة: الخادم ونظام إدارة "
               "المحتوى والأطر والمكتبات وأدوات التحليل — كل "
               "كشف موسوم بدليله.")
SECRETS_PROMPT = ("🔑 كشف تسرّب المفاتيح: أرسل اسم النطاق أو رابط "
                  "الصفحة (مثال: example.com) وسأفحص ملفاتها العامة "
                  "— الصفحة الرئيسية وملفات JS المرتبطة بها على "
                  "المضيف نفسه وخرائط مصدرها، وحتى 8 سكربتات "
                  "خارجية تحمّلها الصفحة من مضيفات أخرى (نتائجها "
                  "منسوبة لمضيفاتها) — بحثاً عن أنماط "
                  "أسرار مكشوفة: "
                  "مفاتيح AWS وStripe وGitHub وGoogle، مفاتيح "
                  "خاصة، روابط قواعد بيانات ببيانات اعتماد، "
                  "وأسرار مثبّتة في الكود.\nكشف فقط: لا أجرّب أي "
                  "مفتاح ولا أستخدمه، والقيم تظهر مقنّعة ولا "
                  "تُخزَّن.")
PCAP_PROMPT = ("📦 محلّل PCAP: أرسل ملف التقاط شبكة بصيغة "
               ".pcap أو .pcapng (حتى 15MB) وسأحلّله محلياً: "
               "عدد الحزم ومدته، توزيع البروتوكولات، أكثر "
               "العناوين والمنافذ، استعلامات DNS، مضيفات HTTP "
               "الصريحة، وأسماء خوادم TLS (SNI)، ومؤشرات تستحق "
               "الانتباه كبروتوكولات النص الصريح.\nالملف يُحلَّل "
               "في الذاكرة ويُحذف فوراً — لا يُخزَّن ولا يُرفع "
               "لأي طرف.")
HEADERS_PROMPT = ("🛡️ بطاقة الترويسات وCORS/CSP العميقة: أرسل "
                  "اسم النطاق أو رابط الصفحة (مثال: example.com) "
                  "وسأحلّل ردّها الحقيقي: سياسة CSP توجيهاً "
                  "توجيهاً، وثلاثة مجسّات CORS بترويسة Origin، "
                  "وHSTS وبقية الترويسات، وأعلام الكوكيز — مع "
                  "درجة حرفية A+ إلى F بقواعد معلنة.\nقياس "
                  "مهذّب: طلبات GET بسيطة فقط، وقيم الكوكيز لا "
                  "تُقرأ أبداً — الأسماء والأعلام فقط.")
GHLEAKS_PROMPT = ("🔎 تسرّبات GitHub العامة: أرسل اسم النطاق "
                  "(مثال: example.com) وسأبحث في فهارس الكود "
                  "العامة (Sourcegraph وgrep.app) عن كود منشور "
                  "علناً مرتبط بنطاقك: مفاتيح API وكلمات مرور "
                  "وملفات إعدادات وأسرار مطابقة لأنماط كشف "
                  "التسرّب.\nكشف فقط: القيم تظهر مقنّعة ولا "
                  "تُخزَّن ولا تُجرَّب، ومقتطفات الكود الخام لا "
                  "تُعرض أبداً.")
EXPOSED_PROMPT = ("🧾 كشف الملفات الحساسة المكشوفة: أرسل اسم "
                  "النطاق أو رابط الصفحة (مثال: example.com) "
                  "وسأجسّ أكثر من 70 مسار انكشاف على المضيف: "
                  "70 معروفاً + مرشّحات مشتقّة من اسم "
                  "المضيف نفسه — ملفات .env و.git ونسخاً "
                  "ونسخ إعدادات PHP وphpinfo وملفات سجلّات "
                  "وبيانات اعتماد، ومسارات لوحات دخول "
                  "ومجلدات بفهرسة تلقائية — أقيس أولاً خطّ "
                  "أساس soft-404 من مسار وهمي، ولا أعلن "
                  "«مكشوفاً» إلا بتوقيع محتوى حقيقي، والردّ "
                  "200 بلا توقيع يُوسم «يُشتبه» بثقة منخفضة "
                  "(عدا اللوحات والفهرسة: توقيع أو لا شيء).\n"
                  "كشف فقط: القيم تظهر مقنّعة ولا تُخزَّن "
                  "ولا تُستخدَم.")
ERRORS_PROMPT = ("🐛 كشف تسرّب الأخطاء: أرسل اسم النطاق أو "
                 "رابط الصفحة (مثال: example.com) وسأرسل ثلاثة "
                 "مجسّات GET مهذّبة — الصفحة الرئيسية، ومساراً "
                 "غير موجود عشوائياً، والرئيسية بمعامل مصفوفة "
                 "(?a[]=1) — وأنقّب الردود الحقيقية عن توقيعات "
                 "إفصاح معلومات: تتبّعات استثناء (Python وPHP "
                 "وJava و.NET وNode)، ورسائل أخطاء SQL بأربع "
                 "قواعد، وصفحات تصحيح (Django وWerkzeug "
                 "وLaravel وRails)، ومسارات ملفات داخلية "
                 "مطلقة، ولافتات إصدار مفصّلة في أجساد "
                 "الأخطاء — كل نتيجة بتوقيعها وخطورتها "
                 "وإصلاحها.\nرصد فقط: توقيعات التصحيح تُقرأ "
                 "نصّياً ولا يتفاعل البوت مع أي وحدة تحكّم "
                 "تصحيح أبداً، وصفحة خطأ مخصّصة بلا توقيع "
                 "نظيفة كما هي.")
ARCHIVE_PROMPT = ("🕰️ كشف تسرّب الأرشيف: أرسل اسم النطاق "
                  "(مثال: example.com) وسأبحث في أرشيف الإنترنت "
                  "(web.archive.org) عن نسخه المؤرشفة من ملفات "
                  "JS وJSON و.env — السرّ الذي حُذف من الموقع "
                  "اليوم قد يبقى مكشوفاً في الأرشيف لسنوات — "
                  "وأفحص أحدث نسخة معروفة لكل ملف بأنماط كشف "
                  "التسرّب، وأؤرّخ كل نتيجة بـ«أول ظهور علني "
                  "معروف» — أقدم نسخة للملف نفسه في الفهرس "
                  "وعمر الانكشاف منذها (وما تعذّر تأريخه يُعرض "
                  "بلا تاريخ ولا يُخترع له واحد).\nكشف فقط: "
                  "القيم تظهر مقنّعة ولا "
                  "تُخزَّن ولا تُجرَّب، وأي سرّ مؤرشف يجب "
                  "تدويره فوراً.")
EXPOSURE_PROMPT = ("🛡️ تقرير الانكشاف الشامل: أرسل اسم النطاق "
                   "(مثال: example.com) وسأبني تقرير انكشاف واحداً "
                   "من عائلة كشف التسرّب كلها: أكتشف النطاقات "
                   "الفرعية من سجلّات الشهادات، وأفحص على كل "
                   "مضيف المفاتيح المكشوفة والملفات الحساسة "
                   "والترويسات وCORS/CSP، وعلى الرئيسي أيضاً "
                   "تسرّبات GitHub والأرشيف وTLS والبريد "
                   "وتسرّب الأخطاء — "
                   "بدرجة انكشاف /100 بقواعد معلنة ونتائج مرتبة "
                   "بالخطورة. قد يستغرق دقائق على النطاقات "
                   "الكبيرة (فهرس الأرشيف بطيء بطبيعته).")
LINK_PROMPT = ("🔗 كاشف الروابط المشبوهة: أرسل رابطاً واحداً "
               "(مثال: https://example.com/page) وسأفكّ سلسلة "
               "تحويلاته حتى وجهته النهائية (حتى 8 قفزات، "
               "ترويسات فقط — لا تُفتح الصفحة ولا يُنفَّذ "
               "محتواها)، وأحلّل خداع الاسم (تشابه مع علامات "
               "معروفة، حروف متشابهة بصرياً، حيلة @، عناوين "
               "IP مباشرة، روابط مختصرة)، وعمر النطاق من "
               "RDAP، وسلامة TLS، وسمعته في قوائم الحظر — "
               "ثم حكم واحد بأسبابه سطرًا سطرًا.\nالحكم من "
               "علامات قابلة للقياس فقط: الرابط النظيف "
               "ظاهرياً قد يخفي محتوى ضاراً لا يُرى بلا فتح "
               "كامل.")
SCAM_PROMPT = ("💬 محلّل رسائل الاحتيال: أرسل نصّ أي رسالة "
               "مشبوهة وصلك (SMS أو واتساب أو بريد) وسأحلّل "
               "هندستها الاجتماعية محلياً بالكامل: ادّعاء "
               "جهات رسمية، ضغط واستعجال، إغراء بجوائز، طلب "
               "رموز تحقق أو كلمات مرور، دفع عبر حسابات "
               "شخصية، وروابط بخداع في بنيتها — كل علامة "
               "مقتبسة بنصّها مع شرحها، ثم «ماذا تفعل» "
               "خطوة بخطوة.\nالنصّ لا يغادر جهاز البوت ولا "
               "يُخزَّن ولا تُفتح روابطه أبداً — تحليل "
               "علامات فقط، والتحقق من قناة رسمية هو الحكم "
               "الأخير.")
PWNED_PROMPT = ("🔑 كشف اختراق كلمات المرور: أرسل كلمة "
                "مرور واحدة وسأتحقق إن كانت قد ظهرت في "
                "تسريبات معروفة عبر قاعدة Have I Been "
                "Pwned.\nكيف تُفحص بأمان: تُحسب بصمتها "
                "(SHA-1) محلياً هنا، ولا يغادر جهازَ البوت "
                "إلا أول 5 أحرف من البصمة (تقنية "
                "k-anonymity المعروفة) — كلمتك نفسها لا "
                "تُرسل ولا تُخزَّن ولا تُسجَّل، ويظهر في "
                "الرد الحكم فقط.\n🗑️ وبعد إرسالها احذف "
                "رسالتك من المحادثة مباشرة — سأذكّرك في "
                "الحكم أيضاً.\nنصيحة: افحص كلمات مرور "
                "تشتبه بها أو قديمة تعيد استخدامها — "
                "والنتيجة «نظيفة» لا تعني «قوية».")
PACKAGES_PROMPT = ("📦 حزم باسم العلامة: أرسل اسم علامة "
                   "أو نطاقاً (مثال: example.com) وسأبحث "
                   "في سجلّي npm وPyPI عن حزم تحمل الاسم: "
                   "أسرار بأنماط معروفة في نصوص السجلّات "
                   "من جهة، وقائمة الحزم الحاملة للاسم "
                   "من جهة أخرى كسطح انتحال يستحقّ "
                   "مراجعتك — الوجود وحده لا يثبت "
                   "الانتحال.\nالقيم السرّية تظهر مقنّعة "
                   "ولا تُخزَّن ولا تُجرَّب.")
GRAVEYARD_PROMPT = ("⚰️ المقبرة الرقمية: أرسل اسم "
                    "النطاق (مثال: example.com) "
                    "وسأجمع له عائلة «شبح الظل» "
                    "كاملة في تقرير واحد: شهادات "
                    "الشبح وواجهات الزومبي وظلال "
                    "DNS وأرشيف لم يمت — كل قسم "
                    "بقياس عائلته نفسه — مع «درجة "
                    "ظل» /100 بقواعد منشورة داخل "
                    "التقرير وقائمة «أول ما يُدفن» "
                    "بالأولوية. قياس من سجلّات "
                    "عامة فقط — لا مطالبة بأي "
                    "اسم ولا لمس لأي شبح.")
# ---------------------------------------------------------------- v12.43
# Client PDF report (bot v12.43): the unified exposure
# report (v12.14 family, via exposure_build) rendered
# as a client-presentable PDF and delivered as a
# Telegram document. The PDF is a RENDERING of the
# same measured data the text card shows — nothing is
# re-scanned and no uncertainty is laundered away:
# the score keeps its published-rules footnote and
# its «from completed components only» label when
# partial, failed components are named with their
# errors, partial notes are printed, and the closing
# note restates the rules, caps and bounds. Arabic
# is shaped (arabic_reshaper + python-bidi) and set
# in the bundled OFL-licensed IBM Plex Sans Arabic
# font (assets/IBMPlexSansArabic-Regular.ttf,
# registered at render time) — chosen because it
# covers BOTH the Arabic presentation forms the
# shaper emits AND the Latin glyphs of hostnames and
# URLs (Noto Naskh Arabic, tried first, has no Latin
# letters at all: hostnames rendered as blanks). Pictographs have no glyphs in the
# font and are dropped from PDF text — severities
# keep their Arabic words, only the emoji go. The
# PDF stack is imported lazily: if reportlab or the
# font is unavailable the lookup answers an honest
# error card — never a crash, never a silently
# broken-Arabic document.

_PDF_FONT_NAME = "HarisNaskh"
_PDF_SEV_SECTIONS = (
    (_SEV_HIGH, "نتائج عالية الخطورة"),
    (_SEV_MED, "نتائج متوسطة الخطورة"),
    (_SEV_LOW, "نتائج منخفضة الخطورة"),
    (_SEV_INFO, "معلومات"))
_PDF_EMOJI_RE = re.compile(
    "[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F"
    "\u2190-\u21FF\u2B00-\u2BFF\u200D]")


def _pdf_font_path():
    return os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "assets", "IBMPlexSansArabic-Regular.ttf")


def _pdf_clean(text):
    """Drop pictographs the bundled font cannot draw
    (emoji, dingbats, variation selectors, ZWJ) and
    collapse whitespace. The Arabic words of every
    label survive; only the glyphs go."""
    text = _PDF_EMOJI_RE.sub("", str(text or ""))
    return re.sub(r"\s+", " ", text).strip()


def _pdf_shape(text):
    """Logical text -> shaped visual-order text for
    reportlab: XML-escape, drop pictographs, then
    arabic_reshaper presentation forms + bidi."""
    import arabic_reshaper
    from bidi.algorithm import get_display
    text = html.escape(_pdf_clean(text), quote=False)
    return get_display(arabic_reshaper.reshape(text))


def _pdf_render(data, run_date):
    """exposure_build() data -> PDF bytes. Raises on
    any stack problem; the caller turns that into an
    honest error card."""
    from reportlab.lib.enums import TA_CENTER, TA_RIGHT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import (Paragraph,
                                    SimpleDocTemplate,
                                    Spacer)
    font_path = _pdf_font_path()
    if not os.path.exists(font_path):
        raise FileNotFoundError(font_path)
    if _PDF_FONT_NAME not in \
            pdfmetrics.getRegisteredFontNames():
        pdfmetrics.registerFont(
            TTFont(_PDF_FONT_NAME, font_path))

    def style(name, size, leading, align=TA_RIGHT,
              space_after=4):
        return ParagraphStyle(
            name, fontName=_PDF_FONT_NAME, fontSize=size,
            leading=leading, alignment=align,
            spaceAfter=space_after)

    st_title = style("t", 20, 30, TA_CENTER, 8)
    st_h1 = style("h1", 14.5, 23, TA_RIGHT, 6)
    st_h2 = style("h2", 12.5, 20, TA_RIGHT, 3)
    st_body = style("b", 11, 18.5)
    st_small = style("s", 9.5, 15.5)

    def P(st, text):
        return Paragraph(_pdf_shape(text), st)

    story = [P(st_title, "تقرير الانكشاف الشامل"),
             P(st_h1, data["domain"]),
             P(st_body, f"تاريخ التقرير: {run_date}"),
             P(st_body,
               f"المضيفات المفحوصة: {len(data['hosts'])} — "
               + "، ".join(data["hosts"]))]
    if data["wildcard"]:
        story.append(P(
            st_body,
            f"تنبيه: توجد شهادة Wildcard‏ (*.{data['domain']})"
            " — قد توجد نطاقات فرعية غير مكتشفة من "
            "السجلّات."))
    done = sum(1 for c in data["components"] if c["ok"])
    story.append(P(
        st_body,
        f"المكوّنات: اكتمل {done} من "
        f"{len(data['components'])} — زمن التنفيذ: "
        f"{data['elapsed']} ثانية"))
    score_line = (f"درجة الانكشاف: {data['score']}/100 — "
                  f"{_exposure_band(data['score'])}")
    if data["partial"]:
        score_line += " (من المكوّنات المكتملة فقط)"
    story.append(P(st_h1, score_line))
    story.append(P(
        st_small,
        "قواعد الدرجة معلنة: تبدأ من 100؛ كل نتيجة "
        "عالية الخطورة تخصم 10 ومتوسطة 5 ومنخفضة 2 "
        "(المعلوماتية لا تخصم)، بسقوف لكل فئة على "
        "مستوى التقرير كله (المفاتيح 40، الملفات "
        "المكشوفة 40، الترويسات 30، الاستيلاء على "
        "النطاقات الفرعية 30، وبقية الفئات 20). "
        "المكوّنات المتعذّرة مستبعدة من الدرجة "
        "ومذكورة باسمها في نهاية التقرير."))
    story.append(Spacer(1, 4 * mm))

    scored = [f for f in data["findings"]
              if f["severity"] != _SEV_INFO]
    infos = [f for f in data["findings"]
             if f["severity"] == _SEV_INFO]
    if not scored and not infos:
        story.append(P(
            st_body,
            "لا نتائج انكشاف في المكوّنات المكتملة."))
    for sev, heading in _PDF_SEV_SECTIONS:
        group = [f for f in data["findings"]
                 if f["severity"] == sev]
        if not group:
            continue
        story.append(P(st_h1, f"{heading} — {len(group)}"))
        for item in group:
            story.append(P(
                st_h2,
                f"{_pdf_clean(item['severity'])} — "
                f"{item['title']} "
                f"[{_EXPOSURE_CATEGORY_LABELS[item['category']]}]"))
            story.append(P(
                st_body,
                f"المضيف: {item['host']} · المصدر: "
                f"{item['source']}"))
            if item["evidence"]:
                story.append(P(
                    st_body,
                    f"الدليل (مقنّع): {item['evidence']}"))
            if item["fix"]:
                story.append(P(
                    st_body, f"الإصلاح: {item['fix']}"))
            story.append(Spacer(1, 1.5 * mm))
    if data["infos"]:
        story.append(P(st_h1, "معلومات إضافية"))
        for info in data["infos"]:
            story.append(P(st_body, f"• {info}"))
    if data["clean_hosts"]:
        story.append(P(
            st_h1,
            "مضيفات نظيفة (مكوّناتها الثلاثة اكتملت "
            "بلا نتائج)"))
        for host in data["clean_hosts"]:
            story.append(P(st_body, f"• {host}"))
    notes = [(c, n) for c in data["components"]
             for n in c["notes"]]
    if notes:
        story.append(P(
            st_h1,
            "ملاحظات جزئية (معلنة، لا تُخفى)"))
        for comp, note in notes:
            story.append(P(
                st_body,
                f"• {comp['label']} — {comp['host']}: "
                f"{note}"))
    if data["failed_components"]:
        story.append(P(
            st_h1,
            "مكوّنات تعذّرت — مستبعدة من الدرجة "
            "ومذكورة باسمها"))
        for comp in data["failed_components"]:
            story.append(P(
                st_body,
                f"• {comp['label']} — {comp['host']}: "
                f"{comp['error']}"))
    story.append(Spacer(1, 5 * mm))
    story.append(P(
        st_small,
        "ملاحظة الصدق: هذا الملف توليد آلي من قياسات "
        "عائلة كشف التسرّب لحظة الطلب على سجلّات "
        "عامة وردود حقيقية — حتى 9 مضيفات (الرئيسي + "
        "8 فرعية من سجلّات الشهادات)، وحدّ زمني "
        "إجمالي ~9 دقائق تُستبعد بعده المكوّنات "
        "المتبقية باسمها. كل قيمة سرّية في الدليل "
        "مقنّعة (أول 4 + آخر 4) ولا تُخزَّن ولا "
        "تُجرَّب أبداً؛ والمكوّن المتعذّر لا يُملأ "
        "مكانه بصفر ولا بنتيجة مختلقة. غياب النتيجة "
        "في مكوّن مكتمل يعني أن القياس لم يجدها ضمن "
        "حدوده المعلنة، لا ضمان غيابها المطلق."))
    import io
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4, leftMargin=16 * mm,
        rightMargin=16 * mm, topMargin=15 * mm,
        bottomMargin=15 * mm,
        title=f"تقرير الانكشاف الشامل — {data['domain']}",
        author="Haris AI — CyberSecAgent")
    doc.build(story)
    return buf.getvalue()


def pdf_report_document(text, deps=None, now=None):
    """Domain text -> {ok, domain, filename, data,
    report} or {ok: False, text}. Runs the SAME
    exposure_build the text card renders (deps pass
    through for tests/proofs) — the PDF adds no scan
    of its own."""
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or ""
    try:
        domain = validate_host(raw)
    except ValueError as exc:
        return {"ok": False, "text": f"❌ {exc}"}
    if now is None:
        now = datetime.datetime.now(
            datetime.timezone.utc)
    data = exposure_build(domain, deps=deps)
    try:
        pdf = _pdf_render(data, now.date().isoformat())
    except Exception as exc:
        return {"ok": False,
                "text": "❌ تعذّر توليد ملف PDF في بيئة "
                        f"البوت ({type(exc).__name__}) — "
                        "التقرير النصي نفسه متاح عبر "
                        "«🛡️ تقرير الانكشاف الشامل»."}
    return {"ok": True, "domain": domain,
            "filename": f"exposure-report-{domain}.pdf",
            "data": pdf, "report": data}


def send_document(chat_id, filename, data, caption=None):
    """Telegram sendDocument with a generated file —
    a multipart upload, because the JSON tg() path
    cannot carry file bytes. Raises on HTTP failure;
    the caller reports honestly."""
    boundary = "HarisBoundary" + uuid.uuid4().hex
    chunks = []

    def field(name, value):
        chunks.append(
            f"--{boundary}\r\nContent-Disposition: "
            f"form-data; name=\"{name}\"\r\n\r\n"
            f"{value}\r\n".encode("utf-8"))

    field("chat_id", str(chat_id))
    if caption:
        field("caption", caption)
    chunks.append(
        f"--{boundary}\r\nContent-Disposition: "
        f"form-data; name=\"document\"; "
        f"filename=\"{filename}\"\r\n"
        "Content-Type: application/pdf\r\n\r\n"
        .encode("utf-8"))
    chunks.append(data)
    chunks.append(f"\r\n--{boundary}--\r\n".encode())
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{TOKEN}/sendDocument",
        data=b"".join(chunks), method="POST",
        headers={"Content-Type":
                 f"multipart/form-data; boundary={boundary}"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return json.loads(resp.read().decode("utf-8"))


PDFREPORT_PROMPT = ("📄 تقرير PDF للعميل: أرسل اسم النطاق "
                 "(مثال: example.com) وسأبني تقرير الانكشاف الشامل نفسه "
                 "وأولّد منه ملف PDF منسّقاً يصلك كمستند: "
                 "الدرجة بقواعدها، والنتائج مجمّعة "
                 "بالخطورة مع مضيفاتها، والمكوّنات "
                 "المتعذّرة مذكورة باسمها — بلا أي "
                 "تجميل للقياس.\nقد يستغرق دقائق كالتقرير "
                 "النصي نفسه.")
# ===================== Domain family tree (v12.44) =====================
# /tree — «🏺 شجرة عائلة النطاق»: a one-shot lineage
# portrait from ONE crt.sh fetch. Every name ever
# certificated under the domain (bounded), each with
# its first-seen and last-seen certificate dates and
# its issuer(s) from the CT entries themselves, plus
# today's DNS state for a bounded subset measured with
# the very same resolution rule the shadow cards use
# (ghostcerts_resolve from v12.38 — dead requires A,
# AAAA and CNAME all answered empty; anything else is
# honestly «تعذّر التحقق» or «لم يُقَس اليوم»). This
# is a census portrait, not a scan: nothing is probed
# beyond public CT records and ordinary DNS answers.

_TREE_MAX_NAMES = 60
_TREE_MAX_RESOLVED = 25


def tree_lineage(entries):
    """{name: {first, last, issuers, certs}} from raw
    crt.sh entries. first/last are the earliest/latest
    not_before days among the name's certificates
    (unparseable dates never guessed — a name whose
    certs all lack dates gets first/last None); issuers
    is the set of issuer names on those certs. Name
    normalization mirrors ghostcerts_census exactly
    (name_value lines + common_name, wildcard prefix
    stripped, lowercased). Pure function, no network."""
    lineage = {}
    for entry in entries or []:
        issuer = (str(entry.get("issuer_name") or "")
                  .strip() or "جهة إصدار غير مذكورة")
        nb = _cert_day(entry.get("not_before"))
        raw_names = []
        name_value = entry.get("name_value") or ""
        raw_names.extend(str(name_value).splitlines())
        if entry.get("common_name"):
            raw_names.append(str(entry["common_name"]))
        seen_here = set()
        for name in raw_names:
            name = name.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if not name or name in seen_here:
                continue
            seen_here.add(name)
            slot = lineage.setdefault(
                name, {"first": None, "last": None,
                       "issuers": set(), "certs": 0})
            slot["certs"] += 1
            slot["issuers"].add(issuer)
            if nb is not None:
                if slot["first"] is None or \
                        nb < slot["first"]:
                    slot["first"] = nb
                if slot["last"] is None or \
                        nb > slot["last"]:
                    slot["last"] = nb
    return lineage


def tree_collect(text, crtsh_entries=None, doh=None):
    """Structured family tree — the data behind
    tree_card_lookup: {ok, domain, total_names, shown,
    truncated, rows, alive, ghosts, unknown,
    unmeasured, issuers_total, total_certs} on success;
    {ok: False, text} otherwise. Rows are ordered
    oldest bloodline first (first-seen date, then
    name; dateless names last) and carry a state:
    alive | ghost | unknown | unmeasured. crt.sh
    failure is named, never dressed as 'no names'."""
    if crtsh_entries is None:
        crtsh_entries = _crtsh_entries
    if doh is None:
        doh = _doh_raw
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or ""
    try:
        domain = validate_host(raw)
    except ValueError as exc:
        return {"ok": False, "text": f"❌ {exc}"}
    entries = crtsh_entries(domain)
    if entries is None:
        return {"ok": False,
                "text": "❌ تعذّر الاستعلام من crt.sh الآن "
                        "— لا حكم على الشجرة؛ غياب الردّ "
                        "ليس غياب أسماء. أعد المحاولة "
                        "لاحقاً."}
    lineage = tree_lineage(entries)
    names = []
    for name in lineage:
        if name != domain and \
                not name.endswith("." + domain):
            continue
        try:
            validate_host(name)
        except ValueError:
            continue
        names.append(name)
    far = datetime.date.max
    names.sort(key=lambda n: (lineage[n]["first"] or far, n))
    total = len(names)
    shown_names = names[:_TREE_MAX_NAMES]
    issuers_total = set()
    for name in names:
        issuers_total |= lineage[name]["issuers"]
    rows = []
    alive = ghosts = unknown = unmeasured = 0
    for idx, name in enumerate(shown_names):
        slot = lineage[name]
        if idx < _TREE_MAX_RESOLVED:
            state = ghostcerts_resolve(name, doh)
            if state == "dead":
                state = "ghost"
                ghosts += 1
            elif state == "alive":
                alive += 1
            else:
                unknown += 1
        else:
            state = "unmeasured"
            unmeasured += 1
        rows.append({
            "name": name, "first": slot["first"],
            "last": slot["last"],
            "issuers": sorted(slot["issuers"]),
            "certs": slot["certs"], "state": state})
    return {"ok": True, "domain": domain,
            "total_names": total, "shown": len(rows),
            "truncated": total - len(rows), "rows": rows,
            "alive": alive, "ghosts": ghosts,
            "unknown": unknown, "unmeasured": unmeasured,
            "issuers_total": len(issuers_total),
            "total_certs": len(entries)}


_TREE_STATE_WORD = {
    "alive": "🟢 حيّ اليوم",
    "ghost": "🪦 شبح — لا يحلّ اليوم",
    "unknown": "❔ تعذّر التحقق من حلّه اليوم",
    "unmeasured": "⏳ لم يُقَس اليوم",
}


def tree_card_lookup(text, crtsh_entries=None, doh=None):
    """Family tree card: the domain's whole
    certificated lineage as a timeline, oldest
    bloodlines first, grouped by the year of first
    appearance, with an honest summary header."""
    res = tree_collect(text, crtsh_entries=crtsh_entries,
                       doh=doh)
    if not res["ok"]:
        return res["text"]
    domain = res["domain"]
    lines = [f"🏺 شجرة عائلة النطاق — {domain}"]
    if res["total_names"] == 0:
        lines.append("\n✅ لا أسماء في سجلّات الشفافية "
                     "العامة (crt.sh) لهذا النطاق — لا "
                     "شجرة بلا شهادات منشورة.")
        lines.append("\nملاحظة الصدق: الصورة من سجلّات "
                     "الشفافية العامة (crt.sh) لحظة "
                     "الطلب؛ غياب اسم منها لا ينفي وجوده "
                     "بلا شهادة عامة.")
        return "\n".join(lines)
    lines.append(f"  🌳 أسماء ظهرت في الشهادات عبر "
                 f"الزمن: {res['total_names']} اسماً "
                 f"({res['total_certs']} شهادة منشورة، "
                 f"{res['issuers_total']} جهة إصدار)")
    lines.append(f"  حالة اليوم للمقاس منها: "
                 f"{res['alive']} حيّ، "
                 f"{res['ghosts']} شبح، "
                 f"{res['unknown']} تعذّر التحقق منه، "
                 f"{res['unmeasured']} لم يُقَس")
    if res["truncated"]:
        lines.append(f"  ✂️ الشجرة مقصوصة عند حدّ العرض "
                     f"({_TREE_MAX_NAMES} اسماً، الأقدم "
                     f"أولاً) — {res['truncated']} اسماً "
                     "أحدث لم تُعرض.")
    current_year = "?"
    for row in res["rows"]:
        year = (str(row["first"].year)
                if row["first"] else "سنة غير مقروءة")
        if year != current_year:
            current_year = year
            lines.append(f"\n📅 ظهرت أول مرة في {year}:")
        first = row["first"] or "تاريخ غير مقروء"
        last = row["last"] or "تاريخ غير مقروء"
        issuers = "، ".join(row["issuers"])
        lines.append(f"  🌿 {row['name']}")
        lines.append(f"     أول شهادة {first} · آخر "
                     f"شهادة {last} · {row['certs']} "
                     f"شهادة · الجهات: {issuers}")
        lines.append(f"     {_TREE_STATE_WORD[row['state']]}")
    lines.append("\nملاحظة الصدق: هذه صورة إحصائية من "
                 "سجلّات الشفافية العامة (crt.sh) "
                 "وإجابات DNS لحظة الطلب — ليست فحصاً؛ "
                 "«أول شهادة» هي أقدم ما في السجلّات "
                 "العامة لا تاريخ إنشاء الاسم الفعلي، "
                 "وحالة اليوم قِيسَت لما حتى حدّ "
                 f"({_TREE_MAX_RESOLVED}) اسماً بالأقدمية "
                 "والباقي موسوم «لم يُقَس اليوم» كما هو.")
    return "\n".join(lines)


# ===================== Deadline forecast (v12.45) =====================
# /forecast — «🔮 مواعيد قادمة»: a deadline calendar
# for a domain assembled ONLY from real dated
# artifacts: the domain's own expiry from RDAP (the
# same lookup the domain card uses), per-host
# certificate expiries from real TLS measurement
# (full probe for the main host, one light handshake
# per subdomain — the same split /exposure uses), and
# end-of-life dates for fingerprinted products WITH
# publicly exposed versions, from the endoflife.date
# public API. A product the API does not carry, or
# whose cycle cannot be matched, is simply absent —
# never guessed. Sources that fail are named, never
# silently zeroed.

_FORECAST_EOL_PRODUCTS = (
    "php", "wordpress", "jquery", "nginx",
    "apache-http-server", "nodejs", "drupal",
    "laravel", "python", "django")


def _eol_fetch(product):
    """endoflife.date cycle list for one product ->
    list, or None when unreachable/not carried."""
    try:
        data = _bot_get_json(
            f"https://endoflife.date/api/{product}.json",
            timeout=15)
    except Exception:
        return None
    return data if isinstance(data, list) else None


def forecast_products(fetched):
    """[(product, version)] from the tech fingerprint
    of one fetched page — only products whose version
    the page itself publicly exposes, mapped to
    endoflife.date product slugs. Pure."""
    pairs = []

    def add(product, version):
        if product in _FORECAST_EOL_PRODUCTS and \
                all(p != product for p, _ in pairs):
            pairs.append((product, version))

    for item in tech_detect(fetched):
        detail = item.get("detail") or ""
        m = re.search(r"PHP (\d+\.\d+(?:\.\d+)?)", detail)
        if m:
            add("php", m.group(1))
        m = re.search(r"jQuery (\d+\.\d+(?:\.\d+)?)",
                      detail)
        if m:
            add("jquery", m.group(1))
        m = re.search(r"WordPress (\d+\.\d+(?:\.\d+)?)",
                      detail)
        if m:
            add("wordpress", m.group(1))
        m = re.search(r"Drupal (\d+\.\d+(?:\.\d+)?)",
                      detail)
        if m:
            add("drupal", m.group(1))
        m = re.search(r"nginx/(\d+\.\d+(?:\.\d+)?)",
                      detail)
        if m:
            add("nginx", m.group(1))
        m = re.search(r"Apache/(\d+\.\d+(?:\.\d+)?)",
                      detail)
        if m:
            add("apache-http-server", m.group(1))
    return pairs


def _eol_match(cycles, version):
    """The endoflife cycle dict for a version: exact
    major.minor cycle first, then major-only (jQuery
    publishes major-only cycles). None when no cycle
    matches — an unmatched version is absent, never
    approximated to a neighbour."""
    parts = str(version).split(".")
    keys = []
    if len(parts) >= 2:
        keys.append(parts[0] + "." + parts[1])
    keys.append(parts[0])
    for key in keys:
        for cycle in cycles or []:
            if str(cycle.get("cycle")) == key:
                return cycle
    return None


def _forecast_day(value):
    """A cert not_after (datetime or date) -> date."""
    if isinstance(value, datetime.datetime):
        return value.date()
    if isinstance(value, datetime.date):
        return value
    return None


def forecast_collect(text, deps=None, today=None):
    """Structured deadline calendar — the data behind
    forecast_card_lookup: {ok, domain, today, items,
    failed} on success; {ok: False, text} otherwise.
    Items: {kind, label, date, days, ended} — date is
    None only for a cycle endoflife.date itself marks
    EOL with no announced date (eol=true): a real
    'already ended' fact with no inventable day."""
    deps = deps or {}
    rdap = deps.get("rdap", _domain_rdap)
    crtsh_entries = deps.get("crtsh_entries",
                             _crtsh_entries)
    tls_probe_fn = deps.get("tls_probe", tls_probe)
    cert_light = deps.get("cert_light", _cert_light)
    tech_fetch = deps.get("tech_fetch", _tech_fetch)
    eol_fetch = deps.get("eol_fetch", _eol_fetch)
    if today is None:
        today = datetime.datetime.now(
            datetime.timezone.utc).date()
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or ""
    try:
        domain = validate_host(raw)
    except ValueError as exc:
        return {"ok": False, "text": f"❌ {exc}"}
    items = []
    failed = []

    def add_item(kind, label, day):
        items.append({
            "kind": kind, "label": label, "date": day,
            "days": (day - today).days,
            "ended": day < today})

    info = rdap(domain)
    if info is None:
        failed.append("RDAP (تاريخ انتهاء النطاق)")
    elif info.get("expires"):
        day = _cert_day(info["expires"])
        if day is not None:
            add_item("domain",
                     f"انتهاء تسجيل النطاق {domain}", day)
    entries = crtsh_entries(domain)
    if entries is None:
        failed.append("crt.sh (اكتشاف المضيفات الفرعية)")
        hosts = [domain]
    else:
        hosts, _wildcard = exposure_select_hosts(
            domain, entries)
    for host in hosts:
        if host == domain:
            probe = tls_probe_fn(host)
            cert = (probe or {}).get("cert") or {}
            day = _forecast_day(cert.get("not_after"))
            if day is None:
                failed.append(f"شهادة {host} (قياس TLS)")
            else:
                add_item("cert",
                         f"انتهاء شهادة {host}", day)
        else:
            cert = cert_light(host)
            day = _forecast_day((cert or {}).get(
                "not_after"))
            if day is None:
                failed.append(
                    f"شهادة {host} (مصافحة خفيفة)")
            else:
                add_item("cert",
                         f"انتهاء شهادة {host}", day)
    try:
        fetched = tech_fetch("https://" + domain)
    except Exception:
        fetched = None
        failed.append("بصمة التقنيات (مواعيد نهاية الدعم)")
    if fetched is not None:
        for product, version in forecast_products(fetched):
            cycles = eol_fetch(product)
            if cycles is None:
                failed.append(f"endoflife.date ({product})")
                continue
            cycle = _eol_match(cycles, version)
            if cycle is None:
                continue
            eol = cycle.get("eol")
            label = (f"نهاية دعم {product} {version} "
                     f"(دورة {cycle.get('cycle')})")
            if isinstance(eol, str):
                day = _cert_day(eol)
                if day is not None:
                    add_item("eol", label, day)
            elif eol is True:
                items.append({
                    "kind": "eol",
                    "label": label +
                    " — انتهى الدعم (بلا تاريخ معلن)",
                    "date": None, "days": None,
                    "ended": True})
            # eol False -> still supported: no deadline.
    items.sort(key=lambda it: (
        it["date"] is not None, it["date"] or today))
    return {"ok": True, "domain": domain, "today": today,
            "items": items, "failed": failed}


def forecast_card_lookup(text, deps=None, today=None):
    """Deadline calendar card: every dated artifact
    for the domain, nearest first, days-left computed
    against the run date, past dates flagged «انتهى»,
    unreachable sources named."""
    res = forecast_collect(text, deps=deps, today=today)
    if not res["ok"]:
        return res["text"]
    domain = res["domain"]
    lines = [f"🔮 مواعيد قادمة — {domain}",
             f"  اليوم: {res['today']}"]
    if not res["items"]:
        lines.append("\n📭 لا مواعيد معروفة: لم يُعثر "
                     "على تواريخ انتهاء أو نهاية دعم "
                     "قابلة للقراءة من المصادر العامة "
                     "لهذا النطاق في هذه الزيارة.")
    else:
        lines.append(f"\n📅 {len(res['items'])} موعداً "
                     "مرتباً بالأقرب:")
        for it in res["items"]:
            if it["date"] is None:
                lines.append(f"  ⛔ {it['label']}")
            elif it["ended"]:
                lines.append(
                    f"  ⛔ {it['date']} — انتهى منذ "
                    f"{-it['days']} يوماً: {it['label']}")
            elif it["days"] == 0:
                lines.append(
                    f"  🔴 {it['date']} — اليوم: "
                    f"{it['label']}")
            else:
                lines.append(
                    f"  ⏰ {it['date']} — بعد "
                    f"{it['days']} يوماً: {it['label']}")
    if res["failed"]:
        lines.append("\n⚠️ مصادر تعذّرت (لم تُخمَّن "
                     "تواريخها):")
        for name in res["failed"]:
            lines.append(f"  • {name}")
    lines.append("\nملاحظة الصدق: كل تاريخ هنا من "
                 "مصدره العام لحظة الطلب (RDAP لتسجيل "
                 "النطاق، قياس TLS فعلي للشهادات، "
                 "وendoflife.date لنهاية الدعم) — لا "
                 "تاريخ يُخمَّن: منتج لا يحمله المصدر أو "
                 "إصدار لا تُطابق دورته غائب بصمت، "
                 "والمصدر المتعذّر مسمّى أعلاه لا "
                 "مُصفَّر.")
    return "\n".join(lines)


# ===================== Fix plan (v12.45) =====================
# «🧾 خطة الإصلاح المرتبة»: a closing section of the
# /exposure report that re-orders the report's OWN
# scored findings (severity desc, then effort asc).
# Effort is a RULE-BASED ESTIMATE per finding category
# from this documented table — labelled «تقدير» on
# every row, never a measurement of anyone's team:
#   فوري  — revoke/rotate a leaked key or purge a
#           secret-bearing hostname: minutes, no
#           deployment judgement call.
#   سريع  — a configuration fix: close an exposed
#           file/bucket, claim or remove a dangling
#           record, set a header, renew/automate a
#           certificate, fix a DNS record.
#   متوسط — a content/process fix across systems:
#           mail authentication, archive removal
#           requests, rotating what GitHub indexed,
#           patching a known CVE, delisting.
#   مشروع — retirement work: killing a twin or a
#           zombie API generation, cleaning internal
#           names out of certificates — planning,
#           coordination, a project.
# Unknown categories default to «متوسط».

_FIX_EFFORT_BY_CATEGORY = {
    "secrets": "فوري", "hostnames": "فوري",
    "exposed": "سريع", "buckets": "سريع",
    "takeover": "سريع", "shadows": "سريع",
    "headers": "سريع", "tls": "سريع",
    "dnssec": "سريع", "dnsmx": "سريع",
    "errors": "سريع",
    "email": "متوسط", "archive": "متوسط",
    "undead": "متوسط", "ghleaks": "متوسط",
    "cve": "متوسط", "reputation": "متوسط",
    "apimap": "متوسط",
    "twins": "مشروع", "zombie": "مشروع",
    "certnames": "مشروع",
}
_FIX_EFFORT_DEFAULT = "متوسط"
_FIX_EFFORT_ORDER = {"فوري": 0, "سريع": 1, "متوسط": 2,
                     "مشروع": 3}
_FIX_PLAN_MAX = 30


def exposure_fix_plan(findings):
    """The scored findings (HIGH/MED/LOW only — INFO
    never enters a fix plan) re-ordered by (severity
    desc, effort asc, original order). Findings are
    never altered: each row is a fresh dict carrying
    the original fields plus the 'effort' estimate.
    Pure function."""
    rows = []
    for idx, f in enumerate(findings or []):
        if f.get("severity") not in (_SEV_HIGH, _SEV_MED,
                                     _SEV_LOW):
            continue
        effort = _FIX_EFFORT_BY_CATEGORY.get(
            f.get("category"), _FIX_EFFORT_DEFAULT)
        rows.append({
            "severity": f["severity"],
            "title": f["title"], "host": f["host"],
            "category": f["category"],
            "effort": effort, "_idx": idx})
    rows.sort(key=lambda r: (
        _SEV_RANK[r["severity"]],
        _FIX_EFFORT_ORDER[r["effort"]], r["_idx"]))
    for r in rows:
        r.pop("_idx", None)
    return rows


# ===================== Domain duel (v12.46) =====================
# /duel — «⚔️ مبارزة النطاقات»: TWO domains, one
# /exposure collect each (sequentially, each with
# its own standard soft budget), compared ONLY on
# what was actually measured: both scores side by
# side, a per-category table of scored-finding
# counts by severity from the collects' own
# structures, decisive-difference lines generated
# from those counts, and a verdict that names the
# better-postured domain ONLY on the measured
# categories — with the partial-data caveat whenever
# any component failed on either side. A side whose
# collect fails outright is reported as failed; no
# comparison is fabricated for it.

_DUEL_SEVS = (_SEV_HIGH, _SEV_MED, _SEV_LOW)


def _duel_counts(data):
    """{category: {severity: count}} over a collect's
    scored findings (INFO never counts in a duel)."""
    out = {}
    for f in (data or {}).get("findings") or []:
        if f.get("severity") not in _DUEL_SEVS:
            continue
        slot = out.setdefault(f["category"], {})
        slot[f["severity"]] = slot.get(f["severity"], 0) + 1
    return out


def _duel_total(counts_for_category):
    return sum(counts_for_category.values())


def duel_compare(a, b):
    """Pure comparison of two exposure_build results:
    {table, differences} — table rows for
    every category with at least one scored finding
    on either side, in the published category order;
    differences are factual lines generated from the
    counts; verdict names the higher score, or a tie.
    Partial-data caveats are attached by the caller
    (they live on the collects, not in the math)."""
    counts_a = _duel_counts(a)
    counts_b = _duel_counts(b)
    table = []
    for category in _EXPOSURE_CATEGORY_LABELS:
        ca = counts_a.get(category, {})
        cb = counts_b.get(category, {})
        if not ca and not cb:
            continue
        table.append({
            "category": category,
            "label": _EXPOSURE_CATEGORY_LABELS[category],
            "a": ca, "b": cb})
    differences = []
    for row in table:
        ta = _duel_total(row["a"])
        tb = _duel_total(row["b"])
        label = row["label"]
        if ta and not tb:
            differences.append(
                f"«{label}»: لدى {a['domain']} {ta} "
                f"نتيجة، و{b['domain']} نظيف فيها")
        elif tb and not ta:
            differences.append(
                f"«{label}»: لدى {b['domain']} {tb} "
                f"نتيجة، و{a['domain']} نظيف فيها")
        else:
            ha = row["a"].get(_SEV_HIGH, 0)
            hb = row["b"].get(_SEV_HIGH, 0)
            if ha != hb:
                differences.append(
                    f"«{label}»: نتائج عالية الخطورة "
                    f"{ha} لدى {a['domain']} مقابل "
                    f"{hb} لدى {b['domain']}")
    if a["score"] != b["score"]:
        better = a if a["score"] > b["score"] else b
        worse = b if better is a else a
        differences.append(
            f"الدرجة: {better['domain']} "
            f"{better['score']}/100 مقابل "
            f"{worse['domain']} {worse['score']}/100 "
            f"(فرق {abs(a['score'] - b['score'])} نقطة)")
    return {"table": table, "differences": differences}


def _duel_caveats(a, b):
    """Partial-data caveat lines: any failed component
    on either side, named — the verdict then holds
    ONLY for the completed components."""
    lines = []
    for data in (a, b):
        if data and data.get("failed_components"):
            names = "، ".join(
                c["label"] for c in data["failed_components"])
            lines.append(
                f"⚠️ لدى {data['domain']} مكوّنات تعذّرت "
                f"({names}) — الحكم على المكوّنات "
                "المكتملة فقط.")
    return lines


def duel_collect(domain_a, domain_b, deps=None,
                 build=None):
    """Run both collects: {a, b, errors} where a/b
    are exposure_build results or None, and errors
    maps 'a'/'b' to the failure message when that
    side's collect raised. Both sides are attempted
    independently — one side's failure never blocks
    the other's measurement."""
    if build is None:
        build = exposure_build
    out = {"a": None, "b": None, "errors": {}}
    for side, domain in (("a", domain_a), ("b", domain_b)):
        try:
            out[side] = build(domain, deps=deps)
        except Exception as exc:
            out["errors"][side] = (
                f"{type(exc).__name__}: {exc}")
    return out


def _duel_side_line(data):
    line = (f"درجة الانكشاف: {data['score']}/100 — "
            f"{_exposure_band(data['score'])}")
    if data.get("partial"):
        line += " (من المكوّنات المكتملة فقط)"
    return line


def _duel_counts_text(counts_for_category):
    parts = []
    for sev in _DUEL_SEVS:
        n = counts_for_category.get(sev, 0)
        if n:
            parts.append(f"{sev}×{n}")
    return " ".join(parts) if parts else "نظيف"


def duel_card_lookup(text_a, text_b, deps=None,
                     build=None):
    """Duel card: two collects, one honest comparison.
    A failed side is reported as failed with its
    error, the surviving side is summarized on its
    own, and NO verdict is fabricated."""
    domains = []
    for text in (text_a, text_b):
        raw = (text or "").strip()
        if raw.startswith(("http://", "https://")):
            raw = urllib.parse.urlparse(raw).hostname or ""
        try:
            domains.append(validate_host(raw))
        except ValueError as exc:
            return f"❌ {exc}"
    domain_a, domain_b = domains
    res = duel_collect(domain_a, domain_b, deps=deps,
                       build=build)
    a, b = res["a"], res["b"]
    lines = ["⚔️ مبارزة النطاقات",
             f"🅰️ {domain_a}",
             f"🅱️ {domain_b}"]
    if a is None or b is None:
        lines.append("\n❌ تعذّر إكمال المبارزة — جمع "
                     "أحد الطرفين فشل، فلا مقارنة "
                     "تُختلق:")
        for side, data, domain in (
                ("a", a, domain_a), ("b", b, domain_b)):
            if data is None:
                lines.append(
                    f"  • {domain}: فشل الجمع — "
                    f"{res['errors'].get(side, 'خطأ غير معروف')}")
            else:
                lines.append(
                    f"  • {domain}: اكتمل جمعه وحده — "
                    + _duel_side_line(data))
                scored = [f for f in data["findings"]
                          if f["severity"] in _DUEL_SEVS]
                lines.append(
                    f"    نتائج مسجّلة في المكوّنات "
                    f"المكتملة: {len(scored)}")
        lines.append("\nأعد المحاولة لاحقاً لإتمام "
                     "المقارنة — النتيجة الأحادية أعلاه "
                     "قياس حقيقي، لكنها ليست حكم مبارزة.")
        return "\n".join(lines)
    lines[1] = f"🅰️ {domain_a} — " + _duel_side_line(a)
    lines[2] = f"🅱️ {domain_b} — " + _duel_side_line(b)
    comp = duel_compare(a, b)
    lines.append("\n📊 مقارنة الفئات (نتائج مسجّلة "
                 "بالخطورة):")
    if not comp["table"]:
        lines.append("  لا نتائج مسجّلة لدى أيٍّ منهما "
                     "في المكوّنات المكتملة.")
    for row in comp["table"]:
        lines.append(
            f"  • {row['label']}: "
            f"{domain_a} {_duel_counts_text(row['a'])} "
            f"— {domain_b} {_duel_counts_text(row['b'])}")
    lines.append("\n🎯 الفروق الحاسمة:")
    if comp["differences"]:
        for diff in comp["differences"]:
            lines.append(f"  • {diff}")
    else:
        lines.append("  لا فروق حاسمة في الفئات "
                     "المقاسة.")
    caveats = _duel_caveats(a, b)
    lines.append("\n🏆 الحكم (على المقاس فقط):")
    if a["score"] == b["score"]:
        lines.append(
            f"🤝 تعادل على المقاس — الدرجتان "
            f"متساويتان ({a['score']}/100)؛ لا فائز "
            "يُعلن من فرق غير موجود.")
    else:
        better = a if a["score"] > b["score"] else b
        worse = b if better is a else a
        lines.append(
            f"{better['domain']} أفضل وضعاً على "
            f"المقاس: {better['score']}/100 مقابل "
            f"{worse['score']}/100.")
    lines.extend(caveats)
    lines.append("\nملاحظة الصدق: كل طرف قِيس بجمع "
                 "الانكشاف نفسه وبحدّه الزمني الليّن "
                 "المعتاد، والمقارنة على الفئات "
                 "المقاسة فقط كما هي في بنى الجمعين — "
                 "لا فئة تُخمَّن ولا فرق يُضخَّم، "
                 "والمكوّن المتعذّر يُبقي الحكم مشروطاً "
                 "كما هو موسوم أعلاه.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.47
# «اختبرني» (bot v12.47): a defensive-cyber quiz in the
# Training Corner family. A bundled bank of original
# multiple-choice questions across the academy's eight
# lesson domains — understanding and defense only, under
# the same content line as the academy: NO attack-
# execution questions, no tool syntax, nothing to run.
# A session is 10 questions drawn without repetition,
# answered by inline buttons; every answer reveals a
# one-line explanation and the running score, and the
# final card grades the run and points at the academy
# lessons behind the missed domains. The best score is
# stored through the training_progress adapter
# (game='quiz'), so it inherits D1 persistence when
# active; a cross-user leaderboard is NOT faked — the
# card says it arrives with the community features.

QUIZ_SESSION_LEN = 10

# domain -> (label, academy lesson index 1..8)
QUIZ_DOMAINS = {
    "phishing": ("التصيّد والهندسة الاجتماعية", 1),
    "passwords": ("كلمات المرور والتجزئة", 2),
    "sessions": ("بيانات الاعتماد والجلسات", 3),
    "network": ("الشبكة والتنصّت والرجل في الوسط", 4),
    "web": ("صلابة تطبيقات الويب", 5),
    "access": ("ضوابط الوصول", 6),
    "privilege": ("أقلّ الصلاحيات وتصعيدها", 7),
    "segmentation": ("تجزئة الشبكة والحركة الجانبية", 8),
}


def _quiz_q(domain, q, options, answer, why):
    return {"domain": domain, "q": q, "options": options,
            "answer": answer, "why": why}


QUIZ_BANK = [
    # ---- phishing (academy lesson 1) ----
    _quiz_q("phishing",
            "ما العلامة الأقوى على أن رسالة «تأكيد كلمة "
            "المرور» رسالة تصيّد؟",
            ["وصلت إلى بريدك الشخصي لا بريد العمل",
             "تطلب إدخال بياناتك عبر رابط داخل الرسالة "
             "نفسها وبلهجة استعجال",
             "تحمل شعار الشركة بشكل صحيح",
             "مكتوبة بلغة رسمية سليمة"],
            1,
            "الجهات الحقيقية لا تطلب كلمات المرور عبر "
            "رابط في رسالة؛ الاستعجال + الرابط توقيع "
            "التصيّد الكلاسيكي."),
    _quiz_q("phishing",
            "لماذا تقاوم مفاتيح المرور (Passkeys) التصيّد "
            "أكثر من رموز الرسائل النصية؟",
            ["لأنها أطول من الرموز",
             "لأنها تتغيّر كل دقيقة",
             "لأنها مرتبطة بالنطاق الحقيقي فلا تعمل في "
             "صفحة مقلّدة مهما أُتقنت",
             "لأنها تُرسل إلى بريدك"],
            2,
            "المصادقة بمفتاح المرور مربوطة بالنطاق "
            "الأصلي بمعيار FIDO2، فصفحة النطاق المقلّد "
            "لا تستطيع استخدامها."),
    _quiz_q("phishing",
            "كيف يساعدك مدير كلمات المرور نفسه ضد "
            "التصيّد؟",
            ["لا يقترح كلمة المرور إلا في النطاق "
             "المطابق حرفياً للنطاق المحفوظ",
             "يملأ كلمة المرور في أي موقع بسرعة",
             "يحجب المواقع المشبوهة من الإنترنت",
             "يترجم صفحات الدخول الأجنبية"],
            0,
            "المدير يطابق النطاق حرفياً؛ في النطاق "
            "المقلّد لن يقترح كلمتك، وهذا الصمت نفسه "
            "إنذار مبكر."),
    _quiz_q("phishing",
            "وصلتك رسالة من «مديرك» تطلب شراء بطاقات "
            "هدايا بسرّية تامة. التصرف الأصح؟",
            ["التنفيذ فوراً لأن المدير مستعجل",
             "الرد على الرسالة نفسها بسؤاله",
             "حذف كل رسائله القادمة",
             "التحقق من الطلب عبر قناة مستقلة أخرى قبل "
             "أي خطوة"],
            3,
            "طلبات المال غير المعتادة تُتحقق منها "
            "بقناة ثانية مستقلة (مكالمة أو لقاء) — "
            "السرّية والاستعجال علامتا احتيال تنفيذي."),
    _quiz_q("phishing",
            "نطاق مثل paypa1.com (رقم بدل حرف) مثال على:",
            ["تشفير قوي للنطاقات",
             "محاكاة بصرية لاسم نطاق معروف "
             "(typosquatting)",
             "خدمة اختصار روابط",
             "نطاق نسخ احتياطي رسمي"],
            1,
            "استبدال حرف برقم مشابه بصرياً يبني نطاقاً "
            "مقلّداً يخدع العين المتسرّعة."),
    _quiz_q("phishing",
            "شككت في رسالة وصلت إلى زملائك في العمل. "
            "أول خطوة صحيحة؟",
            ["فتح رابطها بحذر لاستكشافها",
             "إعادة إرسالها لكل الزملاء للتحذير",
             "الإبلاغ عنها لفريق الأمن بزرّ الإبلاغ في "
             "البريد",
             "حذف حساب بريدك نهائياً"],
            2,
            "بلاغ واحد سريع قد يكشف حملة كاملة؛ أما "
            "فتح الرابط أو إعادة الإرسال فينشران "
            "الخطر نفسه."),
    # ---- passwords (academy lesson 2) ----
    _quiz_q("passwords",
            "أي كلمات المرور التالية أقوى عملياً؟",
            ["اسمك وسنة ميلادك",
             "عبارة مرور من عدة كلمات عشوائية طويلة",
             "كلمة قاموسية يتبعها رقم واحد",
             "كلمة مرور حسابك الآخر نفسه"],
            1,
            "الطول والعشوائية معاً: عبارة مرور طويلة "
            "تقاوم القواميس وقواعد التحوير، وسهلة "
            "التذكّر نسبياً."),
    _quiz_q("passwords",
            "لماذا إعادة استخدام كلمة المرور نفسها في "
            "كل حساباتك خطرة جداً؟",
            ["لأن المواقع تبطئ عندها",
             "لأنها تُنسى بسرعة",
             "لأن اختراق موقع واحد يسلّم المهاجم مفتاح "
             "حساباتك الأخرى (حشو بيانات الاعتماد)",
             "لأنها تخالف شروط الاستخدام فقط"],
            2,
            "أزواج البريد وكلمات المرور المسرّبة "
            "تُجرَّب كما هي على خدمات أخرى — كلمة "
            "واحدة مكررة تسقط كل شيء."),
    _quiz_q("passwords",
            "ما فائدة خوارزميات التجزئة البطيئة "
            "المملّحة (bcrypt وArgon2) لمن يحفظ كلمات "
            "المرور؟",
            ["تجعل كل محاولة كسر مكلفة فتُبطئ الكسر "
             "خارج الخط بشكل جذري",
             "تشفّر قاعدة البيانات كلها",
             "تمنع سرقة قاعدة البيانات أصلاً",
             "تخفي أسماء المستخدمين"],
            0,
            "الكسر خارج الخط صامت وسريع بالتجزئات "
            "السريعة؛ البطء المقصود + ملح فريد لكل "
            "كلمة يجعلان التخمين الجماعي غير مجدٍ."),
    _quiz_q("passwords",
            "«رشّ كلمات المرور» يتجاوز أقفال الحماية "
            "لأنه:",
            ["يستخدم أجهزة أسرع من الخادم",
             "يخترق قاعدة البيانات مباشرة",
             "لا يحتاج كلمات مرور أصلاً",
             "يجرّب كلمة شائعة واحدة على حسابات كثيرة "
             "فلا تتراكم محاولات فاشلة على حساب واحد"],
            3,
            "محاولة واحدة لكل حساب لا تطلق عدّادات "
            "القفل، بينما تجد دائماً من اختار الكلمة "
            "الشائعة نفسها."),
    _quiz_q("passwords",
            "أقوى وسائل المصادقة الثنائية التالية:",
            ["رموز الرسائل النصية SMS",
             "مفتاح أمان عتادي بمعيار FIDO2",
             "الأسئلة السرية",
             "رمز يُرسل إلى البريد نفسه"],
            1,
            "المفتاح العتادي يربط المصادقة بالنطاق "
            "والجهاز، ويقاوم التصيّد والاعتراض معاً."),
    _quiz_q("passwords",
            "علمت أن كلمة مرورك ظهرت في تسريب معلن. "
            "أول إجراء؟",
            ["الانتظار لترى إن حدث شيء",
             "تغيير كلمة المرور في ذلك الموقع فقط",
             "تغييرها فوراً في كل مكان استُخدمت فيه "
             "وتفعيل المصادقة الثنائية",
             "حذف بريدك الإلكتروني"],
            2,
            "الكلمة المسرّبة تُجرَّب على خدمات أخرى "
            "خلال ساعات؛ التغيير الشامل + الثنائية "
            "يقطعان الطريق."),
    # ---- sessions (academy lesson 3) ----
    _quiz_q("sessions",
            "«اختطاف الجلسة» يعني بدقة:",
            ["تخمين كلمة مرورك بعد محاولات كثيرة",
             "سرقة رمز/ملف تعريف جلستك فينتحل المهاجم "
             "حسابك دون معرفة كلمة المرور",
             "إغلاق حسابك من الإدارة",
             "نسيانك تسجيل الخروج"],
            1,
            "الجلسة المفتوحة بعد الدخول تُثبت هويتك "
            "برمزها؛ من يسرقه يصبح «أنت» حتى انتهائها."),
    _quiz_q("sessions",
            "في التصيّد المتقدم بوسيط عكسي، ما الذي "
            "يُسرق فعلياً ويتجاوز رموز المصادقة "
            "الثنائية؟",
            ["كلمة المرور وحدها",
             "رقم هاتفك",
             "اسم المستخدم فقط",
             "ملفات تعريف الجلسة بعد إتمامك المصادقة "
             "الحقيقية"],
            3,
            "الوسيط يمرّر دخولك الحقيقي ثم يلتقط "
            "الجلسة الناتجة — لهذا تقاومه مفاتيح "
            "المرور المرتبطة بالنطاق."),
    _quiz_q("sessions",
            "علم HttpOnly في ملف تعريف ارتباط الجلسة "
            "يمنع:",
            ["إرسال الكوكيز عبر HTTP",
             "قراءة الكوكيز بسكربتات داخل الصفحة، "
             "فيخفف سرقتها عبر ثغرات XSS",
             "انتهاء الجلسة تلقائياً",
             "تتبّع الإعلانات فقط"],
            1,
            "HttpOnly يحجب الكوكيز عن JavaScript؛ "
            "يبقى النقل الآمن من عمل Secure وHTTPS."),
    _quiz_q("sessions",
            "استخدمت جهازاً عاماً ودخلت حسابك. أهم "
            "خطوة عند الانتهاء؟",
            ["مسح سجلّ المتصفح فقط",
             "إغلاق تبويب المتصفح",
             "ترك الحساب مفتوحاً لزميلك",
             "تسجيل الخروج صراحة حتى تُبطل الجلسة على "
             "الخادم"],
            3,
            "إغلاق النافذة لا يُبطل الجلسة دائماً؛ "
            "تسجيل الخروج هو ما ينهيها عند الخادم."),
    _quiz_q("sessions",
            "لماذا تُبطل الخدمات الجيدة كل جلساتك عند "
            "تغيير كلمة المرور؟",
            ["لتوفير مساحة الخادم",
             "لإجبارك على حفظ الكلمة الجديدة",
             "لقطع أي جلسة مسروقة قائمة لا تعلم بها",
             "لأسباب تسويقية"],
            2,
            "تغيير الكلمة لا يطرد من دخل أصلاً برمز "
            "جلسة مسروق؛ الإبطال الشامل يغلق هذا "
            "الباب."),
    _quiz_q("sessions",
            "سمة SameSite الصارمة في كوكيز الجلسة "
            "تخفف أساساً:",
            ["هجمات تزوير الطلبات عبر المواقع (CSRF) "
             "لأن المتصفح يقيّد إرسال الكوكيز مع "
             "طلبات من مواقع أخرى",
             "التنصّت على الشبكة",
             "كسر التجزئات",
             "هجمات حجب الخدمة"],
            0,
            "SameSite يمنع مرافقة كوكيزك لطلبات "
            "مفبركة من مواقع غريبة — طبقة ضد CSRF لا "
            "بديل عن رموز الحماية."),
    # ---- network (academy lesson 4) ----
    _quiz_q("network",
            "على شبكة Wi-Fi عامة في مقهى، ما الذي "
            "يحميك عملياً من «الرجل في الوسط»؟",
            ["إخفاء اسم الشبكة",
             "استخدام VPN موثوق والاقتصار على مواقع "
             "HTTPS",
             "تقليل سطوع الشاشة",
             "اختيار الشبكة الأقوى إشارة"],
            1,
            "VPN يشفّر مسارك عبر الشبكة المحلية "
            "المعادية، وHTTPS يشفّر المحتوى حتى "
            "وجهته."),
    _quiz_q("network",
            "ظهر لك تحذير شهادة TLS في المتصفح عند "
            "دخول موقع مصرفي. التصرف الصحيح؟",
            ["تجاوز التحذير إن كنت مستعجلاً",
             "إعادة المحاولة حتى يختفي",
             "عدم التجاوز أبداً: قد يكون اعتراضاً أو "
             "خللاً خطيراً، والتحقق من قناة أخرى",
             "إدخال بياناتك بحذر أكبر"],
            2,
            "تحذير الشهادة يعني أن هوية الخادم لم "
            "تُثبت؛ تجاوزه يلغي حماية التشفير كلها."),
    _quiz_q("network",
            "ترويسة HSTS تجبر المتصفح على:",
            ["حذف الكوكيز عند الإغلاق",
             "التعامل مع النطاق عبر HTTPS فقط دائماً "
             "ومنع الرجوع إلى HTTP",
             "تسريع تحميل الصور",
             "حجب الإعلانات"],
            1,
            "HSTS يغلق نافذة أول اتصال غير المشفّر "
            "التي يستغلها الاعتراض لخفض التشفير."),
    _quiz_q("network",
            "ماذا يحققه DNS-over-HTTPS (DoH) فعلياً؟",
            ["يخفي وجهاتك عن مزوّد الإنترنت تماماً",
             "يشفّر محتوى المواقع",
             "يمنع اختراق حساباتك",
             "يشفّر استعلامات DNS نفسها فلا تُقرأ أو "
             "تُلاعَب على الشبكة المحلية"],
            3,
            "DoH يحمي الاستعلام من التنصّت المحلي؛ "
            "يبقى عنوان IP للوجهة مرئياً للشبكة، فلا "
            "يُسوَّق كإخفاء كامل."),
    _quiz_q("network",
            "شبكة Wi-Fi باسم يكاد يطابق اسم شبكة "
            "الفندق الرسمية («توأم شرير»). الدفاع "
            "الأصح؟",
            ["الاتصال بالأقوى إشارة منهما",
             "التأكد من الاسم الدقيق من الاستقبال "
             "واستخدام VPN وتجنّب الحسابات الحساسة",
             "الاتصال بكلتيهما للمقارنة",
             "إيقاف جدار الحماية"],
            1,
            "التوأم الشرير نقطة وصول للمهاجم نفسه؛ "
            "التحقق البشري + VPN يفرغان حيلته."),
    _quiz_q("network",
            "لماذا يصعب على المدافع «رؤية» التنصّت "
            "السلبي مباشرة؟",
            ["لأنه يحدث ليلاً فقط",
             "لأنه يحتاج أجهزة غالية",
             "لأنه لا يغيّر حركة البيانات ولا يترك "
             "أثراً فيها؛ يُستدل عليه بمؤشرات جانبية "
             "كشهادات غريبة",
             "لأن القانون يمنع رصده"],
            2,
            "المتنصّت السلبي نسخة صامتة؛ الدفاع "
            "الحقيقي هو التشفير الذي يجعل التنصّت "
            "بلا قيمة."),
    # ---- web (academy lesson 5) ----
    _quiz_q("web",
            "الدفاع الجذري ضد حقن SQL هو:",
            ["تصفية كلمات مثل SELECT من الإدخال",
             "إخفاء رسائل أخطاء قاعدة البيانات",
             "الاستعلامات ذات المعاملات "
             "(parameterized queries) التي تفصل الكود "
             "عن البيانات",
             "تغيير اسم قاعدة البيانات"],
            2,
            "حين تُرسل البيانات كقيم لا كجزء من نص "
            "الاستعلام، لا تستطيع أن تتحول إلى أوامر "
            "مهما احتوت."),
    _quiz_q("web",
            "الدفاع الأساسي ضد ثغرات XSS هو:",
            ["ترميز المخرجات بحسب سياق عرضها + سياسة "
             "CSP مقيدة",
             "منع المستخدمين من كتابة التعليقات",
             "استخدام خط أكبر في الصفحة",
             "تشفير قاعدة البيانات"],
            0,
            "الترميز السياقي يجعل إدخال المستخدم "
            "نصاً يُعرض لا كوداً يُنفَّذ، وCSP طبقة "
            "احتواء ثانية."),
    _quiz_q("web",
            "ما وظيفة ترويسة Content-Security-Policy؟",
            ["ضغط صفحات الموقع",
             "تحديد مصادر السكربتات والمحتوى التي "
             "تثق بها الصفحة فتُحتوى آثار أي حقن",
             "منع محركات البحث من الأرشفة",
             "تشفير الكوكيز"],
            1,
            "CSP قائمة ثقة للمصادر: حتى لو تسلّل كود "
            "غريب، يرفض المتصفح تشغيله من مصدر غير "
            "مصرّح."),
    _quiz_q("web",
            "رفع ملفات آمن في موقعك يتطلب أساساً:",
            ["الاكتفاء بفحص امتداد الملف",
             "تخزين الملفات في مجلد الصور نفسه",
             "إعادة تسمية الملف باسم عشوائي فقط",
             "التحقق من النوع والمحتوى الفعليين "
             "وتخزيناً بلا صلاحية تنفيذ وخارج مسار "
             "التنفيذ"],
            3,
            "الامتداد يُزوَّر بسهولة؛ المحتوى الفعلي "
            "ومنع التنفيذ هما الحاجز الحقيقي."),
    _quiz_q("web",
            "لماذا تُعدّ صفحات الخطأ المفصّلة "
            "(تتبّعات الاستثناء) للمستخدم خطراً؟",
            ["لأنها بطيئة التحميل",
             "لأنها تسرّب بنية داخلية (مسارات وأطر "
             "وإصدارات) ترسم للمهاجم خريطة",
             "لأنها تخيف المستخدمين فقط",
             "لأنها تستهلك مساحة القرص"],
            1,
            "التفاصيل مكانها سجلّات الخادم الداخلية؛ "
            "للمستخدم رسالة عامة برقم مرجعي."),
    _quiz_q("web",
            "أغلب اختراقات المواقع تستغل فعلياً:",
            ["ثغرات صفرية لا يعرفها أحد",
             "أخطاء فيزيائية في الخوادم",
             "ثغرات معروفة صدرت إصلاحاتها منذ زمن ولم "
             "تُطبَّق (مكوّنات قديمة)",
             "ضعف كلمات مرور الزوّار"],
            2,
            "لهذا تُعدّ مواكبة التحديثات ومتابعة "
            "قوائم المستغَلة فعلياً (KEV) أعلى عائد "
            "دفاعي."),
    # ---- access (academy lesson 6) ----
    _quiz_q("access",
            "ثغرة «مرجع كائن غير آمن» (IDOR/BOLA) "
            "تعني:",
            ["بطء قاعدة البيانات",
             "الوصول إلى بيانات مستخدم آخر بتغيير "
             "معرّف في الطلب لغياب فحص التخويل على "
             "الخادم",
             "نسيان كلمة المرور",
             "تشفير ضعيف للاتصال"],
            1,
            "المصادقة أثبتت من أنت، لكن لا أحد تحقق "
            "أن هذا الكائن لك أنت — هنا يسكن الخلل."),
    _quiz_q("access",
            "الدفاع الصحيح ضد تجاوز ضوابط الوصول:",
            ["إخفاء روابط الصفحات الحساسة من الواجهة",
             "أسماء صفحات يصعب تخمينها",
             "فحص التخويل على الخادم لكل طلب ولكل "
             "كائن يُطلب",
             "الاعتماد على تسجيل الدخول وحده"],
            2,
            "إخفاء الرابط ليس حماية؛ الخادم وحده "
            "يقرر لكل طلب: هل لهذا المستخدم حقّ هذا "
            "الكائن؟"),
    _quiz_q("access",
            "مبدأ «الرفض افتراضياً» في ضوابط الوصول "
            "يعني:",
            ["رفض كل المستخدمين الجدد",
             "كل ما لم يُسمح به صراحة فهو ممنوع، لا "
             "العكس",
             "رفض الطلبات الليلية",
             "إغلاق الموقع عند الشك"],
            1,
            "القائمة البيضاء للصلاحيات أأمن من مطاردة "
            "الممنوعات واحداً واحداً."),
    _quiz_q("access",
            "قبل خادمُ تطبيقٍ رمزَ JWT عدّل فيه "
            "المستخدم دوره إلى «مسؤول». أين الخلل؟",
            ["الرمز طويل جداً",
             "المستخدم ذكي أكثر من اللازم",
             "الخادم لم يتحقق من توقيع الرمز وصلاحيته "
             "على جانبه ووثق بادّعاء العميل",
             "المتصفح قديم"],
            2,
            "ادّعاءات العميل لا تُصدَّق إلا بعد تحقق "
            "الخادم من التوقيع والمُصدِر والانتهاء."),
    _quiz_q("access",
            "انتقل موظف إلى قسم آخر وبقيت صلاحياته "
            "القديمة. الخطر يسمى:",
            ["تراكم الصلاحيات — مراجعة دورية وإزالة "
             "ما لم يعد لازماً هو العلاج",
             "تكرار البيانات",
             "ازدحام الشبكة",
             "تقادم العتاد"],
            0,
            "الصلاحيات تُراجَع مع كل انتقال وتُسحب "
             "الزائدة؛ الفائض الصامت هو سطح هجوم "
             "متنامٍ."),
    _quiz_q("access",
            "لماذا لا تكفي حماية صفحة الإدارة بكلمة "
            "مرور قوية وحدها؟",
            ["لأن كلمات المرور تُنسى",
             "لأن الصفحة نفسها مكشوفة للعالم: الأصح "
             "تقييد الوصول شبكياً (VPN/قائمة عناوين) "
             "+ مصادقة ثنائية + التخويل على الخادم",
             "لأن المسؤولين قليلون",
             "لأنها تحتاج ألواناً أوضح"],
            1,
            "الدفاع طبقات: تقليل من يصل إلى الباب "
             "أصلاً، ثم باب قوي، ثم تحقق خلف الباب."),
    # ---- privilege (academy lesson 7) ----
    _quiz_q("privilege",
            "مبدأ «أقلّ الصلاحيات» يقول:",
            ["كل حساب بأعلى صلاحية لتسهيل العمل",
             "كل حساب وخدمة بأدنى صلاحية لازمة "
             "لعملهما فقط",
             "صلاحية واحدة مشتركة للفريق كله",
             "لا صلاحيات لأحد أبداً"],
            1,
            "حين يُخترق حساب محدود، يقف الضرر عند حدّ "
            "صلاحيته؛ الفائض هو ما يحوّل حادثاً إلى "
            "كارثة."),
    _quiz_q("privilege",
            "أخطر ما في العمل اليومي الدائم بحساب "
            "مسؤول (root/admin):",
            ["بطء تسجيل الدخول",
             "كثرة النوافذ المنبثقة",
             "أي خطأ أو برمجية خبيثة تصيبك ترث "
             "صلاحياتك الكاملة فوراً",
             "استهلاك البطارية"],
            2,
            "الصلاحية الدائمة العالية تجعل كل إصابة "
            "إصابةً قصوى؛ الارتقاء المؤقت عند الحاجة "
            "فقط هو النمط الآمن."),
    _quiz_q("privilege",
            "أي إجراء يخفف تصعيد الصلاحيات أكثر من "
            "غيره؟",
            ["تصحيح الثغرات بسرعة وتقليل الحسابات "
             "المميزة ومراقبة أوامر الارتقاء",
             "تغيير خلفية سطح المكتب",
             "إطالة كلمات المرور فقط",
             "إخفاء أسماء الخوادم"],
            0,
            "التصعيد يحتاج عادة ثغرة أو صلاحية "
             "زائدة؛ سدّ الثغرات وتقليص المميز "
             "ومراقبته يضيّق الطريق من ثلاث جهات."),
    _quiz_q("privilege",
            "خدمة ويب تعمل بحساب نظامي محدود بدل "
             "root. إن اختُرقت الخدمة:",
            ["لا يتغير شيء",
             "يتوقف الإنترنت كله",
             "يحصل المهاجم على الخادم كاملاً حتماً",
             "يبقى أثره محصوراً بحدود ذلك الحساب حتى "
             "يجد طريق تصعيد منفصلاً يُرصد ويُسدّ"],
            3,
            "حاجز الصلاحيات يشتري الوقت والرصد: "
             "الاختراق الأول ليس نهاية القصة إن لم "
             "يكن الحساب ملكاً على الجهاز."),
    _quiz_q("privilege",
            "رموز وصول واسعة الصلاحيات وطويلة العمر "
             "مضمّنة في كود التطبيق. التقييم الصحيح؟",
            ["ممارسة مريحة وآمنة",
             "خطر: الأصح رموز قصيرة العمر ومحدودة "
             "النطاق تُدار خارج الكود",
             "مطلوبة لعمل التطبيق",
             "تُخفي هوية التطبيق"],
            1,
            "رمز مسرّب من الكود يعيش طويلاً ويفتح "
             "كثيراً؛ قصر العمر وضيق النطاق يحدّان "
             "قيمة أي تسريب."),
    _quiz_q("privilege",
            "«فصل المهام» — من يطلب الدفع غير من "
             "يعتمده — مثال على:",
            ["بطء إداري مقصود",
             "توزيع ألوان الشاشات",
             "ضابط وصول يمنع أن يكمل شخص واحد عملية "
             "حساسة وحده (احتيالاً أو خطأ)",
             "سياسة إجازات"],
            2,
            "تقسيم الخطوات الحساسة على أكثر من شخص "
             "يجعل التواطؤ أو الخطأ الفردي شرطاً "
             "للضرر بدل أن يكفي أحدهما."),
    # ---- segmentation (academy lesson 8) ----
    _quiz_q("segmentation",
            "تجزئة الشبكة (Segmentation) تحدّ أساساً "
            "من:",
            ["سرعة الإنترنت",
             "الحركة الجانبية: تنقّل المهاجم من أول "
             "جهاز مخترق إلى بقية الأجهزة",
             "عدد الموظفين",
             "حجم النسخ الاحتياطية"],
            1,
            "حواجز داخلية بقوائم سماح تجعل اختراق "
             "جهاز واحد حادثاً محلياً لا مفتاحاً "
             "للمنظومة كلها."),
    _quiz_q("segmentation",
            "في شبكة «مسطّحة» واحدة بلا تجزئة، جهاز "
             "مخترق واحد يعني:",
            ["لا خطر على البقية",
             "إعادة تشغيل الشبكة فقط",
             "وصولاً محتملاً إلى كل جهاز وخدمة لأنه "
             "لا حواجز داخلية",
             "بطءاً مؤقتاً"],
            2,
            "التسطيح يلغي الدفاع بالعمق: أول اختراق "
             "يصبح اختراق الكل تقريباً."),
    _quiz_q("segmentation",
            "رصد الحركة الجانبية يعتمد أساساً على:",
            ["لون كابلات الشبكة",
             "سجلّات المصادقة والاتصالات الداخلية غير "
             "المعتادة بين الأجهزة",
             "شكاوى بطء الإنترنت",
             "عدد الطابعات"],
            1,
            "التنقّل الداخلي يترك آثاراً في السجلّات: "
             "دخولات من أجهزة لا تدخل عادة، وفي أوقات "
             "غريبة."),
    _quiz_q("segmentation",
            "اتصالات مشفّرة صادرة منتظمة من جهاز "
             "داخلي إلى خادم غريب لا يعرفه أحد قد "
             "تكون:",
            ["تحديث نظام عادي دائماً",
             "قناة تحكّم أو تسريب بيانات — تُرصد "
             "بالوجهات والحجوم والأوقات غير المعتادة",
             "خطأ في الكابل",
             "خدمة نسخ احتياطي سحابية حتماً"],
            1,
            "حركة الخروج غير المفسَّرة علامة كلاسيكية "
             "تستحق التحقق، وسياسة خروج مقيدة تمنع "
             "أكثرها أصلاً."),
    _quiz_q("segmentation",
            "«سياسة خروج مقيدة» (Egress Filtering) "
            "تعني:",
            ["منع الموظفين من الخروج مبكراً",
             "الأجهزة الداخلية لا تتصل خارجاً إلا "
             "بوجهات مصرّح بها لعملها",
             "إغلاق الإنترنت ليلاً",
             "تشفير البريد الصادر فقط"],
            1,
            "كما تُقيَّد حركة الدخول، تُقيَّد حركة "
             "الخروج: خادم لا يحتاج إلا تحديثاته لا "
             "يتصل بعناوين عشوائية."),
    _quiz_q("segmentation",
            "أين يجب أن يعيش خادم النسخ الاحتياطية "
            "ليصمد أمام هجوم فدية ضرب الإنتاج؟",
            ["في المقطع نفسه وبنفس حسابات الإنتاج",
             "على حاسوب المدير الشخصي",
             "في مقطع معزول باعتماد مستقل حتى لا "
             "يُمحى مع الإنتاج في الضربة نفسها",
             "على قرص خارجي موصول دائماً بالإنتاج"],
            2,
            "نسخة يصلها المهاجم بصلاحيات الإنتاج "
             "تُشفَّر معه؛ العزل والاعتماد المستقل "
             "وفصل النسخ هو ما يبقي خط الرجوع حياً."),
]

QUIZ_INTRO = (
    "🎓 اختبرني: اختبار دفاعي من 10 أسئلة تُسحب "
    "عشوائياً من بنك أسئلة البوت (48 سؤالاً) عبر "
    "مواضيع منهج الفهم والحماية الثمانية — تصيّد "
    "وكلمات مرور وجلسات وشبكات وويب ووصول وصلاحيات "
    "وتجزئة. أجب بأزرار الخيارات؛ بعد كل إجابة يظهر "
    "التصحيح وشرح من سطر، وفي النهاية درجتك "
    "والدروس التي تستحق مراجعتها.\nأسئلة فهم "
    "وحماية فقط — لا تنفيذ ولا أدوات هجوم، كبقية "
    "ركن التدريب.")


def quiz_grade(score):
    """Published grade words for a 0..10 quiz score."""
    if score >= 9:
        return "🏆 ممتاز — جاهزية دفاعية عالية"
    if score >= 7:
        return "🌟 جيد جداً"
    if score >= 5:
        return "👍 جيد"
    if score >= 3:
        return "📈 يحتاج مراجعة مركّزة"
    return "🌱 بداية الطريق — المنهج ينتظرك"


def quiz_draw(rng=None):
    """10 distinct bank indices, drawn without
    repetition. rng is injectable for tests/proofs."""
    rng = rng or random
    return rng.sample(range(len(QUIZ_BANK)),
                      QUIZ_SESSION_LEN)


def _quiz_question_text(sess):
    pos = sess["pos"]
    item = QUIZ_BANK[sess["order"][pos]]
    label = QUIZ_DOMAINS[item["domain"]][0]
    return (f"🎓 اختبرني — السؤال {pos + 1} من "
            f"{QUIZ_SESSION_LEN}\n"
            f"🏷️ الموضوع: {label}\n\n{item['q']}")


def _quiz_question_kb(sess):
    pos = sess["pos"]
    item = QUIZ_BANK[sess["order"][pos]]
    rows = [[(opt, f"quiz_ans:{pos}:{i}")]
            for i, opt in enumerate(item["options"])]
    rows.append([("🚪 إنهاء الاختبار", "quiz_quit")])
    return kb(rows)


def quiz_start(chat_id, user_id, order=None, rng=None):
    """Open a session in the chat state -> (text, kb)
    of the first question, prefixed by the intro."""
    if order is None:
        order = quiz_draw(rng)
    sess = {"order": list(order), "pos": 0, "score": 0,
            "missed": []}
    STATE[chat_id] = {"step": "quiz_active", "quiz": sess}
    best = training_get_level(user_id, "quiz")
    intro = QUIZ_INTRO
    if best:
        intro += (f"\n🏅 أفضل نتيجة سابقة لك: {best} "
                  f"من {QUIZ_SESSION_LEN}.")
    return intro + "\n\n" + _quiz_question_text(sess), \
        _quiz_question_kb(sess)


def _quiz_final(sess, user_id):
    """Final verdict card: score, grade, best score
    (stored through the training adapter), and the
    study pointers derived from the missed domains —
    each pointing at its academy lesson. The card
    states plainly that no cross-user leaderboard
    exists yet."""
    score = sess["score"]
    best = training_set_level(
        user_id, max(training_get_level(user_id, "quiz"),
                     score), "quiz")
    lines = ["🎓 اختبرني — النتيجة النهائية",
             f"درجتك: {score} من {QUIZ_SESSION_LEN}",
             f"التقدير: {quiz_grade(score)}",
             f"🏅 أفضل نتيجة لك: {best} من "
             f"{QUIZ_SESSION_LEN}"]
    missed = []
    for domain in sess["missed"]:
        if domain not in missed:
            missed.append(domain)
    if missed:
        lines.append("\n📚 مواضيع تستحق المراجعة "
                     "(منهج الفهم والحماية):")
        for domain in sorted(
                missed,
                key=lambda d: QUIZ_DOMAINS[d][1]):
            label, lesson = QUIZ_DOMAINS[domain]
            title = ACADEMY_LESSONS[lesson - 1]["title"]
            lines.append(f"  • {label} — الدرس "
                         f"{lesson}: {title}")
    else:
        lines.append("\n🎉 لا مواضيع للمراجعة — كل "
                     "إجاباتك صحيحة.")
    lines.append("\nملاحظة الصدق: نتيجتك محفوظة "
                 "كأفضل نتيجة لك في سجلّ تقدّمك "
                 "وحده. لوحة صدارة بين المستخدمين "
                 "تأتي مع مزايا المجتمع لاحقاً — لا "
                 "تُعرض هنا أرقام لا توجد.")
    return "\n".join(lines)


def quiz_answer(chat_id, user_id, pos, opt):
    """One answer tap -> (text, kb). A stale tap (old
    question's button) re-serves the CURRENT question
    instead of scoring twice. The last answer ends
    the session and returns the final card."""
    state = STATE.get(chat_id) or {}
    sess = state.get("quiz")
    if state.get("step") != "quiz_active" or not sess:
        return ("⏰ لا جلسة اختبار جارية الآن — ابدأ "
                "من «🎓 اختبرني» في ركن التدريب.",
                training_kb())
    if pos != sess["pos"]:
        return ("⌛ هذا الزر من سؤال سابق وقد تجاوزته "
                "— إليك السؤال الحالي كما هو:\n\n"
                + _quiz_question_text(sess),
                _quiz_question_kb(sess))
    item = QUIZ_BANK[sess["order"][pos]]
    correct = (opt == item["answer"])
    if correct:
        sess["score"] += 1
        head = "✅ صحيح!"
    else:
        sess["missed"].append(item["domain"])
        head = (f"❌ ليست الصحيحة — الإجابة الصحيحة: "
                f"«{item['options'][item['answer']]}»")
    feedback = (f"{head}\n💡 {item['why']}\n"
                f"النتيجة حتى الآن: {sess['score']} من "
                f"{pos + 1}")
    sess["pos"] += 1
    if sess["pos"] >= len(sess["order"]):
        STATE.pop(chat_id, None)
        return _quiz_final(sess, user_id), training_kb()
    return (feedback + "\n\n" + _quiz_question_text(sess),
            _quiz_question_kb(sess))


# ---------------------------------------------------------------- v12.48
# «صيّاد الانتحال» (bot v12.48): a one-shot lookalike
# census for the owner's own brand/domain, from
# PUBLIC records only. Candidate names are generated
# from the registrable label by published mutation
# rules (single-char deletion, duplication, adjacent
# transposition, common visual substitutions o/0,
# l/1, i/1, a/4, e/3, s/5 and rn<->m, hyphen
# insertion), plus the same label under a documented
# TLD set, plus support-flavoured suffixes under
# .com — capped at 120 candidates, the overflow
# counted and declared «لم يُعايَن». EXISTENCE only
# is checked: a candidate exists when crt.sh holds
# any certificate for it (via one substring query
# for the label) or when a single A query resolves
# it (CNAMEs surface inside A answers). No candidate
# is ever fetched, visited, or interacted with.
# A second list shows other names in crt.sh that
# merely CONTAIN the label (bounded display). The
# card's framing is fixed: existence is not proven
# impersonation — these are names to watch and
# verify, with the standard remedies named as
# information (registrar abuse report, UDRP).

_IMPERSONATE_TLDS = ("com", "net", "org", "io", "co",
                     "app", "xyz", "top", "click")
_IMPERSONATE_SUFFIXES = ("-support", "-help",
                         "-secure", "-login", "-verify")
_IMPERSONATE_MAX_CANDIDATES = 120
_IMPERSONATE_MAX_SUBSTRING = 30
_IMPERSONATE_SUBS = {"o": "0", "0": "o", "l": "1",
                     "1": "l", "i": "1", "a": "4",
                     "e": "3", "s": "5"}
_IMPERSONATE_KIND_LABELS = {
    "tld": "نفس الاسم بامتداد آخر",
    "suffix": "لاحقة دعم/أمان على .com",
    "mutation": "تحوير حرفي من الاسم",
    "substring": "اسم يحمل الوسم في سجلّات الشهادات"}

IMPERSONATE_PROMPT = (
    "🎭 صيّاد الانتحال: أرسل نطاقك أو اسم علامتك "
    "(مثال: example.com) وسأبني قائمة أسماء مشابهة "
    "بقواعد تحوير معلنة (حذف/تكرار/قلب حرف، بدائل "
    "بصرية مثل o/0 وl/1، شرطات، امتدادات أخرى، "
    "ولواحق دعم/أمان) حتى 120 مرشّحاً، وأتحقق من "
    "وجودها فقط — شهادة في سجلّات الشفافية أو حلّ "
    "في DNS — دون زيارة أيٍّ منها أو لمسه.\nالوجود "
    "ليس إثبات انتحال: النتائج أسماء للمراقبة "
    "والتحقق، وخطوات الاعتراض المعتادة مذكورة في "
    "البطاقة كمعلومة.")


def impersonate_parse(text):
    """Brand/domain input -> (domain, label, tld).
    A bare label (no dot) is measured against .com
    as its home TLD. Raises ValueError (Arabic)."""
    raw = (text or "").strip().lower()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or ""
    raw = raw.rstrip(".")
    if "/" in raw:
        raw = raw.split("/", 1)[0]
    if "." in raw:
        domain = validate_host(raw)
        parts = domain.split(".")
        return domain, parts[-2], parts[-1]
    label = raw
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,30}", label) \
            or label.endswith("-"):
        raise ValueError(
            "اسم العلامة يجب أن يكون حروفاً لاتينية "
            "وأرقاماً وشرطات (2–31 حرفاً)، أو أرسل "
            "النطاق الكامل مثل example.com")
    return f"{label}.com", label, "com"


def impersonate_mutations(label):
    """All documented single-step mutations of the
    label, in rule order, deduplicated, the label
    itself excluded."""
    out = []
    seen = {label}

    def add(m):
        if m and m != label and m not in seen \
                and len(m) >= 2:
            seen.add(m)
            out.append(m)

    n = len(label)
    for i in range(n):                      # deletion
        add(label[:i] + label[i + 1:])
    for i in range(n):                      # duplication
        add(label[:i] + label[i] + label[i:])
    for i in range(n - 1):                  # transposition
        add(label[:i] + label[i + 1] + label[i]
            + label[i + 2:])
    for i, ch in enumerate(label):          # substitutions
        if ch in _IMPERSONATE_SUBS:
            add(label[:i] + _IMPERSONATE_SUBS[ch]
                + label[i + 1:])
    idx = 0                                 # rn -> m
    while True:
        j = label.find("rn", idx)
        if j < 0:
            break
        add(label[:j] + "m" + label[j + 2:])
        idx = j + 1
    idx = 0                                 # m -> rn
    while True:
        j = label.find("m", idx)
        if j < 0:
            break
        add(label[:j] + "rn" + label[j + 1:])
        idx = j + 1
    for i in range(1, n):                   # hyphen insertion
        add(label[:i] + "-" + label[i:])
    return out


def impersonate_candidates(label, tld):
    """(capped candidate list [(domain, kind)],
    total generated). Priority: other TLDs, then
    .com suffixes, then mutations under the home
    TLD. The original domain is never a candidate."""
    out = []
    seen = set()
    original = f"{label}.{tld}"

    def add(domain, kind):
        if domain != original and domain not in seen:
            seen.add(domain)
            out.append((domain, kind))

    for t in _IMPERSONATE_TLDS:
        if t != tld:
            add(f"{label}.{t}", "tld")
    for suf in _IMPERSONATE_SUFFIXES:
        add(f"{label}{suf}.com", "suffix")
    for m in impersonate_mutations(label):
        add(f"{m}.{tld}", "mutation")
    return out[:_IMPERSONATE_MAX_CANDIDATES], len(out)


def _crtsh_substring(label):
    """crt.sh entries whose names contain the label
    (one wildcard identity query) -> list, or None
    when the query failed."""
    try:
        data = _bot_get_json(
            f"https://crt.sh/?q=%25{label}%25&output=json",
            timeout=25)
    except Exception:
        return None
    return data if isinstance(data, list) else None


def _impersonate_substring_names(entries, domain):
    """{name: earliest not_before day} over crt.sh
    entries, EXCLUDING the owner's own domain and
    everything under it (his own subdomains are not
    lookalikes)."""
    out = {}
    for entry in entries or []:
        raw = []
        name_value = entry.get("name_value") or ""
        raw.extend(str(name_value).splitlines())
        if entry.get("common_name"):
            raw.append(str(entry["common_name"]))
        nb = entry.get("not_before")
        day = str(nb)[:10] if nb else None
        for name in raw:
            name = name.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if not name or name == domain \
                    or name.endswith("." + domain):
                continue
            if name not in out or (
                    day and (out[name] is None
                             or day < out[name])):
                out[name] = day
    return out


def _impersonate_resolves(name, doh):
    """Existence by DNS: True when an A query answers
    with records (a CNAME surfaces inside A answers),
    False when it answers empty (NOERROR/NXDOMAIN),
    None when the lookup itself failed or returned
    an unusable status — never judged."""
    res = doh(name, "A")
    if res is None:
        return None
    if res.get("answers"):
        return True
    if res.get("status") in (0, 3, None):
        return False
    return None


def impersonate_collect(text, crtsh_substring=None,
                        doh=None):
    """Structured lookalike census -> {ok, domain,
    label, tld, total, checked, skipped, found,
    extras, extras_total, crtsh_failed, unknown} or
    {ok: False, text} on bad input."""
    if crtsh_substring is None:
        crtsh_substring = _crtsh_substring
    if doh is None:
        doh = _doh_raw
    try:
        domain, label, tld = impersonate_parse(text)
    except ValueError as exc:
        return {"ok": False, "text": f"❌ {exc}"}
    cands, total = impersonate_candidates(label, tld)
    entries = crtsh_substring(label)
    crtsh_failed = entries is None
    sub_names = {} if crtsh_failed else \
        _impersonate_substring_names(entries, domain)
    found = []
    unknown = 0
    for cand, kind in cands:
        if cand in sub_names:
            found.append({"domain": cand, "kind": kind,
                          "evidence": "cert",
                          "first_seen": sub_names[cand]})
            continue
        state = _impersonate_resolves(cand, doh)
        if state is True:
            found.append({"domain": cand, "kind": kind,
                          "evidence": "dns",
                          "first_seen": None})
        elif state is None:
            unknown += 1
    cand_set = {d for d, _ in cands}
    extras = [{"domain": name, "kind": "substring",
               "evidence": "cert", "first_seen": day}
              for name, day in sub_names.items()
              if name not in cand_set]
    extras.sort(key=lambda e: (e["first_seen"] or "9999",
                               e["domain"]))
    return {"ok": True, "domain": domain, "label": label,
            "tld": tld, "total": total,
            "checked": len(cands),
            "skipped": total - len(cands),
            "found": found,
            "extras": extras[:_IMPERSONATE_MAX_SUBSTRING],
            "extras_total": len(extras),
            "crtsh_failed": crtsh_failed,
            "unknown": unknown}


def impersonate_card_lookup(text, crtsh_substring=None,
                            doh=None):
    """Lookalike census card: existence evidence
    only, honest bounds, and the fixed framing —
    existence is not proven impersonation."""
    res = impersonate_collect(
        text, crtsh_substring=crtsh_substring, doh=doh)
    if not res.get("ok"):
        return res["text"]
    lines = [f"🎭 صيّاد الانتحال — {res['domain']}",
             f"الوسم: {res['label']} · الامتداد الأصلي: "
             f".{res['tld']}",
             f"وُلّد {res['total']} مرشّحاً بقواعد "
             f"التحوير المعلنة، وفُحص {res['checked']} "
             "منهم (الحدّ 120)."]
    if res["skipped"]:
        lines.append(f"⚠️ لم يُعايَن {res['skipped']} "
                     "مرشّحاً — تجاوزوا حدّ الفحص.")
    if res["crtsh_failed"]:
        lines.append("⚠️ تعذّر الاستعلام من crt.sh — "
                     "أدلة الشهادات غائبة، والنتائج "
                     "أدناه بحلّ DNS فقط.")
    if res["unknown"]:
        lines.append(f"⚠️ تعذّر التحقق من "
                     f"{res['unknown']} مرشّحاً (فشل "
                     "استعلام DNS) — لا يُحكم عليهم "
                     "وجوداً ولا عدماً.")
    found = res["found"]
    lines.append(f"\n🎯 أسماء مشابهة موجودة فعلاً: "
                 f"{len(found)}")
    if not found:
        lines.append("  ✅ لا اسم مشابهاً من المرشّحين "
                     "المفحوصين موجود — لا شهادة ولا "
                     "حلّ DNS.")
    for item in found:
        kind = _IMPERSONATE_KIND_LABELS[item["kind"]]
        if item["evidence"] == "cert":
            ev = "شهادة في سجلّات الشفافية"
            if item["first_seen"]:
                ev += f" (أول ظهور {item['first_seen']})"
        else:
            ev = "يحلّ في DNS"
        lines.append(f"  • {item['domain']} — {kind} · "
                     f"الدليل: {ev}")
    if res["extras_total"]:
        lines.append(f"\n🔎 أسماء أخرى تحمل وسمك في "
                     f"سجلّات الشهادات: "
                     f"{res['extras_total']} (يُعرض أول "
                     f"{len(res['extras'])}):")
        for item in res["extras"]:
            ev = "شهادة"
            if item["first_seen"]:
                ev += f" أول ظهور {item['first_seen']}"
            lines.append(f"  • {item['domain']} — {ev}")
    lines.append(
        "\nملاحظة الصدق: الوجود ليس إثبات انتحال — "
        "قد تكون بعض هذه الأسماء مشاريع بريئة أو "
        "أسماء مسجّلة دفاعياً أو مصادفات. هذه قائمة "
        "مراقبة وتحقق لا إدانة. وعند ثبوت انتحال "
        "فعلي لعلامتك، الطرق المعتادة: بلاغ إساءة "
        "لدى مسجّل النطاق، وطلب نقل/إلغاء عبر سياسة "
        "UDRP إن كانت العلامة مسجّلة لك. الفحص قاس "
        "الوجود من سجلّات عامة فقط ولم يزر أي اسم "
        "منها ولم يلمسه.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.49
# «ملف المهاجم» (bot v12.49): the exposure collect
# of ONE domain, re-presented — not re-measured —
# in the order an attacker's first five minutes
# actually flow: what he sees first (public
# identity), where he gets in (entry points), what
# it may leak to him, what he exploits first, and
# what friction he meets (the measured strengths).
# dossier_organize() is a pure mapping over the
# collect's own findings: every category of the
# exposure family is assigned to exactly one
# section in the published tables below, findings
# keep their severity order and their masked
# evidence verbatim, and a section with nothing
# measured prints «لا شيء مقاس هنا» — nothing is
# invented to fill a section. Strengths are the
# categories whose components all completed with
# zero scored findings: measured cleanliness, not
# praise. The card closes by stating it is a
# re-presentation of the scored /exposure report,
# not a separate scan.

_DOSSIER_IDENTITY_CATS = ("tech", "tls", "email",
                          "reputation", "hostip",
                          "discovery")
_DOSSIER_ENTRY_CATS = ("exposed", "zombie", "twins",
                       "takeover", "apimap", "buckets",
                       "dnsmx")
_DOSSIER_LEAK_CATS = ("secrets", "hostnames",
                      "archive", "ghleaks", "errors",
                      "undead", "shadows", "certnames",
                      "dnssec")
_DOSSIER_EXPLOIT_CATS = ("cve", "headers")
_DOSSIER_SECTIONS = (
    ("identity", "① أول ما يراه — هويتك العلنية"),
    ("entry", "② أين يدخل — نقاط الدخول"),
    ("leak", "③ ما قد يسرّبه — الانكشاف الصامت"),
    ("exploit", "④ ما يستغله أولاً — ثغرات مؤكدة "
                "وأسطح قابلة للاستغلال"),
    ("strengths", "⑤ ما يزعجه — نقاط قوتك المقاسة"))

DOSSIER_PROMPT = (
    "📋 ملف المهاجم: أرسل اسم النطاق (مثال: "
    "example.com) وسأعيد عرض تقرير انكشافه المقاس "
    "بجمع /exposure نفسه — بلا فحص جديد — بترتيب "
    "نظرة مهاجم في أول خمس دقائق: ما يراه أولاً "
    "من هويتك العلنية، أين يدخل، ما قد يتسرّب "
    "إليه، ما يستغله أولاً، وما يزعجه من نقاط "
    "قوتك المقاسة.\nكل قسم مما قِيس فقط؛ والقسم "
    "الفارغ يُقال كما هو.")


def _dossier_section_map():
    out = {}
    for cats, key in (
            (_DOSSIER_IDENTITY_CATS, "identity"),
            (_DOSSIER_ENTRY_CATS, "entry"),
            (_DOSSIER_LEAK_CATS, "leak"),
            (_DOSSIER_EXPLOIT_CATS, "exploit")):
        for cat in cats:
            out[cat] = key
    return out


def dossier_organize(data):
    """Pure reorganization of an exposure_build
    result -> {identity, entry, leak, exploit,
    strengths}: findings routed by the published
    category tables (severity-ordered inside each
    section), strengths = category labels whose
    components ALL completed with zero findings of
    any severity."""
    mapping = _dossier_section_map()
    sections = {"identity": [], "entry": [],
                "leak": [], "exploit": []}
    for f in (data or {}).get("findings") or []:
        key = mapping.get(f.get("category"))
        if key:
            sections[key].append(f)
    for key in sections:
        sections[key].sort(
            key=lambda f: _SEV_RANK[f["severity"]])
    found_cats = {
        f["category"] for f in (data or {}).get(
            "findings") or []}
    comp_cats = {}
    for comp in (data or {}).get("components") or []:
        comp_cats.setdefault(comp["category"], []).append(
            comp["ok"])
    strengths = []
    for cat in _EXPOSURE_CATEGORY_LABELS:
        if cat not in mapping:
            continue
        oks = comp_cats.get(cat)
        if oks and all(oks) and cat not in found_cats:
            strengths.append(
                _EXPOSURE_CATEGORY_LABELS[cat])
    sections["strengths"] = strengths
    return sections


def _dossier_finding_line(f):
    line = (f"  {f['severity']} {f['title']} — "
            f"{f['host']} "
            f"[{_EXPOSURE_CATEGORY_LABELS[f['category']]}]")
    if f.get("evidence"):
        line += f"\n     الدليل (مقنّع): {f['evidence']}"
    return line


def dossier_card_lookup(text, deps=None, build=None):
    """Attacker's-dossier card: one exposure collect,
    reorganized. A collect that raises is reported
    as failed — no dossier is fabricated."""
    if build is None:
        build = exposure_build
    raw = (text or "").strip()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or ""
    try:
        domain = validate_host(raw)
    except ValueError as exc:
        return f"❌ {exc}"
    try:
        data = build(domain, deps=deps)
    except Exception as exc:
        return (f"❌ تعذّر جمع الانكشاف لـ{domain} "
                f"({type(exc).__name__}: {exc}) — لا "
                "ملف يُبنى على قياس لم يحدث.")
    sections = dossier_organize(data)
    score_line = f"درجة الانكشاف {data['score']}/100"
    if data.get("partial"):
        score_line += " (من المكوّنات المكتملة فقط)"
    lines = [f"📋 ملف المهاجم — {domain}",
             "«سطحك كما يراه مهاجم في أول خمس دقائق»",
             f"إعادة عرض لتقرير الانكشاف المقاس نفسه "
             f"({score_line}) — لا فحص جديد ولا قياس "
             "إضافي."]
    for key, title in _DOSSIER_SECTIONS:
        lines.append(f"\n{title}:")
        if key == "strengths":
            if sections["strengths"]:
                for label in sections["strengths"]:
                    lines.append(
                        f"  ✅ {label}: نظيفة على "
                        "المقاس — احتكاك حقيقي أمام "
                        "المهاجم")
            else:
                lines.append("  لا شيء مقاس هنا — لا "
                             "فئة مكتملة بلا نتائج في "
                             "هذا الجمع.")
            continue
        items = sections[key]
        if key == "identity":
            for info in data.get("infos") or []:
                lines.append(f"  • {info}")
        if not items and not (
                key == "identity" and data.get("infos")):
            lines.append("  لا شيء مقاس هنا.")
        for f in items:
            lines.append(_dossier_finding_line(f))
    if data.get("failed_components"):
        names = "، ".join(
            c["label"] for c in data["failed_components"])
        lines.append(f"\n⚠️ مكوّنات تعذّرت في الجمع "
                     f"الأصلي ({names}) — غيابها هنا "
                     "غياب قياس لا نظافة.")
    lines.append(
        "\nملاحظة الصدق: هذا الملف إعادة ترتيب "
        "سردية لنتائج تقرير الانكشاف الشامل نفسه "
        "بفئاته ودرجته — التقرير المسجّل الكامل "
        "بقواعد الدرجة وخطوات الإصلاح في /exposure. "
        "لا نتيجة هنا إلا من الجمع، ولا قسم يُملأ "
        "بالتخمين.")
    return "\n".join(lines)


# ---------------------------------------------------------------- v12.50
# «عين شودان» (bot v12.50): the external view of a
# target from Shodan's internet-wide scan census,
# through the OWNER's own Shodan API key. The key
# lives only in the service environment
# (SHODAN_API_KEY), added by the owner's hand in
# the Render dashboard; the bot never asks for it
# in chat, never logs it, and passes it only inside
# the query string of requests to api.shodan.io.
# While the key is absent the card answers with an
# honest «غير مهيّأة بعد» setup card (shared with
# /shadowservices) — no placeholder data, ever.
# Configured: a domain is resolved through the
# bot's DoH plumbing (up to 3 addresses looked up,
# the rest counted and declared), an IP is used
# directly, and each address is rendered from
# Shodan's host record as Shodan published it —
# organization, location, services with product/
# version banners, and the CVEs Shodan itself
# attaches, labelled «حسب بيانات شودان» with a
# cross-reference to /cve for range verification.
# Shodan's errors stay Shodan's: 401 is a rejected
# key, 429 a plan limit, and «no information» is an
# honest zero (their census never scanned it), not
# a failure dressed up as one.

SHODAN_API_BASE = "https://api.shodan.io"
_SHODAN_MAX_IPS = 3
_SHODAN_MAX_SERVICES = 25
_SHODAN_MAX_VULNS = 15

SHODAN_PROMPT = (
    "👁️ عين شودان: أرسل نطاقاً أو عنوان IP "
    "(مثال: example.com أو 203.0.113.10) وسأعرض "
    "ما يعرفه تعداد شودان العام عنه: المنظمة "
    "والموقع، والمنافذ المفتوحة بخدماتها وإصداراتها "
    "كما رآها شودان، والثغرات التي يربطها شودان "
    "نفسه بالمضيف — كلها موسومة «حسب بيانات "
    "شودان» وبتواريخ مشاهدتها.\nالبطاقة تعمل "
    "بمفتاح شودان الخاص بمالك البوت من بيئة "
    "الخدمة؛ إن لم يكن مضبوطاً بعد ستصلك بطاقة "
    "التهيئة بخطوات ضبطه — لا ترسل أي مفتاح هنا "
    "أبداً.")


def _shodan_api_key():
    """The owner's Shodan key from the service
    environment, or None. Read at call time; the
    value is never logged or rendered anywhere."""
    return (os.environ.get("SHODAN_API_KEY")
            or "").strip() or None


def _shodan_key_of(key):
    """key=None means «read the environment»;
    an explicit empty string forces unconfigured."""
    if key is None:
        return _shodan_api_key()
    return (key or "").strip() or None


def shodan_setup_card():
    """The shared unconfigured state for the Shodan
    pair (v12.50 eye + v12.51 shadow services): what
    the cards will show once enabled, and the exact
    owner steps. No fake data, no placeholder
    results — the feature is simply not wired yet."""
    return (
        "👁️ عين شودان — غير مهيّأة بعد\n"
        "هذه البطاقة (وشقيقتها «🕶️ خدمات الظل») "
        "تعرض ما يعرفه تعداد شودان العام عن هدفك: "
        "المنافذ والخدمات والإصدارات كما رآها "
        "شودان، والثغرات التي يربطها بالمضيف، "
        "وإحصاء خدمات الظل على أسمائك. لكنها تعمل "
        "بمفتاح API خاص بك، ولم يُضبط بعد في بيئة "
        "الخدمة.\n"
        "خطوات التهيئة (بيدك أنت وحدك):\n"
        "١) أنشئ حساباً مجانياً في shodan.io.\n"
        "٢) من صفحة حسابك انسخ مفتاح الـAPI.\n"
        "٣) في Render ← خدمة البوت ← Environment "
        "أضف متغيّراً باسم SHODAN_API_KEY وقيمته "
        "المفتاح، ثم احفظ ليعاد النشر.\n"
        "⚠️ المفتاح سرّك: يُلصق في لوحة Render "
        "فقط، ولا يُرسل في هذه المحادثة أبداً — "
        "والبوت لا يطلبه هنا ولا يعرضه في أي بطاقة "
        "ولا يسجّله.")


def _shodan_fetch(path, key, timeout=25):
    """One Shodan API GET -> (status, obj): status
    is the HTTP status int, or None on transport
    failure; obj is the parsed JSON dict or None.
    The key travels ONLY in this request's query
    string to api.shodan.io."""
    sep = "&" if "?" in path else "?"
    url = (f"{SHODAN_API_BASE}{path}{sep}key="
           f"{urllib.parse.quote(key)}")
    req = urllib.request.Request(
        url, headers={"User-Agent":
                      "CyberSecurityAI-Agent/1.0"})
    try:
        with urllib.request.urlopen(
                req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", "replace")
        except Exception:
            body = ""
        status = exc.code
    except Exception:
        return None, None
    try:
        obj = json.loads(body)
    except Exception:
        obj = None
    return status, obj if isinstance(obj, dict) else None


def shodan_eye_parse(text):
    """Eye input -> ("ip", ip) or ("domain", host).
    Raises ValueError (Arabic) on unusable input."""
    raw = (text or "").strip().lower()
    if raw.startswith(("http://", "https://")):
        raw = urllib.parse.urlparse(raw).hostname or ""
    raw = raw.split("/")[0].split(":")[0].rstrip(".")
    try:
        ip = ipaddress.ip_address(raw)
        return "ip", str(ip)
    except ValueError:
        pass
    return "domain", validate_host(raw)


def _shodan_resolve_ips(host, doh=None):
    """Domain -> (unique IPs in answer order,
    lookup_failed). A/AAAA via the DoH plumbing;
    answers that are not IP literals (CNAME targets
    surface inside A answers and resolve onwards
    within the same answer set) are skipped — only
    literal addresses are looked up in Shodan."""
    if doh is None:
        doh = _doh_raw
    ips = []
    failed = True
    for rtype in ("A", "AAAA"):
        res = doh(host, rtype)
        if res is None:
            continue
        failed = False
        for ans in res.get("answers") or []:
            try:
                ip = str(ipaddress.ip_address(
                    str(ans).strip()))
            except ValueError:
                continue
            if ip not in ips:
                ips.append(ip)
    return ips, failed and not ips


def shodan_eye_collect(text, fetch=None, doh=None,
                       key=None):
    """Structured Shodan host census -> {ok, ...}
    or {ok: False, unconfigured/text}. Per-IP result
    states: data / nodata / auth / plan / transport /
    other — rendered, never silently dropped."""
    k = _shodan_key_of(key)
    if not k:
        return {"ok": False, "unconfigured": True}
    if fetch is None:
        fetch = _shodan_fetch
    try:
        kind, target = shodan_eye_parse(text)
    except ValueError as exc:
        return {"ok": False, "text": f"❌ {exc}"}
    if kind == "ip":
        addr = ipaddress.ip_address(target)
        if any(addr in net
               for net in _SHADOWS_PRIVATE_NETS):
            return {"ok": True, "configured": True,
                    "target": target, "kind": "ip",
                    "private_ip": target, "ips": [],
                    "results": [], "skipped": 0}
        ips = [target]
        skipped = 0
    else:
        ips, failed = _shodan_resolve_ips(target, doh=doh)
        if failed:
            return {"ok": False,
                    "text": "❌ تعذّر حلّ النطاق — فشل "
                            "استعلام DNS نفسه؛ لم "
                            "يُستعلم من شودان."}
        if not ips:
            return {"ok": False,
                    "text": "❌ النطاق لا يُحلّ إلى أي "
                            "عنوان IP — لا هدف لشودان "
                            "هنا."}
        skipped = max(0, len(ips) - _SHODAN_MAX_IPS)
        ips = ips[:_SHODAN_MAX_IPS]
    results = []
    for ip in ips:
        status, obj = fetch(f"/shodan/host/{ip}", k)
        if status == 200 and obj is not None:
            state, err = "data", None
        elif status == 404:
            state, err = "nodata", None
        elif status == 401:
            state, err = "auth", None
        elif status == 429:
            state, err = "plan", None
        elif status is None:
            state, err = "transport", None
        else:
            state, err = "other", status
        results.append({"ip": ip, "state": state,
                        "error_status": err,
                        "data": obj if state == "data"
                        else None})
    return {"ok": True, "configured": True,
            "target": target, "kind": kind,
            "private_ip": None, "ips": ips,
            "results": results, "skipped": skipped}


def _shodan_service_line(entry):
    port = entry.get("port")
    transport = entry.get("transport") or "tcp"
    name = (entry.get("product") or "").strip()
    version = (entry.get("version") or "").strip()
    label = " ".join(p for p in (name, version) if p)
    if not label:
        label = (entry.get("module") or "").strip() \
            or "خدمة بلا اسم منتج معلن"
    return f"  • {port}/{transport} — {label}"


def _shodan_host_block(res):
    ip = res["ip"]
    state = res["state"]
    if state == "nodata":
        return [f"🌐 {ip}: لا بيانات لدى شودان عن "
                "هذا العنوان — تعدادهم لم يمسحه بعد؛ "
                "هذا صفر صادق، لا فشل."]
    if state == "auth":
        return [f"🌐 {ip}: 🔑 مفتاح شودان مرفوض "
                "(401) — على المالك التحقق من قيمة "
                "SHODAN_API_KEY في بيئة الخدمة؛ "
                "البطاقة لا ترى المفتاح ولا تعرضه."]
    if state == "plan":
        return [f"🌐 {ip}: ⛔ حدّ خطة شودان (429) — "
                "تجاوز المفتاح حصّته الحالية؛ أعد "
                "المحاولة لاحقاً."]
    if state == "transport":
        return [f"🌐 {ip}: تعذّر الوصول إلى "
                "api.shodan.io من خادم البوت — لم "
                "يُقَس هذا العنوان."]
    if state == "other":
        return [f"🌐 {ip}: أجاب شودان بحالة غير "
                f"متوقعة ({res['error_status']}) — "
                "لا حكم لهذا العنوان."]
    d = res["data"] or {}
    lines = [f"🌐 {ip}"]
    org = (d.get("org") or "").strip()
    isp = (d.get("isp") or "").strip()
    if org or isp:
        bits = []
        if org:
            bits.append(f"المنظمة: {org}")
        if isp and isp != org:
            bits.append(f"المزوّد: {isp}")
        lines.append("  " + " · ".join(bits))
    loc = d.get("location") or {}
    place = ", ".join(
        p for p in ((loc.get("city") or "").strip(),
                    (loc.get("country_name")
                     or "").strip()) if p)
    if place:
        lines.append(f"  الموقع: {place}")
    if (d.get("os") or "").strip():
        lines.append(f"  نظام التشغيل (تخمين شودان): "
                     f"{d['os']}")
    hostnames = [h for h in (d.get("hostnames") or [])
                 if h]
    if hostnames:
        lines.append("  أسماء مرتبطة: "
                     + "، ".join(hostnames[:8]))
    domains = [h for h in (d.get("domains") or []) if h]
    if domains:
        lines.append("  نطاقات مرتبطة: "
                     + "، ".join(domains[:8]))
    updated = (d.get("last_update") or "")[:10]
    if updated:
        lines.append(f"  آخر تحديث لدى شودان: {updated}")
    services = sorted(
        (d.get("data") or []),
        key=lambda e: (e.get("port") or 0))
    if services:
        lines.append(f"  الخدمات المرئية "
                     f"({len(services)}):")
        for entry in services[:_SHODAN_MAX_SERVICES]:
            lines.append(_shodan_service_line(entry))
        extra = len(services) - _SHODAN_MAX_SERVICES
        if extra > 0:
            lines.append(f"  …و{extra} خدمة أخرى لم "
                         "تُعرض (حدّ العرض).")
    elif d.get("ports"):
        ports = ", ".join(str(p) for p in d["ports"])
        lines.append(f"  منافذ مفتوحة (بلا تفاصيل "
                     f"خدمات): {ports}")
    else:
        lines.append("  لا خدمات مرئية في سجلّ "
                     "شودان لهذا العنوان.")
    vulns = d.get("vulns") or []
    if isinstance(vulns, dict):
        vulns = sorted(vulns.keys())
    else:
        vulns = sorted(str(v) for v in vulns)
    if vulns:
        lines.append(
            f"  ⚠️ ثغرات يربطها شودان بهذا المضيف "
            f"({len(vulns)}) — حسب بيانات شودان:")
        for v in vulns[:_SHODAN_MAX_VULNS]:
            lines.append(f"    • {v}")
        extra = len(vulns) - _SHODAN_MAX_VULNS
        if extra > 0:
            lines.append(f"    …و{extra} أخرى لم "
                         "تُعرض (حدّ العرض).")
        lines.append("  شودان يربط الثغرة من بصمة "
                     "الإصدار؛ التحقق من نطاق "
                     "الإصدارات المتأثّرة فعلياً في "
                     "بطاقة /cve.")
    return lines


def shodan_card_lookup(text, fetch=None, doh=None,
                       key=None):
    """Shodan eye card: the setup card while
    unconfigured, otherwise the external view from
    Shodan's own records, errors by kind."""
    res = shodan_eye_collect(text, fetch=fetch,
                             doh=doh, key=key)
    if not res.get("ok"):
        if res.get("unconfigured"):
            return shodan_setup_card()
        return res["text"]
    if res.get("private_ip"):
        return (f"👁️ عين شودان — {res['private_ip']}\n"
                "هذا عنوان غير عام (شبكة خاصة/محلية) "
                "— تعداد شودان العام لا يملك بيانات "
                "عن الشبكات الخاصة، فلا استعلام "
                "يُرسل أصلاً.")
    lines = [f"👁️ عين شودان — {res['target']}",
             "ما يراه الإنترنت عن هذا الهدف من "
             "تعداد شودان العام — بيانات شودان كما "
             "نشرها، بتواريخ مشاهدتها، لا قياس "
             "جديد من البوت."]
    if res["kind"] == "domain":
        lines.append("حُلّ النطاق إلى: "
                     + "، ".join(res["ips"]))
    if res["skipped"]:
        lines.append(f"⚠️ و{res['skipped']} عنواناً "
                     "آخر لم يُعايَن (حدّ 3 عناوين "
                     "لكل بطاقة).")
    for r in res["results"]:
        lines.append("")
        lines.extend(_shodan_host_block(r))
    lines.append(
        "\nملاحظة الصدق: شودان تعداد دوري — ما "
        "تراه لقطة من آخر مسح لديهم لا حالة اللحظة، "
        "وقد تكون الخدمة تغيّرت منذها. البوت عرض "
        "سجلّهم كما هو ولم يتصل بالهدف نفسه.")
    return "\n".join(lines)

# ---------------------------------------------------------------- v12.51
# «خدمات الظل» (bot v12.51): the shadow-services
# census — every service Shodan has observed under
# one hostname, through the owner's same Shodan
# key (the unconfigured state is v12.50's shared
# setup card, verbatim). Configured: ONE search
# query (hostname:<domain>), first page only —
# facets beyond it are not chased; the headline
# total is Shodan's own number and is labelled as
# such, while the port histogram and the watchlist
# are computed from the displayed page and say so.
# The watchlist is a published port table —
# databases, remote access, admin-ish panels,
# file services — and a watched service is listed
# with its address, banner and Shodan timestamp:
# a thing to look at, never a verdict. Search
# burns query credits and free plans commonly
# refuse it: that refusal is declared as a plan
# fact («البحث غير متاح على خطة المفتاح») with
# the host-lookup eye named as the working
# alternative — never dressed up as an empty
# result. The key hygiene of v12.50 holds: the
# key reaches only the transport, never a card.

_SHODAN_WATCH_PORTS = {
    27017: "قاعدة بيانات", 9200: "قاعدة بيانات",
    6379: "قاعدة بيانات", 5984: "قاعدة بيانات",
    11211: "قاعدة بيانات",
    3389: "وصول عن بُعد", 5900: "وصول عن بُعد",
    5901: "وصول عن بُعد",
    8080: "واجهة إدارة محتملة",
    8443: "واجهة إدارة محتملة",
    9000: "واجهة إدارة محتملة",
    21: "خدمات ملفات", 445: "خدمات ملفات",
    139: "خدمات ملفات"}
_SHODAN_SEARCH_MAX_WATCH = 20
_SHODAN_SEARCH_MAX_PORTS = 12
_SHODAN_PLAN_WORDS = ("credit", "plan", "member",
                      "upgrade", "disabled",
                      "subscription")

SHADOWSERVICES_PROMPT = (
    "🕶️ خدمات الظل: أرسل اسم النطاق (مثال: "
    "example.com) وسأحصي من تعداد شودان العام "
    "كل خدمة رآها شودان تحت هذا الاسم: إجمالي "
    "ما لديهم (رقمهم هم)، وتوزيع المنافذ في أول "
    "صفحة، وقائمة مراقبة من جدول منافذ معلن — "
    "قواعد بيانات ووصولاً عن بُعد وواجهات إدارة "
    "وخدمات ملفات — بعناوينها ولافتاتها وتواريخ "
    "مشاهدتها.\nالبحث يستهلك أرصدة استعلام وقد "
    "ترفضه خطة المفتاح؛ عندها تُعلن البطاقة ذلك "
    "صراحة وتبقى عين شودان /shodan عاملة. وإن "
    "لم يكن المفتاح مضبوطاً بعد تصلك بطاقة "
    "التهيئة — لا ترسل أي مفتاح هنا أبداً.")


def _shodan_error_text(obj):
    if isinstance(obj, dict):
        return str(obj.get("error") or "")
    return ""


def shadow_services_collect(text, fetch=None,
                            key=None):
    """Structured Shodan search census -> {ok,
    ...} or {ok: False, unconfigured/text}. States
    per lookup: data / auth / plan / transport /
    other — a plan refusal is a declared state,
    never an empty result."""
    k = _shodan_key_of(key)
    if not k:
        return {"ok": False, "unconfigured": True}
    if fetch is None:
        fetch = _shodan_fetch
    raw = (text or "").strip().lower()
    try:
        ipaddress.ip_address(
            raw.split("/")[0].split(":")[0])
        return {"ok": False,
                "text": "❌ هذا عنوان IP — خدمات "
                        "الظل تحصي اسماً؛ لعنوان "
                        "مفرد استخدم عين شودان "
                        "/shodan."}
    except ValueError:
        pass
    try:
        domain = validate_host(raw)
    except ValueError as exc:
        return {"ok": False, "text": f"❌ {exc}"}
    query = urllib.parse.quote(f"hostname:{domain}")
    status, obj = fetch(
        f"/shodan/host/search?query={query}", k)
    if status == 200 and obj is not None:
        state = "data"
    elif status == 401 and not any(
            w in _shodan_error_text(obj).lower()
            for w in _SHODAN_PLAN_WORDS):
        state = "auth"
    elif status in (402, 429) or any(
            w in _shodan_error_text(obj).lower()
            for w in _SHODAN_PLAN_WORDS):
        state = "plan"
    elif status is None:
        state = "transport"
    else:
        state = "other"
    if state != "data":
        return {"ok": True, "configured": True,
                "domain": domain, "state": state,
                "error_status":
                    status if state == "other"
                    else None}
    matches = []
    for m in obj.get("matches") or []:
        if not isinstance(m, dict):
            continue
        matches.append({
            "ip": str(m.get("ip_str") or ""),
            "port": m.get("port"),
            "transport": m.get("transport") or "tcp",
            "product": (m.get("product")
                        or "").strip(),
            "version": (m.get("version")
                        or "").strip(),
            "timestamp": str(
                m.get("timestamp") or "")[:10],
            "hostnames": [h for h in
                          (m.get("hostnames") or [])
                          if h]})
    histogram = {}
    for m in matches:
        if isinstance(m["port"], int):
            histogram[m["port"]] = \
                histogram.get(m["port"], 0) + 1
    watch = [m for m in matches
             if m["port"] in _SHODAN_WATCH_PORTS]
    watch.sort(key=lambda m: (m["port"], m["ip"]))
    return {"ok": True, "configured": True,
            "domain": domain, "state": "data",
            "total": obj.get("total"),
            "matches": matches,
            "histogram": histogram,
            "watch": watch}


def shadow_services_card_lookup(text, fetch=None,
                                key=None):
    """Shadow-services card: the shared setup card
    while unconfigured, a declared plan refusal
    when search is not on the key's plan, otherwise
    Shodan's census of the name — total labelled
    as Shodan's, page-derived views labelled as
    the first page's."""
    res = shadow_services_collect(text, fetch=fetch,
                                  key=key)
    if not res.get("ok"):
        if res.get("unconfigured"):
            return shodan_setup_card()
        return res["text"]
    domain = res["domain"]
    state = res["state"]
    head = f"🕶️ خدمات الظل — {domain}"
    if state == "auth":
        return (head + "\n🔑 مفتاح شودان مرفوض "
                "(401) — على المالك التحقق من قيمة "
                "SHODAN_API_KEY في بيئة الخدمة؛ "
                "البطاقة لا ترى المفتاح ولا تعرضه.")
    if state == "plan":
        return (head + "\n🔒 البحث غير متاح على "
                "خطة المفتاح الحالية — استعلامات "
                "البحث في شودان تستهلك أرصدة، "
                "والخطط المجانية ترفضها غالباً. هذا "
                "ليس «لا نتائج»: إحصاء الاسم لم "
                "يُقَس. بطاقة العين /shodan تعمل "
                "بالمفتاح نفسه (بحث بمضيف لا "
                "باستعلام).")
    if state == "transport":
        return (head + "\nتعذّر الوصول إلى "
                "api.shodan.io من خادم البوت — لم "
                "يُقَس هذا الاسم.")
    if state == "other":
        return (head + "\nأجاب شودان بحالة غير "
                f"متوقعة ({res['error_status']}) — "
                "لا حكم لهذا الاسم.")
    total = res["total"]
    matches = res["matches"]
    lines = [head + " (حسب بيانات شودان)"]
    if isinstance(total, int):
        lines.append(f"إجمالي ما يعرفه شودان عن "
                     f"هذا الاسم: {total} نتيجة — "
                     "رقم شودان نفسه لكل الصفحات.")
    if total == 0 or not matches:
        lines.append("✅ لا يعرف شودان أي خدمة "
                     "بهذا الاسم — تعدادهم لم يرصد "
                     "شيئاً له؛ صفر صادق من مصدرهم.")
        return "\n".join(lines)
    lines.append(f"المعروض أدناه من أول صفحة فقط: "
                 f"{len(matches)} نتيجة — لا تُطارَد "
                 "صفحات أخرى.")
    hist = sorted(res["histogram"].items(),
                  key=lambda kv: (-kv[1], kv[0]))
    if hist:
        bits = [f"{p} ×{c}" for p, c in
                hist[:_SHODAN_SEARCH_MAX_PORTS]]
        extra = len(hist) - _SHODAN_SEARCH_MAX_PORTS
        lines.append("📊 توزيع المنافذ في الصفحة: "
                     + "، ".join(bits)
                     + (f" …و{extra} منفذاً آخر"
                        if extra > 0 else ""))
    watch = res["watch"]
    lines.append(f"\n🕶️ خدمات تستحق نظرك (جدول "
                 f"المنافذ المعلن): {len(watch)}")
    if not watch:
        lines.append("  ✅ لا خدمة من جدول المراقبة "
                     "في هذه الصفحة — قواعد البيانات "
                     "والوصول عن بُعد وواجهات الإدارة "
                     "وخدمات الملفات غير حاضرة فيما "
                     "عُرض.")
    for m in watch[:_SHODAN_SEARCH_MAX_WATCH]:
        label = " ".join(
            p for p in (m["product"], m["version"])
            if p) or "خدمة بلا اسم منتج معلن"
        cat = _SHODAN_WATCH_PORTS[m["port"]]
        when = (f" · آخر مشاهدة {m['timestamp']}"
                if m["timestamp"] else "")
        lines.append(f"  • {m['ip']}:{m['port']}/"
                     f"{m['transport']} — {label} "
                     f"· الفئة: {cat}{when}")
    extra = len(watch) - _SHODAN_SEARCH_MAX_WATCH
    if extra > 0:
        lines.append(f"  …و{extra} خدمة مراقبة "
                     "أخرى لم تُعرض (حدّ العرض).")
    lines.append(
        "\nملاحظة الصدق: المشاهدات مؤرخة عند "
        "شودان وقد تغيّرت الخدمة منذها؛ الحضور في "
        "قائمة المراقبة تنبيه نظر لا حكم إدانة — "
        "تحقق من خدمتك قبل أي قرار. البوت عرض "
        "سجلّهم ولم يتصل بأيٍّ من هذه العناوين.")
    return "\n".join(lines)

UNDEAD_PROMPT = ("🗑️ أرشيف لم يمت: أرسل اسم النطاق "
                 "(مثال: example.com) وسأبحث في أرشيف "
                 "الإنترنت عن روابطه المؤرشفة من "
                 "أنواع حسّاسة — ملفات بيئة وإعدادات، "
                 "نسخ احتياطية، مستندات، مادة مفاتيح، "
                 "صفحات دخول — وأفحص كل رابط حيّاً: "
                 "مؤرشف وحيّه ميت (404/410) = صفحة "
                 "ماتت من موقعك وبقيت حيّة في "
                 "الأرشيف 🗑️.\nالفحص يقيس الوجود "
                 "فقط؛ محتوى النسخ وأسرارها في "
                 "بطاقة /archive.")
SHADOWS_PROMPT = ("🌑 ظلال DNS: أرسل اسم النطاق "
                  "(مثال: example.com) وسأفحص أسماءه "
                  "في الشهادات العامة (حتى 25) بثلاثة "
                  "فحوص: مضيفات شبح لا تحلّ في DNS "
                  "اليوم، وسجلات CNAME معلّقة هدفها "
                  "غير موجود أصلاً، وأسماء تحلّ إلى "
                  "عناوين خاصة داخلية منشورة للعالم.\n"
                  "قياس من سجلّات عامة وDNS فقط — "
                  "وفشل أي استعلام يُعلن «تعذّر "
                  "تحقق» ولا يُحكم به.")
ZOMBIE_PROMPT = ("🧟 واجهات الزومبي: أرسل اسم النطاق "
                 "أو رابط الصفحة (مثال: example.com) "
                 "وسأستخرج أجيال واجهات API من الكود "
                 "المنشور (v1/v2/v3…) مجمّعة بالعائلة، "
                 "وحين يتعايش جيلان لعائلة واحدة أجسّ "
                 "جذور الأجيال الأقدم بطلب GET واحد "
                 "لكل جذر: جذر ما زال يجيب = واجهة "
                 "زومبي 🧟 تستحق قرار إيقاف أو مواكبة "
                 "إصلاحات.\nحقيقة صيانة لا حكم ثغرة: "
                 "لا يُطلب أي مسار داخل الإصدارات إلا "
                 "جذورها.")
GHOSTCERTS_PROMPT = ("🪦 شهادات الشبح: أرسل اسم النطاق "
                     "(مثال: example.com) وسأبني إحصاءً "
                     "بجهات إصدار شهاداته من سجلّات "
                     "الشفافية العامة — كم شهادة لكل جهة "
                     "ومتى صدرت وأي أسماء تغطي — ثم "
                     "أتحقق أيّ الأسماء المغطّاة لم يعد "
                     "يحلّ في DNS اليوم: «أسماء شبح» "
                     "بشهادات ميلادها (جهة الإصدار "
                     "وتاريخ الصدور)، مع تمييز الشهادة "
                     "الحيّة لاسم ميت 🔴 لأنها الخطر "
                     "الحقيقي.\nقياس من سجلّات عامة "
                     "وDNS فقط: لا اتصال بأي خادم ولا "
                     "مطالبة بأي اسم.")
TREE_PROMPT = ("🏺 شجرة عائلة النطاق: أرسل اسم "
               "النطاق (مثال: example.com) وسأرسم "
               "شجرة عائلته من سجلّات الشفافية "
               "العامة (crt.sh) بجلب واحد: كل اسم "
               "صدرت له شهادة تحت هذا النطاق عبر "
               "الزمن (حتى 60 اسماً، الأقدم أولاً)، "
               "مع أول شهادة وآخر شهادة وجهات "
               "الإصدار لكل اسم، وحالة اليوم لما "
               "حتى 25 اسماً بالأقدمية (حيّ / شبح لا "
               "يحلّ / تعذّر التحقق) والباقي موسوم "
               "«لم يُقَس اليوم».\nصورة إحصائية "
               "لا فحص: لا اتصال بأي خادم، و«أول "
               "شهادة» أقدم ما في السجلّات العامة "
               "لا تاريخ إنشاء الاسم الفعلي.")
FORECAST_PROMPT = ("🔮 مواعيد قادمة: أرسل اسم "
                   "النطاق (مثال: example.com) "
                   "وسأجمع مواعيده الحقيقية في "
                   "تقويم واحد مرتب بالأقرب: "
                   "انتهاء تسجيل النطاق من RDAP، "
                   "وانتهاء شهادة كل مضيف بقياس "
                   "TLS فعلي (الرئيسي بقياس كامل "
                   "والفرعية بمصافحة خفيفة)، "
                   "ونهاية دعم المنتجات المكشوفة "
                   "بإصدارات معلنة علناً من "
                   "endoflife.date — مع عدد الأيام "
                   "المتبقية ووسم ما انتهى.\nلا "
                   "تاريخ يُخمَّن: منتج لا يحمله "
                   "المصدر غائب، والمصدر المتعذّر "
                   "مسمّى لا مُصفَّر.")
DUEL_PROMPT = ("⚔️ مبارزة النطاقات: أرسل النطاق "
               "الأول (مثال: example.com) — "
               "وسأطلب الثاني بعده، ثم يُقاس "
               "كلاهما بجمع الانكشاف الشامل نفسه "
               "تسلسلياً (قد يستغرق الجمعان حتى "
               "~18 دقيقة في أسوأ حالة) وتُعرض "
               "الدرجتان جنباً إلى جنب وجدول "
               "مقارنة بالفئات وفروق حاسمة مولّدة "
               "من الأرقام نفسها وحكم على المقاس "
               "فقط.\nفشل جمع طرف يُقال كما هو "
               "ولا تُختلق له مقارنة.")
DUEL_SECOND_PROMPT = ("⚔️ النطاق الأول محفوظ. "
                      "أرسل الآن النطاق الثاني "
                      "للمبارزة.")
APIMAP_PROMPT = ("🗺️ خريطة واجهات API: أرسل اسم النطاق "
                 "أو رابط الصفحة (مثال: example.com) وسأنقّب "
                 "الكود الذي يخدّمه الموقع نفسه علناً — "
                 "الصفحة وملفات JS العامة — عن مسارات "
                 "واجهات API المذكورة فيه (fetch وaxios "
                 "وbaseURL وسلاسل المسارات)، وأعرضها خريطة "
                 "مجمّعة بالإصدار بعد تطبيع المعرّفات "
                 "({id} و{uuid})، مع وسم المسارات ذات "
                 "الأسماء الحساسة (admin وinternal "
                 "وdebug…) بـ«يستحق المراجعة».\nاكتشاف "
                 "فقط: لا يُطلب أيٌّ من نقاط النهاية "
                 "المكتشفة ولا يُختبَر سلوكها، والوسم "
                 "تنبيه مراجعة لا حكم ثغرة.")
TWINS_PROMPT = ("👯 التوائم المكشوفة: أرسل اسم النطاق "
                "(مثال: example.com) وسأبحث في سجلّات "
                "الشهادات العامة عن مضيفات شقيقة بأسماء "
                "غير إنتاجية (dev وstaging وtest وbeta "
                "وqa وuat وdemo وsandbox…)، وأقارن حضور "
                "ترويسات الحماية على صفحاتها الرئيسية "
                "بمضيفك الإنتاجي — فروق مقارنة موثّقة "
                "سطرًا سطرًا (بلا CSP بينما الإنتاجي "
                "يفرضها…).\nالفروق حقائق تستحق مراجعتك "
                "لا حكم اختراق، والتوأم الذي لا يردّ "
                "يُذكر كما هو.")
CVE_PROMPT = ("🧬 صائد الثغرات المعروفة: أرسل اسم النطاق "
              "أو رابط الصفحة (مثال: example.com) وسآخذ "
              "بصمات الإصدارات التي يعلنها الموقع نفسه "
              "وأتحقق منها في بيانات ثغرات حقيقية: OSV "
              "للحزم القابلة للاستعلام بالإصدار (تأكيد "
              "بنطاق الإصدارات المتأثّرة المنشور، لا "
              "بمجرد الاسم)، وقائمة CISA KEV للمطابقات "
              "الاسمية الموسومة «تحقق يدوياً».\nالمنتج "
              "بلا إصدار معلن يخرج «لا حكم» — لا تُعرض "
              "ثغرات بلا تحقّق.")
PASTES_PROMPT = ("📋 صيد مواقع اللصق: أرسل نطاقاً أو "
                 "كلمة بحث (مثال: example.com) وسأبحث في "
                 "مصادر اللصق العامة عن ذِكر له وأسرار "
                 "مرتبطة به: فهرس psbdmp للصقات Pastebin "
                 "المنشورة (حالته معلنة في البطاقة — "
                 "الخدمة أعلنت توقّفها)، وعيّنة حيّة من "
                 "أحدث لصقات GitHub Gists العامة.\nكشف "
                 "فقط: النصوص الخام لا تُعرض أبداً، "
                 "والقيم تظهر مقنّعة ولا تُخزَّن ولا "
                 "تُجرَّب.")
DOCKER_PROMPT = ("🐳 أسرار Docker العامة: أرسل اسم مساحة "
                 "Docker Hub أو كلمة بحث (مثال: اسم شركتك) "
                 "وسأبحث عن الصور العامة المطابقة (حتى 5) "
                 "وأفحص بيانات إعداد كل صورة — متغيرات "
                 "البيئة والوسوم في config — بحثاً عن أسرار "
                 "بأنماط معروفة.\nبيانات الإعداد الوصفية "
                 "فقط: طبقات الصورة وملفاتها لا تُسحب "
                 "أبداً، والقيم تظهر مقنّعة ولا تُخزَّن "
                 "ولا تُجرَّب.")
BUCKETS_PROMPT = ("🪣 الدلاء السحابية المكشوفة: أرسل اسم "
                  "النطاق (مثال: example.com) وسأشتقّ منه "
                  "أسماء دلاء تخزين مرشّحة (حتى 40 اسماً "
                  "بقواعد معلنة) وأتحقق من حالتها على "
                  "AWS S3 وGoogle GCS وAzure Blob: موجود؟ "
                  "مغلق؟ أم مفتوح الإدراج علناً؟\nفحص حالة "
                  "فقط: لا يُفتح أي ملف ولا يُنزَّل أي "
                  "محتوى، وأسماء الملفات لا تُعرض أبداً — "
                  "عددها فقط إن كان الدلو مفتوحاً.")
JWT_PROMPT = ("🎫 محلّل JWT: الصق رمز JWT وسأفكّ ترميزه وأدقّقه "
              "محلياً بالكامل: الخوارزمية والانتهاء وحقول حساسة "
              "الأسماء، وتدقيقاً جنائياً: مطابقة توقيع HMAC "
              "بقاموس صغير من الأسرار الشائعة المنشورة (مطابقته "
              "تعني أن سرّ المُصدِر مكشوف للجميع)، وتنبيهات "
              "kid وjku/x5u.\n⚠️ الصق فقط رموز اختبار تخصّك أنت — لا "
              "تلصق أبداً رموز جلسات حقيقية لحساباتك أو لغيرك. "
              "الرمز لا يُخزَّن ولا يُسجَّل ولا يُرسَل لأي جهة، "
              "ويظهر في الرد مقنّعاً فقط.")


def handle_message(msg):
    chat_id = msg["chat"]["id"]
    user = msg.get("from", {})
    text = (msg.get("text") or "").strip()
    state = STATE.get(chat_id)

    if text.startswith("/start"):
        STATE.pop(chat_id, None)
        send(chat_id,
             "مرحباً بك في بوت CYBER SECURITY AI AGENT 🛡️\n"
             "منصة دفاعية: فحص خوادم ومواقع (سريع، عميق، وعلى الأصل مباشرة)، "
             "ولا يُنفَّذ أي فحص إلا بعد موافقة الأدمن على الهدف المحدد.\n\nاختر من القائمة:",
             MAIN_KB)
        return
    if text.startswith("/health"):
        return show_health(chat_id)
    if text.startswith("/myrequests"):
        return show_my_requests(chat_id, user.get("id"))
    if text.startswith("/catalog"):
        send(chat_id, "🧰 " + CATALOG_NOTE, MAIN_KB)
        return
    if text.startswith("/training"):
        send(chat_id, training_home_text(user.get("id")), training_kb())
        return
    if text.startswith("/academy"):
        uid = user.get("id")
        send(chat_id, academy_home_text(uid), academy_kb(uid))
        return
    if text.startswith("/library"):
        send(chat_id, library_home_text(), library_kb())
        return
    if text.startswith("/progress"):
        send(chat_id, progress_card_text(user.get("id")),
             progress_card_kb())
        return
    if text.startswith("/quiz"):
        q_text, q_kb = quiz_start(chat_id, user.get("id"))
        send(chat_id, q_text, q_kb)
        return
    if text.startswith("/tls"):
        STATE[chat_id] = {"step": "tls_await_host"}
        send(chat_id, TLS_PROMPT)
        return
    if text.startswith("/tech"):
        STATE[chat_id] = {"step": "tech_await_target"}
        send(chat_id, TECH_PROMPT)
        return
    if text.startswith("/jwt"):
        STATE[chat_id] = {"step": "jwt_await_token"}
        send(chat_id, JWT_PROMPT)
        return
    if text.startswith("/secrets"):
        STATE[chat_id] = {"step": "secrets_await_target"}
        send(chat_id, SECRETS_PROMPT)
        return
    if text.startswith("/ghleaks"):
        STATE[chat_id] = {"step": "gh_await_domain"}
        send(chat_id, GHLEAKS_PROMPT)
        return
    if text.startswith("/exposed"):
        STATE[chat_id] = {"step": "exposed_await_target"}
        send(chat_id, EXPOSED_PROMPT)
        return
    if text.startswith("/errors"):
        STATE[chat_id] = {"step": "errors_await_target"}
        send(chat_id, ERRORS_PROMPT)
        return
    if text.startswith("/archive"):
        STATE[chat_id] = {"step": "archive_await_domain"}
        send(chat_id, ARCHIVE_PROMPT)
        return
    if text.startswith("/exposure"):
        STATE[chat_id] = {"step": "exposure_await_domain"}
        send(chat_id, EXPOSURE_PROMPT)
        return
    if text.startswith("/headers"):
        STATE[chat_id] = {"step": "headers_await_target"}
        send(chat_id, HEADERS_PROMPT)
        return
    if text.startswith("/pcap"):
        STATE[chat_id] = {"step": "pcap_await_file"}
        send(chat_id, PCAP_PROMPT)
        return
    if text.startswith("/link"):
        STATE[chat_id] = {"step": "link_await_url"}
        send(chat_id, LINK_PROMPT)
        return
    if text.startswith("/scam"):
        STATE[chat_id] = {"step": "scam_await_text"}
        send(chat_id, SCAM_PROMPT)
        return
    if text.startswith("/pwned"):
        STATE[chat_id] = {"step": "pwned_await_password"}
        send(chat_id, PWNED_PROMPT)
        return
    if text.startswith("/buckets"):
        STATE[chat_id] = {"step": "buckets_await_domain"}
        send(chat_id, BUCKETS_PROMPT)
        return
    if text.startswith("/docker"):
        STATE[chat_id] = {"step": "docker_await_query"}
        send(chat_id, DOCKER_PROMPT)
        return
    if text.startswith("/pastes"):
        STATE[chat_id] = {"step": "pastes_await_query"}
        send(chat_id, PASTES_PROMPT)
        return
    if text.startswith("/packages"):
        STATE[chat_id] = {"step": "packages_await_query"}
        send(chat_id, PACKAGES_PROMPT)
        return
    if text.startswith("/apimap"):
        STATE[chat_id] = {"step": "apimap_await_domain"}
        send(chat_id, APIMAP_PROMPT)
        return
    if text.startswith("/twins"):
        STATE[chat_id] = {"step": "twins_await_domain"}
        send(chat_id, TWINS_PROMPT)
        return
    if text.startswith("/cve"):
        STATE[chat_id] = {"step": "cve_await_domain"}
        send(chat_id, CVE_PROMPT)
        return
    if text.startswith("/csrf"):
        STATE[chat_id] = {"step": "csrf_await_domain"}
        send(chat_id, CSRF_PROMPT)
        return
    if text.startswith("/ghostcerts"):
        STATE[chat_id] = {"step": "ghostcerts_await_domain"}
        send(chat_id, GHOSTCERTS_PROMPT)
        return
    if text.startswith("/tree"):
        STATE[chat_id] = {"step": "tree_await_domain"}
        send(chat_id, TREE_PROMPT)
        return
    if text.startswith("/forecast"):
        STATE[chat_id] = {"step": "forecast_await_domain"}
        send(chat_id, FORECAST_PROMPT)
        return
    if text.startswith("/duel"):
        STATE[chat_id] = {"step": "duel_await_first"}
        send(chat_id, DUEL_PROMPT)
        return
    if text.startswith("/zombie"):
        STATE[chat_id] = {"step": "zombie_await_domain"}
        send(chat_id, ZOMBIE_PROMPT)
        return
    if text.startswith("/shadowservices"):
        STATE[chat_id] = {"step": "shadowservices_await_domain"}
        send(chat_id, SHADOWSERVICES_PROMPT)
        return
    if text.startswith("/shadows"):
        STATE[chat_id] = {"step": "shadows_await_domain"}
        send(chat_id, SHADOWS_PROMPT)
        return
    if text.startswith("/undead"):
        STATE[chat_id] = {"step": "undead_await_domain"}
        send(chat_id, UNDEAD_PROMPT)
        return
    if text.startswith("/graveyard"):
        STATE[chat_id] = {"step": "graveyard_await_domain"}
        send(chat_id, GRAVEYARD_PROMPT)
        return
    if text.startswith("/pdfreport"):
        STATE[chat_id] = {"step": "pdfreport_await_domain"}
        send(chat_id, PDFREPORT_PROMPT)
        return
    if text.startswith("/impersonate"):
        STATE[chat_id] = {"step": "impersonate_await_domain"}
        send(chat_id, IMPERSONATE_PROMPT)
        return
    if text.startswith("/dossier"):
        STATE[chat_id] = {"step": "dossier_await_domain"}
        send(chat_id, DOSSIER_PROMPT)
        return
    if text.startswith("/shodan"):
        STATE[chat_id] = {"step": "shodan_await_target"}
        send(chat_id, SHODAN_PROMPT)
        return

    if state and state["step"] == "await_ip":
        try:
            ip = validate_target(text)
        except ValueError as exc:
            send(chat_id, f"❌ {exc}\nأرسل عنوان IP عاماً صحيحاً، أو /start للإلغاء.")
            return
        state.update(step="await_ref", ip=ip)
        send(chat_id, f"الهدف: {ip}\nالآن أرسل مرجع التصريح (مثال: رقم التذكرة أو lab-2026-001) "
                      "— إثبات أنك تملك هذا العنوان أو لديك تصريح مكتوب لفحصه.")
        return
    if state and state["step"] == "await_ref":
        if not (4 <= len(text) <= 120):
            send(chat_id, "❌ مرجع التصريح يجب أن يكون بين 4 و120 حرفاً. أعد الإرسال.")
            return
        state.update(step="await_proof", auth_ref=text)
        send(chat_id, "الآن أرسل إثبات التصريح ليتحقق منه الأدمن قبل القرار: "
                      "مستند أو صورة (فاتورة الخادم، لوحة المزوّد، تصريح مكتوب)، "
                      "أو اكتب تفاصيل الإثبات نصاً. إن لم يوجد إثبات جاهز أرسل «تخطي» "
                      "— وسيبقى القرار النهائي للأدمن.")
        return
    if state and state["step"] == "await_proof":
        proof_file_id = None
        proof_text = None
        if msg.get("document"):
            proof_file_id = msg["document"]["file_id"]
            proof_text = msg.get("caption") or "مستند إثبات مرفق"
        elif msg.get("photo"):
            proof_file_id = msg["photo"][-1]["file_id"]
            proof_text = msg.get("caption") or "صورة إثبات مرفقة"
        elif text and text not in ("تخطي", "skip"):
            proof_text = text[:1000]
        state.update(step="await_profile", proof_file_id=proof_file_id,
                     proof_text=proof_text)
        send(chat_id, "اختر ملف فحص المنافذ:", kb([
            [("⚡ سريع (أهم 100)", "profile:quick")],
            [("🔬 موسّع (أهم 1000)", "profile:extended")]]))
        return
    if state and state["step"] == "o_await_host":
        try:
            host = validate_host(text)
        except Exception as exc:
            send(chat_id, f"❌ {exc}\nأرسل اسم نطاق صحيحاً، أو /start للإلغاء.")
            return
        state.update(step="o_await_ip", ip=host)
        send(chat_id, f"الموقع: {host}\nأرسل الآن عنوان IP الخادم الأصلي الذي "
                      "يخدم هذا الموقع فعلياً (العنوان الحقيقي خلف Cloudflare "
                      "إن وُجد) — يزوّده مالك الموقع عادة من لوحة استضافته:")
        return
    if state and state["step"] == "o_await_ip":
        candidate = (text or "").strip()
        try:
            ip_obj = ipaddress.ip_address(candidate)
        except ValueError:
            ip_obj = None
        if ip_obj is None or not ip_obj.is_global:
            send(chat_id, "❌ أرسل عنوان IP عاماً صالحاً للخادم الأصلي (مثال: 203.0.113.10):")
            return
        state.update(step="o_await_ref", origin_ip=str(ip_obj))
        send(chat_id, "الآن أرسل مرجع التصريح — إثبات أن مالك الموقع صرّح بفحص "
                      "خادمه الأصلي (4 أحرف على الأقل):")
        return
    if state and state["step"] == "o_await_ref":
        if not (4 <= len(text) <= 120):
            send(chat_id, "❌ مرجع التصريح يجب أن يكون بين 4 و120 حرفاً. أعد الإرسال.")
            return
        state.update(step="o_await_proof", auth_ref=text)
        send(chat_id, "الآن أرسل إثبات التصريح ليتحقق منه الأدمن قبل القرار: "
                      "مستند أو صورة (لوحة الاستضافة، فاتورة النطاق، تصريح مكتوب)، "
                      "أو اكتب تفاصيل الإثبات نصاً. إن لم يوجد إثبات جاهز أرسل «تخطي» "
                      "— وسيبقى القرار النهائي للأدمن.")
        return
    if state and state["step"] == "o_await_proof":
        proof_file_id = None
        proof_text = None
        if msg.get("document"):
            proof_file_id = msg["document"]["file_id"]
            proof_text = msg.get("caption") or "مستند إثبات مرفق"
        elif msg.get("photo"):
            proof_file_id = msg["photo"][-1]["file_id"]
            proof_text = msg.get("caption") or "صورة إثبات مرفقة"
        elif text and text not in ("تخطي", "skip"):
            proof_text = text[:1000]
        state.update(step="o_await_depth", proof_file_id=proof_file_id,
                     proof_text=proof_text)
        send(chat_id, "اختر عمق فحص الأصل:", kb([
            [("⚡ سريع — طبقات الويب على الأصل", "odepth:quick")],
            [("🔬 عميق — + قوالب CVE الكاملة", "odepth:deep")]]))
        return
    if state and state["step"] == "o_await_cookie":
        if text and text not in ("تخطي", "skip"):
            state["cookie"] = text[:2048]
        state.update(step="o_await_pass")
        send(chat_id, PASS_PROMPT)
        return
    if state and state["step"] == "o_await_pass":
        create_origin_request(chat_id, user, state, deep=True,
                              cookie=state.get("cookie"),
                              pass_pair=parse_pass_pair(text))
        return
    if state and state["step"] == "w_await_host":
        try:
            host = validate_host(text)
        except ValueError as exc:
            send(chat_id, f"❌ {exc}\nأرسل اسم نطاق صحيحاً، أو /start للإلغاء.")
            return
        state.update(step="w_await_ref", ip=host)
        send(chat_id, f"الموقع: {host}\nالآن أرسل مرجع التصريح — إثبات أنك تملك "
                      "هذا الموقع أو لديك تصريح مكتوب لفحصه.")
        return
    if state and state["step"] == "w_await_ref":
        if not (4 <= len(text) <= 120):
            send(chat_id, "❌ مرجع التصريح يجب أن يكون بين 4 و120 حرفاً. أعد الإرسال.")
            return
        state.update(step="w_await_proof", auth_ref=text)
        send(chat_id, "الآن أرسل إثبات التصريح ليتحقق منه الأدمن قبل القرار: "
                      "مستند أو صورة (لوحة الاستضافة، فاتورة النطاق، تصريح مكتوب)، "
                      "أو اكتب تفاصيل الإثبات نصاً. إن لم يوجد إثبات جاهز أرسل «تخطي» "
                      "— وسيبقى القرار النهائي للأدمن.")
        return
    if state and state["step"] == "w_await_proof":
        proof_file_id = None
        proof_text = None
        if msg.get("document"):
            proof_file_id = msg["document"]["file_id"]
            proof_text = msg.get("caption") or "مستند إثبات مرفق"
        elif msg.get("photo"):
            proof_file_id = msg["photo"][-1]["file_id"]
            proof_text = msg.get("caption") or "صورة إثبات مرفقة"
        elif text and text not in ("تخطي", "skip"):
            proof_text = text[:1000]
        state.update(step="w_await_depth", proof_file_id=proof_file_id,
                     proof_text=proof_text)
        send(chat_id, "اختر عمق الفحص:", kb([
            [("⚡ سريع — أساسيات + ثغرات شائعة", "wdepth:quick")],
            [("🔬 عميق — CVE كاملة + زحف + أصل الخادم", "wdepth:deep")]]))
        return
    if state and state["step"] == "w_await_cookie":
        if text and text not in ("تخطي", "skip"):
            state["cookie"] = text[:2048]
        state.update(step="w_await_pass")
        send(chat_id, PASS_PROMPT)
        return
    if state and state["step"] == "w_await_pass":
        create_web_request(chat_id, user, state, deep=True,
                           cookie=state.get("cookie"),
                           pass_pair=parse_pass_pair(text))
        return
    if state and state["step"] == "f_await_host":
        try:
            host = validate_host(text)
        except ValueError as exc:
            send(chat_id, f"❌ {exc}\nأرسل اسم نطاق صحيحاً، أو /start للإلغاء.")
            return
        state.update(step="f_await_ref", ip=host)
        send(chat_id, f"المنظومة: {host}\nالآن أرسل مرجع التصريح — إثبات أنك "
                      "تملك هذا النطاق أو لديك تصريح مكتوب لتقييم منظومته.")
        return
    if state and state["step"] == "f_await_ref":
        if not (4 <= len(text) <= 120):
            send(chat_id, "❌ مرجع التصريح يجب أن يكون بين 4 و120 حرفاً. أعد الإرسال.")
            return
        state.update(step="f_await_proof", auth_ref=text)
        send(chat_id, "الآن أرسل إثبات التصريح ليتحقق منه الأدمن قبل القرار: "
                      "مستند أو صورة (لوحة النطاق/الاستضافة، تصريح مكتوب)، "
                      "أو اكتب تفاصيل الإثبات نصاً. إن لم يوجد إثبات جاهز أرسل "
                      "«تخطي» — وسيبقى القرار النهائي للأدمن.")
        return
    if state and state["step"] == "f_await_proof":
        proof_file_id = None
        proof_text = None
        if msg.get("document"):
            proof_file_id = msg["document"]["file_id"]
            proof_text = msg.get("caption") or "مستند إثبات مرفق"
        elif msg.get("photo"):
            proof_file_id = msg["photo"][-1]["file_id"]
            proof_text = msg.get("caption") or "صورة إثبات مرفقة"
        elif text and text not in ("تخطي", "skip"):
            proof_text = text[:1000]
        state.update(step="f_await_pass", proof_file_id=proof_file_id,
                     proof_text=proof_text)
        send(chat_id, PASS_PROMPT)
        return
    if state and state["step"] == "f_await_pass":
        create_full_request(chat_id, user, state,
                            pass_pair=parse_pass_pair(text))
        return
    if state and state["step"] == "u_await_host":
        try:
            host = validate_host(text)
        except ValueError as exc:
            send(chat_id, f"❌ {exc}\nأرسل اسم نطاق صحيحاً، أو /start للإلغاء.")
            return
        state.update(step="u_await_store", ip=host)
        send(chat_id, f"المنظومة: {host}\nخطوة اختيارية: أرسل رابط تطبيقك "
                      "في Google Play أو App Store لبطاقة التطبيق العامة، "
                      "أو «تخطي».")
        return
    if state and state["step"] == "u_await_store":
        store_link = None
        if text and text not in ("تخطي", "skip"):
            info = parse_store_link(text)
            if not info:
                send(chat_id, "❌ هذا ليس رابط متجر معروفاً. أرسل رابط "
                              "Google Play أو App Store، أو «تخطي».")
                return
            store_link = info["url"]
        state.update(step="u_await_apk", store_link=store_link)
        send(chat_id, "خطوة اختيارية: أرسل ملف التطبيق APK نفسه كمستند "
                      "(حتى 20MB)، أو رابطاً مباشراً ينتهي بـ ‎.apk، "
                      "أو «تخطي». سيُحلَّل الملف تحليلاً ثابتاً (صلاحيات "
                      "ومكوّنات مكشوفة وأسرار مدمجة وشهادة توقيع) ضمن "
                      "الفحص الموحّد بعد الاعتماد.")
        return
    if state and state["step"] == "u_await_apk":
        apk = None
        if msg.get("document"):
            doc = msg["document"]
            apk = {"type": "file", "file_id": doc["file_id"],
                   "name": doc.get("file_name") or "app.apk",
                   "size": doc.get("file_size")}
        elif text and text not in ("تخطي", "skip"):
            if re.match(r"^https?://\S+\.apk(\?\S*)?$", text, re.I):
                apk = {"type": "link", "url": text}
            else:
                send(chat_id, "❌ أرسل ملف APK كمستند، أو رابطاً مباشراً "
                              "ينتهي بـ ‎.apk، أو «تخطي».")
                return
        state.update(step="u_await_ref", apk_ref=apk)
        send(chat_id, "الآن أرسل مرجع التصريح — إثبات أنك تملك هذه "
                      "المنظومة والتطبيق أو لديك تصريح مكتوب لفحصهما.")
        return
    if state and state["step"] == "u_await_ref":
        if not (4 <= len(text) <= 120):
            send(chat_id, "❌ مرجع التصريح يجب أن يكون بين 4 و120 حرفاً. أعد الإرسال.")
            return
        state.update(step="u_await_proof", auth_ref=text)
        send(chat_id, "الآن أرسل إثبات التصريح ليتحقق منه الأدمن قبل "
                      "القرار: مستند أو صورة (لوحة النطاق/الاستضافة أو "
                      "حساب المطوّر)، أو اكتب تفاصيل الإثبات نصاً. إن لم "
                      "يوجد إثبات جاهز أرسل «تخطي» — وسيبقى القرار "
                      "النهائي للأدمن.")
        return
    if state and state["step"] == "u_await_proof":
        proof_file_id = None
        proof_text = None
        if msg.get("document"):
            proof_file_id = msg["document"]["file_id"]
            proof_text = msg.get("caption") or "مستند إثبات مرفق"
        elif msg.get("photo"):
            proof_file_id = msg["photo"][-1]["file_id"]
            proof_text = msg.get("caption") or "صورة إثبات مرفقة"
        elif text and text not in ("تخطي", "skip"):
            proof_text = text[:1000]
        state.update(proof_file_id=proof_file_id, proof_text=proof_text)
        create_unified_request(chat_id, user, state)
        return
    if state and state["step"] == "tg_await_query":
        query = parse_tg_query(text)
        if not query:
            send(chat_id, "❌ أرسل معرفاً صحيحاً: @username أو رابط t.me "
                          "أو معرفاً رقمياً، أو /start للإلغاء.")
            return
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ جلب البيانات العامة…")
        try:
            card = tg_card_lookup(query, is_admin=(user.get("id") == ADMIN_ID))
        except Exception as exc:
            card = f"❌ تعذّر إكمال البحث: {exc}"
        send(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "phone_await_number":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ التحقق من الرقم…")
        try:
            card = phone_card_lookup(
                text, is_admin=(user.get("id") == ADMIN_ID))
        except Exception as exc:
            card = f"❌ تعذّر إكمال التحقق: {exc}"
        send(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "ip_await_address":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ البحث العميق في السجلّات العامة…")
        try:
            card = ip_deep_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال البحث: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "dom_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ جلب بطاقة النطاق من السجلّات العامة…")
        try:
            card = domain_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال البطاقة: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "mail_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ تدقيق أمان بريد النطاق…")
        try:
            card = email_audit_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال التدقيق: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "tls_await_host":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ قياس إعدادات TLS للمضيف…")
        try:
            card = tls_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال البطاقة: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "tech_await_target":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ أخذ بصمة تقنيات الصفحة…")
        try:
            card = tech_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال البصمة: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "secrets_await_target":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ فحص الملفات العامة بحثاً عن أنماط "
                      "سرّية مكشوفة…")
        try:
            card = secrets_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "gh_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ البحث في فهارس الكود العامة عن "
                      "تسرّبات مرتبطة بالنطاق…")
        try:
            card = ghleaks_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال البحث: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "exposed_await_target":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ جسّ مسارات الانكشاف المعروفة على "
                      "المضيف…")
        try:
            card = exposed_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "errors_await_target":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ إرسال مجسّات الأخطاء الثلاثة "
                      "وقراءة الردود…")
        try:
            card = errors_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "link_await_url":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ فكّ سلسلة التحويل وفحص الوجهة "
                      "النهائية…")
        try:
            card = link_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "scam_await_text":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ تحليل علامات الرسالة "
                      "محلياً…")
        try:
            card = scam_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال التحليل: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "pwned_await_password":
        STATE.pop(chat_id, None)
        # The password is passed ONLY to pwned_card, which
        # hashes it locally; no ack, log line or error path
        # in this flow ever includes the user's text or an
        # exception message.
        try:
            card = pwned_card(text)
        except Exception:
            card = ("❌ تعذّر إكمال الفحص.\n🗑️ احذف "
                    "رسالتك التي فيها كلمة المرور من "
                    "المحادثة الآن.")
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "buckets_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ اشتقاق أسماء الدلاء المرشّحة "
                      "وجسّ حالتها على المنصات الثلاث…")
        try:
            card = buckets_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "docker_await_query":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ البحث في Docker Hub وفحص "
                      "بيانات إعداد الصور العامة…")
        try:
            card = docker_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "pastes_await_query":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ البحث في مصادر اللصق "
                      "العامة…")
        try:
            card = pastes_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال البحث: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "packages_await_query":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ البحث في سجلّات الحزم "
                      "العامة…")
        try:
            card = packages_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال البحث: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "apimap_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ تنقيب الكود المنشور عن "
                      "مسارات واجهات API…")
        try:
            card = apimap_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "twins_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ البحث في سجلّات الشهادات "
                      "عن توائم ومقارنة ترويساتها…")
        try:
            card = twins_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "cve_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ مطابقة بصمات الإصدارات مع "
                      "قواعد الثغرات المعروفة…")
        try:
            card = cve_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "csrf_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ قراءة النماذج من الصفحات "
                      "المخدومة وتدقيق رموز CSRF وكوكيز "
                      "الجلسة…")
        try:
            card = csrf_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "ghostcerts_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ بناء إحصاء الشهادات من "
                      "سجلّات الشفافية وقياس حلّ الأسماء "
                      "في DNS…")
        try:
            card = ghostcerts_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "duel_await_first":
        raw = (text or "").strip()
        if raw.startswith(("http://", "https://")):
            raw = urllib.parse.urlparse(raw).hostname or ""
        try:
            first = validate_host(raw)
        except ValueError as exc:
            STATE.pop(chat_id, None)
            send(chat_id, f"❌ {exc}")
            return
        STATE[chat_id] = {"step": "duel_await_second",
                          "duel_a": first}
        send(chat_id, DUEL_SECOND_PROMPT)
        return
    if state and state["step"] == "duel_await_second":
        first = state.get("duel_a")
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ قياس الطرفين بجمع "
                      "الانكشاف نفسه تسلسلياً — قد "
                      "يستغرق دقائق…")
        try:
            card = duel_card_lookup(first, text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال المبارزة: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "impersonate_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ توليد الأسماء المشابهة "
                      "والتحقق من وجودها في سجلّات "
                      "الشهادات وDNS…")
        try:
            card = impersonate_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الصيد: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "dossier_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ جمع الانكشاف مرة واحدة "
                      "وإعادة عرضه كملف مهاجم — قد "
                      "يستغرق دقائق…")
        try:
            card = dossier_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الملف: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "shodan_await_target":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ سؤال تعداد شودان "
                      "عن هذا الهدف…")
        try:
            card = shodan_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال العين: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "shadowservices_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ إحصاء خدمات هذا "
                      "الاسم في تعداد شودان…")
        try:
            card = shadow_services_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الإحصاء: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "forecast_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ جمع المواعيد الحقيقية: "
                      "تسجيل النطاق وشهادات المضيفات "
                      "ومواعيد نهاية الدعم…")
        try:
            card = forecast_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "tree_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ رسم شجرة العائلة من "
                      "سجلّات الشفافية وقياس حلّ "
                      "الأقدم في DNS…")
        try:
            card = tree_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "zombie_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ استخراج أجيال الواجهات "
                      "من الكود المنشور وجسّ جذور "
                      "الأقدم…")
        try:
            card = zombie_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "shadows_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ فحص ظلال DNS: أسماء "
                      "الشهادات وحلّها وسجلاتها "
                      "المعلّقة…")
        try:
            card = shadows_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "undead_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ البحث في الأرشيف عن "
                      "صفحات حسّاسة ماتت حيّة وبقيت "
                      "مؤرشفة…")
        try:
            card = undead_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "graveyard_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ حفر المقبرة الرقمية: "
                      "الشهادات والواجهات والظلال "
                      "والأرشيف…")
        try:
            card = graveyard_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال الفحص: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "pdfreport_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "📄 جارٍ بناء تقرير الانكشاف الشامل "
                      "وتوليد ملف PDF منه — قد يستغرق "
                      "دقائق…")
        try:
            doc = pdf_report_document(text)
        except Exception as exc:
            doc = {"ok": False,
                   "text": f"❌ تعذّر إكمال التقرير: {exc}"}
        if not doc.get("ok"):
            send(chat_id, doc["text"], MAIN_KB)
            return
        try:
            send_document(
                chat_id, doc["filename"], doc["data"],
                caption="📄 تقرير الانكشاف الشامل — "
                        + doc["domain"])
        except Exception:
            send(chat_id,
                 "❌ تعذّر إرسال ملف PDF عبر تيليجرام — "
                 "القياس نفسه اكتمل؛ اطلب النسخة النصية "
                 "عبر «🛡️ تقرير الانكشاف الشامل».",
                 MAIN_KB)
            return
        rep = doc["report"]
        score_line = f"درجة الانكشاف: {rep['score']}/100"
        if rep["partial"]:
            score_line += " (من المكوّنات المكتملة فقط)"
        send(chat_id,
             f"📄 أُرسل تقرير PDF أعلاه — {doc['domain']}\n"
             f"  {score_line}", MAIN_KB)
        return
    if state and state["step"] == "archive_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ البحث في أرشيف الإنترنت عن نسخ "
                      "مؤرشفة مسرّبة…")
        try:
            card = archive_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال البحث: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "exposure_await_domain":
        STATE.pop(chat_id, None)
        send(chat_id, "🛡️ جارٍ بناء تقرير الانكشاف الشامل — "
                      "اكتشاف النطاقات الفرعية وتشغيل عائلة "
                      "كشف التسرّب كلها؛ قد يستغرق دقائق…")
        try:
            card = exposure_report(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال التقرير: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "headers_await_target":
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ تحليل ترويسات الردّ الحقيقي "
                      "ومجسّات CORS…")
        try:
            card = headers_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال البطاقة: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "jwt_await_token":
        STATE.pop(chat_id, None)
        # The pasted token is analyzed locally and dropped here:
        # it is never written to the DB, the logs, or any reply
        # beyond the masked form inside the card itself.
        try:
            card = jwt_card_lookup(text)
        except Exception as exc:
            card = f"❌ تعذّر إكمال التحليل: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    if state and state["step"] == "sca_await_file":
        filename, data = None, None
        if msg.get("document"):
            doc = msg["document"]
            name = (doc.get("file_name") or "").lower()
            if name not in SCA_SUPPORTED_NAMES:
                send(chat_id, "❌ اسم ملف غير مدعوم. المدعوم: " +
                     "، ".join(SCA_SUPPORTED_NAMES) +
                     " — أو /start للإلغاء.")
                return
            filename = name
            try:
                data = download_dep_bytes(doc["file_id"])
            except Exception as exc:
                STATE.pop(chat_id, None)
                send(chat_id, f"❌ تعذّر تنزيل الملف: {exc}", MAIN_KB)
                return
        elif text and text.count("==") >= 2:
            filename = "requirements.txt"
            data = text.encode("utf-8", "replace")
        else:
            send(chat_id, "❌ أرسل ملف القفل كمستند، أو الصق محتوى "
                          "requirements.txt (أسطر فيها ==)، أو /start "
                          "للإلغاء.")
            return
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ مطابقة التبعيات مع OSV.dev…")
        try:
            report = format_sca_report(sca_analyze(filename, data))
        except Exception as exc:
            report = f"❌ تعذّر إكمال فحص التبعيات: {exc}"
        send_long(chat_id, report, MAIN_KB)
        return
    if state and state["step"] == "pcap_await_file":
        if not msg.get("document"):
            send(chat_id, "❌ أرسل ملف الالتقاط كمستند (.pcap أو "
                          ".pcapng)، أو /start للإلغاء.")
            return
        doc = msg["document"]
        filename = doc.get("file_name") or "capture.pcap"
        if not filename.lower().endswith((".pcap", ".pcapng",
                                          ".cap")):
            send(chat_id, "❌ امتداد غير مدعوم — المدعوم: "
                          ".pcap و.pcapng. أعد الإرسال أو /start "
                          "للإلغاء.")
            return
        if (doc.get("file_size") or 0) > _PCAP_MAX_BYTES:
            STATE.pop(chat_id, None)
            send(chat_id, "❌ حجم الالتقاط يتجاوز حد التحليل "
                          "(15MB).", MAIN_KB)
            return
        try:
            data = download_pcap_bytes(doc["file_id"])
        except Exception as exc:
            STATE.pop(chat_id, None)
            send(chat_id, f"❌ تعذّر تنزيل الملف: {exc}", MAIN_KB)
            return
        STATE.pop(chat_id, None)
        send(chat_id, "🔎 جارٍ تحليل الالتقاط في الذاكرة…")
        # The bytes are analyzed here and dropped with this
        # frame: never stored, never logged, never forwarded.
        try:
            card = pcap_card(data, filename)
        except Exception as exc:
            card = f"❌ تعذّر إكمال التحليل: {exc}"
        send_long(chat_id, card, MAIN_KB)
        return
    send(chat_id, "اختر من القائمة، أو أرسل /start للبدء.", MAIN_KB)


def create_web_request(chat_id, user, state, deep, cookie=None, pass_pair=None):
    req = {
        "id": uuid.uuid4().hex, "user_id": user.get("id"),
        "username": user.get("username") or user.get("first_name", "?"),
        "ip": state["ip"], "auth_ref": state["auth_ref"],
        "proof_file_id": state.get("proof_file_id"),
        "proof_text": state.get("proof_text"),
        "top_ports": 0, "status": "pending", "kind": "web",
        "deep": 1 if deep else 0,
        "created_at": time.time(),
        "expires_at": time.time() + APPROVAL_TTL_HOURS * 3600,
    }
    save_request(req)
    if cookie:
        AUTH_SECRETS[req["id"]] = cookie
    if pass_pair:
        PASS_SECRETS[req["id"]] = pass_pair
    STATE.pop(chat_id, None)
    send(chat_id, f"⏳ تم إنشاء طلب فحص الموقع {req['id'][:8]} للهدف {req['ip']} "
                  f"({'🔬 عميق' if deep else '⚡ سريع'}).\n"
                  "لن يبدأ أي فحص قبل موافقة الأدمن. ستصلك النتيجة هنا.")
    notify_admin(req)


PASS_PROMPT = ("🚪 خطوة اختيارية أخيرة: بصمة المرور. إن اتفقت مع مالك الموقع "
               "على ترويسة مرور في جدار حمايته (قاعدة سماح في Cloudflare مثلاً)، "
               "أرسلها بالشكل: الاسم: القيمة — مثال: X-Scanner-Pass: سر-متفق-عليه. "
               "تُستخدم مرة واحدة في الذاكرة فقط ولا تُحفظ في أي قاعدة أو سجل. "
               "أو أرسل «تخطي».")

COOKIE_PROMPT = ("🔬 فحص عميق. خطوة اختيارية: إن أردت فحص ما بعد تسجيل "
                 "الدخول، أرسل كوكيز جلسة حساب اختبار أنشأه مالك الموقع لهذا "
                 "الغرض. تُستخدم مرة واحدة في الذاكرة فقط ولا تُحفظ في أي "
                 "قاعدة أو سجل — لكنها ستظهر في محادثة تيليجرام هذه، لذا "
                 "حساب اختبار فقط. أو أرسل «تخطي».")


def parse_pass_pair(text):
    """Parse an owner-agreed pass header given as 'Name: value'."""
    if not text or text in ("تخطي", "skip") or ":" not in text:
        return None
    name, _, value = text.partition(":")
    name, value = name.strip(), value.strip()
    if not re.fullmatch(r"[A-Za-z0-9-]{1,60}", name) or not value or len(value) > 256:
        return None
    return (name, value)


def create_origin_request(chat_id, user, state, deep, cookie=None, pass_pair=None):
    req = {
        "id": uuid.uuid4().hex, "user_id": user.get("id"),
        "username": user.get("username") or user.get("first_name", "?"),
        "ip": state["ip"], "auth_ref": state["auth_ref"],
        "proof_file_id": state.get("proof_file_id"),
        "proof_text": state.get("proof_text"),
        "top_ports": 0, "status": "pending", "kind": "origin",
        "origin_ip": state.get("origin_ip"), "deep": 1 if deep else 0,
        "created_at": time.time(),
        "expires_at": time.time() + APPROVAL_TTL_HOURS * 3600,
    }
    save_request(req)
    if cookie:
        AUTH_SECRETS[req["id"]] = cookie
    if pass_pair:
        PASS_SECRETS[req["id"]] = pass_pair
    STATE.pop(chat_id, None)
    send(chat_id, f"⏳ تم إنشاء طلب فحص الأصل {req['id'][:8]}: الموقع {req['ip']} "
                  f"على الخادم {req['origin_ip']} "
                  f"({'🔬 عميق' if deep else '⚡ سريع'}).\n"
                  "لن يبدأ أي فحص قبل موافقة الأدمن. ستصلك النتيجة هنا.")
    notify_admin(req)


def create_full_request(chat_id, user, state, pass_pair=None):
    req = {
        "id": uuid.uuid4().hex, "user_id": user.get("id"),
        "username": user.get("username") or user.get("first_name", "?"),
        "ip": state["ip"], "auth_ref": state["auth_ref"],
        "proof_file_id": state.get("proof_file_id"),
        "proof_text": state.get("proof_text"),
        "top_ports": 0, "status": "pending", "kind": "full",
        "deep": 1,
        "created_at": time.time(),
        "expires_at": time.time() + APPROVAL_TTL_HOURS * 3600,
    }
    save_request(req)
    if pass_pair:
        PASS_SECRETS[req["id"]] = pass_pair
    STATE.pop(chat_id, None)
    send(chat_id, f"⏳ تم إنشاء طلب التقييم الشامل {req['id'][:8]} للمنظومة {req['ip']}.\n"
                  "يشمل: اكتشاف النطاقات الفرعية + منافذ الخوادم + تقييم ويب "
                  "للمواقع الحية + أمان البريد + درجة أمان موحدة.\n"
                  "لن يبدأ أي فحص قبل موافقة الأدمن، وقد يستغرق بعد الاعتماد "
                  "حتى ١٥ دقيقة. ستصلك النتيجة هنا.")
    notify_admin(req)


def create_unified_request(chat_id, user, state):
    apk = state.get("apk_ref")
    req = {
        "id": uuid.uuid4().hex, "user_id": user.get("id"),
        "username": user.get("username") or user.get("first_name", "?"),
        "ip": state["ip"], "auth_ref": state["auth_ref"],
        "proof_file_id": state.get("proof_file_id"),
        "proof_text": state.get("proof_text"),
        "top_ports": 0, "status": "pending", "kind": "unified",
        "deep": 1,
        "store_link": state.get("store_link"),
        "apk_ref": json.dumps(apk) if apk else None,
        "created_at": time.time(),
        "expires_at": time.time() + APPROVAL_TTL_HOURS * 3600,
    }
    save_request(req)
    STATE.pop(chat_id, None)
    parts = ["تقييم شامل للنطاق"]
    if req["store_link"]:
        parts.append("بطاقة تطبيق من المتجر")
    if req["apk_ref"]:
        parts.append("ملف/رابط تطبيق مرفق")
    send(chat_id, f"⏳ تم إنشاء طلب الفحص الموحّد {req['id'][:8]} للهدف "
                  f"{req['ip']} ({' + '.join(parts)}).\n"
                  "لن يبدأ أي فحص قبل موافقة الأدمن، وقد يستغرق بعد "
                  "الاعتماد حتى ١٥ دقيقة. ستصلك النتيجة هنا.")
    notify_admin(req)


def show_health(chat_id):
    try:
        health = engine_call("GET", "/health")
        tools = engine_call("GET", "/tools")
        ready = health.get("execution_enabled")
        tool_lines = "\n".join(
            f"• {t['name']}: {t['state']}" for t in tools.get("available", []))
        send(chat_id, f"🩺 حالة المحرك: {'جاهز ✅' if ready else 'متدهور ⚠️'}\n{tool_lines}", MAIN_KB)
    except Exception as exc:  # engine not deployed/configured yet
        send(chat_id, f"🩺 المحرك غير متاح حالياً.\n{exc}", MAIN_KB)


def show_my_requests(chat_id, user_id):
    rows = list_requests(user_id)
    if not rows:
        send(chat_id, "لا توجد طلبات بعد.", MAIN_KB)
        return
    icons = {"pending": "⏳", "approved": "✅", "rejected": "🚫",
             "scanning": "🔄", "completed": "✔️", "failed": "❌"}
    lines = [f"{icons.get(r['status'],'•')} {r['ip']} — {r['status']} — {r['id'][:8]}"
             for r in rows]
    send(chat_id, "📋 آخر طلباتك:\n" + "\n".join(lines), MAIN_KB)


def notify_admin(req):
    if not ADMIN_ID:
        return
    kind = req.get("kind", "ip")
    is_web = kind in ("web", "origin")
    extras = (" + جلسة حساب اختبار" if AUTH_SECRETS.get(req["id"]) else "") + \
             (" + بصمة مرور" if PASS_SECRETS.get(req["id"]) else "")
    if kind == "unified":
        title = "🔔 طلب فحص موحّد بانتظار قرارك\n"
        parts = ["تقييم شامل للنطاق"]
        if req.get("store_link"):
            parts.append("بطاقة متجر")
        if req.get("apk_ref"):
            parts.append("ملف/رابط تطبيق مرفق")
        scope_line = "النوع: فحص موحّد 🧩 (" + " + ".join(parts) + ")"
        target_line = f"النطاق: {req['ip']}"
    elif kind == "full":
        title = "🔔 طلب تقييم شامل لمنظومة بانتظار قرارك\n"
        scope_line = ("النوع: تقييم شامل 🏢 (اكتشاف نطاقات فرعية + منافذ + "
                      "ويب لكل مضيف حي + بريد + درجة أمان)")
        target_line = f"النطاق: {req['ip']}"
    elif kind == "origin":
        title = "🔔 طلب فحص خادم أصل بانتظار قرارك\n"
        scope_line = ("النوع: فحص أصل عميق 🔬 (CVE كاملة + ويب على الأصل مباشرة)"
                      if req.get("deep") else
                      "النوع: فحص أصل 🎯 (ويب مباشرة على الخادم)") + extras
        target_line = f"الموقع: {req['ip']}  |  الخادم الأصلي: {req.get('origin_ip')}"
    elif is_web and req.get("deep"):
        title = "🔔 طلب فحص موقع شامل بانتظار قرارك\n"
        scope_line = "النوع: فحص عميق 🔬 (CVE كاملة + زحف + أصل الخادم)" + extras
        target_line = f"الهدف: {req['ip']}"
    elif is_web:
        title = "🔔 طلب فحص موقع شامل بانتظار قرارك\n"
        scope_line = "النوع: ثغرات (Nuclei) + TLS + ترويسات أمان + DNS"
        target_line = f"الهدف: {req['ip']}"
    else:
        title = "🔔 طلب فحص جديد بانتظار قرارك\n"
        profile_label = ("🔬 موسّع (أهم 1000)"
                         if (req.get("ports_profile") or "quick") == "extended"
                         else "⚡ سريع")
        scope_line = f"المنافذ: {req['top_ports']} — {profile_label}"
        target_line = f"الهدف: {req['ip']}"
    send(ADMIN_ID,
         title
         + f"{target_line}\nمن: {req['username']} (ID {req['user_id']})\n"
         f"مرجع التصريح: {req['auth_ref']}\n"
         + scope_line + "\n"
         + f"إثبات التصريح: {req.get('proof_text') or 'غير مرفق — تحقق بنفسك قبل الاعتماد'}\n"
         f"رقم الطلب: {req['id'][:8]}",
         kb([[("✅ اعتماد وتنفيذ", f"approve:{req['id']}"),
              ("🚫 رفض", f"reject:{req['id']}")]]))
    if req.get("proof_file_id"):
        try:
            tg("sendDocument", chat_id=ADMIN_ID, document=req["proof_file_id"],
               caption=f"إثبات تصريح الطلب {req['id'][:8]} للهدف {req['ip']}")
        except Exception:
            try:
                tg("sendPhoto", chat_id=ADMIN_ID, photo=req["proof_file_id"],
                   caption=f"إثبات تصريح الطلب {req['id'][:8]} للهدف {req['ip']}")
            except Exception as exc:
                print("proof forward error:", exc)


def _create_ip_request(chat_id, user, state, top_ports, ports_profile):
    """Create the basic IP-scan request once the requester has picked
    a ports profile. The profile is stored on the request, shown to
    the admin in notify_admin(), and later bound into the scan permit
    (create_scan_permit) so it cannot change after approval."""
    req = {
        "id": uuid.uuid4().hex, "user_id": user.get("id"),
        "username": user.get("username") or user.get("first_name", "?"),
        "ip": state["ip"], "auth_ref": state["auth_ref"],
        "proof_file_id": state.get("proof_file_id"),
        "proof_text": state.get("proof_text"),
        "top_ports": top_ports, "ports_profile": ports_profile,
        "status": "pending",
        "created_at": time.time(),
        "expires_at": time.time() + APPROVAL_TTL_HOURS * 3600,
    }
    save_request(req)
    STATE.pop(chat_id, None)
    send(chat_id, f"⏳ تم إنشاء الطلب {req['id'][:8]} للهدف {req['ip']}.\n"
                  "لن يبدأ أي فحص قبل موافقة الأدمن. ستصلك النتيجة هنا.")
    notify_admin(req)


def handle_callback(cb):
    data = cb.get("data", "")
    msg = cb.get("message", {})
    chat_id = msg.get("chat", {}).get("id")
    user = cb.get("from", {})
    tg("answerCallbackQuery", callback_query_id=cb["id"])

    if data == "new_scan":
        STATE[chat_id] = {"step": "await_ip"}
        send(chat_id, "أرسل عنوان IP العام المراد فحصه (مثال: 203.0.113.10).\n"
                      "تنبيه: لا ترسل إلا عنواناً تملكه أو لديك تصريح مكتوب لفحصه.")
    elif data == "web_scan":
        STATE[chat_id] = {"step": "w_await_host"}
        send(chat_id, "أرسل اسم نطاق الموقع المراد فحصه فحصاً شاملاً (مثال: example.com).\n"
                      "يشمل: كشف ثغرات Nuclei + شهادة TLS + ترويسات الأمان + سجلات DNS.\n"
                      "تنبيه: لا ترسل إلا موقعاً تملكه أو لديك تصريح مكتوب لفحصه.")
    elif data == "origin_scan":
        STATE[chat_id] = {"step": "o_await_host"}
        send(chat_id, "🎯 فحص خادم الأصل: فحص ويب كامل يُنفَّذ على الخادم الحقيقي "
                      "مباشرة بهوية الموقع — يقيس الموقع من مصدره لا من واجهة "
                      "Cloudflare.\nأرسل اسم نطاق الموقع (مثال: example.com).\n"
                      "تنبيه: لا ترسل إلا موقعاً تملكه أو لديك تصريح مكتوب لفحصه، "
                      "وعنوان أصله يزوّده مالكه.")
    elif data == "full_scan":
        STATE[chat_id] = {"step": "f_await_host"}
        send(chat_id, "🏢 تقييم شامل لمنظومة كاملة من نطاق واحد: اكتشاف "
                      "النطاقات الفرعية + فحص منافذ الخوادم + تقييم ويب "
                      "للمواقع الحية (ثغرات + TLS + ترويسات) + تدقيق أمان "
                      "البريد (SPF/DKIM/DMARC) + درجة أمان موحدة وأولويات "
                      "إصلاح.\nأرسل النطاق الرئيسي (مثال: example.com).\n"
                      "تنبيه: لا ترسل إلا نطاقاً تملكه أو لديك تصريح مكتوب "
                      "لتقييمه، والتقييم قد يستغرق حتى ١٥ دقيقة بعد اعتماد الأدمن.")
    elif data == "uni_scan":
        STATE[chat_id] = {"step": "u_await_host"}
        send(chat_id, "🧩 فحص موحّد: طلب واحد يجمع منظومتك وتطبيقك — "
                      "تقييم شامل للنطاق + بطاقة تطبيقك من متجره + ملف "
                      "التطبيق مرفقاً للتحليل، باعتماد واحد وتقرير واحد.\n"
                      "أرسل أولاً النطاق الرئيسي (مثال: example.com).\n"
                      "تنبيه: لا ترسل إلا أصولاً تملكها أو لديك تصريح "
                      "مكتوب لفحصها.")
    elif data == "tg_card":
        STATE[chat_id] = {"step": "tg_await_query"}
        send(chat_id, "🪪 بطاقة حساب تيليجرام: أرسل المعرف (@username) أو "
                      "رابط t.me أو المعرف الرقمي لحساب أو قناة أو مجموعة "
                      "عامة.\nأعرض البيانات العامة فقط: الاسم والنوع وعدد "
                      "الأعضاء والوصف العام وتقديراً تقريبياً لتاريخ الإنشاء.")
    elif data == "sca_scan":
        STATE[chat_id] = {"step": "sca_await_file"}
        send(chat_id, "📦 فحص تبعيات مشروع (SCA): أرسل ملف قفل التبعيات "
                      "لمشروعك وسأطابق كل حزمة مثبّتة مع قاعدة الثغرات "
                      "المفتوحة OSV.dev.\nالملفات المدعومة: "
                      "requirements.txt أو Pipfile.lock (بايثون)، "
                      "package-lock.json أو yarn.lock (Node)، go.mod (Go)، "
                      "Gemfile.lock (Ruby)، composer.lock (PHP).\n"
                      "أو الصق محتوى requirements.txt نصاً مباشرة.\n"
                      "الملف يُحلَّل ولا يُخزَّن.")
    elif data == "ip_deep":
        STATE[chat_id] = {"step": "ip_await_address"}
        send(chat_id, "🔍 البحث العميق الموحّد في IP: أرسل أي عنوان "
                      "IP عام (مثال: 8.8.8.8) وسأجلب بطاقته الكاملة: "
                      "المنظمة وASN وتوجيه BGP وتوقيع RPKI، تسجيل "
                      "الملكية، انكشافه في فهرس Shodan (منافذ وخدمات "
                      "وثغرات مرتبطة)، قوائم التهديد العامة، مؤشرات "
                      "VPN/بروكسي/Tor، النطاقات المستضافة عليه، "
                      "وسمعة البريد.\nبحث سلبي فوري من سجلّات عامة — "
                      "الفحص النشط المباشر بموافقة الأدمن من «طلب "
                      "فحص جديد».")
    elif data == "domain_card":
        STATE[chat_id] = {"step": "dom_await_domain"}
        send(chat_id, "🌐 بطاقة نطاق فورية: أرسل اسم النطاق (مثال: "
                      "example.com) وسأجلب بطاقته من السجلّات العامة: "
                      "بيانات التسجيل (RDAP)، صورة DNS، ملخّص أمان "
                      "البريد، وأساسيات شهادة TLS من سجلّات الشفافية.\n"
                      "بحث سلبي فوري — بلا أي اتصال بالموقع نفسه.")
    elif data == "email_audit":
        STATE[chat_id] = {"step": "mail_await_domain"}
        send(chat_id, "📧 تدقيق أمان البريد: أرسل اسم النطاق (مثال: "
                      "example.com) وسأدقّق من سجلات DNS العامة: خوادم "
                      "MX، وSPF، وDMARC، وDKIM، وMTA-STS/TLS-RPT — مع "
                      "حكم واضح لكل بند وحكم عام.\n"
                      "تدقيق سلبي فوري عبر DNS-over-HTTPS.")
    elif data == "tls_card":
        STATE[chat_id] = {"step": "tls_await_host"}
        send(chat_id, TLS_PROMPT)
    elif data == "tech_card":
        STATE[chat_id] = {"step": "tech_await_target"}
        send(chat_id, TECH_PROMPT)
    elif data == "jwt_tool":
        STATE[chat_id] = {"step": "jwt_await_token"}
        send(chat_id, JWT_PROMPT)
    elif data == "secrets_card":
        STATE[chat_id] = {"step": "secrets_await_target"}
        send(chat_id, SECRETS_PROMPT)
    elif data == "gh_leaks":
        STATE[chat_id] = {"step": "gh_await_domain"}
        send(chat_id, GHLEAKS_PROMPT)
    elif data == "exposed_files":
        STATE[chat_id] = {"step": "exposed_await_target"}
        send(chat_id, EXPOSED_PROMPT)
    elif data == "errors_card":
        STATE[chat_id] = {"step": "errors_await_target"}
        send(chat_id, ERRORS_PROMPT)
    elif data == "archive_leaks":
        STATE[chat_id] = {"step": "archive_await_domain"}
        send(chat_id, ARCHIVE_PROMPT)
    elif data == "exposure_report":
        STATE[chat_id] = {"step": "exposure_await_domain"}
        send(chat_id, EXPOSURE_PROMPT)
    elif data == "link_check":
        STATE[chat_id] = {"step": "link_await_url"}
        send(chat_id, LINK_PROMPT)
    elif data == "scam_check":
        STATE[chat_id] = {"step": "scam_await_text"}
        send(chat_id, SCAM_PROMPT)
    elif data == "pwned_check":
        STATE[chat_id] = {"step": "pwned_await_password"}
        send(chat_id, PWNED_PROMPT)
    elif data == "buckets_card":
        STATE[chat_id] = {"step": "buckets_await_domain"}
        send(chat_id, BUCKETS_PROMPT)
    elif data == "docker_card":
        STATE[chat_id] = {"step": "docker_await_query"}
        send(chat_id, DOCKER_PROMPT)
    elif data == "pastes_card":
        STATE[chat_id] = {"step": "pastes_await_query"}
        send(chat_id, PASTES_PROMPT)
    elif data == "packages_card":
        STATE[chat_id] = {"step": "packages_await_query"}
        send(chat_id, PACKAGES_PROMPT)
    elif data == "apimap_card":
        STATE[chat_id] = {"step": "apimap_await_domain"}
        send(chat_id, APIMAP_PROMPT)
    elif data == "twins_card":
        STATE[chat_id] = {"step": "twins_await_domain"}
        send(chat_id, TWINS_PROMPT)
    elif data == "cve_card":
        STATE[chat_id] = {"step": "cve_await_domain"}
        send(chat_id, CVE_PROMPT)
    elif data == "csrf_card":
        STATE[chat_id] = {"step": "csrf_await_domain"}
        send(chat_id, CSRF_PROMPT)
    elif data == "ghostcerts_card":
        STATE[chat_id] = {"step": "ghostcerts_await_domain"}
        send(chat_id, GHOSTCERTS_PROMPT)
    elif data == "tree_card":
        STATE[chat_id] = {"step": "tree_await_domain"}
        send(chat_id, TREE_PROMPT)
    elif data == "forecast_card":
        STATE[chat_id] = {"step": "forecast_await_domain"}
        send(chat_id, FORECAST_PROMPT)
    elif data == "duel_card":
        STATE[chat_id] = {"step": "duel_await_first"}
        send(chat_id, DUEL_PROMPT)
    elif data == "zombie_card":
        STATE[chat_id] = {"step": "zombie_await_domain"}
        send(chat_id, ZOMBIE_PROMPT)
    elif data == "shadows_card":
        STATE[chat_id] = {"step": "shadows_await_domain"}
        send(chat_id, SHADOWS_PROMPT)
    elif data == "undead_card":
        STATE[chat_id] = {"step": "undead_await_domain"}
        send(chat_id, UNDEAD_PROMPT)
    elif data == "graveyard_card":
        STATE[chat_id] = {"step": "graveyard_await_domain"}
        send(chat_id, GRAVEYARD_PROMPT)
    elif data == "pdfreport_card":
        STATE[chat_id] = {"step": "pdfreport_await_domain"}
        send(chat_id, PDFREPORT_PROMPT)
    elif data == "impersonate_card":
        STATE[chat_id] = {"step": "impersonate_await_domain"}
        send(chat_id, IMPERSONATE_PROMPT)
    elif data == "dossier_card":
        STATE[chat_id] = {"step": "dossier_await_domain"}
        send(chat_id, DOSSIER_PROMPT)
    elif data == "shodan_card":
        STATE[chat_id] = {"step": "shodan_await_target"}
        send(chat_id, SHODAN_PROMPT)
    elif data == "shadowservices_card":
        STATE[chat_id] = {"step": "shadowservices_await_domain"}
        send(chat_id, SHADOWSERVICES_PROMPT)
    elif data == "headers_card":
        STATE[chat_id] = {"step": "headers_await_target"}
        send(chat_id, HEADERS_PROMPT)
    elif data == "pcap_tool":
        STATE[chat_id] = {"step": "pcap_await_file"}
        send(chat_id, PCAP_PROMPT)
    elif data == "phone_card":
        STATE[chat_id] = {"step": "phone_await_number"}
        send(chat_id, "📱 بطاقة رقم هاتف: أرسل الرقم بالصيغة الدولية "
                      "الكاملة (مثال: +967700000000).\nأعرض: الدولة "
                      "والمشغّل ونوع الخط من بيانات الترقيم العالمية، "
                      "والحساب العام المرتبط بالرقم في تيليجرام إن سمح "
                      "صاحبه بالعثور عليه برقمه.")
    elif data == "health":
        show_health(chat_id)
    elif data == "my_requests":
        show_my_requests(chat_id, user.get("id"))
    elif data == "catalog":
        send(chat_id, "🧰 " + CATALOG_NOTE, MAIN_KB)
    elif data == "main_menu":
        STATE.pop(chat_id, None)
        send(chat_id, "اختر من القائمة:", MAIN_KB)
    elif data == "quiz_start":
        q_text, q_kb = quiz_start(chat_id, user.get("id"))
        send(chat_id, q_text, q_kb)
    elif data == "quiz_quit":
        STATE.pop(chat_id, None)
        send(chat_id, "🚪 أُنهي الاختبار — النتائج "
                      "الجزئية لا تُحفظ؛ تُحفظ أفضل نتيجة "
                      "عند إكمال الأسئلة العشرة.",
             training_kb())
    elif data.startswith("quiz_ans:"):
        parts = data.split(":")
        try:
            q_pos, q_opt = int(parts[1]), int(parts[2])
        except (ValueError, IndexError):
            q_pos, q_opt = -1, -1
        q_text, q_kb = quiz_answer(
            chat_id, user.get("id"), q_pos, q_opt)
        send(chat_id, q_text, q_kb)
    elif data == "training":
        send(chat_id, training_home_text(user.get("id")), training_kb())
    elif data == "tr_levels":
        send(chat_id, "📖 دليل مستويات Bandit (٠–٩) — اختر مستوى لعرض "
                      "هدفه ومفهومه وأوامره:", training_levels_kb())
    elif data.startswith("tr_level:"):
        try:
            level = int(data.split(":", 1)[1])
        except ValueError:
            level = -1
        if 0 <= level < len(TRAINING_LEVELS):
            send(chat_id, training_level_text(level), training_level_kb(level))
        else:
            send(chat_id, "❌ مستوى غير معروف.", training_kb())
    elif data.startswith("tr_done:"):
        try:
            level = int(data.split(":", 1)[1])
        except ValueError:
            level = -1
        if not 0 <= level < len(TRAINING_LEVELS):
            send(chat_id, "❌ مستوى غير معروف.", training_kb())
        else:
            current = training_mark_done(user.get("id"), level)
            if current >= len(TRAINING_LEVELS):
                send(chat_id, f"🏆 أحسنت! أنجزت المستوى {level} وبذلك "
                              "أكملت كل المستويات العشرة في هذا الدليل.",
                     training_progress_kb(current))
            else:
                send(chat_id, f"✅ سجّلت إنجاز المستوى {level}. "
                              f"تقدّمك الآن: {current} من "
                              f"{len(TRAINING_LEVELS)} — التالي: المستوى "
                              f"{current}.",
                     training_progress_kb(current))
    elif data == "tr_progress":
        current = training_get_level(user.get("id"))
        send(chat_id, training_progress_text(user.get("id")),
             training_progress_kb(current))
    elif data == "tr_reset":
        training_set_level(user.get("id"), 0)
        send(chat_id, "🔁 أُعيد تعيين تقدّمك في Bandit إلى الصفر. "
                      "ابدأ من المستوى ٠ متى شئت.", training_kb())
    elif data.startswith("tg_home:"):
        game = data.split(":", 1)[1]
        if game == "bandit":
            send(chat_id, training_home_text(user.get("id")), training_kb())
        elif game in TRAINING_GAMES:
            send(chat_id, game_home_text(game, user.get("id")),
                 game_kb(game))
        else:
            send(chat_id, "❌ لعبة غير معروفة.", training_kb())
    elif data.startswith("tg_levels:"):
        game = data.split(":", 1)[1]
        if game in TRAINING_GAMES:
            g = TRAINING_GAMES[game]
            send(chat_id, f"📖 دليل مستويات {g['name']} — اختر مستوى "
                          "لعرض هدفه ومفهومه وأوامره:",
                 game_levels_kb(game))
        else:
            send(chat_id, "❌ لعبة غير معروفة.", training_kb())
    elif data.startswith("tg_level:"):
        parts = data.split(":")
        game = parts[1] if len(parts) > 1 else ""
        try:
            level = int(parts[2])
        except (IndexError, ValueError):
            level = -1
        if game in TRAINING_GAMES and \
                0 <= level < len(TRAINING_GAMES[game]["levels"]):
            send(chat_id, game_level_text(game, level),
                 game_level_kb(game, level))
        else:
            send(chat_id, "❌ مستوى غير معروف.", training_kb())
    elif data.startswith("tg_done:"):
        parts = data.split(":")
        game = parts[1] if len(parts) > 1 else ""
        try:
            level = int(parts[2])
        except (IndexError, ValueError):
            level = -1
        if game not in TRAINING_GAMES or \
                not 0 <= level < len(TRAINING_GAMES[game]["levels"]):
            send(chat_id, "❌ مستوى غير معروف.", training_kb())
        else:
            g = TRAINING_GAMES[game]
            total = len(g["levels"])
            current = training_mark_done(user.get("id"), level, game)
            if current >= total:
                send(chat_id, f"🏆 أحسنت! أنجزت المستوى {level} وبذلك "
                              f"أكملت كل مستويات {g['name']} في هذا "
                              "الدليل.", game_progress_kb(game, current))
            else:
                send(chat_id, f"✅ سجّلت إنجاز المستوى {level} في "
                              f"{g['name']}. تقدّمك الآن: {current} من "
                              f"{total} — التالي: المستوى {current}.",
                     game_progress_kb(game, current))
    elif data.startswith("tg_progress:"):
        game = data.split(":", 1)[1]
        if game in TRAINING_GAMES:
            current = training_get_level(user.get("id"), game)
            send(chat_id, game_progress_text(game, user.get("id")),
                 game_progress_kb(game, current))
        else:
            send(chat_id, "❌ لعبة غير معروفة.", training_kb())
    elif data.startswith("tg_reset:"):
        game = data.split(":", 1)[1]
        if game in TRAINING_GAMES:
            training_set_level(user.get("id"), 0, game)
            send(chat_id, f"🔁 أُعيد تعيين تقدّمك في "
                          f"{TRAINING_GAMES[game]['name']} إلى الصفر. "
                          "ابدأ من المستوى ٠ متى شئت.", game_kb(game))
        else:
            send(chat_id, "❌ لعبة غير معروفة.", training_kb())
    elif data == "academy":
        uid = user.get("id")
        send(chat_id, academy_home_text(uid), academy_kb(uid))
    elif data.startswith("ac_lesson:"):
        parts = data.split(":")
        try:
            idx, page = int(parts[1]), int(parts[2])
        except (IndexError, ValueError):
            idx, page = -1, -1
        if 0 <= idx < len(ACADEMY_LESSONS) and \
                0 <= page < len(ACADEMY_LAYERS):
            send(chat_id, academy_lesson_text(idx, page),
                 academy_lesson_kb(user.get("id"), idx, page))
        else:
            send(chat_id, "❌ درس غير معروف.",
                 academy_kb(user.get("id")))
    elif data.startswith("ac_done:"):
        try:
            idx = int(data.split(":", 1)[1])
        except ValueError:
            idx = -1
        uid = user.get("id")
        if not 0 <= idx < len(ACADEMY_LESSONS):
            send(chat_id, "❌ درس غير معروف.", academy_kb(uid))
        else:
            current = training_get_level(uid, "academy")
            if idx < current:
                send(chat_id, "✅ هذا الدرس منجز عندك أصلاً. "
                              f"تقدّمك: {current} من "
                              f"{len(ACADEMY_LESSONS)} دروس.",
                     academy_progress_kb(uid))
            elif idx > current:
                send(chat_id, "🔒 الدروس بالترتيب: أكمل الدرس "
                              f"{current + 1} أولاً ليُحتسب إنجاز "
                              "ما بعده.", academy_progress_kb(uid))
            else:
                new = academy_mark_done(uid, idx)
                if new >= len(ACADEMY_LESSONS):
                    send(chat_id, "🏆 أحسنت! أنهيت الدرس الأخير "
                                  "وبذلك أكملت منهج الفهم والحماية "
                                  "كاملاً — ثمانية دروس.",
                         academy_progress_kb(uid))
                else:
                    send(chat_id, f"✅ سجّلت إنجاز الدرس {idx + 1}. "
                                  f"تقدّمك الآن: {new} من "
                                  f"{len(ACADEMY_LESSONS)} — التالي: "
                                  f"الدرس {new + 1}.",
                         academy_progress_kb(uid))
    elif data == "ac_progress":
        uid = user.get("id")
        send(chat_id, academy_progress_text(uid),
             academy_progress_kb(uid))
    elif data == "ac_reset":
        uid = user.get("id")
        training_set_level(uid, 0, "academy")
        send(chat_id, "🔁 أُعيد تعيين تقدّمك في منهج الفهم والحماية "
                      "إلى الصفر. ابدأ من الدرس 1 متى شئت.",
             academy_kb(uid))
    elif data == "library":
        send(chat_id, library_home_text(), library_kb())
    elif data.startswith("lib_cat:"):
        try:
            cat_idx = int(data.split(":", 1)[1])
        except ValueError:
            cat_idx = -1
        if 0 <= cat_idx < len(LIBRARY_CATEGORIES):
            send(chat_id, library_cat_text(cat_idx),
                 library_cat_kb(cat_idx))
        else:
            send(chat_id, "❌ فئة غير معروفة.", library_kb())
    elif data.startswith("lib_cmd:"):
        parts = data.split(":")
        try:
            cat_idx, cmd_idx = int(parts[1]), int(parts[2])
        except (IndexError, ValueError):
            cat_idx, cmd_idx = -1, -1
        if 0 <= cat_idx < len(LIBRARY_CATEGORIES) and \
                0 <= cmd_idx < len(LIBRARY_CATEGORIES[cat_idx]["commands"]):
            send(chat_id, library_cmd_text(cat_idx, cmd_idx),
                 library_cmd_kb(cat_idx))
        else:
            send(chat_id, "❌ أمر غير معروف.", library_kb())
    elif data == "my_progress":
        send(chat_id, progress_card_text(user.get("id")),
             progress_card_kb())
    elif data.startswith("wdepth:"):
        state = STATE.get(chat_id)
        if not state or state.get("step") != "w_await_depth":
            send(chat_id, "انتهت الجلسة، ابدأ من جديد بـ /start")
            return
        if data == "wdepth:quick":
            create_web_request(chat_id, user, state, deep=False)
        else:
            state.update(step="w_await_cookie")
            send(chat_id, "🔬 فحص عميق. خطوة اختيارية أخيرة: إن أردت فحص ما بعد "
                          "تسجيل الدخول، أرسل كوكيز جلسة حساب اختبار أنشأه مالك "
                          "الموقع لهذا الغرض. تُستخدم مرة واحدة في الذاكرة فقط "
                          "ولا تُحفظ في أي قاعدة أو سجل — لكنها ستظهر في محادثة "
                          "تيليجرام هذه، لذا حساب اختبار فقط. أو أرسل «تخطي».")
    elif data.startswith("odepth:"):
        state = STATE.get(chat_id)
        if not state or state.get("step") != "o_await_depth":
            send(chat_id, "انتهت الجلسة، ابدأ من جديد بـ /start")
            return
        if data == "odepth:quick":
            create_origin_request(chat_id, user, state, deep=False)
        else:
            state.update(step="o_await_cookie")
            send(chat_id, COOKIE_PROMPT)
    elif data.startswith("profile:"):
        state = STATE.get(chat_id)
        if not state or state.get("step") != "await_profile":
            send(chat_id, "انتهت الجلسة، ابدأ من جديد بـ /start")
            return
        profile = data.split(":", 1)[1]
        if profile == "extended":
            _create_ip_request(chat_id, user, state, 1000, "extended")
        else:
            state.update(step="await_ports", profile="quick")
            send(chat_id, "اختر حجم الفحص:", kb([
                [("10 منافذ", "ports:10"), ("50 منفذاً", "ports:50"),
                 ("100 منفذ", "ports:100")]]))
    elif data.startswith("ports:"):
        state = STATE.get(chat_id)
        if not state or state.get("step") != "await_ports":
            send(chat_id, "انتهت الجلسة، ابدأ من جديد بـ /start")
            return
        top_ports = int(data.split(":")[1])
        _create_ip_request(chat_id, user, state, top_ports,
                           state.get("profile", "quick"))
    elif data.startswith(("approve:", "reject:")):
        if user.get("id") != ADMIN_ID:
            send(chat_id, "🚫 هذا القرار للأدمن فقط.")
            return
        action, rid = data.split(":", 1)
        req = get_request(rid)
        if not req or req["status"] != "pending":
            send(chat_id, "هذا الطلب لم يعد معلّقاً.")
            return
        if req["expires_at"] < time.time():
            transition(rid, "pending", "failed", error="approval expired")
            send(chat_id, "انتهت صلاحية هذا الطلب (24 ساعة).")
            return
        if action == "reject":
            transition(rid, "pending", "rejected")
            AUTH_SECRETS.pop(rid, None)
            PASS_SECRETS.pop(rid, None)
            send(chat_id, f"🚫 رفضت طلب {rid[:8]}.")
            send(req["user_id"], f"🚫 تم رفض طلب فحص {req['ip']} من الأدمن.")
            return
        # approve -> scan (the engine re-validates allowlist + permit anyway)
        if not transition(rid, "pending", "scanning"):
            send(chat_id, "هذا الطلب قيد المعالجة أصلاً.")
            return
        kind = req.get("kind", "ip")
        is_web = kind in ("web", "origin")
        send(chat_id, f"✅ اعتمدت {rid[:8]}، جارٍ الفحص…")
        send(req["user_id"], f"🔄 بدأ فحص {req['ip']}، "
             + ("الفحص الموحّد قد يستغرق حتى ١٥ دقيقة…" if kind == "unified"
                else "التقييم الشامل قد يستغرق حتى ١٥ دقيقة…" if kind == "full"
                else "العميق قد يستغرق حتى ٢٥ دقيقة…" if is_web and req.get("deep")
                else "قد يستغرق حتى عشر دقائق…" if is_web
                else "الفحص الموسّع قد يستغرق حتى ست دقائق…"
                if (req.get("ports_profile") or "quick") == "extended"
                else "قد يستغرق حتى دقيقتين…"))
        try:
            if kind == "unified":
                bundle = run_approved_unified_scan(req)
                transition(rid, "scanning", "completed",
                           result=json.dumps(bundle["full"]))
                send_long(req["user_id"], format_unified_report(req, bundle),
                          MAIN_KB)
            elif kind == "full":
                result = run_approved_full_scan(req)
                transition(rid, "scanning", "completed", result=json.dumps(result))
                send_long(req["user_id"], format_full_report(req, result), MAIN_KB)
            elif kind == "origin":
                result = run_approved_origin_scan(req)
                transition(rid, "scanning", "completed", result=json.dumps(result))
                send_long(req["user_id"], format_web_report(
                    req, result, origin_ip=req.get("origin_ip")), MAIN_KB)
            elif is_web:
                result = run_approved_web_scan(req)
                transition(rid, "scanning", "completed", result=json.dumps(result))
                send_long(req["user_id"], format_web_report(req, result), MAIN_KB)
            else:
                result = run_approved_scan(req)
                transition(rid, "scanning", "completed", result=json.dumps(result))
                send(req["user_id"], format_report(req, result), MAIN_KB)
            if req["user_id"] != ADMIN_ID:
                send(ADMIN_ID, f"✔️ اكتمل فحص {req['ip']} وأُرسل التقرير للمستخدم.")
        except Exception as exc:
            transition(rid, "scanning", "failed", error=str(exc)[:400])
            send(req["user_id"], f"❌ فشل فحص {req['ip']}: {exc}")
            send(ADMIN_ID, f"❌ فشل فحص {req['ip']} ({rid[:8]}): {exc}")


def process_update(update):
    if "message" in update:
        handle_message(update["message"])
    elif "callback_query" in update:
        handle_callback(update["callback_query"])


def register_webhook_loop():
    """Register the webhook with Telegram, retrying patiently (respecting
    retry_after) until it lands. Runs in a background thread so queued
    updates are consumed even while registration is still pending."""
    secret = webhook_secret()
    url = f"{WEBHOOK_BASE}/telegram/hook/{secret}"
    wait = 30
    while True:
        try:
            res = tg("setWebhook", url=url, secret_token=secret,
                     allowed_updates=["message", "callback_query"],
                     drop_pending_updates=False, max_connections=10,
                     _http_timeout=30)
            if res.get("ok"):
                print("Webhook registered OK")
                break
            print("setWebhook not ok:", str(res)[:200])
        except Exception as exc:
            match = re.search(r'"retry_after":\s*(\d+)', str(exc))
            if match:
                wait = max(wait, int(match.group(1)) + 5)
            print(f"setWebhook failed: {exc} (retry in {wait}s)")
        time.sleep(wait)
        wait = min(wait * 2, 600)
    # Watchdog: if the webhook is ever removed or replaced, restore it.
    while True:
        time.sleep(300)
        try:
            info = tg("getWebhookInfo", _http_timeout=30)
            current = (info.get("result") or {}).get("url", "")
            if current != url:
                print("Webhook missing/changed - re-registering")
                tg("setWebhook", url=url, secret_token=secret,
                   allowed_updates=["message", "callback_query"],
                   drop_pending_updates=False, max_connections=10,
                   _http_timeout=30)
                print("Webhook re-registered OK")
        except Exception as exc:
            print("webhook watchdog error:", exc)


def run_webhook_consumer():
    print("Bot is running (webhook queue consumer)…")
    while True:
        try:
            rows = fetch_unprocessed(20)
            if not rows:
                time.sleep(1)
                continue
            for update_id, payload in rows:
                try:
                    process_update(json.loads(payload))
                except Exception as exc:  # one bad update must not stall the queue
                    print("update error:", exc)
                mark_processed(update_id)
        except Exception as exc:
            print("queue error:", exc)
            time.sleep(3)


def main():
    storage_init()
    if not TOKEN and not HELPER:
        raise SystemExit("Set TELEGRAM_BOT_TOKEN or TELEGRAM_API_HELPER (see .env.example)")
    if not ADMIN_ID:
        print("WARNING: ADMIN_TELEGRAM_ID is not set - nobody can approve scans.")
    try:
        me = tg("getMe")
        print("Bot identity:", (me.get("result") or {}).get("username"))
    except Exception as exc:
        print("getMe failed:", exc)
    if BOT_MODE == "webhook" and WEBHOOK_BASE and not HELPER:
        threading.Thread(target=register_webhook_loop, daemon=True).start()
        run_webhook_consumer()
        return
    try:
        tg("deleteWebhook", drop_pending_updates=False)
    except Exception as exc:
        print("deleteWebhook failed:", exc)
    offset = 0
    backoff = 5
    print("Bot is running (long polling)…")
    while True:
        try:
            resp = tg("getUpdates", offset=offset, timeout=50,
                      allowed_updates=["message", "callback_query"],
                      _http_timeout=70)
        except Exception as exc:
            wait = backoff
            text = str(exc)
            match = re.search(r'"retry_after":\s*(\d+)', text)
            if match:
                wait = max(wait, int(match.group(1)) + 2)
            if "409" in text:
                wait = max(wait, 30)
                try:
                    tg("deleteWebhook", drop_pending_updates=False)
                except Exception:
                    pass
            print(f"poll error: {exc} (retry in {wait}s)")
            time.sleep(wait)
            backoff = min(backoff * 2, 60)
            continue
        backoff = 5
        for update in resp.get("result", []):
            offset = update["update_id"] + 1
            try:
                process_update(update)
            except Exception as exc:  # keep polling on per-update errors
                print("update error:", exc)


if __name__ == "__main__":
    main()
