"""Tests for bot v12.84 — «🛡️ رادار
الانتحال والتصيّد» (/brandwatch +
/brandcheck + /brandlist + /brandremove),
expert-list stage E4: DEFENSIVE brand
monitoring — generated typosquat
candidates (published text math) checked
against public DNS/CT data, a stored
baseline of the existing set, and lazy
alerts on new lookalikes and strengthened
signals only.

Pinned here: the generation fixtures
hand-computed per family (ab.com = 17
candidates in published order; oo.com
intra-family dedupe; confusables
applying and not applying; the
first-family tie rule; the TLD-swap
skip for two-label suffixes and for the
domain's own TLD); the existence
classification (resolves+MX+certs /
resolves only / nothing; the CT leg
consulted ONLY for resolving candidates;
an A-lookup failure = unmeasured, never
absent); the baseline build exact; the
round-2 diff (one new, two strengthened
— MX gain and certs gain — one
disappeared counted never alerted); the
unmeasured candidate keeping its stored
row (no false disappearance, no false
«new» on recovery); the all-fail round
(no baseline, declared, retried); the
check cap accounting (generated vs
checked vs unchecked); caps; the
own-data-only discipline (non-leak); the
due window; and the handler flows for
all four commands.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 841001
OTHER = 841002
CHAT = 847841

T0 = 1_800_000_000.0
DAY = 86400.0

DOMAIN = "ab.com"


# ------------------------- stub legs

def doh_from(a_map, mx_map, fail_a=()):
    """A DoH stub: (name, rtype) answers
    from the maps; a name in fail_a makes
    the A lookup FAIL (None — unmeasured),
    never an empty answer."""
    def doh(name, rtype):
        if rtype == "A":
            if name in fail_a:
                return None
            return list(a_map.get(name, []))
        if rtype == "MX":
            return list(mx_map.get(name, []))
        return []
    return doh


def crtsh_from(cert_set, fail=()):
    """A CT stub: names in cert_set have
    entries; names in fail make the census
    lookup fail (None)."""
    def fetch(domain):
        if domain in fail:
            return None
        return ([{"name_value": domain}]
                if domain in cert_set else [])
    return fetch


def boom_doh(_name, _rtype):
    return None


# Baseline round for ab.com: b.com has
# every signal, aab.com and sb.com
# resolve only, everything else nothing.
A1 = {"b.com": ["192.0.2.1"],
      "aab.com": ["192.0.2.2"],
      "sb.com": ["192.0.2.3"]}
MX1 = {"b.com": ["10 mail.b.com"]}
CERT1 = {"b.com"}

# Round 2: ba.com appears (resolves);
# aab.com gains MX; sb.com gains certs;
# b.com vanishes entirely.
A2 = {"aab.com": ["192.0.2.2"],
      "sb.com": ["192.0.2.3"],
      "ba.com": ["192.0.2.4"]}
MX2 = {"aab.com": ["10 mail.aab.com"]}
CERT2 = {"sb.com"}


def clean_db():
    with bot.db() as c:
        c.execute("DELETE FROM brand_watches")
        c.execute(
            "DELETE FROM brand_candidates")


class BrandCase(unittest.TestCase):

    def setUp(self):
        clean_db()

    def register(self, a=A1, mx=MX1,
                 certs=CERT1, domain=DOMAIN,
                 uid=USER, **kw):
        return bot.brandwatch_register_card(
            uid, domain, doh=doh_from(a, mx),
            crtsh_entries=crtsh_from(certs),
            now=T0, **kw)


# ------------------------- generation

class GenerationTest(unittest.TestCase):

    def test_ab_com_exact(self):
        # Hand-computed for SLD «ab»:
        # omission b/a, duplication aab/abb,
        # swap ba, keyboard sb/av/an,
        # hyphen a-b, no confusables, and
        # the 8 published TLD swaps.
        got = [(c["candidate"], c["family"])
               for c in
               bot.brandwatch_generate("ab.com")]
        self.assertEqual(got, [
            ("b.com", "omission"),
            ("a.com", "omission"),
            ("aab.com", "duplication"),
            ("abb.com", "duplication"),
            ("ba.com", "swap"),
            ("sb.com", "keyboard"),
            ("av.com", "keyboard"),
            ("an.com", "keyboard"),
            ("a-b.com", "hyphen"),
            ("ab.co", "tld"),
            ("ab.net", "tld"),
            ("ab.org", "tld"),
            ("ab.io", "tld"),
            ("ab.app", "tld"),
            ("ab.xyz", "tld"),
            ("ab.top", "tld"),
            ("ab.online", "tld")])

    def test_oo_com_dedupe_and_confusables(self):
        cands = bot.brandwatch_generate(
            "oo.com")
        by_name = {c["candidate"]: c["family"]
                   for c in cands}
        # omission of either «o» collapses
        # to ONE candidate, family omission
        self.assertEqual(by_name["o.com"],
                         "omission")
        self.assertEqual(
            len([c for c in cands
                 if c["candidate"] == "o.com"]),
            1)
        # swap of equal chars produces
        # nothing
        self.assertNotIn("swap",
                         set(by_name.values()))
        # confusables apply: o->0 both ways
        self.assertEqual(by_name["0o.com"],
                         "confusable")
        self.assertEqual(by_name["o0.com"],
                         "confusable")
        self.assertEqual(len(cands), 17)

    def test_confusables_apply_and_not(self):
        mo = {c["candidate"]: c["family"]
              for c in
              bot.brandwatch_generate("mo.com")}
        self.assertEqual(mo["rno.com"],
                         "confusable")   # m->rn
        self.assertEqual(mo["m0.com"],
                         "confusable")   # o->0
        cl = {c["candidate"]: c["family"]
              for c in
              bot.brandwatch_generate("cl.com")}
        self.assertEqual(cl["d.com"],
                         "confusable")   # cl->d
        self.assertEqual(cl["c1.com"],
                         "confusable")   # l->1
        ab = bot.brandwatch_generate("ab.com")
        self.assertNotIn(
            "confusable",
            {c["family"] for c in ab})

    def test_tie_rule_first_family_keeps(self):
        # The published tie rule lives in
        # brandwatch_generate's dedupe: the
        # FIRST emitted variant wins. (The
        # real families are length/position
        # disjoint by construction, so the
        # rule is pinned here at the dedupe
        # itself with a stubbed variant
        # stream.)
        with mock.patch.object(
                bot, "_bw_variants",
                lambda sld: [("zz", "duplication"),
                             ("zz", "omission")]):
            got = bot.brandwatch_generate(
                "ab.com")
        zz = [c for c in got
              if c["candidate"] == "zz.com"]
        self.assertEqual(len(zz), 1)
        self.assertEqual(zz[0]["family"],
                         "duplication")

    def test_original_domain_excluded(self):
        for d in ("ab.com", "oo.com",
                  "mo.com"):
            names = {c["candidate"] for c in
                     bot.brandwatch_generate(d)}
            self.assertNotIn(d, names)

    def test_own_tld_skipped_in_swaps(self):
        cands = bot.brandwatch_generate(
            "ab.co")
        tlds = [c for c in cands
                if c["family"] == "tld"]
        # «co» is the domain's own TLD:
        # 7 swaps remain, none is ab.co
        self.assertEqual(len(tlds), 7)
        self.assertNotIn("ab.co",
                         {c["candidate"]
                          for c in cands})

    def test_two_label_suffix_skips_tld(self):
        cands = bot.brandwatch_generate(
            "example.co.uk")
        self.assertNotIn(
            "tld", {c["family"] for c in cands})
        self.assertTrue(all(
            c["candidate"].endswith(".co.uk")
            for c in cands))
        self.assertIn("xample.co.uk",
                      {c["candidate"]
                       for c in cands})

    def test_split(self):
        self.assertEqual(
            bot._bw_split("example.com"),
            ([], "example", "com"))
        self.assertEqual(
            bot._bw_split("example.co.uk"),
            ([], "example", "co.uk"))
        self.assertEqual(
            bot._bw_split("www.example.com"),
            (["www"], "example", "com"))


# ------------------------- measurement

class MeasureTest(unittest.TestCase):

    def test_classification_exact(self):
        cen = bot.brandwatch_census(
            DOMAIN, doh=doh_from(A1, MX1),
            crtsh_entries=crtsh_from(CERT1))
        self.assertEqual(cen["generated"], 17)
        self.assertEqual(cen["checked"], 17)
        self.assertEqual(cen["unchecked"], 0)
        self.assertEqual(cen["failed"], 0)
        m = cen["measured"]
        self.assertEqual(len(m), 17)
        self.assertEqual(
            (m["b.com"]["resolves"],
             m["b.com"]["mx"],
             m["b.com"]["certs"]),
            (True, True, True))
        self.assertEqual(
            (m["aab.com"]["resolves"],
             m["aab.com"]["mx"],
             m["aab.com"]["certs"]),
            (True, False, False))
        self.assertEqual(
            (m["ba.com"]["resolves"],
             m["ba.com"]["mx"],
             m["ba.com"]["certs"]),
            (False, False, False))
        existing = {n for n, s in m.items()
                    if bot._bw_existing(s)}
        self.assertEqual(existing,
                         {"b.com", "aab.com",
                          "sb.com"})

    def test_ct_only_for_resolving(self):
        calls = []

        def crtsh(domain):
            calls.append(domain)
            return [{"name_value": domain}]

        bot.brandwatch_census(
            DOMAIN, doh=doh_from(A1, MX1),
            crtsh_entries=crtsh)
        # exactly the resolving candidates
        self.assertEqual(sorted(calls),
                         ["aab.com", "b.com",
                          "sb.com"])

    def test_a_failure_is_unmeasured(self):
        cen = bot.brandwatch_census(
            DOMAIN,
            doh=doh_from(A1, MX1,
                         fail_a={"b.com"}),
            crtsh_entries=crtsh_from(CERT1))
        self.assertEqual(cen["failed"], 1)
        self.assertNotIn("b.com",
                         cen["measured"])
        self.assertEqual(
            len(cen["measured"]), 16)

    def test_ct_failure_reads_unknown(self):
        cen = bot.brandwatch_census(
            DOMAIN, doh=doh_from(A1, MX1),
            crtsh_entries=crtsh_from(
                CERT1, fail={"b.com"}))
        self.assertIsNone(
            cen["measured"]["b.com"]["certs"])
        # still existing via A + MX
        self.assertTrue(bot._bw_existing(
            cen["measured"]["b.com"]))


# ------------------------- baseline + diff

class BaselineDiffTest(BrandCase):

    def test_baseline_build_exact(self):
        card = self.register()
        self.assertIn("خط الأساس: 3", card)
        self.assertIn("b.com", card)
        self.assertIn("🌐 يحلّ", card)
        self.assertIn("✉️ له بريد", card)
        self.assertIn("📜 له شهادات", card)
        self.assertIn(bot._BW_DOCTRINE, card)
        row = bot.brandwatch_get_brand(
            USER, DOMAIN)
        self.assertTrue(row["has_baseline"])
        stored = bot.brandwatch_candidates_for(
            USER, DOMAIN)
        self.assertEqual(len(stored), 17)
        self.assertEqual(
            (stored["b.com"]["resolves"],
             stored["b.com"]["mx"],
             stored["b.com"]["certs"]),
            (True, True, True))
        self.assertEqual(
            stored["b.com"]["family"],
            "omission")

    def test_quiet_round_no_news(self):
        self.register()
        card = bot.brandwatch_check_card(
            USER, DOMAIN, doh=doh_from(A1, MX1),
            crtsh_entries=crtsh_from(CERT1),
            now=T0 + 3600)
        self.assertIn("لا جديد", card)
        self.assertNotIn("اختفى", card)

    def test_round2_new_strengthened_gone(self):
        self.register()
        card = bot.brandwatch_check_card(
            USER, DOMAIN, doh=doh_from(A2, MX2),
            crtsh_entries=crtsh_from(CERT2),
            now=T0 + DAY)
        self.assertIn("نطاقات مشابهة جديدة "
                      "(1)", card)
        self.assertIn("ba.com", card)
        self.assertIn("تصاعدت إشارات 2",
                      card)
        self.assertIn("aab.com", card)
        self.assertIn("بريد جديد", card)
        self.assertIn("sb.com", card)
        self.assertIn("شهادات جديدة", card)
        # b.com disappeared: counted, and
        # the stored row follows the latest
        # measurement
        self.assertIn("اختفى 1", card)
        stored = bot.brandwatch_candidates_for(
            USER, DOMAIN)
        self.assertFalse(bot._bw_existing(
            stored["b.com"]))
        # a third identical round is quiet
        # again (the diff was consumed)
        card3 = bot.brandwatch_check_card(
            USER, DOMAIN, doh=doh_from(A2, MX2),
            crtsh_entries=crtsh_from(CERT2),
            now=T0 + 2 * DAY)
        self.assertIn("لا جديد", card3)

    def test_unmeasured_keeps_row(self):
        self.register()
        # round 2: b.com's A lookup FAILS —
        # unmeasured: not gone, row intact
        card = bot.brandwatch_check_card(
            USER, DOMAIN,
            doh=doh_from(A1, MX1,
                         fail_a={"b.com"}),
            crtsh_entries=crtsh_from(CERT1),
            now=T0 + DAY)
        self.assertIn("تعذّر قياس 1", card)
        self.assertNotIn("اختفى", card)
        stored = bot.brandwatch_candidates_for(
            USER, DOMAIN)
        self.assertTrue(bot._bw_existing(
            stored["b.com"]))
        # round 3: the lookup recovers and
        # the name is truly gone now
        card3 = bot.brandwatch_check_card(
            USER, DOMAIN,
            doh=doh_from({}, {}),
            crtsh_entries=crtsh_from(set()),
            now=T0 + 2 * DAY)
        self.assertIn("اختفى 3", card3)

    def test_all_fail_registration(self):
        card = bot.brandwatch_register_card(
            USER, DOMAIN, doh=boom_doh,
            crtsh_entries=crtsh_from(CERT1),
            now=T0)
        self.assertIn("بلا خط أساس", card)
        row = bot.brandwatch_get_brand(
            USER, DOMAIN)
        self.assertIsNotNone(row)
        self.assertFalse(row["has_baseline"])
        # retried manually: the first
        # successful round builds the
        # baseline, its entries are NOT news
        card2 = bot.brandwatch_check_card(
            USER, DOMAIN, doh=doh_from(A1, MX1),
            crtsh_entries=crtsh_from(CERT1),
            now=T0 + 3600)
        self.assertIn("بُني خط الأساس الآن",
                      card2)
        self.assertIn("3 نطاقاً", card2)

    def test_duplicate_and_cap(self):
        self.register()
        card = self.register()
        self.assertIn("مسجّل", card)
        self.register(domain="cd.com")
        self.register(domain="ef.com")
        card4 = bot.brandwatch_register_card(
            USER, "gh.com",
            doh=doh_from({}, {}),
            crtsh_entries=crtsh_from(set()),
            now=T0)
        self.assertIn("بلغت حدّ الرادار",
                      card4)

    def test_check_cap_accounting(self):
        # a varied 30-char SLD generates
        # far more than the 120-check cap
        domain = ("abcdefghijklmnopqrst"
                  "uvwxyzabcd.com")
        cen = bot.brandwatch_census(
            domain, doh=doh_from({}, {}),
            crtsh_entries=crtsh_from(set()))
        self.assertGreater(cen["generated"],
                           120)
        self.assertEqual(cen["checked"], 120)
        self.assertEqual(
            cen["unchecked"],
            cen["generated"] - 120)
        card = bot.brandwatch_register_card(
            USER, domain, doh=doh_from({}, {}),
            crtsh_entries=crtsh_from(set()),
            now=T0)
        self.assertIn("فوق حدّ الفحص", card)


# ------------------------- lazy tick

class LazyTickTest(BrandCase):

    def test_due_window(self):
        self.register()
        self.assertEqual(
            bot.brandwatch_due(T0 + 3600), [])
        self.assertEqual(
            bot.brandwatch_due(T0 + 25 * 3600),
            [(USER, DOMAIN)])

    def test_run_due_alerts_new_and_strong(self):
        self.register()
        sent = []
        due = bot.brandwatch_due(
            T0 + 25 * 3600)
        res = bot.brandwatch_run_due(
            due, doh=doh_from(A2, MX2),
            crtsh_entries=crtsh_from(CERT2),
            now=T0 + 25 * 3600,
            notify=lambda uid, txt:
                sent.append((uid, txt)))
        self.assertEqual(len(sent), 1)
        uid, txt = sent[0]
        self.assertEqual(uid, USER)
        self.assertIn("ba.com", txt)     # new
        self.assertIn("aab.com", txt)    # strengthened
        self.assertIn("تصاعدت إشاراته", txt)
        self.assertIn(bot._BW_DOCTRINE, txt)
        # the disappearance is NOT alerted
        self.assertNotIn("اختفى", txt)
        self.assertEqual(
            res[(USER, DOMAIN)]["gone"], 1)

    def test_run_due_quiet_round_silent(self):
        self.register()
        sent = []
        bot.brandwatch_run_due(
            bot.brandwatch_due(T0 + 25 * 3600),
            doh=doh_from(A1, MX1),
            crtsh_entries=crtsh_from(CERT1),
            now=T0 + 25 * 3600,
            notify=lambda uid, txt:
                sent.append((uid, txt)))
        self.assertEqual(sent, [])


# ------------------------- non-leak + remove

class NonLeakTest(BrandCase):

    def test_other_user_invisible(self):
        self.register()
        self.assertEqual(
            bot.brandwatch_brands_for(OTHER),
            [])
        card = bot.brandwatch_check_card(
            OTHER, DOMAIN,
            doh=doh_from(A2, MX2),
            crtsh_entries=crtsh_from(CERT2),
            now=T0 + DAY)
        self.assertIn("ليست من علاماتك", card)
        self.assertFalse(
            bot.brandwatch_remove(OTHER,
                                  DOMAIN))
        # the owner's brand is untouched
        self.assertIsNotNone(
            bot.brandwatch_get_brand(
                USER, DOMAIN))
        lst = bot.brandwatch_list_card(OTHER)
        self.assertIn("لا علامات مسجّلة",
                      lst)

    def test_remove(self):
        self.register()
        self.assertTrue(
            bot.brandwatch_remove(USER,
                                  DOMAIN))
        self.assertIsNone(
            bot.brandwatch_get_brand(
                USER, DOMAIN))
        self.assertEqual(
            bot.brandwatch_candidates_for(
                USER, DOMAIN), {})

    def test_list_card_from_storage(self):
        self.register()
        card = bot.brandwatch_list_card(USER)
        self.assertIn("علامة «ab.com»", card)
        self.assertIn("3 نطاقاً مشابهاً "
                      "موجوداً", card)


# ------------------------- handlers

class HandlerTest(BrandCase):

    def setUp(self):
        super().setUp()
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long

        def fake_send(chat_id, text,
                      markup=None):
            self.sent.append(
                (chat_id, text, markup))

        bot.send = fake_send
        bot.send_long = fake_send
        self._a = dict(A1)
        self._mx = dict(MX1)
        self._certs = set(CERT1)
        self._patches = [
            mock.patch.object(
                bot, "_doh_query",
                lambda name, rtype:
                    doh_from(self._a,
                             self._mx)(name,
                                       rtype)),
            mock.patch.object(
                bot, "_crtsh_entries",
                lambda domain:
                    crtsh_from(
                        self._certs)(domain))]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        bot.send = self._send
        bot.send_long = self._send_long
        bot.STATE.clear()

    def msg(self, text, uid=USER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid},
                "text": text}

    def cb(self, data, uid=USER):
        with mock.patch.object(
                bot, "tg", lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": uid},
                "message": {"chat":
                            {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_brandwatch_one_shot(self):
        bot.handle_message(
            self.msg("/brandwatch ab.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "خط الأساس: 3" in t
            for t in self.texts()))
        self.assertIsNotNone(
            bot.brandwatch_get_brand(
                USER, DOMAIN))

    def test_brandwatch_two_step(self):
        bot.handle_message(
            self.msg("/brandwatch"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "brandwatch_await_domain")
        bot.handle_message(self.msg("ab.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "سُجّلت علامة" in t
            for t in self.texts()))

    def test_brandwatch_callback(self):
        self.cb("brandwatch_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "brandwatch_await_domain")
        self.assertTrue(any(
            "رادار الانتحال" in t
            for t in self.texts()))

    def test_brandcheck_and_list_handlers(self):
        bot.handle_message(
            self.msg("/brandwatch ab.com"))
        self.sent.clear()
        bot.handle_message(
            self.msg("/brandcheck ab.com"))
        self.assertTrue(any(
            "لا جديد" in t
            for t in self.texts()))
        self.sent.clear()
        bot.handle_message(
            self.msg("/brandlist"))
        self.assertTrue(any(
            "علامة «ab.com»" in t
            for t in self.texts()))

    def test_brandcheck_two_step(self):
        bot.handle_message(
            self.msg("/brandwatch ab.com"))
        bot.handle_message(
            self.msg("/brandcheck"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "brandcheck_await_domain")
        bot.handle_message(self.msg("ab.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "فحص رادار الانتحال" in t
            for t in self.texts()))

    def test_brandremove_handler(self):
        bot.handle_message(
            self.msg("/brandwatch ab.com"))
        self.sent.clear()
        bot.handle_message(
            self.msg("/brandremove ab.com"))
        self.assertTrue(any(
            "أُزيلت علامة" in t
            for t in self.texts()))
        self.assertIsNone(
            bot.brandwatch_get_brand(
                USER, DOMAIN))

    def test_brandremove_two_step(self):
        bot.handle_message(
            self.msg("/brandwatch ab.com"))
        bot.handle_message(
            self.msg("/brandremove"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "brandremove_await_domain")
        bot.handle_message(self.msg("ab.com"))
        self.assertIsNone(
            bot.brandwatch_get_brand(
                USER, DOMAIN))

    def test_handler_non_leak(self):
        bot.handle_message(
            self.msg("/brandwatch ab.com"))
        self.sent.clear()
        bot.handle_message(
            self.msg("/brandcheck ab.com",
                     uid=OTHER))
        self.assertTrue(any(
            "ليست من علاماتك" in t
            for t in self.texts()))


# ------------------------- wiring

class CatalogAndVersionTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.100")

    def test_catalog_item(self):
        self.assertIn("(83) رادار الانتحال "
                      "والتصيّد",
                      bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("brandwatch_card",
                      callbacks)


if __name__ == "__main__":
    unittest.main()
