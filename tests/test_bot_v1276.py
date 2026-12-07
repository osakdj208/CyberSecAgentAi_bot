"""Tests for bot v12.76 — «رادار شهادات
الأسطول» (/certwatch).

The fleet certificate radar as the stronger
sibling of the single-site /tls deep card,
with tls_probe stubbed by scripted
certificates and a controllable clock: the
certificate identity (a SHA-256 over the
tuple parse_cert_der actually provides — no
serial exists); registration in both modes
(manual host list; program mode from the
caller's own dossier); baseline honesty (a
failed first probe = NO baseline, its first
later success builds it silently; the
thresholds a certificate is born inside are
recorded as alerted silently); the scripted
hand-computed threshold fixture (baseline at
31 days -> 30 alerts once -> 29 silent -> 14
alerts -> 7 alerts -> renewal replaces and
resets the threshold set -> 30 alerts again);
replacement detection; the down event (once,
no spam while down, recovery noted once);
the forecast ordering (nearest expiry first,
no-baseline hosts last); caps; the
own-data-only discipline (non-leak); and the
handler flows (/certwatch*, the states, the
certwatch_card callback, the prefix order).
"""
import datetime
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 761001
OTHER = 761002
CHAT = 777761

UTC = datetime.timezone.utc
T0 = datetime.datetime(
    2026, 12, 7, 15, 0, tzinfo=UTC)
NOW = T0.timestamp()
DAY = 86400

PROG = "برنامج مثال"
WATCH = "شهاداتي"

BOOM = RuntimeError("network down")


def cert_result(not_after, issuer="Example CA",
                issuer_org=None, subject=None,
                sans=None, not_before=None):
    """A tls_probe-shaped successful result
    carrying one scripted certificate."""
    nb = not_before if not_before is not None \
        else not_after - datetime.timedelta(
            days=90)
    cert = {
        "subject_cn": subject or "example.com",
        "subject_org": None,
        "subject": subject or "example.com",
        "issuer_cn": issuer,
        "issuer_org": issuer_org,
        "issuer": issuer,
        "not_before": nb,
        "not_after": not_after,
        "sans": sans if sans is not None
        else ["example.com"],
        "key_type": "RSA", "key_bits": 2048,
        "key_label": "RSA 2048 بت",
        "self_signed": False,
        "expired": False, "not_yet_valid": False,
        "days_left": None, "name_mismatch": False}
    return {"host": "x",
            "default": {"ok": True,
                        "version": "TLSv1.3",
                        "cipher": "TLS_AES_256_GCM_SHA384",
                        "cipher_bits": 256},
            "protocols": {}, "cert": cert,
            "verify": {"ok": True},
            "hsts": {"ok": True, "present": True,
                     "value": "max-age=1"}}


def fail_result(error="SSLError"):
    return {"host": "x",
            "default": {"ok": False,
                        "error": error},
            "protocols": {}, "cert": None,
            "verify": {"ok": None},
            "hsts": {"ok": False, "present": None,
                     "value": None}}


def probe_of(table, default=None):
    def _probe(host):
        val = table.get(host, default)
        if isinstance(val, Exception):
            raise val
        if val is None:
            raise RuntimeError(
                f"no stub for {host}")
        return val
    return _probe


def days_from(base_dt, days):
    return base_dt + datetime.timedelta(
        days=days)


def make_dossier(uid=USER, name=PROG,
                 in_assets=("example.com",),
                 map_data=None):
    extracted = {"in": list(in_assets), "out": [],
                 "prohibitions": [], "headers": [],
                 "bounty": []}
    bot._prog_save_dossier(
        uid, name, extracted, "نص سياسة محفوظ",
        map_data if map_data is not None else
        {"built_ts": NOW, "roots": {},
         "skipped": []}, NOW)


def clean():
    with bot.db() as c:
        c.execute("DELETE FROM cert_watches")
        c.execute("DELETE FROM cert_hosts")
        c.execute("DELETE FROM program_twins")
        c.execute("DELETE FROM program_dossiers")


def register_manual(uid=USER, name=WATCH,
                    hosts=("example.com",),
                    probe=None, now=NOW):
    return bot.certwatch_register_card(
        uid, name + "\n" + "\n".join(hosts),
        probe=probe or probe_of(
            {}, default=cert_result(
                days_from(T0, 100))), now=now)


def host_row(uid=USER, watch=WATCH,
             host="example.com"):
    rows = bot.certwatch_hosts_for(uid, watch)
    for r in rows:
        if r["host"] == host:
            return r
    return None


class IdentityTests(unittest.TestCase):

    def setUp(self):
        clean()

    def test_identity_stable_and_sensitive(self):
        cert = cert_result(days_from(T0, 90))[
            "cert"]
        a = bot._cw_cert_identity(cert)
        b = bot._cw_cert_identity(dict(cert))
        self.assertEqual(a, b)
        self.assertEqual(len(a), 64)
        changed = dict(cert)
        changed["issuer"] = "Other CA"
        self.assertNotEqual(
            a, bot._cw_cert_identity(changed))
        changed = dict(cert)
        changed["not_after"] = days_from(T0, 91)
        self.assertNotEqual(
            a, bot._cw_cert_identity(changed))
        changed = dict(cert)
        changed["sans"] = ["example.com",
                            "www.example.com"]
        self.assertNotEqual(
            a, bot._cw_cert_identity(changed))

    def test_snapshot_recomputes_days_left(self):
        # the probe's own days_left is never
        # trusted: the snapshot recomputes from
        # not_after against the injected clock
        res = cert_result(days_from(T0, 31))
        res["cert"]["days_left"] = 999
        snap, err = bot._cw_snapshot_of(res, NOW)
        self.assertIsNone(err)
        self.assertEqual(snap["days_left"], 31)
        snap2, _ = bot._cw_snapshot_of(
            res, NOW + 2 * DAY)
        self.assertEqual(snap2["days_left"], 29)

    def test_snapshot_failures(self):
        snap, err = bot._cw_snapshot_of(
            fail_result("SSLError"), NOW)
        self.assertIsNone(snap)
        self.assertEqual(err, "SSLError")
        nocert = cert_result(days_from(T0, 10))
        nocert["cert"] = None
        snap, err = bot._cw_snapshot_of(nocert,
                                        NOW)
        self.assertIsNone(snap)
        self.assertEqual(err, "تعذّرت قراءة "
                              "الشهادة")

    def test_initial_alerted(self):
        self.assertEqual(
            bot._cw_initial_alerted(31), [])
        self.assertEqual(
            bot._cw_initial_alerted(30), [30])
        self.assertEqual(
            bot._cw_initial_alerted(20), [30])
        self.assertEqual(
            bot._cw_initial_alerted(14),
            [30, 14])
        self.assertEqual(
            bot._cw_initial_alerted(3),
            [30, 14, 7])
        self.assertEqual(
            bot._cw_initial_alerted(-2),
            [30, 14, 7])


class RegistrationTests(unittest.TestCase):

    def setUp(self):
        clean()

    def test_register_manual(self):
        card = register_manual()
        self.assertIn("سُجّلت مراقبة", card)
        self.assertIn("المصدر: قائمة يدوية",
                      card)
        self.assertIn("Example CA", card)
        self.assertIn("بقي 100 يوماً", card)
        watches = bot.certwatch_watches_for(USER)
        self.assertEqual(len(watches), 1)
        self.assertEqual(watches[0]["source"],
                         "manual")
        row = host_row()
        self.assertEqual(row["has_baseline"], 1)
        self.assertEqual(row["issuer"],
                         "Example CA")
        self.assertEqual(row["alerted"], [])
        self.assertEqual(row["down"], 0)
        self.assertEqual(
            row["not_after_ts"],
            days_from(T0, 100).timestamp())

    def test_register_dedupe_and_url_tokens(self):
        card = bot.certwatch_register_card(
            USER, WATCH + "\nhttps://example.com/x"
            "\nexample.com, example.org",
            probe=probe_of(
                {}, default=cert_result(
                    days_from(T0, 100))), now=NOW)
        self.assertIn("سُجّلت مراقبة", card)
        rows = bot.certwatch_hosts_for(USER,
                                       WATCH)
        self.assertEqual([r["host"] for r in rows],
                         ["example.com",
                          "example.org"])

    def test_register_parse_errors(self):
        card = bot.certwatch_register_card(
            USER, WATCH + "\nnot a host!!",
            probe=probe_of({}), now=NOW)
        self.assertTrue(card.startswith("❌"))
        self.assertEqual(
            bot.certwatch_watches_for(USER), [])
        hosts = "\n".join(
            f"h{i}.example.com" for i in range(31))
        card = bot.certwatch_register_card(
            USER, WATCH + "\n" + hosts,
            probe=probe_of({}), now=NOW)
        self.assertIn("يتجاوز الحدّ", card)
        card = bot.certwatch_register_card(
            USER, "x\nexample.com",
            probe=probe_of({}), now=NOW)
        self.assertTrue(card.startswith("❌"))

    def test_register_watch_cap_and_duplicate(self):
        for i in range(3):
            register_manual(name=f"مراقبة {i}")
        card = register_manual(name="مراقبة رابعة")
        self.assertIn("بلغت حدّ الرادار", card)
        card = register_manual(name="مراقبة 0")
        self.assertIn("مسجّلة في رادار شهادات "
                      "الأسطول أصلاً", card)

    def test_register_failed_probe_no_baseline(self):
        card = register_manual(
            probe=probe_of({}, default=BOOM))
        self.assertIn("بلا خط أساس", card)
        self.assertIn("RuntimeError", card)
        row = host_row()
        self.assertEqual(row["has_baseline"], 0)
        self.assertIsNone(row["identity"])
        self.assertIsNone(row["not_after_ts"])

    def test_register_born_inside_thresholds(self):
        # a certificate first seen at 20 days
        # does NOT «cross» 30 for us — the
        # threshold is recorded as alerted at
        # birth, silently
        card = register_manual(
            probe=probe_of(
                {}, default=cert_result(
                    days_from(T0, 20))))
        self.assertIn("بقي 20 يوماً", card)
        row = host_row()
        self.assertEqual(row["alerted"], [30])

    def test_register_program_mode(self):
        names = ["api.example.com",
                 "www.example.com"]
        map_data = {
            "built_ts": NOW,
            "roots": {"example.com": {
                "count": 2, "names": names,
                "failed": False,
                "truncated": False}},
            "skipped": []}
        make_dossier(in_assets=("*.example.com",),
                     map_data=map_data)
        card = bot.certwatch_register_card(
            USER, PROG,
            probe=probe_of(
                {}, default=cert_result(
                    days_from(T0, 100))), now=NOW)
        self.assertIn("المصدر: ملف البرنامج",
                      card)
        rows = bot.certwatch_hosts_for(USER,
                                       PROG)
        self.assertEqual(
            [r["host"] for r in rows],
            ["api.example.com", "example.com",
             "www.example.com"])
        self.assertTrue(
            all(r["has_baseline"] for r in rows))

    def test_register_program_mode_cap_named(self):
        names = [f"sub{i}.example.com"
                 for i in range(35)]
        map_data = {
            "built_ts": NOW,
            "roots": {"example.com": {
                "count": 35, "names": names,
                "failed": False,
                "truncated": False}},
            "skipped": []}
        make_dossier(in_assets=("example.com",),
                     map_data=map_data)
        card = bot.certwatch_register_card(
            USER, PROG,
            probe=probe_of(
                {}, default=cert_result(
                    days_from(T0, 100))), now=NOW)
        self.assertIn("لم يُسجَّلوا", card)
        self.assertIn("sub34.example.com", card)
        rows = bot.certwatch_hosts_for(USER,
                                       PROG)
        self.assertEqual(len(rows), 30)

    def test_register_program_missing_dossier(self):
        card = bot.certwatch_register_card(
            USER, "برنامج وهمي",
            probe=probe_of({}), now=NOW)
        self.assertIn("ليس اسم ملف برنامج عندك",
                      card)
        self.assertEqual(
            bot.certwatch_watches_for(USER), [])


class ThresholdFixtureTests(unittest.TestCase):
    """The scripted hand-computed fixture: one
    host, one fixed certificate expiring 31
    days after T0. Baseline at 31 -> check at
    +1d crosses 30 (one event) -> +2d silent ->
    +17d crosses 14 -> +24d crosses 7 -> the
    certificate is RENEWED (new issuer, +90d)
    -> replacement event and the threshold set
    resets -> +85d crosses 30 again."""

    HOST = "soon.example.com"
    EXPIRY = days_from(T0, 31)

    def setUp(self):
        clean()
        self.cert = cert_result(self.EXPIRY)
        register_manual(
            hosts=(self.HOST,),
            probe=probe_of(
                {}, default=self.cert), now=NOW)
        self.watch = bot.certwatch_get_watch(
            USER, WATCH)

    def run_at(self, ts, probe=None):
        return bot.certwatch_run_check(
            USER, self.watch,
            probe=probe or probe_of(
                {}, default=self.cert), now=ts)

    def test_threshold_script(self):
        row = host_row(host=self.HOST)
        self.assertEqual(row["alerted"], [])
        # +1d: 30 days left -> threshold 30
        res = self.run_at(NOW + 1 * DAY)
        ev = res["events"][self.HOST]
        self.assertEqual(
            [(e["kind"], e["threshold"])
             for e in ev],
            [("threshold", 30)])
        self.assertEqual(ev[0]["days_left"], 30)
        self.assertEqual(
            host_row(host=self.HOST)["alerted"],
            [30])
        # +2d: 29 days -> silence
        res = self.run_at(NOW + 2 * DAY)
        self.assertEqual(res["events"], {})
        # +17d: 14 days -> threshold 14
        res = self.run_at(NOW + 17 * DAY)
        self.assertEqual(
            [(e["kind"], e["threshold"])
             for e in
             res["events"][self.HOST]],
            [("threshold", 14)])
        # +24d: 7 days -> threshold 7
        res = self.run_at(NOW + 24 * DAY)
        self.assertEqual(
            [(e["kind"], e["threshold"])
             for e in
             res["events"][self.HOST]],
            [("threshold", 7)])
        self.assertEqual(
            host_row(host=self.HOST)["alerted"],
            [30, 14, 7])
        # +25d: 6 days left, nothing left to
        # cross -> silence
        res = self.run_at(NOW + 25 * DAY)
        self.assertEqual(res["events"], {})

    def test_renewal_replaces_and_resets(self):
        self.run_at(NOW + 1 * DAY)
        self.run_at(NOW + 17 * DAY)
        before = host_row(host=self.HOST)
        self.assertEqual(before["alerted"],
                         [30, 14])
        renewed = cert_result(
            days_from(T0, 24 + 90),
            issuer="Renewed CA")
        res = self.run_at(
            NOW + 24 * DAY,
            probe=probe_of({}, default=renewed))
        ev = res["events"][self.HOST]
        self.assertEqual([e["kind"] for e in ev],
                         ["replaced"])
        self.assertEqual(ev[0]["old"]["issuer"],
                         "Example CA")
        self.assertEqual(ev[0]["new"]["issuer"],
                         "Renewed CA")
        self.assertEqual(ev[0]["new"]["days_left"],
                         90)
        row = host_row(host=self.HOST)
        self.assertNotEqual(row["identity"],
                            before["identity"])
        # the threshold set reset for the new
        # certificate
        self.assertEqual(row["alerted"], [])
        # ...so crossing 30 fires again for it
        res = self.run_at(
            NOW + (24 + 61) * DAY,
            probe=probe_of({}, default=renewed))
        self.assertEqual(
            [(e["kind"], e["threshold"])
             for e in
             res["events"][self.HOST]],
            [("threshold", 30)])

    def test_lazy_alert_text_and_silence(self):
        notes = []
        bot.certwatch_run_due(
            [(USER, WATCH)],
            probe=probe_of({}, default=self.cert),
            now=NOW + 1 * DAY,
            notify=lambda uid, text: notes.append(
                (uid, text)))
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0][0], USER)
        card = notes[0][1]
        self.assertIn("تنبيه رادار شهادات "
                      "الأسطول", card)
        self.assertIn("عتبة 30", card)
        self.assertIn(self.HOST, card)
        # the same state again: silence
        notes.clear()
        bot.certwatch_run_due(
            [(USER, WATCH)],
            probe=probe_of({}, default=self.cert),
            now=NOW + 2 * DAY,
            notify=lambda uid, text: notes.append(
                (uid, text)))
        self.assertEqual(notes, [])


class DownFixtureTests(unittest.TestCase):
    """Failure-after-success: the down event
    fires once, stays silent while down, and
    the recovery is noted exactly once."""

    HOST = "ok.example.com"

    def setUp(self):
        clean()
        self.cert = cert_result(
            days_from(T0, 100))
        register_manual(
            hosts=(self.HOST,),
            probe=probe_of(
                {}, default=self.cert), now=NOW)
        self.watch = bot.certwatch_get_watch(
            USER, WATCH)

    def test_down_once_recovery_once(self):
        fail = probe_of({}, default=fail_result())
        res = bot.certwatch_run_check(
            USER, self.watch, probe=fail,
            now=NOW + DAY)
        self.assertEqual(
            [e["kind"] for e in
             res["events"][self.HOST]], ["down"])
        self.assertEqual(
            res["events"][self.HOST][0]["error"],
            "SSLError")
        self.assertEqual(
            host_row(host=self.HOST)["down"], 1)
        # still down: no spam
        res = bot.certwatch_run_check(
            USER, self.watch, probe=fail,
            now=NOW + 2 * DAY)
        self.assertEqual(res["events"], {})
        self.assertEqual(
            host_row(host=self.HOST)["down"], 1)
        # recovery: noted once
        ok = probe_of({}, default=self.cert)
        res = bot.certwatch_run_check(
            USER, self.watch, probe=ok,
            now=NOW + 3 * DAY)
        self.assertEqual(
            [e["kind"] for e in
             res["events"][self.HOST]],
            ["recovered"])
        self.assertEqual(
            host_row(host=self.HOST)["down"], 0)
        res = bot.certwatch_run_check(
            USER, self.watch, probe=ok,
            now=NOW + 4 * DAY)
        self.assertEqual(res["events"], {})

    def test_down_then_replaced_on_recovery(self):
        fail = probe_of({}, default=fail_result())
        bot.certwatch_run_check(
            USER, self.watch, probe=fail,
            now=NOW + DAY)
        renewed = cert_result(
            days_from(T0, 200), issuer="New CA")
        res = bot.certwatch_run_check(
            USER, self.watch,
            probe=probe_of({}, default=renewed),
            now=NOW + 2 * DAY)
        self.assertEqual(
            [e["kind"] for e in
             res["events"][self.HOST]],
            ["recovered", "replaced"])


class BaselineHonestyTests(unittest.TestCase):

    def setUp(self):
        clean()

    def test_first_success_builds_silently(self):
        register_manual(
            probe=probe_of({}, default=BOOM))
        watch = bot.certwatch_get_watch(USER,
                                        WATCH)
        res = bot.certwatch_run_check(
            USER, watch,
            probe=probe_of(
                {}, default=cert_result(
                    days_from(T0, 50))),
            now=NOW + DAY)
        self.assertEqual(res["baseline_built"],
                         ["example.com"])
        self.assertEqual(res["events"], {})
        row = host_row()
        self.assertEqual(row["has_baseline"], 1)
        self.assertEqual(row["alerted"], [])
        # and the lazy runner stays silent
        notes = []
        bot.certwatch_run_due(
            [(USER, WATCH)],
            probe=probe_of(
                {}, default=cert_result(
                    days_from(T0, 50))),
            now=NOW + 2 * DAY,
            notify=lambda uid, text: notes.append(
                (uid, text)))
        self.assertEqual(notes, [])

    def test_lazy_tick_no_due_is_false(self):
        clean()
        self.assertFalse(bot.certwatch_lazy_tick(
            NOW))

    def test_due_window(self):
        register_manual(now=NOW)
        self.assertEqual(
            bot.certwatch_due(NOW + 3600), [])
        self.assertEqual(
            bot.certwatch_due(NOW + 25 * 3600),
            [(USER, WATCH)])


class ForecastTests(unittest.TestCase):
    """Four hosts with expiries at +5, +40,
    +12 days and one unmeasurable: the
    /certcheck forecast order is exactly
    5, 12, 40, then the no-baseline host."""

    def setUp(self):
        clean()
        table = {
            "a40.example.com": cert_result(
                days_from(T0, 40)),
            "b05.example.com": cert_result(
                days_from(T0, 5)),
            "c12.example.com": cert_result(
                days_from(T0, 12)),
            "dnone.example.com": BOOM,
        }
        register_manual(
            hosts=("a40.example.com",
                   "b05.example.com",
                   "c12.example.com",
                   "dnone.example.com"),
            probe=probe_of(table), now=NOW)
        self.table = table

    def test_forecast_order_exact(self):
        card = bot.certwatch_check_card(
            USER, WATCH,
            probe=probe_of(self.table), now=NOW)
        self.assertIn("لا أحداث", card)
        lines = [ln for ln in card.splitlines()
                 if ln.startswith("• ")]
        hosts = [ln.split(" — ")[0][2:]
                 for ln in lines]
        self.assertEqual(
            hosts,
            ["b05.example.com",
             "c12.example.com",
             "a40.example.com",
             "dnone.example.com"])
        self.assertIn("بقي 5 يوماً", lines[0])
        self.assertIn("⏰ حرجة", lines[0])
        self.assertIn("⚠️ قريبة", lines[1])
        self.assertIn("بلا خط أساس", lines[3])

    def test_check_card_reports_events(self):
        # a40 was baselined at 40 days with an
        # empty alerted set; eleven days later
        # it stands at 29 and crosses 30 in the
        # manual check card
        card = bot.certwatch_check_card(
            USER, WATCH, probe=probe_of(self.table),
            now=NOW + 11 * DAY)
        self.assertIn("عبرت شهادته عتبة 30",
                      card)
        self.assertIn("a40.example.com", card)


class ManagementTests(unittest.TestCase):

    def setUp(self):
        clean()
        table = {
            "near.example.com": cert_result(
                days_from(T0, 9)),
            "far.example.com": cert_result(
                days_from(T0, 80)),
        }
        register_manual(
            hosts=("near.example.com",
                   "far.example.com"),
            probe=probe_of(table), now=NOW)
        self.table = table

    def test_list_card_nearest_from_storage(self):
        card = bot.certwatch_list_card(
            USER, now=NOW + 2 * DAY)
        self.assertIn(WATCH, card)
        self.assertIn("بخط أساس: 2", card)
        self.assertIn("الأقرب انتهاءً: "
                      "near.example.com", card)
        # storage ages honestly: 9 - 2 = 7
        self.assertIn("بقي 7 يوماً", card)
        other = bot.certwatch_list_card(
            OTHER, now=NOW)
        self.assertIn("لا مراقبات مسجّلة", other)
        self.assertNotIn("near.example.com",
                         other)

    def test_remove_and_nonleak(self):
        register_manual(uid=OTHER)
        card = bot.certwatch_check_card(
            OTHER, "مراقبة-غير-موجودة",
            probe=probe_of({}), now=NOW)
        self.assertIn("ليست من مراقباتك", card)
        self.assertFalse(
            bot.certwatch_remove(OTHER, "لا-شيء"))
        # a watch only USER owns is invisible
        # to OTHER: he can neither check nor
        # remove it
        register_manual(name="مراقبة سرية")
        card = bot.certwatch_check_card(
            OTHER, "مراقبة سرية",
            probe=probe_of({}), now=NOW)
        self.assertIn("ليست من مراقباتك", card)
        self.assertFalse(
            bot.certwatch_remove(OTHER,
                                 "مراقبة سرية"))
        self.assertIsNotNone(
            bot.certwatch_get_watch(USER,
                                    "مراقبة سرية"))
        self.assertTrue(
            bot.certwatch_remove(USER, WATCH))
        self.assertIsNone(
            bot.certwatch_get_watch(USER, WATCH))
        self.assertEqual(
            bot.certwatch_hosts_for(USER, WATCH),
            [])
        # the other user's same-name watch
        # survives
        self.assertIsNotNone(
            bot.certwatch_get_watch(OTHER, WATCH))


class HandlerTests(unittest.TestCase):

    def setUp(self):
        clean()
        bot.STATE.pop(CHAT, None)
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long
        bot.send = lambda cid, text, markup=None: \
            self.sent.append((cid, text))
        bot.send_long = lambda cid, text, \
            markup=None: self.sent.append((cid, text))

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long

    def msg(self, text, uid=USER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid}, "text": text}

    def texts(self):
        return [t for _c, t in self.sent]

    def test_command_and_state_flows(self):
        ok = probe_of(
            {}, default=cert_result(
                days_from(T0, 100)))
        with mock.patch.object(bot, "tls_probe",
                               ok):
            bot.handle_message(
                self.msg("/certwatch"))
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "cert_await_registration")
            self.assertIn("رادار شهادات الأسطول",
                          self.texts()[-1])
            bot.handle_message(self.msg(
                WATCH + "\nexample.com"))
            self.assertIn("سُجّلت مراقبة",
                          self.texts()[-1])
            self.assertNotIn(CHAT, bot.STATE)
            bot.handle_message(
                self.msg("/certlist"))
            self.assertIn(WATCH, self.texts()[-1])
            bot.handle_message(
                self.msg("/certcheck"))
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "certcheck_await_name")
            bot.handle_message(self.msg(WATCH))
            self.assertIn("الأقرب انتهاءً",
                          self.texts()[-1])
            bot.handle_message(self.msg(
                "/certremove " + WATCH))
            self.assertIn("أُزيلت مراقبة",
                          self.texts()[-1])
            self.assertIsNone(
                bot.certwatch_get_watch(USER,
                                        WATCH))

    def test_one_shot_registration(self):
        ok = probe_of(
            {}, default=cert_result(
                days_from(T0, 100)))
        with mock.patch.object(bot, "tls_probe",
                               ok):
            bot.handle_message(self.msg(
                "/certwatch " + WATCH
                + "\nexample.com"))
            self.assertIn("سُجّلت مراقبة",
                          self.texts()[-1])

    def test_cert_prefix_order(self):
        # /certlist and /certcheck must not be
        # swallowed by the bare /certwatch route
        bot.handle_message(self.msg("/certlist"))
        self.assertIn("لا مراقبات مسجّلة",
                      self.texts()[-1])
        self.assertNotIn(CHAT, bot.STATE)
        bot.handle_message(self.msg("/certcheck"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "certcheck_await_name")

    def test_callback_and_catalog(self):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cb1",
                "data": "certwatch_card",
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "cert_await_registration")
        self.assertEqual(bot.BOT_VERSION,
                         "v12.101")
        self.assertIn("(70) رادار شهادات "
                      "الأسطول", bot.CATALOG_NOTE)
        flat = [btn["callback_data"] for row in
                bot.MAIN_KB["inline_keyboard"]
                for btn in row]
        self.assertIn("certwatch_card", flat)


if __name__ == "__main__":
    unittest.main()
