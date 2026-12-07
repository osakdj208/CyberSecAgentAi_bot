"""Tests for bot v12.75 — «نبض الأسطول» (/fleet).

The fleet pulse as the stronger sibling of the
single-host liveness/DNS checks, with every
fetcher stubbed: the pure diff (went-dark /
came-alive / DNS answer-set moves, per type,
only where both sides were observed);
registration in both modes (manual host list;
program mode from the caller's own dossier —
roots plus the stored CT names of its map and
twin, capped with skipped extras named);
baseline honesty (both legs failing = NO
baseline, its first later success builds it
silently — never an alert; one leg answering =
a declared partial baseline whose missing leg
completes silently; a transport failure is a
down observation only for an asset seen
answering before); the scripted three-step
hand-computed lazy fixture (one goes dark, one
comes alive, one A-set moves, one unchanged ->
exactly 3 alert lines); management cards; the
own-data-only discipline (non-leak); and the
handler flows (/fleet*, the states, the
fleet_card callback, the /fleet prefix order).
"""
import datetime
import os
import sys
import tempfile
import unittest
import urllib.parse
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 751001
OTHER = 751002
CHAT = 777751

UTC = datetime.timezone.utc
NOW = datetime.datetime(
    2026, 12, 7, 15, 0, tzinfo=UTC).timestamp()
NOW2 = NOW + 25 * 3600
NOW3 = NOW + 50 * 3600

PROG = "برنامج مثال"
FLEET = "أسطولي"

BOOM = RuntimeError("network down")


def fetched(status=200):
    return {"final_url": "https://x/", "status": status,
            "headers": {}, "cookies": "",
            "cookie_names": [], "body": "",
            "truncated": False}


def fetch_of(table, default=None):
    def _fetch(url):
        host = urllib.parse.urlparse(url).hostname
        val = table.get(host, default)
        if isinstance(val, Exception):
            raise val
        if val is None:
            raise RuntimeError(f"no stub for {host}")
        return val
    return _fetch


def doh_of(table, default=None):
    def _doh(name, rtype):
        val = table.get((name, rtype), default)
        if isinstance(val, Exception):
            raise val
        return val
    return _doh


OK = fetched(200)

F_ALL = fetch_of({}, default=OK)
D_ALL = doh_of({}, default=[])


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
        c.execute("DELETE FROM fleets")
        c.execute("DELETE FROM fleet_assets")
        c.execute("DELETE FROM program_twins")
        c.execute("DELETE FROM program_dossiers")


def register_manual(uid=USER, name=FLEET,
                    hosts=("example.com",),
                    fetch=None, doh=None, now=NOW):
    return bot.fleet_register_card(
        uid, name + "\n" + "\n".join(hosts),
        tech_fetch=fetch or F_ALL,
        doh_query=doh or D_ALL, now=now)


class DiffTests(unittest.TestCase):

    def setUp(self):
        clean()

    def test_diff_dark_and_alive(self):
        old = {"alive": 1, "status": 200,
               "a": ["1.1.1.1"], "aaaa": []}
        new = {"alive": 0, "status": None,
               "a": ["1.1.1.1"], "aaaa": []}
        d = bot.fleet_diff(old, new)
        self.assertEqual(
            d, [{"kind": "dark", "old_status": 200}])
        d2 = bot.fleet_diff(new, old)
        self.assertEqual(
            d2, [{"kind": "alive", "status": 200}])

    def test_diff_dns_per_type(self):
        old = {"alive": 1, "status": 200,
               "a": ["1.1.1.1"], "aaaa": ["::1"]}
        new = {"alive": 1, "status": 200,
               "a": ["2.2.2.2"], "aaaa": ["::1"]}
        d = bot.fleet_diff(old, new)
        self.assertEqual(len(d), 1)
        self.assertEqual(d[0]["kind"], "dns")
        self.assertEqual(d[0]["types"], ["a"])
        self.assertEqual(d[0]["old"],
                         {"a": ["1.1.1.1"]})
        self.assertEqual(d[0]["new"],
                         {"a": ["2.2.2.2"]})
        both = {"alive": 1, "status": 200,
                "a": ["9.9.9.9"], "aaaa": ["::2"]}
        d2 = bot.fleet_diff(old, both)
        self.assertEqual(d2[0]["types"],
                         ["a", "aaaa"])

    def test_diff_unobserved_never_diffs(self):
        old = {"alive": None, "status": None,
               "a": None, "aaaa": ["::1"]}
        new = {"alive": 1, "status": 200,
               "a": ["1.1.1.1"], "aaaa": ["::1"]}
        self.assertEqual(bot.fleet_diff(old, new),
                         [])
        same = {"alive": 1, "status": 200,
                "a": ["1.1.1.1"], "aaaa": []}
        self.assertEqual(
            bot.fleet_diff(same, dict(same)), [])

    def test_norm_answers(self):
        self.assertEqual(
            bot._fl_norm_answers(
                ["1.1.1.1.", "EXAMPLE.com.",
                 "1.1.1.1", " ", "2.2.2.2"]),
            ["1.1.1.1", "2.2.2.2", "example.com"])


class RegistrationTests(unittest.TestCase):

    def setUp(self):
        clean()

    def test_register_manual(self):
        doh = doh_of({("example.com", "A"):
                      ["1.1.1.1"],
                      ("example.com", "AAAA"): []})
        card = register_manual(doh=doh)
        self.assertIn("سُجّل أسطول", card)
        self.assertIn("المصدر: قائمة يدوية", card)
        self.assertIn("حيّ (HTTP 200)", card)
        self.assertIn("A: 1", card)
        fleets = bot.fleet_fleets_for(USER)
        self.assertEqual(len(fleets), 1)
        self.assertEqual(fleets[0]["source"],
                         "manual")
        assets = bot.fleet_assets_for(USER, FLEET)
        self.assertEqual(len(assets), 1)
        a = assets[0]
        self.assertEqual(a["has_baseline"], 1)
        self.assertEqual(a["alive"], 1)
        self.assertEqual(a["status"], 200)
        self.assertEqual(a["a"], ["1.1.1.1"])
        self.assertEqual(a["aaaa"], [])

    def test_register_dedupe_and_url_tokens(self):
        card = bot.fleet_register_card(
            USER, FLEET + "\nhttps://example.com/x"
            "\nexample.com, example.org",
            tech_fetch=F_ALL, doh_query=D_ALL,
            now=NOW)
        self.assertIn("سُجّل أسطول", card)
        assets = bot.fleet_assets_for(USER, FLEET)
        self.assertEqual(
            [a["asset"] for a in assets],
            ["example.com", "example.org"])

    def test_register_parse_errors(self):
        card = bot.fleet_register_card(
            USER, FLEET + "\nnot a host!!",
            tech_fetch=F_ALL, doh_query=D_ALL,
            now=NOW)
        self.assertTrue(card.startswith("❌"))
        self.assertEqual(bot.fleet_fleets_for(USER),
                         [])
        hosts = "\n".join(
            f"h{i}.example.com" for i in range(31))
        card = bot.fleet_register_card(
            USER, FLEET + "\n" + hosts,
            tech_fetch=F_ALL, doh_query=D_ALL,
            now=NOW)
        self.assertIn("يتجاوز الحدّ", card)
        card = bot.fleet_register_card(
            USER, "x\nexample.com",
            tech_fetch=F_ALL, doh_query=D_ALL,
            now=NOW)
        self.assertTrue(card.startswith("❌"))

    def test_register_fleet_cap_and_duplicate(self):
        for i in range(3):
            register_manual(name=f"أسطول {i}")
        card = register_manual(name="أسطول رابع")
        self.assertIn("بلغت حدّ النبض", card)
        card = register_manual(name="أسطول 0")
        self.assertIn("مسجّل في نبض الأسطول أصلاً",
                      card)

    def test_register_no_baseline_both_legs_fail(self):
        fetch = fetch_of({}, default=BOOM)
        doh = doh_of({}, default=None)
        card = register_manual(fetch=fetch, doh=doh)
        self.assertIn("بلا خط أساس", card)
        a = bot.fleet_assets_for(USER, FLEET)[0]
        self.assertEqual(a["has_baseline"], 0)
        self.assertIsNone(a["alive"])
        self.assertIsNone(a["a"])

    def test_register_partial_baselines(self):
        # liveness only: DNS fails outright
        card = register_manual(doh=doh_of({},
                                           default=None))
        self.assertIn("خط أساس جزئي: حيّ", card)
        a = bot.fleet_assets_for(USER, FLEET)[0]
        self.assertEqual(a["has_baseline"], 1)
        self.assertEqual(a["alive"], 1)
        self.assertIsNone(a["a"])
        # DNS only: the GET fails, DoH answers
        clean()
        fetch = fetch_of({}, default=BOOM)
        doh = doh_of({("example.com", "A"):
                      ["5.5.5.5"]}, default=[])
        card = register_manual(fetch=fetch, doh=doh)
        self.assertIn("خط أساس جزئي: إجابات DNS",
                      card)
        a = bot.fleet_assets_for(USER, FLEET)[0]
        self.assertEqual(a["has_baseline"], 1)
        self.assertIsNone(a["alive"])
        self.assertEqual(a["a"], ["5.5.5.5"])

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
        bot._twin_save(USER, PROG, {
            "built_ts": NOW,
            "roots": {"example.com": {
                "ct": {"ok": True,
                       "names": ["dev.example.com",
                                 "api.example.com"]}}}})
        # derivation order: roots first, then the
        # stored CT names sorted
        dossier = bot.program_get_dossier(USER,
                                          PROG)
        self.assertEqual(
            bot._fl_program_assets(USER, dossier),
            ["example.com", "api.example.com",
             "dev.example.com", "www.example.com"])
        card = bot.fleet_register_card(
            USER, PROG, tech_fetch=F_ALL,
            doh_query=D_ALL, now=NOW)
        self.assertIn("المصدر: ملف البرنامج", card)
        assets = bot.fleet_assets_for(USER, PROG)
        self.assertEqual(
            [a["asset"] for a in assets],
            ["api.example.com", "dev.example.com",
             "example.com", "www.example.com"])
        self.assertTrue(
            all(a["has_baseline"] for a in assets))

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
        card = bot.fleet_register_card(
            USER, PROG, tech_fetch=F_ALL,
            doh_query=D_ALL, now=NOW)
        self.assertIn("لم تُسجَّل", card)
        self.assertIn("sub34.example.com", card)
        assets = bot.fleet_assets_for(USER, PROG)
        self.assertEqual(len(assets), 30)

    def test_register_program_missing_dossier(self):
        card = bot.fleet_register_card(
            USER, "برنامج وهمي", tech_fetch=F_ALL,
            doh_query=D_ALL, now=NOW)
        self.assertIn("ليس اسم ملف برنامج عندك",
                      card)
        self.assertEqual(bot.fleet_fleets_for(USER),
                         [])


class CheckTests(unittest.TestCase):

    def setUp(self):
        clean()

    def test_first_success_builds_baseline_silently(self):
        fetch = fetch_of({}, default=BOOM)
        doh = doh_of({}, default=None)
        register_manual(fetch=fetch, doh=doh)
        fleet = bot.fleet_get_fleet(USER, FLEET)
        res = bot.fleet_run_check(
            USER, fleet, tech_fetch=F_ALL,
            doh_query=D_ALL, now=NOW2)
        self.assertEqual(res["baseline_built"],
                         ["example.com"])
        self.assertEqual(res["changes"], {})
        # and the lazy runner stays silent for it
        notes = []
        bot.fleet_run_due(
            [(USER, FLEET)], tech_fetch=F_ALL,
            doh_query=D_ALL, now=NOW3,
            notify=lambda uid, text: notes.append(
                (uid, text)))
        self.assertEqual(notes, [])

    def test_partial_completion_is_silent(self):
        # DNS-only partial baseline
        fetch = fetch_of({}, default=BOOM)
        doh = doh_of({("example.com", "A"):
                      ["5.5.5.5"]}, default=[])
        register_manual(fetch=fetch, doh=doh)
        fleet = bot.fleet_get_fleet(USER, FLEET)
        res = bot.fleet_run_check(
            USER, fleet, tech_fetch=F_ALL,
            doh_query=doh, now=NOW2)
        # the GET answering now is the liveness
        # leg's FIRST observation — no «came
        # alive» alert may be fabricated from it
        self.assertEqual(res["changes"], {})
        a = bot.fleet_assets_for(USER, FLEET)[0]
        self.assertEqual(a["alive"], 1)
        self.assertEqual(a["a"], ["5.5.5.5"])

    def test_dark_despite_dns_failure(self):
        register_manual()
        fleet = bot.fleet_get_fleet(USER, FLEET)
        res = bot.fleet_run_check(
            USER, fleet,
            tech_fetch=fetch_of({}, default=BOOM),
            doh_query=doh_of({}, default=None),
            now=NOW2)
        # for a baselined asset the failed GET is
        # a down observation on the liveness leg
        # alone; the dead DNS leg contributes no
        # diff and its stored sets survive.
        self.assertEqual(
            [d["kind"] for d in
             res["changes"]["example.com"]],
            ["dark"])
        a = bot.fleet_assets_for(USER, FLEET)[0]
        self.assertEqual(a["alive"], 0)
        self.assertEqual(a["a"], [])

    def test_dns_leg_failure_keeps_sets(self):
        doh = doh_of({("example.com", "A"):
                      ["1.1.1.1"]}, default=[])
        register_manual(doh=doh)
        fleet = bot.fleet_get_fleet(USER, FLEET)
        res = bot.fleet_run_check(
            USER, fleet, tech_fetch=F_ALL,
            doh_query=doh_of({}, default=None),
            now=NOW2)
        self.assertEqual(res["changes"], {})
        a = bot.fleet_assets_for(USER, FLEET)[0]
        self.assertEqual(a["a"], ["1.1.1.1"])

    def test_manual_check_card_no_change(self):
        register_manual()
        card = bot.fleet_check_card(
            USER, FLEET, tech_fetch=F_ALL,
            doh_query=D_ALL, now=NOW2)
        self.assertIn("لا تغيير", card)

    def test_manual_check_card_names_failures(self):
        # baselined on DNS only; then everything
        # fails -> the asset is named, no verdict
        fetch = fetch_of({}, default=BOOM)
        doh = doh_of({("example.com", "A"):
                      ["5.5.5.5"]}, default=[])
        register_manual(fetch=fetch, doh=doh)
        card = bot.fleet_check_card(
            USER, FLEET,
            tech_fetch=fetch_of({}, default=BOOM),
            doh_query=doh_of({}, default=None),
            now=NOW2)
        self.assertIn("تعذّر قياس أصول", card)
        self.assertIn("example.com", card)
        a = bot.fleet_assets_for(USER, FLEET)[0]
        self.assertEqual(a["a"], ["5.5.5.5"])
        self.assertIsNone(a["alive"])


class LazyFixtureTests(unittest.TestCase):
    """The scripted three-step fixture: register
    four living assets; step 2 darkens two;
    step 3 darkens one, revives two, moves
    three's A set -> the step-3 alert carries
    exactly 3 asset change lines."""

    HOSTS = ("one.example.com", "two.example.com",
             "three.example.com",
             "four.example.com")

    def setUp(self):
        clean()
        doh1 = doh_of({
            ("one.example.com", "A"): ["1.0.0.1"],
            ("two.example.com", "A"): ["1.0.0.2"],
            ("three.example.com", "A"): ["3.3.3.3"],
            ("four.example.com", "A"): ["1.0.0.4"],
        }, default=[])
        register_manual(hosts=self.HOSTS, doh=doh1)

    def test_three_step_fixture(self):
        fleet = bot.fleet_get_fleet(USER, FLEET)
        # step 2: two goes dark, nothing else moves
        f2 = fetch_of({"two.example.com": BOOM},
                      default=OK)
        doh2 = doh_of({
            ("one.example.com", "A"): ["1.0.0.1"],
            ("two.example.com", "A"): ["1.0.0.2"],
            ("three.example.com", "A"): ["3.3.3.3"],
            ("four.example.com", "A"): ["1.0.0.4"],
        }, default=[])
        res2 = bot.fleet_run_check(
            USER, fleet, tech_fetch=f2,
            doh_query=doh2, now=NOW2)
        self.assertEqual(
            {a: [d["kind"] for d in ds]
             for a, ds in res2["changes"].items()},
            {"two.example.com": ["dark"]})
        # step 3: one darkens, two revives,
        # three's A set moves, four is unchanged
        f3 = fetch_of({"one.example.com": BOOM},
                      default=OK)
        doh3 = doh_of({
            ("one.example.com", "A"): ["1.0.0.1"],
            ("two.example.com", "A"): ["1.0.0.2"],
            ("three.example.com", "A"): ["3.3.3.4"],
            ("four.example.com", "A"): ["1.0.0.4"],
        }, default=[])
        notes = []
        res3 = bot.fleet_run_due(
            [(USER, FLEET)], tech_fetch=f3,
            doh_query=doh3, now=NOW3,
            notify=lambda uid, text: notes.append(
                (uid, text)))
        got = res3[(USER, FLEET)]
        self.assertEqual(
            {a: [d["kind"] for d in ds]
             for a, ds in got["changes"].items()},
            {"one.example.com": ["dark"],
             "two.example.com": ["alive"],
             "three.example.com": ["dns"]})
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0][0], USER)
        card = notes[0][1]
        self.assertIn("تنبيه نبض الأسطول", card)
        marks = [ln for ln in card.splitlines()
                 if ln.startswith(("🔴", "🟢", "🔀"))]
        self.assertEqual(len(marks), 3)
        self.assertIn("3.3.3.3", card)
        self.assertIn("3.3.3.4", card)
        # a fourth identical run is silent
        notes.clear()
        bot.fleet_run_due(
            [(USER, FLEET)], tech_fetch=f3,
            doh_query=doh3, now=NOW3 + 3600,
            notify=lambda uid, text: notes.append(
                (uid, text)))
        self.assertEqual(notes, [])

    def test_lazy_tick_no_due_is_false(self):
        clean()
        self.assertFalse(bot.fleet_lazy_tick(NOW))

    def test_due_window(self):
        register_manual(now=NOW)
        self.assertEqual(bot.fleet_due(NOW + 3600),
                         [])
        self.assertEqual(
            bot.fleet_due(NOW2), [(USER, FLEET)])


class ManagementTests(unittest.TestCase):

    def setUp(self):
        clean()
        register_manual(
            hosts=("example.com", "dark.example.com"))
        fleet = bot.fleet_get_fleet(USER, FLEET)
        bot.fleet_run_check(
            USER, fleet,
            tech_fetch=fetch_of(
                {"dark.example.com": BOOM},
                default=OK),
            doh_query=D_ALL, now=NOW2)

    def test_list_card_counts(self):
        card = bot.fleet_list_card(USER, now=NOW2)
        self.assertIn(FLEET, card)
        self.assertIn("حيّ: 1", card)
        self.assertIn("خابٍ: 1", card)
        self.assertIn("dark.example.com", card)
        other = bot.fleet_list_card(OTHER, now=NOW2)
        self.assertIn("لا أساطيل مسجّلة", other)
        self.assertNotIn("example.com", other)

    def test_remove_and_nonleak(self):
        register_manual(uid=OTHER)
        card = bot.fleet_check_card(
            OTHER, "أسطول-غير-موجود",
            tech_fetch=F_ALL, doh_query=D_ALL,
            now=NOW2)
        self.assertIn("ليس من أساطيل", card)
        self.assertFalse(
            bot.fleet_remove(OTHER, "لا-شيء"))
        self.assertTrue(bot.fleet_remove(USER,
                                         FLEET))
        self.assertIsNone(
            bot.fleet_get_fleet(USER, FLEET))
        self.assertEqual(
            bot.fleet_assets_for(USER, FLEET), [])
        # the other user's same-name fleet survives
        self.assertIsNotNone(
            bot.fleet_get_fleet(OTHER, FLEET))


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
        with mock.patch.object(bot, "_tech_fetch",
                               F_ALL), \
                mock.patch.object(bot, "_doh_query",
                                  D_ALL):
            bot.handle_message(self.msg("/fleet"))
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "fleet_await_registration")
            self.assertIn("نبض الأسطول",
                          self.texts()[-1])
            bot.handle_message(self.msg(
                FLEET + "\nexample.com"))
            self.assertIn("سُجّل أسطول",
                          self.texts()[-1])
            self.assertNotIn(CHAT, bot.STATE)
            bot.handle_message(self.msg("/fleetlist"))
            self.assertIn(FLEET, self.texts()[-1])
            bot.handle_message(
                self.msg("/fleetcheck"))
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "fleetcheck_await_name")
            bot.handle_message(self.msg(FLEET))
            self.assertIn("لا تغيير",
                          self.texts()[-1])
            bot.handle_message(self.msg(
                "/fleetremove " + FLEET))
            self.assertIn("أُزيل أسطول",
                          self.texts()[-1])
            self.assertIsNone(
                bot.fleet_get_fleet(USER, FLEET))

    def test_one_shot_registration(self):
        with mock.patch.object(bot, "_tech_fetch",
                               F_ALL), \
                mock.patch.object(bot, "_doh_query",
                                  D_ALL):
            bot.handle_message(self.msg(
                "/fleet " + FLEET + "\nexample.com"))
            self.assertIn("سُجّل أسطول",
                          self.texts()[-1])

    def test_fleet_prefix_order(self):
        # /fleetlist and /fleetcheck must not be
        # swallowed by the bare /fleet route
        with mock.patch.object(bot, "_tech_fetch",
                               F_ALL), \
                mock.patch.object(bot, "_doh_query",
                                  D_ALL):
            bot.handle_message(self.msg("/fleetlist"))
            self.assertIn("لا أساطيل مسجّلة",
                          self.texts()[-1])
            self.assertNotIn(CHAT, bot.STATE)
            bot.handle_message(self.msg("/fleetcheck"))
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "fleetcheck_await_name")

    def test_callback_and_catalog(self):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cb1", "data": "fleet_card",
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "fleet_await_registration")
        self.assertEqual(bot.BOT_VERSION, "v12.100")
        self.assertIn("(69) نبض الأسطول",
                      bot.CATALOG_NOTE)
        flat = [btn["callback_data"] for row in
                bot.MAIN_KB["inline_keyboard"]
                for btn in row]
        self.assertIn("fleet_card", flat)


if __name__ == "__main__":
    unittest.main()
