"""Tests for bot v12.60 — «رادار أصول البرامج» (/radar).

The registration parser matrix (roots, caps, junk);
the CT census on recorded crt.sh payload shapes
(name set + earliest payload date per name); the
baseline registration incl. the failed-root honesty
(registered «بلا خط أساس», built at first success);
the check diff (new exact, vanished kept as
history, failed root leaves the stored set
untouched); first-seen dating (payload date vs
«شوهد عندنا أول مرة») and the ≤30-day newborn
boundary (30 yes, 31 no) against a fixed today;
alert composition (newborns first, cap 30 with the
overflow counted, notify on change only); the lazy
due computation and tick; the own-data-only access
discipline (non-leak); and the handler flows.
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

USER = 556001
OTHER = 556002
CHAT = 777601

NOW = datetime.datetime(
    2026, 12, 2, 12, 0,
    tzinfo=datetime.timezone.utc).timestamp()
TODAY = datetime.date(2026, 12, 2)


def entry(names, not_before=None, entry_ts=None,
          common=None):
    e = {"name_value": names}
    if not_before is not None:
        e["not_before"] = not_before
    if entry_ts is not None:
        e["entry_timestamp"] = entry_ts
    if common is not None:
        e["common_name"] = common
    return e


def fetch_of(table):
    def _fetch(root):
        return table.get(root)
    return _fetch


BASE = [
    entry("example.com\nwww.example.com",
          not_before="2025-01-10T00:00:00",
          entry_ts="2025-01-11T00:00:00"),
    entry("*.example.com\napi.example.com",
          not_before="2025-03-01T00:00:00"),
    entry("other.org\nmail.other.org",
          not_before="2025-01-01T00:00:00"),
]

REG = "برنامج مثال\nexample.com"


def clean_radar():
    with bot.db() as c:
        c.execute("DELETE FROM radar_programs")
        c.execute("DELETE FROM radar_roots")
        c.execute("DELETE FROM radar_names")


class TestRadarParse(unittest.TestCase):

    def test_multiline(self):
        name, roots = bot.radar_parse_registration(
            "برنامج مثال\nexample.com\nexample.org")
        self.assertEqual(name, "برنامج مثال")
        self.assertEqual(roots,
                         ["example.com", "example.org"])

    def test_comma_separated_and_urls(self):
        name, roots = bot.radar_parse_registration(
            "Prog\nhttps://example.com/, "
            "example.org/path")
        self.assertEqual(roots,
                         ["example.com", "example.org"])

    def test_dedupe_and_case(self):
        _n, roots = bot.radar_parse_registration(
            "Prog\nEXAMPLE.com\nexample.com")
        self.assertEqual(roots, ["example.com"])

    def test_junk_root_named(self):
        with self.assertRaises(ValueError) as ctx:
            bot.radar_parse_registration(
                "Prog\nnot a domain!!")
        self.assertIn("not a domain", str(ctx.exception))

    def test_no_roots(self):
        with self.assertRaises(ValueError):
            bot.radar_parse_registration("Prog")

    def test_short_name(self):
        with self.assertRaises(ValueError):
            bot.radar_parse_registration(
                "x\nexample.com")

    def test_root_cap(self):
        roots = "\n".join(
            f"r{i}.example.com" for i in range(11))
        with self.assertRaises(ValueError):
            bot.radar_parse_registration("Prog\n" + roots)
        roots10 = "\n".join(
            f"r{i}.example.com" for i in range(10))
        _n, got = bot.radar_parse_registration(
            "Prog\n" + roots10)
        self.assertEqual(len(got), 10)


class TestRadarCensus(unittest.TestCase):

    def test_name_set_scoped_to_root(self):
        c = bot.radar_census(BASE, "example.com")
        self.assertEqual(
            set(c), {"example.com", "www.example.com",
                     "api.example.com"})

    def test_earliest_date_min_across_entries(self):
        entries = [
            entry("a.example.com",
                  not_before="2025-06-01T00:00:00",
                  entry_ts="2025-05-20T00:00:00"),
            entry("a.example.com",
                  not_before="2024-02-02T00:00:00"),
        ]
        c = bot.radar_census(entries, "example.com")
        self.assertEqual(c["a.example.com"],
                         datetime.date(2024, 2, 2))

    def test_dateless_name_is_none(self):
        c = bot.radar_census(
            [entry("a.example.com")], "example.com")
        self.assertIsNone(c["a.example.com"])

    def test_wildcard_stripped(self):
        c = bot.radar_census(
            [entry("*.example.com")], "example.com")
        self.assertEqual(set(c), {"example.com"})


class TestRadarRegister(unittest.TestCase):

    def setUp(self):
        clean_radar()

    def test_baseline_stored_and_card(self):
        card = bot.radar_register_card(
            USER, REG, crtsh_entries=fetch_of(
                {"example.com": BASE}), now=NOW)
        self.assertIn("خط الأساس: 3", card)
        self.assertIn("لا يفحص الأصول ولا يلمسها", card)
        rows = bot.radar_names_for(USER, "برنامج مثال")
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r["baseline"] == 1
                            for r in rows))
        roots = bot.radar_roots_for(USER, "برنامج مثال")
        self.assertEqual(roots[0]["baseline_ok"], 1)
        self.assertEqual(roots[0]["baseline_count"], 3)

    def test_failed_root_registered_without_baseline(self):
        card = bot.radar_register_card(
            USER, REG, crtsh_entries=fetch_of({}),
            now=NOW)
        self.assertIn("بلا خط أساس", card)
        self.assertIn("سيُبنى عند أول فحص ناجح", card)
        roots = bot.radar_roots_for(USER, "برنامج مثال")
        self.assertEqual(roots[0]["baseline_ok"], 0)
        self.assertEqual(
            bot.radar_names_for(USER, "برنامج مثال"), [])

    def test_duplicate_program(self):
        bot.radar_register_card(
            USER, REG, crtsh_entries=fetch_of(
                {"example.com": []}), now=NOW)
        card = bot.radar_register_card(
            USER, REG, crtsh_entries=fetch_of(
                {"example.com": []}), now=NOW)
        self.assertIn("مسجّل في رادارك أصلاً", card)

    def test_program_cap_five(self):
        for i in range(5):
            bot.radar_register_card(
                USER, f"Prog{i}\nexample.com",
                crtsh_entries=fetch_of(
                    {"example.com": []}), now=NOW)
        card = bot.radar_register_card(
            USER, "ProgX\nexample.com",
            crtsh_entries=fetch_of(
                {"example.com": []}), now=NOW)
        self.assertIn("بلغت حدّ الرادار", card)

    def test_invalid_input_registers_nothing(self):
        card = bot.radar_register_card(
            USER, "Prog\njunk junk",
            crtsh_entries=fetch_of({}), now=NOW)
        self.assertTrue(card.startswith("❌"))
        self.assertEqual(bot.radar_programs_for(USER),
                         [])


class TestRadarCheck(unittest.TestCase):

    def setUp(self):
        clean_radar()
        bot.radar_register_card(
            USER, REG, crtsh_entries=fetch_of(
                {"example.com": BASE}), now=NOW)
        self.prog = bot.radar_get_program(
            USER, "برنامج مثال")

    def test_new_name_exact_and_stored(self):
        grown = BASE + [entry(
            "new.example.com",
            not_before="2026-11-20T00:00:00")]
        res = bot.radar_run_program_check(
            USER, self.prog, crtsh_entries=fetch_of(
                {"example.com": grown}), now=NOW)
        self.assertEqual([i["name"] for i in res["new"]],
                         ["new.example.com"])
        self.assertEqual(res["new"][0]["kind"], "ct")
        self.assertEqual(res["new"][0]["age_days"], 12)
        self.assertTrue(res["new"][0]["newborn"])
        # second check: no longer new
        res2 = bot.radar_run_program_check(
            USER, self.prog, crtsh_entries=fetch_of(
                {"example.com": grown}), now=NOW)
        self.assertEqual(res2["new"], [])

    def test_vanished_name_kept_as_history(self):
        shrunk = [BASE[1]]  # www + apex certs gone
        res = bot.radar_run_program_check(
            USER, self.prog, crtsh_entries=fetch_of(
                {"example.com": shrunk}), now=NOW)
        self.assertEqual(res["new"], [])
        names = {r["name"] for r in bot.radar_names_for(
            USER, "برنامج مثال")}
        self.assertEqual(
            names, {"example.com", "www.example.com",
                    "api.example.com"})

    def test_failed_root_named_and_set_untouched(self):
        res = bot.radar_run_program_check(
            USER, self.prog, crtsh_entries=fetch_of({}),
            now=NOW)
        self.assertEqual(res["failed"], ["example.com"])
        self.assertEqual(res["checked"], [])
        self.assertEqual(
            len(bot.radar_names_for(USER, "برنامج مثال")),
            3)

    def test_late_baseline_built_not_new(self):
        clean_radar()
        bot.radar_register_card(
            USER, REG, crtsh_entries=fetch_of({}),
            now=NOW)
        prog = bot.radar_get_program(USER, "برنامج مثال")
        res = bot.radar_run_program_check(
            USER, prog, crtsh_entries=fetch_of(
                {"example.com": BASE}), now=NOW)
        self.assertEqual(res["baseline_built"],
                         ["example.com"])
        self.assertEqual(res["new"], [])
        rows = bot.radar_names_for(USER, "برنامج مثال")
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r["baseline"] == 1
                            for r in rows))

    def test_dateless_new_name_seen_kind(self):
        grown = BASE + [entry("fresh.example.com")]
        res = bot.radar_run_program_check(
            USER, self.prog, crtsh_entries=fetch_of(
                {"example.com": grown}), now=NOW)
        item = res["new"][0]
        self.assertEqual(item["kind"], "seen")
        self.assertEqual(item["first_seen"],
                         "2026-12-02")
        self.assertEqual(item["age_days"], 0)
        self.assertTrue(item["newborn"])


class TestRadarNewbornBoundary(unittest.TestCase):

    def setUp(self):
        clean_radar()
        bot.radar_register_card(
            USER, REG, crtsh_entries=fetch_of(
                {"example.com": []}), now=NOW)
        self.prog = bot.radar_get_program(
            USER, "برنامج مثال")

    def _check_with(self, not_before):
        grown = [entry("x.example.com",
                       not_before=not_before)]
        res = bot.radar_run_program_check(
            USER, self.prog, crtsh_entries=fetch_of(
                {"example.com": grown}), now=NOW)
        return res["new"][0]

    def test_exactly_30_days_is_newborn(self):
        item = self._check_with("2026-11-02T00:00:00")
        self.assertEqual(item["age_days"], 30)
        self.assertTrue(item["newborn"])

    def test_31_days_is_not_newborn(self):
        item = self._check_with("2026-11-01T00:00:00")
        self.assertEqual(item["age_days"], 31)
        self.assertFalse(item["newborn"])


class TestRadarCards(unittest.TestCase):

    def setUp(self):
        clean_radar()

    def _item(self, name, age, kind="ct"):
        fs = (TODAY - datetime.timedelta(days=age)
              ).isoformat() if kind == "ct" else \
            TODAY.isoformat()
        return {"root": "example.com", "name": name,
                "first_seen": fs, "kind": kind,
                "age_days": age,
                "newborn": bot._radar_is_newborn(age)}

    def test_alert_newborns_first_and_honest_line(self):
        items = [self._item("old-new.example.com", 400),
                 self._item("baby.example.com", 5)]
        card = bot.radar_new_items_card(
            "برنامج مثال", items, alert=True)
        self.assertIn("⏰ أصول وليدة", card)
        self.assertLess(card.index("baby.example.com"),
                        card.index("old-new.example.com"))
        self.assertIn("لا يفحص الأصول ولا يلمسها", card)
        self.assertIn("عمره 5 يوماً", card)

    def test_alert_cap_30_with_overflow_count(self):
        items = [self._item(f"n{i}.example.com", 900)
                 for i in range(35)]
        card = bot.radar_new_items_card(
            "برنامج مثال", items, alert=True)
        self.assertIn("و5 اسماً آخر", card)
        shown = card.count("• n")
        self.assertEqual(shown, 30)

    def test_list_card_zero_hour_and_counts(self):
        bot.radar_register_card(
            USER, REG, crtsh_entries=fetch_of(
                {"example.com": BASE}), now=NOW)
        prog = bot.radar_get_program(USER, "برنامج مثال")
        grown = BASE + [entry(
            "new.example.com",
            not_before="2026-11-25T00:00:00")]
        bot.radar_run_program_check(
            USER, prog, crtsh_entries=fetch_of(
                {"example.com": grown}), now=NOW)
        card = bot.radar_list_card(USER, now=NOW)
        self.assertIn("⏰ أصول وليدة", card)
        self.assertIn("new.example.com", card)
        self.assertIn("أسماء جديدة منذ خط الأساس: 1",
                      card)
        self.assertIn("خط الأساس 3 اسماً", card)

    def test_check_all_card_no_new_and_failed(self):
        bot.radar_register_card(
            USER, REG, crtsh_entries=fetch_of(
                {"example.com": BASE}), now=NOW)
        card = bot.radar_check_all_card(
            USER, crtsh_entries=fetch_of(
                {"example.com": BASE}), now=NOW)
        self.assertIn("لا أسماء جديدة", card)
        card2 = bot.radar_check_all_card(
            USER, crtsh_entries=fetch_of({}), now=NOW)
        self.assertIn("تعذّر فحص جذور", card2)
        self.assertIn("example.com", card2)

    def test_check_all_empty(self):
        card = bot.radar_check_all_card(USER, now=NOW)
        self.assertIn("لا برامج في رادار أصولك", card)


class TestRadarDueAndLazy(unittest.TestCase):

    def setUp(self):
        clean_radar()
        bot.radar_register_card(
            USER, REG, crtsh_entries=fetch_of(
                {"example.com": BASE}), now=NOW)

    def test_due_after_interval(self):
        self.assertEqual(bot.radar_due(NOW), [])
        later = NOW + 25 * 3600
        self.assertEqual(bot.radar_due(later),
                         [(USER, "برنامج مثال")])

    def test_run_due_notifies_only_on_change(self):
        sent = []
        due = [(USER, "برنامج مثال")]
        bot.radar_run_due(
            due, crtsh_entries=fetch_of(
                {"example.com": BASE}), now=NOW,
            notify=lambda uid, txt: sent.append(txt))
        self.assertEqual(sent, [])
        grown = BASE + [entry(
            "new.example.com",
            not_before="2026-11-20T00:00:00")]
        bot.radar_run_due(
            due, crtsh_entries=fetch_of(
                {"example.com": grown}), now=NOW,
            notify=lambda uid, txt: sent.append(txt))
        self.assertEqual(len(sent), 1)
        self.assertIn("تنبيه رادار الأصول", sent[0])
        self.assertIn("new.example.com", sent[0])

    def test_lazy_tick_noop_when_nothing_due(self):
        self.assertFalse(bot.radar_lazy_tick(NOW))

    def test_lazy_tick_runs_due(self):
        calls = []

        class InlineThread:
            def __init__(self, target=None, daemon=None):
                self._t = target

            def start(self):
                self._t()

        fake_threading = mock.Mock()
        fake_threading.Thread = InlineThread
        fake_threading.Lock = bot.threading.Lock
        later = NOW + 25 * 3600
        with mock.patch.object(bot, "radar_run_due",
                               lambda due, now=None:
                               calls.append(due)):
            with mock.patch.object(
                    bot, "threading", fake_threading):
                self.assertTrue(
                    bot.radar_lazy_tick(later))
        self.assertEqual(calls, [[(USER, "برنامج مثال")]])
        self.assertFalse(bot._RADAR_LAZY_RUNNING["on"])


class TestRadarAccess(unittest.TestCase):

    def setUp(self):
        clean_radar()
        bot.radar_register_card(
            USER, REG, crtsh_entries=fetch_of(
                {"example.com": BASE}), now=NOW)

    def test_other_user_sees_nothing(self):
        self.assertIsNone(bot.radar_get_program(
            OTHER, "برنامج مثال"))
        self.assertEqual(bot.radar_programs_for(OTHER),
                         [])
        card = bot.radar_list_card(OTHER, now=NOW)
        self.assertNotIn("example.com", card)
        card2 = bot.radar_check_all_card(
            OTHER, crtsh_entries=fetch_of(
                {"example.com": BASE}), now=NOW)
        self.assertIn("لا برامج في رادار أصولك", card2)

    def test_other_user_cannot_remove(self):
        self.assertFalse(bot.radar_remove(
            OTHER, "برنامج مثال"))
        self.assertIsNotNone(bot.radar_get_program(
            USER, "برنامج مثال"))

    def test_owner_remove_deletes_everything(self):
        self.assertTrue(bot.radar_remove(
            USER, "برنامج مثال"))
        self.assertEqual(bot.radar_programs_for(USER),
                         [])
        self.assertEqual(
            bot.radar_names_for(USER, "برنامج مثال"), [])


class TestRadarHandlers(unittest.TestCase):

    def setUp(self):
        clean_radar()
        bot.STATE.pop(CHAT, None)
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long
        bot.send = lambda cid, text, markup=None: \
            self.sent.append((cid, text))
        bot.send_long = lambda cid, text, markup=None: \
            self.sent.append((cid, text))

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long

    def msg(self, text, uid=USER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid}, "text": text}

    def test_command_alone_sets_state(self):
        bot.handle_message(self.msg("/radar"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "radar_await_registration")
        texts = [t for _c, t in self.sent]
        self.assertTrue(any("رادار أصول البرامج" in t
                            for t in texts))

    def test_state_flow_registers(self):
        bot.handle_message(self.msg("/radar"))
        self.sent.clear()
        with mock.patch.object(
                bot, "_crtsh_entries",
                fetch_of({"example.com": BASE})):
            bot.handle_message(self.msg(REG))
        self.assertIsNotNone(bot.radar_get_program(
            USER, "برنامج مثال"))
        texts = [t for _c, t in self.sent]
        self.assertTrue(any("خط الأساس: 3" in t
                            for t in texts))

    def test_inline_arg_registers(self):
        with mock.patch.object(
                bot, "_crtsh_entries",
                fetch_of({"example.com": BASE})):
            bot.handle_message(self.msg("/radar " + REG))
        self.assertIsNotNone(bot.radar_get_program(
            USER, "برنامج مثال"))

    def test_radarlist_and_remove_flows(self):
        with mock.patch.object(
                bot, "_crtsh_entries",
                fetch_of({"example.com": BASE})):
            bot.handle_message(self.msg("/radar " + REG))
            self.sent.clear()
            bot.handle_message(self.msg("/radarlist"))
            texts = [t for _c, t in self.sent]
            self.assertTrue(any("برنامج مثال" in t
                                for t in texts))
            bot.handle_message(self.msg(
                "/radarremove برنامج مثال"))
        self.assertIsNone(bot.radar_get_program(
            USER, "برنامج مثال"))

    def test_radarcheck_command(self):
        with mock.patch.object(
                bot, "_crtsh_entries",
                fetch_of({"example.com": BASE})):
            bot.handle_message(self.msg("/radar " + REG))
            self.sent.clear()
            bot.handle_message(self.msg("/radarcheck"))
        texts = [t for _c, t in self.sent]
        self.assertTrue(any("لا أسماء جديدة" in t
                            for t in texts))

    def test_callback_sets_state(self):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbq1", "data": "radar_card",
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "radar_await_registration")

    def test_catalog_and_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")
        self.assertIn("(54)", bot.CATALOG_NOTE)
        self.assertIn("رادار أصول البرامج",
                      bot.CATALOG_NOTE)
        self.assertIn("للطالب الصياد", bot.CATALOG_NOTE)
        self.assertIn("radar_card", str(bot.MAIN_KB))


if __name__ == "__main__":
    unittest.main()
