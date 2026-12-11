"""Bot v12.24 cloud storage buckets (/buckets + an
/exposure section). Candidate bucket names are derived
from the registrable label under a hard cap; each name is
probed on S3, GCS and Azure for STATUS ONLY. Interpreters
are judged from RECORDED responses: a public listing
counts entries but object names must never reach any
output; Azure claims stay at exists/absent level. The
fake transport below routes by URL so one fixture covers
listable/private/absent across all three platforms."""
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = \
    "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(
    tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

LISTING_XML = (
    "<?xml version='1.0' encoding='UTF-8'?>"
    "<ListBucketResult xmlns='http://doc.s3.amazonaws.com/"
    "2006-03-01'><Name>fixture</Name>"
    "<Contents><Key>private-report-2026.pdf</Key></Contents>"
    "<Contents><Key>db-dump-secret.sql</Key></Contents>"
    "<Contents><Key>photo.jpg</Key></Contents>"
    "</ListBucketResult>")
DENIED_XML = ("<Error><Code>AccessDenied</Code>"
              "<Message>Access Denied</Message></Error>")
NOSUCH_XML = ("<Error><Code>NoSuchBucket</Code>"
              "<Message>The specified bucket does not "
              "exist</Message></Error>")
REDIRECT_XML = ("<Error><Code>PermanentRedirect</Code>"
                "<Endpoint>fixture.s3.eu-west-1.amazonaws"
                ".com</Endpoint></Error>")


def fake_fetch_factory(routes=None, default=None):
    """routes: {substring: response-dict}; first match wins.
    default: response for everything else (absent)."""
    routes = routes or {}
    default = default or {"status": 404, "body": NOSUCH_XML,
                          "error": None}

    def fetch(url):
        for needle, res in routes.items():
            if needle in url:
                return dict(res)
        if "blob.core.windows.net" in url:
            return {"status": None, "body": "",
                    "error": "URLError"}
        return dict(default)
    return fetch


class CandidatesTest(unittest.TestCase):
    def test_cap_and_dedup(self):
        names = bot.buckets_candidates("example")
        self.assertLessEqual(len(names),
                             bot._BUCKETS_MAX_CANDIDATES)
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(names[0], "example")

    def test_documented_variants_present(self):
        names = bot.buckets_candidates("example")
        for want in ("example-backup", "example-assets",
                     "example-uploads", "examplebackup",
                     "exampledata", "backup-example",
                     "data-example"):
            self.assertIn(want, names)

    def test_azure_subset_conforming(self):
        azure = bot.buckets_azure_candidates(
            bot.buckets_candidates("example"))
        for name in azure:
            self.assertRegex(name, r"^[a-z0-9]{3,24}$")
        self.assertIn("examplebackup", azure)
        self.assertIn("example", azure)
        self.assertEqual(len(azure), len(set(azure)))

    def test_azure_subset_drops_long_labels(self):
        azure = bot.buckets_azure_candidates(
            bot.buckets_candidates("averylongcompanyname"))
        self.assertTrue(all(len(n) <= 24 for n in azure))


class InterpretS3Test(unittest.TestCase):
    def test_listable_counts_entries(self):
        out = bot.buckets_interpret_s3(
            "x", {"status": 200, "body": LISTING_XML,
                  "error": None})
        self.assertEqual(out["status"], "listable")
        self.assertEqual(out["count"], 3)

    def test_private_403(self):
        out = bot.buckets_interpret_s3(
            "x", {"status": 403, "body": DENIED_XML,
                  "error": None})
        self.assertEqual(out["status"], "private")

    def test_absent_404_nosuch(self):
        out = bot.buckets_interpret_s3(
            "x", {"status": 404, "body": NOSUCH_XML,
                  "error": None})
        self.assertEqual(out["status"], "absent")

    def test_404_without_signature_unknown(self):
        out = bot.buckets_interpret_s3(
            "x", {"status": 404, "body": "<html>nf</html>",
                  "error": None})
        self.assertEqual(out["status"], "unknown")

    def test_transport_error_unknown(self):
        out = bot.buckets_interpret_s3(
            "x", {"status": None, "body": "",
                  "error": "URLError"})
        self.assertEqual(out["status"], "unknown")

    def test_redirect_reprobes_region_endpoint(self):
        seen = []

        def fetch(url):
            seen.append(url)
            return {"status": 200, "body": LISTING_XML,
                    "error": None}

        out = bot.buckets_interpret_s3(
            "fixture", {"status": 301, "body": REDIRECT_XML,
                        "error": None}, fetch)
        self.assertEqual(out["status"], "listable")
        self.assertEqual(out["count"], 3)
        self.assertEqual(
            seen, ["https://fixture.s3.eu-west-1.amazonaws"
                   ".com/"])
        self.assertIn("eu-west-1", out["note"])


class InterpretGcsAzureTest(unittest.TestCase):
    def test_gcs_matrix(self):
        self.assertEqual(bot.buckets_interpret_gcs(
            "x", {"status": 200, "body": LISTING_XML,
                  "error": None})["status"], "listable")
        self.assertEqual(bot.buckets_interpret_gcs(
            "x", {"status": 403, "body": DENIED_XML,
                  "error": None})["status"], "private")
        self.assertEqual(bot.buckets_interpret_gcs(
            "x", {"status": 404, "body": NOSUCH_XML,
                  "error": None})["status"], "absent")
        self.assertEqual(bot.buckets_interpret_gcs(
            "x", {"status": None, "body": "",
                  "error": "URLError"})["status"], "unknown")

    def test_azure_exists_on_any_http(self):
        for status in (200, 400, 403, 404, 409):
            out = bot.buckets_interpret_azure(
                "x", {"status": status, "body": "",
                      "error": None})
            self.assertEqual(out["status"], "exists", status)

    def test_azure_absent_on_transport_failure(self):
        out = bot.buckets_interpret_azure(
            "x", {"status": None, "body": "",
                  "error": "URLError"})
        self.assertEqual(out["status"], "absent")


class CollectCardTest(unittest.TestCase):
    def test_mixed_fixture(self):
        routes = {
            "example-backup.s3.amazonaws.com":
                {"status": 200, "body": LISTING_XML,
                 "error": None},
            "exampleassets.s3.amazonaws.com":
                {"status": 403, "body": DENIED_XML,
                 "error": None},
            "storage.googleapis.com/example-data":
                {"status": 403, "body": DENIED_XML,
                 "error": None},
            "example.blob.core.windows.net":
                {"status": 400, "body": "<Error/>",
                 "error": None},
        }
        res = bot.buckets_collect(
            "example.com", fetch=fake_fetch_factory(routes))
        by = {(r["platform"], r["name"]): r
              for r in res["results"]}
        self.assertEqual(
            by[("AWS S3", "example-backup")]["status"],
            "listable")
        self.assertEqual(
            by[("AWS S3", "example-backup")]["count"], 3)
        self.assertEqual(
            by[("AWS S3", "exampleassets")]["status"],
            "private")
        self.assertEqual(
            by[("Google GCS", "example-data")]["status"],
            "private")
        self.assertEqual(
            by[("Azure Blob", "example")]["status"],
            "exists")
        self.assertEqual(res["counts"]["listable"], 1)
        self.assertEqual(res["counts"]["absent"],
                         sum(res["checked"].values())
                         - len(res["results"]))

    def test_card_never_renders_object_names(self):
        routes = {"example-backup.s3.amazonaws.com":
                  {"status": 200, "body": LISTING_XML,
                   "error": None}}
        with mock.patch.object(
                bot, "_buckets_fetch",
                fake_fetch_factory(routes)):
            card = bot.buckets_card_lookup("example.com")
        self.assertIn("مفتوح الإدراج", card)
        self.assertIn("example-backup", card)
        self.assertNotIn("private-report-2026.pdf", card)
        self.assertNotIn("db-dump-secret.sql", card)
        self.assertNotIn("photo.jpg", card)

    def test_honest_zero(self):
        res = bot.buckets_collect(
            "cleanexample.org", fetch=fake_fetch_factory())
        self.assertEqual(res["results"], [])
        self.assertEqual(res["counts"]["listable"], 0)
        with mock.patch.object(
                bot, "_buckets_fetch", fake_fetch_factory()):
            card = bot.buckets_card_lookup("cleanexample.org")
        self.assertIn("لا دلاء مكتشفة", card)
        self.assertIn("ليس ضماناً", card)

    def test_deadline_marks_unknown(self):
        ticks = iter([0, 0] + [99999] * 500)
        res = bot.buckets_collect(
            "example.com", fetch=fake_fetch_factory(),
            clock=lambda: next(ticks))
        self.assertGreater(res["counts"]["unknown"], 0)


class ExposureIntegrationTest(unittest.TestCase):
    def test_public_bucket_scores_as_high(self):
        import test_bot_v1214 as v14

        def buckets_fetch(url):
            if "fixture-backup.s3.amazonaws.com" in url:
                return {"status": 200, "body": LISTING_XML,
                        "error": None}
            if "blob.core.windows.net" in url:
                return {"status": None, "body": "",
                        "error": "URLError"}
            return {"status": 404, "body": NOSUCH_XML,
                    "error": None}

        deps = v14.clean_deps(buckets_fetch=buckets_fetch)
        data = bot.exposure_build("fixture.example",
                                  deps=deps)
        hits = [f for f in data["findings"]
                if f["category"] == "buckets"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], bot._SEV_HIGH)
        self.assertNotIn("private-report-2026.pdf",
                         repr(data))
        comp = [c for c in data["components"]
                if c["category"] == "buckets"]
        self.assertEqual(len(comp), 1)
        self.assertTrue(comp[0]["ok"])


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")

    def test_button_and_prompt(self):
        datas = [d for row in bot.MAIN_KB["inline_keyboard"]
                 for b in row for d in [b["callback_data"]]]
        self.assertIn("buckets_card", datas)
        self.assertIn("🪣", bot.BUCKETS_PROMPT)


if __name__ == "__main__":
    unittest.main()
