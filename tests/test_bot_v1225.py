"""Bot v12.25 Docker Hub config secrets (/docker). The
whole registry pipeline is exercised through a RECORDED
fake transport routed by URL: Hub search -> tags ->
anonymous token -> manifest list -> manifest -> config
blob. A planted FAKE AWS-style key in one image's Env
must surface masked and attributed; a clean config must
give an honest zero; a failed step must be named per
image; layer blobs are never requested (the fake raises
on any URL it does not know, and every requested URL is
recorded for the layer-discipline assertion)."""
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

# Fake AWS-style id, assembled from fragments at runtime
# (never a contiguous literal in this file).
FAKE_AWS_ID = "AKIA" + "IOSFODNN7" + "QWERTY1"
FAKE_GENERIC = "Zx9Qw8Er7Ty2Ui5Op3"

SEARCH_PAYLOAD = {"count": 2, "results": [
    {"repo_name": "acme/dirtyimg", "short_description": "d"},
    {"repo_name": "acme/cleanimg", "short_description": "c"},
    {"repo_name": "acme/third", "short_description": "t"},
    {"repo_name": "acme/fourth", "short_description": "f"},
    {"repo_name": "acme/fifth", "short_description": "5"},
    {"repo_name": "acme/sixth", "short_description": "6"}]}

TAGS_PAYLOAD = {"results": [{"name": "v2"}, {"name": "v1"}]}

INDEX_PAYLOAD = {"manifests": [
    {"digest": "sha256:attest",
     "platform": {"architecture": "unknown",
                  "os": "unknown"}},
    {"digest": "sha256:arm",
     "platform": {"architecture": "arm64", "os": "linux"}},
    {"digest": "sha256:amd",
     "platform": {"architecture": "amd64",
                  "os": "linux"}}]}

MANIFEST_PAYLOAD = {"config": {"digest": "sha256:cfg"},
                    "layers": [{"digest": "sha256:layer1"}]}

DIRTY_CONFIG = {"config": {
    "Env": ["PATH=/usr/local/bin",
            f"AWS_ACCESS_KEY_ID={FAKE_AWS_ID}",
            f"API_KEY={FAKE_GENERIC}"],
    "Labels": {"maintainer": "Acme Team"}}}

CLEAN_CONFIG = {"config": {
    "Env": ["PATH=/usr/bin", "APP_HOME=/srv/app"],
    "Labels": {}}}


def make_transport(fail_auth_for=(), configs=None):
    """Recorded fake registry transport. Returns
    (fetch_json, requested_urls). configs maps repo ->
    config payload (default: dirty for acme/dirtyimg,
    clean otherwise)."""
    requested = []
    configs = configs or {}

    def fetch_json(url, headers=None):
        requested.append(url)
        if "hub.docker.com/v2/search" in url:
            return dict(SEARCH_PAYLOAD)
        if "hub.docker.com/v2/repositories/" in url:
            return dict(TAGS_PAYLOAD)
        if "auth.docker.io" in url:
            for repo in fail_auth_for:
                if f"repository:{repo}" in url or \
                        f"repository%3A{repo}" in url or \
                        repo.replace("/", "%2F") in url:
                    raise RuntimeError("401")
            return {"token": "recorded-token"}
        if "registry-1.docker.io" in url:
            if "/manifests/" in url:
                tail = url.rsplit("/manifests/", 1)[1]
                if tail.startswith("sha256:"):
                    return dict(MANIFEST_PAYLOAD)
                return dict(INDEX_PAYLOAD)
            if "/blobs/" in url:
                repo = url.split("/v2/", 1)[1].split(
                    "/blobs/", 1)[0]
                if repo in configs:
                    return configs[repo]
                if repo == "acme/dirtyimg":
                    return dict(DIRTY_CONFIG)
                return dict(CLEAN_CONFIG)
        raise AssertionError(f"unexpected URL: {url}")

    return fetch_json, requested


class PickManifestTest(unittest.TestCase):
    def test_prefers_linux_amd64(self):
        self.assertEqual(
            bot.docker_pick_manifest(INDEX_PAYLOAD),
            "sha256:amd")

    def test_skips_attestation_when_no_amd64(self):
        idx = {"manifests": [
            {"digest": "sha256:attest",
             "platform": {"architecture": "unknown",
                          "os": "unknown"}},
            {"digest": "sha256:arm",
             "platform": {"architecture": "arm64",
                          "os": "linux"}}]}
        self.assertEqual(bot.docker_pick_manifest(idx),
                         "sha256:arm")

    def test_empty_index_none(self):
        self.assertIsNone(
            bot.docker_pick_manifest({"manifests": []}))
        self.assertIsNone(bot.docker_pick_manifest({}))


class FirstTagTest(unittest.TestCase):
    def test_first_listed_when_no_latest(self):
        fetch, _ = make_transport()
        self.assertEqual(
            bot.docker_first_tag("acme/dirtyimg", fetch),
            "v2")

    def test_latest_preferred(self):
        def fetch(url, headers=None):
            return {"results": [{"name": "v9"},
                                {"name": "latest"}]}
        self.assertEqual(
            bot.docker_first_tag("acme/x", fetch), "latest")

    def test_tags_failure_falls_back_to_latest(self):
        def fetch(url, headers=None):
            raise RuntimeError("boom")
        self.assertEqual(
            bot.docker_first_tag("acme/x", fetch), "latest")


class CollectTest(unittest.TestCase):
    def test_dirty_env_detected_masked_attributed(self):
        fetch, requested = make_transport()
        res = bot.docker_collect("acme", fetch_json=fetch)
        self.assertEqual(len(res["images"]),
                         bot._DOCKER_MAX_IMAGES)
        dirty = res["images"][0]
        self.assertTrue(dirty["ok"])
        self.assertEqual(dirty["repo"], "acme/dirtyimg")
        types = {f["type"] for f in dirty["findings"]}
        self.assertTrue(
            any("AWS" in t for t in types), types)
        blob = repr(dirty["findings"])
        self.assertNotIn(FAKE_AWS_ID, blob)
        self.assertNotIn(FAKE_GENERIC, blob)
        self.assertIn(bot._mask_secret(FAKE_AWS_ID), blob)
        self.assertTrue(all(
            f["source"].startswith("acme/dirtyimg:v2")
            for f in dirty["findings"]))
        # layer blobs are NEVER requested: the only blob
        # URL allowed is the config digest
        blob_urls = [u for u in requested if "/blobs/" in u]
        self.assertTrue(blob_urls)
        self.assertTrue(all("sha256:cfg" in u
                            for u in blob_urls))
        self.assertFalse(any("sha256:layer1" in u
                             for u in requested))

    def test_clean_config_honest_zero(self):
        fetch, _ = make_transport()
        res = bot.docker_collect("acme", fetch_json=fetch)
        clean = [i for i in res["images"]
                 if i["repo"] == "acme/cleanimg"][0]
        self.assertTrue(clean["ok"])
        self.assertEqual(clean["findings"], [])

    def test_failed_step_named_per_image(self):
        fetch, _ = make_transport(
            fail_auth_for=("acme/cleanimg",))
        res = bot.docker_collect("acme", fetch_json=fetch)
        clean = [i for i in res["images"]
                 if i["repo"] == "acme/cleanimg"][0]
        self.assertFalse(clean["ok"])
        self.assertEqual(clean["stage"],
                         "رمز السحب المجهول")
        dirty = res["images"][0]
        self.assertTrue(dirty["ok"])

    def test_search_failure_raises(self):
        def fetch(url, headers=None):
            raise RuntimeError("blocked")
        with self.assertRaises(RuntimeError):
            bot.docker_collect("acme", fetch_json=fetch)


class CardTest(unittest.TestCase):
    def test_card_renders_findings_and_failures(self):
        fetch, _ = make_transport(
            fail_auth_for=("acme/cleanimg",))
        with mock.patch.object(bot, "_docker_fetch_json",
                               fetch):
            card = bot.docker_card_lookup("acme")
        self.assertIn("acme/dirtyimg", card)
        self.assertNotIn(FAKE_AWS_ID, card)
        self.assertIn(bot._mask_secret(FAKE_AWS_ID), card)
        self.assertIn("تعذّرت", card)
        self.assertIn("لا تُسحب", card)

    def test_card_search_unreachable(self):
        def fetch(url, headers=None):
            raise RuntimeError("blocked")
        with mock.patch.object(bot, "_docker_fetch_json",
                               fetch):
            card = bot.docker_card_lookup("acme")
        self.assertIn("تعذّر الوصول إلى Docker Hub", card)

    def test_card_input_validation(self):
        self.assertIn("❌", bot.docker_card_lookup("x"))
        self.assertIn("❌", bot.docker_card_lookup(""))


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")

    def test_button_and_prompt(self):
        datas = [b["callback_data"]
                 for row in bot.MAIN_KB["inline_keyboard"]
                 for b in row]
        self.assertIn("docker_card", datas)
        self.assertIn("🐳", bot.DOCKER_PROMPT)


if __name__ == "__main__":
    unittest.main()
