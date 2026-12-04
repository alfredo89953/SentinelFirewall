import json
import os
import tempfile
import unittest

from sentinel.config import CONFIG_VERSION, Paths, Settings
from sentinel.threat_engine import ThreatEngine


class FakeResolver:
    available = True

    def __init__(self):
        self.table = {}

    def lookup(self, port):
        return self.table.get(port)


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.paths = Paths(root=self.tmp.name)
        self.paths.ensure()
        self.engine = ThreatEngine(self.paths, Settings())

    def tearDown(self):
        self.tmp.cleanup()

    def test_inventory_aggregates_per_domain(self):
        e = self.engine
        e.record_allowed("a.example.com", "HTTPS", "1.1.1.1")
        e.record_allowed("a.example.com", "HTTP", "1.1.1.2", ech=True)
        e.report_block("a.example.com", "HTTPS", "1.1.1.1", "custom")
        rows = e.query_domains()["rows"]
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual((r["hits"], r["blocked"]), (3, 1))
        self.assertEqual(set(r["protocols"]), {"HTTP", "HTTPS"})
        self.assertEqual(r["ips"], ["1.1.1.1", "1.1.1.2"])
        self.assertTrue(r["ech"])

    def test_filters_and_sorting(self):
        e = self.engine
        e.record_allowed("ok.example.com", "HTTPS", "1.1.1.1")
        e.record_allowed("ok.example.com", "HTTPS", "1.1.1.1")
        e.record_allowed("paypal-login.top", "HTTPS", "2.2.2.2")
        e.report_block("bad.example.org", "HTTP", "3.3.3.3", "feed")
        self.assertEqual([r["domain"] for r in e.query_domains(sort="hits")["rows"]][0], "ok.example.com")
        self.assertEqual([r["domain"] for r in e.query_domains(flt="risk")["rows"]], ["paypal-login.top"])
        self.assertEqual([r["domain"] for r in e.query_domains(flt="blocked")["rows"]], ["bad.example.org"])
        self.assertEqual([r["domain"] for r in e.query_domains(flt="http")["rows"]], ["bad.example.org"])
        self.assertEqual(e.query_domains(q="ok.")["total"], 1)

    def test_policy_annotation(self):
        e = self.engine
        e.update_rule("blacklist", "add", "blocked.example.com")
        e.update_rule("whitelist", "add", "allowed.example.com")
        e.record_allowed("blocked.example.com", "HTTPS", "1.1.1.1")
        e.record_allowed("allowed.example.com", "HTTPS", "1.1.1.1")
        policies = {r["domain"]: r["policy"] for r in e.query_domains()["rows"]}
        self.assertEqual(policies, {"blocked.example.com": "blocked", "allowed.example.com": "whitelist"})

    def test_alerts(self):
        e = self.engine
        e.report_block("phish.example", "HTTPS", "1.1.1.1", "feed")
        e.record_allowed("a8f3k2j9d0s7x1c5.top", "HTTPS", "2.2.2.2")
        e.record_allowed("hidden.example.com", "HTTPS", "3.3.3.3", ech=True)
        kinds = {a["kind"] for a in e.alerts()}
        self.assertTrue({"threat_intel", "suspicious_domain", "ech"} <= kinds)
        sev = {a["kind"]: a["severity"] for a in e.alerts()}
        self.assertEqual(sev["threat_intel"], "alta")

    def test_alert_cooldown_and_burst(self):
        e = self.engine
        for _ in range(20):
            e.report_block("chatgpt.com", "HTTPS", "1.1.1.1", "custom")
        kinds = [a["kind"] for a in e.alerts()]
        self.assertEqual(kinds.count("burst"), 1)

    def test_process_attribution_and_backfill(self):
        e = self.engine
        resolver = FakeResolver()
        e.set_resolver(resolver)
        resolver.table[50000] = {"pid": 42, "name": "chrome.exe"}
        e.record_allowed("a.example.com", "HTTPS", "1.1.1.1", src_port=50000)
        e.record_allowed("b.example.com", "HTTPS", "1.1.1.1", src_port=50001)  # aún sin proceso
        self.assertEqual(e.query_events()[1]["process"], "chrome.exe")
        self.assertEqual(e.query_events()[0]["process"], "")
        resolver.table[50001] = {"pid": 43, "name": "msedge.exe"}
        e.backfill_processes()
        self.assertEqual(e.query_events()[0]["process"], "msedge.exe")
        names = {p["name"] for p in e.snapshot()["top_processes"]}
        self.assertEqual(names, {"chrome.exe", "msedge.exe"})
        self.assertEqual(e.query_events(q="msedge")[0]["domain"], "b.example.com")

    def test_inventory_persistence(self):
        self.engine.record_allowed("keep.example.com", "HTTPS", "1.1.1.1")
        self.engine.save_domains()
        again = ThreatEngine(self.paths, Settings())
        again.load_domains()
        self.assertEqual(again.query_domains()["rows"][0]["domain"], "keep.example.com")

    def test_inventory_bound(self):
        s = Settings()
        s.domain_inventory_max = 5
        e = ThreatEngine(self.paths, s)
        for i in range(20):
            e.record_allowed(f"d{i}.example.com", "HTTPS", "1.1.1.1")
        self.assertEqual(e.query_domains()["unique"], 5)

    def test_protocol_split_in_snapshot(self):
        self.engine.record_allowed("a.example.com", "HTTPS", "1.1.1.1")
        self.engine.record_allowed("b.example.com", "HTTP", "1.1.1.1")
        self.assertEqual(self.engine.snapshot()["protocols"], {"HTTP": 1, "HTTPS": 1})


class ConfigMigrationTests(unittest.TestCase):
    def test_old_config_adopts_new_feeds_but_keeps_other_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "config.json")
            old = {"dashboard_port": 9999, "feeds": [{"name": "urlhaus",
                   "url": "https://urlhaus.abuse.ch/downloads/text_online/"}]}
            with open(path, "w") as fh:
                json.dump(old, fh)
            s = Settings.load(path)
            self.assertEqual(s.dashboard_port, 9999)
            self.assertEqual(s.config_version, CONFIG_VERSION)
            self.assertIn("phishing_database", [f["name"] for f in s.feeds])
            self.assertFalse(any("downloads/text_online" in f["url"] for f in s.feeds))
            with open(path) as fh:
                self.assertEqual(json.load(fh)["config_version"], CONFIG_VERSION)

    def test_feed_without_auth_key_is_skipped_not_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = Paths(root=tmp)
            paths.ensure()
            s = Settings()
            s.feeds = [f for f in s.feeds if f["name"] == "urlhaus"]
            e = ThreatEngine(paths, s)
            e.update_feeds()
            status = e.snapshot()["feeds"][0]
            self.assertIsNone(status["ok"])
            self.assertIn("Auth-Key", status["note"])

    def test_auth_key_can_come_from_environment(self):
        import unittest.mock as mock
        with tempfile.TemporaryDirectory() as tmp:
            paths = Paths(root=tmp)
            paths.ensure()
            s = Settings()
            s.feeds = [f for f in s.feeds if f["name"] == "urlhaus"]
            e = ThreatEngine(paths, s)
            seen = {}
            def fake_download(url, fmt):
                seen["url"] = url
                raise ValueError("fallo simulado con SECRETO123 en el mensaje")
            e._download_feed = fake_download
            with mock.patch.dict(os.environ, {"SENTINEL_URLHAUS_KEY": "SECRETO123"}):
                e.update_feeds()
            self.assertIn("SECRETO123", seen["url"])
            status = e.snapshot()["feeds"][0]
            self.assertNotIn("SECRETO123", status["error"])   # la clave se redacta
            self.assertIn("***", status["error"])


class FeedRetryTests(unittest.TestCase):
    def make(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        paths = Paths(root=tmp.name)
        paths.ensure()
        s = Settings()
        s.feeds = [f for f in s.feeds if f["name"] == "phishing_database"]
        e = ThreatEngine(paths, s)
        e._retry_delays = (0, 0)
        return e

    @staticmethod
    def http_error(code):
        import urllib.error
        return urllib.error.HTTPError("https://x", code, "err", {}, None)

    def test_transient_503_is_retried_until_success(self):
        e = self.make()
        calls = []
        def fake(url, fmt):
            calls.append(1)
            if len(calls) < 3:
                raise self.http_error(503)
            return {"phish.example"}
        e._download_feed = fake
        result = e.update_feeds()
        self.assertEqual((len(calls), result["ok"], result["failed"]), (3, True, 0))
        self.assertTrue(e.evaluate("x.phish.example").blocked)

    def test_4xx_is_not_retried(self):
        e = self.make()
        calls = []
        def fake(url, fmt):
            calls.append(1)
            raise self.http_error(404)
        e._download_feed = fake
        result = e.update_feeds()
        self.assertEqual((len(calls), result["failed"]), (1, 1))

    def test_persistent_503_keeps_cached_signatures(self):
        e = self.make()
        e._feed_sets["phishing_database"] = {"cached.example"}
        e._rebuild_feed_hosts()
        e._download_feed = lambda url, fmt: (_ for _ in ()).throw(self.http_error(503))
        result = e.update_feeds()
        self.assertEqual(result["failed"], 1)
        self.assertTrue(e.evaluate("cached.example").blocked)   # sigue protegiendo con la caché
        status = e.snapshot()["feeds"][0]
        self.assertFalse(status["ok"])
        self.assertIn("503", status["error"])


class EchTests(unittest.TestCase):
    def test_public_name_detection(self):
        from sentinel.parsers import is_ech_public_name
        self.assertTrue(is_ech_public_name("cloudflare-ech.com"))
        self.assertFalse(is_ech_public_name("www.google.com"))
        self.assertFalse(is_ech_public_name(None))

    def test_stale_ech_flags_are_cleared_on_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = Paths(root=tmp)
            paths.ensure()
            e = ThreatEngine(paths, Settings())
            e.record_allowed("www.google.com", "HTTPS", "1.1.1.1", ech=True)
            e.record_allowed("cloudflare-ech.com", "HTTPS", "1.1.1.2", ech=True)
            e.save_domains()
            again = ThreatEngine(paths, Settings())
            again.load_domains()
            flags = {r["domain"]: r["ech"] for r in again.query_domains()["rows"]}
            self.assertEqual(flags, {"www.google.com": False, "cloudflare-ech.com": True})


if __name__ == "__main__":
    unittest.main()
