import os
import tempfile
import unittest

from sentinel.config import Paths, Settings
from sentinel.threat_engine import ThreatEngine, normalize_entry


class NormalizeTests(unittest.TestCase):
    def test_url(self):
        self.assertEqual(normalize_entry("https://User@Evil.Example.com:8443/x?y=1"), "evil.example.com")

    def test_ip_url(self):
        self.assertEqual(normalize_entry("http://1.2.3.4:8080/bad.exe"), "1.2.3.4")

    def test_comment_and_garbage(self):
        self.assertIsNone(normalize_entry("# comentario"))
        self.assertIsNone(normalize_entry("sinpunto"))
        self.assertIsNone(normalize_entry("http://[bad"))

    def test_plain_domain_with_path(self):
        self.assertEqual(normalize_entry("chatgpt.com/auth"), "chatgpt.com")


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.paths = Paths(root=self.tmp.name)
        self.paths.ensure()
        self.engine = ThreatEngine(self.paths, Settings())

    def tearDown(self):
        self.tmp.cleanup()

    def test_blacklist_covers_subdomains(self):
        self.engine.update_rule("blacklist", "add", "openai.com")
        self.assertTrue(self.engine.evaluate("chat.openai.com").blocked)
        self.assertTrue(self.engine.evaluate("a.b.c.openai.com").blocked)
        self.assertFalse(self.engine.evaluate("notopenai.com").blocked)

    def test_multi_label_suffix(self):
        self.engine.update_rule("blacklist", "add", "evil.co.uk")
        self.assertTrue(self.engine.evaluate("www.evil.co.uk").blocked)
        self.assertFalse(self.engine.evaluate("good.co.uk").blocked)

    def test_whitelist_has_priority(self):
        self.engine.update_rule("blacklist", "add", "example.com")
        self.engine._feed_hosts = {"example.com"}
        self.engine.whitelist.add("example.com")
        v = self.engine.evaluate("www.example.com")
        self.assertFalse(v.blocked)
        self.assertEqual(v.source, "whitelist")

    def test_rules_never_live_in_both_lists(self):
        self.engine.update_rule("whitelist", "add", "a.com")
        self.engine.update_rule("blacklist", "add", "a.com")
        self.assertIn("a.com", self.engine.blacklist)
        self.assertNotIn("a.com", self.engine.whitelist)
        self.engine.update_rule("whitelist", "add", "a.com")
        self.assertNotIn("a.com", self.engine.blacklist)

    def test_feed_and_ip_blocking(self):
        self.engine._feed_hosts = {"phish.example", "6.6.6.6"}
        v = self.engine.evaluate("login.phish.example", "1.1.1.1")
        self.assertEqual((v.blocked, v.source), (True, "feed"))
        self.assertTrue(self.engine.evaluate(None, "6.6.6.6").blocked)
        self.assertFalse(self.engine.evaluate("ok.org", "1.1.1.1").blocked)

    def test_invalid_rule_rejected(self):
        ok, _ = self.engine.update_rule("blacklist", "add", "<script>")
        self.assertFalse(ok)
        ok, _ = self.engine.update_rule("nope", "add", "a.com")
        self.assertFalse(ok)

    def test_persistence_roundtrip(self):
        self.engine.update_rule("blacklist", "add", "chatgpt.com")
        again = ThreatEngine(self.paths, Settings())
        self.assertIn("chatgpt.com", again.blacklist)

    def test_load_cache(self):
        with open(os.path.join(self.paths.cache_dir, "openphish.txt"), "w") as fh:
            fh.write("phish.example\n7.7.7.7\n")
        self.engine.load_cache()
        self.assertTrue(self.engine.evaluate("x.phish.example").blocked)
        self.assertTrue(self.engine.evaluate(None, "7.7.7.7").blocked)

    def test_telemetry_and_snapshot(self):
        self.engine.record_allowed("ok.org", "HTTPS", "1.1.1.1")
        self.engine.report_block("bad.org", "HTTPS", "2.2.2.2", "custom")
        snap = self.engine.snapshot()
        self.assertEqual((snap["inspected_count"], snap["blocked_count"]), (2, 1))
        self.assertEqual(snap["top_blocked"][0]["domain"], "bad.org")
        self.assertEqual(len(snap["timeline"]), 30)
        self.assertEqual(snap["recent_events"][0]["reason"], "custom")


if __name__ == "__main__":
    unittest.main()
