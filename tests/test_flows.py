import unittest

from sentinel.flows import FlowTracker
from tests.helpers import build_client_hello

KEY = ("10.0.0.2", 50000, "104.18.0.1", 443)


class FlowTrackerTests(unittest.TestCase):
    def setUp(self):
        self.t = FlowTracker(max_flows=100, ttl_s=60)
        self.hello = build_client_hello("chatgpt.com", pad=1500)
        self.a, self.b = self.hello[:1000], self.hello[1000:]

    def test_sni_in_second_segment(self):
        f = self.t.observe(KEY, 1000, self.a, 443, now=0)
        self.assertIsNone(f.domain)
        self.assertFalse(f.done)
        f = self.t.observe(KEY, 1000 + len(self.a), self.b, 443, now=0.1)
        self.assertEqual(f.domain, "chatgpt.com")
        self.assertTrue(f.done)

    def test_retransmission_keeps_state(self):
        self.t.observe(KEY, 1000, self.a, 443, now=0)
        self.t.observe(KEY, 1000 + len(self.a), self.b, 443, now=0.1)
        f = self.t.observe(KEY, 1000, self.a, 443, now=0.2)  # retransmisión del 1er segmento
        self.assertEqual(f.domain, "chatgpt.com")

    def test_domain_persists_for_established_connection(self):
        self.t.observe(KEY, 1000, build_client_hello("chatgpt.com"), 443, now=0)
        f = self.t.observe(KEY, 5000, b"\x17\x03\x03\x00\x20" + b"x" * 32, 443, now=1)
        self.assertEqual(f.domain, "chatgpt.com")

    def test_port_reuse_resets_flow(self):
        self.t.observe(KEY, 1000, build_client_hello("chatgpt.com"), 443, now=0)
        f = self.t.observe(KEY, 900000, build_client_hello("example.org"), 443, now=5)
        self.assertEqual(f.domain, "example.org")

    def test_gap_gives_up_without_domain(self):
        self.t.observe(KEY, 1000, self.a, 443, now=0)
        f = self.t.observe(KEY, 1000 + len(self.a) + 500, self.b, 443, now=0.1)
        self.assertTrue(f.done)
        self.assertIsNone(f.domain)

    def test_ttl_expiry(self):
        self.t.observe(KEY, 1000, build_client_hello("chatgpt.com"), 443, now=0)
        f = self.t.observe(KEY, 5000, b"\x17\x03\x03\x00\x20" + b"x" * 32, 443, now=500)
        self.assertIsNone(f.domain)

    def test_http_host(self):
        key = ("10.0.0.2", 50001, "1.2.3.4", 80)
        f = self.t.observe(key, 1, b"GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n", 80)
        self.assertEqual(f.domain, "evil.example")

    def test_lru_bound(self):
        t = FlowTracker(max_flows=10, ttl_s=60)
        for i in range(50):
            t.observe(("a", i, "b", 443), 1, b"\x17\x03\x03", 443, now=0)
        self.assertLessEqual(len(t), 10)


if __name__ == "__main__":
    unittest.main()
