import unittest

from sentinel.heuristics import analyze_domain, risk_level


class HeuristicsTests(unittest.TestCase):
    def risk(self, d):
        return risk_level(analyze_domain(d))

    def test_legit_domains_have_no_flags(self):
        for d in ("self.events.data.microsoft.com", "www.google.com", "raw.githubusercontent.com",
                  "daily-cloudcode-pa.googleapis.com", "pineapple.com", "google.es",
                  "d111111abcdef8.cloudfront.net", "chatgpt.com"):
            self.assertEqual(analyze_domain(d), [], d)

    def test_brand_impersonation(self):
        self.assertIn("suplantación-marca", analyze_domain("paypal-secure-login.com"))
        self.assertIn("suplantación-marca", analyze_domain("paypal.com.evil.net"))
        self.assertEqual(self.risk("google-login.verify.top"), "alto")

    def test_punycode(self):
        self.assertIn("punycode", analyze_domain("xn--pypal-4ve.com"))
        self.assertEqual(self.risk("xn--pypal-4ve.com"), "medio")

    def test_high_entropy_with_risky_tld(self):
        flags = analyze_domain("a8f3k2j9d0s7x1c5.top")
        self.assertIn("alta-entropía", flags)
        self.assertEqual(risk_level(flags), "alto")

    def test_ip_literal(self):
        self.assertEqual(analyze_domain("1.2.3.4"), ["ip-directa"])

    def test_structure_flags(self):
        self.assertIn("muchos-subdominios", analyze_domain("a.b.c.d.e.example.com"))
        self.assertIn("muy-largo", analyze_domain("a" * 40 + "." + "b" * 40 + ".com"))

    def test_risk_levels(self):
        self.assertEqual(risk_level([]), "ninguno")
        self.assertEqual(risk_level(["tld-riesgo"]), "bajo")


if __name__ == "__main__":
    unittest.main()
