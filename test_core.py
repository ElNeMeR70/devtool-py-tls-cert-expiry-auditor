import unittest
from datetime import datetime, timezone
from core import evaluate_cert_dict

class TestTlsAuditor(unittest.TestCase):
    def test_expiry_status(self):
        cert = {"notAfter": "Jan 10 00:00:00 2027 GMT", "subjectAltName": [("DNS", "api.example.com")]}
        r1 = evaluate_cert_dict(cert, datetime(2027, 1, 5, tzinfo=timezone.utc))
        self.assertEqual(r1["status"], "CRITICAL")
        r2 = evaluate_cert_dict(cert, datetime(2026, 6, 1, tzinfo=timezone.utc))
        self.assertEqual(r2["status"], "HEALTHY")

if __name__ == "__main__":
    unittest.main()
