import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from sales_funnel import reconcile


class SalesFunnelTest(unittest.TestCase):
    def test_reconciles_only_matching_cohort_and_paid_conversions(self):
        with TemporaryDirectory() as directory:
            sales, payments = (Path(directory) / file for file in ("sales.json", "payments.json"))
            cohort = {"cohort_sha256": "a" * 64, "start_date": "2026-11-01", "end_date": "2026-12-01"}
            counts = {"sent": 8, "delivered": 6, "replies": 4, "conversions": 2}
            sales.write_text(json.dumps({**cohort, **counts}))
            payments.write_text(json.dumps({**cohort, "paid_conversions": 2}))
            event, payload = reconcile(sales, payments)
            self.assertTrue(event.startswith("sales-funnel-"))
            self.assertEqual(counts, payload)
            for invalid in ({"paid_conversions": 1}, {"end_date": "2026-12-02"}, {"email": "private"}):
                payments.write_text(json.dumps({**cohort, "paid_conversions": 2, **invalid}))
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    reconcile(sales, payments)
