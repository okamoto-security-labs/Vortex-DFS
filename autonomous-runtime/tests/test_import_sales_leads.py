import io
import json
from pathlib import Path
import tempfile
import unittest

from import_sales_leads import read_leads, submit_lead
from signing import verify_event


class SalesImportTest(unittest.TestCase):
    def read_csv(self, contents):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "leads.csv"
            path.write_text(contents, encoding="utf-8")
            return read_leads(path)

    def test_stable_id_and_no_source_identifier_in_payload(self):
        text = "lead_id,company,need\ncrm-1,Example,Aprove mudanças\n"
        first = self.read_csv(text)
        self.assertEqual(first, self.read_csv(text))
        self.assertNotIn("crm-1", first[0][0])
        self.assertEqual(first[0][1], {"company": "Example", "need": "Aprove mudanças"})

    def test_malformed_rows_duplicates_contact_data_and_batch_cap(self):
        cases = [
            "crm-1,Example",
            "crm-1,Example,Check\ncrm-1,Other,Check",
            "crm-1,Example,Contact test@example.test",
            "crm-1,Example,API key: example",
            "\n".join(f"crm-{i},Example,Check" for i in range(11)),
        ]
        for rows in cases:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.read_csv("lead_id,company,need\n" + rows + "\n")

    def test_signed_intake_and_duplicate_response(self):
        event_id, payload = self.read_csv("lead_id,company,need\ncrm-1,Example,Audit\n")[0]
        secret = "synthetic-fixture"

        class Response(io.BytesIO):
            status = 202

        class Opener:
            def open(self, request, timeout):
                headers = {key.lower(): value for key, value in request.header_items()}
                assert verify_event(secret, headers["x-event-timestamp"], event_id,
                                    headers["x-event-signature"], request.data)
                assert json.loads(request.data) == {"kind": "revenue.prospect", "payload": payload}
                return Response(json.dumps({"accepted": True, "event_id": event_id,
                                            "duplicate": True}).encode())

        self.assertEqual(submit_lead(Opener(), "https://example.test/v1/events", secret, event_id, payload),
                         "duplicate")
