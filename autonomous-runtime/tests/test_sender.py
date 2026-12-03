import io
import json
import unittest

from sender import NoRedirect, runtime_endpoint, submit_event


class SenderTest(unittest.TestCase):
    def test_requires_matching_202_acknowledgement(self):
        class Response(io.BytesIO):
            pass

        class Opener:
            def __init__(self, status, body):
                self.response = Response(json.dumps(body).encode())
                self.response.status = status

            def open(self, request, timeout):
                return self.response

        args = ("https://example.test/v1/events", "test", "expected", "research.request", {})
        valid = {"accepted": True, "event_id": "expected", "duplicate": True}
        self.assertEqual(submit_event(Opener(202, valid), *args), valid)
        for status, body in [(200, valid), (202, {"accepted": True, "event_id": "other"}), (202, [])]:
            with self.subTest(status=status, body=body), self.assertRaises(ValueError):
                submit_event(Opener(status, body), *args)

    def test_origin_rules_and_redirect_handler(self):
        self.assertEqual(runtime_endpoint("https://example.test/"), "https://example.test/v1/events")
        self.assertEqual(runtime_endpoint("http://127.0.0.1:8080", allow_local_http=True),
                         "http://127.0.0.1:8080/v1/events")
        for url in ("http://example.test", "https://example.test/base", "https://user@example.test"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                runtime_endpoint(url, allow_local_http=True)
        self.assertIsNone(NoRedirect().redirect_request(None, None, 302, "", {}, "https://other.test"))
