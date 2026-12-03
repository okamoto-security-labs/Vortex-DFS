import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

os.environ.setdefault("DATABASE_PATH", os.path.join(tempfile.gettempdir(), "okamoto-runtime-http-import.db"))
import app
from http.server import ThreadingHTTPServer
from runtime_core import Runtime
from signing import sign_event


class HttpIngressTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original_runtime = app.runtime
        self.runtime = Runtime(os.path.join(self.temp.name, "db.sqlite"), lambda task: {
            "action": task["action"], "summary": "reviewed", "steps": ["verify evidence"]})
        app.runtime = self.runtime
        os.environ["RUNTIME_WEBHOOK_SECRET"] = "test-secret"
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = "http://127.0.0.1:%s" % self.server.server_port

    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(timeout=2)
        app.runtime = self.original_runtime
        os.environ.pop("RUNTIME_WEBHOOK_SECRET", None)
        self.temp.cleanup()

    def send(self, raw, signature_override=None):
        timestamp, event_id = str(int(time.time())), "http-event-1"
        signature = sign_event("test-secret", timestamp, event_id, raw) if signature_override is None else signature_override
        request = urllib.request.Request(self.url + "/v1/events", data=raw, method="POST", headers={
            "Content-Type": "application/json", "X-Event-ID": event_id,
            "X-Event-Timestamp": timestamp, "X-Event-Signature": signature,
        })
        return urllib.request.urlopen(request, timeout=3)

    def test_authenticated_event_plans_and_persists(self):
        raw = json.dumps({"kind": "growth.request", "payload": {"topic": "runtime authorization"}}).encode()
        with self.send(raw) as response:
            self.assertEqual(response.status, 202)
        result = self.runtime.step()
        self.assertEqual(result["status"], "planned")
        self.assertEqual(self.runtime.report()["jobs"][0]["id"], "http-event-1")

    def test_bad_signature_is_rejected(self):
        raw = b'{"kind":"growth.request","payload":{}}'
        with self.assertRaises(urllib.error.HTTPError) as err:
            self.send(raw, "sha256=incorrect")
        self.assertEqual(err.exception.code, 401)
        self.assertEqual(self.runtime.report()["jobs"], [])

    def test_audited_vortex_permit_returns_http_success(self):
        self.runtime.authorizer = lambda context: {
            "outcome": "AUDIT", "reason_code": "AUDIT_REQUIRED",
            "policy_id": "runtime.agent_tool_execution", "policy_version": "0.1.0",
            "trace_id": "trace-http-test",
        }
        self.runtime.submit("revenue.prospect", {"company": "Example", "need": "agent runtime security"},
                            "tool-event", verified_event_timestamp=int(time.time()))
        self.runtime.step()
        os.environ["RUNTIME_ADMIN_TOKEN"] = "test-admin-token"
        request = urllib.request.Request(self.url + "/v1/tools/execute", data=json.dumps({
            "event_id": "tool-event", "approval_context_complete": True,
        }).encode(), method="POST", headers={
            "Content-Type": "application/json", "Authorization": "Bearer test-admin-token",
        })
        try:
            with urllib.request.urlopen(request, timeout=3) as response:
                body = json.loads(response.read())
                self.assertEqual(response.status, 200)
                self.assertTrue(body["executed"])
                self.assertEqual(body["authorization"]["outcome"], "AUDIT")
        finally:
            os.environ.pop("RUNTIME_ADMIN_TOKEN", None)


if __name__ == "__main__": unittest.main()
