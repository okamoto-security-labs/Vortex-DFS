import json
import os
import tempfile
import time
import unittest

from runtime_core import Runtime, evidence_for
from unittest.mock import patch
from signing import sign_event, verify_event
from vortex import VortexAuthorizer


def provider(task):
    return {"action": task["action"], "summary": "Review the verified event evidence.", "steps": ["Inspect the evidence and confirm the next reversible step."]}


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.runtime = Runtime(os.path.join(self.temp.name, "runtime.db"), provider)

    def tearDown(self):
        self.temp.cleanup()

    def test_plans_specialist_job_without_external_effects(self):
        self.runtime.submit("sales.no_conversion", {"sent": 10, "delivered": 8, "replies": 2, "conversions": 1}, "evt-1")
        result = self.runtime.step()
        self.assertEqual(result["agent"], "revenue")
        self.assertEqual(result["status"], "planned")
        self.assertFalse(result["external_execution"])
        self.assertEqual(result["evidence"]["reply_rate"], 0.25)

    def test_event_dedup_and_collision(self):
        self.runtime.submit("lead.reply", {"message": "hello"}, "evt-1")
        self.runtime.submit("lead.reply", {"message": "hello"}, "evt-1")
        with self.assertRaises(ValueError):
            self.runtime.submit("ci.failed", {}, "evt-1")
        self.assertEqual(len(self.runtime.report()["jobs"]), 1)

    def test_unknown_event_rejected(self):
        with self.assertRaises(ValueError): self.runtime.submit("email.send", {}, "evt")

    def test_sensitive_fields_rejected_before_persistence(self):
        with self.assertRaises(ValueError): self.runtime.submit("lead.reply", {"api_key": "dont-store"}, "evt")
        with self.assertRaises(ValueError): self.runtime.submit("lead.reply", {"notes": "Authorization: Bearer dont-store"}, "evt")

    def test_invalid_model_output_rejected(self):
        self.runtime.provider = lambda task: {"action": "send_email", "summary": "send", "steps": ["send"]}
        self.runtime.submit("lead.reply", {"message": "Please send a quote"}, "evt")
        self.assertEqual(self.runtime.step()["status"], "rejected")

    def test_provider_failure_retries_then_stops(self):
        self.runtime.provider = lambda task: (_ for _ in ()).throw(OSError("offline"))
        self.runtime.submit("lead.reply", {"message": "Please send a quote"}, "evt")
        self.assertEqual(self.runtime.step()["status"], "queued")
        self.assertEqual(self.runtime.step()["status"], "queued")
        self.assertEqual(self.runtime.step()["status"], "failed")

    def test_expired_lease_recovers(self):
        self.runtime.submit("growth.request", {"topic": "runtime authorization"}, "evt")
        with self.runtime.connect() as db:
            db.execute("UPDATE jobs SET status='running',lease='stale',lease_until=?,attempts=1", (time.time() - 1,))
        self.assertEqual(self.runtime.step()["status"], "planned")

    def test_vortex_missing_credentials_fails_closed(self):
        auth = VortexAuthorizer("", "")
        result = auth({"payload_size": 1, "evidence": {"approval_context_complete": True}})
        self.assertEqual(result["outcome"], "REJECT")
        self.assertIn("not configured", result["reason"])

    def test_read_tool_accepts_policy_matched_audited_vortex_permit(self):
        contexts = []
        self.runtime.authorizer = lambda context: (contexts.append(context) or {
            "outcome": "AUDIT", "reason_code": "AUDIT_REQUIRED",
            "policy_id": "runtime.agent_tool_execution", "policy_version": "0.1.0", "trace_id": "trace-test"
        })
        self.runtime.submit("revenue.prospect", {"company": "Example", "need": "agent runtime security"},
                            "evt", verified_event_timestamp=int(time.time()))
        self.runtime.step()
        result = self.runtime.execute_read_tool("evt", approval_context_complete=True)
        self.assertTrue(result["executed"])
        self.assertEqual(result["authorization"]["outcome"], "AUDIT")
        self.assertEqual(result["authorization"]["trace_id"], "trace-test")
        self.assertTrue(contexts[0]["evidence"]["payload_integrity_verified"])
        self.assertTrue(contexts[0]["evidence"]["approval_context_complete"])

    def test_tool_rejects_unmatched_audited_vortex_decision(self):
        self.runtime.authorizer = lambda context: {
            "outcome": "AUDIT", "reason_code": "AUDIT_REQUIRED",
            "policy_id": "other.policy", "policy_version": "0.1.0",
        }
        self.runtime.submit("revenue.prospect", {"company": "Example", "need": "agent runtime security"},
                            "evt", verified_event_timestamp=int(time.time()))
        self.runtime.step()
        result = self.runtime.execute_read_tool("evt", approval_context_complete=True)
        self.assertFalse(result["executed"])
        self.assertEqual(result["authorization"]["outcome"], "REJECT")

    def test_vortex_http_client_accepts_only_audited_policy_permits(self):
        decision = {"outcome": "AUDIT", "reason_code": "AUDIT_REQUIRED",
                    "policy_id": "runtime.agent_tool_execution", "policy_version": "0.1.0", "trace_id": "trace"}
        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, limit): return json.dumps(decision).encode()
        class Opener:
            def open(self, request, timeout): return Response()
        auth = VortexAuthorizer("https://vortex.example", "x" * 32)
        with patch("vortex.urllib.request.build_opener", return_value=Opener()):
            allowed = auth({"payload_size": 42, "evidence": {"approval_context_complete": True}})
        self.assertEqual(allowed["outcome"], "AUDIT")
        self.assertTrue(allowed["permitted"])
        self.assertEqual(allowed["policy_id"], "runtime.agent_tool_execution")

        invalid = {**decision, "reason_code": "AUDIT_ONLY"}
        class InvalidOpener:
            def open(self, request, timeout):
                class InvalidResponse(Response):
                    def read(self, limit): return json.dumps(invalid).encode()
                return InvalidResponse()
        with patch("vortex.urllib.request.build_opener", return_value=InvalidOpener()):
            denied = auth({"payload_size": 42, "evidence": {"approval_context_complete": True}})
        self.assertEqual(denied["outcome"], "REJECT")

    def test_tool_does_not_execute_on_vortex_rejection(self):
        self.runtime.authorizer = lambda context: {"outcome": "REJECT", "reason": "policy denied"}
        self.runtime.submit("revenue.prospect", {"company": "Example", "need": "agent runtime security"},
                            "evt", verified_event_timestamp=int(time.time()))
        self.runtime.step()
        result = self.runtime.execute_read_tool("evt", approval_context_complete=True)
        self.assertFalse(result["executed"])

    def test_tool_denies_directly_submitted_or_stale_events(self):
        captured = []
        self.runtime.authorizer = lambda context: (captured.append(context) or {"outcome": "REJECT"})
        self.runtime.submit("revenue.prospect", {"company": "Example", "need": "security review"}, "direct")
        self.runtime.step()
        with self.assertRaises(PermissionError): self.runtime.execute_read_tool("direct", True)
        self.runtime.submit("revenue.prospect", {"company": "Example", "need": "security review"},
                            "stale", verified_event_timestamp=int(time.time()) - 600)
        self.runtime.step()
        self.runtime.execute_read_tool("stale", True)
        self.assertFalse(captured[0]["evidence"]["telemetry_fresh"])

    def test_agent_handoff_is_recorded_and_visible_to_recipient(self):
        self.runtime.submit("security.alert", {"severity": "high", "description": "anomalous activity"}, "evt")
        self.runtime.step()
        self.runtime.handoff("evt", "security", "devops", "Review service health around the alert time.")
        captured = {}
        self.runtime.provider = lambda task: (captured.update(task) or provider(task))
        self.runtime.submit("service.failed", {"service": "api", "http_status": 503}, "evt-2")
        self.runtime.step()
        self.assertEqual(captured["agent_messages_untrusted"], ["Review service health around the alert time."])

    def test_handoff_rejects_credential_like_content(self):
        self.runtime.submit("security.alert", {"severity": "high", "description": "anomalous activity"}, "evt")
        self.runtime.step()
        with self.assertRaises(ValueError):
            self.runtime.handoff("evt", "security", "devops", "Authorization: Bearer do-not-store")

    def test_signed_event_freshness_and_integrity(self):
        raw, secret, event_id, timestamp = b'{"kind":"growth.request","payload":{}}', "local-secret", "evt", str(int(time.time()))
        signature = sign_event(secret, timestamp, event_id, raw)
        self.assertTrue(verify_event(secret, timestamp, event_id, signature, raw))
        self.assertFalse(verify_event(secret, timestamp, event_id, signature, raw + b" "))
        self.assertFalse(verify_event(secret, timestamp, event_id, "sha256=bad", raw))

    def test_read_only_evidence_marks_unverified_origin(self):
        result = evidence_for("engineering", {"exit_code": 1, "log": "tests failed"})
        self.assertIn("not independently verified", result["source"])
        self.assertEqual(result["fields"]["exit_code"], 1)


if __name__ == "__main__": unittest.main()
