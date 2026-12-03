"""Fail-closed client for the independent Vortex DFS authorization API."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request


VORTEX_POLICY_ID = "runtime.agent_tool_execution"
VORTEX_POLICY_VERSION = "0.1.0"


def vortex_permits_decision(decision: dict) -> bool:
    if not isinstance(decision, dict):
        return False
    if decision.get("policy_id") != VORTEX_POLICY_ID or decision.get("policy_version") != VORTEX_POLICY_VERSION:
        return False
    return decision.get("outcome") == "ALLOW" or (
        decision.get("outcome") == "AUDIT" and decision.get("reason_code") == "AUDIT_REQUIRED"
    )


class VortexAuthorizer:
    def __init__(self, base_url: str | None = None, api_key: str | None = None):
        self.base_url = (base_url if base_url is not None else os.getenv("VORTEX_BASE_URL", "")).rstrip("/")
        self.api_key = api_key if api_key is not None else os.getenv("VORTEX_API_KEY", "")

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.api_key)

    def __call__(self, context: dict) -> dict:
        if not self.configured:
            return {"outcome": "REJECT", "reason": "Vortex authorization not configured"}
        parsed = urllib.parse.urlsplit(self.base_url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            return {"outcome": "REJECT", "reason": "invalid Vortex endpoint"}
        evidence = context.get("evidence", {})
        body = json.dumps({
            "operation": "AgentToolExecution",
            "payload_size": int(context.get("payload_size", 0)),
            "evidence": {
                "payload_integrity": evidence.get("payload_integrity_verified") is True,
                "telemetry_fresh": evidence.get("telemetry_fresh") is True,
                "behavior_consistent": evidence.get("behavior_consistent") is True,
                "approval_context_complete": evidence.get("approval_context_complete") is True,
            },
        }, separators=(",", ":")).encode()
        request = urllib.request.Request(
            self.base_url + "/v1/evaluate", data=body,
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + self.api_key}, method="POST",
        )
        try:
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *args, **kwargs): return None
            opener = urllib.request.build_opener(NoRedirect())
            with opener.open(request, timeout=8) as response:
                if response.status != 200:
                    return {"outcome": "REJECT", "reason": "Vortex returned non-success"}
                result = json.loads(response.read(8_192))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return {"outcome": "REJECT", "reason": "Vortex unavailable or response invalid"}
        if not vortex_permits_decision(result):
            return {"outcome": "REJECT", "reason": "Vortex denied or did not explicitly permit"}
        return {"outcome": result["outcome"], "reason_code": result.get("reason_code"), "permitted": True,
                "policy_id": result["policy_id"], "policy_version": result["policy_version"],
                "trace_id": result.get("trace_id")}

