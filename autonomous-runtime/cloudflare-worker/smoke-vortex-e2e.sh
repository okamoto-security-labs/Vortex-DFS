#!/usr/bin/env bash
# End-to-end, read-only Vortex authorization smoke test.
# Requires RUNTIME_WEBHOOK_SECRET and RUNTIME_ADMIN_TOKEN in the local environment.
set -euo pipefail
set +x

RUNTIME_URL="${RUNTIME_URL:-https://okamoto-autonomous-runtime.gugaokamoto1.workers.dev}"
: "${RUNTIME_WEBHOOK_SECRET:?Set RUNTIME_WEBHOOK_SECRET in your local shell}"
: "${RUNTIME_ADMIN_TOKEN:?Set RUNTIME_ADMIN_TOKEN in your local shell}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EVENT_ID="vortex-e2e-$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
EVENT_PAYLOAD='{"question":"E2E authorization smoke test. Return a one-step plan."}'

echo "Submitting signed, read-only research event: $EVENT_ID"
RUNTIME_URL="$RUNTIME_URL" python3 "$ROOT/../sender.py" research.request \
  --event-id "$EVENT_ID" --payload "$EVENT_PAYLOAD"

STATUS=""
for _ in $(seq 1 70); do
  REPORT="$(curl --fail --silent --show-error \
    -H "Authorization: Bearer $RUNTIME_ADMIN_TOKEN" \
    "$RUNTIME_URL/v1/report")"
  STATUS="$(printf '%s' "$REPORT" | python3 -c 'import json,sys; d=json.load(sys.stdin); eid=sys.argv[1]; print(next((j["status"] for j in d.get("jobs",[]) if j.get("id")==eid),"missing"))' "$EVENT_ID")"
  if [[ "$STATUS" == "planned" ]]; then break; fi
  if [[ "$STATUS" == "failed" || "$STATUS" == "rejected" ]]; then
    echo "Event processing ended with status: $STATUS" >&2
    exit 1
  fi
  sleep 2
done

if [[ "$STATUS" != "planned" ]]; then
  echo "Timed out waiting for the scheduled LLM plan; last status: $STATUS" >&2
  exit 1
fi
echo "LLM planning: planned"

TOOL_BODY="$(printf '{"event_id":"%s","approval_context_complete":true}' "$EVENT_ID")"
TOOL_HTTP_RESPONSE="$(curl --silent --show-error -w '\\n%{http_code}' \
  -X POST "$RUNTIME_URL/v1/tools/execute" \
  -H "Authorization: Bearer $RUNTIME_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  --data-binary "$TOOL_BODY")"
TOOL_HTTP_STATUS="${TOOL_HTTP_RESPONSE##*$'\n'}"
TOOL_RESULT="${TOOL_HTTP_RESPONSE%$'\n'*}"
if [[ "$TOOL_HTTP_STATUS" != "200" ]]; then
  printf 'Tool endpoint HTTP %s: %s\n' "$TOOL_HTTP_STATUS" "$TOOL_RESULT" >&2
  exit 1
fi
printf '%s' "$TOOL_RESULT" | python3 -c '
import json,sys
d=json.load(sys.stdin)
a=d.get("authorization", {})
valid=(d.get("executed") is True and a.get("policy_id")=="runtime.agent_tool_execution"
       and a.get("policy_version")=="0.1.0"
       and (a.get("outcome")=="ALLOW" or
            (a.get("outcome")=="AUDIT" and a.get("reason_code")=="AUDIT_REQUIRED")))
if not valid:
    print(json.dumps(d, ensure_ascii=False))
    raise SystemExit("Vortex did not return a policy-matched permit")
print(json.dumps({"executed":d["executed"],"authorization":a,"agent":d.get("agent")}, ensure_ascii=False))
'

FINAL_REPORT="$(curl --fail --silent --show-error \
  -H "Authorization: Bearer $RUNTIME_ADMIN_TOKEN" "$RUNTIME_URL/v1/report")"
printf '%s' "$FINAL_REPORT" | python3 -c '
import json,sys
d=json.load(sys.stdin); eid=sys.argv[1]
events=[x for x in d.get("audit",[]) if x.get("job")==eid]
if not any(x.get("decision") in ("ALLOW","AUDIT") and str(x.get("detail","")).startswith("read_tool:") for x in events):
    raise SystemExit("Runtime audit row for the authorized read tool was not found")
print("Runtime audit: verified")
' "$EVENT_ID"

echo "E2E authorization smoke test passed. No credential was printed."
