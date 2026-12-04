"""Verify a receipt for a previously authorized MCP staging canary."""
import argparse
import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.request
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sender import NoRedirect

ROUTE = "/control-plane/mcp"
ORIGIN = re.compile(r"https://okamoto-control-plane-staging\.[a-z0-9-]+\.workers\.dev")
MISSION = re.compile(r"[a-f0-9]{32}")


def read_receipt(opener, origin, token, mission):
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "missions_get", "arguments": {"mission_id": mission}}}
    request = urllib.request.Request(origin + ROUTE, data=json.dumps(payload).encode(),
                                     headers={"Authorization": "Bearer " + token,
                                              "Content-Type": "application/json",
                                              "Accept": "application/json, text/event-stream"})
    try:
        with opener.open(request, timeout=8) as response:
            body = response.read(8193)
    except HTTPError as error:
        with error:
            if error.code in {429, 502, 503, 504}:
                return None
        raise
    if len(body) > 8192:
        raise ValueError("oversized receipt response")
    message = json.loads(body)
    result = message["result"]["structuredContent"]
    if message.get("jsonrpc") != "2.0" or message.get("id") != 1 or result["mission_id"] != mission:
        raise ValueError("receipt mismatch")
    return result["status"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mission_id")
    args = parser.parse_args()
    origin = os.environ.get("CONTROL_PLANE_STAGING_ORIGIN", "")
    token = os.environ.get("CONTROL_PLANE_RECEIPT_TOKEN", "")
    if not ORIGIN.fullmatch(origin) or not token or not MISSION.fullmatch(args.mission_id):
        parser.error("valid staging origin, receipt credential and mission ID required")
    opener = urllib.request.build_opener(NoRedirect())
    deadline = time.monotonic() + 120
    try:
        while time.monotonic() < deadline:
            status = read_receipt(opener, origin, token, args.mission_id)
            if status == "codex_verified":
                print(f"Staging mission {args.mission_id}: codex_verified")
                return 0
            if status not in {None, "queued", "running"}:
                break
            time.sleep(5)
    except (OSError, ValueError, KeyError, TypeError):
        pass
    print("Staging mission receipt could not be verified.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
