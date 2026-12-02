"""Signed event sender for trusted integrations; payloads are not logged."""
import argparse
import json
import os
import urllib.error
import urllib.request

from signing import sign_event


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("kind")
    parser.add_argument("--payload", default="{}", help="JSON object; do not include personal or secret data")
    parser.add_argument("--event-id", required=True)
    args = parser.parse_args()
    secret, base = os.getenv("RUNTIME_WEBHOOK_SECRET", ""), os.getenv("RUNTIME_URL", "").rstrip("/")
    if not secret or not base:
        parser.error("set RUNTIME_WEBHOOK_SECRET and RUNTIME_URL")
    payload = json.loads(args.payload)
    raw = json.dumps({"kind": args.kind, "payload": payload}, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
    import time
    timestamp = str(int(time.time()))
    request = urllib.request.Request(base + "/v1/events", data=raw, method="POST", headers={
        "Content-Type": "application/json",
        "User-Agent": "OkamotoRuntime-EventSender/0.1",
        "X-Event-ID": args.event_id,
        "X-Event-Timestamp": timestamp,
        "X-Event-Signature": sign_event(secret, timestamp, args.event_id, raw),
    })
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            print(json.dumps({"http_status": response.status, "result": json.load(response)}))
    except urllib.error.HTTPError as exc:
        print(json.dumps({"http_status": exc.code, "error": "event was not accepted"}))
        raise SystemExit(1)


if __name__ == "__main__": main()
