"""Signed event sender for trusted integrations; payloads are not logged."""
import argparse
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from signing import sign_event

MAX_RESPONSE_BYTES = 4096


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def runtime_endpoint(base, *, allow_local_http=False):
    url = urllib.parse.urlsplit(base.rstrip("/"))
    local = allow_local_http and url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"}
    if ((url.scheme != "https" and not local) or not url.hostname or url.username or
            url.password or url.path or url.query or url.fragment):
        raise ValueError("RUNTIME_URL must be an HTTPS origin or a loopback development origin")
    return base.rstrip("/") + "/v1/events"


def submit_event(opener, endpoint, secret, event_id, kind, payload):
    if not isinstance(payload, dict):
        raise ValueError("event payload must be an object")
    raw = json.dumps({"kind": kind, "payload": payload}, ensure_ascii=False,
                     separators=(",", ":"), allow_nan=False).encode("utf-8")
    timestamp = str(int(time.time()))
    request = urllib.request.Request(endpoint, data=raw, method="POST", headers={
        "Content-Type": "application/json",
        "User-Agent": "OkamotoRuntime-EventSender/0.1",
        "X-Event-ID": event_id,
        "X-Event-Timestamp": timestamp,
        "X-Event-Signature": sign_event(secret, timestamp, event_id, raw),
    })
    with opener.open(request, timeout=10) as response:
        body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ValueError("invalid intake acknowledgement")
        result = json.loads(body)
        if (response.status != 202 or not isinstance(result, dict) or
                result.get("accepted") is not True or result.get("event_id") != event_id):
            raise ValueError("invalid intake acknowledgement")
        return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("kind")
    parser.add_argument("--payload", default="{}", help="JSON object; do not include personal or secret data")
    parser.add_argument("--event-id", required=True)
    args = parser.parse_args()
    secret, base = os.getenv("RUNTIME_WEBHOOK_SECRET", ""), os.getenv("RUNTIME_URL", "")
    if not secret or not base:
        parser.error("set RUNTIME_WEBHOOK_SECRET and RUNTIME_URL")
    try:
        endpoint = runtime_endpoint(base, allow_local_http=True)
        payload = json.loads(args.payload)
        result = submit_event(urllib.request.build_opener(NoRedirect()), endpoint, secret,
                              args.event_id, args.kind, payload)
    except urllib.error.HTTPError as exc:
        print(json.dumps({"http_status": exc.code, "error": "event was not accepted"}))
        return 1
    except (OSError, ValueError):
        print(json.dumps({"error": "invalid event or unconfirmed intake"}))
        return 1
    print(json.dumps({"http_status": 202, "result": result}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
