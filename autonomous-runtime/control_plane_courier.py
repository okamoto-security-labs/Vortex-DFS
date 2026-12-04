"""Deliver signed remote canaries to the existing local Factory queue."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import urllib.parse
import urllib.request

from factory import Queue
from sender import NoRedirect

TERMINAL = {"expired", "commit_denied", "executor_error", "interrupted",
            "codex_verified", "codex_failed", "codex_disabled"}


def post(opener, endpoint, token, data):
    request = urllib.request.Request(endpoint, data=json.dumps(data).encode(), method="POST",
                                     headers={"Authorization": "Bearer " + token,
                                              "Content-Type": "application/json"})
    with opener.open(request, timeout=10) as response:
        if response.status == 204:
            return None
        body = response.read(8193)
        if response.status != 200 or len(body) > 8192:
            raise ValueError("invalid courier response")
        return json.loads(body)


def cycle(queue, opener, endpoint, token, signing_key):
    destination = hashlib.sha256(endpoint.encode()).hexdigest()
    try:
        envelope = post(opener, endpoint + "/pull", token, {})
        if envelope is not None:
            if not isinstance(envelope, dict) or not isinstance(envelope.get("mission"), dict):
                raise ValueError("invalid remote envelope")
            if envelope["mission"].get("role") != "codex_smoke":
                raise ValueError("unsupported remote role")
            queue.submit(envelope, signing_key, int(time.time()), receipt_destination=destination)
    finally:
        send_pending_receipts(queue, opener, endpoint, token, destination)


def send_pending_receipts(queue, opener, endpoint, token, destination):
    filters = ",".join("?" for _ in TERMINAL)
    pending = queue.db.execute(
        f"""SELECT m.id, m.status FROM courier_pending_receipts p JOIN missions m ON m.id=p.mission_id
            WHERE p.destination=? AND m.status IN ({filters}) ORDER BY m.rowid LIMIT 25""",
        (destination, *sorted(TERMINAL)),
    ).fetchall()
    for row in pending:
        response = post(opener, endpoint + "/receipt", token,
                        {"mission_id": row["id"], "status": row["status"]})
        if response != {"accepted": True}:
            raise ValueError("invalid courier receipt")
        with queue.db:
            queue.db.execute("DELETE FROM courier_pending_receipts WHERE mission_id=? AND destination=?",
                             (row["id"], destination))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    endpoint = os.environ.get("FACTORY_DELIVERY_URL", "").rstrip("/")
    url = urllib.parse.urlsplit(endpoint)
    token = os.environ.get("FACTORY_DELIVERY_TOKEN", "")
    key = os.environ.get("FACTORY_DELIVERY_SIGNING_KEY", "")
    if (url.scheme != "https" or not url.hostname or url.username or url.password or url.query
            or url.fragment or url.path != "/control-plane/executor"
            or len(key) < 32 or len(token) < 32 or token == key):
        parser.error("authorized courier configuration unavailable")
    state = args.state.resolve()
    if not state.is_dir() or state.stat().st_uid != os.getuid() or state.stat().st_mode & 0o077:
        parser.error("Factory state must be private")
    os.umask(0o077)
    queue = Queue(state / "missions.db")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    while True:
        try:
            cycle(queue, opener, endpoint, token, key)
        except (OSError, ValueError):
            print("Courier delivery unavailable; retry scheduled.", file=sys.stderr, flush=True)
            if args.once:
                return 1
        if args.once:
            return 0
        time.sleep(10)


if __name__ == "__main__":
    raise SystemExit(main())
