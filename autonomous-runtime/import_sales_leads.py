"""Queue company-level sales evidence for Revenue. This does not send outreach."""
import argparse
import csv
import hashlib
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.request

from sender import NoRedirect, runtime_endpoint, submit_event

MAX_ROWS = 10
MAX_BYTES = 32_768
COLUMNS = ["lead_id", "company", "need"]
PRIVATE_TEXT = re.compile(
    r"[^\s@]+@[^\s@]+\.[^\s@]+|bearer\s+\S+|"
    r"(?:api[_ -]?key|password|token|secret)\s*[:=]|-----BEGIN .*PRIVATE KEY",
    re.IGNORECASE,
)


def read_leads(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("CSV exceeds 32 KiB")
    rows = csv.DictReader(raw.decode("utf-8-sig").splitlines(keepends=True), strict=True)
    if rows.fieldnames != COLUMNS:
        raise ValueError("expected CSV columns lead_id,company,need")
    leads = []
    seen = set()
    for row in rows:
        if len(leads) == MAX_ROWS:
            raise ValueError("CSV exceeds 10 leads")
        if None in row or any(value is None for value in row.values()):
            raise ValueError(f"invalid columns at CSV line {rows.line_num}")
        lead_id, company, need = (row[column].strip() for column in COLUMNS)
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", lead_id) or lead_id in seen:
            raise ValueError(f"invalid or repeated lead identifier at CSV line {rows.line_num}")
        if not 1 <= len(company) <= 200 or not 1 <= len(need) <= 1000 or PRIVATE_TEXT.search(company + "\n" + need):
            raise ValueError(f"invalid company or need at CSV line {rows.line_num}")
        seen.add(lead_id)
        event_id = "sales-review-" + hashlib.sha256(lead_id.encode()).hexdigest()
        leads.append((event_id, {"company": company, "need": need}))
    if not leads:
        raise ValueError("CSV contains no leads")
    return leads


def submit_lead(opener, endpoint, secret, event_id, payload):
    result = submit_event(opener, endpoint, secret, event_id, "revenue.prospect", payload)
    return "duplicate" if result.get("duplicate") is True else "queued"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--submit", action="store_true", help="submit signed events after CSV validation")
    args = parser.parse_args()
    try:
        leads = read_leads(args.csv)
    except (OSError, ValueError, csv.Error) as exc:
        parser.error(str(exc) if type(exc) is ValueError else "could not read a valid UTF-8 CSV")
    if not args.submit:
        print(f"Validated {len(leads)} lead(s). Use --submit to queue drafts.")
        return 0

    base = os.getenv("RUNTIME_URL", "").rstrip("/")
    secret = os.getenv("RUNTIME_WEBHOOK_SECRET", "")
    try:
        endpoint = runtime_endpoint(base)
    except ValueError:
        parser.error("set an HTTPS origin in RUNTIME_URL")
    if not secret:
        parser.error("set RUNTIME_WEBHOOK_SECRET")
    opener = urllib.request.build_opener(NoRedirect())
    for event_id, payload in leads:
        try:
            status = submit_lead(opener, endpoint, secret, event_id, payload)
            print(f"{event_id} {status}")
        except urllib.error.HTTPError as exc:
            print(f"{event_id} HTTP {exc.code}; import stopped", file=sys.stderr)
            return 1
        except (OSError, ValueError):
            print(f"{event_id} intake unavailable; import stopped", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
