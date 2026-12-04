"""Reconcile two operator-authorized aggregate exports for Runtime Revenue."""
import argparse
from datetime import date
import hashlib
import json
import os
from pathlib import Path
import sys
import urllib.request

from sender import NoRedirect, runtime_endpoint, submit_event

COUNTS = ("sent", "delivered", "replies", "conversions")
WINDOW = ("cohort_sha256", "start_date", "end_date")
MAX_BYTES = 4096


def read_summary(path, fields):
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("aggregate too large")
    data = json.loads(raw)
    if not isinstance(data, dict) or set(data) != set(fields) | set(WINDOW):
        raise ValueError("unexpected aggregate fields")
    if any(type(data[k]) is not int or not 0 <= data[k] <= 2**53 - 1 for k in fields):
        raise ValueError("invalid aggregate counts")
    cohort = data["cohort_sha256"]
    if not isinstance(cohort, str) or len(cohort) != 64 or any(c not in "0123456789abcdef" for c in cohort):
        raise ValueError("invalid cohort identifier")
    start, end = (date.fromisoformat(data[k]) for k in WINDOW[1:])
    if start >= end or tuple(d.isoformat() for d in (start, end)) != tuple(data[k] for k in WINDOW[1:]):
        raise ValueError("invalid reporting window")
    return data


def reconcile(sales_path, payments_path):
    sales = read_summary(sales_path, COUNTS)
    payments = read_summary(payments_path, ("paid_conversions",))
    if any(sales[k] != payments[k] for k in WINDOW):
        raise ValueError("the two sources describe different cohorts or periods")
    if not sales["sent"] >= sales["delivered"] >= sales["replies"] >= sales["conversions"]:
        raise ValueError("inconsistent funnel")
    if sales["conversions"] != payments["paid_conversions"]:
        raise ValueError("payments and funnel do not reconcile")
    cohort = "|".join(sales[k] for k in WINDOW).encode()
    event = "sales-funnel-" + hashlib.sha256(cohort).hexdigest()
    return event, {k: sales[k] for k in COUNTS}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("authorized_sales_export", type=Path)
    parser.add_argument("authorized_payments_export", type=Path)
    parser.add_argument("--submit", action="store_true")
    args = parser.parse_args()
    try:
        event, counts = reconcile(args.authorized_sales_export, args.authorized_payments_export)
        if args.submit:
            secret = os.environ.get("RUNTIME_WEBHOOK_SECRET", "")
            if not secret:
                raise ValueError("Runtime intake authentication unavailable")
            endpoint = runtime_endpoint(os.environ.get("RUNTIME_URL", ""))
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
            submit_event(opener, endpoint, secret, event, "sales.no_conversion", counts)
    except (OSError, ValueError, TypeError):
        print("Sales reconciliation or submission rejected.", file=sys.stderr)
        return 1
    print("Authorized aggregates reconciled" + (" and accepted by Runtime." if args.submit else "."))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
