"""Publish the existing Cloudflare runtime and restore its previous version if smoke fails."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.request
from uuid import UUID

WORKER = "okamoto-autonomous-runtime"
URL = "https://okamoto-autonomous-runtime.gugaokamoto1.workers.dev"
WRANGLER = ["npx", "--yes", "wrangler@4.170.0"]
DIRECTORY = Path(__file__).resolve().parent


def current_version(account, token, worker=WORKER):
    endpoint = f"https://api.cloudflare.com/client/v4/accounts/{account}/workers/scripts/{worker}/deployments"
    request = urllib.request.Request(endpoint, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(request, timeout=15) as response:
        payload = json.load(response)
    if payload.get("success") is not True:
        raise ValueError("deployment inventory unavailable")
    versions = payload["result"]["deployments"][0]["versions"]
    if len(versions) != 1 or versions[0]["percentage"] != 100:
        raise ValueError("a single active version is required")
    return str(UUID(versions[0]["version_id"]))


def release(read_version, deploy, smoke, rollback):
    previous = read_version()
    candidate = deploy()
    if read_version() != candidate:
        raise RuntimeError("candidate is not the active version")
    if smoke():
        if read_version() != candidate:
            raise RuntimeError("active version changed during smoke test")
        print(f"Validated active version {candidate}")
        return 0
    if read_version() != candidate:
        raise RuntimeError("active version changed; skipped rollback")
    rollback(previous)
    if read_version() != previous:
        raise RuntimeError("rollback could not be verified")
    print(f"Smoke failed; restored version {previous}", file=sys.stderr)
    return 1


def main():
    account = os.getenv("CLOUDFLARE_ACCOUNT_ID", "")
    token = os.getenv("CLOUDFLARE_API_TOKEN", "")
    database = os.getenv("CLOUDFLARE_D1_DATABASE_ID", "")
    if not all([token, os.getenv("RUNTIME_WEBHOOK_SECRET"), os.getenv("RUNTIME_ADMIN_TOKEN")]):
        raise ValueError("missing protected deployment or smoke credentials")
    if not re.fullmatch(r"[a-f0-9]{32}", account) or str(UUID(database)) != database:
        raise ValueError("invalid account or D1 configuration")
    os.chdir(DIRECTORY)
    template = Path("wrangler.toml.example").read_text()
    config = Path(".runtime-release.toml")
    try:
        with config.open("x") as stream:
            stream.write(template.replace("REPLACE_WITH_ID_FROM_WRANGLER_D1_CREATE", database))
    except FileExistsError as error:
        raise ValueError("release config already exists") from error

    def deploy():
        result = subprocess.run(WRANGLER + ["deploy", "--config", str(config), "--keep-vars"],
                                check=True, stdout=subprocess.PIPE, text=True)
        match = re.search(r"^Current Version ID:\s*([a-f0-9-]{36})\s*$", result.stdout, re.MULTILINE)
        if not match:
            raise RuntimeError("Wrangler did not identify the published version")
        return str(UUID(match[1]))

    def smoke():
        try:
            return subprocess.run(["bash", "smoke-vortex-e2e.sh"], timeout=210,
                                  env={**os.environ, "RUNTIME_URL": URL}).returncode == 0
        except subprocess.TimeoutExpired:
            return False

    def rollback(version):
        subprocess.run(WRANGLER + ["rollback", version, "--config", str(config),
                                   "--message", "Restore previous runtime version after smoke failure"],
                       check=True)

    try:
        return release(lambda: current_version(account, token), deploy, smoke, rollback)
    finally:
        config.unlink()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, IndexError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"Release stopped: {type(error).__name__}", file=sys.stderr)
        raise SystemExit(1)
