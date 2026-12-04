"""Publish the dedicated MCP staging façade using the Runtime rollback guard."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import urllib.error
import urllib.request

RUNTIME = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RUNTIME))
sys.path.insert(0, str(RUNTIME / "cloudflare-worker"))
from release_runtime import WRANGLER, current_version, release
from sender import NoRedirect

WORKER = "okamoto-control-plane-staging"
STAGING_ORIGIN = "https://okamoto-control-plane-staging.gugaokamoto1.workers.dev"
ROUTE = "/control-plane/mcp"
DISCOVERY = "/.well-known/oauth-protected-resource" + ROUTE


def require(condition, label):
    if not condition:
        raise ValueError(label)


def smoke(origin, issuer, token):
    opener = urllib.request.build_opener(NoRedirect())

    def request(path, message=None, bearer=None):
        headers = {"Accept": "application/json, text/event-stream"}
        data = None
        if message is not None:
            data = json.dumps(message).encode()
            headers["Content-Type"] = "application/json"
        if bearer:
            headers["Authorization"] = "Bearer " + bearer
        req = urllib.request.Request(origin + path, data=data, headers=headers)
        try:
            response = opener.open(req, timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, response.headers, response.read(8193)

    def rpc(method, params=None, bearer=token):
        return request(ROUTE, {"jsonrpc": "2.0", "id": 1, "method": method,
                               "params": params or {}}, bearer)

    status, _, body = request(DISCOVERY)
    require(status == 200, "OAuth discovery unavailable")
    metadata = json.loads(body)
    require(metadata.get("resource") == origin + ROUTE
            and metadata.get("authorization_servers") == [issuer], "OAuth metadata mismatch")
    status, headers, _ = rpc("initialize", bearer=None)
    require(status == 401 and f'resource_metadata="{origin}{DISCOVERY}"'
            in headers.get("WWW-Authenticate", ""), "OAuth challenge mismatch")
    require(rpc("initialize", bearer="invalid-staging-smoke-token")[0] == 401, "Invalid bearer accepted")
    status, _, body = rpc("initialize", {"protocolVersion": "2025-11-25",
                                         "capabilities": {}, "clientInfo": {"name": "staging-smoke", "version": "1"}})
    require(status == 200 and "protocolVersion" in json.loads(body).get("result", {}), "MCP initialization failed")
    status, _, body = rpc("tools/list")
    require(status == 200 and {tool["name"] for tool in json.loads(body)["result"]["tools"]} == {"workers_get"},
            "OAuth smoke identity is not limited to workers_get")
    status, _, body = rpc("tools/call", {"name": "workers_get", "arguments": {"target": "authorizer"}})
    require(status == 200 and json.loads(body).get("result", {}).get("structuredContent")
            == {"target": "authorizer", "status": "healthy"}, "Audited Vortex health call failed")
    status, _, body = rpc("tools/call", {"name": "codex_dispatch",
                                       "arguments": {"commit": "0" * 40, "request_id": "0" * 32,
                                                     "approval_id": "0" * 32}})
    require(status == 200 and json.loads(body).get("error", {}).get("code") == -32003,
            "Dispatch scope was not denied")
    print("OAuth discovery, bearer rejection, scoped Vortex read and dispatch denial passed.")
    return True


def main():
    account = os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")
    token = os.environ.get("CLOUDFLARE_API_TOKEN", "")
    smoke_token = os.environ.get("CONTROL_PLANE_SMOKE_TOKEN", "")
    origin = os.environ.get("CONTROL_PLANE_STAGING_ORIGIN", "")
    issuer = os.environ.get("CONTROL_PLANE_OAUTH_ISSUER", "")
    require(re.fullmatch(r"[a-f0-9]{32}", account) and token and smoke_token, "Missing staging credentials")
    require(origin == STAGING_ORIGIN,
            "Invalid staging origin")
    require(re.fullmatch(r"https://[a-zA-Z0-9.-]+(?:/[a-zA-Z0-9._~/-]+)?", issuer), "Invalid OAuth issuer")

    with TemporaryDirectory() as directory:
        config = Path(directory) / "wrangler.json"
        template = Path(__file__).with_name("wrangler.staging.template.json")
        manifest = json.loads(template.read_text())
        require(manifest["name"] == WORKER and manifest["vars"]["CONTROL_PLANE_OAUTH_RESOURCE"] == origin + ROUTE,
                "Staging manifest does not match approved target")
        manifest["account_id"] = account
        manifest["main"] = str(template.parent / manifest["main"])
        manifest["vars"]["CONTROL_PLANE_OAUTH_ISSUER"] = issuer
        config.write_text(json.dumps(manifest))

        def wrangler(*arguments):
            result = subprocess.run([*WRANGLER, *arguments, "--config", str(config)],
                                    capture_output=True, text=True, timeout=180)
            require(result.returncode == 0, "Wrangler staging operation failed")
            return result.stdout

        def deploy():
            result = wrangler("deploy")
            match = re.search(r"^Current Version ID:\s*([a-f0-9-]{36})\s*$", result, re.MULTILINE)
            require(match, "Staging version identifier unavailable")
            return match[1]

        def verify():
            try:
                return smoke(origin, issuer, smoke_token)
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                print("Staging smoke failed.", file=sys.stderr)
                return False

        return release(lambda: current_version(account, token, WORKER), deploy, verify,
                       lambda version: wrangler("rollback", version, "--message", "Restore prior staging version"))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired):
        sys.exit("Staging release failed; verify the protected deployment inventory.")
