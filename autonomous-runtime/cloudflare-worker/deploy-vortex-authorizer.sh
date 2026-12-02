#!/usr/bin/env bash
# Deploy the standalone Vortex policy adapter and connect it to the runtime.
# Run from this directory after authenticating Wrangler with `npx wrangler login`.
set -euo pipefail
set +x

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

if [[ ! -f wrangler.toml ]]; then
  echo "Missing wrangler.toml. Copy wrangler.toml.example and set the existing D1 database ID first." >&2
  exit 1
fi
if [[ ! -f wrangler.vortex.toml.example ]]; then
  echo "Missing wrangler.vortex.toml.example." >&2
  exit 1
fi

DB_ID="$(python3 - <<'PY'
import pathlib, re
text = pathlib.Path("wrangler.toml").read_text()
match = re.search(r'(?m)^database_id\s*=\s*"([^"]+)"', text)
if not match or "REPLACE_WITH" in match.group(1):
    raise SystemExit("Set the existing database_id in wrangler.toml before deploying.")
print(match.group(1))
PY
)"

CONFIG="wrangler.vortex.toml"
cp wrangler.vortex.toml.example "$CONFIG"
python3 - "$CONFIG" "$DB_ID" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
text = text.replace("REPLACE_WITH_EXISTING_OKAMOTO_RUNTIME_D1_ID", sys.argv[2])
path.write_text(text)
PY

cleanup() {
  unset VORTEX_KEY VORTEX_CLIENTS JSON_URL
}
trap cleanup EXIT

# Apply only pending additive D1 migrations. The existing runtime database and rows are retained.
npx wrangler d1 migrations apply okamoto-runtime --remote --config wrangler.toml

VORTEX_KEY="$(openssl rand -hex 32)"
VORTEX_CLIENTS="$(printf '[{"api_key":"%s","principal_id":"okamoto-runtime","tenant_id":"okamoto-security-labs","scopes":["agent:tool:execute"]}]' "$VORTEX_KEY")"
printf '%s' "$VORTEX_CLIENTS" | npx wrangler secret put VORTEX_API_CLIENTS_JSON --config "$CONFIG"

DEPLOY_OUTPUT="$(npx wrangler deploy --config "$CONFIG" 2>&1)" || {
  printf '%s\n' "$DEPLOY_OUTPUT" >&2
  exit 1
}
printf '%s\n' "$DEPLOY_OUTPUT"
JSON_URL="$(printf '%s\n' "$DEPLOY_OUTPUT" | sed -nE 's#^[[:space:]]*(https://[^[:space:]]+workers\.dev).*$#\1#p' | head -n 1)"
if [[ -z "$JSON_URL" ]]; then
  echo "Could not read authorizer workers.dev URL from deploy output. Configure VORTEX_BASE_URL manually from the deployment URL." >&2
  exit 1
fi

printf '%s' "$VORTEX_KEY" | npx wrangler secret put VORTEX_API_KEY --config wrangler.toml
printf '%s' "$JSON_URL" | npx wrangler secret put VORTEX_BASE_URL --config wrangler.toml
npx wrangler deploy --config wrangler.toml

printf '\nAuthorizer health check: '
curl --fail --silent --show-error "$JSON_URL/health"
printf '\nRuntime health check: '
curl --fail --silent --show-error "https://okamoto-autonomous-runtime.$(sed -nE 's#^[[:space:]]*(https://okamoto-autonomous-runtime\.([^/[:space:]]+)).*$#\2#p' <<< "$DEPLOY_OUTPUT" | head -n 1)/healthz" || true
printf '\nDeployment complete. No API key was printed or written to the repository.\n'
