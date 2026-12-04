"""Render the dedicated gateway configuration without writing or deploying it."""
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit
from uuid import UUID

from release_staging import ROUTE, STAGING_ORIGIN

ACCOUNT = "fa1fbc8124974f4372e5472e5c4b4a4a"
# Resource identifier for the dedicated D1 in the approved staging account.
STAGING_DATABASE_ID = "9d697554-c42c-4d6b-b7be-8c5e84283c5a"


def https_url(value):
    url = urlsplit(value)
    return (url.scheme == "https" and url.hostname and not url.username and not url.password
            and not url.fragment and not url.query and not any(ch.isspace() for ch in value))


def render(settings):
    account = settings.get("CLOUDFLARE_ACCOUNT_ID")
    database = str(UUID(settings.get("CONTROL_PLANE_STAGING_D1_ID", "")))
    issuer = settings.get("CONTROL_PLANE_OAUTH_ISSUER", "")
    jwks = settings.get("CONTROL_PLANE_OAUTH_JWKS_URL", "")
    tenant = settings.get("CONTROL_PLANE_TENANT_ID", "")
    commit = settings.get("CONTROL_PLANE_APPROVED_COMMIT", "")
    if (account != ACCOUNT or database != STAGING_DATABASE_ID
            or not https_url(issuer) or not https_url(jwks)
            or not re.fullmatch(r"[A-Za-z0-9:@._|+/-]{1,200}", tenant)
            or not re.fullmatch(r"[a-f0-9]{40}", commit)):
        raise ValueError("Invalid isolated staging configuration")
    template = Path(__file__).with_name("wrangler.gateway-staging.template.json")
    manifest = json.loads(template.read_text())
    manifest["account_id"] = account
    manifest["main"] = str(template.parent / manifest["main"])
    binding = manifest["d1_databases"][0]
    binding["database_id"] = database
    binding["migrations_dir"] = str(template.parent / binding["migrations_dir"])
    manifest["vars"].update(CONTROL_PLANE_OAUTH_RESOURCE=STAGING_ORIGIN + ROUTE,
                            CONTROL_PLANE_OAUTH_ISSUER=issuer, CONTROL_PLANE_OAUTH_JWKS_URL=jwks,
                            CONTROL_PLANE_TENANT_ID=tenant, CONTROL_PLANE_APPROVED_COMMIT=commit)
    return manifest


if __name__ == "__main__":
    try:
        print(json.dumps(render(os.environ), indent=2))
    except (OSError, ValueError, KeyError):
        sys.exit("Missing or invalid isolated gateway staging configuration.")
