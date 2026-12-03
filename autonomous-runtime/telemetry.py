"""Publish a fixed-schema Factory heartbeat to GitHub issue 67."""

import argparse
from datetime import datetime, timezone
import fcntl
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time

REPOSITORY = "okamoto-security-labs/Vortex-DFS"
ISSUE = f"repos/{REPOSITORY}/issues/67"
MARKER = "<!-- okamoto-factory-telemetry:v1 -->"
ROLES = ("architecture", "development", "security", "qa", "sre", "revenue", "codex_smoke")
STATUSES = ("queued", "running", "validated", "expired", "commit_denied",
            "executor_error", "validation_failed", "interrupted", "codex_verified", "codex_failed", "codex_disabled")
BRANCHES = ("factory/autonomous-v1", "integration/okamoto-enterprise", "main")
SERVICES = ("okamoto-factory.service", "okamoto-factory-executor.service",
            "okamoto-factory-courier.service", "okamoto-factory-telemetry.service")
SERVICE_STATES = ("active", "inactive", "activating", "deactivating", "failed",
                  "reloading", "maintenance", "refreshing")
CHECKS = {"build_and_test": "Vortex DFS", "tests": "Runtime",
          "Workers Builds: vortex-mcp-proof": "Cloudflare"}
CHECK_STATES = ("SUCCESS", "FAILURE", "PENDING", "QUEUED", "IN_PROGRESS",
                "SKIPPED", "CANCELLED", "TIMED_OUT", "ACTION_REQUIRED", "NEUTRAL",
                "STALE", "STARTUP_FAILURE", "REQUESTED", "WAITING")


def command(*args, input_text=None):
    return subprocess.run(args, input=input_text, capture_output=True, text=True,
                          check=True, timeout=40).stdout.strip()


def api(path, *options, body=None):
    return json.loads(command("gh", "api", path, *options,
                              input_text=json.dumps(body) if body is not None else None))


def status_comment(body):
    identity = api("user").get("id")
    if type(identity) is not int:
        raise ValueError("GitHub identity unavailable")
    # Rediscover from GitHub on every update so a process restart or an
    # ambiguous POST response never relies on a local comment ID.
    selector = (f".[] | select(.user.id == {identity}) | "
                f"select((.body | split(\"\\n\")[0]) == {json.dumps(MARKER)}) | .id")
    matches = command("gh", "api", ISSUE + "/comments?per_page=100",
                      "--paginate", "--jq", selector).splitlines()
    if any(not re.fullmatch(r"[0-9]+", value) for value in matches):
        raise ValueError("invalid comment identifier")
    if len(matches) > 1:
        raise ValueError("multiple telemetry comments")
    path = (f"repos/{REPOSITORY}/issues/comments/{matches[0]}" if matches
            else ISSUE + "/comments")
    result = api(path, "--method", "PATCH" if matches else "POST", "--input", "-",
                 body={"body": body})
    if (type(result.get("id")) is not int or result.get("body") != body
            or (matches and str(result["id"]) != matches[0])):
        raise ValueError("unexpected GitHub write response")
    print(f"Heartbeat updated in issue #67, comment {result['id']}", flush=True)


def mission_status(path):
    if not path.is_file():
        return ["Snapshot de missões indisponível. A fila persistente ainda não foi observada."]
    placeholders = ",".join("?" for _ in STATUSES)
    try:
        with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2) as db:
            rows = db.execute(
                f"SELECT role,status,count(*) FROM missions WHERE status IN ({placeholders}) "
                "GROUP BY role,status", STATUSES).fetchall()
    except sqlite3.Error:
        return ["Leitura da fila indisponível. Consulte a saúde da unidade."]
    allowed = {(role, status): count for role, status, count in rows if role in ROLES}
    lines = []
    for status in STATUSES:
        counts = [f"{role} ({allowed[role, status]})" for role in ROLES if (role, status) in allowed]
        if counts:
            lines.append(f"- `{status}` — " + ", ".join(counts))
    return lines or ["Nenhuma missão registrada."]


def repository_status(repo):
    try:
        commit = command("git", "-C", str(repo), "rev-parse", "HEAD")
        branch = command("git", "-C", str(repo), "symbolic-ref", "--quiet", "--short", "HEAD")
    except (OSError, subprocess.SubprocessError):
        return "Checkout local indisponível ou destacado."
    safe_branch = branch if branch in BRANCHES else "branch omitida"
    safe_commit = commit if re.fullmatch(r"[0-9a-f]{40}", commit) else "SHA indisponível"
    return f"`{safe_branch}` em `{safe_commit}`"


def ci_status():
    try:
        result = json.loads(command("gh", "pr", "view", "68", "--repo", REPOSITORY,
                                    "--json", "headRefOid,statusCheckRollup"))
        head = result["headRefOid"]
        if not re.fullmatch(r"[0-9a-f]{40}", head):
            return ["Resultado do CI indisponível."]
        grouped = {}
        for item in result["statusCheckRollup"]:
            name = CHECKS.get(item.get("name"))
            state = item.get("conclusion") or item.get("status")
            if name and state in CHECK_STATES:
                grouped.setdefault(name, set()).add(state)
        summary = [f"- {name} — {', '.join(sorted(states))}"
                   for name, states in sorted(grouped.items())]
        return [f"Draft #68 em `{head}`", *summary] if summary else ["CI sem checks reconhecidos."]
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):
        return ["Consulta ao CI indisponível. Nova tentativa no próximo heartbeat."]


def render(repo, mission_db, executor_repo=None):
    service_lines = []
    for name in SERVICES:
        try:
            state = command("systemctl", "--user", "show", name, "-p", "ActiveState", "--value")
        except (OSError, subprocess.SubprocessError):
            state = ""
        service_lines.append(f"- `{name}` — {state if state in SERVICE_STATES else 'indisponível'}")
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return "\n".join([
        MARKER, "## Okamoto Factory", f"Heartbeat UTC `{stamp}` · intervalo de 5 minutos",
        "", "**Checkouts**", "- Legado — " + repository_status(repo),
        "- Executor — " + repository_status(executor_repo) if executor_repo else "- Executor — checkout indisponível",
        "", "**Missões e perfis da fila**", *mission_status(mission_db),
        "", "**Resultados e bloqueios de CI**", *ci_status(),
        "", "**Entregas concluídas**",
        "- Branch de integração publicada e draft #68 aberto.",
        "- Staging local validou seis perfis determinísticos e um despacho Codex real.",
        "", "**Implantação e Revenue**",
        "- Versões ativas do Cloudflare exigem leitura autenticada do inventário de deploys.",
        "- Conversões pagas exigem fonte agregada de Sales e conciliação por coorte.",
        "", "**Próximas ações**",
        "- Diagnosticar checks com falha e validar a identidade do ChatGPT e a auditoria Vortex no staging hospedado.",
        "- Reconciliar os agregados comerciais autorizados quando disponíveis.",
        "", "**Serviços locais**", *service_lines,
    ])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--executor-repo", type=Path)
    parser.add_argument("--mission-db", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    args.state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (args.state / "publisher.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        while True:
            started = time.monotonic()
            try:
                status_comment(render(args.repo, args.mission_db.absolute(), args.executor_repo))
            except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
                print("Heartbeat publication failed; retry scheduled", file=sys.stderr, flush=True)
                if args.once:
                    return 1
            if args.once:
                return 0
            time.sleep(max(0, 300 - (time.monotonic() - started)))


if __name__ == "__main__":
    raise SystemExit(main())
