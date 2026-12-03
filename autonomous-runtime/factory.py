"""Bounded, operator-signed validation missions for the existing Factory host."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time
import urllib.request

from sender import NoRedirect, runtime_endpoint, submit_event
from signing import sign_event, verify_event

# No mission field controls a command, URL, path, agent prompt or environment.
ROLES = {
    "architecture": ("test_runtime.py", "-k", "specialist"),
    "development": ("test_runtime.py",),
    "security": ("test_runtime.py", "-k", "vortex"),
    "qa": ("test_*.py",),
    "sre": ("test_release_runtime.py",),
    "revenue": ("test_import_sales_leads.py",),
}
CODEX_ROLE = "codex_smoke"
SHA = re.compile(r"[a-f0-9]{40}")
ID = re.compile(r"[a-f0-9]{32}")
MAX_INPUT = 4096
GIT_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_TERMINAL_PROMPT": "0"}


class Queue:
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level="IMMEDIATE")
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS missions(
                id TEXT PRIMARY KEY, commit_sha TEXT NOT NULL, role TEXT NOT NULL,
                expires INTEGER NOT NULL, status TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS courier_pending_receipts(
                mission_id TEXT PRIMARY KEY NOT NULL,
                destination TEXT NOT NULL,
                FOREIGN KEY(mission_id) REFERENCES missions(id)
            );
            CREATE TABLE IF NOT EXISTS mission_audit(
                sequence INTEGER PRIMARY KEY, time INTEGER NOT NULL,
                mission TEXT NOT NULL, status TEXT NOT NULL
            );
        """)

    def audit(self, mission, status):
        self.db.execute("INSERT INTO mission_audit(time, mission, status) VALUES(?,?,?)",
                        (int(time.time()), mission, status))

    def submit(self, envelope, secret, now, receipt_destination=None):
        if set(envelope) != {"id", "timestamp", "signature", "mission"}:
            raise ValueError("invalid envelope")
        mission_id, stamp, signature, mission = (
            envelope[key] for key in ("id", "timestamp", "signature", "mission"))
        if (not isinstance(mission_id, str) or not ID.fullmatch(mission_id)
                or type(stamp) is not int or not isinstance(signature, str)
                or not re.fullmatch(r"sha256=[a-f0-9]{64}", signature)
                or not isinstance(mission, dict) or set(mission) != {"commit_sha", "role", "expires"}):
            raise ValueError("invalid envelope fields")
        commit, role, expires = (mission[key] for key in ("commit_sha", "role", "expires"))
        if (not isinstance(commit, str) or not SHA.fullmatch(commit)
                or not isinstance(role, str) or role not in (*ROLES, CODEX_ROLE)
                or type(expires) is not int or not stamp < expires <= stamp + 3600
                or stamp > now + 30 or now >= expires):
            raise ValueError("invalid or expired mission")
        raw = json.dumps(mission, sort_keys=True, separators=(",", ":")).encode("ascii")
        if not verify_event(secret, str(stamp), mission_id, signature, raw, now):
            raise ValueError("invalid signature or timestamp")
        with self.db:
            # Take the write lock before checking capacity or looking up an ID.
            self.db.execute("BEGIN IMMEDIATE")
            prior = self.db.execute("SELECT commit_sha,role,expires FROM missions WHERE id=?",
                                    (mission_id,)).fetchone()
            if prior is not None:
                if tuple(prior) != (commit, role, expires):
                    raise ValueError("mission ID collision")
                if receipt_destination is not None:
                    self.track_receipt(mission_id, receipt_destination)
                self.audit(mission_id, "duplicate")
                return "duplicate"
            self.transition("queued", "expired", now)
            queued = self.db.execute("SELECT count(*) FROM missions WHERE status='queued'").fetchone()[0]
            if queued >= 100:
                raise ValueError("queue full")
            self.db.execute("INSERT INTO missions VALUES(?,?,?,?,'queued')",
                            (mission_id, commit, role, expires))
            if receipt_destination is not None:
                self.track_receipt(mission_id, receipt_destination)
            self.audit(mission_id, "queued")
        return "queued"

    def track_receipt(self, mission_id, destination):
        self.db.execute("INSERT OR IGNORE INTO courier_pending_receipts VALUES(?,?)",
                        (mission_id, destination))
        owner = self.db.execute("SELECT destination FROM courier_pending_receipts WHERE mission_id=?",
                                (mission_id,)).fetchone()
        if owner["destination"] != destination:
            raise ValueError("mission receipt destination collision")

    def transition(self, source, target, expires=None):
        sql = "UPDATE missions SET status=? WHERE status=?"
        params = (target, source)
        if expires is not None:
            sql += " AND expires<=?"
            params += (expires,)
        for row in self.db.execute(sql + " RETURNING id", params).fetchall():
            self.audit(row["id"], target)

    def claim(self, now):
        with self.db:
            self.transition("queued", "expired", now)
            row = self.db.execute("""
                UPDATE missions SET status='running' WHERE id=(
                    SELECT id FROM missions WHERE status='queued' ORDER BY rowid LIMIT 1
                ) RETURNING *
            """).fetchone()
            if row is not None:
                self.audit(row["id"], "running")
        return row

    def finish(self, mission_id, status):
        with self.db:
            result = self.db.execute("UPDATE missions SET status=? WHERE id=? AND status='running'",
                                     (status, mission_id))
            if result.rowcount != 1:
                raise RuntimeError("mission state changed")
            self.audit(mission_id, status)


def git(repo, *args):
    return subprocess.run(
        ["/usr/bin/git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
         "-C", str(repo), *args],
        env=GIT_ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, check=True, timeout=90, text=True,
    ).stdout.strip()


def isolated(source, command, seconds, directory="/src"):
    return subprocess.run([
        "/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent",
        "--cap-drop", "ALL", "--clearenv",
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
        "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
        "--dev", "/dev", "--proc", "/proc", "--size", "67108864", "--tmpfs", "/tmp",
        "--ro-bind", str(source), "/src", "--chdir", directory,
        "--setenv", "HOME", "/tmp", "--setenv", "PATH", "/usr/bin:/bin",
        "/usr/bin/prlimit", "--as=805306368", "--cpu=60", "--fsize=8388608",
        "--nofile=128", "--nproc=256", "--core=0", "--", *command,
    ], env=GIT_ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, timeout=seconds).returncode == 0


def codex_smoke(location, executable, seconds):
    # The fixed exercise sends no repository content, mission input or secrets.
    result = subprocess.run([
        executable, "--ask-for-approval", "never", "exec", "--ephemeral", "--ignore-user-config", "--ignore-rules",
        "--disable", "hooks", "--disable", "shell_tool", "--disable", "unified_exec",
        "--disable", "enable_mcp_apps", "--sandbox", "read-only",
        "--cd", str(location), "--json",
        "This is a synthetic health check. Do not use tools. What is 17 multiplied by 19? "
        "Reply with only the integer.",
    ], env={**GIT_ENV, "HOME": str(Path.home()), "LANG": "C.UTF-8"},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=seconds, text=True, check=False)
    if result.returncode or len(result.stdout) > 250_000:
        return "codex_failed"
    try:
        events = [json.loads(line) for line in result.stdout.splitlines()]
        items = [event["item"] for event in events if event["type"] == "item.completed"]
        allowed = {"agent_message", "reasoning"}
        answer = [item["text"].strip() for item in items if item["type"] == "agent_message"]
        completed = any(event["type"] == "turn.completed" for event in events)
        if completed and answer == ["323"] and all(item["type"] in allowed for item in items):
            return "codex_verified"
    except (ValueError, KeyError, TypeError):
        pass
    return "codex_failed"


def validate(repo, state, approved_commit, mission, codex=None):
    if mission["commit_sha"] != approved_commit:
        return "commit_denied"
    if mission["expires"] <= time.time():
        return "expired"
    name = "factory/validate/" + mission["id"]
    location = state / mission["id"]
    # Keep branches as evidence. Use a private staging checkout per mission.
    if mission["role"] == CODEX_ROLE and codex is None:
        return "codex_disabled"
    checkout = ("--no-checkout",) if mission["role"] == CODEX_ROLE else ()
    git(repo, "worktree", "add", *checkout, "--no-track", "-b", name, str(location), approved_commit)
    try:
        seconds = min(90, mission["expires"] - time.time())
        if seconds <= 0:
            return "expired"
        if mission["role"] == CODEX_ROLE:
            return codex_smoke(location, codex, seconds)
        command = ("/usr/bin/python3", "-B", "-m", "unittest", "discover",
                   "-s", "/src/autonomous-runtime/tests", "-p", *ROLES[mission["role"]])
        return "validated" if isolated(location, command, seconds, "/src/autonomous-runtime") else "validation_failed"
    finally:
        git(repo, "worktree", "remove", "--force", str(location))


@contextmanager
def worker_lock(state):
    with (state / "worker.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def worker(queue, state, repo, approved_commit, parallel, once, codex=None):
    with worker_lock(state):
        if os.getuid() == 0 or git(repo, "rev-parse", "--verify", approved_commit + "^{commit}") != approved_commit:
            raise ValueError("worker requires a non-root user and an approved local commit")
        if not isolated(state / "probe", ("/usr/bin/true",), 10):
            raise RuntimeError("sandbox unavailable")
        with queue.db:
            queue.transition("running", "interrupted")
        with ThreadPoolExecutor(max_workers=parallel) as pool:
            running = {}
            while True:
                for task in tuple(running):
                    if task.done():
                        mission_id = running.pop(task)
                        try:
                            status = task.result()
                        except (OSError, subprocess.SubprocessError):
                            status = "executor_error"
                        queue.finish(mission_id, status)
                while len(running) < parallel:
                    mission = queue.claim(int(time.time()))
                    if mission is None:
                        break
                    task = pool.submit(validate, repo, state, approved_commit, dict(mission), codex)
                    running[task] = mission["id"]
                if once and not running:
                    return
                time.sleep(0.2 if running else 2)


def draft_pr(queue, commit):
    """Operator-only publication using the existing GitHub CLI identity."""
    if not SHA.fullmatch(commit):
        raise ValueError("invalid candidate commit")
    roles = {row["role"] for row in queue.db.execute(
        "SELECT role FROM missions WHERE commit_sha=? AND status='validated'", (commit,))}
    if roles != set(ROLES):
        raise ValueError("missing staging validation")
    repo = "okamoto-security-labs/Vortex-DFS"
    branch = "factory/candidate/" + commit

    def github(*args):
        return subprocess.run(
            ["gh", *args], cwd="/", env={**os.environ, "GH_PROMPT_DISABLED": "1"},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            check=True, text=True, timeout=30,
        ).stdout.strip()

    head = github("api", f"repos/{repo}/git/ref/heads/{branch}", "--jq", ".object.sha")
    if head != commit:
        raise ValueError("published branch does not match validated commit")
    try:
        number = github("pr", "create", "--repo", repo, "--draft", "--base", "main",
                        "--head", branch, "--title", "Factory candidate " + commit[:12],
                        "--body", "Local staging validated " + commit + ". Review independent CI before approval.")
    except subprocess.CalledProcessError:
        # Reconcile an existing draft after an ambiguous create or concurrent invocation.
        number = branch
    draft = json.loads(github("pr", "view", number, "--repo", repo,
                              "--json", "url,headRefOid,isDraft,baseRefName,state"))
    if (draft["headRefOid"] != commit or draft["isDraft"] is not True
            or draft["baseRefName"] != "main" or draft["state"] != "OPEN"):
        raise RuntimeError("draft state could not be verified")
    print(json.dumps(draft))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", type=Path, required=True)
    commands = parser.add_subparsers(dest="action", required=True)
    issue = commands.add_parser("sign")
    issue.add_argument("commit_sha")
    issue.add_argument("role", choices=(*ROLES, CODEX_ROLE))
    commands.add_parser("submit")
    commands.add_parser("status")
    publish = commands.add_parser("draft-pr")
    publish.add_argument("commit_sha")
    report = commands.add_parser("report-failure")
    report.add_argument("mission_id")
    run = commands.add_parser("worker")
    run.add_argument("--repo", type=Path, required=True)
    run.add_argument("--commit", required=True)
    run.add_argument("--parallel", choices=(1, 2, 3, 4), default=2, type=int)
    run.add_argument("--codex", type=Path)
    run.add_argument("--once", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    state = args.state.resolve()
    state.mkdir(mode=0o700, exist_ok=True)
    if state.stat().st_uid != os.getuid() or state.stat().st_mode & 0o077:
        raise ValueError("state must be private and owned by the service user")
    if args.action in {"sign", "submit"}:
        secret = os.environ.get("FACTORY_MISSION_SECRET", "")
        if len(secret) < 32:
            raise ValueError("mission authentication is unavailable")
    if args.action == "sign":
        from uuid import uuid4
        timestamp = int(time.time())
        data = {"commit_sha": args.commit_sha, "role": args.role, "expires": timestamp + 900}
        if not SHA.fullmatch(args.commit_sha):
            raise ValueError("invalid commit")
        mission_id = uuid4().hex
        raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
        print(json.dumps({"id": mission_id, "timestamp": timestamp, "mission": data,
                          "signature": sign_event(secret, str(timestamp), mission_id, raw)}))
        return
    queue = Queue(state / "missions.db")
    if args.action == "submit":
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ValueError("mission too large")
        envelope = json.loads(raw)
        if not isinstance(envelope, dict):
            raise ValueError("invalid envelope")
        print(queue.submit(envelope, secret, int(time.time())))
    elif args.action == "status":
        print(json.dumps([dict(row) for row in queue.db.execute(
            "SELECT * FROM mission_audit ORDER BY sequence DESC LIMIT 100")]))
    elif args.action == "draft-pr":
        draft_pr(queue, args.commit_sha)
    elif args.action == "report-failure":
        mission = queue.db.execute("SELECT role,status FROM missions WHERE id=?",
                                   (args.mission_id,)).fetchone()
        if mission is None or mission["status"] not in {"executor_error", "validation_failed", "interrupted"}:
            raise ValueError("mission has no reportable failure")
        secret = os.environ.get("RUNTIME_WEBHOOK_SECRET", "")
        if not secret:
            raise ValueError("Runtime intake authentication unavailable")
        endpoint = runtime_endpoint(os.environ.get("RUNTIME_URL", ""))
        result = submit_event(urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()),
                              endpoint, secret, "factory-" + args.mission_id, "service.failed",
                              {"service": "factory-" + mission["role"], "http_status": 0,
                               "error": mission["status"]})
        print(json.dumps(result))
    else:
        if not SHA.fullmatch(args.commit):
            raise ValueError("invalid approved commit")
        (state / "probe").mkdir(exist_ok=True)
        worker(queue, state, args.repo.resolve(), args.commit, args.parallel, args.once, str(args.codex.resolve()) if args.codex else None)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, sqlite3.Error, subprocess.SubprocessError) as error:
        print(f"Factory stopped ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
