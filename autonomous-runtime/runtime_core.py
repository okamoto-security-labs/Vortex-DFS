"""Persistent, fail-closed orchestration core for Okamoto Autonomous Runtime."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable

from vortex import vortex_permits_decision

AGENTS = {
    "revenue": {
        "role": "Qualify leads, analyze the sales funnel, and prepare concise outreach drafts aimed at the first paid Vortex DFS sprint.",
        "events": {"lead.reply", "sales.no_conversion", "revenue.prospect"},
    },
    "engineering": {"role": "Triage CI evidence and propose small, reviewable code changes. Never claim to have changed or deployed code.", "events": {"ci.failed"}},
    "growth": {"role": "Create evidence-led content briefs that explain Vortex DFS clearly to technical buyers.", "events": {"growth.request"}},
    "research": {"role": "Turn research questions into source requirements and bounded research plans. Never invent sources.", "events": {"research.request"}},
    "security": {"role": "Triage security alerts conservatively; distinguish verified evidence from untrusted claims.", "events": {"security.alert"}},
    "devops": {"role": "Diagnose service health from supplied monitoring evidence and recommend reversible recovery steps.", "events": {"service.failed"}},
}
EVENT_AGENT = {event: agent for agent, spec in AGENTS.items() for event in spec["events"]}
EVENT_ACTION = {
    "lead.reply": "draft_reply", "sales.no_conversion": "analyze_funnel", "revenue.prospect": "draft_outreach",
    "ci.failed": "propose_patch", "growth.request": "draft_content", "research.request": "research_plan",
    "security.alert": "review_alert", "service.failed": "diagnose",
}
AGENT_TOOLS = {
    "revenue": {"funnel_metrics", "lead_qualification", "lead_reply_context"}, "engineering": {"summarize_ci"}, "growth": {"summarize_evidence"},
    "research": {"summarize_evidence"}, "security": {"summarize_alert"}, "devops": {"summarize_health"},
}
TOOL_BY_EVENT = {"lead.reply": "lead_reply_context", "sales.no_conversion": "funnel_metrics",
                 "revenue.prospect": "lead_qualification", "ci.failed": "summarize_ci",
                 "growth.request": "summarize_evidence", "research.request": "summarize_evidence",
                 "security.alert": "summarize_alert", "service.failed": "summarize_health"}
MAX_PAYLOAD_BYTES = 16_000
MAX_RESULT_BYTES = 32_000
MAX_ATTEMPTS = 3
LEASE_SECONDS = 180
SENSITIVE_KEY = re.compile(r"(?:password|passwd|secret|token|api[_-]?key|authorization|private[_-]?key|credential)", re.I)
SENSITIVE_VALUE = re.compile(r"(?:bearer\s+\S+|api[_-]?key\s*[:=]\s*\S+|password\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----)", re.I)


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def reject_secrets(value: Any, depth: int = 0) -> None:
    if depth > 8:
        raise ValueError("payload nesting too deep")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or SENSITIVE_KEY.search(key):
                raise ValueError("sensitive field rejected")
            reject_secrets(item, depth + 1)
    elif isinstance(value, list):
        if len(value) > 100:
            raise ValueError("payload array too large")
        for item in value:
            reject_secrets(item, depth + 1)
    elif isinstance(value, str):
        if SENSITIVE_VALUE.search(value):
            raise ValueError("credential-like value rejected")
    elif value is not None and type(value) not in (bool, int, float):
        raise ValueError("unsupported payload value")


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def evidence_for(agent: str, payload: dict[str, Any], kind: str | None = None) -> dict[str, Any]:
    """Read-only, bounded tools. Payload values remain explicitly unverified."""
    if agent == "revenue":
        if kind == "revenue.prospect":
            return {"tool": "lead_qualification", "fields": {k: payload[k] for k in ("company", "need", "sources") if k in payload},
                    "source": "signed event payload; not independently verified"}
        if kind == "lead.reply":
            return {"tool": "lead_reply_context", "message": payload["message"],
                    "source": "signed event payload; not independently verified"}
        keys = ("sent", "delivered", "replies", "conversions")
        counts = {key: payload.get(key) for key in keys}
        valid = all(type(value) is int and 0 <= value <= 1_000_000_000 for value in counts.values())
        valid = valid and counts["sent"] >= counts["delivered"] >= counts["replies"] >= counts["conversions"]
        if not valid:
            return {"tool": "funnel_metrics", "status": "missing_or_inconsistent_counts", "source": "signed event payload; not independently verified"}
        delivered = counts["delivered"]
        return {"tool": "funnel_metrics", "counts": counts,
                "reply_rate": counts["replies"] / delivered if delivered else None,
                "conversion_rate": counts["conversions"] / delivered if delivered else None,
                "source": "signed event payload; not independently verified"}
    fields = {
        "engineering": ("exit_code", "test_failures", "log"),
        "security": ("severity", "indicator", "description"),
        "devops": ("http_status", "service", "error"),
        "research": ("sources", "question"),
        "growth": ("sources", "topic"),
    }[agent]
    selected = {key: payload[key] for key in fields if key in payload}
    for key, value in selected.items():
        if isinstance(value, str): selected[key] = value[:2_000]
        elif isinstance(value, list): selected[key] = value[:10]
    return {"tool": next(iter(AGENT_TOOLS[agent])), "fields": selected,
            "source": "signed event payload; not independently verified"}


def validate_event_payload(kind: str, payload: dict[str, Any]) -> None:
    specs = {
        "lead.reply": {"message": str},
        "sales.no_conversion": {"sent": int, "delivered": int, "replies": int, "conversions": int},
        "revenue.prospect": {"company": str, "need": str, "sources": list},
        "ci.failed": {"exit_code": int, "test_failures": int, "log": str},
        "growth.request": {"topic": str, "sources": list},
        "research.request": {"question": str, "sources": list},
        "security.alert": {"severity": str, "indicator": str, "description": str},
        "service.failed": {"service": str, "http_status": int, "error": str},
    }
    required = specs.get(kind)
    if not required:
        raise ValueError("unknown event")
    if set(payload) - set(required): raise ValueError("unexpected event field")
    optional = {"ci.failed": {"test_failures", "log"}, "security.alert": {"indicator", "description"},
                "service.failed": {"error"}, "revenue.prospect": {"sources"},
                "growth.request": {"sources"}, "research.request": {"sources"}}.get(kind, set())
    for key, typ in required.items():
        if key not in payload and key in optional: continue
        if key not in payload: raise ValueError("missing event field")
        value = payload[key]
        if typ is int:
            if type(value) is not int or value < 0: raise ValueError("invalid event schema")
            if key == "http_status" and value > 599: raise ValueError("invalid event schema")
        elif typ is str:
            if not isinstance(value, str) or not 1 <= len(value) <= 2_000: raise ValueError("invalid event schema")
        elif typ is list:
            if not isinstance(value, list) or len(value) > 10 or any(not isinstance(x, str) or not 1 <= len(x) <= 300 for x in value):
                raise ValueError("invalid event schema")
    if kind == "security.alert" and payload["severity"].lower() not in {"low", "medium", "high", "critical"}:
        raise ValueError("invalid event schema")
    if kind == "sales.no_conversion":
        a, b, c, d = (payload[k] for k in ("sent", "delivered", "replies", "conversions"))
        if not (a >= b >= c >= d): raise ValueError("invalid event schema")


def validate_plan(plan: Any, action: str) -> dict[str, Any]:
    if not isinstance(plan, dict) or set(plan) != {"action", "summary", "steps"} or plan["action"] != action:
        raise ValueError("invalid plan schema or action")
    if not isinstance(plan["summary"], str) or not 1 <= len(plan["summary"]) <= 2_000:
        raise ValueError("invalid summary")
    if not isinstance(plan["steps"], list) or not 1 <= len(plan["steps"]) <= 8:
        raise ValueError("invalid steps")
    if any(not isinstance(item, str) or not 1 <= len(item) <= 1_000 for item in plan["steps"]):
        raise ValueError("invalid step")
    return plan


@dataclass
class Runtime:
    db_path: str
    provider: Callable[[dict[str, Any]], dict[str, Any]]
    authorizer: Callable[[dict[str, Any]], dict[str, Any]] | None = None
    max_attempts: int = MAX_ATTEMPTS

    def __post_init__(self) -> None:
        parent = os.path.dirname(os.path.abspath(self.db_path))
        os.makedirs(parent, exist_ok=True)
        with self.connect() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                CREATE TABLE IF NOT EXISTS jobs(
                    id TEXT PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL,
                    agent TEXT NOT NULL, status TEXT NOT NULL, result TEXT,
                    lease TEXT, lease_until REAL, attempts INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL, updated_at REAL NOT NULL, event_timestamp REAL
                );
                CREATE TABLE IF NOT EXISTS audit(
                    seq INTEGER PRIMARY KEY, job TEXT, decision TEXT NOT NULL,
                    detail TEXT NOT NULL, ts REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_messages(
                    id INTEGER PRIMARY KEY, job_id TEXT NOT NULL, from_agent TEXT NOT NULL,
                    to_agent TEXT NOT NULL, message TEXT NOT NULL, created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS jobs_status_created ON jobs(status, created_at);
                CREATE INDEX IF NOT EXISTS messages_to_agent ON agent_messages(to_agent, created_at);
            """)
            cols = {row["name"] for row in db.execute("PRAGMA table_info(jobs)")}
            if "event_timestamp" not in cols:
                db.execute("ALTER TABLE jobs ADD COLUMN event_timestamp REAL")

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        try:
            yield db
        finally:
            db.close()

    @staticmethod
    def audit(db: sqlite3.Connection, job_id: str, decision: str, detail: str) -> None:
        db.execute("INSERT INTO audit(job,decision,detail,ts) VALUES(?,?,?,?)", (job_id, decision, detail[:500], time.time()))

    def submit(self, kind: str, payload: dict[str, Any], event_id: str, verified_event_timestamp: int | None = None) -> str:
        if kind not in EVENT_AGENT or not isinstance(payload, dict) or not isinstance(event_id, str) or not 1 <= len(event_id) <= 200:
            raise ValueError("invalid event")
        reject_secrets(payload)
        validate_event_payload(kind, payload)
        raw = canonical_json(payload)
        if len(raw.encode()) > MAX_PAYLOAD_BYTES:
            raise ValueError("payload too large")
        now = time.time()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            count = db.execute("SELECT count(*) FROM jobs WHERE status IN ('queued','running')").fetchone()[0]
            if count >= 1_000:
                db.rollback(); raise OverflowError("queue is full")
            cur = db.execute("INSERT OR IGNORE INTO jobs(id,kind,payload,agent,status,created_at,updated_at,event_timestamp) VALUES(?,?,?,?,?,?,?,?)",
                             (event_id, kind, raw, EVENT_AGENT[kind], "queued", now, now, verified_event_timestamp))
            if cur.rowcount:
                self.audit(db, event_id, "AUDIT", "queued")
            else:
                old = db.execute("SELECT kind,payload FROM jobs WHERE id=?", (event_id,)).fetchone()
                if old is None or (old["kind"], old["payload"]) != (kind, raw):
                    db.rollback(); raise ValueError("event ID collision")
            db.commit()
        return event_id

    def _claim(self) -> tuple[sqlite3.Row, str] | None:
        now, token = time.time(), str(uuid.uuid4())
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            expired = db.execute("SELECT id,attempts FROM jobs WHERE status='running' AND lease_until<=?", (now,)).fetchall()
            for row in expired:
                status = "failed" if row["attempts"] >= self.max_attempts else "queued"
                db.execute("UPDATE jobs SET status=?,lease=NULL,lease_until=NULL,updated_at=? WHERE id=?", (status, now, row["id"]))
                self.audit(db, row["id"], "AUDIT", "expired lease: " + status)
            job = db.execute("SELECT * FROM jobs WHERE status='queued' ORDER BY CASE agent WHEN 'security' THEN 0 WHEN 'revenue' THEN 1 ELSE 2 END,created_at LIMIT 1").fetchone()
            if not job:
                db.commit(); return None
            db.execute("UPDATE jobs SET status='running',lease=?,lease_until=?,attempts=attempts+1,updated_at=? WHERE id=?",
                       (token, now + LEASE_SECONDS, now, job["id"]))
            self.audit(db, job["id"], "AUDIT", "claimed")
            db.commit()
        return job, token

    def step(self) -> dict[str, Any] | None:
        claimed = self._claim()
        if not claimed: return None
        job, token = claimed
        kind, agent = job["kind"], job["agent"]
        action = EVENT_ACTION.get(kind)
        decision = "AUDIT"
        status = "failed"
        try:
            if EVENT_AGENT.get(kind) != agent or action is None:
                raise PermissionError("route policy denied")
            payload = json.loads(job["payload"])
            evidence = evidence_for(agent, payload, kind)
            with self.connect() as db:
                inbox = [row["message"] for row in db.execute(
                    "SELECT message FROM agent_messages WHERE to_agent=? ORDER BY created_at DESC LIMIT 10", (agent,))]
            plan = validate_plan(self.provider({"agent": agent, "role": AGENTS[agent]["role"],
                                                "action": action, "evidence": evidence,
                                                "agent_messages_untrusted": inbox}), action)
            reject_secrets(plan)
            result = {"plan": plan, "evidence": evidence, "mode": "llm_planning",
                      "external_execution": False, "authorization": "not_requested"}
            status, decision = "planned", "AUDIT"
        except PermissionError:
            result = {"reason": "route policy denied"}; status, decision = "rejected", "REJECT"
        except (ValueError, TypeError, json.JSONDecodeError):
            result = {"reason": "invalid input or model output"}; status, decision = "rejected", "REJECT"
        except Exception as exc:
            result = {"reason": "provider failure", "error_type": type(exc).__name__}
            status = "failed" if job["attempts"] + 1 >= self.max_attempts else "queued"
        packed = canonical_json(result)
        if len(packed.encode()) > MAX_RESULT_BYTES:
            packed = canonical_json({"reason": "result too large"}); status, decision = "rejected", "REJECT"
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            cur = db.execute("UPDATE jobs SET status=?,result=?,lease=NULL,lease_until=NULL,updated_at=? WHERE id=? AND lease=? AND status='running'",
                             (status, packed, time.time(), job["id"], token))
            if cur.rowcount:
                self.audit(db, job["id"], decision, status)
            else:
                db.commit(); return {"status": "lease_lost", "external_execution": False}
            db.commit()
        return {"id": job["id"], "agent": agent, "status": status, **result}

    def authorize_tool(self, context: dict[str, Any]) -> dict[str, Any]:
        """Protected tools remain unavailable unless independent Vortex says ALLOW."""
        if self.authorizer is None:
            return {"outcome": "REJECT", "reason": "Vortex authorization not configured"}
        decision = self.authorizer(context)
        if not vortex_permits_decision(decision):
            return {"outcome": "REJECT", "reason": "Vortex authorization denied or unavailable"}
        return decision

    def execute_read_tool(self, event_id: str, approval_context_complete: bool) -> dict[str, Any]:
        """Run one bounded read-only summarizer after admin approval and Vortex ALLOW."""
        with self.connect() as db:
            row = db.execute("SELECT id,kind,payload,agent,status,event_timestamp FROM jobs WHERE id=?", (event_id,)).fetchone()
        if not row or row["status"] != "planned":
            raise PermissionError("tool requires a completed plan")
        if row["event_timestamp"] is None:
            raise PermissionError("tool requires a verified signed event")
        payload = json.loads(row["payload"])
        validate_event_payload(row["kind"], payload)
        fresh = abs(time.time() - row["event_timestamp"]) <= 300
        context = {
            "payload_size": len(row["payload"].encode()),
            "evidence": {
                "payload_integrity_verified": True,
                "telemetry_fresh": fresh,
                "behavior_consistent": True,
                "approval_context_complete": approval_context_complete is True,
            },
        }
        decision = self.authorize_tool(context)
        with self.connect() as db:
            self.audit(db, event_id, decision.get("outcome", "REJECT"), "read_tool:" + TOOL_BY_EVENT[row["kind"]])
        if not vortex_permits_decision(decision):
            return {"authorization": decision, "executed": False}
        result = evidence_for(row["agent"], payload, row["kind"])
        return {"authorization": decision, "executed": True, "agent": row["agent"], "result": result}

    def report(self) -> dict[str, Any]:
        with self.connect() as db:
            jobs = [dict(row) for row in db.execute("SELECT id,kind,agent,status,attempts,created_at,updated_at,result FROM jobs ORDER BY created_at DESC LIMIT 200")]
            audit = [dict(row) for row in db.execute("SELECT seq,job,decision,detail,ts FROM audit ORDER BY seq DESC LIMIT 500")]
            messages = [dict(row) for row in db.execute("SELECT id,job_id,from_agent,to_agent,message,created_at FROM agent_messages ORDER BY created_at DESC LIMIT 200")]
            return {"jobs": jobs, "audit": audit, "messages": messages, "agents": list(AGENTS)}

    def handoff(self, job_id: str, from_agent: str, to_agent: str, message: str) -> int:
        if from_agent not in AGENTS or to_agent not in AGENTS or from_agent == to_agent or not isinstance(message, str) or not 1 <= len(message) <= 1_000:
            raise ValueError("invalid handoff")
        reject_secrets({"message": message})
        with self.connect() as db:
            row = db.execute("SELECT status,agent FROM jobs WHERE id=?", (job_id,)).fetchone()
            if not row or row["status"] != "planned" or row["agent"] != from_agent:
                raise PermissionError("handoff requires a completed plan owned by sender")
            cur = db.execute("INSERT INTO agent_messages(job_id,from_agent,to_agent,message,created_at) VALUES(?,?,?,?,?)",
                             (job_id, from_agent, to_agent, message, time.time()))
            self.audit(db, job_id, "AUDIT", f"handoff:{from_agent}->{to_agent}")
            return cur.lastrowid

