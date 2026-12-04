"""HTTP ingress and persistent worker for Okamoto Autonomous Runtime."""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import provider
from runtime_core import Runtime
from signing import verify_event
from vortex import VortexAuthorizer

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("okamoto-runtime")
DB_PATH = os.getenv("DATABASE_PATH", "./data/runtime.db")
runtime = Runtime(DB_PATH, provider.plan, VortexAuthorizer())


class Handler(BaseHTTPRequestHandler):
    server_version = "OkamotoRuntime"
    sys_version = ""

    def log_message(self, fmt, *args):
        logger.info("http_request status=%s", args[1] if len(args) > 1 else "unknown")

    def reply(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def authorized_admin(self) -> bool:
        token = os.getenv("RUNTIME_ADMIN_TOKEN", "")
        supplied = self.headers.get("Authorization", "")
        expected = "Bearer " + token if token else ""
        import hmac
        return bool(token) and hmac.compare_digest(supplied, expected)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/healthz":
            self.reply(200, {"status": "ok", "provider_configured": provider.configured(),
                             "vortex_configured": runtime.authorizer.configured if runtime.authorizer else False})
            return
        if path == "/v1/report":
            if not self.authorized_admin(): self.reply(401, {"error": "unauthorized"}); return
            self.reply(200, runtime.report()); return
        self.reply(404, {"error": "not found"})

    def do_POST(self):
        path = urlsplit(self.path).path
        if path == "/v1/tools/execute":
            if not self.authorized_admin(): self.reply(401, {"error": "unauthorized"}); return
            try:
                length = int(self.headers.get("Content-Length", "-1"))
                if length < 0 or length > 2_000: raise ValueError
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict) or set(data) != {"event_id", "approval_context_complete"} or data["approval_context_complete"] is not True:
                    raise ValueError
                result = runtime.execute_read_tool(data["event_id"], approval_context_complete=True)
            except PermissionError as exc:
                self.reply(403, {"error": str(exc)}); return
            except (ValueError, TypeError, json.JSONDecodeError):
                self.reply(400, {"error": "invalid tool request"}); return
            status = 200 if result.get("authorization", {}).get("outcome") == "ALLOW" else 403
            self.reply(status, result); return
        if path == "/v1/handoffs":
            if not self.authorized_admin(): self.reply(401, {"error": "unauthorized"}); return
            try:
                length = int(self.headers.get("Content-Length", "-1"))
                if length < 0 or length > 4_000: raise ValueError
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict) or set(data) != {"job_id", "from_agent", "to_agent", "message"}: raise ValueError
                message_id = runtime.handoff(data["job_id"], data["from_agent"], data["to_agent"], data["message"])
            except PermissionError:
                self.reply(403, {"error": "handoff denied"}); return
            except (ValueError, TypeError, json.JSONDecodeError):
                self.reply(400, {"error": "invalid handoff"}); return
            self.reply(202, {"accepted": True, "message_id": message_id}); return
        if path != "/v1/events":
            self.reply(404, {"error": "not found"}); return
        try:
            length = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            self.reply(400, {"error": "invalid request"}); return
        if length < 0 or length > 16_000:
            self.reply(413, {"error": "request too large"}); return
        raw = self.rfile.read(length)
        secret = os.getenv("RUNTIME_WEBHOOK_SECRET", "")
        event_id = self.headers.get("X-Event-ID", "")
        timestamp = self.headers.get("X-Event-Timestamp", "")
        signature = self.headers.get("X-Event-Signature", "")
        if not secret:
            self.reply(503, {"error": "webhook ingress is not configured"}); return
        if not verify_event(secret, timestamp, event_id, signature, raw):
            self.reply(401, {"error": "invalid event authentication"}); return
        try:
            data = json.loads(raw)
            if not isinstance(data, dict) or set(data) != {"kind", "payload"} or not isinstance(data["payload"], dict):
                raise ValueError
            runtime.submit(data["kind"], data["payload"], event_id, verified_event_timestamp=int(timestamp))
        except OverflowError:
            self.reply(429, {"error": "queue is full"}); return
        except (ValueError, TypeError, json.JSONDecodeError):
            self.reply(400, {"error": "invalid event"}); return
        self.reply(202, {"accepted": True, "event_id": event_id})

    def do_OPTIONS(self):
        self.reply(405, {"error": "method not allowed"})


def worker_loop(stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            result = runtime.step()
            if result is None:
                stop.wait(1)
            else:
                logger.info("job_complete id=%s agent=%s status=%s", result.get("id"), result.get("agent"), result.get("status"))
                if result.get("status") == "queued": stop.wait(2)
        except Exception as exc:
            logger.error("worker_error type=%s", type(exc).__name__)
            stop.wait(2)


def main() -> None:
    stop = threading.Event()
    worker = threading.Thread(target=worker_loop, args=(stop,), name="runtime-worker", daemon=True)
    worker.start()
    server = ThreadingHTTPServer((os.getenv("HOST", "0.0.0.0"), int(os.getenv("PORT", "8080"))), Handler)
    server.daemon_threads = True
    logger.info("service_started provider_configured=%s vortex_configured=%s", provider.configured(), runtime.authorizer.configured)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set(); server.shutdown(); server.server_close(); worker.join(timeout=5)


if __name__ == "__main__": main()
