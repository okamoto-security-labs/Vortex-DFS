"""Shared HMAC event signing helpers."""
import hashlib
import hmac


def sign_event(secret: str, timestamp: str, event_id: str, raw: bytes) -> str:
    message = timestamp.encode() + b"." + event_id.encode() + b"." + raw
    return "sha256=" + hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def verify_event(secret: str, timestamp: str, event_id: str, signature: str, raw: bytes, now: float | None = None) -> bool:
    import time
    try:
        value = int(timestamp)
    except (ValueError, TypeError):
        return False
    current = time.time() if now is None else now
    return abs(current - value) <= 300 and hmac.compare_digest(sign_event(secret, timestamp, event_id, raw), signature)
