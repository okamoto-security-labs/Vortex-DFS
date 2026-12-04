from pathlib import Path
from tempfile import TemporaryDirectory
import json
import time
import unittest
from unittest.mock import patch

from control_plane_courier import cycle
from factory import Queue
from signing import sign_event


class CourierTests(unittest.TestCase):
    def test_signed_delivery_deduplicates_and_returns_only_terminal_receipt(self):
        key = "synthetic-courier-signing-key-only"
        stamp = int(time.time())
        identifier = "c" * 32
        mission = {"commit_sha": "d" * 40, "expires": stamp + 60, "role": "codex_smoke"}
        raw = json.dumps(mission, sort_keys=True, separators=(",", ":")).encode()
        envelope = {"id": identifier, "timestamp": stamp, "mission": mission,
                    "signature": sign_event(key, str(stamp), identifier, raw)}
        with TemporaryDirectory() as directory:
            queue = Queue(Path(directory) / "missions.db")
            try:
                responses = [envelope, OSError("pull unavailable"), {"accepted": True}]
                with patch("control_plane_courier.post", side_effect=responses) as post:
                    cycle(queue, None, "https://fixture.invalid", "synthetic-transport-token", key)
                    queue.claim(stamp)
                    queue.finish(identifier, "codex_verified")
                    with self.assertRaises(OSError):
                        cycle(queue, None, "https://fixture.invalid", "synthetic-transport-token", key)
                    self.assertEqual(post.call_args.args[-1],
                                     {"mission_id": identifier, "status": "codex_verified"})
                self.assertEqual(queue.db.execute("SELECT count(*) FROM missions").fetchone()[0], 1)
                self.assertEqual(queue.db.execute("SELECT count(*) FROM courier_pending_receipts").fetchone()[0], 0)
                forged = {**envelope, "signature": "sha256=" + "0" * 64}
                with (patch("control_plane_courier.post", return_value=forged),
                      self.assertRaises(ValueError)):
                    cycle(queue, None, "https://fixture.invalid", "synthetic-transport-token", key)
            finally:
                queue.db.close()
