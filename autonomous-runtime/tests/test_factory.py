import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from factory import Queue
from signing import sign_event


class FactoryQueueTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "missions.db"
        self.queue = Queue(self.path)
        self.addCleanup(self.queue.db.close)
        self.now = 1000
        self.secret = "synthetic test signing material only"

    def envelope(self, *, mission_id="a" * 32, expires=1100, role="qa", timestamp=1000):
        mission = {"commit_sha": "b" * 40, "role": role, "expires": expires}
        raw = json.dumps(mission, sort_keys=True, separators=(",", ":")).encode("ascii")
        signature = sign_event(self.secret, str(timestamp), mission_id, raw)
        return {"id": mission_id, "timestamp": timestamp, "signature": signature, "mission": mission}

    def test_replay_and_collision(self):
        envelope = self.envelope()
        self.assertEqual(self.queue.submit(envelope, self.secret, self.now), "queued")
        self.assertEqual(self.queue.submit(envelope, self.secret, self.now), "duplicate")
        with self.assertRaisesRegex(ValueError, "collision"):
            self.queue.submit(self.envelope(role="architecture"), self.secret, self.now)
        self.assertEqual(self.queue.claim(self.now)["id"], envelope["id"])
        self.assertIsNone(self.queue.claim(self.now))

    def test_rejects_invalid_signature_role_expiry_and_old_signed_request(self):
        tampered = self.envelope()
        tampered["mission"]["role"] = "sre"
        for envelope in (tampered, self.envelope(role="shell"), self.envelope(expires=self.now),
                         self.envelope(timestamp=600)):
            with self.subTest(envelope=envelope["mission"]), self.assertRaises(ValueError):
                self.queue.submit(envelope, self.secret, self.now)
        self.assertIsNone(self.queue.claim(self.now))

    def test_restart_and_expiry_are_audited(self):
        self.queue.submit(self.envelope(), self.secret, self.now)
        self.queue.submit(self.envelope(mission_id="c" * 32), self.secret, self.now)
        self.queue.claim(self.now)
        restarted = Queue(self.path)
        self.addCleanup(restarted.db.close)
        with restarted.db:
            restarted.transition("running", "interrupted")
        self.assertIsNone(restarted.claim(1100))
        statuses = restarted.db.execute(
            "SELECT status FROM mission_audit ORDER BY sequence").fetchall()
        self.assertEqual([row[0] for row in statuses],
                         ["queued", "queued", "running", "interrupted", "expired"])
