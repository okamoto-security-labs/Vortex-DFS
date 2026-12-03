from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import telemetry


class TelemetryTest(unittest.TestCase):
    def test_restart_discovers_owned_comment_and_updates_it(self):
        body = telemetry.MARKER + "\nheartbeat"
        with (patch.object(telemetry, "api", side_effect=[
                {"id": 10}, {"id": 33, "body": body}]) as api,
              patch.object(telemetry, "command", return_value="33") as command):
            telemetry.status_comment(body)
        self.assertIn("select(.user.id == 10)", command.call_args.args[-1])
        api.assert_called_with(f"repos/{telemetry.REPOSITORY}/issues/comments/33",
                               "--method", "PATCH", "--input", "-", body={"body": body})

    def test_mission_summary_filters_every_content_field(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "mission.db"
            with sqlite3.connect(path) as database:
                database.execute("CREATE TABLE missions(role, status, payload)")
                database.executemany("INSERT INTO missions VALUES(?,?,?)", [
                    ("security", "running", "private payload"),
                    ("revenue", "validation_failed", "private reason"),
                    ("private role", "running", "private payload"),
                    ("qa", "private status", "private payload"),
                ])
            self.assertEqual(telemetry.mission_status(path), [
                "- `running` — security (1)",
                "- `validation_failed` — revenue (1)",
            ])


if __name__ == "__main__":
    unittest.main()
