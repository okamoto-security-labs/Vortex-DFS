import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock

location = Path(__file__).resolve().parents[1] / "cloudflare-worker" / "release_runtime.py"
spec = importlib.util.spec_from_file_location("release_runtime", location)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ReleaseTest(unittest.TestCase):
    def test_success_keeps_candidate(self):
        rollback = Mock()
        self.assertEqual(module.release(Mock(side_effect=["old","candidate","candidate"]),
                                        lambda: "candidate", lambda: True, rollback), 0)
        rollback.assert_not_called()

    def test_failed_smoke_checks_restored_version(self):
        rollback = Mock()
        self.assertEqual(module.release(Mock(side_effect=["old","candidate","candidate","old"]),
                                        lambda: "candidate", lambda: False, rollback), 1)
        rollback.assert_called_once_with("old")

    def test_failed_smoke_preserves_unrelated_deployment(self):
        rollback = Mock()
        with self.assertRaisesRegex(RuntimeError, "active version changed"):
            module.release(Mock(side_effect=["old","candidate","newer"]),
                           lambda: "candidate", lambda: False, rollback)
        rollback.assert_not_called()
