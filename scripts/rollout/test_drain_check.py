#!/usr/bin/env python3
import importlib.util
import tempfile
import unittest
from pathlib import Path

folder = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("drain_check", folder / "drain_check.py")
drain = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drain)


class DrainCheckTests(unittest.TestCase):
    def test_absent_empty_and_nonempty_queue(self):
        with tempfile.TemporaryDirectory(dir=folder) as temp:
            home = Path(temp)
            file = home / "agent-messages" / "pending-inboxes.json"
            self.assertEqual(drain.read_inbox(home), (file, "absent", 0))
            file.parent.mkdir()
            for data, count in (("", 0), ("[]", 0), ('[{"status":"dispatching"},{}]', 2)):
                with self.subTest(data=data):
                    file.write_text(data)
                    self.assertEqual(drain.read_inbox(home), (file, "present", count))
                    self.assertEqual(file.read_text(), data)

    def test_malformed_and_symlink_queue_are_refused(self):
        with tempfile.TemporaryDirectory(dir=folder) as temp:
            home = Path(temp)
            file = home / "agent-messages" / "pending-inboxes.json"
            file.parent.mkdir()
            file.write_text("{}")
            with self.assertRaises(ValueError):
                drain.read_inbox(home)
            file.unlink()
            target = home / "target.json"
            target.write_text("[]")
            file.symlink_to(target)
            with self.assertRaises(OSError):
                drain.read_inbox(home)
            self.assertEqual(target.read_text(), "[]")


if __name__ == "__main__":
    unittest.main()
