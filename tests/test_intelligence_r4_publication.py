"""Failure recovery, bounded local input and standalone public CLI evidence."""

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from app.intelligence_evidence_common import publish_new, load_json, read_local_bytes
from app.intelligence_coverage import build_coverage
from intelligence_r4_fixtures import pair
from scripts.intelligence_r4 import main, example


class PublicationTest(unittest.TestCase):
    def test_U01_no_accepted_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "accepted.json"
            evidence = build_coverage(*pair())
            publish_new(path, evidence)
            original = path.read_bytes()
            with self.assertRaises(FileExistsError):
                publish_new(path, dict(different=True))
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(list(root.iterdir()), [path])

    def test_U02_interrupted_publication_and_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "new.json"
            evidence = build_coverage(*pair())
            with patch(
                "app.intelligence_evidence_common.os.link",
                side_effect=InterruptedError("authored failure"),
            ):
                with self.assertRaises(InterruptedError):
                    publish_new(path, evidence)
            self.assertEqual(list(root.iterdir()), [])
            publish_new(path, evidence)
            self.assertEqual(load_json(path), evidence)

    def test_U03_failure_during_flush_preserves_previous(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "accepted.json"
            publish_new(path, dict(accepted=True))
            before = path.read_bytes()
            with patch(
                "app.intelligence_evidence_common.os.fsync",
                side_effect=OSError("authored disk failure"),
            ):
                with self.assertRaises(OSError):
                    publish_new(root / "new.json", dict(new=True))
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(list(root.iterdir()), [path])

    def test_U04_special_files_and_input_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "fifo"
            os.mkfifo(path)
            with self.assertRaises(ValueError):
                read_local_bytes(path, 1024)
            path = root / "data.json"
            path.write_text('{"x":1,"x":2}')
            with self.assertRaises(ValueError):
                load_json(path)
            with self.assertRaises(ValueError):
                read_local_bytes(path, 1)
            link = root / "link"
            link.symlink_to(root / "absent")
            with self.assertRaises(ValueError):
                read_local_bytes(link, 1024)

    def test_U05_public_cli_and_recompute(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs, receipt = pair()
            for name, value in (("input.json", inputs), ("r3.json", receipt)):
                publish_new(root / name, value)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    main(
                        [
                            "coverage",
                            "--input",
                            str(root / "input.json"),
                            "--assessment",
                            str(root / "r3.json"),
                            "--output",
                            str(root / "coverage.json"),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    main(
                        [
                            "verify-coverage",
                            "--input",
                            str(root / "input.json"),
                            "--assessment",
                            str(root / "r3.json"),
                            "--evidence",
                            str(root / "coverage.json"),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    main(
                        [
                            "tool",
                            "--input",
                            str(root / "input.json"),
                            "--assessment",
                            str(root / "r3.json"),
                            "--coverage",
                            str(root / "coverage.json"),
                            "--role",
                            "A4",
                            "--output",
                            str(root / "A4.json"),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    main(
                        [
                            "verify-tool",
                            "--input",
                            str(root / "input.json"),
                            "--assessment",
                            str(root / "r3.json"),
                            "--coverage",
                            str(root / "coverage.json"),
                            "--role",
                            "A4",
                            "--evidence",
                            str(root / "A4.json"),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    main(
                        [
                            "coverage",
                            "--input",
                            str(root / "input.json"),
                            "--assessment",
                            str(root / "r3.json"),
                            "--output",
                            str(root / "coverage.json"),
                        ]
                    ),
                    2,
                )

    def test_U06_authored_example_and_private_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            example(root / "example")
            conflict = load_json(root / "example/conflict/A3.json")
            missing = load_json(root / "example/missing/A4.json")
            self.assertEqual(conflict["evidence"]["status"], "conflict")
            self.assertEqual(missing["evidence"]["status"], "insufficient_evidence")
            with self.assertRaises(FileExistsError):
                example(root / "example")
            stream = io.StringIO()
            with redirect_stdout(stream):
                self.assertEqual(
                    main(
                        [
                            "coverage",
                            "--input",
                            "PRIVATE_PATH_SENTINEL",
                            "--assessment",
                            "PRIVATE_REPORT_SENTINEL",
                            "--output",
                            str(root / "unused"),
                        ]
                    ),
                    2,
                )
            self.assertNotIn("PRIVATE_PATH_SENTINEL", stream.getvalue())
