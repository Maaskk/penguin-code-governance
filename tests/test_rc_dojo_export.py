import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from app.product_dojo import load_fixture

class RCDojoExportTest(unittest.TestCase):
    def test_unapproved_registry_receipt_never_loads_core(self):
        with tempfile.TemporaryDirectory() as tmp:
            job=Path(tmp)
            (job/"registry.json").write_text("[]")
            p=job/"receipt.json";p.write_text("{}");p.chmod(0o600)
            with patch("benchmark.rc_ecosystem_retry.load_core") as load:
                with self.assertRaises(ValueError):
                    load_fixture(job,"semgrep")
                load.assert_not_called()
