import json
from pathlib import Path
import tempfile
import unittest

from app.review import write_report


class DashboardGenerationTest(unittest.TestCase):
    def test_portable_report_escapes_text_and_preserves_evidence(self):
        report = json.loads(Path('demo/report.json').read_text())
        report['findings'][0]['message'] = '</script><img src=x>'
        original = json.loads(json.dumps(report['findings']))
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            write_report(report, output)
            saved = json.loads((output / 'report.json').read_text())
            self.assertEqual(saved['findings'], original)
            html = (output / 'index.html').read_text()
            self.assertNotIn('REPORT_PAYLOAD', html)
            self.assertNotIn('</script><img src=x>', html)
            self.assertIn(r'\u003c/script>', html)
            self.assertIn('Original severity', html)
            self.assertTrue(saved['reviews'])
