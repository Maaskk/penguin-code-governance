"""Verify the launcher state machine without connecting to or modifying a VPS."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class VPSRunnerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.scripts = self.root / "scripts"
        self.scripts.mkdir()
        for name in ("rc_vps_smoke.sh", "rc_vps_remote.sh"):
            shutil.copyfile(ROOT / "scripts" / name, self.scripts / name)
        self.git("init", "-q", "-b", "release")
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture")
        self.revision = self.git("rev-parse", "HEAD").strip()
        self.calls = self.root / "ssh.calls"
        self.fake = self.root / "bin"
        self.fake.mkdir()
        ssh = self.fake / "ssh"
        ssh.write_text("""#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >> "$FIXTURE_SSH_CALLS"
case "$*" in
    *' -- preflight')
        if [[ "$FIXTURE_OUTCOME" == failure ]]; then
            printf '%s\n' '{"schema":"appsec.rc-vps-failure.v1","status":"incomplete","phase":"capacity","exit_code":19,"service_snapshot":"unavailable","extra":"PRIVATE_FIELD"}'
            printf '%s\n' 'PRIVATE_REMOTE_ERROR' >&2
            exit 19
        fi ;;
    *'mktemp -d'*) printf '%s\n' /var/tmp/appsec-rc-vps.Abc01234 ;;
    *'source.tar'*) cat >/dev/null ;;
    *' -- run '*)
        if [[ "$FIXTURE_OUTCOME" == fake_success ]]; then
            printf '%s\n' '{"status":"verified_isolated_vps_restart"}'
        fi ;;
esac
""", encoding="utf-8")
        ssh.chmod(0o700)

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, text=True)

    def run_launcher(self, outcome, *extra):
        env = dict(os.environ, FIXTURE_SSH_CALLS=str(self.calls), FIXTURE_OUTCOME=outcome)
        env["PATH"] = str(self.fake) + os.pathsep + env["PATH"]
        return subprocess.run(
            ["bash", str(self.scripts / "rc_vps_smoke.sh"), "root@fixture", "2222", self.revision, *extra],
            cwd=self.root, env=env, capture_output=True, text=True, timeout=15,
        )

    def test_no_consent_never_opens_ssh(self):
        result = self.run_launcher("failure")
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.calls.exists())
        self.assertEqual(json.loads(result.stderr.splitlines()[-1])["phase"], "arguments")

    def test_preflight_failure_stops_before_allocation_and_hides_raw_stderr(self):
        result = self.run_launcher("failure", "--authorize-isolated-build")
        self.assertEqual(result.returncode, 19)
        self.assertEqual(len(self.calls.read_text().splitlines()), 1)
        self.assertIn("StrictHostKeyChecking=yes", self.calls.read_text())
        self.assertEqual(json.loads(result.stdout)["phase"], "capacity")
        self.assertNotIn("PRIVATE_REMOTE_ERROR", result.stdout + result.stderr)
        self.assertNotIn("PRIVATE_FIELD", result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stderr.splitlines()[-1])["phase"], "remote_preflight")

    def test_zero_ssh_exit_without_bound_receipt_fails(self):
        for outcome in ("empty_success", "fake_success"):
            with self.subTest(outcome=outcome):
                result = self.run_launcher(outcome, "--authorize-isolated-build")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertEqual(json.loads(result.stderr.splitlines()[-1])["phase"], "receipt_verification")

    def test_remote_early_failure_emits_incomplete_receipt(self):
        result = subprocess.run(["bash", self.scripts / "rc_vps_remote.sh", "bad_mode"],
                                capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["phase"], "arguments")
        self.assertEqual(receipt["status"], "incomplete")
