"""Pinned Bandit checks on explicitly enrolled Python text, without importing it."""
import hashlib
from pathlib import Path

from . import fresh_static

VERSION = "1.9.4"
WHEEL_SHA256 = "f89ffa663767f5a0585ea075f01020207e966a9c0f2b9ef56a57c7963a3f6f8e"
ARGS = ("--ini", "/dev/null", "--exit-zero", "--quiet", "-f", "sarif")
RULES_SHA256 = hashlib.sha256("\0".join(ARGS).encode()).hexdigest()


def runtime(path):
    return fresh_static.wheel_runtime(
        path, tool="bandit", version=VERSION, wheel_sha256=WHEEL_SHA256,
        rules_sha256=RULES_SHA256, adapter=Path(__file__), minimum_files=1,
    )


def command(config, paths):
    return [config["binary"], *ARGS, *("./" + path for path in paths)]


def scan(item, config, folder, check, restricted):
    if any(not path.endswith(".py") for path in item["paths"]):
        raise ValueError("Bandit requires an approved Python revision pair")
    return fresh_static.scan(item, config, folder, check, restricted, tool="bandit", driver="Bandit",
                             version_key="version", rules_sha256=RULES_SHA256, command=command)
