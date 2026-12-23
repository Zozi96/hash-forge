"""Ticket #45: version, docs and runnable examples for v4.0.0."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

import hash_forge

ROOT = Path(__file__).resolve().parents[2]


def test_version_is_5_0_1() -> None:
    assert hash_forge.__version__ == "5.0.1"


def test_migration_guide_and_benchmark_report_exist() -> None:
    migration = (ROOT / "docs" / "migration-v3-to-v4.md").read_text(encoding="utf-8")
    assert "no-ops" in migration or "no-op" in migration
    migration_v5 = (ROOT / "docs" / "migration-v4-to-v5.md").read_text(encoding="utf-8")
    assert "single" in migration_v5.lower() and "rust/src/domain" in migration_v5
    report = (ROOT / "benchmarks" / "README.md").read_text(encoding="utf-8")
    assert "hash_file" in report


def test_security_doc_mentions_native_core() -> None:
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "cargo audit" in security
    assert "verify_or_dummy" in security
    assert "hash-forge[argon2]" not in security


def test_readme_has_no_stale_dependency_instructions() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "zero external" in readme.lower()
    assert "pycryptodome" not in readme.lower()


def test_readme_uses_absolute_urls_for_pypi() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "https://raw.githubusercontent.com/Zozi96/hash-forge/main/docs/assets/logo.svg" in readme
    assert all(url.startswith("https://") for url in re.findall(r'src="([^"]+)"', readme))
    assert all(url.startswith("https://") for url in re.findall(r"\]\(([^)]+)\)", readme))


@pytest.mark.parametrize(
    "example",
    ["basic_usage.py", "builder_pattern.py", "streaming_batch.py", "passlib_migration.py", "rotating_pepper.py"],
)
def test_examples_run_cleanly(example: str) -> None:
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    result = subprocess.run(
        [sys.executable, str(ROOT / "examples" / example)],
        capture_output=True,
        text=True,
        cwd=ROOT,
        env=env,
        timeout=300,
    )
    assert result.returncode == 0, f"{example} failed:\n{result.stdout}\n{result.stderr}"
