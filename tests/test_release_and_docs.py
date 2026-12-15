"""Phase 5.2 tests for release artifact builder and required documentation files."""

from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

from tools.build_release import build_release

from triage import PROJECT_ROOT


def test_required_docs_exist_and_populated() -> None:
    required = [
        "README.md",
        "CHANGELOG.md",
        "VERSION",
        "docs/SPEC.md",
        "docs/ARCHITECTURE.md",
        "docs/DATA_MODEL.md",
        "docs/ACCURACY.md",
    ]
    for rel in required:
        p = PROJECT_ROOT / rel
        assert p.exists(), f"Missing {rel}"
        assert len(p.read_text(encoding="utf-8").strip()) > 0


def test_build_release_creates_clean_zip_and_sha256(tmp_path: Path) -> None:
    art = build_release(out_dir=tmp_path)
    assert art.zip_path.exists()
    assert art.sha256_path.exists()

    actual_sha = hashlib.sha256(art.zip_path.read_bytes()).hexdigest()
    assert actual_sha == art.sha256_hex
    assert art.sha256_hex in art.sha256_path.read_text(encoding="utf-8")

    prefix = f"soc-triage-{art.version}/"
    with zipfile.ZipFile(art.zip_path, "r") as zf:
        names = set(zf.namelist())

    assert f"{prefix}README.md" in names
    assert f"{prefix}CHANGELOG.md" in names
    assert f"{prefix}docker-compose.yml" in names
    assert f"{prefix}install.sh" in names
    assert f"{prefix}install.ps1" in names
    assert f"{prefix}sample/labels.json" in names
    assert f"{prefix}rules/ssh_bruteforce_then_success.yml" in names
    assert f"{prefix}.env.example" in names
    assert f"{prefix}.env" not in names
    assert not any(n.endswith("/.env") for n in names)
    assert not any("/.venv/" in n or "/.git/" in n or "/data/" in n for n in names)
