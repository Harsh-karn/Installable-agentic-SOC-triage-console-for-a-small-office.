"""Builds the clean release zip and SHA-256 checksum (skips .env, config.yaml, DB files)."""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import zipfile
from dataclasses import dataclass
from pathlib import Path

from triage import PROJECT_ROOT

_EXCLUDED_PARTS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "data",
    "dist",
    "build",
}
_EXCLUDED_NAMES = {".env", "config.yaml"}
_EXCLUDED_SUFFIXES = {".zip", ".sha256", ".db", ".sqlite", ".sqlite3", ".pyc"}


@dataclass(slots=True)
class ReleaseArtifact:
    version: str
    zip_path: Path
    sha256_path: Path
    sha256_hex: str
    file_count: int


def _collect_release_files(root: Path) -> list[Path]:
    """Use git tracked files when inside a git repo so untracked secrets/artifacts stay out."""
    if (root / ".git").exists():
        proc = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=root,
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            rels = [p for p in proc.stdout.decode("utf-8").split("\x00") if p]
            files = [root / rel for rel in sorted(rels) if (root / rel).is_file()]
            return files

    collected: list[Path] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if any(part in _EXCLUDED_PARTS for part in rel.parts):
            continue
        if rel.name in _EXCLUDED_NAMES or p.suffix in _EXCLUDED_SUFFIXES:
            continue
        collected.append(p)
    return collected


def build_release(out_dir: Path | None = None, root: Path = PROJECT_ROOT) -> ReleaseArtifact:
    version_file = root / "VERSION"
    version = version_file.read_text(encoding="utf-8").strip() if version_file.exists() else "0.1.0"
    target_dir = out_dir or (root / "dist")
    target_dir.mkdir(parents=True, exist_ok=True)

    archive_stem = f"soc-triage-{version}"
    zip_path = target_dir / f"{archive_stem}.zip"
    sha_path = target_dir / f"{archive_stem}.zip.sha256"

    files = _collect_release_files(root)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in files:
            rel = file_path.relative_to(root).as_posix()
            zf.write(file_path, arcname=f"{archive_stem}/{rel}")

    sha_hex = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    sha_path.write_text(f"{sha_hex}  {zip_path.name}\n", encoding="utf-8")

    return ReleaseArtifact(
        version=version,
        zip_path=zip_path,
        sha256_path=sha_path,
        sha256_hex=sha_hex,
        file_count=len(files),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Build versioned SOC Triage release zip.")
    parser.add_argument(
        "--out",
        type=Path,
        default=PROJECT_ROOT / "dist",
        help="Output directory for release archive",
    )
    args = parser.parse_args()
    art = build_release(out_dir=args.out)
    size_kb = art.zip_path.stat().st_size / 1024
    print(f"Release {art.version} built: {art.zip_path} ({size_kb:.1f} KB, {art.file_count} files)")
    print(f"SHA-256 ({art.sha256_path.name}): {art.sha256_hex}")


if __name__ == "__main__":
    main()
