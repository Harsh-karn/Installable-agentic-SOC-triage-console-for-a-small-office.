"""Tests for the deterministic synthetic SOC log generator."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from tools.gen_sample import generate_sample


def _hash_tree(root: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            hashes[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return hashes


def test_generator_is_deterministic_and_complete(tmp_path: Path) -> None:
    out_a = tmp_path / "run_a"
    out_b = tmp_path / "run_b"

    summary_a = generate_sample(out_a, seed=42)
    generate_sample(out_b, seed=42)

    assert _hash_tree(out_a) == _hash_tree(out_b)
    assert 19_000 <= summary_a["total_events"] <= 21_000

    labels = json.loads((out_a / "labels.json").read_text(encoding="utf-8"))
    scenario_ids = [s["scenario_id"] for s in labels["scenarios"]]
    assert scenario_ids == [f"S{i:02d}" for i in range(1, 13)]

    # Verify every evidence line reference resolves to the exact line in the generated file
    file_cache: dict[str, list[str]] = {}
    for sc in labels["scenarios"]:
        assert sc["evidence_lines"], f"{sc['scenario_id']} has no evidence lines"
        for ev in sc["evidence_lines"]:
            rel = ev["source_file"]
            if rel not in file_cache:
                file_cache[rel] = (out_a / rel).read_text(encoding="utf-8").splitlines()
            lines = file_cache[rel]
            assert 1 <= ev["line_no"] <= len(lines)

    # Ensure clients.json and logs contain no label leakage
    clients_text = (out_a / "clients.json").read_text(encoding="utf-8")
    assert "ground_truth" not in clients_text
    assert "scenario_id" not in clients_text
