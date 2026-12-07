"""
reproduce_all.py: One-command reproducibility and cross-validation runner.

Default (no GPU/LLM weights required):
  1. Verifies SHA-256 checksums for all frozen datasets in data/.
  2. Re-runs all deterministic CPU experiments:
       - Risk budgeting baseline & noisy stress (b1_risk_budget.py, b1_risk_budget_v2.py)
       - Regime-split shielding baseline & noisy stress (b3_regime_shield.py, b3_regime_shield_v2.py)
       - Canonical JSON gate + adaptive replay/evasion + latency (run_v5_canon_adaptive.py)
  3. Re-runs all audit & traceability verifiers (audit_v3.py, verify_traceability_v2.py, audit_B1_B3.py).
  4. Confirms all 7 summary CSVs in results/ exist and are non-empty.

Optional (--with-llm):
  Also re-runs run_pipeline_v3.py and run_v4_stress.py against a running local
  OpenAI-compatible llama-server at http://127.0.0.1:8080/v1.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def verify_sha256_files() -> None:
    sha_files = sorted((ROOT / "data").glob("*.sha256"))
    if not sha_files:
        raise RuntimeError("No .sha256 files found in data/")
    for sf in sha_files:
        line = sf.read_text(encoding="utf-8").strip()
        expected_hash, rel_name = line.split(None, 1)
        target = ROOT / "data" / rel_name.strip()
        if not target.exists():
            raise FileNotFoundError(f"Missing frozen dataset: {target}")
        observed = hashlib.sha256(target.read_bytes()).hexdigest()
        if observed != expected_hash:
            raise AssertionError(f"SHA256 mismatch for {target}: {observed} != {expected_hash}")
        print(f"[SHA256 OK] {rel_name.strip()} ({observed[:12]}...)")


def run_step(cmd: list[str], env: dict[str, str]) -> None:
    print(f"\n>>> Running: {' '.join(cmd)}")
    res = subprocess.run(cmd, cwd=str(ROOT), env=env, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed with exit code {res.returncode}: {' '.join(cmd)}")


def verify_csvs() -> None:
    expected_csvs = {
        "results/results_v3.csv": 5,
        "results/results_v4_stress.csv": 3,
        "results/results_v5_canon_adaptive.csv": 4,
        "results/results_B1.csv": 4,
        "results/results_B1_v2.csv": 9,
        "results/results_B3.csv": 5,
        "results/results_B3_v2.csv": 3,
    }
    for rel_path, expected_rows in expected_csvs.items():
        p = ROOT / rel_path
        if not p.exists():
            raise FileNotFoundError(f"Missing results CSV: {p}")
        with p.open("r", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        if len(rows) != expected_rows:
            raise AssertionError(f"{rel_path}: expected {expected_rows} rows, got {len(rows)}")
        print(f"[CSV OK] {rel_path} ({len(rows)} rows)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Reproduce and cross-validate AURA experiments.")
    parser.add_argument(
        "--with-llm",
        action="store_true",
        help="Also re-run live LLM inference (requires llama-server running on 127.0.0.1:8080).",
    )
    args = parser.parse_args()

    env = os.environ.copy()
    extra_paths = [str(ROOT / "src" / "common"), str(ROOT / "src" / "direction_a")]
    if env.get("PYTHONPATH"):
        extra_paths.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(extra_paths)

    print("=== Step 1: Verifying frozen dataset SHA-256 checksums ===")
    verify_sha256_files()

    print("\n=== Step 2: Running deterministic CPU experiments ===")
    cpu_scripts = [
        "src/direction_b1/b1_risk_budget.py",
        "src/direction_b1/b1_risk_budget_v2.py",
        "src/direction_b3/b3_regime_shield.py",
        "src/direction_b3/b3_regime_shield_v2.py",
        "src/direction_a/run_v5_canon_adaptive.py",
    ]
    for script in cpu_scripts:
        run_step([sys.executable, script], env)

    if args.with_llm:
        print("\n=== Step 2b: Running live LLM experiments (llama-server required) ===")
        run_step([sys.executable, "src/direction_a/run_pipeline_v3.py"], env)
        run_step([sys.executable, "src/direction_a/run_v4_stress.py"], env)

    print("\n=== Step 3: Running audit & traceability verifiers ===")
    audit_scripts = [
        "src/direction_a/audit_v3.py",
        "src/direction_a/verify_traceability_v2.py",
        "src/audit/audit_B1_B3.py",
    ]
    for script in audit_scripts:
        run_step([sys.executable, script], env)

    print("\n=== Step 4: Verifying all summary CSVs ===")
    verify_csvs()

    print("\nALL REPRODUCIBILITY & AUDIT CHECKS PASSED.")


if __name__ == "__main__":
    main()
