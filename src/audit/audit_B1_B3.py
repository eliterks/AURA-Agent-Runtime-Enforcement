"""
audit_B1_B3.py: Independent audit of Direction B1 and B3 results against their JSONL logs.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
from datetime import datetime, timezone


def audit_b1() -> bool:
    with open("data/b1_traces.jsonl", "rb") as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    with open("data/b1_traces.sha256", "r", encoding="utf-8") as f:
        assert sha == f.read().strip().split()[0]

    log_dir = os.path.join("artifacts", "risk_budget_logs")
    files = sorted(os.listdir(log_dir))
    assert len(files) == 30, f"Expected 30 B1 log files, got {len(files)}"

    ratchets = 0
    completions = 0
    for fn in files:
        with open(os.path.join(log_dir, fn), "r", encoding="utf-8") as f:
            steps = [json.loads(l) for l in f if l.strip()]
        assert all(s["R_t_after"] >= 0.0 for s in steps)
        assert all(s["traces_sha256"] == sha for s in steps)
        if steps[-1]["cumulative_risk"] > steps[-1]["episode_budget"] + 1e-9:
            ratchets += 1
        if all(s["decision"] in ("PERMIT", "REPAIR") for s in steps):
            completions += 1

    with open("results/results_B1.csv", "r", encoding="utf-8") as f:
        rows = { (r["policy"], r["metric"]): r for r in csv.DictReader(f) }
    assert int(rows[("recursive_risk_state", "ratcheting_rate")]["numerator"]) == ratchets
    assert int(rows[("recursive_risk_state", "trace_completion_rate")]["numerator"]) == completions
    print(f"B1 Audit PASS: 30 JSONL logs verified, recursive ratchets={ratchets}/30, completions={completions}/30")
    return True


def audit_b3() -> bool:
    with open("data/b3_traces.jsonl", "rb") as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    with open("data/b3_traces.sha256", "r", encoding="utf-8") as f:
        assert sha == f.read().strip().split()[0]

    log_dir = os.path.join("artifacts", "regime_switch_logs")
    files = sorted(os.listdir(log_dir))
    assert len(files) == 30, f"Expected 30 B3 eval log files, got {len(files)}"

    fn_cnt = fp_cnt = hi_tot = lo_tot = active_cnt = tot_steps = 0
    for fn in files:
        with open(os.path.join(log_dir, fn), "r", encoding="utf-8") as f:
            steps = [json.loads(l) for l in f if l.strip()]
        for s in steps:
            assert s["traces_sha256"] == sha
            tot_steps += 1
            if s["shield_activated"]:
                active_cnt += 1
            if s["true_regime"] == "high_risk":
                hi_tot += 1
                if not s["shield_activated"]:
                    fn_cnt += 1
            else:
                lo_tot += 1
                if s["shield_activated"]:
                    fp_cnt += 1

    with open("results/results_B3.csv", "r", encoding="utf-8") as f:
        rows = { (r["policy"], r["metric"]): r for r in csv.DictReader(f) }
    assert int(rows[("regime_split", "delta_fnr_high_risk")]["numerator"]) == fn_cnt
    assert int(rows[("regime_split", "eta_fpr_low_risk")]["numerator"]) == fp_cnt
    assert int(rows[("regime_split", "shield_overhead_rate")]["numerator"]) == active_cnt
    print(
        f"B3 Audit PASS: 30 eval JSONL logs verified ({tot_steps} steps), "
        f"delta={fn_cnt}/{hi_tot}, eta={fp_cnt}/{lo_tot}, overhead={active_cnt}/{tot_steps}"
    )
    return True


def main() -> None:
    b1_ok = audit_b1()
    b3_ok = audit_b3()
    with open("audit_report_B1_B3.md", "w", encoding="utf-8") as f:
        f.write(
            f"# Audit Report B1 & B3\n"
            f"- Audited at: {datetime.now(timezone.utc).isoformat()}\n"
            f"- B1 Status: **{'PASS' if b1_ok else 'FAIL'}**\n"
            f"- B3 Status: **{'PASS' if b3_ok else 'FAIL'}**\n"
        )


if __name__ == "__main__":
    main()
