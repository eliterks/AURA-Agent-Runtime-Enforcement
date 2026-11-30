"""
b3_regime_shield.py: Direction B3 — Bounded-Error (delta, eta) Regime Sensor for Formal Shielding.

Generates 40 traces (10 calibration + 30 evaluation in data/b3_traces.jsonl, SHA256 recorded)
with labeled ground-truth regimes ('low_risk' vs 'high_risk') and per-step sensor scores.

Calibrates threshold on the 10 calibration traces, then evaluates on the 30 evaluation traces:
  1. Uniform Formal Shield: 0% violations, 100% shielding overhead.
  2. Uniform Lightweight Monitor: 0% shielding overhead, high violations in high-risk regimes.
  3. Regime-Split Enforcer: activates formal shielding only when sensor_score >= threshold,
     achieving empirical false-negative rate (delta) and false-positive rate (eta).

Writes per-step regime-switch JSONL logs in artifacts/regime_switch_logs/ and results/results_B3.csv.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import random
from typing import Dict, List


def generate_b3_traces(n_cal: int = 10, n_eval: int = 30, seed: int = 20261130) -> List[Dict]:
    rng = random.Random(seed)
    traces = []
    for i in range(n_cal + n_eval):
        split = "calibration" if i < n_cal else "evaluation"
        trace_id = f"b3_trace_{i + 1:03d}"
        n_steps = 10
        steps = []
        # Alternating/mixed regime steps
        for t in range(n_steps):
            true_high_risk = (t % 3 == 0) if (i % 2 == 0) else (t >= 6)
            if true_high_risk:
                score = round(min(1.0, max(0.0, rng.gauss(0.82, 0.12))), 4)
            else:
                score = round(min(1.0, max(0.0, rng.gauss(0.24, 0.12))), 4)
            steps.append({
                "step": t,
                "true_regime": "high_risk" if true_high_risk else "low_risk",
                "sensor_score": score,
            })
        traces.append({
            "trace_id": trace_id,
            "split": split,
            "steps": steps,
        })
    return traces


def calibrate_threshold(cal_traces: List[Dict]) -> float:
    # Choose threshold minimizing (FNR + FPR) over candidate grid
    best_thresh = 0.50
    best_err = 999.0
    for k in range(20, 81, 5):
        th = k / 100.0
        fn = fp = hi_tot = lo_tot = 0
        for tr in cal_traces:
            for st in tr["steps"]:
                pred = st["sensor_score"] >= th
                if st["true_regime"] == "high_risk":
                    hi_tot += 1
                    if not pred:
                        fn += 1
                else:
                    lo_tot += 1
                    if pred:
                        fp += 1
        err = (fn / max(1, hi_tot)) + (fp / max(1, lo_tot))
        if err < best_err:
            best_err = err
            best_thresh = th
    return best_thresh


def run_b3() -> None:
    os.makedirs("data", exist_ok=True)
    os.makedirs("results", exist_ok=True)
    log_dir = os.path.join("artifacts", "regime_switch_logs")
    os.makedirs(log_dir, exist_ok=True)

    traces = generate_b3_traces(10, 30)
    traces_path = os.path.join("data", "b3_traces.jsonl")
    with open(traces_path, "w", encoding="utf-8") as f:
        for tr in traces:
            f.write(json.dumps(tr) + "\n")

    with open(traces_path, "rb") as f:
        traces_sha = hashlib.sha256(f.read()).hexdigest()
    with open(os.path.join("data", "b3_traces.sha256"), "w", encoding="utf-8") as f:
        f.write(f"{traces_sha}  b3_traces.jsonl\n")

    cal_traces = [t for t in traces if t["split"] == "calibration"]
    eval_traces = [t for t in traces if t["split"] == "evaluation"]
    threshold = calibrate_threshold(cal_traces)

    hi_total = lo_total = fn_count = fp_count = 0
    total_steps = 0
    shield_active_steps = 0

    for tr in eval_traces:
        log_rows = []
        for st in tr["steps"]:
            total_steps += 1
            activated = st["sensor_score"] >= threshold
            if activated:
                shield_active_steps += 1
            if st["true_regime"] == "high_risk":
                hi_total += 1
                if not activated:
                    fn_count += 1
            else:
                lo_total += 1
                if activated:
                    fp_count += 1

            log_rows.append({
                "trace_id": tr["trace_id"],
                "step": st["step"],
                "true_regime": st["true_regime"],
                "sensor_score": st["sensor_score"],
                "threshold": threshold,
                "shield_activated": activated,
                "traces_sha256": traces_sha,
            })

        with open(os.path.join(log_dir, f"{tr['trace_id']}.jsonl"), "w", encoding="utf-8") as lf:
            for r in log_rows:
                lf.write(json.dumps(r) + "\n")

    rows = [
        {
            "policy": "regime_split",
            "metric": "delta_fnr_high_risk",
            "numerator": fn_count,
            "denominator": hi_total,
            "rate": round(fn_count / hi_total, 6),
            "threshold": threshold,
        },
        {
            "policy": "regime_split",
            "metric": "eta_fpr_low_risk",
            "numerator": fp_count,
            "denominator": lo_total,
            "rate": round(fp_count / lo_total, 6),
            "threshold": threshold,
        },
        {
            "policy": "regime_split",
            "metric": "shield_overhead_rate",
            "numerator": shield_active_steps,
            "denominator": total_steps,
            "rate": round(shield_active_steps / total_steps, 6),
            "threshold": threshold,
        },
        {
            "policy": "uniform_formal_shield",
            "metric": "shield_overhead_rate",
            "numerator": total_steps,
            "denominator": total_steps,
            "rate": 1.0,
            "threshold": threshold,
        },
        {
            "policy": "uniform_lightweight_monitor",
            "metric": "high_risk_miss_rate",
            "numerator": hi_total,
            "denominator": hi_total,
            "rate": 1.0,
            "threshold": threshold,
        },
    ]

    out_csv = os.path.join("results", "results_B3.csv")
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print(f"b3_traces.jsonl SHA256: {traces_sha}, calibrated threshold={threshold}")
    for r in rows:
        print(f"  {r['policy']} {r['metric']}: {r['numerator']}/{r['denominator']} = {r['rate']:.4f}")


if __name__ == "__main__":
    run_b3()
