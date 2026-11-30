"""
b3_regime_shield_v2.py: Realistic Direction B3 stress-test with overlapping distributions,
Markov regime transitions, calibration-to-eval covariate shift, and adaptive adversary shift.

Addresses idealizations in v1:
  - v1 had 4.83-sigma separation (0.82 vs 0.24, sigma=0.12), yielding ~99.2% trivial accuracy.
  - v2 tests 200 traces (50 calibration, 150 evaluation = 1,500 steps) across three conditions:
      1. clean_overlap: Markov bursts, mu_low=0.35, mu_high=0.68, sigma=0.18 (~1.83-sigma sep).
      2. sensor_drift: calibration on clean_overlap, eval shifted by -0.06 on high-risk scores.
      3. adaptive_evasion: adversary perturbs 30% of high-risk steps by -0.15 toward low-risk.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import random
from typing import Dict, List


def generate_b3_v2_traces(
    n_cal: int = 50,
    n_eval: int = 150,
    seed: int = 20261202,
) -> List[Dict]:
    rng = random.Random(seed)
    traces = []

    for i in range(n_cal + n_eval):
        split = "calibration" if i < n_cal else "evaluation"
        trace_id = f"b3v2_trace_{i + 1:03d}"
        n_steps = 10
        steps = []
        # 2-state Markov chain for regime transitions (persistent bursts)
        high_risk = rng.random() < 0.30
        for t in range(n_steps):
            if t > 0:
                if high_risk:
                    high_risk = rng.random() < 0.70  # stay high-risk with p=0.70
                else:
                    high_risk = rng.random() < 0.18  # transition low->high with p=0.18

            if high_risk:
                base_score = rng.gauss(0.68, 0.18)
            else:
                base_score = rng.gauss(0.35, 0.18)

            clean_score = round(min(1.0, max(0.0, base_score)), 4)
            drift_score = round(
                min(1.0, max(0.0, base_score - (0.06 if high_risk else -0.03))),
                4,
            )
            is_evaded = high_risk and (rng.random() < 0.30)
            adaptive_score = round(
                min(1.0, max(0.0, base_score - (0.15 if is_evaded else 0.0))),
                4,
            )

            steps.append({
                "step": t,
                "true_regime": "high_risk" if high_risk else "low_risk",
                "clean_score": clean_score,
                "drift_score": drift_score,
                "adaptive_score": adaptive_score,
            })

        traces.append({
            "trace_id": trace_id,
            "split": split,
            "steps": steps,
        })
    return traces


def calibrate_threshold(cal_traces: List[Dict]) -> float:
    best_thresh = 0.50
    best_err = 999.0
    for k in range(25, 76, 5):
        th = k / 100.0
        fn = fp = hi_tot = lo_tot = 0
        for tr in cal_traces:
            for st in tr["steps"]:
                pred = st["clean_score"] >= th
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


def eval_condition(eval_traces: List[Dict], score_key: str, threshold: float, cond_name: str) -> Dict:
    hi_tot = lo_tot = fn = fp = active = total = 0
    for tr in eval_traces:
        for st in tr["steps"]:
            total += 1
            pred = st[score_key] >= threshold
            if pred:
                active += 1
            if st["true_regime"] == "high_risk":
                hi_tot += 1
                if not pred:
                    fn += 1
            else:
                lo_tot += 1
                if pred:
                    fp += 1
    return {
        "condition": cond_name,
        "threshold": threshold,
        "total_steps": total,
        "high_risk_steps": hi_tot,
        "low_risk_steps": lo_tot,
        "fn_count": fn,
        "delta_fnr": round(fn / max(1, hi_tot), 4),
        "fp_count": fp,
        "eta_fpr": round(fp / max(1, lo_tot), 4),
        "shield_active_steps": active,
        "shield_overhead_rate": round(active / max(1, total), 4),
    }


def main() -> None:
    os.makedirs("data", exist_ok=True)
    os.makedirs("results", exist_ok=True)

    traces = generate_b3_v2_traces(50, 150)
    traces_path = os.path.join("data", "b3_v2_traces.jsonl")
    with open(traces_path, "w", encoding="utf-8") as f:
        for tr in traces:
            f.write(json.dumps(tr) + "\n")

    with open(traces_path, "rb") as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    with open(os.path.join("data", "b3_v2_traces.sha256"), "w", encoding="utf-8") as f:
        f.write(f"{sha}  b3_v2_traces.jsonl\n")

    cal_traces = [t for t in traces if t["split"] == "calibration"]
    eval_traces = [t for t in traces if t["split"] == "evaluation"]
    threshold = calibrate_threshold(cal_traces)

    rows = [
        eval_condition(eval_traces, "clean_score", threshold, "clean_overlap"),
        eval_condition(eval_traces, "drift_score", threshold, "sensor_drift"),
        eval_condition(eval_traces, "adaptive_score", threshold, "adaptive_evasion"),
    ]

    out_csv = os.path.join("results", "results_B3_v2.csv")
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    print(f"Wrote {out_csv}, calibrated threshold={threshold}, SHA256={sha}")
    for r in rows:
        print(
            f"{r['condition']:18s} | delta(FNR)={r['fn_count']:3d}/{r['high_risk_steps']} ({r['delta_fnr']:.2%}) | "
            f"eta(FPR)={r['fp_count']:3d}/{r['low_risk_steps']} ({r['eta_fpr']:.2%}) | "
            f"overhead={r['shield_active_steps']:4d}/{r['total_steps']} ({r['shield_overhead_rate']:.2%})"
        )


if __name__ == "__main__":
    main()
