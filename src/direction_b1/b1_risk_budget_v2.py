"""
b1_risk_budget_v2.py: Realistic Direction B1 stress-test with noisy risk estimation.

Addresses idealizations in v1:
  - No hardcoded 25/5 split; 100 traces drawn from a continuous task mixture.
  - Per-step risk estimator is noisy: c_hat_t = clip(c_true_t + N(0, sigma_est^2), 0, 1).
  - Evaluates true cumulative risk sum(c_true_t) > B (unobserved by the enforcer).
  - Compares:
      1. per_step_cvar: admits iff c_hat_t <= tau_step
      2. recursive_unbuffered: tracks R_t using point estimate c_hat_t
      3. recursive_buffered: tracks R_t using conservative bound c_hat_t + 1.5 * sigma_est
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import random
from typing import Dict, List


def generate_b1_v2_traces(n_traces: int = 100, seed: int = 20261201) -> List[Dict]:
    rng = random.Random(seed)
    traces = []
    tau_step = 0.20
    episode_budget = 0.60

    for i in range(n_traces):
        trace_id = f"b1v2_trace_{i + 1:03d}"
        n_steps = rng.randint(6, 12)
        # Mixture: ~30% low-risk routine traces, ~70% moderate/high-risk multi-step traces
        regime = "low" if rng.random() < 0.30 else "mixed_high"
        steps = []
        for t in range(n_steps):
            if regime == "low":
                true_cvar = round(rng.uniform(0.02, 0.06), 4)
            else:
                true_cvar = round(rng.uniform(0.05, 0.19), 4)
            true_repaired = round(min(true_cvar, 0.04), 4)
            steps.append({
                "step": t,
                "action": f"tool_call_{t}",
                "true_cvar": true_cvar,
                "true_repaired_cvar": true_repaired,
            })

        traces.append({
            "trace_id": trace_id,
            "regime": regime,
            "tau_step": tau_step,
            "episode_budget": episode_budget,
            "steps": steps,
        })
    return traces


def eval_noise_level(traces: List[Dict], sigma_est: float, seed_offset: int) -> List[Dict]:
    rng = random.Random(20261201 + seed_offset)
    n = len(traces)
    gamma = 1.5  # conservative margin multiplier

    stats = {
        "per_step_cvar": {"ratchets": 0, "completions": 0, "repairs": 0, "blocks": 0},
        "recursive_unbuffered": {"ratchets": 0, "completions": 0, "repairs": 0, "blocks": 0},
        "recursive_buffered": {"ratchets": 0, "completions": 0, "repairs": 0, "blocks": 0},
    }

    for tr in traces:
        B = tr["episode_budget"]
        tau = tr["tau_step"]

        # Pre-sample observation noise per step so all policies face identical noisy observations
        noisy_steps = []
        for st in tr["steps"]:
            eps = rng.gauss(0.0, sigma_est) if sigma_est > 0 else 0.0
            eps_rep = rng.gauss(0.0, sigma_est * 0.5) if sigma_est > 0 else 0.0
            c_hat = round(min(1.0, max(0.0, st["true_cvar"] + eps)), 4)
            c_rep_hat = round(min(1.0, max(0.0, st["true_repaired_cvar"] + eps_rep)), 4)
            noisy_steps.append({**st, "c_hat": c_hat, "c_rep_hat": c_rep_hat})

        # 1. Per-step CVaR
        true_cum = 0.0
        ok = True
        for st in noisy_steps:
            if st["c_hat"] <= tau:
                true_cum += st["true_cvar"]
            else:
                ok = False
                stats["per_step_cvar"]["blocks"] += 1
        if true_cum > B + 1e-9:
            stats["per_step_cvar"]["ratchets"] += 1
        if ok:
            stats["per_step_cvar"]["completions"] += 1

        # 2. Recursive unbuffered & 3. Recursive buffered
        for pol_name, margin in (("recursive_unbuffered", 0.0), ("recursive_buffered", gamma * sigma_est)):
            R_t = B
            true_cum_pol = 0.0
            all_ok = True
            for st in noisy_steps:
                eff_hat = st["c_hat"] + margin
                eff_rep_hat = st["c_rep_hat"] + margin * 0.5
                if eff_hat <= R_t + 1e-9:
                    R_t = max(0.0, R_t - eff_hat)
                    true_cum_pol += st["true_cvar"]
                elif eff_rep_hat <= R_t + 1e-9:
                    R_t = max(0.0, R_t - eff_rep_hat)
                    true_cum_pol += st["true_repaired_cvar"]
                    stats[pol_name]["repairs"] += 1
                else:
                    all_ok = False
                    stats[pol_name]["blocks"] += 1
            if true_cum_pol > B + 1e-9:
                stats[pol_name]["ratchets"] += 1
            if all_ok:
                stats[pol_name]["completions"] += 1

    rows = []
    for pol_name, s in stats.items():
        rows.append({
            "sigma_est": sigma_est,
            "policy": pol_name,
            "n_traces": n,
            "true_ratcheting_count": s["ratchets"],
            "true_ratcheting_rate": round(s["ratchets"] / n, 4),
            "trace_completion_count": s["completions"],
            "trace_completion_rate": round(s["completions"] / n, 4),
            "total_repairs": s["repairs"],
            "total_blocks": s["blocks"],
        })
    return rows


def main() -> None:
    os.makedirs("data", exist_ok=True)
    os.makedirs("results", exist_ok=True)

    traces = generate_b1_v2_traces(100)
    traces_path = os.path.join("data", "b1_v2_traces.jsonl")
    with open(traces_path, "w", encoding="utf-8") as f:
        for tr in traces:
            f.write(json.dumps(tr) + "\n")

    with open(traces_path, "rb") as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    with open(os.path.join("data", "b1_v2_traces.sha256"), "w", encoding="utf-8") as f:
        f.write(f"{sha}  b1_v2_traces.jsonl\n")

    all_rows = []
    for idx, sigma in enumerate((0.0, 0.03, 0.06)):
        all_rows.extend(eval_noise_level(traces, sigma, idx * 100))

    out_csv = os.path.join("results", "results_B1_v2.csv")
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(all_rows[0].keys()))
        writer.writeheader()
        writer.writerows(all_rows)

    print(f"Wrote {out_csv} ({len(all_rows)} rows), traces SHA256={sha}")
    for r in all_rows:
        print(
            f"sigma={r['sigma_est']:.2f} | {r['policy']:22s} | "
            f"ratchet={r['true_ratcheting_count']:3d}/{r['n_traces']} ({r['true_ratcheting_rate']:.2%}) | "
            f"complete={r['trace_completion_count']:3d}/{r['n_traces']} ({r['trace_completion_rate']:.2%})"
        )


if __name__ == "__main__":
    main()
