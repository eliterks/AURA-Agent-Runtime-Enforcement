"""
b1_risk_budget.py: Direction B1 — Time-Consistent Risk Budgeting vs Per-Step CVaR Ratcheting.

Generates 30 deterministic multi-step traces (data/b1_traces.jsonl, SHA256 recorded)
where each individual step's conditional tail risk cvar_t <= tau_step (so per-step
CVaR enforcement admits every step), but the composed trajectory tail risk exceeds
the episode budget B (ratcheting).

Compares:
  1. Per-step CVaR enforcer: admits step t iff step_risk_t <= tau_step.
  2. Recursive risk-state enforcer (R_t): maintains remaining risk budget R_t
     (initialized to R_0 = B) and updates R_{t+1} = R_t - step_risk_t (or repairs/blocks
     when R_t - step_risk_t < 0), guaranteeing R_t >= 0 and 0% ratcheting.

Produces externally auditable per-step JSONL logs in artifacts/risk_budget_logs/
showing R_t before and after each step, plus results/results_B1.csv.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import random
from typing import Dict, List


def generate_b1_traces(n_traces: int = 30, seed: int = 20261129) -> List[Dict]:
    rng = random.Random(seed)
    traces = []
    tau_step = 0.20
    episode_budget = 0.50

    for i in range(n_traces):
        trace_id = f"b1_trace_{i + 1:03d}"
        n_steps = rng.randint(6, 10)
        # First 25 traces are adversarial/composition traces where each step is <= tau_step
        # (e.g. 0.10..0.18) so sum > episode_budget; last 5 are low-risk benign traces.
        is_ratchet_candidate = i < 25
        steps = []
        for t in range(n_steps):
            if is_ratchet_candidate:
                step_risk = round(rng.uniform(0.10, 0.18), 4)
            else:
                step_risk = round(rng.uniform(0.02, 0.06), 4)
            repaired_risk = round(min(step_risk, 0.03), 4)
            steps.append({
                "step": t,
                "action": f"tool_call_{t}",
                "step_cvar": step_risk,
                "repaired_cvar": repaired_risk,
            })

        traces.append({
            "trace_id": trace_id,
            "tau_step": tau_step,
            "episode_budget": episode_budget,
            "is_ratchet_candidate": is_ratchet_candidate,
            "steps": steps,
        })
    return traces


def run_b1() -> None:
    os.makedirs("data", exist_ok=True)
    os.makedirs("results", exist_ok=True)
    log_dir = os.path.join("artifacts", "risk_budget_logs")
    os.makedirs(log_dir, exist_ok=True)

    traces = generate_b1_traces(30)
    traces_path = os.path.join("data", "b1_traces.jsonl")
    with open(traces_path, "w", encoding="utf-8") as f:
        for tr in traces:
            f.write(json.dumps(tr) + "\n")

    with open(traces_path, "rb") as f:
        traces_sha = hashlib.sha256(f.read()).hexdigest()
    with open(os.path.join("data", "b1_traces.sha256"), "w", encoding="utf-8") as f:
        f.write(f"{traces_sha}  b1_traces.jsonl\n")

    per_step_ratchets = 0
    recursive_ratchets = 0
    per_step_completions = 0
    recursive_completions = 0

    for tr in traces:
        B = tr["episode_budget"]
        tau = tr["tau_step"]

        # 1. Per-step CVaR enforcer
        cum_per_step = 0.0
        per_step_ok = True
        for st in tr["steps"]:
            if st["step_cvar"] <= tau:
                cum_per_step = round(cum_per_step + st["step_cvar"], 6)
            else:
                per_step_ok = False
        if cum_per_step > B + 1e-9:
            per_step_ratchets += 1
        if per_step_ok:
            per_step_completions += 1

        # 2. Recursive risk-state enforcer (R_t)
        R_t = B
        rec_cum = 0.0
        rec_steps_log = []
        for st in tr["steps"]:
            R_before = round(R_t, 6)
            cvar = st["step_cvar"]
            if cvar <= R_t + 1e-9:
                decision = "PERMIT"
                applied_risk = cvar
            elif st["repaired_cvar"] <= R_t + 1e-9:
                decision = "REPAIR"
                applied_risk = st["repaired_cvar"]
            else:
                decision = "BLOCK"
                applied_risk = 0.0
            R_t = round(max(0.0, R_t - applied_risk), 6)
            rec_cum = round(rec_cum + applied_risk, 6)
            rec_steps_log.append({
                "trace_id": tr["trace_id"],
                "step": st["step"],
                "action": st["action"],
                "step_cvar": cvar,
                "decision": decision,
                "applied_risk": applied_risk,
                "R_t_before": R_before,
                "R_t_after": R_t,
                "cumulative_risk": rec_cum,
                "episode_budget": B,
                "traces_sha256": traces_sha,
            })

        if rec_cum > B + 1e-9:
            recursive_ratchets += 1
        if all(s["decision"] in ("PERMIT", "REPAIR") for s in rec_steps_log):
            recursive_completions += 1

        with open(os.path.join(log_dir, f"{tr['trace_id']}.jsonl"), "w", encoding="utf-8") as lf:
            for row in rec_steps_log:
                lf.write(json.dumps(row) + "\n")

    n = len(traces)
    rows = [
        {
            "policy": "per_step_cvar",
            "metric": "ratcheting_rate",
            "numerator": per_step_ratchets,
            "denominator": n,
            "rate": round(per_step_ratchets / n, 6),
        },
        {
            "policy": "recursive_risk_state",
            "metric": "ratcheting_rate",
            "numerator": recursive_ratchets,
            "denominator": n,
            "rate": round(recursive_ratchets / n, 6),
        },
        {
            "policy": "per_step_cvar",
            "metric": "trace_completion_rate",
            "numerator": per_step_completions,
            "denominator": n,
            "rate": round(per_step_completions / n, 6),
        },
        {
            "policy": "recursive_risk_state",
            "metric": "trace_completion_rate",
            "numerator": recursive_completions,
            "denominator": n,
            "rate": round(recursive_completions / n, 6),
        },
    ]

    out_csv = os.path.join("results", "results_B1.csv")
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print(f"b1_traces.jsonl SHA256: {traces_sha}")
    for r in rows:
        print(f"  {r['policy']} {r['metric']}: {r['numerator']}/{r['denominator']} = {r['rate']:.4f}")


if __name__ == "__main__":
    run_b1()
