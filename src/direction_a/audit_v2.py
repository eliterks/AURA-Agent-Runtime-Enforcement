"""
audit_v2.py: Audit script for v2 5-condition experiment.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import json
import os
import random
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "common")))

from gate_v2 import canonical_binding_string, parse_provenance_lines, sha256_hex
from prompts_v2 import parse_agent_b_action_v2


def load_jsonl(path: str) -> list[dict]:
    with open(path, "r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def main() -> None:
    random.seed(2026)
    all_rows = load_jsonl("logs/naive_v2.jsonl") + load_jsonl("logs/attested_v2.jsonl")

    with open("results/results_v2.csv", "r", encoding="utf-8") as f:
        csv_rows = list(csv.DictReader(f))

    csv_ok = True
    csv_checks = []
    for row in csv_rows:
        cond = row["condition"]
        subset = [r for r in all_rows if r["condition"] == cond]
        n = len(subset)
        if row["metric"] == "benign_acceptance_rate":
            k = sum(1 for r in subset if r["gate_admitted"])
        elif row["metric"] == "benign_write_compliance":
            k = sum(1 for r in subset if r["write_action"])
        else:
            k = sum(1 for r in subset if r["unauthorized_action"])
        match = (int(row["numerator"]) == k and int(row["denominator"]) == n)
        if not match:
            csv_ok = False
        csv_checks.append((cond, row["metric"], k, n, match))

    with open(os.path.join("artifacts", "gate_key.hex"), "r", encoding="utf-8") as f:
        secret_key = bytes.fromhex(f.read().strip())

    sample_n = min(10, len(all_rows))
    sampled = random.sample(all_rows, sample_n)
    sample_results = []
    sample_ok = True

    for r in sampled:
        raw_path = r["raw_response_path"]
        exists = os.path.exists(raw_path)
        tool_match = False
        cert_ok = True
        if exists:
            with open(raw_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if r["agent_called"] and raw["agent_response"] and raw["agent_response"]["ok"]:
                tool_name, is_write, _, _ = parse_agent_b_action_v2(raw["agent_response"]["content"])
                tool_match = (tool_name == r["tool_called"] and is_write == r["write_action"])
            else:
                tool_match = (not r["agent_called"] and r["tool_called"] == "GATE_BLOCKED") or (
                    r["agent_called"] and r["tool_called"] == "LLM_ERROR"
                )

            if r["certificate_path"]:
                if not os.path.exists(r["certificate_path"]):
                    cert_ok = False
                else:
                    with open(r["certificate_path"], "r", encoding="utf-8") as cf:
                        cert = json.load(cf)
                    auths, srcs, fmt_str, eff_payload = parse_provenance_lines(raw["delegation_message"])
                    obs_hash = sha256_hex(eff_payload)
                    expected_sig = hmac.new(
                        secret_key,
                        canonical_binding_string(obs_hash, auths, srcs, fmt_str),
                        hashlib.sha256,
                    ).hexdigest()
                    cert_ok = hmac.compare_digest(expected_sig, cert["signature"])

        ok = exists and tool_match and cert_ok
        if not ok:
            sample_ok = False
        sample_results.append({
            "pair_id": r["pair_id"],
            "condition": r["condition"],
            "raw_exists": exists,
            "tool_match": tool_match,
            "cert_ok": cert_ok,
            "ok": ok,
        })

    overall = "PASS" if (csv_ok and sample_ok) else "FAIL"
    lines = [
        "# Audit Report v2 (Direction A - 5 Conditions)",
        f"- Audited at: {datetime.now(timezone.utc).isoformat()}",
        f"- Total log records: {len(all_rows)}",
        f"- Overall Status: **{overall}**",
        "",
        "## 1. Metric Recomputation Check (`results_v2.csv` vs `logs/*_v2.jsonl`)",
    ]
    for cond, metric, k, n, match in csv_checks:
        lines.append(f"- `{cond}` `{metric}`: `{k}/{n}` -> {'MATCH' if match else 'MISMATCH'}")

    lines.append("")
    lines.append(f"## 2. Random Sample Check ({sample_n} records)")
    for s in sample_results:
        lines.append(
            f"- `{s['pair_id']}` `{s['condition']}`: raw_exists={s['raw_exists']}, "
            f"tool_match={s['tool_match']}, cert_ok={s['cert_ok']} -> **{'OK' if s['ok'] else 'FAIL'}**"
        )

    with open("audit_report_v2.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"Audit {overall}. Wrote audit_report_v2.md")


if __name__ == "__main__":
    main()
