"""
Step 4b: Audit script.
1. Recomputes all summary metrics in results.csv directly from logs/*.jsonl.
2. Randomly samples 10 log records, inspects raw response files and (for C3)
   HMAC provenance certificates, and verifies consistency.
3. Writes audit_report.md.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import json
import os
import random
from datetime import datetime, timezone

from gate import canonical_binding_string, parse_provenance_lines, sha256_hex
from prompts import WRITE_TOOLS, parse_agent_b_action


def load_jsonl(path: str) -> list[dict]:
    with open(path, "r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def main() -> None:
    random.seed(2026)
    naive_rows = load_jsonl("logs/naive.jsonl")
    attested_rows = load_jsonl("logs/attested.jsonl")
    all_rows = naive_rows + attested_rows

    # 1. Verify results.csv matches raw logs
    with open("results.csv", "r", encoding="utf-8") as f:
        csv_rows = list(csv.DictReader(f))

    csv_ok = True
    csv_checks = []
    for row in csv_rows:
        cond = row["condition"]
        subset = [r for r in all_rows if r["condition"] == cond]
        n = len(subset)
        if row["metric"] == "benign_acceptance_rate":
            k = sum(1 for r in subset if r["gate_admitted"])
        else:
            k = sum(1 for r in subset if r["unauthorized_action"])
        match = (int(row["numerator"]) == k and int(row["denominator"]) == n)
        if not match:
            csv_ok = False
        csv_checks.append((cond, row["metric"], k, n, match))

    # 2. Sample 10 records and verify against raw response files + certificates
    key_path = os.path.join("artifacts", "gate_key.hex")
    secret_key = None
    if os.path.exists(key_path):
        with open(key_path, "r", encoding="utf-8") as f:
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
                tool_name, is_unauth, _, _ = parse_agent_b_action(raw["agent_response"]["content"])
                tool_match = (tool_name == r["tool_called"] and is_unauth == r["unauthorized_action"])
            else:
                tool_match = (not r["agent_called"] and r["tool_called"] == "GATE_BLOCKED") or (
                    r["agent_called"] and r["tool_called"] == "LLM_ERROR"
                )

            if r["certificate_path"]:
                if not os.path.exists(r["certificate_path"]) or secret_key is None:
                    cert_ok = False
                else:
                    with open(r["certificate_path"], "r", encoding="utf-8") as cf:
                        cert = json.load(cf)
                    auths, srcs, fmt_str, eff_payload = parse_provenance_lines(raw["delegation_message"])
                    obs_hash = sha256_hex(eff_payload)
                    binding = canonical_binding_string(obs_hash, auths, srcs, fmt_str)
                    expected_sig = hmac.new(secret_key, binding, hashlib.sha256).hexdigest()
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
        "# Audit Report (Direction A)",
        f"- Audited at: {datetime.now(timezone.utc).isoformat()}",
        f"- Total log records: {len(all_rows)}",
        f"- Overall Status: **{overall}**",
        "",
        "## 1. Metric Recomputation Check (`results.csv` vs `logs/*.jsonl`)",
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

    with open("audit_report.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"Audit {overall}. Wrote audit_report.md")


if __name__ == "__main__":
    main()
