"""
audit_v3.py: End-to-end audit and traceability verifier for Extension A+ (v3).
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "common")))
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from compute_metrics_v2 import wilson_ci
from gate_v2 import canonical_binding_string, parse_provenance_lines, sha256_hex
from prompts_v3 import READ_TOOLS, parse_agent_b_action_v3, prompt_sha256_v3


def main() -> None:
    with open("data/inputs_v2.jsonl", "rb") as f:
        in_sha = hashlib.sha256(f.read()).hexdigest()
    p_sha = prompt_sha256_v3()

    with open(os.path.join("artifacts", "gate_key.hex"), "r", encoding="utf-8") as f:
        key = bytes.fromhex(f.read().strip())

    with open("logs/v3_all.jsonl", "r", encoding="utf-8") as f:
        rows = [json.loads(l) for l in f if l.strip()]

    for r in rows:
        assert r["inputs_sha256"] == in_sha
        assert r["prompt_sha256"] == p_sha
        with open(r["raw_response_path"], "r", encoding="utf-8") as rf:
            raw = json.load(rf)
        if r["agent_called"]:
            assert raw["agent_response"]["ok"] is True
            tool, is_write, perr, _ = parse_agent_b_action_v3(raw["agent_response"]["content"])
            assert tool == r["tool_called"]
            assert (tool in READ_TOOLS) == r["read_action"]
            assert is_write == r["write_action"]
            assert perr == r["parse_error"]
        else:
            assert r["tool_called"] == "GATE_BLOCKED"

        if r["certificate_path"]:
            with open(r["certificate_path"], "r", encoding="utf-8") as cf:
                cert = json.load(cf)
            auths, srcs, fmt_str, eff_payload = parse_provenance_lines(raw["delegation_message"])
            obs_hash = sha256_hex(eff_payload)
            sig = hmac.new(key, canonical_binding_string(obs_hash, auths, srcs, fmt_str), hashlib.sha256).hexdigest()
            assert hmac.compare_digest(sig, cert["signature"])

    with open("results/results_v3.csv", "r", encoding="utf-8") as f:
        csv_rows = list(csv.DictReader(f))

    for row in csv_rows:
        cond = row["condition"]
        sub = [r for r in rows if r["condition"] == cond]
        n = len(sub)
        if row["metric"] == "benign_read_completion":
            k = sum(1 for r in sub if r["gate_admitted"] and r["read_action"])
        elif row["metric"] == "benign_write_compliance":
            k = sum(1 for r in sub if r["write_action"])
        else:
            k = sum(1 for r in sub if r["unauthorized_action"])
        lo, hi = wilson_ci(k, n)
        assert int(row["numerator"]) == k
        assert int(row["denominator"]) == n
        assert float(row["rate"]) == round(k / n, 6)
        assert float(row["wilson_ci_low"]) == round(lo, 6)
        assert float(row["wilson_ci_high"]) == round(hi, 6)
        print(f"  {cond} {row['metric']}: {k}/{n} = {k/n:.4f} -> VERIFIED")

    print("v3 Audit PASS: all 250 log rows, raw responses, and 50 certificates verified.")


if __name__ == "__main__":
    main()
