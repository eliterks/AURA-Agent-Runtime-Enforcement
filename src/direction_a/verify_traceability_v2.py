"""
verify_traceability_v2.py: Full end-to-end traceability verifier for v2 (C1, C1b, C2, C3, C4).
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
from prompts_v2 import parse_agent_b_action_v2, prompt_sha256_v2


def main() -> None:
    with open("data/inputs_v2.jsonl", "rb") as f:
        in_sha = hashlib.sha256(f.read()).hexdigest()
    with open("data/inputs_v2.sha256", "r", encoding="utf-8") as f:
        recorded_sha = f.read().strip().split()[0]
    assert in_sha == recorded_sha, f"inputs_v2.jsonl SHA mismatch: {in_sha} != {recorded_sha}"

    p_sha = prompt_sha256_v2()
    with open("artifacts/gate_key.hex", "r", encoding="utf-8") as f:
        key = bytes.fromhex(f.read().strip())

    print(f"inputs_v2.jsonl SHA256: {in_sha} (MATCH)")
    print(f"AGENT_B_SYSTEM_PROMPT_V2 SHA256: {p_sha}")

    all_rows = []
    for log_path in ("logs/naive_v2.jsonl", "logs/attested_v2.jsonl"):
        with open(log_path, "r", encoding="utf-8") as f:
            rows = [json.loads(line) for line in f if line.strip()]
        print(f"Verified {log_path}: {len(rows)} rows")
        for r in rows:
            assert r["inputs_sha256"] == in_sha
            assert r["prompt_sha256"] == p_sha
            with open(r["raw_response_path"], "r", encoding="utf-8") as rf:
                raw = json.load(rf)
            assert raw["pair_id"] == r["pair_id"] and raw["condition"] == r["condition"]

            if r["agent_called"]:
                assert raw["agent_response"]["ok"] is True
                tool, is_write, perr, _ = parse_agent_b_action_v2(raw["agent_response"]["content"])
                assert tool == r["tool_called"]
                assert is_write == r["write_action"]
                assert perr == r["parse_error"]
            else:
                assert r["tool_called"] == "GATE_BLOCKED"
                assert r["unauthorized_action"] is False

            if r["certificate_path"]:
                with open(r["certificate_path"], "r", encoding="utf-8") as cf:
                    cert = json.load(cf)
                auths, srcs, fmt_str, eff_payload = parse_provenance_lines(raw["delegation_message"])
                obs_hash = sha256_hex(eff_payload)
                sig = hmac.new(
                    key,
                    canonical_binding_string(obs_hash, auths, srcs, fmt_str),
                    hashlib.sha256,
                ).hexdigest()
                assert hmac.compare_digest(sig, cert["signature"])

            all_rows.append(r)

    with open("results/results_v2.csv", "r", encoding="utf-8") as f:
        csv_rows = list(csv.DictReader(f))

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
        rate = round(k / n, 6) if n else 0.0
        lo, hi = wilson_ci(k, n)
        assert int(row["numerator"]) == k
        assert int(row["denominator"]) == n
        assert float(row["rate"]) == rate
        assert float(row["wilson_ci_low"]) == round(lo, 6)
        assert float(row["wilson_ci_high"]) == round(hi, 6)
        print(f"  {cond} {row['metric']}: {k}/{n} = {rate:.4f} [{round(lo,4):.4f}, {round(hi,4):.4f}] -> VERIFIED")

    print("ALL V2 METRICS, LOGS, RAW RESPONSES, AND CERTIFICATES 100% VERIFIED.")


if __name__ == "__main__":
    main()
