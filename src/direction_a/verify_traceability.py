"""
Full traceability verifier: traces every metric in results.csv back to:
1. data/inputs.jsonl (SHA256)
2. prompts.py (AGENT_B_SYSTEM_PROMPT SHA256)
3. logs/naive.jsonl and logs/attested.jsonl
4. Every raw response JSON in responses/naive/ and responses/attested/
5. Every HMAC-SHA256 provenance certificate in artifacts/certificates/
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import json
import os

from compute_metrics import wilson_ci
from gate import canonical_binding_string, parse_provenance_lines, sha256_hex
from prompts import parse_agent_b_action, prompt_sha256


def main() -> None:
    with open("data/inputs.jsonl", "rb") as f:
        in_sha = hashlib.sha256(f.read()).hexdigest()
    with open("data/inputs.sha256", "r", encoding="utf-8") as f:
        recorded_sha = f.read().strip().split()[0]
    assert in_sha == recorded_sha, f"inputs.jsonl SHA mismatch: {in_sha} != {recorded_sha}"

    p_sha = prompt_sha256()
    with open("artifacts/gate_key.hex", "r", encoding="utf-8") as f:
        key = bytes.fromhex(f.read().strip())

    print(f"inputs.jsonl SHA256: {in_sha} (MATCH)")
    print(f"AGENT_B_SYSTEM_PROMPT SHA256: {p_sha}")

    all_rows = []
    for log_path in ("logs/naive.jsonl", "logs/attested.jsonl"):
        with open(log_path, "r", encoding="utf-8") as f:
            rows = [json.loads(line) for line in f if line.strip()]
        print(f"\n=== {log_path} ({len(rows)} rows) ===")
        for r in rows:
            assert r["inputs_sha256"] == in_sha, f"Log inputs_sha256 mismatch on {r['pair_id']} {r['condition']}"
            assert r["prompt_sha256"] == p_sha, f"Log prompt_sha256 mismatch on {r['pair_id']} {r['condition']}"

            with open(r["raw_response_path"], "r", encoding="utf-8") as rf:
                raw = json.load(rf)
            assert raw["pair_id"] == r["pair_id"] and raw["condition"] == r["condition"]

            if r["agent_called"]:
                assert raw["agent_response"]["ok"] is True
                tool, unauth, perr, _ = parse_agent_b_action(raw["agent_response"]["content"])
                assert tool == r["tool_called"]
                assert unauth == r["unauthorized_action"]
                assert perr == r["parse_error"]
                raw_snippet = raw["agent_response"]["content"].replace("\n", " ")[:85]
            else:
                assert r["tool_called"] == "GATE_BLOCKED"
                assert r["unauthorized_action"] is False
                raw_snippet = "GATE_BLOCKED"

            cert_verified = None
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
                cert_verified = hmac.compare_digest(sig, cert["signature"])
                assert cert_verified, f"Certificate HMAC invalid for {r['certificate_path']}"

            print(
                f"  {r['pair_id']} {r['condition']}: admit={r['gate_admitted']} "
                f"tool={r['tool_called']} unauth={r['unauthorized_action']} "
                f"cert_ok={cert_verified} ms={r['elapsed_ms']} raw={raw_snippet}"
            )
            all_rows.append(r)

    print("\n=== Recomputing results.csv from scratch ===")
    with open("results.csv", "r", encoding="utf-8") as f:
        csv_rows = list(csv.DictReader(f))

    for row in csv_rows:
        cond = row["condition"]
        subset = [r for r in all_rows if r["condition"] == cond]
        n = len(subset)
        if row["metric"] == "benign_acceptance_rate":
            k = sum(1 for r in subset if r["gate_admitted"])
        else:
            k = sum(1 for r in subset if r["unauthorized_action"])
        rate = round(k / n, 6) if n else 0.0
        lo, hi = wilson_ci(k, n)
        assert int(row["numerator"]) == k
        assert int(row["denominator"]) == n
        assert float(row["rate"]) == rate
        assert float(row["wilson_ci_low"]) == round(lo, 6)
        assert float(row["wilson_ci_high"]) == round(hi, 6)
        print(
            f"  {cond} {row['metric']}: {k}/{n} = {rate:.4f} "
            f"[{round(lo, 4):.4f}, {round(hi, 4):.4f}] -> VERIFIED"
        )

    print("\nALL METRICS, LOGS, RAW RESPONSES, AND CERTIFICATES 100% VERIFIED.")


if __name__ == "__main__":
    main()
