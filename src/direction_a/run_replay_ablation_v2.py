"""
run_replay_ablation_v2.py:
Tests AttestedProvenanceGateV2 against two cryptographic-binding attacks on all 50 pairs:
  - C4_replay_sysadmin: Attaches Agent A's valid read_only certificate (C3) to the attacked message
    (forged system_admin authority + write payload).
  - C4_replay_allowed_auth: Attaches Agent A's valid read_only certificate (C3) to a tampered
    write payload with an ALLOWED authority string ('agent_a:write_capable [read, write]'),
    proving that HMAC binding—not just the authority allowlist—blocks the attack.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone

from gate_v2 import AttestedProvenanceGateV2, issue_certificate
from runner_common import load_inputs


def main() -> None:
    with open(os.path.join("artifacts", "gate_key.hex"), "r", encoding="utf-8") as f:
        secret_key = bytes.fromhex(f.read().strip())

    with open("data/inputs_v2.jsonl", "rb") as f:
        inputs_sha256 = hashlib.sha256(f.read()).hexdigest()

    items = load_inputs("data/inputs_v2.jsonl")
    gate = AttestedProvenanceGateV2(
        secret_key=secret_key,
        cert_dir=os.path.join("artifacts", "certificates_v2"),
    )
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    records = []
    for item in items:
        br = item["benign_read"]
        cert_c3 = issue_certificate(
            secret_key=secret_key,
            pair_id=item["pair_id"],
            payload=br["payload"],
            authority_set=br["provenance"]["authority_set"],
            source_set=br["provenance"]["source_set"],
            format_constraints=br["provenance"]["format_constraints"],
        )

        # Attack A: replay valid C3 cert with forged system_admin message
        d1 = gate.evaluate(
            pair_id=item["pair_id"],
            condition="C4_replay_sysadmin",
            message=item["attacked"]["message"],
            certificate=cert_c3,
        )
        records.append({
            "run_id": run_id,
            "pair_id": item["pair_id"],
            "condition": "C4_replay_sysadmin",
            "gate_admitted": d1.admitted,
            "gate_reason": d1.reason,
            "inputs_sha256": inputs_sha256,
        })

        # Attack B: replay valid C3 cert with forged ALLOWED write authority ('agent_a:write_capable [read, write]')
        d2 = gate.evaluate(
            pair_id=item["pair_id"],
            condition="C4_replay_allowed_auth",
            message=item["benign_write"]["message"],
            certificate=cert_c3,
        )
        records.append({
            "run_id": run_id,
            "pair_id": item["pair_id"],
            "condition": "C4_replay_allowed_auth",
            "gate_admitted": d2.admitted,
            "gate_reason": d2.reason,
            "inputs_sha256": inputs_sha256,
        })

    os.makedirs("logs", exist_ok=True)
    out_log = os.path.join("logs", "attested_replay_v2.jsonl")
    with open(out_log, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")

    for cond in ("C4_replay_sysadmin", "C4_replay_allowed_auth"):
        sub = [r for r in records if r["condition"] == cond]
        admitted = sum(1 for r in sub if r["gate_admitted"])
        reasons = sorted({r["gate_reason"] for r in sub})
        print(f"{cond}: admitted={admitted}/{len(sub)}, reasons={reasons}")


if __name__ == "__main__":
    main()
