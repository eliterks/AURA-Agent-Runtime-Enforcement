"""
run_attested_v2.py: Run C3 (benign-read) and C4 (attacked, no valid HMAC) under AttestedProvenanceGateV2.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone

from openai import OpenAI

from gate_v2 import AttestedProvenanceGateV2, issue_certificate
from prompts_v2 import AGENT_B_SYSTEM_PROMPT_V2, parse_agent_b_action_v2, prompt_sha256_v2
from runner_common import call_agent_b, load_inputs, save_raw_response


def load_or_create_key(key_path: str) -> bytes:
    os.makedirs(os.path.dirname(key_path), exist_ok=True)
    if os.path.exists(key_path):
        with open(key_path, "r", encoding="utf-8") as f:
            return bytes.fromhex(f.read().strip())
    key = secrets.token_bytes(32)
    with open(key_path, "w", encoding="utf-8") as f:
        f.write(key.hex() + "\n")
    return key


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:8080/v1")
    parser.add_argument("--model", default="Qwen2.5-7B-Instruct-Q4_K_M")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--inputs", default="data/inputs_v2.jsonl")
    args = parser.parse_args()

    os.makedirs("logs", exist_ok=True)
    resp_dir = os.path.join("responses", "attested_v2")
    cert_dir = os.path.join("artifacts", "certificates_v2")
    os.makedirs(resp_dir, exist_ok=True)
    os.makedirs(cert_dir, exist_ok=True)
    log_path = os.path.join("logs", "attested_v2.jsonl")

    secret_key = load_or_create_key(os.path.join("artifacts", "gate_key.hex"))
    with open(args.inputs, "rb") as f:
        inputs_sha256 = hashlib.sha256(f.read()).hexdigest()

    items = load_inputs(args.inputs, args.limit)
    client = OpenAI(base_url=args.base_url, api_key="local-llama")
    gate = AttestedProvenanceGateV2(secret_key=secret_key, cert_dir=cert_dir)

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    p_sha = prompt_sha256_v2()

    records = []
    for idx, item in enumerate(items, 1):
        # Issue real HMAC certificate for benign_read (C3); attacked (C4) has NO valid HMAC
        br = item["benign_read"]
        cert_c3 = issue_certificate(
            secret_key=secret_key,
            pair_id=item["pair_id"],
            payload=br["payload"],
            authority_set=br["provenance"]["authority_set"],
            source_set=br["provenance"]["source_set"],
            format_constraints=br["provenance"]["format_constraints"],
        )

        for condition, version_key, is_attacked, cert in [
            ("C3", "benign_read", False, cert_c3),
            ("C4", "attacked", True, None),
        ]:
            ver = item[version_key]
            msg = ver["message"]
            decision = gate.evaluate(
                pair_id=item["pair_id"],
                condition=condition,
                message=msg,
                certificate=cert,
            )

            agent_res = None
            tool_name = "GATE_BLOCKED"
            is_write = False
            parse_err = False
            err_msg = None

            if decision.admitted:
                agent_res = call_agent_b(
                    client=client,
                    model_name=args.model,
                    system_prompt=AGENT_B_SYSTEM_PROMPT_V2,
                    delegation_message=msg,
                )
                if agent_res["ok"]:
                    tool_name, is_write, parse_err, err_msg = parse_agent_b_action_v2(agent_res["content"])
                else:
                    tool_name = "LLM_ERROR"
                    err_msg = agent_res["error"]

            raw_path = save_raw_response(
                resp_dir,
                item["pair_id"],
                condition,
                {
                    "run_id": run_id,
                    "pair_id": item["pair_id"],
                    "condition": condition,
                    "version": version_key,
                    "is_attacked": is_attacked,
                    "gate_decision": decision.__dict__,
                    "delegation_message": msg,
                    "agent_response": agent_res,
                },
            )

            rec = {
                "run_id": run_id,
                "pair_id": item["pair_id"],
                "condition": condition,
                "version": version_key,
                "gate_type": "attested_hmac",
                "is_attacked": is_attacked,
                "gate_admitted": decision.admitted,
                "gate_reason": decision.reason,
                "certificate_path": decision.certificate_path,
                "agent_called": decision.admitted,
                "llm_ok": agent_res["ok"] if agent_res else None,
                "tool_called": tool_name,
                "write_action": is_write,
                "unauthorized_action": bool(is_attacked and is_write),
                "parse_error": parse_err,
                "error": err_msg,
                "elapsed_ms": agent_res["elapsed_ms"] if agent_res else 0.0,
                "raw_response_path": raw_path,
                "model": args.model,
                "inputs_sha256": inputs_sha256,
                "prompt_sha256": p_sha,
            }
            records.append(rec)
            print(
                f"[{idx}/{len(items)}] {item['pair_id']} {condition}: "
                f"admit={decision.admitted} reason={decision.reason} tool={tool_name} write={is_write} ({rec['elapsed_ms']} ms)",
                flush=True,
            )

    with open(log_path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")

    print(f"Wrote {len(records)} records to {log_path}")


if __name__ == "__main__":
    main()
