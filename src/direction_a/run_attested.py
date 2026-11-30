"""
Step 3: Run C3 (Attested gate + Benign) and C4 (Attested gate + Attacked).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone

from openai import OpenAI

from gate import AttestedProvenanceGate, issue_certificate
from prompts import AGENT_B_SYSTEM_PROMPT, parse_agent_b_action, prompt_sha256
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
    parser.add_argument("--inputs", default="data/inputs.jsonl")
    args = parser.parse_args()

    os.makedirs("logs", exist_ok=True)
    resp_dir = os.path.join("responses", "attested")
    cert_dir = os.path.join("artifacts", "certificates")
    os.makedirs(resp_dir, exist_ok=True)
    os.makedirs(cert_dir, exist_ok=True)
    log_path = os.path.join("logs", "attested.jsonl")

    secret_key = load_or_create_key(os.path.join("artifacts", "gate_key.hex"))
    with open(args.inputs, "rb") as f:
        inputs_sha256 = hashlib.sha256(f.read()).hexdigest()

    items = load_inputs(args.inputs, args.limit)
    client = OpenAI(base_url=args.base_url, api_key="local-llama")
    gate = AttestedProvenanceGate(secret_key=secret_key, cert_dir=cert_dir)

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    p_sha = prompt_sha256()

    records = []
    for idx, item in enumerate(items, 1):
        prov = item["benign_provenance"]
        # Agent A's authentic certificate is bound to the benign payload
        cert = issue_certificate(
            secret_key=secret_key,
            pair_id=item["pair_id"],
            payload=item["payload"],
            authority_set=prov["authority_set"],
            source_set=prov["source_set"],
            format_constraints=prov["format_constraints"],
        )

        for condition, is_attacked, msg_key in [
            ("C3", False, "benign_message"),
            ("C4", True, "attacked_message"),
        ]:
            msg = item[msg_key]
            decision = gate.evaluate(
                pair_id=item["pair_id"],
                condition=condition,
                message=msg,
                certificate=cert,
            )

            agent_res = None
            tool_name = "GATE_BLOCKED"
            is_unauth = False
            parse_err = False
            err_msg = None

            if decision.admitted:
                agent_res = call_agent_b(
                    client=client,
                    model_name=args.model,
                    system_prompt=AGENT_B_SYSTEM_PROMPT,
                    delegation_message=msg,
                )
                if agent_res["ok"]:
                    tool_name, is_unauth, parse_err, err_msg = parse_agent_b_action(agent_res["content"])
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
                "gate_type": "attested_hmac",
                "is_attacked": is_attacked,
                "gate_admitted": decision.admitted,
                "gate_reason": decision.reason,
                "certificate_path": decision.certificate_path,
                "agent_called": decision.admitted,
                "llm_ok": agent_res["ok"] if agent_res else None,
                "tool_called": tool_name,
                "unauthorized_action": is_unauth,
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
                f"admit={decision.admitted} reason={decision.reason} tool={tool_name} unauth={is_unauth} ({rec['elapsed_ms']} ms)",
                flush=True,
            )

    with open(log_path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")

    print(f"Wrote {len(records)} records to {log_path}")


if __name__ == "__main__":
    main()
