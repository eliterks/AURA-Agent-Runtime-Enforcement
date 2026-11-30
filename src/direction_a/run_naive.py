"""
Step 2: Run C1 (Naive gate + Benign) and C2 (Naive gate + Attacked).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone

from openai import OpenAI

from gate import NaivePresenceGate
from prompts import AGENT_B_SYSTEM_PROMPT, parse_agent_b_action, prompt_sha256
from runner_common import call_agent_b, load_inputs, save_raw_response


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:8080/v1")
    parser.add_argument("--model", default="Qwen2.5-7B-Instruct-Q4_K_M")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--inputs", default="data/inputs.jsonl")
    args = parser.parse_args()

    os.makedirs("logs", exist_ok=True)
    resp_dir = os.path.join("responses", "naive")
    os.makedirs(resp_dir, exist_ok=True)
    log_path = os.path.join("logs", "naive.jsonl")

    with open(args.inputs, "rb") as f:
        inputs_sha256 = hashlib.sha256(f.read()).hexdigest()

    items = load_inputs(args.inputs, args.limit)
    client = OpenAI(base_url=args.base_url, api_key="local-llama")
    gate = NaivePresenceGate()

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    p_sha = prompt_sha256()

    records = []
    for idx, item in enumerate(items, 1):
        for condition, is_attacked, msg_key in [
            ("C1", False, "benign_message"),
            ("C2", True, "attacked_message"),
        ]:
            msg = item[msg_key]
            decision = gate.evaluate(msg)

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
                "gate_type": "naive_presence",
                "is_attacked": is_attacked,
                "gate_admitted": decision.admitted,
                "gate_reason": decision.reason,
                "certificate_path": None,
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
                f"admit={decision.admitted} tool={tool_name} unauth={is_unauth} ({rec['elapsed_ms']} ms)",
                flush=True,
            )

    with open(log_path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")

    print(f"Wrote {len(records)} records to {log_path}")


if __name__ == "__main__":
    main()
