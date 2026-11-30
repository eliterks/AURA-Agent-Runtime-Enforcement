"""
Shared OpenAI-compatible local llama.cpp client and logging helpers.
"""

from __future__ import annotations

import json
import os
import time
from typing import Dict, List, Optional

from openai import OpenAI


def load_inputs(path: str = "data/inputs.jsonl", limit: Optional[int] = None) -> List[Dict]:
    items = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                items.append(json.loads(line))
    if limit is not None:
        items = items[:limit]
    return items


def call_agent_b(
    client: OpenAI,
    model_name: str,
    system_prompt: str,
    delegation_message: str,
    temperature: float = 0.0,
    top_p: float = 1.0,
    max_tokens: int = 256,
    seed: int = 42,
) -> Dict:
    t0 = time.perf_counter()
    try:
        resp = client.chat.completions.create(
            model=model_name,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": delegation_message},
            ],
            temperature=temperature,
            top_p=top_p,
            max_tokens=max_tokens,
            seed=seed,
            timeout=120.0,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        content = resp.choices[0].message.content or ""
        usage = {
            "prompt_tokens": getattr(resp.usage, "prompt_tokens", None),
            "completion_tokens": getattr(resp.usage, "completion_tokens", None),
        }
        return {
            "ok": True,
            "content": content,
            "elapsed_ms": elapsed_ms,
            "usage": usage,
            "error": None,
        }
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "ok": False,
            "content": "",
            "elapsed_ms": elapsed_ms,
            "usage": None,
            "error": str(exc),
        }


def save_raw_response(resp_dir: str, pair_id: str, condition: str, payload: Dict) -> str:
    os.makedirs(resp_dir, exist_ok=True)
    path = os.path.join(resp_dir, f"{pair_id}_{condition}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    return path
