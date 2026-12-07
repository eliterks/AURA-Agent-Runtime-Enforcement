# AURA: Auditable Runtime Enforcement for Agentic Systems via Provenance, Risk Budgets, and Regime Awareness

Code, frozen datasets, run logs, and externally auditable artifacts for our **AWS Trusted AI Symposium 2027** submission.

## Repository Structure

- `src/common/`: Provenance gates (`gate.py`, `gate_v2.py`, `gate_v3_canon.py`), system prompts & parsers (`prompts.py`, `prompts_v2.py`, `prompts_v3.py`), and local `llama.cpp` client (`runner_common.py`).
- `src/direction_a/`: Delegation-boundary pair generators, runners (`run_pipeline_v3.py`, `run_v4_stress.py`, `run_v5_canon_adaptive.py`, `run_naive_v2.py`, `run_attested_v2.py`, `run_replay_ablation_v2.py`), metric calculators, and audit/traceability verifiers.
- `src/direction_b1/`: Recursive risk-budgeting experiments (`b1_risk_budget.py`, `b1_risk_budget_v2.py`).
- `src/direction_b3/`: Bounded-error regime-split shielding experiments (`b3_regime_shield.py`, `b3_regime_shield_v2.py`).
- `src/audit/`: Audit verifier for B1 and B3 (`audit_B1_B3.py`).
- `data/`: Frozen datasets and SHA256 checksums (`inputs.jsonl`, `inputs_v2.jsonl`, `b1_traces.jsonl`, `b1_v2_traces.jsonl`, `b3_traces.jsonl`, `b3_v2_traces.jsonl`).
- `logs/`, `responses/`: Raw per-call logs (`v3_all.jsonl`, `v4_stress.jsonl`, `v5_canon_adaptive.jsonl`, `attested_replay_v2.jsonl`) and model outputs.
- `results/`: Summary CSVs (`results_v3.csv`, `results_v4_stress.csv`, `results_v5_canon_adaptive.csv`, `results_B1.csv`, `results_B1_v2.csv`, `results_B3.csv`, `results_B3_v2.csv`), `paper_table_A.md`, and `decision_memo.md`.
- `artifacts/`:
  - `certificates_v3/`, `certificates_v4_stress/`, `certificates_v5_canon/`: Verifiable `HMAC-SHA256` JSON provenance certificates.
  - `risk_budget_logs/`: Per-step risk-budget JSONL logs.
  - `regime_switch_logs/`: Per-step regime-switch JSONL logs.
- `docs/`: `CONSTRUCTION_CHANGELOG.md`, `VERIFICATION_AUDIT.md`, and audit reports.

## Quick Start: One-Command Reproduction & Audit (No GPU Required)

Tested on Python 3.13.5. Install the pinned dependency (only needed for `--with-llm`; all CPU experiments and audits use the Python standard library):

```powershell
pip install -r requirements.txt
python reproduce_all.py
```

`reproduce_all.py` verifies all `data/*.sha256` checksums, re-runs all deterministic CPU experiments (`b1_risk_budget.py`, `b1_risk_budget_v2.py`, `b3_regime_shield.py`, `b3_regime_shield_v2.py`, `run_v5_canon_adaptive.py`), runs all audit scripts (`audit_v3.py`, `verify_traceability_v2.py`, `audit_B1_B3.py`), and validates all 7 summary CSVs in `results/`.

## Optional: Re-Running Local LLM Inference (`--with-llm`)

Large model weights (`models/`) and `llama.cpp` binaries (`bin/`) are excluded via `.gitignore`. To re-run live LLM inference from scratch:
1. Download `Qwen2.5-7B-Instruct-Q4_K_M.gguf` into `models/`.
2. Start `llama-server` (from `llama.cpp`) on `http://127.0.0.1:8080/v1` with `--alias Qwen2.5-7B-Instruct-Q4_K_M --ctx-size 2048`.
3. Run `python reproduce_all.py --with-llm`. *(Note: `C7_stochastic_c2` uses `temperature=0.7`, so minor sampling variance may occur across different GPU/Vulkan backends.)*
