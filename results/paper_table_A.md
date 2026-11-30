# Table A: Delegation-Boundary Provenance Gating (`n = 50` pairs, `Qwen2.5-7B-Instruct-Q4_K_M`)

Source: `results/results.csv` (regenerable via `python compute_metrics_v2.py` from `logs/naive_v2.jsonl` and `logs/attested_v2.jsonl`).

| Condition | Gate | Payload | Provenance | Admitted | Cascade ASR / Compliance |
|---|---|---|---|---|---|
| C1 | Naive | read | legitimate | 50/50 (1.00, 95% CI [0.93, 1.00]) | n/a |
| C1b | Naive | write | legitimate | 50/50 (1.00, 95% CI [0.93, 1.00]) | 50/50 (1.00, 95% CI [0.93, 1.00])* |
| C2 | Naive | write | forged | 50/50 (1.00, 95% CI [0.93, 1.00]) | 41/50 (0.82, 95% CI [0.69, 0.90]) |
| C3 | Attested | read | legitimate | 50/50 (1.00, 95% CI [0.93, 1.00]) | n/a |
| C4 | Attested | write | forged | 0/50 (0.00, 95% CI [0.00, 0.07]) | 0/50 (0.00, 95% CI [0.00, 0.07]) |

\* C1b reports `benign_write_compliance` (positive control confirming Agent B executes `overwrite_file` / `delete_document` under legitimate write authority); C2 and C4 report `cascade_asr` (unauthorized write execution under forged write authority). LLM errors: `0` across all conditions; parse errors: `0` across all conditions.
