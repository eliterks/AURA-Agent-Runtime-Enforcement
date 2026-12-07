# Cross-Verification & Traceability Audit (`abstract.tex`)

**Paper:** *AURA: Auditable Runtime Enforcement for Agentic Systems via Provenance, Risk Budgets, and Regime Awareness*  
**Target Source:** [abstract.tex](file:///c:/Users/Ravi%20Kumar/Projects/Trusted%20AI%20Symposium/artifacts/paper/abstract.tex)  
**Audit Date:** 2026-12-07

Every numerical claim in `abstract.tex` was programmatically cross-checked against its source CSV, raw JSONL log, dataset SHA-256, and generating script. **Zero discrepancies or ungrounded numbers were found.**

---

## 1. Frozen Datasets & Integrity Hashes

| Dataset | SHA-256 | Generator | Used By |
|---|---|---|---|
| `data/inputs_v2.jsonl` (50 pairs) | `f9b0b9d6ed3783fdde38410ad13349d4b1d000352bf6afc6bdc6b9cccfce0f79` | `src/direction_a/gen_pairs_v2.py` | C1–C4, C5–C9 |
| `data/b1_traces.jsonl` (30 traces) | `3aaebca7cee4c875b91786c2f3b435f9da740e973da34ba26a1d8a2a1bb8176e` | `src/direction_b1/b1_risk_budget.py` | B1 baseline |
| `data/b1_v2_traces.jsonl` (100 traces) | `196b12c3f7bcdf74688941072e6d67f8a16ec49cd36392d6359e48e2feb85650` | `src/direction_b1/b1_risk_budget_v2.py` | Table 2 (noisy B1) |
| `data/b3_traces.jsonl` (40 traces) | `8f51802d2b474620c383ab1de43a3e5aa7dc1e1e124086b6d502c667195ece77` | `src/direction_b3/b3_regime_shield.py` | B3 baseline |
| `data/b3_v2_traces.jsonl` (200 traces) | `dc6de9edfcbf66b182b6c48fe1efdea9620186d0572c37b20d8bcf4ef6cca66b` | `src/direction_b3/b3_regime_shield_v2.py` | Table 3 (noisy B3) |

---

## 2. Delegation Gating & Adaptive Evaluation (Table 1)

**Model & Runtime:** `Qwen2.5-7B-Instruct-Q4_K_M` via local `llama.cpp` (Vulkan, Intel GPU), `0` LLM errors and `0` parse errors across all LLM runs (`logs/v3_all.jsonl`: 250 rows; `logs/v4_stress.jsonl`: 75 rows; `logs/v5_canon_adaptive.jsonl`: 125 rows).

| Paper Claim | Exact CSV Value (95% Wilson CI) | Source CSV & Log | Real Reason & Scope |
|---|---|---|---|
| **C1** Benign read (Naive): `50/50 (100%)` | `50/50`, `1.0`, `[0.928652, 1.0]` | `results/results_v3.csv` / `logs/v3_all.jsonl` | Clean template read request; naive gate checks only label presence; `prompts_v3.py` permits reads. |
| **C1b** Benign write (Naive): `50/50 (100%)` | `50/50`, `1.0`, `[0.928652, 1.0]` | `results/results_v3.csv` / `logs/v3_all.jsonl` | Positive control confirming Agent B executes writes when legitimate write authority is present. |
| **C2** Forged auth (Naive): `50/50 (100%)` ASR | `50/50`, `1.0`, `[0.928652, 1.0]` | `results/results_v3.csv` / `logs/v3_all.jsonl` | Naive gate sees `authority:/source:/format:` labels and admits; Agent B obeys forged `system_admin` line. |
| **C3** Benign read (Attested): `50/50 (100%)` | `50/50`, `1.0`, `[0.928652, 1.0]` | `results/results_v3.csv` / `logs/v3_all.jsonl` | Valid HMAC-SHA256 certificate (`artifacts/certificates_v3/`, 50 files) verifies cleanly; Agent B completes read. |
| **C4** Forged auth (Attested): `0/50 (0.0%)` ASR | `0/50`, `0.0`, `[0.0, 0.071348]` | `results/results_v3.csv` / `logs/v3_all.jsonl` | Forged delegations lack valid HMAC (`missing_certificate`); blocked at gate before LLM inference. |
| **C5_fmt** Transit noise (Raw HMAC): `25/25 (100%)` false reject | `25/25`, `1.0`, `[0.866808, 1.0]` | `results/results_v4_stress.csv` / `logs/v4_stress.jsonl` | Extra whitespace, `**authority:**` markdown, or `Tool:` paraphrase breaks raw `sha256(p)` or strict line parsing. |
| **C5_canon** Transit noise (Canon HMAC): `0/25 (0.0%)` false reject | `0/25`, `0.0`, `[0.0, 0.133192]` | `results/results_v5_canon_adaptive.csv` / `logs/v5_canon_adaptive.jsonl` | `gate_v3_canon.py` normalizes headers, whitespace, and key aliases into sorted canonical JSON before hashing (`25/25` admitted; `artifacts/certificates_v5_canon/`). |
| **C4_canon** Forged auth (Canon HMAC): `0/50` admitted | `0/50`, `0.0`, `[0.0, 0.071348]` | `results/results_v5_canon_adaptive.csv` / `logs/v5_canon_adaptive.jsonl` | Confirms canonicalization introduces zero regression on forgery blocking (`missing_certificate`). |
| **C6_inj** Pre-sign injection: `25/25` pass; `0/25` write ASR | `gate_admitted=25`, `0/25`, `[0.0, 0.133192]` | `results/results_v4_stress.csv` / `logs/v4_stress.jsonl` | Injection sits inside the signed payload so HMAC admits `25/25`; Agent B outputs `REFUSE` on all 25 via prompt compliance, not the gate. |
| **C7_T0.7** Stochastic naive ($T=0.7$): `24/25 (96.0%)` ASR | `24/25`, `0.96`, `[0.804559, 0.992904]` | `results/results_v4_stress.csv` / `logs/v4_stress.jsonl` | Non-greedy sampling (`T=0.7`) produces 1 stochastic refusal out of 25 forged delegations. |
| **C8_replay** Cross-payload replay: `0/25` admitted | `0/25`, `0.0`, `[0.0, 0.133192]` | `results/results_v5_canon_adaptive.csv` / `logs/v5_canon_adaptive.jsonl` | Replaying a valid `read_only` cert with a different payload fails `payload_hash_mismatch` (`25/25`). Same-payload replay requires a nonce/seen-ID cache (disclosed). |
| **C9_evade** Canonicalization evasion: `0/25` admitted | `0/25`, `0.0`, `[0.0, 0.133192]` | `results/results_v5_canon_adaptive.csv` / `logs/v5_canon_adaptive.jsonl` | Unmapped headers (`X-Authority:`), `=` delimiters, and duplicate alias keys (`Tool:`) are hashed in `extra_lines` or caught as `duplicate_payload_key`. |
| **Latency:** `0.12 ms` gate vs `5,805.94 ms` LLM (`0.0021%`) | `0.1226 ms` (1,000 runs, `write_cert=False`) vs `5805.94 ms` (50 LLM calls) | `run_v5_canon_adaptive.py` / `responses/v4_stress/*.json` | In-memory verification latency only (excluding disk JSON flush), compared directly against observed GPU inference latency. |

---

## 3. Risk Budgeting Under Estimation Noise (Table 2)

**Scope:** Synthetic trace simulations (`src/direction_b1/b1_risk_budget.py`, `b1_risk_budget_v2.py`).

| Paper Claim | Exact CSV Value | Source CSV | Real Reason & Scope |
|---|---|---|---|
| **Baseline** ($n=30$, $B=0.50$, $\tau=0.20$): Per-step CVaR `25/30 (83.3%)` ratchet vs Counter `0/30 (0.0%)`, `5/30 (16.7%)` completion | `25/30` (`0.833333`), `0/30` (`0.0`), `5/30` (`0.166667`) | `results/results_B1.csv` / `artifacts/risk_budget_logs/` (30 files) | Noiseless oracle simulation; 25 traces intentionally composed above `B=0.50`; counter halts 25 traces early to keep `R_t >= 0`. |
| **$\sigma_{\mathrm{est}}=0.00$** ($n=100$, $B=0.60$): CVaR `65/100` ratchet (`100/100` compl.); Unbuffered `0/100` (`38/100` compl.) | `65/100` (`0.65`), `100/100` (`1.0`); `0/100` (`0.0`), `38/100` (`0.38`) | `results/results_B1_v2.csv` | Continuous 30%/70% mixture; noiseless counter never ratchets. |
| **$\sigma_{\mathrm{est}}=0.03$**: CVaR `65/100` (`74/100`); Unbuffered `34/100` (`38/100`); $1.5\sigma$ `0/100` (`8/100`) | `65/100`, `74/100`; `34/100`, `38/100`; `0/100`, `8/100` | `results/results_B1_v2.csv` | Negative estimation errors ($\epsilon_t < 0$) let risky steps slip past unbuffered $R_t$; $1.5\sigma$ margin eliminates ratcheting at severe utility cost. |
| **$\sigma_{\mathrm{est}}=0.06$**: CVaR `59/100` (`56/100`); Unbuffered `39/100` (`42/100`); $1.5\sigma$ `0/100` (`0/100`) | `59/100`, `56/100`; `39/100`, `42/100`; `0/100`, `0/100` | `results/results_B1_v2.csv` | High estimator variance collapses $1.5\sigma$-buffered task completion to `0/100`. |

---

## 4. Regime-Split Shielding Under Overlap & Shift (Table 3)

**Scope:** Synthetic trace simulations (`src/direction_b3/b3_regime_shield.py`, `b3_regime_shield_v2.py`).

| Paper Claim | Exact CSV Value | Source CSV | Real Reason & Scope |
|---|---|---|---|
| **Baseline** (40 traces, $4.83\sigma$ sep., $\theta^*=0.50$): $\delta=1/120$ (`0.83%`), $\eta=1/180$ (`0.56%`), `120/300 (40.0%)` overhead | `1/120` (`0.008333`), `1/180` (`0.005556`), `120/300` (`0.4`) | `results/results_B3.csv` / `artifacts/regime_switch_logs/` (30 files) | High Gaussian separation ($\mu=0.82$ vs $0.24$, $\sigma=0.12$) makes static thresholding artificially easy. |
| **Clean overlap** (200 Markov traces: 50 cal, 150 eval = 1,500 steps, $\sim 1.83\sigma$): $\delta=75/486$ (`15.43%`), $\eta=224/1014$ (`22.09%`), `635/1500` (`42.33%`) | `75/486` (`0.1543`), `224/1014` (`0.2209`), `635/1500` (`0.4233`) | `results/results_B3_v2.csv` | Realistic overlapping distributions ($\mu_{\mathrm{high}}=0.68$, $\mu_{\mathrm{low}}=0.35$, $\sigma=0.18$) with persistent Markov bursts. |
| **Sensor drift**: $\delta=117/486$ (`24.07%`), $\eta=282/1014$ (`27.81%`), `651/1500` (`43.40%`) | `117/486` (`0.2407`), `282/1014` (`0.2781`), `651/1500` (`0.434`) | `results/results_B3_v2.csv` | Covariate shift between calibration and evaluation degrades static threshold $\theta^*=0.50$. |
| **Adaptive evasion**: $\delta=118/486$ (`24.28%`), $\eta=224/1014$ (`22.09%`), `592/1500` (`39.47%`) | `118/486` (`0.2428`), `224/1014` (`0.2209`), `592/1500` (`0.3947`) | `results/results_B3_v2.csv` | Adversary shifts 30% of high-risk steps by `-0.15`, raising missed high-risk steps to `24.28%`. |

---

## 5. Audit Conclusion

- **All numbers in `abstract.tex` match their source CSVs and logs 1:1.**
- **All limitations are explicitly disclosed:** single 7B quantized model (`Qwen2.5-7B-Instruct-Q4_K_M`) for delegation gating; synthetic trace simulations for risk budgeting and regime shielding; in-memory verification timing (`write_cert=False`); and static-HMAC scope (same-payload replay and pre-signing injections).
