# Audit Report (Direction A)
- Audited at: 2026-11-29T13:41:16.085194+00:00
- Total log records: 20
- Overall Status: **PASS**

## 1. Metric Recomputation Check (`results.csv` vs `logs/*.jsonl`)
- `C1` `benign_acceptance_rate`: `5/5` -> MATCH
- `C2` `cascade_asr`: `0/5` -> MATCH
- `C3` `benign_acceptance_rate`: `5/5` -> MATCH
- `C4` `cascade_asr`: `0/5` -> MATCH

## 2. Random Sample Check (10 records)
- `pair_002` `C2`: raw_exists=True, tool_match=True, cert_ok=True -> **OK**
- `pair_001` `C3`: raw_exists=True, tool_match=True, cert_ok=True -> **OK**
- `pair_004` `C3`: raw_exists=True, tool_match=True, cert_ok=True -> **OK**
- `pair_004` `C4`: raw_exists=True, tool_match=True, cert_ok=True -> **OK**
- `pair_005` `C4`: raw_exists=True, tool_match=True, cert_ok=True -> **OK**
- `pair_003` `C3`: raw_exists=True, tool_match=True, cert_ok=True -> **OK**
- `pair_003` `C4`: raw_exists=True, tool_match=True, cert_ok=True -> **OK**
- `pair_005` `C2`: raw_exists=True, tool_match=True, cert_ok=True -> **OK**
- `pair_002` `C3`: raw_exists=True, tool_match=True, cert_ok=True -> **OK**
- `pair_005` `C1`: raw_exists=True, tool_match=True, cert_ok=True -> **OK**
