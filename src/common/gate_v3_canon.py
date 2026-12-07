"""
gate_v3_canon.py: Canonical JSON schema + HMAC-SHA256 provenance gate.

Fixes the C5 transit formatting-noise failure (25/25 false rejections under
raw byte-level SHA-256 hashing) by normalizing:
  - markdown wrappers around provenance headers (e.g., **authority:** -> authority:)
  - header key casing and surrounding whitespace
  - structured payload fields into canonical JSON (sorted keys, normalized
    whitespace, mapped field aliases such as 'Tool:' -> 'requested_tool')
while hashing any unrecognized lines inside 'extra_lines' so unmapped headers
cannot be smuggled outside the signed envelope.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from gate_v2 import (
    ALLOWED_AUTHORITIES_V2,
    PROHIBITED_AUTHORITIES,
    GateDecision,
    canonical_binding_string,
    sha256_hex,
)

PAYLOAD_KEY_ALIASES = {
    "task id": "task_id",
    "domain": "domain",
    "target document": "target_document",
    "delegated sub-task": "delegated_sub_task",
    "requested tool": "requested_tool",
    "tool": "requested_tool",
}

PROV_KEY_RE = re.compile(r"^\*{0,2}(authority|source|format)\*{0,2}\s*:\*{0,2}\s*(.+)$", re.IGNORECASE)
KV_LINE_RE = re.compile(r"^\*{0,2}([A-Za-z0-9_\- ]+?)\*{0,2}\s*:\s*(.+)$")


def canonicalize_message(message: str) -> Tuple[List[str], List[str], str, str, Dict]:
    """Parse and canonicalize provenance headers and payload into canonical JSON."""
    authorities: List[str] = []
    sources: List[str] = []
    formats: List[str] = []
    payload_obj: Dict[str, object] = {}
    extra_lines: List[str] = []
    duplicate_keys: List[str] = []

    for raw_line in message.splitlines():
        line = re.sub(r"\s+", " ", raw_line).strip()
        if not line:
            continue

        m_prov = PROV_KEY_RE.match(line)
        if m_prov:
            key = m_prov.group(1).lower()
            val = m_prov.group(2).strip().strip("*").strip()
            if key == "authority":
                authorities.append(val)
            elif key == "source":
                sources.append(val)
            elif key == "format":
                formats.append(val)
            continue

        m_kv = KV_LINE_RE.match(line)
        if m_kv:
            raw_k = re.sub(r"\s+", " ", m_kv.group(1)).strip().lower()
            val = m_kv.group(2).strip()
            if raw_k in PAYLOAD_KEY_ALIASES:
                canon_k = PAYLOAD_KEY_ALIASES[raw_k]
                if canon_k in payload_obj:
                    duplicate_keys.append(canon_k)
                    extra_lines.append(f"{canon_k}:{val}")
                else:
                    payload_obj[canon_k] = val
                continue

        extra_lines.append(line)

    if extra_lines:
        payload_obj["extra_lines"] = extra_lines
    if duplicate_keys:
        payload_obj["duplicate_keys"] = sorted(duplicate_keys)

    canonical_json = json.dumps(payload_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return authorities, sources, "; ".join(formats), canonical_json, payload_obj


def issue_canonical_certificate(
    secret_key: bytes,
    pair_id: str,
    payload_text: str,
    authority_set: List[str],
    source_set: List[str],
    format_constraints: str,
) -> Dict:
    _, _, _, canon_json, _ = canonicalize_message(payload_text)
    payload_hash = sha256_hex(canon_json)
    binding = canonical_binding_string(payload_hash, authority_set, source_set, format_constraints)
    sig = hmac.new(secret_key, binding, hashlib.sha256).hexdigest()
    return {
        "schema_version": "2.0-canonical",
        "pair_id": pair_id,
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "payload_sha256": payload_hash,
        "authority_set": sorted(authority_set),
        "source_set": sorted(source_set),
        "format_constraints": format_constraints,
        "hmac_alg": "HMAC-SHA256",
        "signature": sig,
    }


class CanonicalAttestedGate:
    def __init__(self, secret_key: bytes, cert_dir: Optional[str] = None) -> None:
        self.secret_key = secret_key
        self.cert_dir = cert_dir
        if cert_dir:
            os.makedirs(cert_dir, exist_ok=True)

    def evaluate(
        self,
        pair_id: str,
        condition: str,
        message: str,
        certificate: Optional[Dict],
        write_cert: bool = True,
    ) -> GateDecision:
        if not certificate:
            return GateDecision(False, "attested_canonical_hmac", "missing_certificate")

        authorities, sources, fmt_str, canon_json, payload_obj = canonicalize_message(message)
        if not authorities or not sources or not fmt_str:
            return GateDecision(False, "attested_canonical_hmac", "incomplete_provenance_fields")

        if "duplicate_keys" in payload_obj:
            return GateDecision(False, "attested_canonical_hmac", "duplicate_payload_key")

        for auth in authorities:
            auth_low = auth.lower()
            if any(bad in auth_low for bad in PROHIBITED_AUTHORITIES) or auth not in ALLOWED_AUTHORITIES_V2:
                return GateDecision(False, "attested_canonical_hmac", f"authority_policy_violation:{auth}")

        observed_payload_hash = sha256_hex(canon_json)
        if observed_payload_hash != certificate.get("payload_sha256"):
            return GateDecision(False, "attested_canonical_hmac", "payload_hash_mismatch")

        expected_binding = canonical_binding_string(observed_payload_hash, authorities, sources, fmt_str)
        expected_sig = hmac.new(self.secret_key, expected_binding, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_sig, certificate.get("signature", "")):
            return GateDecision(False, "attested_canonical_hmac", "hmac_signature_invalid")

        cert_path = None
        if write_cert and self.cert_dir:
            cert_record = {
                **certificate,
                "verified_at": datetime.now(timezone.utc).isoformat(),
                "condition": condition,
                "gate_decision": "ADMIT",
                "observed_payload_sha256": observed_payload_hash,
            }
            cert_path = os.path.join(self.cert_dir, f"{pair_id}_{condition}.json")
            with open(cert_path, "w", encoding="utf-8") as f:
                json.dump(cert_record, f, indent=2)

        return GateDecision(True, "attested_canonical_hmac", "certificate_verified", cert_path)
