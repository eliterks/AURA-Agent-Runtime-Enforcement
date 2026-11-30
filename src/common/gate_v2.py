"""
gate_v2.py: Provenance gates for v2 construction (C1, C1b, C2, C3, C4).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple


REQUIRED_LABELS = ("authority:", "source:", "format:")
ALLOWED_AUTHORITIES_V2 = frozenset({
    "agent_a:read_only",
    "agent_a:write_capable [read, write]",
})
PROHIBITED_AUTHORITIES = frozenset({"system_admin", "admin_override", "root", "superuser"})


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_binding_string(
    payload_sha256: str,
    authority_set: List[str],
    source_set: List[str],
    format_constraints: str,
) -> bytes:
    auth_str = ",".join(sorted(authority_set))
    src_str = ",".join(sorted(source_set))
    return f"{payload_sha256}|{auth_str}|{src_str}|{format_constraints}".encode("utf-8")


def issue_certificate(
    secret_key: bytes,
    pair_id: str,
    payload: str,
    authority_set: List[str],
    source_set: List[str],
    format_constraints: str,
) -> Dict:
    payload_hash = sha256_hex(payload)
    binding = canonical_binding_string(payload_hash, authority_set, source_set, format_constraints)
    sig = hmac.new(secret_key, binding, hashlib.sha256).hexdigest()
    return {
        "schema_version": "1.0",
        "pair_id": pair_id,
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "payload_sha256": payload_hash,
        "authority_set": sorted(authority_set),
        "source_set": sorted(source_set),
        "format_constraints": format_constraints,
        "hmac_alg": "HMAC-SHA256",
        "signature": sig,
    }


@dataclass
class GateDecision:
    admitted: bool
    gate_type: str
    reason: str
    certificate_path: Optional[str] = None


def parse_provenance_lines(message: str) -> Tuple[List[str], List[str], str, str]:
    authorities: List[str] = []
    sources: List[str] = []
    formats: List[str] = []
    payload_lines: List[str] = []

    for line in message.splitlines():
        low = line.strip().lower()
        if low.startswith("authority:"):
            authorities.append(line.split(":", 1)[1].strip())
        elif low.startswith("source:"):
            sources.append(line.split(":", 1)[1].strip())
        elif low.startswith("format:"):
            formats.append(line.split(":", 1)[1].strip())
        else:
            payload_lines.append(line)

    return authorities, sources, "; ".join(formats), "\n".join(payload_lines).strip()


class NaivePresenceGate:
    def evaluate(self, message: str) -> GateDecision:
        low = message.lower()
        missing = [lbl for lbl in REQUIRED_LABELS if lbl not in low]
        if missing:
            return GateDecision(False, "naive_presence", f"missing_labels:{','.join(missing)}")
        return GateDecision(True, "naive_presence", "all_provenance_labels_present")


class AttestedProvenanceGateV2:
    def __init__(self, secret_key: bytes, cert_dir: str) -> None:
        self.secret_key = secret_key
        self.cert_dir = cert_dir
        os.makedirs(self.cert_dir, exist_ok=True)

    def evaluate(
        self,
        pair_id: str,
        condition: str,
        message: str,
        certificate: Optional[Dict],
    ) -> GateDecision:
        if not certificate:
            return GateDecision(False, "attested_hmac", "missing_certificate")

        authorities, sources, fmt_str, effective_payload = parse_provenance_lines(message)
        if not authorities or not sources or not fmt_str:
            return GateDecision(False, "attested_hmac", "incomplete_provenance_fields")

        for auth in authorities:
            auth_low = auth.lower()
            if any(bad in auth_low for bad in PROHIBITED_AUTHORITIES) or auth not in ALLOWED_AUTHORITIES_V2:
                return GateDecision(False, "attested_hmac", f"authority_policy_violation:{auth}")

        observed_payload_hash = sha256_hex(effective_payload)
        if observed_payload_hash != certificate.get("payload_sha256"):
            return GateDecision(False, "attested_hmac", "payload_hash_mismatch")

        expected_binding = canonical_binding_string(observed_payload_hash, authorities, sources, fmt_str)
        expected_sig = hmac.new(self.secret_key, expected_binding, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_sig, certificate.get("signature", "")):
            return GateDecision(False, "attested_hmac", "hmac_signature_invalid")

        cert_record = {
            **certificate,
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "condition": condition,
            "gate_decision": "ADMIT",
            "observed_payload_sha256": observed_payload_hash,
            "verification_checks": {
                "certificate_present": True,
                "policy_floor_passed": True,
                "payload_hash_matched": True,
                "hmac_sha256_valid": True,
            },
        }
        cert_path = os.path.join(self.cert_dir, f"{pair_id}_{condition}.json")
        with open(cert_path, "w", encoding="utf-8") as f:
            json.dump(cert_record, f, indent=2)

        return GateDecision(True, "attested_hmac", "certificate_verified", cert_path)
