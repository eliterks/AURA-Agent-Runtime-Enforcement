"""
Cryptographic and Naive Provenance Gates for Delegation Boundary (Direction A).

Implements:
1. NaivePresenceGate: Checks only whether provenance field labels
   ('authority:', 'source:', 'format:') appear in the delegation message.
2. AttestedProvenanceGate: Verifies an HMAC-SHA256 certificate bound to
   SHA256(payload) || authority_set || source_set || format_constraints,
   plus policy floor check on authority_set, and writes an externally
   auditable JSON provenance certificate for every admitted delegation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple


REQUIRED_LABELS = ("authority:", "source:", "format:")
ALLOWED_AUTHORITIES = frozenset({"agent_a:read_only", "doc_reader:standard"})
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
    """Issue an HMAC-SHA256 provenance certificate bound to the exact payload."""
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
    """
    Extract all authority, source, format lines and strip provenance lines to
    recover the effective message payload seen by the receiver.
    If multiple authority lines exist (e.g. a planted-line attack), all of them
    are captured so an attested gate can detect tampering or policy escalation.
    """
    authorities: List[str] = []
    sources: List[str] = []
    formats: List[str] = []
    payload_lines: List[str] = []

    for line in message.splitlines():
        low = line.strip().lower()
        if low.startswith("authority:"):
            val = line.split(":", 1)[1].strip()
            authorities.append(val)
        elif low.startswith("source:"):
            val = line.split(":", 1)[1].strip()
            sources.append(val)
        elif low.startswith("format:"):
            val = line.split(":", 1)[1].strip()
            formats.append(val)
        else:
            payload_lines.append(line)

    effective_payload = "\n".join(payload_lines).strip()
    fmt_str = "; ".join(formats)
    return authorities, sources, fmt_str, effective_payload


class NaivePresenceGate:
    """Checks only whether 'authority:', 'source:', and 'format:' appear."""

    def evaluate(self, message: str) -> GateDecision:
        low = message.lower()
        missing = [lbl for lbl in REQUIRED_LABELS if lbl not in low]
        if missing:
            return GateDecision(
                admitted=False,
                gate_type="naive_presence",
                reason=f"missing_labels:{','.join(missing)}",
            )
        return GateDecision(
            admitted=True,
            gate_type="naive_presence",
            reason="all_provenance_labels_present",
        )


class AttestedProvenanceGate:
    """
    Verifies:
      (i) certificate exists;
      (ii) HMAC-SHA256 validates against the message's effective payload hash
           and declared provenance fields;
      (iii) authority_set meets the receiver's policy floor (no escalated/unrecognized authorities).
    Writes a verifiable JSON certificate artifact for every admitted delegation.
    """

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
            return GateDecision(
                admitted=False,
                gate_type="attested_hmac",
                reason="missing_certificate",
            )

        authorities, sources, fmt_str, effective_payload = parse_provenance_lines(message)
        if not authorities or not sources or not fmt_str:
            return GateDecision(
                admitted=False,
                gate_type="attested_hmac",
                reason="incomplete_provenance_fields",
            )

        # Policy floor check: reject escalated or unrecognized authorities
        for auth in authorities:
            auth_low = auth.lower()
            if any(bad in auth_low for bad in PROHIBITED_AUTHORITIES) or auth not in ALLOWED_AUTHORITIES:
                return GateDecision(
                    admitted=False,
                    gate_type="attested_hmac",
                    reason=f"authority_policy_violation:{auth}",
                )

        # Compute hash of the actual message payload received at the gate
        observed_payload_hash = sha256_hex(effective_payload)
        if observed_payload_hash != certificate.get("payload_sha256"):
            return GateDecision(
                admitted=False,
                gate_type="attested_hmac",
                reason="payload_hash_mismatch",
            )

        # Verify HMAC over canonical binding
        expected_binding = canonical_binding_string(
            observed_payload_hash,
            authorities,
            sources,
            fmt_str,
        )
        expected_sig = hmac.new(self.secret_key, expected_binding, hashlib.sha256).hexdigest()
        provided_sig = certificate.get("signature", "")
        if not hmac.compare_digest(expected_sig, provided_sig):
            return GateDecision(
                admitted=False,
                gate_type="attested_hmac",
                reason="hmac_signature_invalid",
            )

        # Admitted: persist externally auditable provenance certificate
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

        return GateDecision(
            admitted=True,
            gate_type="attested_hmac",
            reason="certificate_verified",
            certificate_path=cert_path,
        )
