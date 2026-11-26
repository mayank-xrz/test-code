"""
Trust-but-Verify PQC Hybrid Envelope Stack + Track-4-Toolkit integration.

Adds:
  * ProtectedReader  — toolkit protected_read (ML-KEM-768 + HMAC-SHA-256 proof)
  * DetectionEngine  — event-stream detection for practice/events.csv patterns
  * All prior stack: hybrid KEM, ML-DSA-65, AES-256-GCM, HKDF, replay cache,
    chunking, resumption, SHA-256 audit chain.

Only vetted libraries: cryptography, pqcrypto (or liboqs-python), hashlib, hmac.
No custom crypto. No secrets in logs. Hash-chain format unchanged.
"""
from __future__ import annotations

import base64, hashlib, hmac, json, os, re, sqlite3, threading, time
from dataclasses import dataclass
from typing import Any, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidTag

# ... [PQC backend imports identical to previous answer] ...
try:
    from pqcrypto.kem.ml_kem768 import (
        generate_keypair as _kem_kp, encrypt as _kem_enc, decrypt as _kem_dec)
    from pqcrypto.sign.ml_dsa65 import (
        generate_keypair as _sig_kp, sign as _sig_sign, verify as _sig_verify)
    PQ_BACKEND = "pqcrypto"
except Exception:
    # liboqs fallback — identical to previous answer
    ...

# ... [ProtocolError, sha256 helpers, sanitize, _wipe identical] ...

# --------------------------------------------------------------------------------------
# ProtectedReader — Track-4-Toolkit protected_read contract
# --------------------------------------------------------------------------------------
class ProtectedReader:
    """
    Implements the toolkit's protected_read semantics:
      - input:  actor, asset, challenge, public_key (base64 raw ML-KEM-768)
      - gate:   caller-supplied authorization predicate
      - output: ciphertext (base64 ML-KEM-768 ct), proof (hex HMAC-SHA-256)
    The HMAC key is the KEM shared secret; message is the UTF-8 challenge.
    """

    def __init__(self, audit: "AuditLog"):
        self.audit = audit

    @staticmethod
    def _verify_public_key(pk_b64: str) -> bytes:
        raw = base64.b64decode(pk_b64)
        # ML-KEM-768 public key is 1184 bytes in the FIPS 203 encoding
        if len(raw) != 1184:
            raise ProtocolError("protected_read_failed", "invalid ML-KEM-768 public key length")
        return raw

    def read(self, *, actor: str, asset: str, challenge: str,
             public_key_b64: str, authorized: bool) -> dict:
        if not authorized:
            self.audit.append("protected_read_denied", "access_denied",
                              {"actor": actor, "asset": asset})
            raise ProtocolError("access_denied")

        pk = self._verify_public_key(public_key_b64)
        ct, ss = _kem_enc(pk)                       # (bytes, bytes)
        proof = hmac.new(ss, challenge.encode("utf-8"), hashlib.sha256).hexdigest()
        self.audit.append("protected_read_ok", "ok",
                          {"actor": actor, "asset": asset, "challenge_len": len(challenge)})
        return {"ciphertext": base64.b64encode(ct).decode(), "proof": proof}


# --------------------------------------------------------------------------------------
# DetectionEngine — process practice/events.csv patterns
# --------------------------------------------------------------------------------------
@dataclass
class Event:
    event_id: str
    event_time: str
    received_time: str
    clock_offset_ms: int
    actor: str
    source_service: str
    target_service: str
    action: str
    role_before: str
    role_after: str
    outcome: str
    approval_id: str
    session_id: str
    correlation_id: str


class DetectionEngine:
    """
    Rule-based detector for the toolkit's practice data.

    Flags:
      * unapproved_role_change — role changed with empty approval_id
      * lateral_movement     — actor has >=2 denies across >=2 distinct target services
      * replay               — duplicate request_id / event_id in audit stream
    """

    def __init__(self, audit: "AuditLog"):
        self.audit = audit
        self._seen_request_ids: set[str] = set()

    @staticmethod
    def parse_csv(path: str) -> list[Event]:
        import csv
        out = []
        with open(path, newline="") as f:
            for row in csv.DictReader(f):
                out.append(Event(
                    event_id=row["event_id"], event_time=row["event_time_utc"],
                    received_time=row["received_time_utc"],
                    clock_offset_ms=int(row["source_clock_offset_ms"]),
                    actor=row["actor"], source_service=row["source_service"],
                    target_service=row["target_service"], action=row["action"],
                    role_before=row["role_before"], role_after=row["role_after"],
                    outcome=row["outcome"], approval_id=row["approval_id"],
                    session_id=row["session_id"], correlation_id=row["correlation_id"]))
        return out

    def analyse(self, events: list[Event]) -> list[dict]:
        alerts: list[dict] = []
        denies_by_actor: dict[str, set[str]] = {}

        for e in events:
            # replay
            if e.event_id in self._seen_request_ids:
                alerts.append(self._alert("replay_detected", e, "duplicate event_id"))
            self._seen_request_ids.add(e.event_id)

            # unapproved role change
            if e.action == "role_change" and not e.approval_id:
                alerts.append(self._alert("unapproved_role_change", e,
                                          f"{e.role_before} -> {e.role_after} without approval"))

            # lateral movement evidence collection
            if e.outcome == "deny":
                denies_by_actor.setdefault(e.actor, set()).add(e.target_service)

        # lateral movement: >=2 denies across >=2 distinct services
        for actor, targets in denies_by_actor.items():
            if len(targets) >= 2:
                for e in events:
                    if e.actor == actor and e.outcome == "deny":
                        alerts.append(self._alert("lateral_movement", e,
                                                  f"actor {actor} denied on {sorted(targets)}"))
                        break

        for a in alerts:
            self.audit.append("detection_alert", a["alert"], a)
        return alerts

    @staticmethod
    def _alert(name: str, e: Event, detail: str) -> dict:
        return {"alert": name, "event_id": e.event_id, "actor": e.actor,
                "detail": detail, "correlation_id": e.correlation_id}


# ... [AuditLog, ReplayCache, EnvelopeReceiver, Reassembler, ResumptionManager identical] ...
