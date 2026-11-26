"""
Integration tests for Track-4-Toolkit capabilities:
  * protected_read: ML-KEM-768 encapsulation + HMAC-SHA-256 proof
  * DetectionEngine on practice/events.csv
Run with: pytest tests/attack/test_track4_integration.py -v
"""
import base64, csv, hashlib, hmac, json, os, sys, tempfile
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

import pqc_stack as ps
from pqcrypto.kem.ml_kem768 import generate_keypair as kem_kp, decrypt as kem_dec

PRACTICE_EVENTS = os.path.join(os.path.dirname(__file__), "..", "..",
                               "practice", "events.csv")


# ======================================================================================
# protected_read
# ======================================================================================
def test_protected_read_proof_binds_challenge(tmp_path):
    audit = ps.AuditLog(str(tmp_path / "audit.log"))
    reader = ps.ProtectedReader(audit)
    pk, sk = kem_kp()
    pk_b64 = base64.b64encode(bytes(pk)).decode()

    out = reader.read(actor="alice", asset="brief", challenge="fresh-nonce-123",
                      public_key_b64=pk_b64, authorized=True)

    ct = base64.b64decode(out["ciphertext"])
    ss = kem_dec(bytes(sk), ct)
    expected = hmac.new(ss, b"fresh-nonce-123", hashlib.sha256).hexdigest()
    assert hmac.compare_digest(out["proof"], expected)
    assert audit.verify()


def test_protected_read_denies_after_revoke(tmp_path):
    audit = ps.AuditLog(str(tmp_path / "audit.log"))
    reader = ps.ProtectedReader(audit)
    pk, _ = kem_kp()
    pk_b64 = base64.b64encode(bytes(pk)).decode()

    with pytest.raises(ps.ProtocolError) as ei:
        reader.read(actor="alice", asset="brief", challenge="c",
                    public_key_b64=pk_b64, authorized=False)
    assert ei.value.reason == "access_denied"
    # audit log should contain protected_read_denied
    raw = open(audit.path, "rb").read()
    assert b"protected_read_denied" in raw


def test_protected_read_rejects_wrong_key_length(tmp_path):
    audit = ps.AuditLog(str(tmp_path / "audit.log"))
    reader = ps.ProtectedReader(audit)
    with pytest.raises(ps.ProtocolError) as ei:
        reader.read(actor="a", asset="b", challenge="c",
                    public_key_b64=base64.b64encode(b"\x00" * 10).decode(),
                    authorized=True)
    assert ei.value.reason == "protected_read_failed"


# ======================================================================================
# DetectionEngine on practice data
# ======================================================================================
@pytest.fixture
def practice_events():
    if not os.path.exists(PRACTICE_EVENTS):
        pytest.skip("practice/events.csv not present; clone Track-4-Toolkit alongside")
    return ps.DetectionEngine.parse_csv(PRACTICE_EVENTS)


def test_detection_flags_unapproved_role_change(tmp_path, practice_events):
    audit = ps.AuditLog(str(tmp_path / "audit.log"))
    det = ps.DetectionEngine(audit)
    alerts = det.analyse(practice_events)
    reasons = {a["alert"] for a in alerts}
    assert "unapproved_role_change" in reasons
    # evt-008 is the canonical unapproved viewer->operator change
    assert any(a["event_id"] == "evt-008" for a in alerts)
    assert audit.verify()


def test_detection_flags_lateral_movement(tmp_path, practice_events):
    audit = ps.AuditLog(str(tmp_path / "audit.log"))
    det = ps.DetectionEngine(audit)
    alerts = det.analyse(practice_events)
    assert any(a["alert"] == "lateral_movement" and a["actor"] == "svc-report-worker"
               for a in alerts)


def test_detection_flags_replay(tmp_path, practice_events):
    audit = ps.AuditLog(str(tmp_path / "audit.log"))
    det = ps.DetectionEngine(audit)
    det.analyse(practice_events)
    # run the same stream again — duplicate event_ids should trigger replay
    alerts = det.analyse(practice_events)
    assert any(a["alert"] == "replay_detected" for a in alerts)


def test_detection_does_not_flag_approved_change(tmp_path, practice_events):
    audit = ps.AuditLog(str(tmp_path / "audit.log"))
    det = ps.DetectionEngine(audit)
    alerts = det.analyse(practice_events)
    # evt-004 is an approved role change (change-100) and must not be flagged
    assert not any(a["event_id"] == "evt-004" and a["alert"] == "unapproved_role_change"
                   for a in alerts)
