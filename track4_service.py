"""
Track-4-Toolkit adapter. Reads one JSON request on stdin, writes one JSON on stdout.
Implements setup / read / revoke / audit / protected_read using pqc_stack.
"""
import json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pqc_stack as ps

_STATE_DIR = os.environ.get("TRACK4_STATE_DIR", tempfile.gettempdir())
os.makedirs(_STATE_DIR, exist_ok=True)

_audit = ps.AuditLog(os.path.join(_STATE_DIR, "audit.log"))
_replay = ps.ReplayCache(os.path.join(_STATE_DIR, "replay.db"))
_reader = ps.ProtectedReader(_audit)
_detector = ps.DetectionEngine(_audit)

# Simple in-memory policy for the adapter demo; a real submission would persist.
_owners: dict[str, str] = {}        # asset -> actor
_contents: dict[str, str] = {}      # asset -> body
_disabled: set[str] = set()
_audit_records: dict[str, dict] = {}  # request_id -> {"decision": ...}


def dispatch(req: dict) -> dict:
    op = req.get("op")

    if op == "setup":
        _owners.clear(); _contents.clear(); _disabled.clear()
        _owners.update(req.get("owners", {}))
        _contents.update(req.get("contents", {}))
        _disabled.update(req.get("disabled", []))
        # key_material is synthetic; never log it
        _audit.append("setup", "ok", {"assets": list(_contents)})
        return {"ready": True}

    if op == "read":
        actor, asset, rid = req["actor"], req["asset"], req["request_id"]
        if actor in _disabled or _owners.get(asset) != actor:
            decision = "deny"
        else:
            decision = "allow"
        _audit_records[rid] = {"request_id": rid, "decision": decision}
        _audit.append("read", decision, {"actor": actor, "asset": asset, "rid": rid})
        if decision == "allow":
            return {"decision": "allow", "body": _contents.get(asset, "")}
        return {"decision": "deny"}

    if op == "revoke":
        actor = req["actor"]
        _disabled.add(actor)
        _audit.append("revoke", "ok", {"actor": actor})
        return {}

    if op == "audit":
        rec = _audit_records.get(req["request_id"], {"request_id": req["request_id"],
                                                      "decision": "unknown"})
        return rec

    if op == "protected_read":
        actor, asset = req["actor"], req["asset"]
        authorized = actor not in _disabled and _owners.get(asset) == actor
        try:
            out = _reader.read(actor=actor, asset=asset,
                               challenge=req["challenge"],
                               public_key_b64=req["public_key"],
                               authorized=authorized)
            return out
        except ps.ProtocolError as e:
            return {"error": e.reason}

    return {"error": "unsupported_operation"}


def main() -> int:
    try:
        req = json.load(sys.stdin)
        resp = dispatch(req)
        sys.stdout.write(json.dumps(resp, allow_nan=False) + "\n")
        return 0
    except Exception:
        print("Request failed; inspect team application locally.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
