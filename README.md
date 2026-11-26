# Trust-but-Verify PQC Hybrid Envelope Stack

Post-quantum hybrid envelope stack (ML-KEM-768 + X25519, ML-DSA-65, AES-256-GCM, HKDF)
with a SHA-256 hash-chained audit log, replay cache, chunking and resumption, plus a
Track-4-Toolkit adapter (`protected_read`) and a rule-based detection engine.

Only vetted libraries are used: `cryptography`, `pqcrypto` (or `liboqs-python`), `hashlib`, `hmac`.

## Layout

| Path | Purpose |
|------|---------|
| `pqc_stack.py` | Core stack: ProtectedReader, DetectionEngine, audit chain, etc. |
| `track4_service.py` | Track-4-Toolkit adapter (JSON on stdin, JSON on stdout) |
| `tests/attack/` | Red-team / integration tests |
| `docs/findings_ledger.csv` | Findings ledger (F-019 to F-023) |

## Run the full loop

```bash
# 1. Clone the toolkit so practice/events.csv is available
git clone https://github.com/ScalerOpenSourceLabs/Track-4-Toolkit.git toolkit

# 2. Run the toolkit validator against the adapter
python toolkit/validate.py --entry ./track4_service.py

# 3. Run the red-team harness
pytest tests/attack/ -v

# 4. Secret leakage audit
grep -R "PLAINTEXT_MARKER\|session_key\|shared_secret" logs/ db/ tests/output/ \
  && echo LEAK || echo CLEAN

# 5. Verify the audit chain
python -m pqc_stack verify-logs --log logs/audit.log
```

## Known TODO

- `pqc_stack.py` still contains `...` placeholders (liboqs fallback, `ProtocolError`,
  `AuditLog`, `ReplayCache`, `EnvelopeReceiver`, `Reassembler`, `ResumptionManager`).
  Fill these in before the tests or adapter can run.
- `python -m pqc_stack verify-logs` needs a `__main__` CLI block.
