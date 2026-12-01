"""Standalone read-only offline verifier for IronClad's SQLite Black Box chain."""

import argparse
import base64
import hashlib
import sqlite3
import sys
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB = BASE_DIR / "ironclad_blackbox.db"
DEFAULT_KEY = BASE_DIR / "ironclad_enclave_key.pem"


def _row_hash(prev: str, ts: str, tool: str, args: str, zone: str, taint: str) -> str:
    return hashlib.sha256(f"{prev}|{ts}|{tool}|{args}|{zone}|{taint}".encode()).hexdigest()


def _load_pubkey(key_path: Optional[Path]):
    if key_path is None or not key_path.exists():
        return None
    pem = key_path.read_bytes()
    if b"PUBLIC KEY" in pem and b"PRIVATE KEY" not in pem:
        return serialization.load_pem_public_key(pem)
    priv = serialization.load_pem_private_key(pem, password=None)
    return priv.public_key()


def _detect_audit_table(conn: sqlite3.Connection) -> str:
    tables = {
        r[0]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    for candidate in ("blackbox", "audit_log"):
        if candidate in tables:
            return candidate
    raise ValueError("No 'blackbox' or 'audit_log' table found in database")


def verify_audit_db(db_path: Path, key_path: Optional[Path] = None) -> dict:
    """Verify hash chaining and ECDSA P-256 signatures in read-only mode."""
    if not db_path.exists():
        return {
            "valid": False,
            "total": 0,
            "hw_signed": 0,
            "ecdsa_verified": 0,
            "genesis_hash": None,
            "head_hash": None,
            "broken_at": None,
            "message": f"Database file not found: {db_path}",
        }

    resolved_key = key_path
    if resolved_key is None:
        sibling_key = db_path.parent / "ironclad_enclave_key.pem"
        resolved_key = sibling_key if sibling_key.exists() else DEFAULT_KEY

    try:
        pubkey = _load_pubkey(resolved_key)
    except Exception as exc:
        return {
            "valid": False,
            "total": 0,
            "hw_signed": 0,
            "ecdsa_verified": 0,
            "genesis_hash": None,
            "head_hash": None,
            "broken_at": None,
            "message": f"Failed to load enclave key ({resolved_key}): {exc}",
        }

    conn = None
    try:
        conn = sqlite3.connect(f"file:{db_path.resolve()}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        table = _detect_audit_table(conn)
        rows = conn.execute(f"SELECT * FROM {table} ORDER BY id ASC").fetchall()
    except (sqlite3.Error, ValueError) as exc:
        return {
            "valid": False,
            "total": 0,
            "hw_signed": 0,
            "ecdsa_verified": 0,
            "genesis_hash": None,
            "head_hash": None,
            "broken_at": None,
            "message": f"SQLite read error: {exc}",
        }
    finally:
        if conn is not None:
            conn.close()

    if not rows:
        return {
            "valid": True,
            "total": 0,
            "hw_signed": 0,
            "ecdsa_verified": 0,
            "genesis_hash": "0" * 64,
            "head_hash": "0" * 64,
            "broken_at": None,
            "message": "CHAIN VERIFIED (empty)",
        }

    prev = "0" * 64
    hw_signed = 0
    ecdsa_verified = 0
    genesis_hash = rows[0]["row_hash"]

    for r in rows:
        row_id = r["id"]
        expected = _row_hash(
            r["prev_hash"],
            r["timestamp"],
            r["tool_name"],
            r["raw_args"],
            r["blast_zone"],
            r["taint_status"],
        )
        if expected != r["row_hash"]:
            return {
                "valid": False,
                "total": len(rows),
                "hw_signed": hw_signed,
                "ecdsa_verified": ecdsa_verified,
                "genesis_hash": genesis_hash,
                "head_hash": rows[-1]["row_hash"],
                "broken_at": row_id,
                "message": f"TAMPER DETECTED at row #{row_id}: row_hash mismatch",
            }
        if r["prev_hash"] != prev:
            return {
                "valid": False,
                "total": len(rows),
                "hw_signed": hw_signed,
                "ecdsa_verified": ecdsa_verified,
                "genesis_hash": genesis_hash,
                "head_hash": rows[-1]["row_hash"],
                "broken_at": row_id,
                "message": f"TAMPER DETECTED at row #{row_id}: prev_hash link broken",
            }

        sig_b64 = r["ecdsa_signature"] if "ecdsa_signature" in r.keys() else ""
        if sig_b64:
            if pubkey is None:
                return {
                    "valid": False,
                    "total": len(rows),
                    "hw_signed": hw_signed,
                    "ecdsa_verified": ecdsa_verified,
                    "genesis_hash": genesis_hash,
                    "head_hash": rows[-1]["row_hash"],
                    "broken_at": row_id,
                    "message": f"TAMPER DETECTED at row #{row_id}: missing enclave public key for ECDSA verification",
                }
            sign_payload = (
                f"{r['prev_hash']}|{r['timestamp']}|{r['tool_name']}|"
                f"{r['raw_args']}|{r['blast_zone']}|{r['taint_status']}|{r['row_hash']}"
            ).encode()
            try:
                pubkey.verify(base64.b64decode(sig_b64), sign_payload, ec.ECDSA(hashes.SHA256()))
                ecdsa_verified += 1
            except Exception:
                return {
                    "valid": False,
                    "total": len(rows),
                    "hw_signed": hw_signed,
                    "ecdsa_verified": ecdsa_verified,
                    "genesis_hash": genesis_hash,
                    "head_hash": rows[-1]["row_hash"],
                    "broken_at": row_id,
                    "message": f"TAMPER DETECTED at row #{row_id}: ECDSA P-256 signature invalid",
                }

        tier = r["signer_tier"] if "signer_tier" in r.keys() else ""
        hw_sig = r["hw_sig"] if "hw_sig" in r.keys() else ""
        if tier == "HARDWARE_P256" or bool(hw_sig):
            hw_signed += 1

        prev = r["row_hash"]

    return {
        "valid": True,
        "total": len(rows),
        "hw_signed": hw_signed,
        "ecdsa_verified": ecdsa_verified,
        "genesis_hash": genesis_hash,
        "head_hash": rows[-1]["row_hash"],
        "broken_at": None,
        "message": "CHAIN VERIFIED",
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify IronClad SQLite Black Box SHA-256 hash chain and ECDSA P-256 signatures."
    )
    parser.add_argument(
        "--db",
        default=str(DEFAULT_DB),
        help="Path to SQLite Black Box database (default: ./ironclad_blackbox.db).",
    )
    parser.add_argument(
        "--key",
        default=None,
        help="Optional path to PEM enclave key for ECDSA P-256 verification.",
    )
    args = parser.parse_args(argv)

    db_path = Path(args.db)
    key_path = Path(args.key) if args.key else None
    report = verify_audit_db(db_path, key_path=key_path)

    print("IronClad Offline Black-Box Audit Verifier")
    print(f"  Database         : {db_path}")
    print(f"  Records Checked  : {report['total']}")
    print(f"  ECDSA Verified   : {report['ecdsa_verified']}")
    print(f"  Hardware Signed  : {report['hw_signed']}")
    print(f"  Genesis Hash     : {report['genesis_hash'] or 'N/A'}")
    print(f"  Head Hash        : {report['head_hash'] or 'N/A'}")
    if report["valid"]:
        print(f"  Result           : {report['message']}")
        return 0
    print(f"  Broken Row ID    : {report['broken_at']}")
    print(f"  Result           : {report['message']}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
