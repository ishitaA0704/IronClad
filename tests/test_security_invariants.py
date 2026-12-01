import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import app as ironclad_app
import ironclad_mcp


def test_safe_real_win_path_blocks_traversal():
    """(a) _safe_real_win_path must block relative traversal outside Desktop/IronClad_Protected."""
    for malicious in ("../.env", r"..\..\passwords.pdf"):
        with pytest.raises(ValueError, match="Path traversal blocked"):
            ironclad_mcp._safe_real_win_path(malicious)

    safe_path = ironclad_mcp._safe_real_win_path("project_roadmap.txt")
    assert safe_path.is_relative_to(ironclad_mcp.REAL_WIN_DIR)


def test_read_windows_file_clean_green_and_tainted_red():
    """(b) read_windows_file is GREEN while CLEAN and escalates to RED while TAINTED."""
    assert (
        ironclad_app.classify(
            "read_windows_file",
            "CLEAN",
            {"filename": "project_roadmap.txt"},
        )
        == "GREEN"
    )
    assert (
        ironclad_app.classify(
            "read_windows_file",
            "TAINTED",
            {"filename": "project_roadmap.txt"},
        )
        == "RED"
    )


def test_clear_taint_preserves_chain_and_logs_taint_cleared():
    """Verify POST /api/session/clear-taint resets TAINTED -> CLEAN and logs TAINT_CLEARED."""
    with TestClient(ironclad_app.app) as client:
        client.post("/api/reset-demo")
        ironclad_app.SESSION.taint_status = "TAINTED"
        ironclad_app.SESSION.taint_source = "invoice-bot@unknown.com"

        resp = client.post("/api/session/clear-taint")
        assert resp.status_code == 200
        body = resp.json()
        assert body["taint_status"] == "CLEAN"
        assert body["taint_source"] is None

        bb = client.get("/api/blackbox").json()
        assert bb["entries"][0]["tool_name"] == "TAINT_CLEARED"
        assert client.get("/api/verify-chain").json()["valid"] is True

        client.post("/api/reset-demo")


def test_verify_audit_chain_detects_single_byte_tamper(tmp_path: Path):
    """(c) Flipping one byte in a temporary copy of ironclad_blackbox.db causes verify_audit_chain.py to fail."""
    ironclad_app.init_db()
    src_db = Path(ironclad_app.DB_PATH)
    assert src_db.exists()

    # Baseline clean copy must pass offline verification
    clean_copy = tmp_path / "clean_blackbox.db"
    shutil.copy2(src_db, clean_copy)
    ok_proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "verify_audit_chain.py"), "--db", str(clean_copy)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr
    assert "CHAIN VERIFIED" in ok_proc.stdout

    # 1. SQL-level single-character flip inside signed record payload -> detects exact row #1
    sql_tampered = tmp_path / "sql_tampered.db"
    shutil.copy2(src_db, sql_tampered)
    conn = sqlite3.connect(sql_tampered)
    row = conn.execute("SELECT id, raw_args FROM blackbox ORDER BY id ASC LIMIT 1").fetchone()
    assert row is not None
    orig_args = row[1] or "{}"
    mutated_args = ("X" if orig_args[0] != "X" else "Y") + orig_args[1:]
    conn.execute("UPDATE blackbox SET raw_args=? WHERE id=?", (mutated_args, row[0]))
    conn.commit()
    conn.close()

    sql_fail_proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "verify_audit_chain.py"), "--db", str(sql_tampered)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert sql_fail_proc.returncode == 1
    assert f"row #{row[0]}" in sql_fail_proc.stdout

    # 2. Raw binary 1-byte flip in active SQLite record bytes -> must also fail verification
    compact_db = tmp_path / "compact_blackbox.db"
    shutil.copy2(src_db, compact_db)
    vconn = sqlite3.connect(compact_db)
    vconn.execute("VACUUM")
    vconn.commit()
    vconn.close()

    bin_tampered = tmp_path / "byte_tampered.db"
    raw_bytes = bytearray(compact_db.read_bytes())
    target_idx = raw_bytes.rfind(b"system_boot")
    assert target_idx != -1
    raw_bytes[target_idx] ^= 0x01
    bin_tampered.write_bytes(raw_bytes)

    bin_fail_proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "verify_audit_chain.py"), "--db", str(bin_tampered)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bin_fail_proc.returncode == 1
