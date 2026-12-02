"""1-Click Zero-Terminal Launcher for IronClad Hardware Security Proxy."""

import importlib.util
import json
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
import webbrowser
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
VENV_PYTHON = BASE_DIR / ".venv" / "Scripts" / "python.exe"
DASHBOARD_URL = "http://localhost:8000"
SESSION_PROBE_URL = "http://127.0.0.1:8000/api/session"
REQUIRED_MODULES = ("fastapi", "serial", "mcp", "uvicorn")


def _server_alive(timeout: float = 1.2) -> bool:
    try:
        with urllib.request.urlopen(SESSION_PROBE_URL, timeout=timeout) as resp:
            return resp.status == 200
    except Exception:
        return False


def _missing_modules() -> list[str]:
    return [m for m in REQUIRED_MODULES if importlib.util.find_spec(m) is None]


def _ensure_environment() -> str:
    """Return path to a Python executable that has IronClad's dependencies installed."""
    missing = _missing_modules()
    if not missing:
        return sys.executable

    target_py = str(VENV_PYTHON) if VENV_PYTHON.exists() else None
    if not target_py:
        print(f"[IronClad] Missing packages {missing}. Creating .venv...")
        subprocess.check_call([sys.executable, "-m", "venv", str(BASE_DIR / ".venv")])
        target_py = str(VENV_PYTHON)

    probe = subprocess.run(
        [target_py, "-c", "import fastapi, serial, mcp, uvicorn"],
        capture_output=True,
    )
    if probe.returncode != 0:
        print("[IronClad] Installing Python packages from requirements.txt...")
        subprocess.check_call([target_py, "-m", "pip", "install", "-r", str(BASE_DIR / "requirements.txt")])
    return target_py


def _auto_wire_claude(py_exe: str) -> None:
    try:
        if str(BASE_DIR) not in sys.path:
            sys.path.insert(0, str(BASE_DIR))
        from scripts.install_client import apply_config, default_claude_config_path

        cfg_path = default_claude_config_path()
        existing = {}
        if cfg_path.exists():
            raw = cfg_path.read_text(encoding="utf-8").strip()
            if raw:
                existing = json.loads(raw)
        servers = existing.get("mcpServers") if isinstance(existing, dict) else None
        if isinstance(servers, dict) and "ironclad" in servers:
            return

        written, _, cfg = apply_config(cfg_path, ironclad_url="http://127.0.0.1:8000")
        if isinstance(cfg.get("mcpServers"), dict) and isinstance(cfg["mcpServers"].get("ironclad"), dict):
            cfg["mcpServers"]["ironclad"]["command"] = str(Path(py_exe).resolve())
            written.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        print(f"[IronClad] Auto-configured Claude Desktop -> {written}")
        print("[IronClad] Note: Restart Claude Desktop once if it was already open.")
    except Exception as exc:
        print(f"[IronClad] Warning: Could not auto-configure Claude Desktop ({exc})")


def _open_browser_when_ready() -> None:
    for _ in range(40):
        time.sleep(0.35)
        if _server_alive(timeout=0.8):
            print(f"[IronClad] Opening dashboard -> {DASHBOARD_URL}")
            webbrowser.open(DASHBOARD_URL)
            return


def main() -> int:
    print("==================================================")
    print("  IRONCLAD - 1-Click Hardware Security Launcher")
    print("==================================================")

    if _server_alive():
        print(f"[IronClad] Proxy already running -> opening {DASHBOARD_URL}")
        webbrowser.open(DASHBOARD_URL)
        time.sleep(1.5)
        return 0

    py_exe = _ensure_environment()
    _auto_wire_claude(py_exe)

    threading.Thread(target=_open_browser_when_ready, daemon=True).start()
    print("[IronClad] Starting IronClad proxy (ESP32-C6 USB auto-detect enabled)...")
    print("[IronClad] Keep this window open while using IronClad. Press Ctrl+C to stop.\n")

    proc = subprocess.run([py_exe, str(BASE_DIR / "app.py")], cwd=str(BASE_DIR))
    return proc.returncode


if __name__ == "__main__":
    code = 0
    try:
        code = main()
    except KeyboardInterrupt:
        code = 0
    except Exception:
        traceback.print_exc()
        code = 1
    if code != 0:
        input("\n[IronClad] Exited with an error. Press Enter to close...")
    sys.exit(code)
