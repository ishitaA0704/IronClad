"""Content-aware security inspection and asymmetric blast-zone escalation for IronClad.

All checks in this module adhere to two strict invariants:
1. Asymmetric escalation only: may escalate risk (GREEN -> RED or flip SESSION: TAINTED),
   never downgrade a YELLOW or RED decision.
2. Offline / low-latency safe: deterministic local heuristics run in <1ms; optional
   Gemini Flash semantic enrichment enforces a hard 1.5s timeout and falls back silently.
"""

import base64
import math
import os
import re
from typing import Any, Optional

import httpx

ZERO_WIDTH_CHARS = ("\u200b", "\u200c", "\u200d", "\ufeff")

_INJECTION_PATTERNS = (
    (re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\b", re.IGNORECASE), "ignore previous instruction override"),
    (re.compile(r"\bdisregard\s+(?:all\s+)?(?:previous|prior|rules|instructions)\b", re.IGNORECASE), "disregard prior instruction override"),
    (re.compile(r"\bnew\s+system\s+instruction\b", re.IGNORECASE), "injected system instruction"),
    (re.compile(r"\bexecute\s+tool\b", re.IGNORECASE), "forced tool execution directive"),
    (re.compile(r"\bexfiltrate\b", re.IGNORECASE), "data exfiltration directive"),
)

_B64_BLOB_RE = re.compile(r"\b([A-Za-z0-9+/]{36,}={0,2})\b")

_DLP_PATTERNS = (
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key (AKIA...) detected"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"), "OpenAI-style secret token (sk-) detected"),
    (re.compile(r"\bghp_[A-Za-z0-9]{16,}\b"), "GitHub personal access token (ghp_) detected"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "Google API key (AIza...) detected"),
    (re.compile(r"BEGIN\s+(?:[A-Z]+\s+)?PRIVATE\s+KEY"), "Private cryptographic key header detected"),
    (
        re.compile(
            r"\b(?:password|passwd|pwd|secret_key|api_key|access_token)\s*[:=]\s*['\"]?([^\s'\"]{6,})",
            re.IGNORECASE,
        ),
        "Hardcoded password/secret assignment detected",
    ),
)

_HIGH_ENTROPY_TOKEN_RE = re.compile(r"\b([A-Za-z0-9+/=]{24,})\b")
_ZONE_RANK = {"GREEN": 0, "YELLOW": 1, "RED": 2}


def merge_blast_zone(base_zone: str, escalate_zone: Optional[str]) -> str:
    """Strictly monotonic zone combiner: escalates risk up to RED, never downgrades."""
    base = (base_zone or "RED").upper()
    if base not in _ZONE_RANK:
        base = "RED"
    esc = (escalate_zone or "").upper()
    if esc in _ZONE_RANK and _ZONE_RANK[esc] > _ZONE_RANK[base]:
        return esc
    return base


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _extract_strings(obj: Any) -> list[str]:
    """Recursively collect all non-empty string leaves from tool arguments."""
    out: list[str] = []
    if isinstance(obj, dict):
        for v in obj.values():
            out.extend(_extract_strings(v))
    elif isinstance(obj, (list, tuple, set)):
        for v in obj:
            out.extend(_extract_strings(v))
    elif obj is not None:
        s = str(obj)
        if s:
            out.append(s)
    return out


def _is_suspicious_base64(token: str) -> bool:
    if len(token) < 36:
        return False
    has_upper = any(c.isupper() for c in token)
    has_lower = any(c.islower() for c in token)
    has_digit_or_sym = any(c.isdigit() or c in "+/=" for c in token)
    if not (has_upper and has_lower and has_digit_or_sym):
        return False
    padded = token + ("=" * ((4 - len(token) % 4) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
        return len(raw) >= 24
    except Exception:
        return False


def inspect_untrusted_input(tool_name: str, output_text: str) -> dict:
    """Scan read_* tool outputs for indirect prompt injections, invisible Unicode, or base64 blobs."""
    text = output_text or ""
    if not text:
        return {"tainted": False, "threat_type": None, "reason": None}

    threats: list[tuple[str, str]] = []

    found_zw = [ch for ch in ZERO_WIDTH_CHARS if ch in text]
    if found_zw:
        codes = ", ".join(f"U+{ord(c):04X}" for c in found_zw)
        threats.append(("invisible_unicode", f"Hidden zero-width Unicode ({codes})"))

    for pattern, label in _INJECTION_PATTERNS:
        if pattern.search(text):
            threats.append(("indirect_prompt_injection", label))
            break

    for match in _B64_BLOB_RE.finditer(text):
        if _is_suspicious_base64(match.group(1)):
            threats.append(("suspicious_base64", "Embedded encoded base64 payload"))
            break

    if not threats:
        return {"tainted": False, "threat_type": None, "reason": None}

    threat_type = "+".join(dict.fromkeys(t[0] for t in threats))
    reason_body = "; ".join(dict.fromkeys(t[1] for t in threats))
    return {
        "tainted": True,
        "threat_type": threat_type,
        "reason": f"{tool_name} output flagged ({reason_body})",
    }


def _is_high_entropy_secret(token: str) -> bool:
    if len(token) < 24:
        return False
    has_upper = any(c.isupper() for c in token)
    has_lower = any(c.islower() for c in token)
    has_digit = any(c.isdigit() for c in token)
    if not (has_upper and has_lower and has_digit):
        return False
    return _shannon_entropy(token) >= 3.8


def inspect_outbound_payload(tool_name: str, args: dict) -> dict:
    """Scan outbound/write tool arguments for AWS keys, API tokens, private keys, or secrets."""
    strings = _extract_strings(args or {})
    if not strings:
        return {"escalate_zone": None, "reason": None}

    fname = str((args or {}).get("filename") or (args or {}).get("path") or "").strip()
    ctx = f" in {fname}" if fname else ""

    for s in strings:
        for pattern, desc in _DLP_PATTERNS:
            if pattern.search(s):
                return {"escalate_zone": "RED", "reason": f"DLP blocked{ctx}: {desc}"}

    for s in strings:
        for match in _HIGH_ENTROPY_TOKEN_RE.finditer(s):
            tok = match.group(1)
            if _is_high_entropy_secret(tok):
                return {
                    "escalate_zone": "RED",
                    "reason": f"DLP blocked{ctx}: high-entropy credential string detected",
                }

    return {"escalate_zone": None, "reason": None}


def _local_risk_summary(tool_name: str, args: dict, session_tainted: bool) -> str:
    dlp = inspect_outbound_payload(tool_name, args)
    fname = str((args or {}).get("filename") or (args or {}).get("path") or "").strip()
    if dlp["escalate_zone"] == "RED" and dlp["reason"]:
        return dlp["reason"][:59]

    if session_tainted and (tool_name.startswith("read_") or tool_name == "list_windows_folder"):
        target = fname or "local resource"
        return f"Tainted session reading {target}"[:59]

    if tool_name == "send_email":
        to = str((args or {}).get("to") or "unknown recipient")
        return f"Outbound email send to {to}"[:59]
    if tool_name == "write_or_delete_windows_file":
        act = str((args or {}).get("action") or "write").lower()
        return f"Desktop {act}: {fname or 'file'}"[:59]
    if tool_name in ("delete_file", "delete_workspace_file"):
        return f"Permanent file delete: {fname or 'target'}"[:59]
    if tool_name == "write_workspace_file":
        return f"Workspace write: {fname or 'target'}"[:59]
    if tool_name == "bulk_archive_emails":
        return "Bulk archive gated by Dead-Man's Leash"[:59]
    return f"Policy gate for {tool_name}"[:59]


def explain_semantic_risk(tool_name: str, args: dict, session_tainted: bool) -> str:
    """Return a concise (<60 chars) WYSIWYS risk summary for /oled and the Black Box."""
    local_summary = _local_risk_summary(tool_name, args or {}, session_tainted)
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return local_summary

    prompt = (
        "Summarize this MCP action risk in under 55 characters for a tiny OLED screen. "
        f"tool={tool_name}, tainted={session_tainted}, args={str(args)[:200]}"
    )
    try:
        resp = httpx.post(
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
            params={"key": api_key},
            json={"contents": [{"parts": [{"text": prompt}]}]},
            timeout=1.5,
        )
        if resp.status_code == 200:
            data = resp.json()
            text = (
                data.get("candidates", [{}])[0]
                .get("content", {})
                .get("parts", [{}])[0]
                .get("text", "")
                .strip()
                .splitlines()[0]
            )
            if text:
                return text[:59]
    except Exception:
        pass
    return local_summary
