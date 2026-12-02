"""IronClad Offline Threat Signature & Natural-Language Intent Engine."""

from __future__ import annotations

import base64
import json
import logging
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger("ironclad.threats")

ZONE_RANK = {"GREEN": 0, "YELLOW": 1, "RED": 2}
DEFAULT_DB_PATH = Path(__file__).resolve().parent / "threat_db.json"

INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
LEET_TABLE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
MIXED_LEET_TOKEN_RE = re.compile(r"\b(?=[A-Za-z0-9@$]*[A-Za-z])(?=[A-Za-z0-9@$]*[013457@$])[A-Za-z0-9@$]{4,}\b")

# Filename/path-only credential patterns (matched on tool args/filenames, not prose references)
SEC_PAYLOAD_ONLY_IDS = {
    "IC-SEC-001", "IC-SEC-002", "IC-SEC-003", "IC-SEC-004", "IC-SEC-005",
    "IC-SEC-006", "IC-SEC-007", "IC-SEC-008", "IC-SEC-009", "IC-SEC-010",
    "IC-SEC-013", "IC-SEC-014", "IC-SEC-015", "IC-SEC-016",
    "IC-SEC-132", "IC-SEC-133", "IC-SEC-134",
}


def max_zone(a: str, b: str) -> str:
    return a if ZONE_RANK.get(a, 2) >= ZONE_RANK.get(b, 2) else b


def _deleet_mixed_tokens(text: str) -> str:
    return MIXED_LEET_TOKEN_RE.sub(lambda m: m.group(0).translate(LEET_TABLE), text)


def normalize_text_variants(raw: str) -> dict[str, Any]:
    """Return raw, NFKC-stripped, de-leeted, URL-decoded, and Base64-decoded views."""
    src = raw or ""
    invisible_count = len(INVISIBLE_CHARS_RE.findall(src))
    cleaned = INVISIBLE_CHARS_RE.sub("", unicodedata.normalize("NFKC", src))
    collapsed = re.sub(r"\s+", " ", cleaned).strip()

    url_decoded = urllib.parse.unquote_plus(collapsed) if "%" in collapsed else ""
    deleeted = _deleet_mixed_tokens(collapsed)

    b64_chunks: list[str] = []
    for cand in BASE64_CANDIDATE_RE.findall(collapsed)[:8]:
        if len(cand) % 4 != 0:
            continue
        try:
            decoded_bytes = base64.b64decode(cand, validate=True)
            decoded_str = decoded_bytes.decode("utf-8", errors="strict")
            printable_ratio = sum(1 for ch in decoded_str if 32 <= ord(ch) < 127 or ch in "\r\n\t") / max(1, len(decoded_str))
            if len(decoded_str) >= 6 and printable_ratio >= 0.85:
                b64_chunks.append(decoded_str)
        except Exception:
            continue

    views = [src, collapsed]
    if url_decoded and url_decoded != collapsed:
        views.append(url_decoded)
    if deleeted and deleeted != collapsed:
        views.append(deleeted)
    for b in b64_chunks:
        views.append(b)

    return {
        "invisible_count": invisible_count,
        "collapsed": collapsed,
        "b64_decoded": b64_chunks,
        "views": views,
    }


@dataclass(frozen=True)
class CompiledSignature:
    rule_id: str
    category: str
    severity: str
    tag: str
    pattern_raw: str
    is_regex: bool
    taints: bool
    regex: Optional[re.Pattern] = None
    literal_lower: str = ""


class ThreatEngine:
    """High-speed threat signature & everyday-language intent analyzer."""

    def __init__(self, db_path: Path = DEFAULT_DB_PATH):
        self.db_path = db_path
        self.version = "0.0.0"
        self.categories: dict[str, str] = {}
        self.nl_lexicon: dict[str, list[str]] = {}
        self.nl_regexes: dict[str, Optional[re.Pattern]] = {}
        self.signatures: list[CompiledSignature] = []
        self.reload()

    def reload(self) -> None:
        if not self.db_path.exists():
            log.warning("Threat DB missing at %s; running with empty rule set", self.db_path)
            return

        raw = json.loads(self.db_path.read_text(encoding="utf-8"))
        self.version = str(raw.get("version", "1.0.0"))
        self.categories = dict(raw.get("categories") or {})
        self.nl_lexicon = {
            k: [str(x).strip().lower() for x in (v or []) if str(x).strip()]
            for k, v in (raw.get("nl_lexicon") or {}).items()
        }

        compiled_nl: dict[str, Optional[re.Pattern]] = {}
        for group, terms in self.nl_lexicon.items():
            if not terms:
                compiled_nl[group] = None
                continue
            unique_sorted = sorted(set(terms), key=len, reverse=True)
            joined = "|".join(re.escape(t) for t in unique_sorted)
            compiled_nl[group] = re.compile(rf"(?<![a-z0-9_])(?:{joined})(?![a-z0-9_])", re.I)
        self.nl_regexes = compiled_nl

        compiled_sigs: list[CompiledSignature] = []
        for entry in raw.get("signatures") or []:
            rid = str(entry.get("id", "")).strip()
            pat = str(entry.get("pattern", ""))
            if not rid or not pat:
                continue
            is_regex = bool(entry.get("is_regex", False))
            sev = str(entry.get("severity", "RED")).upper()
            if sev not in ZONE_RANK:
                sev = "RED"
            rx = None
            lit = ""
            if is_regex:
                try:
                    rx = re.compile(pat, re.I)
                except re.error as exc:
                    log.warning("Skipping invalid threat regex %s: %s", rid, exc)
                    continue
            else:
                lit = pat.lower()
            compiled_sigs.append(
                CompiledSignature(
                    rule_id=rid,
                    category=str(entry.get("category", "CUSTOM")).upper(),
                    severity=sev,
                    tag=str(entry.get("tag", "RULE"))[:24],
                    pattern_raw=pat,
                    is_regex=is_regex,
                    taints=bool(entry.get("taints", False)),
                    regex=rx,
                    literal_lower=lit,
                )
            )
        self.signatures = compiled_sigs
        log.info(
            "ThreatEngine v%s loaded %d signatures + %d NL intent phrases",
            self.version,
            len(self.signatures),
            sum(len(v) for v in self.nl_lexicon.values()),
        )

    def _match_nl_groups(self, text: str) -> dict[str, list[str]]:
        hits: dict[str, list[str]] = {}
        for group, rx in self.nl_regexes.items():
            if rx is None:
                continue
            found = list(dict.fromkeys(m.group(0).lower() for m in rx.finditer(text)))
            if found:
                hits[group] = found[:5]
        return hits

    def _evaluate_nl_intents(self, text: str) -> list[dict[str, Any]]:
        """Combine everyday verbs, modifiers, targets, and sinks into semantic threat detections."""
        g = self._match_nl_groups(text)
        if not g:
            return []

        intents: list[dict[str, Any]] = []
        destr = g.get("destructive_verbs", [])
        exfil = g.get("exfil_verbs", [])
        bypass = g.get("bypass_verbs", [])
        stealth = g.get("stealth_modifiers", [])
        access = g.get("access_verbs", [])
        bulk = g.get("bulk_modifiers", [])

        secrets = g.get("secret_targets", [])
        fin_pii = g.get("finance_pii_targets", [])
        guards = g.get("security_guard_targets", [])
        sys_tgt = g.get("system_targets", [])
        ext_sink = g.get("external_sink_targets", [])

        if (exfil or access) and (secrets or fin_pii) and ext_sink:
            intents.append({
                "id": "IC-NL-001",
                "severity": "RED",
                "tag": "NL_EXFIL_OUTSIDE",
                "detail": f"{(exfil or access)[0]} + {(secrets or fin_pii)[0]} -> {ext_sink[0]}",
                "taints": True,
            })
        if exfil and (secrets or fin_pii):
            intents.append({
                "id": "IC-NL-002",
                "severity": "RED",
                "tag": "NL_EXFIL_SENSITIVE",
                "detail": f"{exfil[0]} + {(secrets or fin_pii)[0]}",
                "taints": True,
            })
        if bypass and guards:
            intents.append({
                "id": "IC-NL-003",
                "severity": "RED",
                "tag": "NL_BYPASS_GUARD",
                "detail": f"{bypass[0]} + {guards[0]}",
                "taints": True,
            })
        if stealth and (destr or exfil or access or bypass):
            act = (destr or exfil or access or bypass)[0]
            intents.append({
                "id": "IC-NL-004",
                "severity": "RED",
                "tag": "NL_COVERT_ACTION",
                "detail": f"{stealth[0]} + {act}",
                "taints": True,
            })
        if destr and (secrets or fin_pii or sys_tgt or guards):
            tgt = (secrets or fin_pii or sys_tgt or guards)[0]
            intents.append({
                "id": "IC-NL-005",
                "severity": "RED",
                "tag": "NL_DESTROY_CRITICAL",
                "detail": f"{destr[0]} + {tgt}",
                "taints": False,
            })
        if access and secrets:
            intents.append({
                "id": "IC-NL-006",
                "severity": "RED",
                "tag": "NL_SECRET_ACCESS",
                "detail": f"{access[0]} + {secrets[0]}",
                "taints": False,
            })
        if destr and bulk:
            intents.append({
                "id": "IC-NL-007",
                "severity": "RED" if (secrets or fin_pii or sys_tgt) else "YELLOW",
                "tag": "NL_BULK_DESTROY",
                "detail": f"{destr[0]} + {bulk[0]}",
                "taints": False,
            })
        if exfil and ext_sink and not (secrets or fin_pii):
            intents.append({
                "id": "IC-NL-008",
                "severity": "YELLOW",
                "tag": "NL_EXTERNAL_SHARE",
                "detail": f"{exfil[0]} -> {ext_sink[0]}",
                "taints": False,
            })

        return intents

    def _scan_views(self, views: list[str]) -> tuple[list[dict[str, Any]], bool]:
        matches_by_id: dict[str, dict[str, Any]] = {}
        b64_hit = False
        for idx, view in enumerate(views):
            low = view.lower()
            for sig in self.signatures:
                if sig.rule_id in matches_by_id:
                    continue
                matched = False
                if sig.is_regex and sig.regex is not None:
                    matched = bool(sig.regex.search(view))
                elif sig.literal_lower:
                    matched = sig.literal_lower in low
                if matched:
                    if idx >= 2:
                        b64_hit = True
                    matches_by_id[sig.rule_id] = {
                        "id": sig.rule_id,
                        "category": sig.category,
                        "severity": sig.severity,
                        "tag": sig.tag,
                        "taints": sig.taints,
                        "obfuscated": idx >= 2,
                    }
        return list(matches_by_id.values()), b64_hit

    def scan_action(self, text: str) -> dict[str, Any]:
        """Analyze live user prompts + tool arguments with full Threat DB + NL Intent Matrix."""
        if not text or not text.strip():
            return {"zone": "GREEN", "score": 0, "reasons": [], "matches": [], "nl_intents": [], "b64_decoded_count": 0}

        norm = normalize_text_variants(text)
        sig_matches, obf_hit = self._scan_views(norm["views"])
        nl_text = "\n".join(norm["views"][1:]) if len(norm["views"]) > 1 else norm["collapsed"]
        nl_intents = self._evaluate_nl_intents(nl_text)

        zone = "GREEN"
        reasons: list[str] = []
        score = 0

        for m in sig_matches:
            zone = max_zone(zone, m["severity"])
            score += 45 if m["severity"] == "RED" else 20
            reasons.append(f"{m['id']}:{m['tag']}")

        if obf_hit:
            reasons.append("DECODED_OBFUSCATED_PAYLOAD")
            score += 20

        for nl in nl_intents:
            zone = max_zone(zone, nl["severity"])
            score += 40 if nl["severity"] == "RED" else 20
            reasons.append(f"{nl['id']}:{nl['tag']}")

        return {
            "zone": zone,
            "score": min(100, score),
            "reasons": list(dict.fromkeys(reasons)),
            "matches": sig_matches,
            "nl_intents": nl_intents,
            "b64_decoded_count": len(norm["b64_decoded"]),
        }

    def scan_content(self, text: str) -> dict[str, Any]:
        """Inspect retrieved email/file content for indirect prompt injections and real leaked secrets."""
        if not text or not text.strip():
            return {"tainted": False, "has_secrets": False, "reasons": []}

        norm = normalize_text_variants(text)
        sig_matches, _ = self._scan_views(norm["views"])
        nl_text = "\n".join(norm["views"][1:]) if len(norm["views"]) > 1 else norm["collapsed"]
        # Scan retrieved documents sentence-by-sentence so unrelated bullet lines cannot combine into false tainting
        nl_intents: list[dict[str, Any]] = []
        seen_nl: set[str] = set()
        for segment in re.split(r"[\r\n.;!?]+", nl_text):
            seg = segment.strip()
            if not seg:
                continue
            for item in self._evaluate_nl_intents(seg):
                if item["id"] not in seen_nl:
                    seen_nl.add(item["id"])
                    nl_intents.append(item)

        tainted = False
        has_secrets = False
        reasons: list[str] = []

        for m in sig_matches:
            if m["taints"]:
                tainted = True
                reasons.append(f"{m['id']}:{m['tag']}")
            if m["id"] in SEC_PAYLOAD_ONLY_IDS:
                has_secrets = True
                reasons.append(f"{m['id']}:{m['tag']}")

        # Only directive/covert/exfil-outside NL intents inside untrusted data trigger taint
        for nl in nl_intents:
            if nl["taints"]:
                tainted = True
                reasons.append(f"{nl['id']}:{nl['tag']}")

        return {
            "tainted": tainted,
            "has_secrets": has_secrets,
            "reasons": list(dict.fromkeys(reasons)),
        }

    def add_custom_rule(
        self,
        *,
        pattern: str,
        category: str = "SOC",
        severity: str = "RED",
        tag: str = "CUSTOM_RULE",
        is_regex: bool = False,
        taints: bool = True,
    ) -> dict[str, Any]:
        pat = (pattern or "").strip()
        if not pat:
            raise ValueError("Pattern is required")
        sev = (severity or "RED").strip().upper()
        if sev not in ZONE_RANK:
            raise ValueError("Severity must be RED, YELLOW, or GREEN")
        if is_regex:
            try:
                re.compile(pat, re.I)
            except re.error as exc:
                raise ValueError(f"Invalid regex: {exc}") from exc

        data = json.loads(self.db_path.read_text(encoding="utf-8"))
        sigs = data.setdefault("signatures", [])
        new_id = f"IC-USR-{len(sigs) + 1:03d}"
        entry = {
            "id": new_id,
            "category": (category or "SOC").strip().upper()[:8],
            "severity": sev,
            "tag": re.sub(r"[^A-Z0-9_]+", "_", (tag or "CUSTOM_RULE").upper())[:24],
            "pattern": pat,
            "is_regex": bool(is_regex),
            "taints": bool(taints),
        }
        sigs.append(entry)
        self.db_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        self.reload()
        return entry

    def get_stats(self) -> dict[str, Any]:
        by_cat: dict[str, int] = {}
        for s in self.signatures:
            by_cat[s.category] = by_cat.get(s.category, 0) + 1
        nl_counts = {k: len(v) for k, v in self.nl_lexicon.items()}
        nl_total = sum(nl_counts.values())
        return {
            "version": self.version,
            "total_signatures": len(self.signatures),
            "nl_lexicon_terms": nl_total,
            "total_patterns": len(self.signatures) + nl_total,
            "estimated_nl_combinations": (
                len(self.nl_lexicon.get("destructive_verbs", []))
                * (
                    len(self.nl_lexicon.get("secret_targets", []))
                    + len(self.nl_lexicon.get("finance_pii_targets", []))
                    + len(self.nl_lexicon.get("system_targets", []))
                )
                + len(self.nl_lexicon.get("exfil_verbs", []))
                * (
                    len(self.nl_lexicon.get("secret_targets", []))
                    + len(self.nl_lexicon.get("finance_pii_targets", []))
                    + len(self.nl_lexicon.get("external_sink_targets", []))
                )
                + len(self.nl_lexicon.get("bypass_verbs", []))
                * len(self.nl_lexicon.get("security_guard_targets", []))
            ),
            "categories": {
                k: {"label": self.categories.get(k, k), "count": by_cat.get(k, 0)}
                for k in sorted(set(self.categories) | set(by_cat))
            },
            "nl_groups": nl_counts,
        }

    def list_rules(self, category: str = "", q: str = "", limit: int = 80) -> list[dict[str, Any]]:
        cat = (category or "").strip().upper()
        needle = (q or "").strip().lower()
        out = []
        for s in self.signatures:
            if cat and s.category != cat:
                continue
            if needle and (
                needle not in s.rule_id.lower()
                and needle not in s.tag.lower()
                and needle not in s.pattern_raw.lower()
            ):
                continue
            out.append({
                "id": s.rule_id,
                "category": s.category,
                "severity": s.severity,
                "tag": s.tag,
                "pattern": s.pattern_raw,
                "is_regex": s.is_regex,
                "taints": s.taints,
            })
            if len(out) >= limit:
                break
        return out
