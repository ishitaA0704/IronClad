#!/usr/bin/env python3
"""
wHACKiest Brownie Challenge 1 — Intelligent Staged Diff Commit Classifier
Supports all 9 wHACKiest prefixes, ambiguity detection, optional Gemini API
refinement, deterministic AST/diff heuristics, and interactive developer review.
Fail-open: any unexpected error exits 0 so developers are never blocked.
"""
import json
import os
import re
import subprocess
import sys
import urllib.request

CATEGORIES = {
    "whack": "New features",
    "unbreak": "Bug fixes",
    "polish": "UI/UX improvements",
    "brainwave": "AI/ML implementations",
    "experiment": "Experiments and prototypes",
    "blueprint": "Architecture and refactoring",
    "scribble": "Documentation",
    "tune": "Performance improvements",
    "checkpoint": "Testing and validation",
}


def run_git(args):
    res = subprocess.run(
        ["git"] + args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return res.stdout.strip()


def get_staged_context():
    files = [
        f
        for f in run_git(["diff", "--cached", "--name-only"]).splitlines()
        if f.strip()
    ]
    status_lines = run_git(["diff", "--cached", "--name-status"]).splitlines()
    diff_text = run_git(["diff", "--cached", "-U2"])
    return files, status_lines, diff_text


def heuristic_classify(files, status_lines, diff_text):
    scores = {k: 0.0 for k in CATEGORIES}
    added_lines = "\n".join(
        line[1:]
        for line in diff_text.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    ).lower()

    added_files = [
        l.split("\t", 1)[1]
        for l in status_lines
        if l.startswith("A\t") and "\t" in l
    ]

    for f in files:
        fl = f.lower()
        if fl.endswith((".md", ".rst", ".txt")) or "docs/" in fl or "readme" in fl:
            scores["scribble"] += 4.0
        elif "test" in fl or "spec" in fl or "verify" in fl or "check" in fl:
            scores["checkpoint"] += 4.5
        elif fl.endswith((".html", ".css", ".scss", ".svg")) or "static/" in fl:
            scores["polish"] += 4.0
        elif any(
            k in fl
            for k in ("ai", "ml", "llm", "gemini", "model", "classifier", "agent", "mcp")
        ):
            scores["brainwave"] += 3.0
        elif any(k in fl for k in ("proto", "sandbox", "exp", "demo", "spike")):
            scores["experiment"] += 3.0
        elif any(
            k in fl
            for k in ("workflow", "docker", "config", "schema", "architect", "scripts/")
        ):
            scores["blueprint"] += 2.5

    if added_files:
        scores["whack"] += 3.0 * len(added_files)

    keyword_rules = [
        (
            "unbreak",
            r"\b(fix|bug|error|exception|crash|fallback|race|timeout|patch|resolve|invalid)\b",
            1.4,
        ),
        (
            "polish",
            r"\b(style|css|layout|theme|font|color|padding|margin|grid|flex|ui|ux|responsive)\b",
            1.2,
        ),
        (
            "brainwave",
            r"\b(gemini|prompt|taint|classify|inference|embedding|llm|fastmcp|elevenlabs)\b",
            1.3,
        ),
        (
            "tune",
            r"\b(cache|latency|async|timeout|fast|optimi[sz]e|buffer|throttle|debounce|ms)\b",
            1.4,
        ),
        (
            "checkpoint",
            r"\b(assert|pytest|unittest|mock|verify_chain|test_)\b",
            1.5,
        ),
        (
            "blueprint",
            r"\b(refactor|modular|decouple|interface|middleware|proxy|pipeline|hook)\b",
            1.3,
        ),
        (
            "whack",
            r"\b(def |async def |function |class |@app\.(get|post)|@mcp\.tool)\b",
            1.2,
        ),
        ("experiment", r"\b(experiment|prototype|poc|temp|trial|mock)\b", 1.3),
    ]
    for cat, pattern, weight in keyword_rules:
        matches = len(re.findall(pattern, added_lines))
        scores[cat] += min(matches * weight, 6.0)

    if max(scores.values()) == 0:
        scores["whack"] = 2.0

    ranked = sorted(scores.items(), key=lambda x: x[1], reverse=True)
    top_cat, top_score = ranked[0]
    second_cat, second_score = ranked[1]
    ambiguous = second_score > 0 and (top_score - second_score) <= max(
        1.5, top_score * 0.25
    )

    target = (
        os.path.basename(files[0])
        if len(files) == 1
        else f"{len(files)} files ({os.path.basename(files[0])})"
    )
    verbs = {
        "whack": "add",
        "unbreak": "fix",
        "polish": "refine UI layout in",
        "brainwave": "implement intelligent logic in",
        "experiment": "prototype",
        "blueprint": "restructure",
        "scribble": "update documentation for",
        "tune": "optimize performance in",
        "checkpoint": "add validation tests for",
    }
    desc = f"{verbs[top_cat]} {target}"
    return top_cat, desc, ambiguous, ranked[:3]


def gemini_refine(files, diff_text, fallback_cat, fallback_desc):
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return fallback_cat, fallback_desc

    prompt = (
        "Classify this git diff into exactly ONE prefix from: "
        "whack (new features), unbreak (bug fixes), polish (UI/UX), brainwave (AI/ML), "
        "experiment (prototypes), blueprint (architecture/refactoring), scribble (docs), "
        "tune (performance), checkpoint (tests). "
        'Respond ONLY with JSON: {"prefix": "...", "description": "imperative concise summary <= 60 chars"}.\n'
        f"Changed files: {', '.join(files)}\nDiff:\n{diff_text[:4500]}"
    )
    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={api_key}"
    body = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            text = data["candidates"][0]["content"]["parts"][0]["text"]
            m = re.search(r"\{.*?\}", text, re.S)
            if m:
                parsed = json.loads(m.group(0))
                p = parsed.get("prefix", "").strip().lower()
                d = parsed.get("description", "").strip().rstrip(".")
                if p in CATEGORIES and d:
                    return p, d
    except Exception:
        pass
    return fallback_cat, fallback_desc


def open_tty():
    for path in ("CON", "/dev/tty"):
        try:
            return open(path, "r", encoding="utf-8", errors="replace")
        except OSError:
            continue
    return None


def main():
    if len(sys.argv) < 2:
        print("Usage: commit_classifier.py <commit_msg_file> [source]")
        sys.exit(0)

    msg_file = sys.argv[1]
    source = sys.argv[2] if len(sys.argv) > 2 else ""

    if source in ("merge", "squash", "commit"):
        sys.exit(0)

    if source == "message" and os.path.exists(msg_file):
        existing = open(msg_file, encoding="utf-8").read().strip()
        if any(existing.startswith(f"{p}: ") for p in CATEGORIES):
            sys.exit(0)

    files, status_lines, diff_text = get_staged_context()
    if not files:
        sys.exit(0)

    cat, desc, ambiguous, top3 = heuristic_classify(files, status_lines, diff_text)
    cat, desc = gemini_refine(files, diff_text, cat, desc)
    suggestion = f"{cat}: {desc}"

    tty = open_tty()
    if tty:
        print("\n[wHACKiest Commit Classifier]")
        print(
            f"  Staged files : {', '.join(files[:5])}{' ...' if len(files) > 5 else ''}"
        )
        print(f"  Detected     : {cat} ({CATEGORIES[cat]})")
        if ambiguous:
            alts = ", ".join(f"{c} ({CATEGORIES[c]})" for c, _ in top3[1:])
            print(
                f"  Ambiguous!   : Multi-category change detected — alternatives: {alts}"
            )
        print(f"  Suggested    : {suggestion}")
        print(
            "  [Enter] Approve | Type custom '<prefix>: <msg>' | Type prefix name to switch | [q] Abort"
        )
        sys.stdout.write("  > ")
        sys.stdout.flush()
        choice = tty.readline().strip()
        tty.close()

        if choice.lower() == "q":
            print("Commit aborted by developer.")
            sys.exit(1)
        elif choice in CATEGORIES:
            suggestion = f"{choice}: {desc}"
        elif choice:
            suggestion = choice

    body_lines = [suggestion, ""]
    if ambiguous:
        secondary = ", ".join(c for c, _ in top3[1:] if c != suggestion.split(":")[0])
        if secondary:
            body_lines.append(f"Secondary-Scope: {secondary}")
    body_lines.append(f"Changed-Files: {', '.join(files[:8])}")

    with open(msg_file, "w", encoding="utf-8") as f:
        f.write("\n".join(body_lines) + "\n")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:
        print(f"[wHACKiest Commit Classifier] Fail-open ({exc}); continuing commit.", file=sys.stderr)
        sys.exit(0)
