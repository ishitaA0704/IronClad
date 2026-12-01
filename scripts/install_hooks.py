#!/usr/bin/env python3
"""Installs the wHACKiest prepare-commit-msg hook into any Git repository."""
import stat
from pathlib import Path

HOOK_CONTENT = """#!/usr/bin/env python
import subprocess, sys
from pathlib import Path

repo_root = Path(__file__).resolve().parents[2]
classifier = repo_root / "scripts" / "commit_classifier.py"
if classifier.exists():
    res = subprocess.run([sys.executable, str(classifier), *sys.argv[1:]])
    sys.exit(res.returncode)
"""


def main():
    git_dir = Path(".git")
    if not git_dir.exists():
        raise SystemExit("Error: Run this script from the root of a Git repository.")

    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "prepare-commit-msg"
    hook_path.write_text(HOOK_CONTENT, encoding="utf-8", newline="\n")

    current_mode = hook_path.stat().st_mode
    hook_path.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Installed wHACKiest commit classifier hook at: {hook_path}")


if __name__ == "__main__":
    main()
