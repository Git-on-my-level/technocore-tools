#!/usr/bin/env python3
"""check_tools.py — CI gate: every tool compiles and carries a docstring.

Exit 1 on any failure; output is plain lines "ok <file>" / "FAIL <file>: <why>".
Used by .github/workflows/ci.yml and safe to run locally.
"""
import ast
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent.parent / "tools"


def _configure_utf8_stdio() -> None:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        enc = (getattr(stream, "encoding", "") or "").lower().replace("_", "-")
        if enc and enc != "utf-8" and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def main() -> int:
    _configure_utf8_stdio()
    failures = []
    checked = 0
    for path in sorted(TOOLS.glob("*.py")):
        if path.name.startswith("_") or not path.is_file():
            continue
        checked += 1
        src = path.read_text(encoding="utf-8")
        try:
            tree = ast.parse(src)
        except SyntaxError as e:
            failures.append(f"{path.name}: does not compile ({e})")
            continue
        doc = ast.get_docstring(tree)
        if not (doc and doc.strip()):
            failures.append(f"{path.name}: missing module docstring (README table source)")
        print(f"ok {path.name}")
    if failures:
        for f in failures:
            print(f"FAIL {f}")
        return 1
    print(f"all {checked} tools pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
