#!/usr/bin/env python3
"""Static guardrails for ai-sec-lab. No third-party dependencies.

Checks, without importing the audited code:
  1. every Python file parses (AST-level)
  2. no subprocess call uses shell=True (AST-level, so strings/comments are safe)
  3. no obvious hardcoded API keys / private keys
  4. whitelist example contains no live target
  5. both READMEs exist
"""
from __future__ import annotations

import ast
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]


def main() -> int:
    problems: list[str] = []
    py_files = sorted(
        p for p in ROOT.rglob("*.py")
        if ".git" not in p.parts and "__pycache__" not in p.parts
    )
    if not py_files:
        problems.append("no Python sources found")

    for path in py_files:
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(ROOT)
        try:
            tree = ast.parse(text, filename=str(path))
        except SyntaxError as exc:
            problems.append(f"{rel}:{exc.lineno}: syntax error: {exc.msg}")
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            for kw in node.keywords:
                if (
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    problems.append(f"{rel}:{node.lineno}: subprocess shell=True")
        for pat in SECRET_PATTERNS:
            for match in pat.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                problems.append(f"{rel}:{line}: possible hardcoded secret")

    example = ROOT / "AUTHORIZED_TARGETS.example"
    if example.exists():
        live = [
            line.strip()
            for line in example.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        if live and live != ["127.0.0.1", "::1"]:
            problems.append("AUTHORIZED_TARGETS.example contains non-lab targets")
    else:
        problems.append("missing AUTHORIZED_TARGETS.example")

    for readme in ("README.md", "README.zh-CN.md"):
        if not (ROOT / readme).exists():
            problems.append(f"missing {readme}")

    if problems:
        print("selftest: FAIL")
        for item in problems:
            print(f"  - {item}")
        return 1
    print(f"selftest: OK ({len(py_files)} Python files checked)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
