#!/usr/bin/env python3
"""Fail if anything under keystile/, tools/ or tests/ imports a non-standard-library module."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCAL = {"keystile", "factory", "scenarios", "tests"}


def main() -> int:
    bad = []
    for folder in ("keystile", "tools", "tests"):
        for path in sorted((ROOT / folder).glob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    names = [node.module or ""]
                else:
                    continue
                for name in names:
                    top = name.split(".")[0]
                    if top not in sys.stdlib_module_names and top not in LOCAL:
                        bad.append(f"{path.relative_to(ROOT)}:{node.lineno}: {name}")
    print("\n".join(bad) if bad else "only standard-library imports")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
