#!/usr/bin/env python3
"""Precompute web/data.json: validated example paths and their policy trees.

Usage: python3 tools/export_examples.py [--check]
--check exits non-zero when web/data.json is out of date.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from keystile import report  # noqa: E402
from keystile.corpus import load_cases, run_case  # noqa: E402

CORPUS = ROOT / "corpus"
EXAMPLES = [
    ("pol-map-user-p1", "Policy mapping",
     "The first CA asserts policy P1 and maps it to P2, the policy its subordinate uses. "
     "The tree keeps P1 as the valid policy in the user's domain while expecting P2 below."),
    ("pol-map-two-targets", "One policy, two targets",
     "P1 is mapped to both P2 and P3. The subordinate CA asserts both, the leaf only P3, "
     "so the P2 branch is pruned."),
    ("pol-any-explicit", "anyPolicy in a CA",
     "The CA asserts anyPolicy, so the leaf's P1 hangs below an anyPolicy node."),
    ("pol-inhibit-any-ext-1", "inhibitAnyPolicy counting down",
     "inhibitAnyPolicy 1 lets one more certificate use anyPolicy. Watch the counter reach zero."),
    ("nc-nested-inside", "Nested name constraints",
     "Two CAs each narrow the permitted DNS subtree. The leaf name lies inside both. "
     "No certificate carries policies, so the policy tree is empty."),
    ("pb-expired-twin-first", "Two certificates for one CA",
     "An expired and a current certificate exist for the same CA name and key. The expired one "
     "is listed first, and the builder takes the one that is valid at the validation time."),
    ("alg-mixed-ok", "Four algorithms in one path",
     "RSA root, P-384 CA, Ed25519 CA and a P-256 leaf: each signature is checked with "
     "the issuer's kind of key."),
]


def build() -> str:
    cases = {case["id"]: case for case in load_cases(CORPUS)}
    out = []
    for case_id, title, text in EXAMPLES:
        case = cases[case_id]
        ok, code, result = run_case(case, CORPUS)
        if not ok:
            raise SystemExit(f"example {case_id} does not validate: {code}")
        summary = report.result_summary(result)
        for cert, step in zip(summary["path"], result.steps):
            cert["tree_after"] = step["tree"]
        out.append({"id": case_id, "title": title, "text": text, "about": case["about"],
                    "at": case["at"], "flags": case["flags"], **summary})
    return json.dumps({"examples": out}, indent=1, sort_keys=True) + "\n"


def main() -> int:
    target = ROOT / "web" / "data.json"
    text = build()
    if "--check" in sys.argv[1:]:
        if not target.exists() or target.read_text() != text:
            print("web/data.json is out of date; run tools/export_examples.py")
            return 1
        print("web/data.json is up to date")
        return 0
    target.write_text(text)
    print(f"wrote {target.relative_to(ROOT)} ({len(text)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
