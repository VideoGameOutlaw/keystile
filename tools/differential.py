#!/usr/bin/env python3
"""Differential harness: keystile against `openssl verify` on the committed corpus.

Usage: python3 tools/differential.py [--write]

For every case in corpus/cases.json both validators run with matching inputs
and flags.  --write records the verdicts in corpus/expected.json.  Every case
where the two disagree must have an entry in corpus/disagreements.json that
gives the direction and the reason; the script exits non-zero otherwise.

keystile may be stricter than OpenSSL but never more lenient: a case that
keystile accepts and OpenSSL rejects fails the run, explained or not.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from keystile.corpus import load_cases, run_case  # noqa: E402

CORPUS = ROOT / "corpus"


def openssl_args(case: dict, tmp: Path) -> list[str]:
    """Arguments for `openssl verify` that match the case's inputs and flags."""
    def bundle(name: str, items: list[str], sub: str) -> Path:
        path = tmp / name
        path.write_text("".join((CORPUS / sub / f"{i.removesuffix('.crl')}.pem").read_text() for i in items))
        return path
    flags = case["flags"]
    roots, pool = bundle("roots.pem", case["roots"], "certs"), None
    if case["untrusted"]:
        pool = bundle("pool.pem", case["untrusted"], "certs")
    args = ["openssl", "verify", "-no-CApath", "-no-CAstore", "-CAfile", str(roots),
            "-attime", str(case["at"]), "-policy_check"]
    if pool is not None:
        args += ["-untrusted", str(pool)]
    # RFC 5280 6.1.1 (c): a user who names no policy means any-policy.  OpenSSL's
    # default is an empty set instead, so the harness spells any-policy out.
    for policy in flags.get("policy") or ["2.5.29.32.0"]:
        args += ["-policy", policy]
    for flag in ("explicit_policy", "inhibit_any", "inhibit_map"):
        if flags.get(flag):
            args.append(f"-{flag}")
    if flags.get("purpose"):
        args += ["-purpose", flags["purpose"]]
    if flags.get("crl_check"):
        args.append("-crl_check" if flags["crl_check"] == "leaf" else "-crl_check_all")
        if case["crls"]:
            args += ["-CRLfile", str(bundle("crls.pem", case["crls"], "crls"))]
    return args + [str(CORPUS / "certs" / f"{case['target']}.pem")]


def run_openssl(case: dict) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as tmp:
        done = subprocess.run(openssl_args(case, Path(tmp)), capture_output=True, text=True)
    if done.returncode == 0:
        return True, "ok"
    found = re.search(r"error \d+ at \d+ depth lookup: (.+)", done.stderr)
    return False, found.group(1).strip() if found else done.stderr.strip().splitlines()[-1]


def main() -> int:
    write = "--write" in sys.argv[1:]
    version = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip()
    explained = json.loads((CORPUS / "disagreements.json").read_text())
    expected, agree, disagree, unexplained, lenient = [], 0, [], [], []
    for case in load_cases(CORPUS):
        ks_ok, ks_code, _ = run_case(case, CORPUS)
        ossl_ok, ossl_error = run_openssl(case)
        entry = {"id": case["id"], "keystile": ks_ok, "keystile_code": ks_code,
                 "openssl": ossl_ok, "openssl_error": ossl_error}
        expected.append(entry)
        if ks_ok == ossl_ok:
            agree += 1
            continue
        direction = "keystile-accepts" if ks_ok else "keystile-rejects"
        if ks_ok:
            lenient.append(case["id"])
        disagree.append(case["id"])
        if explained.get(case["id"], {}).get("direction") != direction:
            unexplained.append(case["id"])
        print(f"DISAGREE {direction} {case['id']}: keystile={ks_code} openssl={ossl_error}")
    stale = sorted(set(explained) - set(disagree))
    print(f"{version}: {len(expected)} cases, {agree} agree, {len(disagree)} disagree "
          f"({len(disagree) - len(unexplained)} explained)")
    accepted = sum(1 for e in expected if e["openssl"])
    ours = sum(1 for e in expected if e["keystile"])
    print(f"openssl accepts {accepted}, rejects {len(expected) - accepted}; "
          f"keystile accepts {ours}, rejects {len(expected) - ours}")
    if write:
        (CORPUS / "expected.json").write_text(json.dumps(
            {"oracle": version, "cases": expected}, indent=1) + "\n")
    if unexplained or stale or lenient:
        print(f"unexplained: {unexplained}\nstale explanations: {stale}\n"
              f"keystile accepts what openssl rejects: {lenient}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
