"""Replay of the committed corpus: load a case and run keystile on it."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .crl import load_crls
from .errors import KeystileError
from .validate import Options, Result, verify
from .x509 import load_certificates

PURPOSE_NAMES = {"sslserver": "serverAuth", "sslclient": "clientAuth"}


def load_cases(corpus: Path) -> list[dict]:
    return json.loads((corpus / "cases.json").read_text())


def options_for(case: dict, corpus: Path) -> Options:
    flags = case["flags"]
    crls = [crl for name in case["crls"]
            for crl in load_crls((corpus / "crls" / f"{name[:-4]}.pem").read_bytes())]
    return Options(
        time=datetime.fromtimestamp(case["at"], timezone.utc),
        user_policies=frozenset(flags["policy"]) if flags.get("policy") else Options().user_policies,
        explicit_policy=bool(flags.get("explicit_policy")),
        inhibit_any_policy=bool(flags.get("inhibit_any")),
        inhibit_policy_mapping=bool(flags.get("inhibit_map")),
        purpose=PURPOSE_NAMES.get(flags.get("purpose")),
        crls=crls, crl_check=flags.get("crl_check", "none"))


def run_case(case: dict, corpus: Path) -> tuple[bool, str, Result | None]:
    """(accepted, error code or 'ok', result). Parse errors count as a rejection."""
    def certs(names: list[str]):
        return [c for name in names
                for c in load_certificates((corpus / "certs" / f"{name}.pem").read_bytes())]
    try:
        target = certs([case["target"]])[0]
        result = verify(target, certs(case["roots"]), certs(case["untrusted"]),
                        options_for(case, corpus))
        return True, "ok", result
    except KeystileError as exc:
        return False, getattr(exc, "code", type(exc).__name__), None
