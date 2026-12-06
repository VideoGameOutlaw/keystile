"""Command line: `keystile show` and `keystile verify`."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, oids, report
from .crl import load_crls
from .errors import KeystileError, ValidationError
from .validate import Options, verify
from .x509 import load_certificates


def parse_time(text: str) -> datetime:
    """Seconds since the epoch, or ISO 8601 such as 2027-01-01T00:00:00Z."""
    if text.isdigit():
        return datetime.fromtimestamp(int(text), timezone.utc)
    try:
        when = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a time: {text!r}") from None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def _read(paths: list[str], loader):
    return [item for path in paths for item in loader(Path(path).read_bytes())]


def cmd_show(args: argparse.Namespace) -> int:
    certs = _read(args.file, load_certificates)
    if args.json:
        print(json.dumps([report.certificate_summary(c) for c in certs], indent=2))
    else:
        print("\n\n".join(report.format_certificate(c) for c in certs))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    targets = _read(args.cert, load_certificates)
    opts = Options(
        time=args.at or datetime.now(timezone.utc),
        user_policies=(frozenset(oids.lookup(p) for p in args.policy)
                       if args.policy else Options().user_policies),
        explicit_policy=args.explicit_policy, inhibit_any_policy=args.inhibit_any,
        inhibit_policy_mapping=args.inhibit_map, purpose=args.purpose,
        crls=_read(args.crl, load_crls),
        crl_check="none" if not args.crl and not args.crl_check else (args.crl_check or "leaf"),
        anchor_mode=args.anchor_mode)
    roots = _read(args.roots, load_certificates)
    pool = _read(args.untrusted, load_certificates)
    status = 0
    for target in targets:
        try:
            result = verify(target, roots, pool, opts)
        except ValidationError as exc:
            status = 1
            if args.json:
                print(json.dumps({"ok": False, "code": exc.code, "depth": exc.depth, "error": str(exc)}))
            else:
                print(f"FAIL {target.subject}\n  {exc.code} at depth {exc.depth}: {exc}")
            continue
        if args.json:
            print(json.dumps({"ok": True, **report.result_summary(result)}, indent=2))
            continue
        print(f"OK {target.subject}")
        for depth, cert in enumerate(reversed(result.path)):
            print(f"  {depth}: {cert.subject}")
        print(f"  policies: {', '.join(oids.name(p) for p in result.user_policies) or '(none)'}")
    return status


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="keystile", description=__doc__)
    parser.add_argument("--version", action="version", version=f"keystile {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    show = sub.add_parser("show", help="print the contents of certificates")
    show.add_argument("file", nargs="+", help="PEM or DER certificate files")
    show.add_argument("--json", action="store_true")
    show.set_defaults(run=cmd_show)
    ver = sub.add_parser("verify", help="build and validate a certification path")
    ver.add_argument("cert", nargs="+", help="certificate(s) to verify")
    ver.add_argument("--roots", action="append", required=True, help="trusted certificates (repeatable)")
    ver.add_argument("--untrusted", action="append", default=[], help="intermediate pool (repeatable)")
    ver.add_argument("--at", type=parse_time, help="validation time, epoch seconds or ISO 8601 (default now)")
    ver.add_argument("--policy", action="append", default=[], help="acceptable policy OID (repeatable)")
    ver.add_argument("--explicit-policy", action="store_true", help="require an explicit policy")
    ver.add_argument("--inhibit-any", action="store_true", help="do not honour anyPolicy")
    ver.add_argument("--inhibit-map", action="store_true", help="do not honour policy mappings")
    ver.add_argument("--purpose", help="serverAuth, clientAuth or an extended key usage OID")
    ver.add_argument("--crl", action="append", default=[], help="CRL file (repeatable); enables checking")
    ver.add_argument("--crl-check", choices=["leaf", "chain"], help="which certificates need a CRL")
    ver.add_argument("--anchor-mode", choices=["certificate", "key"], default="certificate",
                     help="apply the anchor certificate's own dates and constraints, or use only its name and key")
    ver.add_argument("--json", action="store_true")
    ver.set_defaults(run=cmd_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.run(args)
    except KeystileError as exc:
        print(f"keystile: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"keystile: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
