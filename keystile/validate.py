"""Certification path validation (RFC 5280 section 6.1) and path building."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import oids, sig
from .crl import CertificateList
from .errors import KeystileError, SignatureError, ValidationError
from .nameconstraints import ConstraintSet
from .policy import PolicyState
from .revocation import check_revocation
from .x509 import Certificate

MAX_PATH_CERTS = 12

# Leaf key-usage bits that make sense for each purpose (any one suffices).
PURPOSES = {
    "serverAuth": ("1.3.6.1.5.5.7.3.1", {"digitalSignature", "keyEncipherment", "keyAgreement"}),
    "clientAuth": ("1.3.6.1.5.5.7.3.2", {"digitalSignature", "keyAgreement"}),
}


@dataclass
class Options:
    time: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    user_policies: frozenset[str] = frozenset({oids.ANY_POLICY})
    explicit_policy: bool = False
    inhibit_any_policy: bool = False
    inhibit_policy_mapping: bool = False
    purpose: str | None = None          # "serverAuth", "clientAuth" or a dotted EKU OID
    crls: list[CertificateList] = field(default_factory=list)
    crl_check: str = "none"             # "none", "leaf" or "chain"
    anchor_mode: str = "certificate"    # "certificate" or "key" (see README)


@dataclass
class Result:
    path: list[Certificate]             # trust anchor first, target last
    policy_tree: dict | None
    authority_policies: list[str]
    user_policies: list[str]
    steps: list[dict]                   # per-certificate state, for display


def _fail(code: str, message: str, depth: int) -> ValidationError:
    return ValidationError(code, message, depth)


def _check_signature(cert: Certificate, issuer_spki, depth: int) -> None:
    try:
        sig.check_signed(cert.signature_algorithm, issuer_spki, cert.tbs_raw, cert.signature)
    except SignatureError as exc:
        raise _fail("signature", str(exc), depth) from None
    except KeystileError as exc:
        raise _fail("signature-unverifiable", str(exc), depth) from None


def _check_validity(cert: Certificate, when: datetime, depth: int) -> None:
    """Valid from notBefore up to, but not including, notAfter.

    RFC 5280 4.1.2.5 makes the period inclusive of notAfter.  keystile is one
    second stricter and treats the notAfter instant as expired, as OpenSSL
    does, so that it never accepts a certificate OpenSSL calls expired.
    """
    if when < cert.not_before:
        raise _fail("not-yet-valid", f"not valid before {cert.not_before:%Y-%m-%d %H:%M:%S}Z", depth)
    if when >= cert.not_after:
        raise _fail("expired", f"expired on {cert.not_after:%Y-%m-%d %H:%M:%S}Z", depth)


def _check_critical(cert: Certificate, depth: int) -> None:
    unknown = cert.unknown_critical()
    if unknown:
        raise _fail("unknown-critical-extension",
                    f"unrecognised critical extension {unknown[0]}", depth)


def _check_ca(cert: Certificate, depth: int, anchor: bool = False) -> None:
    """6.1.4 (k) and (n): an issuer needs basicConstraints cA and, if present, keyCertSign.

    A version 1 or 2 certificate cannot say that it is a CA.  RFC 5280 lets a
    verifier reject such intermediates, and keystile does.  Only a trust anchor,
    which the caller vouches for out of band, may be version 1 or 2.
    """
    bc = cert.basic_constraints
    if cert.version == 3 or bc is not None or not anchor:
        if bc is None or not bc.ca:
            raise _fail("not-a-ca", "issuer certificate is not a CA (basicConstraints)", depth)
    usage = cert.key_usage
    if usage is not None and "keyCertSign" not in usage.bits:
        raise _fail("key-usage", "issuer key usage does not include keyCertSign", depth)


def key_id_mismatch(child: Certificate, issuer: Certificate) -> str | None:
    """Why `issuer` cannot be the certificate `child` names in its authorityKeyIdentifier.

    RFC 5280 4.2.1.1 calls the identifier an aid to path construction.  keystile
    treats a contradiction as disqualifying, as OpenSSL does: when the child
    names a key identifier and the issuer carries one, they must be equal, and
    when the child names an issuer and serial number, they must be the issuer
    certificate's own.  An absent identifier on either side proves nothing.
    """
    aki, ski = child.aki, issuer.ski
    if aki is None:
        return None
    if aki.key_id is not None and ski is not None and aki.key_id != ski.key_id:
        return "authority key identifier differs from the issuer's subject key identifier"
    if aki.serial is not None and aki.serial != issuer.serial:
        return "authority key identifier names another issuer serial number"
    named = [g.value for g in aki.issuer if g.kind == "dirName"]
    if named and named[0] != issuer.issuer:
        return "authority key identifier names another issuer certificate"
    return None


def _check_key_id(cert: Certificate, issuer: Certificate, depth: int) -> None:
    reason = key_id_mismatch(cert, issuer)
    if reason:
        raise _fail("key-identifier", reason, depth)


def _purpose_oid(purpose: str) -> tuple[str, set[str] | None]:
    eku_oid, leaf_bits = PURPOSES.get(purpose, (oids.lookup(purpose), None))
    parts = eku_oid.split(".")
    if len(parts) < 2 or not all(part.isascii() and part.isdigit() for part in parts):
        raise ValidationError("options", f"purpose {purpose!r} is not a known name or a dotted OID")
    if eku_oid == oids.ANY_EKU:
        raise ValidationError("options", "anyExtendedKeyUsage is not a purpose to ask for")
    return eku_oid, leaf_bits


def _check_purpose(path: list[Certificate], opts: Options, first_ca: int) -> None:
    """Extended key usage for the target, and for CA certificates that carry one.

    RFC 5280 4.2.1.12 lets an application require its own purpose OID even when
    anyExtendedKeyUsage is present.  keystile does: once a purpose is asked for,
    a certificate with an extended key usage extension must list that purpose,
    and anyExtendedKeyUsage alone does not satisfy it (OpenSSL behaves the same).
    """
    if opts.purpose is None:
        return
    eku_oid, leaf_bits = _purpose_oid(opts.purpose)
    n = len(path) - 1
    for index in range(n, first_ca - 1, -1):
        cert = path[index]
        depth = n - index
        eku = cert.ext_key_usage
        if eku is not None and eku_oid not in eku.purposes:
            raise _fail("purpose", f"extended key usage does not allow {oids.name(eku_oid)}", depth)
        if index == n and leaf_bits and cert.key_usage and not (cert.key_usage.bits & leaf_bits):
            raise _fail("purpose", f"key usage does not fit {opts.purpose}", depth)


def validate_path(path: list[Certificate], opts: Options) -> Result:
    """Validate `path` (trust anchor first, target last). Raises ValidationError.

    Depth in errors counts from the target (0) upwards, as OpenSSL does.
    """
    if not path or len(path) > MAX_PATH_CERTS:
        raise ValidationError("path-length", f"a path must hold 1..{MAX_PATH_CERTS} certificates")
    if opts.anchor_mode not in ("certificate", "key") or opts.crl_check not in ("none", "leaf", "chain"):
        raise ValidationError("options", "unknown anchor_mode or crl_check value")
    if not isinstance(opts.time, datetime) or opts.time.utcoffset() is None:
        raise ValidationError("options", "the validation time must be a datetime with a time zone")
    if opts.purpose is not None:
        _purpose_oid(opts.purpose)
    anchor, n = path[0], len(path) - 1
    when = opts.time
    constraints = ConstraintSet()
    policy = PolicyState(n, opts.explicit_policy, opts.inhibit_any_policy, opts.inhibit_policy_mapping)
    max_path_length = n
    steps: list[dict] = []
    as_certificate = opts.anchor_mode == "certificate"

    if as_certificate:
        # Treat the anchor's own certificate as binding: dates, CA bits, pathLen, name constraints.
        _check_validity(anchor, when, n)
        _check_critical(anchor, n)
        if n > 0:
            _check_ca(anchor, n, anchor=True)
            bc = anchor.basic_constraints
            if bc is not None and bc.path_len is not None:
                max_path_length = min(max_path_length, bc.path_len)
            constraints.add(anchor.name_constraints)
    steps.append({"max_path_length": max_path_length, **policy.counters(), "tree": policy.to_dict()})

    working_name, working_spki = anchor.subject, anchor.spki
    for i in range(1, n + 1):
        cert, depth = path[i], n - i
        _check_signature(cert, working_spki, depth)                        # 6.1.3 (a)(1)
        _check_validity(cert, when, depth)                                 # (a)(2)
        if cert.issuer != working_name:                                    # (a)(4)
            raise _fail("name-chaining", "issuer name does not match the issuing certificate", depth)
        _check_key_id(cert, path[i - 1], depth)
        if i == n or not cert.is_self_issued:                              # (b), (c)
            constraints.check(cert, depth, target=i == n)
        policy.process(i, cert)                                            # (d)-(f)
        _check_critical(cert, depth)
        if i < n:
            policy.prepare(i, cert)                                        # 6.1.4 (a), (b), (h)-(j)
            working_name, working_spki = cert.subject, cert.spki           # (c)-(f)
            constraints.add(cert.name_constraints)                         # (g)
            _check_ca(cert, depth)                                         # (k), (n)
            if not cert.is_self_issued:                                    # (l)
                if max_path_length <= 0:
                    raise _fail("path-length", "path length constraint exceeded", depth)
                max_path_length -= 1
            bc = cert.basic_constraints
            if bc is not None and bc.path_len is not None:                 # (m)
                max_path_length = min(max_path_length, bc.path_len)
        else:
            policy.wrap_up(cert, opts.user_policies)                       # 6.1.5
        steps.append({"max_path_length": max_path_length, **policy.counters(),
                      "tree": policy.to_dict()})

    _check_purpose(path, opts, 0 if as_certificate else 1)
    if opts.crl_check != "none":
        last = n if opts.crl_check == "chain" else min(n, 1)
        for i in range(n, n - last, -1):                                   # 6.1.3 (a)(3)
            steps[i]["revocation"] = check_revocation(path[i], path[i - 1], opts.crls, when, n - i)
    authority = policy.authority_policies if n else policy.leaf_policies()
    return Result(path=list(path), policy_tree=policy.to_dict(), authority_policies=authority,
                  user_policies=policy.leaf_policies(), steps=steps)


# -- path building -------------------------------------------------------------

def is_self_signed(cert: Certificate) -> bool:
    """Self-issued, and its authorityKeyIdentifier does not point at another certificate."""
    return cert.is_self_issued and key_id_mismatch(cert, cert) is None


def _pick_issuer(child: Certificate, candidates, when: datetime, dropped: list[str]) -> Certificate | None:
    """The first candidate valid at `when`, else the one that expires last.

    A candidate whose identifiers contradict the child's authorityKeyIdentifier
    is not a candidate.  Signatures are not consulted here.
    """
    fallback = None
    for candidate in candidates:
        reason = key_id_mismatch(child, candidate)
        if reason:
            dropped.append(reason)
        elif candidate.not_before <= when < candidate.not_after:
            return candidate
        elif fallback is None or candidate.not_after > fallback.not_after:
            fallback = candidate
    return fallback


def build_path(target: Certificate, roots: list[Certificate], pool: list[Certificate],
               when: datetime) -> list[Certificate]:
    """Build one path (anchor first) from `target` to a self-signed certificate in `roots`.

    The search is deliberately the one `openssl verify` performs, so that the
    two cannot disagree about which path gets validated.  At each step the
    issuer is looked up by subject name, in `roots` first and in `pool` only
    when `roots` has none, and `_pick_issuer` chooses among the matches.  The
    choice is final: there is no backtracking, and a wrong choice surfaces as
    a validation error for that path.  Once a certificate from `roots` is in
    the chain only `roots` is searched, and the path must end at a self-signed
    certificate in `roots`.  A pool certificate never appears twice.
    """
    def index(certs) -> dict[tuple, list[Certificate]]:
        table: dict[tuple, list[Certificate]] = {}
        for cert in dict.fromkeys(certs):
            table.setdefault(cert.subject.canonical(), []).append(cert)
        return table

    trusted_by_subject, pool_by_subject = index(roots), index(pool)
    chain, trusted, dropped = [target], False, []
    if is_self_signed(target):
        if target not in trusted_by_subject.get(target.subject.canonical(), ()):
            raise ValidationError("no-path", "self-signed certificate is not a trust anchor", 0)
        return chain
    while len(chain) < MAX_PATH_CERTS:
        current = chain[-1]
        wanted = current.issuer.canonical()
        issuer = _pick_issuer(current, trusted_by_subject.get(wanted, ()), when, dropped)
        if issuer is not None:
            trusted = True
        elif not trusted:
            issuer = _pick_issuer(current, (c for c in pool_by_subject.get(wanted, ()) if c not in chain),
                                  when, dropped)
        if issuer is None:
            if dropped:
                raise ValidationError("key-identifier", f"no usable issuer certificate: {dropped[0]}", 0)
            raise ValidationError("no-path", "unable to build a path to a trust anchor", 0)
        chain.append(issuer)
        if trusted and is_self_signed(issuer):
            return chain[::-1]
    raise ValidationError("path-length", f"no path within {MAX_PATH_CERTS} certificates", 0)


def verify(target: Certificate, roots: list[Certificate], pool: list[Certificate] | None = None,
           opts: Options | None = None) -> Result:
    """Build the path from `target` to one of `roots` (see `build_path`) and validate it."""
    opts = opts or Options()
    return validate_path(build_path(target, roots, pool or [], opts.time), opts)
