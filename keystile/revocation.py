"""CRL-based revocation checking (RFC 5280 section 6.3, complete CRLs only)."""

from __future__ import annotations

from datetime import datetime

from . import sig
from .crl import CertificateList
from .errors import KeystileError, ValidationError
from .extensions import ALL_REASONS, DistributionPoint
from .names import GeneralName, Name
from .x509 import Certificate


def _dp_names(point_full, point_relative, issuer) -> list[GeneralName]:
    """Full names of a distribution point; a relative name is appended to the issuer DN."""
    if point_full:
        return list(point_full)
    if point_relative:
        return [GeneralName("dirName", Name(issuer.rdns + (tuple(point_relative),)))]
    return []


def _scope(cert: Certificate, crl: CertificateList) -> frozenset[str] | str:
    """Reasons this CRL covers for `cert`, or a string saying why it is out of scope (6.3.3 (b))."""
    idp = crl.idp
    if idp is None:
        return ALL_REASONS
    if idp.indirect:
        return "indirect CRLs are not supported"
    if idp.only_attribute_certs:
        return "CRL covers attribute certificates only"
    if idp.only_user_certs and cert.is_ca:
        return "CRL covers end-entity certificates only"
    if idp.only_ca_certs and not cert.is_ca:
        return "CRL covers CA certificates only"
    reasons = idp.only_some_reasons or ALL_REASONS
    idp_names = _dp_names(idp.full_names, idp.relative_name, crl.issuer)
    if not idp_names:
        return reasons
    cdp = cert.crl_distribution_points
    # Without a CDP extension the implied distribution point is the issuer name (6.3.3).
    points = cdp.points if cdp else (DistributionPoint((GeneralName("dirName", cert.issuer),), (), None, ()),)
    best: frozenset[str] | None = None
    for point in points:
        if point.crl_issuer:
            continue  # points at an indirect CRL
        names = _dp_names(point.full_names, point.relative_name, cert.issuer)
        if any(a.kind == b.kind and a.value == b.value for a in names for b in idp_names):
            covered = reasons & (point.reasons or ALL_REASONS)
            best = covered if best is None else best | covered
    return best if best is not None else "CRL distribution point does not match the certificate"


def check_revocation(cert: Certificate, issuer: Certificate, crls: list[CertificateList],
                     when: datetime, depth: int) -> str:
    """Raise ValidationError when `cert` is revoked or its status cannot be determined.

    Returns a short description of the CRL evidence used.
    """
    covered: frozenset[str] = frozenset()
    skipped: list[str] = []
    used = 0
    for crl in crls:
        if crl.issuer != cert.issuer:
            continue
        if crl.is_delta:
            skipped.append("delta CRLs are not supported")
            continue
        if crl.unknown_critical():
            skipped.append(f"CRL has an unknown critical extension {crl.unknown_critical()[0]}")
            continue
        usage = issuer.key_usage
        if usage is not None and "cRLSign" not in usage.bits:
            skipped.append("issuer key usage does not allow CRL signing")
            continue
        try:
            sig.check_signed(crl.signature_algorithm, issuer.spki, crl.tbs_raw, crl.signature)
        except KeystileError as exc:
            skipped.append(f"CRL signature: {exc}")
            continue
        if crl.this_update > when:
            skipped.append("CRL is not yet valid")
            continue
        if crl.next_update is not None and crl.next_update <= when:
            skipped.append("CRL has expired")
            continue
        scope = _scope(cert, crl)
        if isinstance(scope, str):
            skipped.append(scope)
            continue
        problem = crl.entry_problem()
        if problem:
            skipped.append(problem)
            continue
        entry = crl.revoked.get(cert.serial)
        if entry is not None:
            if entry.reason != "removeFromCRL":
                raise ValidationError(
                    "revoked", f"certificate was revoked on {entry.revocation_date:%Y-%m-%d} "
                    f"(reason: {entry.reason})", depth)
        covered |= scope
        used += 1
    if covered != ALL_REASONS:
        detail = "; ".join(dict.fromkeys(skipped)) or "no CRL from this issuer was supplied"
        if covered:
            detail = "the usable CRLs cover only some revocation reasons"
        raise ValidationError("no-crl", f"revocation status unknown: {detail}", depth)
    return f"not revoked ({used} CRL{'s' if used != 1 else ''})"
