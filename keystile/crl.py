"""X.509 v2 CRL parsing (RFC 5280 section 5)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from . import der, extensions as ext, pem
from .der import Reader
from .errors import ParseError
from .names import Name, parse_name
from .x509 import AlgorithmIdentifier, parse_algorithm, parse_time


@dataclass(frozen=True)
class RevokedEntry:
    serial: int
    revocation_date: datetime
    extensions: dict[str, ext.Extension]

    @property
    def reason(self) -> str:
        found = self.extensions.get("2.5.29.21")
        return found.parsed if found else "unspecified"


@dataclass(frozen=True, eq=False)
class CertificateList:
    raw: bytes = field(repr=False)
    tbs_raw: bytes = field(repr=False)
    version: int
    signature_algorithm: AlgorithmIdentifier
    issuer: Name
    this_update: datetime
    next_update: datetime | None
    revoked: dict[int, RevokedEntry]
    extensions: dict[str, ext.Extension]
    signature: bytes = field(repr=False)

    def get(self, oid: str):
        found = self.extensions.get(oid)
        return found.parsed if found else None

    @property
    def idp(self) -> ext.IssuingDistributionPoint | None:
        return self.get("2.5.29.28")

    @property
    def is_delta(self) -> bool:
        return "2.5.29.27" in self.extensions

    def unknown_critical(self) -> list[str]:
        return [e.oid for e in self.extensions.values() if e.critical and e.parsed is None]

    def entry_problem(self) -> str | None:
        """Why no entry of this CRL can be trusted, or None (RFC 5280 5.3).

        One critical entry extension the parser does not know disqualifies the
        whole CRL, not only that entry.  A certificateIssuer entry extension
        changes whose certificates the following entries revoke, which only an
        indirect-CRL implementation can follow.
        """
        cached = self.__dict__.get("_entry_problem", "")
        if cached == "":
            cached = None
            for entry in self.revoked.values():
                unknown = [e.oid for e in entry.extensions.values() if e.critical and e.parsed is None]
                if unknown:
                    cached = f"CRL entry has an unknown critical extension {unknown[0]}"
                    break
                if "2.5.29.29" in entry.extensions:
                    cached = "indirect CRL entries are not supported"
                    break
            object.__setattr__(self, "_entry_problem", cached)
        return cached


def parse_crl(data: bytes) -> CertificateList:
    top = Reader(der.decode(data).sequence("CertificateList"), "CertificateList")
    tbs_node = top.next("tbsCertList")
    outer_alg = parse_algorithm(top.next("signatureAlgorithm"))
    signature = top.next("signatureValue").as_bytes_bits()
    top.done()

    r = Reader(tbs_node.sequence("TBSCertList"), "TBSCertList")
    version = 1
    version_node = r.optional_universal(der.INTEGER)
    if version_node is not None:
        if version_node.as_int() != 1:
            raise ParseError("CRL version, when present, must be v2")
        version = 2
    inner_alg = parse_algorithm(r.next("signature"))
    if inner_alg.raw != outer_alg.raw:
        raise ParseError("CRL signatureAlgorithm differs from tbsCertList.signature")
    issuer = parse_name(r.next("issuer"))
    if not issuer:
        raise ParseError("CRL issuer must not be empty")
    this_update = parse_time(r.next("thisUpdate"), "thisUpdate")
    next_update = None
    peek = r.peek()
    if peek is not None and (peek.is_universal(der.UTC_TIME) or peek.is_universal(der.GENERALIZED_TIME)):
        next_update = parse_time(r.next("nextUpdate"), "nextUpdate")
    revoked: dict[int, RevokedEntry] = {}
    revoked_node = r.optional_universal(der.SEQUENCE)
    if revoked_node is not None:
        entries = revoked_node.children()
        if not entries:
            raise ParseError("revokedCertificates must be absent when empty (RFC 5280 5.1.2.6)")
        for entry in entries:
            e = Reader(entry.sequence("revoked entry"), "revoked entry")
            serial = e.next("userCertificate").as_int()
            date = parse_time(e.next("revocationDate"), "revocationDate")
            entry_ext_node = e.optional_universal(der.SEQUENCE)
            e.done()
            entry_ext = ext.parse_extensions(entry_ext_node, ext.ENTRY_PARSERS) if entry_ext_node else {}
            if entry_ext and version != 2:
                raise ParseError("CRL entry extensions need a v2 CRL")
            revoked.setdefault(serial, RevokedEntry(serial, date, entry_ext))
    ext_node = r.optional_context(0)
    r.done()
    if ext_node is not None and version != 2:
        raise ParseError("CRL extensions need a v2 CRL")
    extensions = (ext.parse_extensions(ext_node.explicit("crlExtensions"), ext.CRL_PARSERS)
                  if ext_node is not None else {})
    return CertificateList(raw=bytes(data), tbs_raw=tbs_node.raw, version=version,
                           signature_algorithm=outer_alg, issuer=issuer, this_update=this_update,
                           next_update=next_update, revoked=revoked, extensions=extensions,
                           signature=signature)


def load_crls(data: bytes) -> list[CertificateList]:
    return [parse_crl(blob) for blob in pem.load_ders(data, "X509 CRL")]
