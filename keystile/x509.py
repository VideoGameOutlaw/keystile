"""X.509 v3 certificate parsing (RFC 5280 section 4)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime

from . import der, extensions as ext, pem
from .der import Reader
from .errors import ParseError
from .names import Name, parse_name

MAX_SERIAL_OCTETS = 20


@dataclass(frozen=True)
class AlgorithmIdentifier:
    oid: str
    params: bytes | None  # raw DER of the parameters, None when absent
    raw: bytes = field(repr=False, default=b"")


@dataclass(frozen=True)
class SubjectPublicKeyInfo:
    algorithm: AlgorithmIdentifier
    key: bytes  # contents of the BIT STRING
    raw: bytes = field(repr=False, default=b"")


def parse_algorithm(node: der.Node) -> AlgorithmIdentifier:
    r = Reader(node.sequence("AlgorithmIdentifier"), "AlgorithmIdentifier")
    oid = r.next("algorithm").as_oid()
    params = r.peek()
    if params is not None:
        r.next("parameters")
    r.done()
    return AlgorithmIdentifier(oid, None if params is None else params.raw, node.raw)


def parse_time(node: der.Node, what: str) -> datetime:
    """RFC 5280 4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050."""
    when = node.as_time()
    if node.is_universal(der.GENERALIZED_TIME) and when.year < 2050:
        raise ParseError(f"{what}: dates before 2050 must be encoded as UTCTime")
    return when


@dataclass(frozen=True, eq=False)
class Certificate:
    raw: bytes = field(repr=False)
    tbs_raw: bytes = field(repr=False)
    version: int  # 1, 2 or 3
    serial: int
    signature_algorithm: AlgorithmIdentifier
    issuer: Name
    subject: Name
    not_before: datetime
    not_after: datetime
    spki: SubjectPublicKeyInfo
    issuer_unique_id: bytes | None
    subject_unique_id: bytes | None
    extensions: dict[str, ext.Extension]
    signature: bytes = field(repr=False)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Certificate) and self.raw == other.raw

    def __hash__(self) -> int:
        return hash(self.raw)

    def __repr__(self) -> str:
        return f"<Certificate {self.subject} serial={self.serial:x}>"

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()

    def get(self, oid: str):
        """Parsed value of an extension, or None when absent or unknown."""
        found = self.extensions.get(oid)
        return found.parsed if found else None

    @property
    def basic_constraints(self) -> ext.BasicConstraints | None:
        return self.get("2.5.29.19")

    @property
    def key_usage(self) -> ext.KeyUsage | None:
        return self.get("2.5.29.15")

    @property
    def ext_key_usage(self) -> ext.ExtKeyUsage | None:
        return self.get("2.5.29.37")

    @property
    def subject_alt_name(self) -> ext.AltName | None:
        return self.get("2.5.29.17")

    @property
    def name_constraints(self) -> ext.NameConstraints | None:
        return self.get("2.5.29.30")

    @property
    def policies(self) -> ext.CertificatePolicies | None:
        return self.get("2.5.29.32")

    @property
    def policy_mappings(self) -> ext.PolicyMappings | None:
        return self.get("2.5.29.33")

    @property
    def policy_constraints(self) -> ext.PolicyConstraints | None:
        return self.get("2.5.29.36")

    @property
    def inhibit_any_policy(self) -> ext.InhibitAnyPolicy | None:
        return self.get("2.5.29.54")

    @property
    def aki(self) -> ext.AuthorityKeyIdentifier | None:
        return self.get("2.5.29.35")

    @property
    def ski(self) -> ext.SubjectKeyIdentifier | None:
        return self.get("2.5.29.14")

    @property
    def crl_distribution_points(self) -> ext.CRLDistributionPoints | None:
        return self.get("2.5.29.31")

    @property
    def is_self_issued(self) -> bool:
        return self.issuer == self.subject

    @property
    def is_ca(self) -> bool:
        bc = self.basic_constraints
        return bool(bc and bc.ca)

    def unknown_critical(self) -> list[str]:
        return [e.oid for e in self.extensions.values() if e.critical and e.parsed is None]


def parse_certificate(data: bytes) -> Certificate:
    """Parse one DER certificate. Raises DERError or ParseError."""
    top = Reader(der.decode(data).sequence("Certificate"), "Certificate")
    tbs_node = top.next("tbsCertificate")
    outer_alg = parse_algorithm(top.next("signatureAlgorithm"))
    signature = top.next("signatureValue").as_bytes_bits()
    top.done()

    r = Reader(tbs_node.sequence("TBSCertificate"), "TBSCertificate")
    version = 1
    version_node = r.optional_context(0)
    if version_node is not None:
        number = version_node.explicit("version").as_int()
        if number == 0:
            raise ParseError("version v1 is the default and must be omitted in DER")
        if number not in (1, 2):
            raise ParseError(f"unknown certificate version {number + 1}")
        version = number + 1
    serial_node = r.next("serialNumber")
    serial = serial_node.as_int()
    if serial < 0:
        raise ParseError("serial number must not be negative (RFC 5280 4.1.2.2)")
    if len(serial_node.content) > MAX_SERIAL_OCTETS + 1 or serial.bit_length() > 8 * MAX_SERIAL_OCTETS:
        raise ParseError("serial number is longer than 20 octets")
    inner_alg = parse_algorithm(r.next("signature"))
    if inner_alg.raw != outer_alg.raw:
        raise ParseError("signatureAlgorithm differs from tbsCertificate.signature (RFC 5280 4.1.1.2)")
    issuer = parse_name(r.next("issuer"))
    if not issuer:
        raise ParseError("issuer name must not be empty (RFC 5280 4.1.2.4)")
    validity = r.next("validity").sequence("Validity")
    if len(validity) != 2:
        raise ParseError("Validity must have two elements")
    not_before = parse_time(validity[0], "notBefore")
    not_after = parse_time(validity[1], "notAfter")
    subject = parse_name(r.next("subject"))
    spki_node = r.next("subjectPublicKeyInfo")
    spki_parts = spki_node.sequence("SubjectPublicKeyInfo")
    if len(spki_parts) != 2:
        raise ParseError("SubjectPublicKeyInfo must have two elements")
    spki = SubjectPublicKeyInfo(parse_algorithm(spki_parts[0]), spki_parts[1].as_bytes_bits(),
                                spki_node.raw)
    issuer_uid = r.optional_context(1)
    subject_uid = r.optional_context(2)
    ext_node = r.optional_context(3)
    r.done()
    if (issuer_uid or subject_uid) and version < 2:
        raise ParseError("unique identifiers need version 2 or 3")
    if ext_node is not None and version != 3:
        raise ParseError("extensions need version 3")
    extensions = (ext.parse_extensions(ext_node.explicit("extensions"), ext.CERT_PARSERS)
                  if ext_node is not None else {})
    san = extensions.get("2.5.29.17")
    if not subject and not (san and san.critical):
        raise ParseError("an empty subject needs a critical subjectAltName (RFC 5280 4.1.2.6)")
    return Certificate(
        raw=bytes(data), tbs_raw=tbs_node.raw, version=version, serial=serial,
        signature_algorithm=outer_alg, issuer=issuer, subject=subject,
        not_before=not_before, not_after=not_after, spki=spki,
        issuer_unique_id=None if issuer_uid is None else issuer_uid.bits_content("issuerUniqueID")[0],
        subject_unique_id=None if subject_uid is None else subject_uid.bits_content("subjectUniqueID")[0],
        extensions=extensions, signature=signature)


def load_certificates(data: bytes) -> list[Certificate]:
    """Certificates from PEM (all CERTIFICATE blocks) or a single DER blob."""
    return [parse_certificate(blob) for blob in pem.load_ders(data, "CERTIFICATE")]
