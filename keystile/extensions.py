"""Certificate and CRL extension parsing (RFC 5280 4.2 and 5.2)."""

from __future__ import annotations

from dataclasses import dataclass

from . import der
from .der import Reader
from .errors import ParseError
from .names import Attribute, GeneralName, parse_general_name, parse_general_names, parse_name

KEY_USAGE_BITS = ("digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment",
                  "keyAgreement", "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly")
REASON_BITS = ("unused", "keyCompromise", "cACompromise", "affiliationChanged", "superseded",
               "cessationOfOperation", "certificateHold", "privilegeWithdrawn", "aACompromise")
ALL_REASONS = frozenset(REASON_BITS[1:])
CRL_REASONS = {0: "unspecified", 1: "keyCompromise", 2: "cACompromise", 3: "affiliationChanged",
               4: "superseded", 5: "cessationOfOperation", 6: "certificateHold",
               8: "removeFromCRL", 9: "privilegeWithdrawn", 10: "aACompromise"}


@dataclass(frozen=True)
class Extension:
    oid: str
    critical: bool
    value: bytes
    parsed: object | None  # None when keystile does not know the extension


@dataclass(frozen=True)
class BasicConstraints:
    ca: bool
    path_len: int | None


@dataclass(frozen=True)
class KeyUsage:
    bits: frozenset[str]


@dataclass(frozen=True)
class ExtKeyUsage:
    purposes: tuple[str, ...]


@dataclass(frozen=True)
class AltName:
    names: tuple[GeneralName, ...]


@dataclass(frozen=True)
class NameConstraints:
    permitted: tuple[GeneralName, ...]
    excluded: tuple[GeneralName, ...]


@dataclass(frozen=True)
class PolicyInformation:
    oid: str
    qualifiers: tuple[tuple[str, str], ...]  # (qualifier id, text or hex)


@dataclass(frozen=True)
class CertificatePolicies:
    policies: tuple[PolicyInformation, ...]


@dataclass(frozen=True)
class PolicyMappings:
    mappings: tuple[tuple[str, str], ...]  # (issuerDomainPolicy, subjectDomainPolicy)


@dataclass(frozen=True)
class PolicyConstraints:
    require_explicit: int | None
    inhibit_mapping: int | None


@dataclass(frozen=True)
class InhibitAnyPolicy:
    skip_certs: int


@dataclass(frozen=True)
class AuthorityKeyIdentifier:
    key_id: bytes | None
    issuer: tuple[GeneralName, ...]
    serial: int | None


@dataclass(frozen=True)
class SubjectKeyIdentifier:
    key_id: bytes


@dataclass(frozen=True)
class DistributionPoint:
    full_names: tuple[GeneralName, ...]
    relative_name: tuple[Attribute, ...]
    reasons: frozenset[str] | None
    crl_issuer: tuple[GeneralName, ...]


@dataclass(frozen=True)
class CRLDistributionPoints:
    points: tuple[DistributionPoint, ...]


@dataclass(frozen=True)
class AuthorityInfoAccess:
    entries: tuple[tuple[str, GeneralName], ...]


@dataclass(frozen=True)
class IssuingDistributionPoint:
    full_names: tuple[GeneralName, ...]
    relative_name: tuple[Attribute, ...]
    only_user_certs: bool
    only_ca_certs: bool
    only_some_reasons: frozenset[str] | None
    indirect: bool
    only_attribute_certs: bool


def _uint(node: der.Node, what: str) -> int:
    value = node.int_content(what)
    if value < 0 or value.bit_length() > 31:
        raise ParseError(f"{what} must be a small non-negative integer")
    return value


def _flags(node: der.Node, names: tuple[str, ...], what: str) -> frozenset[str]:
    bits = node.named_bits(what)
    if not bits:
        raise ParseError(f"{what}: at least one bit must be set")
    if max(bits) >= len(names):
        raise ParseError(f"{what}: unknown bit {max(bits)}")
    return frozenset(names[i] for i in bits)


def _basic_constraints(node: der.Node) -> BasicConstraints:
    r = Reader(node.sequence("BasicConstraints"), "BasicConstraints")
    ca = False
    flag = r.optional_universal(der.BOOLEAN)
    if flag is not None:
        ca = flag.as_bool()
        if not ca:
            raise ParseError("BasicConstraints: cA FALSE is the default and must be omitted in DER")
    length = r.optional_universal(der.INTEGER)
    r.done()
    return BasicConstraints(ca, None if length is None else _uint(length, "pathLenConstraint"))


def _key_usage(node: der.Node) -> KeyUsage:
    return KeyUsage(_flags(node.expect(der.BIT_STRING, "KeyUsage"), KEY_USAGE_BITS, "KeyUsage"))


def _ext_key_usage(node: der.Node) -> ExtKeyUsage:
    purposes = tuple(kid.as_oid() for kid in node.sequence("ExtKeyUsage"))
    if not purposes:
        raise ParseError("ExtKeyUsage must not be empty")
    return ExtKeyUsage(purposes)


def _alt_name(node: der.Node) -> AltName:
    return AltName(parse_general_names(node.expect(der.SEQUENCE, "GeneralNames"), "altName"))


def _subtrees(node: der.Node) -> tuple[GeneralName, ...]:
    out = []
    for subtree in node.children():
        parts = subtree.sequence("GeneralSubtree")
        if len(parts) != 1:
            raise ParseError("GeneralSubtree: minimum and maximum must be absent (RFC 5280 4.2.1.10)")
        out.append(parse_general_name(parts[0], constraint=True))
    if not out:
        raise ParseError("GeneralSubtrees must not be empty")
    return tuple(out)


def _name_constraints(node: der.Node) -> NameConstraints:
    r = Reader(node.sequence("NameConstraints"), "NameConstraints")
    permitted = r.optional_context(0)
    excluded = r.optional_context(1)
    r.done()
    if permitted is None and excluded is None:
        raise ParseError("NameConstraints must contain permitted or excluded subtrees")
    return NameConstraints(_subtrees(permitted) if permitted else (),
                           _subtrees(excluded) if excluded else ())


def _certificate_policies(node: der.Node) -> CertificatePolicies:
    out, seen = [], set()
    for info in node.sequence("CertificatePolicies"):
        r = Reader(info.sequence("PolicyInformation"), "PolicyInformation")
        oid = r.next("policyIdentifier").as_oid()
        if oid in seen:
            raise ParseError(f"certificate policy {oid} appears twice (RFC 5280 4.2.1.4)")
        seen.add(oid)
        quals = []
        qual_node = r.optional_universal(der.SEQUENCE)
        r.done()
        if qual_node is not None:
            for qual in qual_node.children():
                parts = qual.sequence("PolicyQualifierInfo")
                if len(parts) != 2:
                    raise ParseError("PolicyQualifierInfo must have two elements")
                text = (parts[1].as_ia5() if parts[1].is_universal(der.IA5_STRING)
                        else parts[1].raw.hex())
                quals.append((parts[0].as_oid(), text))
            if not quals:
                raise ParseError("policyQualifiers must not be empty")
        out.append(PolicyInformation(oid, tuple(quals)))
    if not out:
        raise ParseError("CertificatePolicies must not be empty")
    return CertificatePolicies(tuple(out))


def _policy_mappings(node: der.Node) -> PolicyMappings:
    out = []
    for item in node.sequence("PolicyMappings"):
        parts = item.sequence("PolicyMapping")
        if len(parts) != 2:
            raise ParseError("PolicyMapping must have two elements")
        out.append((parts[0].as_oid(), parts[1].as_oid()))
    if not out:
        raise ParseError("PolicyMappings must not be empty")
    return PolicyMappings(tuple(out))


def _policy_constraints(node: der.Node) -> PolicyConstraints:
    r = Reader(node.sequence("PolicyConstraints"), "PolicyConstraints")
    explicit = r.optional_context(0)
    inhibit = r.optional_context(1)
    r.done()
    if explicit is None and inhibit is None:
        raise ParseError("PolicyConstraints must not be empty")
    return PolicyConstraints(None if explicit is None else _uint(explicit, "requireExplicitPolicy"),
                             None if inhibit is None else _uint(inhibit, "inhibitPolicyMapping"))


def _inhibit_any(node: der.Node) -> InhibitAnyPolicy:
    return InhibitAnyPolicy(_uint(node.expect(der.INTEGER, "InhibitAnyPolicy"), "InhibitAnyPolicy"))


def _aki(node: der.Node) -> AuthorityKeyIdentifier:
    r = Reader(node.sequence("AuthorityKeyIdentifier"), "AuthorityKeyIdentifier")
    key_id = r.optional_context(0)
    issuer = r.optional_context(1)
    serial = r.optional_context(2)
    r.done()
    if key_id is not None and key_id.constructed:
        raise ParseError("keyIdentifier must be primitive")
    if (issuer is None) != (serial is None):
        raise ParseError("authorityCertIssuer and authorityCertSerialNumber must appear together")
    return AuthorityKeyIdentifier(
        None if key_id is None else key_id.content,
        parse_general_names(issuer, "authorityCertIssuer") if issuer else (),
        None if serial is None else serial.int_content("authorityCertSerialNumber"))


def _ski(node: der.Node) -> SubjectKeyIdentifier:
    return SubjectKeyIdentifier(node.as_octets())


def _dp_name(node: der.Node) -> tuple[tuple[GeneralName, ...], tuple[Attribute, ...]]:
    inner = node.explicit("DistributionPointName")
    if inner.is_context(0):
        return parse_general_names(inner, "fullName"), ()
    if inner.is_context(1):
        # nameRelativeToCRLIssuer is an IMPLICIT RelativeDistinguishedName (a SET).
        fake = der.decode(der.enc_seq(der.enc_tlv(der.UNIVERSAL, True, der.SET, inner.content)))
        return (), parse_name(fake).rdns[0]
    raise ParseError(f"DistributionPointName: unexpected {inner.describe()}")


def _crl_distribution_points(node: der.Node) -> CRLDistributionPoints:
    out = []
    for point in node.sequence("CRLDistributionPoints"):
        r = Reader(point.sequence("DistributionPoint"), "DistributionPoint")
        name = r.optional_context(0)
        reasons = r.optional_context(1)
        issuer = r.optional_context(2)
        r.done()
        if name is None and issuer is None:
            raise ParseError("DistributionPoint needs a distributionPoint or a cRLIssuer")
        full, relative = _dp_name(name) if name else ((), ())
        out.append(DistributionPoint(
            full, relative,
            None if reasons is None else _flags(reasons, REASON_BITS, "ReasonFlags"),
            parse_general_names(issuer, "cRLIssuer") if issuer else ()))
    if not out:
        raise ParseError("CRLDistributionPoints must not be empty")
    return CRLDistributionPoints(tuple(out))


def _aia(node: der.Node) -> AuthorityInfoAccess:
    out = []
    for item in node.sequence("AuthorityInfoAccess"):
        parts = item.sequence("AccessDescription")
        if len(parts) != 2:
            raise ParseError("AccessDescription must have two elements")
        out.append((parts[0].as_oid(), parse_general_name(parts[1])))
    if not out:
        raise ParseError("AuthorityInfoAccess must not be empty")
    return AuthorityInfoAccess(tuple(out))


def _true_flag(node: der.Node | None, what: str) -> bool:
    if node is None:
        return False
    if node.constructed or node.content != b"\xff":
        raise ParseError(f"{what}: a present DEFAULT FALSE boolean must be TRUE (FF)")
    return True


def _idp(node: der.Node) -> IssuingDistributionPoint:
    r = Reader(node.sequence("IssuingDistributionPoint"), "IssuingDistributionPoint")
    name = r.optional_context(0)
    user = _true_flag(r.optional_context(1), "onlyContainsUserCerts")
    ca = _true_flag(r.optional_context(2), "onlyContainsCACerts")
    reasons = r.optional_context(3)
    indirect = _true_flag(r.optional_context(4), "indirectCRL")
    attr = _true_flag(r.optional_context(5), "onlyContainsAttributeCerts")
    r.done()
    if user + ca + attr > 1:
        raise ParseError("IssuingDistributionPoint: at most one onlyContains flag may be set")
    full, relative = _dp_name(name) if name else ((), ())
    return IssuingDistributionPoint(
        full, relative, user, ca,
        None if reasons is None else _flags(reasons, REASON_BITS, "onlySomeReasons"),
        indirect, attr)


def _crl_number(node: der.Node) -> int:
    value = node.as_int()
    if value < 0:
        raise ParseError("CRL number must not be negative")
    return value


def _reason_code(node: der.Node) -> str:
    value = node.as_enum()
    if value not in CRL_REASONS:
        raise ParseError(f"unknown CRL reason code {value}")
    return CRL_REASONS[value]


def _certificate_issuer(node: der.Node) -> tuple[GeneralName, ...]:
    return parse_general_names(node.expect(der.SEQUENCE, "GeneralNames"), "certificateIssuer")


CERT_PARSERS = {
    "2.5.29.19": _basic_constraints, "2.5.29.15": _key_usage, "2.5.29.37": _ext_key_usage,
    "2.5.29.17": _alt_name, "2.5.29.18": _alt_name, "2.5.29.30": _name_constraints,
    "2.5.29.32": _certificate_policies, "2.5.29.33": _policy_mappings,
    "2.5.29.36": _policy_constraints, "2.5.29.54": _inhibit_any, "2.5.29.35": _aki,
    "2.5.29.14": _ski, "2.5.29.31": _crl_distribution_points, "2.5.29.46": _crl_distribution_points,
    "1.3.6.1.5.5.7.1.1": _aia,
}
CRL_PARSERS = {
    "2.5.29.35": _aki, "2.5.29.20": _crl_number, "2.5.29.27": _crl_number,
    "2.5.29.28": _idp, "2.5.29.18": _alt_name, "2.5.29.46": _crl_distribution_points,
    "1.3.6.1.5.5.7.1.1": _aia,
}
ENTRY_PARSERS = {
    "2.5.29.21": _reason_code, "2.5.29.24": lambda node: node.expect(der.GENERALIZED_TIME, "invalidityDate").as_time(),
    "2.5.29.29": _certificate_issuer,
}


def parse_extensions(node: der.Node, parsers: dict) -> dict[str, Extension]:
    """Parse `Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension` into an ordered dict."""
    out: dict[str, Extension] = {}
    for item in node.sequence("Extensions"):
        r = Reader(item.sequence("Extension"), "Extension")
        oid = r.next("extnID").as_oid()
        critical = False
        flag = r.optional_universal(der.BOOLEAN)
        if flag is not None:
            critical = flag.as_bool()
            if not critical:
                raise ParseError(f"extension {oid}: critical FALSE is the default and must be omitted in DER")
        value = r.next("extnValue").as_octets()
        r.done()
        if oid in out:
            raise ParseError(f"extension {oid} appears twice (RFC 5280 4.2)")
        parser = parsers.get(oid)
        out[oid] = Extension(oid, critical, value, parser(der.decode(value)) if parser else None)
    if not out:
        raise ParseError("Extensions must not be empty")
    return out
