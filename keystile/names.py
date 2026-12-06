"""Distinguished names and GeneralName (RFC 5280 4.1.2.4, 4.2.1.6, 7.1)."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field

from . import der, oids
from .errors import DERError, ParseError


def _canon(text: str) -> str:
    """Comparison form: NFKC, case folded, inner whitespace collapsed (RFC 5280 7.1, simplified)."""
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


@dataclass(frozen=True)
class Attribute:
    oid: str
    tag: int | None  # universal string tag, or None when the value is not a string
    value: str       # text, or hex of the raw value when tag is None

    def canonical(self) -> tuple[str, str]:
        return (self.oid, _canon(self.value) if self.tag is not None else "#" + self.value)

    def __str__(self) -> str:
        text = self.value if self.tag is not None else "#" + self.value
        for ch in '\\,+"<>;=':
            text = text.replace(ch, "\\" + ch)
        return f"{oids.name(self.oid)}={text}"


@dataclass(frozen=True)
class Name:
    rdns: tuple[tuple[Attribute, ...], ...]
    raw: bytes = field(compare=False, repr=False, default=b"")

    def canonical(self) -> tuple[tuple[tuple[str, str], ...], ...]:
        """Comparison form of the whole name, computed once per Name."""
        cached = self.__dict__.get("_canonical")
        if cached is None:
            cached = tuple(tuple(sorted(a.canonical() for a in rdn)) for rdn in self.rdns)
            object.__setattr__(self, "_canonical", cached)
        return cached

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Name) and self.canonical() == other.canonical()

    def __hash__(self) -> int:
        return hash(self.canonical())

    def __bool__(self) -> bool:
        return bool(self.rdns)

    def __str__(self) -> str:
        return ", ".join("+".join(str(a) for a in rdn) for rdn in self.rdns) or "(empty)"

    def is_within(self, base: "Name") -> bool:
        """True when `base` is a prefix of this name, RDN by RDN (directoryName subtree)."""
        mine, theirs = self.canonical(), base.canonical()
        return len(theirs) <= len(mine) and mine[:len(theirs)] == theirs

    def values(self, oid: str) -> list[str]:
        return [a.value for rdn in self.rdns for a in rdn if a.oid == oid and a.tag is not None]


def parse_name(node: der.Node) -> Name:
    rdns = []
    for rdn_node in node.sequence("Name"):
        attrs = []
        for atv in rdn_node.set_of("RelativeDistinguishedName"):
            parts = atv.sequence("AttributeTypeAndValue")
            if len(parts) != 2:
                raise ParseError("AttributeTypeAndValue must have two elements")
            oid = parts[0].as_oid()
            value = parts[1]
            if value.cls == der.UNIVERSAL and value.number in der.STRING_TAGS:
                attrs.append(Attribute(oid, value.number, value.as_string()))
            else:
                attrs.append(Attribute(oid, None, value.raw.hex()))
        if not attrs:
            raise ParseError("RelativeDistinguishedName must not be empty")
        rdns.append(tuple(attrs))
    return Name(tuple(rdns), node.raw)


GN_KINDS = {0: "otherName", 1: "email", 2: "dns", 3: "x400Address", 4: "dirName",
            5: "ediPartyName", 6: "uri", 7: "ip", 8: "registeredID"}


@dataclass(frozen=True)
class GeneralName:
    kind: str
    value: object  # str for email/dns/uri/registeredID, Name for dirName, bytes otherwise

    def __str__(self) -> str:
        if self.kind == "ip":
            return f"ip:{format_ip(self.value)}"
        if isinstance(self.value, bytes):
            return f"{self.kind}:#{self.value.hex()}"
        return f"{self.kind}:{self.value}"


def format_ip(raw: bytes) -> str:
    def one(part: bytes) -> str:
        if len(part) == 4:
            return ".".join(str(b) for b in part)
        return ":".join(f"{int.from_bytes(part[i:i + 2], 'big'):x}" for i in range(0, 16, 2))
    if len(raw) in (4, 16):
        return one(raw)
    half = len(raw) // 2
    return f"{one(raw[:half])}/{one(raw[half:])}"


def parse_general_name(node: der.Node, constraint: bool = False) -> GeneralName:
    if node.cls != der.CONTEXT or node.number not in GN_KINDS:
        raise ParseError(f"GeneralName: unexpected {node.describe()}")
    kind = GN_KINDS[node.number]
    if kind in ("email", "dns", "uri"):
        text = node.string_content(der.IA5_STRING)
        if kind != "dns" and not text and not constraint:
            raise ParseError(f"GeneralName: empty {kind}")
        return GeneralName(kind, text)
    if kind == "dirName":
        return GeneralName(kind, parse_name(node.explicit("directoryName")))
    if kind == "ip":
        if node.constructed:
            raise DERError("iPAddress must be primitive")
        if len(node.content) not in ((8, 32) if constraint else (4, 16)):
            raise ParseError("iPAddress has an invalid length")
        return GeneralName(kind, node.content)
    if kind == "registeredID":
        return GeneralName(kind, node.oid_content())
    if not node.constructed:
        raise ParseError(f"GeneralName: {kind} must be constructed")
    return GeneralName(kind, node.raw)


def parse_general_names(node: der.Node, what: str) -> tuple[GeneralName, ...]:
    names = tuple(parse_general_name(kid) for kid in node.children())
    if not names:
        raise ParseError(f"{what}: GeneralNames must not be empty")
    return names
