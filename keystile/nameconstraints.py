"""Name constraints (RFC 5280 4.2.1.10 and 6.1.4 (g))."""

from __future__ import annotations

from .errors import ValidationError
from .extensions import NameConstraints
from .names import GeneralName
from .x509 import Certificate

EMAIL_ATTRIBUTE = "1.2.840.113549.1.9.1"
COMMON_NAME = "2.5.4.3"
_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_")


def looks_like_host(text: str) -> bool:
    """True for a common name that software may read as a DNS name.

    Two or more dot-separated labels of letters, digits, hyphens and
    underscores, with an optional `*` as the whole first label and an optional
    trailing dot.  Dotted IPv4 addresses match too, on purpose: a client that
    still matches hosts against the CN would compare those as text.
    """
    labels = text.lower().removesuffix(".").split(".")
    if len(labels) < 2 or len(text) > 253:
        return False
    if labels[0] == "*":
        labels = labels[1:]
    return all(label and _LABEL_CHARS.issuperset(label) for label in labels)


def dns_may_cover(name: str, base: str) -> bool:
    """True when a wildcard `name` can match a host inside the subtree `base`.

    `*.example.com` is not inside the excluded subtree `www.example.com` as a
    string, but it matches that host, so an excluded subtree has to refuse it.
    """
    name, base = name.lower(), base.lower()
    if not name.startswith("*."):
        return False
    # Deliberately broad: any subtree at or below the wildcard's parent domain counts.
    return dns_within(base.lstrip("."), name[2:]) or dns_within(name[2:], base)
SUPPORTED = frozenset({"dns", "email", "ip", "dirName", "uri"})


def dns_within(name: str, base: str) -> bool:
    """`name` equals `base` or adds labels to its left. A leading dot means subdomains only."""
    name, base = name.lower(), base.lower()
    if not base or name == base:
        return True
    if base.startswith("."):
        return name.endswith(base)
    return name.endswith("." + base)


def _host_within(host: str, base: str) -> bool:
    """Host rule shared by email and URI constraints: exact host, or `.domain` for subdomains."""
    host, base = host.lower(), base.lower()
    if base.startswith("."):
        return host.endswith(base) and len(host) > len(base)
    return host == base


def email_within(name: str, base: str) -> bool:
    local, at, host = name.rpartition("@")
    if not at or not local or not host:
        raise ValidationError("name-syntax", f"rfc822Name {name!r} is not a mailbox")
    if "@" in base:
        base_local, _, base_host = base.rpartition("@")
        return local == base_local and host.lower() == base_host.lower()
    return _host_within(host, base)


def uri_host(uri: str) -> str:
    scheme, sep, rest = uri.partition("://")
    if not sep or not scheme:
        raise ValidationError("name-syntax", f"URI {uri!r} has no authority part")
    authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].rpartition("@")[2]
    if authority.startswith("["):
        host = authority.partition("]")[0] + "]"
    else:
        host = authority.split(":", 1)[0]
    if not host:
        raise ValidationError("name-syntax", f"URI {uri!r} has no host")
    return host


def ip_within(address: bytes, base: bytes) -> bool:
    if len(base) != 2 * len(address):
        return False
    half = len(address)
    return all(a & m == b & m for a, b, m in zip(address, base[:half], base[half:]))


def within(name: GeneralName, base: GeneralName) -> bool:
    """True when `name` falls inside the subtree `base` (same kind assumed)."""
    if name.kind == "dns":
        return dns_within(name.value, base.value)
    if name.kind == "email":
        return email_within(name.value, base.value)
    if name.kind == "uri":
        return _host_within(uri_host(name.value), base.value)
    if name.kind == "ip":
        return ip_within(name.value, base.value)
    if name.kind == "dirName":
        return name.value.is_within(base.value)
    raise ValidationError("constraint-type", f"name constraints on {name.kind} are not supported")


def names_of(cert: Certificate, target: bool = False) -> list[GeneralName]:
    """Every name the constraints apply to: subject DN, legacy email attributes, and the SAN.

    For the target certificate a host-like common name also counts as a
    dNSName, whether or not a subjectAltName is present.  RFC 5280 does not ask
    for this, but software that still matches a host against the CN (RFC 6125
    6.4.4) would otherwise let a CA step around its dNSName constraints.
    OpenSSL does the same when the certificate has no dNSName.
    """
    out: list[GeneralName] = []
    if cert.subject:
        out.append(GeneralName("dirName", cert.subject))
        out.extend(GeneralName("email", v) for v in cert.subject.values(EMAIL_ATTRIBUTE))
    san = cert.subject_alt_name
    if san:
        out.extend(san.names)
    if target:
        for value in cert.subject.values(COMMON_NAME):
            host = value.strip()
            if looks_like_host(host) and GeneralName("dns", host) not in out:
                out.append(GeneralName("dns", host))
    return out


class ConstraintSet:
    """Accumulated constraints of the path so far.

    RFC 5280 intersects permitted subtrees and unions excluded ones.  Keeping
    one permitted list per CA and requiring a match in every list that mentions
    the name's type gives the same answer as an explicit intersection.
    """

    def __init__(self) -> None:
        self.permitted_layers: list[tuple[GeneralName, ...]] = []
        self.excluded: list[GeneralName] = []

    def add(self, constraints: NameConstraints | None) -> None:
        if constraints is None:
            return
        if constraints.permitted:
            self.permitted_layers.append(constraints.permitted)
        self.excluded.extend(constraints.excluded)

    def check(self, cert: Certificate, depth: int, target: bool = False) -> None:
        if not self.permitted_layers and not self.excluded:
            return
        for name in names_of(cert, target):
            for base in self.excluded:
                if base.kind != name.kind:
                    continue
                if within(name, base) or (name.kind == "dns" and dns_may_cover(name.value, base.value)):
                    raise ValidationError(
                        "name-excluded", f"{name} is inside the excluded subtree {base}", depth)
            for layer in self.permitted_layers:
                same = [base for base in layer if base.kind == name.kind]
                if same and not any(within(name, base) for base in same):
                    raise ValidationError(
                        "name-not-permitted", f"{name} is outside every permitted subtree", depth)
