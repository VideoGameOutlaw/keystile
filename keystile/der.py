"""Strict DER decoder and a small encoder.

The decoder accepts only the Distinguished Encoding Rules: definite minimal
lengths, minimal tag numbers, primitive strings, minimal integers, canonical
booleans.  Anything BER allows beyond that is rejected with DERError.  Nodes
are parsed lazily, level by level, so nesting is bounded by MAX_DEPTH and no
recursion happens inside the decoder itself.
"""

from __future__ import annotations

from datetime import datetime, timezone

from .errors import DERError

MAX_DEPTH = 48
MAX_INPUT = 8 * 1024 * 1024
MAX_CHILDREN = 100_000
MAX_OID_ARCS = 64

UNIVERSAL, APPLICATION, CONTEXT, PRIVATE = 0, 1, 2, 3

BOOLEAN, INTEGER, BIT_STRING, OCTET_STRING, NULL, OID = 1, 2, 3, 4, 5, 6
ENUMERATED, UTF8_STRING, SEQUENCE, SET = 10, 12, 16, 17
NUMERIC_STRING, PRINTABLE_STRING, TELETEX_STRING, IA5_STRING = 18, 19, 20, 22
UTC_TIME, GENERALIZED_TIME, VISIBLE_STRING, UNIVERSAL_STRING, BMP_STRING = 23, 24, 26, 28, 30

STRING_TAGS = frozenset({UTF8_STRING, NUMERIC_STRING, PRINTABLE_STRING, TELETEX_STRING,
                         IA5_STRING, VISIBLE_STRING, UNIVERSAL_STRING, BMP_STRING})
_PRINTABLE = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 '()+,-./:=?")
_NUMERIC = frozenset(b"0123456789 ")


class Node:
    """One TLV. `buf[start:end]` is the whole encoding, `buf[body:end]` the content."""

    __slots__ = ("buf", "start", "body", "end", "cls", "constructed", "number", "depth")

    def __init__(self, buf: bytes, start: int, body: int, end: int,
                 cls: int, constructed: bool, number: int, depth: int):
        self.buf, self.start, self.body, self.end = buf, start, body, end
        self.cls, self.constructed, self.number, self.depth = cls, constructed, number, depth

    @property
    def raw(self) -> bytes:
        return self.buf[self.start:self.end]

    @property
    def content(self) -> bytes:
        return self.buf[self.body:self.end]

    def is_universal(self, number: int) -> bool:
        return self.cls == UNIVERSAL and self.number == number

    def is_context(self, number: int) -> bool:
        return self.cls == CONTEXT and self.number == number

    def describe(self) -> str:
        return f"{('universal', 'application', 'context', 'private')[self.cls]} tag {self.number}"

    def expect(self, number: int, what: str) -> "Node":
        if not self.is_universal(number):
            raise DERError(f"{what}: expected universal tag {number}, found {self.describe()}")
        return self

    # -- constructed -------------------------------------------------------
    def children(self) -> list["Node"]:
        if not self.constructed:
            raise DERError(f"{self.describe()} is primitive, it has no children")
        if self.depth + 1 > MAX_DEPTH:
            raise DERError(f"nesting deeper than {MAX_DEPTH} levels")
        out: list[Node] = []
        pos = self.body
        while pos < self.end:
            node = _read(self.buf, pos, self.end, self.depth + 1)
            out.append(node)
            pos = node.end
            if len(out) > MAX_CHILDREN:
                raise DERError("too many elements in one constructed value")
        return out

    def sequence(self, what: str = "SEQUENCE") -> list["Node"]:
        return self.expect(SEQUENCE, what).children()

    def set_of(self, what: str = "SET") -> list["Node"]:
        """Children of a SET OF, checking the DER ordering rule (X.690 11.6)."""
        kids = self.expect(SET, what).children()
        for a, b in zip(kids, kids[1:]):
            if a.raw > b.raw:
                raise DERError(f"{what}: SET OF elements are not in DER order")
        return kids

    def explicit(self, what: str = "explicit tag") -> "Node":
        """The single value wrapped by an EXPLICIT tag."""
        if not self.constructed:
            raise DERError(f"{what}: explicit tag must be constructed")
        kids = self.children()
        if len(kids) != 1:
            raise DERError(f"{what}: explicit tag must wrap exactly one value")
        return kids[0]

    # -- primitive ---------------------------------------------------------
    def _prim(self, what: str) -> bytes:
        if self.constructed:
            raise DERError(f"{what} must be primitive in DER")
        return self.content

    def as_bool(self) -> bool:
        c = self.expect(BOOLEAN, "BOOLEAN")._prim("BOOLEAN")
        if c == b"\xff":
            return True
        if c == b"\x00":
            return False
        raise DERError("BOOLEAN must be encoded as 00 or FF")

    def int_content(self, what: str = "INTEGER") -> int:
        """Integer value of the content, whatever the tag (for IMPLICIT INTEGER)."""
        c = self._prim(what)
        if not c:
            raise DERError(f"{what} has no content")
        if len(c) > 1 and ((c[0] == 0 and c[1] < 0x80) or (c[0] == 0xFF and c[1] >= 0x80)):
            raise DERError(f"{what} is not minimally encoded")
        return int.from_bytes(c, "big", signed=True)

    def as_int(self) -> int:
        return self.expect(INTEGER, "INTEGER").int_content()

    def as_enum(self) -> int:
        return self.expect(ENUMERATED, "ENUMERATED").int_content("ENUMERATED")

    def as_null(self) -> None:
        if self.expect(NULL, "NULL")._prim("NULL"):
            raise DERError("NULL must be empty")

    def as_octets(self) -> bytes:
        return self.expect(OCTET_STRING, "OCTET STRING")._prim("OCTET STRING")

    def bits_content(self, what: str = "BIT STRING") -> tuple[bytes, int]:
        c = self._prim(what)
        if not c:
            raise DERError(f"{what} has no unused-bits octet")
        unused = c[0]
        if unused > 7 or (len(c) == 1 and unused):
            raise DERError(f"{what} has an invalid unused-bits count")
        if unused and c[-1] & ((1 << unused) - 1):
            raise DERError(f"{what} has non-zero padding bits")
        return c[1:], unused

    def as_bits(self) -> tuple[bytes, int]:
        return self.expect(BIT_STRING, "BIT STRING").bits_content()

    def as_bytes_bits(self) -> bytes:
        """A BIT STRING that must hold whole octets (keys, signatures)."""
        data, unused = self.as_bits()
        if unused:
            raise DERError("BIT STRING must contain a whole number of octets here")
        return data

    def named_bits(self, what: str = "BIT STRING") -> set[int]:
        """Set of bit positions of a named-bit list (X.690 11.2.2: no trailing zeros)."""
        data, unused = self.bits_content(what)
        if data and not (data[-1] >> unused) & 1:
            raise DERError(f"{what}: named bit list has trailing zero bits")
        return {i for i in range(len(data) * 8 - unused) if data[i // 8] & (0x80 >> (i % 8))}

    def oid_content(self) -> str:
        c = self._prim("OBJECT IDENTIFIER")
        if not c or c[-1] & 0x80:
            raise DERError("OBJECT IDENTIFIER is truncated")
        arcs: list[int] = []
        value = 0
        fresh = True
        for byte in c:
            if fresh and byte == 0x80:
                raise DERError("OBJECT IDENTIFIER arc is not minimally encoded")
            fresh = False
            value = (value << 7) | (byte & 0x7F)
            if value.bit_length() > 128:
                raise DERError("OBJECT IDENTIFIER arc is too large")
            if not byte & 0x80:
                arcs.append(value)
                value = 0
                fresh = True
        if len(arcs) + 1 > MAX_OID_ARCS:
            raise DERError("OBJECT IDENTIFIER has too many arcs")
        first = min(arcs[0] // 40, 2)
        return ".".join(str(a) for a in [first, arcs[0] - 40 * first, *arcs[1:]])

    def as_oid(self) -> str:
        return self.expect(OID, "OBJECT IDENTIFIER").oid_content()

    def string_content(self, tag: int) -> str:
        c = self._prim("string")
        try:
            if tag == UTF8_STRING:
                return c.decode("utf-8")
            if tag == PRINTABLE_STRING:
                if not _PRINTABLE.issuperset(c):
                    raise DERError("PrintableString holds a character outside its alphabet")
                return c.decode("ascii")
            if tag == NUMERIC_STRING:
                if not _NUMERIC.issuperset(c):
                    raise DERError("NumericString holds a character outside its alphabet")
                return c.decode("ascii")
            if tag in (IA5_STRING, VISIBLE_STRING):
                return c.decode("ascii")
            if tag == TELETEX_STRING:
                return c.decode("latin-1")
            if tag == BMP_STRING:
                if len(c) % 2:
                    raise DERError("BMPString has an odd length")
                text = c.decode("utf-16-be", "surrogatepass")
                if any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
                    raise DERError("BMPString holds a surrogate code unit")
                return text
            if tag == UNIVERSAL_STRING:
                return c.decode("utf-32-be")
        except (UnicodeDecodeError, ValueError) as exc:
            raise DERError(f"string is not valid for universal tag {tag}: {exc}") from None
        raise DERError(f"universal tag {tag} is not a string type")

    def as_string(self) -> str:
        if self.cls != UNIVERSAL or self.number not in STRING_TAGS:
            raise DERError(f"expected a string type, found {self.describe()}")
        return self.string_content(self.number)

    def as_ia5(self) -> str:
        return self.expect(IA5_STRING, "IA5String").string_content(IA5_STRING)

    def as_time(self) -> datetime:
        """UTCTime or GeneralizedTime in the RFC 5280 profile (seconds, Z, no fractions)."""
        if self.is_universal(UTC_TIME):
            c, digits = self._prim("UTCTime"), 12
        elif self.is_universal(GENERALIZED_TIME):
            c, digits = self._prim("GeneralizedTime"), 14
        else:
            raise DERError(f"expected a time, found {self.describe()}")
        if len(c) != digits + 1 or c[-1:] != b"Z" or not c[:-1].isdigit():
            raise DERError("time must be YYMMDDHHMMSSZ or YYYYMMDDHHMMSSZ")
        text = c[:-1].decode("ascii")
        if digits == 12:
            yy = int(text[:2])
            year = 2000 + yy if yy < 50 else 1900 + yy
            rest = text[2:]
        else:
            year, rest = int(text[:4]), text[4:]
        parts = [int(rest[i:i + 2]) for i in range(0, 10, 2)]
        try:
            return datetime(year, *parts, tzinfo=timezone.utc)
        except ValueError as exc:
            raise DERError(f"time is not a real date: {exc}") from None


def _read(buf: bytes, pos: int, limit: int, depth: int) -> Node:
    start = pos
    if pos >= limit:
        raise DERError("truncated: no tag octet")
    first = buf[pos]
    pos += 1
    cls, constructed, number = first >> 6, bool(first & 0x20), first & 0x1F
    if number == 0x1F:
        number = 0
        count = 0
        while True:
            if pos >= limit:
                raise DERError("truncated inside a high tag number")
            byte = buf[pos]
            pos += 1
            if count == 0 and byte == 0x80:
                raise DERError("high tag number is not minimally encoded")
            number = (number << 7) | (byte & 0x7F)
            count += 1
            if count > 4:
                raise DERError("tag number is too large")
            if not byte & 0x80:
                break
        if number < 31:
            raise DERError("high tag number form used for a tag below 31")
    if pos >= limit:
        raise DERError("truncated: no length octet")
    length = buf[pos]
    pos += 1
    if length == 0x80:
        raise DERError("indefinite length is BER, not DER")
    if length > 0x80:
        count = length & 0x7F
        if count > 4:
            raise DERError("length uses more than four octets")
        if pos + count > limit:
            raise DERError("truncated inside a long-form length")
        if buf[pos] == 0:
            raise DERError("long-form length has a leading zero octet")
        length = int.from_bytes(buf[pos:pos + count], "big")
        pos += count
        if length < 0x80:
            raise DERError("long form used for a length below 128")
    if length > limit - pos:
        raise DERError("truncated: content runs past the end of its container")
    if cls == UNIVERSAL:
        if number == 0:
            raise DERError("end-of-contents tag is not allowed in DER")
        if number in (SEQUENCE, SET):
            if not constructed:
                raise DERError("SEQUENCE and SET must be constructed")
        elif constructed:
            raise DERError(f"universal tag {number} must be primitive in DER")
    return Node(buf, start, pos, pos + length, cls, constructed, number, depth)


def decode(data: bytes) -> Node:
    """Decode exactly one DER value; trailing bytes are an error."""
    if not isinstance(data, (bytes, bytearray)):
        raise DERError("input must be bytes")
    data = bytes(data)
    if len(data) > MAX_INPUT:
        raise DERError(f"input larger than {MAX_INPUT} bytes")
    node = _read(data, 0, len(data), 0)
    if node.end != len(data):
        raise DERError(f"{len(data) - node.end} trailing bytes after the value")
    return node


def walk(node: Node):
    """Yield every node of the tree, depth first, without recursion."""
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        if cur.constructed:
            stack.extend(reversed(cur.children()))


class Reader:
    """Sequential cursor over the children of a constructed value."""

    def __init__(self, nodes: list[Node], what: str):
        self.nodes, self.pos, self.what = nodes, 0, what

    def peek(self) -> Node | None:
        return self.nodes[self.pos] if self.pos < len(self.nodes) else None

    def next(self, field: str) -> Node:
        if self.pos >= len(self.nodes):
            raise DERError(f"{self.what}: missing {field}")
        self.pos += 1
        return self.nodes[self.pos - 1]

    def optional_universal(self, number: int) -> Node | None:
        node = self.peek()
        if node is not None and node.is_universal(number):
            self.pos += 1
            return node
        return None

    def optional_context(self, number: int) -> Node | None:
        node = self.peek()
        if node is not None and node.is_context(number):
            self.pos += 1
            return node
        return None

    def done(self) -> None:
        if self.pos != len(self.nodes):
            raise DERError(f"{self.what}: unexpected trailing element ({self.nodes[self.pos].describe()})")


# -- encoder -----------------------------------------------------------------

def enc_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def enc_tag(cls: int, constructed: bool, number: int) -> bytes:
    lead = (cls << 6) | (0x20 if constructed else 0)
    if number < 31:
        return bytes([lead | number])
    parts = [number & 0x7F]
    number >>= 7
    while number:
        parts.append(0x80 | (number & 0x7F))
        number >>= 7
    return bytes([lead | 0x1F, *reversed(parts)])


def enc_tlv(cls: int, constructed: bool, number: int, content: bytes) -> bytes:
    return enc_tag(cls, constructed, number) + enc_length(len(content)) + content


def enc_seq(*parts: bytes) -> bytes:
    return enc_tlv(UNIVERSAL, True, SEQUENCE, b"".join(parts))


def enc_set(*parts: bytes) -> bytes:
    return enc_tlv(UNIVERSAL, True, SET, b"".join(sorted(parts)))


def enc_int(value: int) -> bytes:
    size = (value.bit_length() + 8) // 8 if value >= 0 else ((value + 1).bit_length() + 8) // 8
    return enc_tlv(UNIVERSAL, False, INTEGER, value.to_bytes(size, "big", signed=True))


def enc_bool(value: bool) -> bytes:
    return enc_tlv(UNIVERSAL, False, BOOLEAN, b"\xff" if value else b"\x00")


def enc_null() -> bytes:
    return b"\x05\x00"


def enc_octets(data: bytes) -> bytes:
    return enc_tlv(UNIVERSAL, False, OCTET_STRING, data)


def enc_bits(data: bytes, unused: int = 0) -> bytes:
    return enc_tlv(UNIVERSAL, False, BIT_STRING, bytes([unused]) + data)


def enc_oid(dotted: str) -> bytes:
    try:
        arcs = [int(part) for part in dotted.split(".")]
    except ValueError:
        raise DERError(f"not a dotted OID: {dotted!r}") from None
    if len(arcs) < 2 or arcs[0] > 2 or min(arcs) < 0 or (arcs[0] < 2 and arcs[1] > 39):
        raise DERError(f"not a valid OID: {dotted!r}")
    out = bytearray()
    for arc in [arcs[0] * 40 + arcs[1], *arcs[2:]]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out.extend(reversed(chunk))
    return enc_tlv(UNIVERSAL, False, OID, bytes(out))


def enc_string(tag: int, text: str) -> bytes:
    codec = {UTF8_STRING: "utf-8", BMP_STRING: "utf-16-be", UNIVERSAL_STRING: "utf-32-be",
             TELETEX_STRING: "latin-1"}.get(tag, "ascii")
    return enc_tlv(UNIVERSAL, False, tag, text.encode(codec))


def enc_time(when: datetime) -> bytes:
    """UTCTime through 2049, GeneralizedTime from 2050 (RFC 5280 4.1.2.5)."""
    when = when.astimezone(timezone.utc)
    if 1950 <= when.year < 2050:
        return enc_tlv(UNIVERSAL, False, UTC_TIME, when.strftime("%y%m%d%H%M%SZ").encode())
    return enc_tlv(UNIVERSAL, False, GENERALIZED_TIME,
                   f"{when.year:04d}{when.strftime('%m%d%H%M%SZ')}".encode())


def enc_context(number: int, content: bytes, constructed: bool = False) -> bytes:
    return enc_tlv(CONTEXT, constructed, number, content)


def reencode(node: Node) -> bytes:
    """Rebuild the encoding of a decoded tree from its parts (round-trip check).

    Recursion is safe here: children() refuses to go deeper than MAX_DEPTH.
    """
    if node.constructed:
        content = b"".join(reencode(kid) for kid in node.children())
    else:
        content = node.content
    return enc_tlv(node.cls, node.constructed, node.number, content)
