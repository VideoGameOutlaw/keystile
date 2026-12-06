"""ECDSA verification on NIST P-256 and P-384, from the curve equations up.

Field elements are Python ints reduced modulo p.  Points are kept in Jacobian
coordinates (X, Y, Z) with x = X/Z^2, y = Y/Z^3 and Z = 0 for the point at
infinity, so a scalar multiplication needs one field inversion at the end.
Verification only handles public data, so nothing here tries to be constant
time.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from . import der
from .errors import ParseError, SignatureError, UnsupportedError


@dataclass(frozen=True)
class Curve:
    name: str
    p: int
    b: int
    n: int
    gx: int
    gy: int

    @property
    def size(self) -> int:
        return (self.p.bit_length() + 7) // 8


# Both curves are y^2 = x^3 - 3x + b (FIPS 186-4 D.1.2).
P256 = Curve(
    "P-256",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
P384 = Curve(
    "P-384",
    p=2**384 - 2**128 - 2**96 + 2**32 - 1,
    b=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    gx=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    gy=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
)
CURVES_BY_OID = {"1.2.840.10045.3.1.7": P256, "1.3.132.0.34": P384}

Jacobian = tuple[int, int, int]
INFINITY: Jacobian = (1, 1, 0)


def on_curve(curve: Curve, x: int, y: int) -> bool:
    p = curve.p
    return 0 <= x < p and 0 <= y < p and (y * y - (x * x * x - 3 * x + curve.b)) % p == 0


def double(curve: Curve, pt: Jacobian) -> Jacobian:
    """dbl-2001-b: doubling for a = -3."""
    x, y, z = pt
    if z == 0 or y == 0:
        return INFINITY
    p = curve.p
    delta = z * z % p
    gamma = y * y % p
    beta = x * gamma % p
    alpha = 3 * (x - delta) * (x + delta) % p
    x3 = (alpha * alpha - 8 * beta) % p
    z3 = ((y + z) * (y + z) - gamma - delta) % p
    y3 = (alpha * (4 * beta - x3) - 8 * gamma * gamma) % p
    return (x3, y3, z3)


def add(curve: Curve, a: Jacobian, b: Jacobian) -> Jacobian:
    """General Jacobian addition, with the equal and opposite cases handled."""
    if a[2] == 0:
        return b
    if b[2] == 0:
        return a
    p = curve.p
    x1, y1, z1 = a
    x2, y2, z2 = b
    z1z1 = z1 * z1 % p
    z2z2 = z2 * z2 % p
    u1 = x1 * z2z2 % p
    u2 = x2 * z1z1 % p
    s1 = y1 * z2 * z2z2 % p
    s2 = y2 * z1 * z1z1 % p
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    if h == 0:
        return double(curve, a) if r == 0 else INFINITY
    hh = h * h % p
    hhh = h * hh % p
    v = u1 * hh % p
    x3 = (r * r - hhh - 2 * v) % p
    y3 = (r * (v - x3) - s1 * hhh) % p
    z3 = h * z1 * z2 % p
    return (x3, y3, z3)


def to_affine(curve: Curve, pt: Jacobian) -> tuple[int, int] | None:
    x, y, z = pt
    if z == 0:
        return None
    p = curve.p
    zinv = pow(z, -1, p)
    zinv2 = zinv * zinv % p
    return (x * zinv2 % p, y * zinv2 * zinv % p)


def multiply(curve: Curve, k: int, point: tuple[int, int]) -> tuple[int, int] | None:
    """k * point by double-and-add (variable time; for public inputs and tests)."""
    acc = INFINITY
    base = (point[0], point[1], 1)
    for bit in bin(k % curve.n)[2:]:
        acc = double(curve, acc)
        if bit == "1":
            acc = add(curve, acc, base)
    return to_affine(curve, acc)


def double_multiply(curve: Curve, u1: int, u2: int, q: tuple[int, int]) -> tuple[int, int] | None:
    """u1*G + u2*Q with one shared doubling chain (Shamir's trick)."""
    g = (curve.gx, curve.gy, 1)
    qj = (q[0], q[1], 1)
    table = (None, g, qj, add(curve, g, qj))
    acc = INFINITY
    for i in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
        acc = double(curve, acc)
        pick = table[((u1 >> i) & 1) | (((u2 >> i) & 1) << 1)]
        if pick is not None:
            acc = add(curve, acc, pick)
    return to_affine(curve, acc)


def decode_point(curve: Curve, data: bytes) -> tuple[int, int]:
    """SEC 1 2.3.4 octet string to a validated affine point."""
    size = curve.size
    if len(data) == 2 * size + 1 and data[0] == 4:
        x = int.from_bytes(data[1:size + 1], "big")
        y = int.from_bytes(data[size + 1:], "big")
    elif len(data) == size + 1 and data[0] in (2, 3):
        x = int.from_bytes(data[1:], "big")
        if x >= curve.p:
            raise ParseError("EC point coordinate out of range")
        rhs = (x * x * x - 3 * x + curve.b) % curve.p
        y = pow(rhs, (curve.p + 1) // 4, curve.p)  # p = 3 mod 4 for both curves
        if y * y % curve.p != rhs:
            raise ParseError("compressed EC point is not on the curve")
        if y & 1 != data[0] & 1:
            y = curve.p - y
    else:
        raise ParseError("EC point has an unknown format or wrong length")
    # Cofactor is 1, so a point on the curve other than infinity is in the group.
    if not on_curve(curve, x, y):
        raise ParseError("EC public key is not on the curve")
    return (x, y)


def curve_from_params(params: bytes | None) -> Curve:
    if params is None:
        raise ParseError("EC public key has no curve parameters")
    node = der.decode(params)
    if not node.is_universal(der.OID):
        raise UnsupportedError("only named curves are supported (RFC 5480 2.1.1)")
    oid = node.as_oid()
    if oid not in CURVES_BY_OID:
        raise UnsupportedError(f"curve {oid} is not supported")
    return CURVES_BY_OID[oid]


def decode_signature(signature: bytes) -> tuple[int, int]:
    """ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }, strict DER."""
    parts = der.decode(signature).sequence("ECDSA-Sig-Value")
    if len(parts) != 2:
        raise ParseError("ECDSA-Sig-Value must have two elements")
    return parts[0].as_int(), parts[1].as_int()


def verify_ecdsa(curve: Curve, q: tuple[int, int], hash_name: str, message: bytes,
                 r: int, s: int) -> None:
    """ECDSA verification (FIPS 186-4 6.4.2 / SEC 1 4.1.4)."""
    n = curve.n
    if not (1 <= r < n and 1 <= s < n):
        raise SignatureError("ECDSA r or s out of range")
    digest = hashlib.new(hash_name, message).digest()
    e = int.from_bytes(digest, "big")
    extra = 8 * len(digest) - n.bit_length()
    if extra > 0:
        e >>= extra
    w = pow(s, -1, n)
    result = double_multiply(curve, e * w % n, r * w % n, q)
    if result is None or result[0] % n != r:
        raise SignatureError("ECDSA signature does not match")
