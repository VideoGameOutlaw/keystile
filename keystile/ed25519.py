"""Ed25519 verification (RFC 8032 section 5.1) on Python ints."""

from __future__ import annotations

import hashlib

from .errors import ParseError, SignatureError

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

Point = tuple[int, int, int, int]  # extended coordinates (X, Y, Z, T), x = X/Z, y = Y/Z, xy = T/Z
IDENTITY: Point = (0, 1, 1, 0)


def _recover_x(y: int, sign: int) -> int:
    """RFC 8032 5.1.3: x from y and the sign bit, or ParseError."""
    if y >= P:
        raise ParseError("Ed25519 point: y is not reduced")
    x2 = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    if x2 == 0:
        if sign:
            raise ParseError("Ed25519 point: x is zero but the sign bit is set")
        return 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P:
        raise ParseError("Ed25519 point is not on the curve")
    if x & 1 != sign:
        x = P - x
    return x


def decode_point(data: bytes) -> Point:
    if len(data) != 32:
        raise ParseError("Ed25519 point must be 32 octets")
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return (x, y, 1, x * y % P)


def encode_point(pt: Point) -> bytes:
    zinv = pow(pt[2], -1, P)
    x, y = pt[0] * zinv % P, pt[1] * zinv % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def add(a: Point, b: Point) -> Point:
    """Unified addition on the twisted Edwards curve (RFC 8032 5.1.4)."""
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    aa = (y1 - x1) * (y2 - x2) % P
    bb = (y1 + x1) * (y2 + x2) % P
    cc = 2 * t1 * t2 * D % P
    dd = 2 * z1 * z2 % P
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def multiply(k: int, pt: Point) -> Point:
    acc = IDENTITY
    while k > 0:
        if k & 1:
            acc = add(acc, pt)
        pt = add(pt, pt)
        k >>= 1
    return acc


_BY = 4 * pow(5, -1, P) % P
BASE: Point = (_recover_x(_BY, 0), _BY, 1, _recover_x(_BY, 0) * _BY % P)


def verify(public_key: bytes, message: bytes, signature: bytes) -> None:
    """Check [S]B = R + [k]A by comparing encodings (the cofactorless equation).

    Recomputing R and comparing octets also rejects a non-canonical R.
    """
    if len(signature) != 64:
        raise SignatureError("Ed25519 signature must be 64 octets")
    a = decode_point(public_key)
    r_bytes = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        raise SignatureError("Ed25519 signature: S is not reduced")
    k = int.from_bytes(hashlib.sha512(r_bytes + public_key + message).digest(), "little") % L
    neg_a = (P - a[0], a[1], a[2], P - a[3])
    candidate = add(multiply(s, BASE), multiply(k, neg_a))
    if encode_point(candidate) != r_bytes:
        raise SignatureError("Ed25519 signature does not match")
