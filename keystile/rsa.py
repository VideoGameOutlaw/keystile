"""RSA signature verification on Python ints: PKCS#1 v1.5 and PSS (RFC 8017)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from . import der
from .errors import ParseError, SignatureError, UnsupportedError

MIN_MODULUS_BITS = 1024
MAX_MODULUS_BITS = 8192
MAX_EXPONENT_BITS = 33

HASH_OIDS = {"2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384",
             "2.16.840.1.101.3.4.2.3": "sha512"}
_OID_OF_HASH = {name: oid for oid, name in HASH_OIDS.items()}
MGF1_OID = "1.2.840.113549.1.1.8"


@dataclass(frozen=True)
class RSAPublicKey:
    n: int
    e: int

    @property
    def size(self) -> int:
        return (self.n.bit_length() + 7) // 8


def parse_public_key(key: bytes) -> RSAPublicKey:
    """RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }."""
    parts = der.decode(key).sequence("RSAPublicKey")
    if len(parts) != 2:
        raise ParseError("RSAPublicKey must have two elements")
    n, e = parts[0].as_int(), parts[1].as_int()
    if n <= 0 or not n & 1:
        raise ParseError("RSA modulus must be positive and odd")
    if not MIN_MODULUS_BITS <= n.bit_length() <= MAX_MODULUS_BITS:
        raise UnsupportedError(f"RSA modulus of {n.bit_length()} bits is outside "
                               f"{MIN_MODULUS_BITS}..{MAX_MODULUS_BITS}")
    if e < 3 or not e & 1 or e.bit_length() > MAX_EXPONENT_BITS:
        raise ParseError("RSA public exponent must be odd, at least 3 and at most 33 bits")
    return RSAPublicKey(n, e)


def _public_op(key: RSAPublicKey, signature: bytes) -> bytes:
    """RSAVP1 followed by I2OSP: the encoded message as k octets."""
    if len(signature) != key.size:
        raise SignatureError("RSA signature length differs from the modulus length")
    s = int.from_bytes(signature, "big")
    if s >= key.n:
        raise SignatureError("RSA signature representative out of range")
    return pow(s, key.e, key.n).to_bytes(key.size, "big")


def digest_info(hash_name: str, digest: bytes) -> bytes:
    """DigestInfo with explicit NULL parameters (RFC 8017 9.2 note 1)."""
    return der.enc_seq(der.enc_seq(der.enc_oid(_OID_OF_HASH[hash_name]), der.enc_null()),
                       der.enc_octets(digest))


def verify_pkcs1_v15(key: RSAPublicKey, hash_name: str, message: bytes, signature: bytes) -> None:
    """RSASSA-PKCS1-v1_5: rebuild the expected encoding and compare all of it.

    Comparing the full encoded message, rather than parsing the padding,
    leaves no room for the forgeries that lenient padding parsers allow.
    """
    em = _public_op(key, signature)
    t = digest_info(hash_name, hashlib.new(hash_name, message).digest())
    if key.size < len(t) + 11:
        raise SignatureError("RSA modulus too short for this digest")
    expected = b"\x00\x01" + b"\xff" * (key.size - len(t) - 3) + b"\x00" + t
    if em != expected:
        raise SignatureError("RSA PKCS#1 v1.5 signature does not match")


def mgf1(hash_name: str, seed: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.new(hash_name, seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:length])


@dataclass(frozen=True)
class PSSParams:
    hash_name: str
    mgf_hash: str
    salt_length: int


def parse_pss_params(params: bytes | None) -> PSSParams:
    """RSASSA-PSS-params (RFC 4055 3.1). The SHA-1 defaults are not supported."""
    if params is None:
        raise UnsupportedError("RSASSA-PSS without parameters means SHA-1, which is not supported")
    r = der.Reader(der.decode(params).sequence("RSASSA-PSS-params"), "RSASSA-PSS-params")
    hash_node, mgf_node, salt_node, trailer_node = (r.optional_context(i) for i in range(4))
    r.done()
    if hash_node is None or mgf_node is None:
        raise UnsupportedError("RSASSA-PSS with default SHA-1 hash or MGF is not supported")

    def hash_of(node: der.Node, what: str) -> str:
        parts = node.sequence(what)
        if not parts or len(parts) > 2:
            raise ParseError(f"{what}: malformed AlgorithmIdentifier")
        if len(parts) == 2:
            parts[1].as_null()
        oid = parts[0].as_oid()
        if oid not in HASH_OIDS:
            raise UnsupportedError(f"{what}: hash {oid} is not supported")
        return HASH_OIDS[oid]

    hash_name = hash_of(hash_node.explicit("hashAlgorithm"), "PSS hashAlgorithm")
    mgf_parts = mgf_node.explicit("maskGenAlgorithm").sequence("maskGenAlgorithm")
    if len(mgf_parts) != 2 or mgf_parts[0].as_oid() != MGF1_OID:
        raise UnsupportedError("RSASSA-PSS mask generation function must be MGF1")
    mgf_hash = hash_of(mgf_parts[1], "MGF1 hash")
    salt = 20
    if salt_node is not None:
        salt = salt_node.explicit("saltLength").as_int()
        if salt == 20:
            raise ParseError("saltLength 20 is the default and must be omitted in DER")
        if not 0 <= salt <= MAX_MODULUS_BITS // 8:
            raise ParseError("saltLength out of range")
    if trailer_node is not None:
        # Only trailerField 1 exists, and 1 is the DEFAULT, so DER never encodes it.
        raise ParseError("trailerField must be omitted (only the default value 1 is defined)")
    return PSSParams(hash_name, mgf_hash, salt)


def verify_pss(key: RSAPublicKey, params: PSSParams, message: bytes, signature: bytes) -> None:
    """RSASSA-PSS-VERIFY with EMSA-PSS-VERIFY (RFC 8017 8.1.2 and 9.1.2)."""
    em_bits = key.n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    em = _public_op(key, signature)
    # RSAVP1 gives k octets; EM is the low emLen of them and anything above must be zero.
    if any(em[:len(em) - em_len]):
        raise SignatureError("RSA-PSS encoded message too long")
    em = em[len(em) - em_len:]
    m_hash = hashlib.new(params.hash_name, message).digest()
    h_len, s_len = len(m_hash), params.salt_length
    if em_len < h_len + s_len + 2:
        raise SignatureError("RSA-PSS: modulus too short for hash and salt")
    if em[-1] != 0xBC:
        raise SignatureError("RSA-PSS: bad trailer")
    masked_db, h = em[:em_len - h_len - 1], em[em_len - h_len - 1:-1]
    top_bits = 8 * em_len - em_bits
    if masked_db[0] >> (8 - top_bits):
        raise SignatureError("RSA-PSS: leftmost bits are not zero")
    mask = mgf1(params.mgf_hash, h, len(masked_db))
    db = bytearray(a ^ b for a, b in zip(masked_db, mask))
    db[0] &= 0xFF >> top_bits
    pad = em_len - h_len - s_len - 2
    if any(db[:pad]) or db[pad] != 0x01:
        raise SignatureError("RSA-PSS: bad padding")
    salt = bytes(db[len(db) - s_len:]) if s_len else b""
    if hashlib.new(params.hash_name, b"\x00" * 8 + m_hash + salt).digest() != h:
        raise SignatureError("RSA-PSS signature does not match")
