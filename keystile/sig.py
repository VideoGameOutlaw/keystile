"""Signature algorithm dispatch: AlgorithmIdentifier + SPKI -> verify."""

from __future__ import annotations

from . import der, ec, ed25519, rsa
from .errors import KeystileError, ParseError, SignatureError, UnsupportedError
from .x509 import AlgorithmIdentifier, SubjectPublicKeyInfo

RSA_KEY, PSS, EC_KEY, ED25519 = ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10",
                                 "1.2.840.10045.2.1", "1.3.101.112")
_RSA_V15 = {"1.2.840.113549.1.1.11": "sha256", "1.2.840.113549.1.1.12": "sha384",
            "1.2.840.113549.1.1.13": "sha512"}
_ECDSA = {"1.2.840.10045.4.3.2": "sha256", "1.2.840.10045.4.3.3": "sha384",
          "1.2.840.10045.4.3.4": "sha512"}


def _rsa_key(spki: SubjectPublicKeyInfo) -> rsa.RSAPublicKey:
    if spki.algorithm.oid == RSA_KEY:
        if spki.algorithm.params != der.enc_null():
            raise ParseError("rsaEncryption parameters must be NULL (RFC 3279 2.3.1)")
    return rsa.parse_public_key(spki.key)


def describe_key(spki: SubjectPublicKeyInfo) -> str:
    """Short human description, e.g. 'RSA 2048' or 'EC P-256'."""
    oid = spki.algorithm.oid
    if oid in (RSA_KEY, PSS):
        return f"RSA {_rsa_key(spki).n.bit_length()}"
    if oid == EC_KEY:
        return f"EC {ec.curve_from_params(spki.algorithm.params).name}"
    if oid == ED25519:
        return "Ed25519"
    return f"unknown ({oid})"


def verify_signature(alg: AlgorithmIdentifier, spki: SubjectPublicKeyInfo,
                     message: bytes, signature: bytes) -> None:
    """Raise SignatureError unless `signature` over `message` verifies under `spki`."""
    key_oid = spki.algorithm.oid
    if alg.oid in _RSA_V15:
        if key_oid != RSA_KEY:
            raise SignatureError("RSA PKCS#1 v1.5 signature needs an rsaEncryption key")
        if alg.params != der.enc_null():
            raise ParseError("RSA PKCS#1 v1.5 signature parameters must be NULL (RFC 4055 5)")
        rsa.verify_pkcs1_v15(_rsa_key(spki), _RSA_V15[alg.oid], message, signature)
    elif alg.oid == PSS:
        if key_oid not in (RSA_KEY, PSS):
            raise SignatureError("RSASSA-PSS signature needs an RSA key")
        params = rsa.parse_pss_params(alg.params)
        if key_oid == PSS and spki.algorithm.params is not None:
            limits = rsa.parse_pss_params(spki.algorithm.params)
            if (limits.hash_name, limits.mgf_hash) != (params.hash_name, params.mgf_hash) \
                    or params.salt_length < limits.salt_length:
                raise SignatureError("RSASSA-PSS parameters violate the key's restrictions (RFC 4055 3.3)")
        rsa.verify_pss(_rsa_key(spki), params, message, signature)
    elif alg.oid in _ECDSA:
        if key_oid != EC_KEY:
            raise SignatureError("ECDSA signature needs an EC key")
        if alg.params is not None:
            raise ParseError("ECDSA signature parameters must be absent (RFC 5758 3.2)")
        curve = ec.curve_from_params(spki.algorithm.params)
        r, s = ec.decode_signature(signature)
        ec.verify_ecdsa(curve, ec.decode_point(curve, spki.key), _ECDSA[alg.oid], message, r, s)
    elif alg.oid == ED25519:
        if key_oid != ED25519:
            raise SignatureError("Ed25519 signature needs an Ed25519 key")
        if alg.params is not None or spki.algorithm.params is not None:
            raise ParseError("Ed25519 parameters must be absent (RFC 8410 3)")
        ed25519.verify(spki.key, message, signature)
    else:
        raise UnsupportedError(f"signature algorithm {alg.oid} is not supported")


_CACHE: dict[tuple[bytes, bytes, bytes, bytes], Exception | None] = {}


def check_signed(alg: AlgorithmIdentifier, spki: SubjectPublicKeyInfo,
                 message: bytes, signature: bytes) -> None:
    """verify_signature with a small memo, so a certificate checked again (as a CRL issuer, or in a second call) costs nothing."""
    key = (alg.raw, spki.raw, message, signature)
    if key not in _CACHE:
        if len(_CACHE) >= 2048:
            _CACHE.clear()
        try:
            verify_signature(alg, spki, message, signature)
            _CACHE[key] = None
        except KeystileError as exc:
            _CACHE[key] = exc
    failure = _CACHE[key]
    if failure is not None:
        raise failure
