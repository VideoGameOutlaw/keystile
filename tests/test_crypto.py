"""Signature primitives against published vectors and against openssl-made signatures."""

import hashlib
import json
import unittest
from pathlib import Path

from keystile import der, ec, ed25519, rsa, sig
from keystile.errors import KeystileError, ParseError, SignatureError, UnsupportedError
from keystile.x509 import AlgorithmIdentifier, SubjectPublicKeyInfo, parse_algorithm

VECTORS = Path(__file__).resolve().parent / "vectors"
H = bytes.fromhex

# RFC 8032 section 7.1, tests 1-3: (secret seed, public key, message, signature).
RFC8032 = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]

# RFC 6979 appendix A.2.5 (P-256) and A.2.6 (P-384): private key, public key, and
# the deterministic signatures of "sample" and "test".
P256_X = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
P256_Q = (0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6,
          0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299)
P384_X = 0x6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5
P384_Q = (0xEC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13,
          0x8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720)
RFC6979 = [
    (ec.P256, P256_Q, "sha256", b"sample",
     0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
     0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8),
    (ec.P256, P256_Q, "sha256", b"test",
     0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
     0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083),
    (ec.P384, P384_Q, "sha384", b"sample",
     0x94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46,
     0x99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8),
]


def ed25519_sign(seed: bytes, message: bytes) -> tuple[bytes, bytes]:
    """RFC 8032 5.1.5 and 5.1.6, written out for the tests only."""
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    public = ed25519.encode_point(ed25519.multiply(a, ed25519.BASE))
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % ed25519.L
    big_r = ed25519.encode_point(ed25519.multiply(r, ed25519.BASE))
    k = int.from_bytes(hashlib.sha512(big_r + public + message).digest(), "little") % ed25519.L
    return public, big_r + ((r + k * a) % ed25519.L).to_bytes(32, "little")


class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_vectors(self):
        for seed, public, message, signature in RFC8032:
            ed25519.verify(H(public), H(message), H(signature))
            self.assertEqual(ed25519_sign(H(seed), H(message)), (H(public), H(signature)))

    def test_rejects_changes(self):
        _, public, message, signature = RFC8032[1]
        pub, msg, good = H(public), H(message), H(signature)
        for index in (0, 31, 32, 63):
            bad = bytearray(good)
            bad[index] ^= 0x04
            with self.assertRaises(KeystileError):
                ed25519.verify(pub, msg, bytes(bad))
        with self.assertRaises(SignatureError):
            ed25519.verify(pub, msg + b"x", good)
        with self.assertRaises(SignatureError):
            ed25519.verify(pub, msg, good[:63])

    def test_rejects_unreduced_s(self):
        """S + L gives the same point equation, so it must be refused (malleability)."""
        _, public, message, signature = RFC8032[0]
        good = H(signature)
        s = int.from_bytes(good[32:], "little") + ed25519.L
        with self.assertRaises(SignatureError):
            ed25519.verify(H(public), H(message), good[:32] + s.to_bytes(32, "little"))

    def test_rejects_bad_points(self):
        with self.assertRaises(ParseError):  # y = p is not a reduced encoding
            ed25519.decode_point((ed25519.P).to_bytes(32, "little"))
        with self.assertRaises(ParseError):  # y = 2 has no matching x
            ed25519.decode_point((2).to_bytes(32, "little"))
        with self.assertRaises(ParseError):  # x = 0 with the sign bit set
            ed25519.decode_point((1 | 1 << 255).to_bytes(32, "little"))

    def test_base_point(self):
        self.assertEqual(ed25519.BASE[0],
                         15112221349535400772501151409588531511454012693041857206046113283949847762202)
        self.assertEqual(ed25519.encode_point(ed25519.multiply(ed25519.L, ed25519.BASE)),
                         ed25519.encode_point(ed25519.IDENTITY))


class ECDSATests(unittest.TestCase):
    def test_generators_and_orders(self):
        for curve in (ec.P256, ec.P384):
            self.assertTrue(ec.on_curve(curve, curve.gx, curve.gy))
            self.assertIsNone(ec.multiply(curve, curve.n, (curve.gx, curve.gy)))
            self.assertEqual(ec.multiply(curve, curve.n + 1, (curve.gx, curve.gy)), (curve.gx, curve.gy))

    def test_rfc6979_public_keys(self):
        self.assertEqual(ec.multiply(ec.P256, P256_X, (ec.P256.gx, ec.P256.gy)), P256_Q)
        self.assertEqual(ec.multiply(ec.P384, P384_X, (ec.P384.gx, ec.P384.gy)), P384_Q)

    def test_rfc6979_signatures(self):
        for curve, q, digest, message, r, s in RFC6979:
            ec.verify_ecdsa(curve, q, digest, message, r, s)
            for bad_r, bad_s in ((r, s + 1), (r + 1, s), (0, s), (r, 0), (curve.n, s), (r, curve.n)):
                with self.assertRaises(SignatureError):
                    ec.verify_ecdsa(curve, q, digest, message, bad_r, bad_s)
            with self.assertRaises(SignatureError):
                ec.verify_ecdsa(curve, q, digest, message + b"!", r, s)

    def test_add_and_double_agree(self):
        g = (ec.P256.gx, ec.P256.gy, 1)
        two = ec.double(ec.P256, g)
        self.assertEqual(ec.to_affine(ec.P256, ec.add(ec.P256, g, g)), ec.to_affine(ec.P256, two))
        three = ec.to_affine(ec.P256, ec.add(ec.P256, two, g))
        self.assertEqual(three, ec.multiply(ec.P256, 3, (ec.P256.gx, ec.P256.gy)))
        neg = (g[0], ec.P256.p - g[1], 1)
        self.assertIsNone(ec.to_affine(ec.P256, ec.add(ec.P256, g, neg)))

    def test_point_decoding(self):
        size = 32
        x, y = P256_Q
        raw = b"\x04" + x.to_bytes(size, "big") + y.to_bytes(size, "big")
        self.assertEqual(ec.decode_point(ec.P256, raw), P256_Q)
        compressed = bytes([2 + (y & 1)]) + x.to_bytes(size, "big")
        self.assertEqual(ec.decode_point(ec.P256, compressed), P256_Q)
        off_curve = b"\x04" + x.to_bytes(size, "big") + (y + 1).to_bytes(size, "big")
        for bad in (off_curve, raw[:-1], b"\x00", b"\x04" + bytes(64),
                    b"\x04" + ec.P256.p.to_bytes(size, "big") + y.to_bytes(size, "big")):
            with self.assertRaises(ParseError):
                ec.decode_point(ec.P256, bad)


class RSATests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = json.loads((VECTORS / "THROWAWAY_rsa_test_key_not_secret.json").read_text())
        cls.n, cls.e, cls.d = int(data["n"], 16), data["e"], int(data["d"], 16)
        cls.key = rsa.RSAPublicKey(cls.n, cls.e)

    def sign_raw(self, em: bytes) -> bytes:
        return pow(int.from_bytes(em, "big"), self.d, self.n).to_bytes(self.key.size, "big")

    def test_pkcs1_accepts_only_the_exact_encoding(self):
        message = b"exact encoding"
        k = self.key.size
        t = rsa.digest_info("sha256", hashlib.sha256(message).digest())
        good = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
        rsa.verify_pkcs1_v15(self.key, "sha256", message, self.sign_raw(good))
        no_null = der.enc_seq(der.enc_seq(der.enc_oid("2.16.840.1.101.3.4.2.1")),
                              der.enc_octets(hashlib.sha256(message).digest()))
        forgeries = {
            "short padding with trailing garbage": b"\x00\x01" + b"\xff" * 8 + b"\x00" + t
                                                   + b"\x00" * (k - len(t) - 11),
            "block type 2": b"\x00\x02" + good[2:],
            "padding byte not FF": good[:5] + b"\xfe" + good[6:],
            "DigestInfo without NULL": b"\x00\x01" + b"\xff" * (k - len(no_null) - 3) + b"\x00" + no_null,
            "wrong digest": good[:-1] + bytes([good[-1] ^ 1]),
        }
        for label, em in forgeries.items():
            with self.subTest(label), self.assertRaises(SignatureError):
                rsa.verify_pkcs1_v15(self.key, "sha256", message, self.sign_raw(em))
        with self.assertRaises(SignatureError):  # wrong length
            rsa.verify_pkcs1_v15(self.key, "sha256", message, self.sign_raw(good)[1:])
        with self.assertRaises(SignatureError):  # s >= n
            rsa.verify_pkcs1_v15(self.key, "sha256", message, self.n.to_bytes(k, "big"))

    def test_pss_salt_length_must_match(self):
        vectors = json.loads((VECTORS / "openssl_signatures.json").read_text())
        vec = next(v for v in vectors if v["scheme"] == "pss" and v["salt"] == 32 and v["hash"] == "sha256")
        key = rsa.parse_public_key(der.decode(H(vec["spki"])).sequence()[1].as_bytes_bits())
        rsa.verify_pss(key, rsa.PSSParams("sha256", "sha256", 32), H(vec["message"]), H(vec["signature"]))
        for params in (rsa.PSSParams("sha256", "sha256", 31), rsa.PSSParams("sha256", "sha384", 32),
                       rsa.PSSParams("sha384", "sha256", 32)):
            with self.assertRaises(SignatureError):
                rsa.verify_pss(key, params, H(vec["message"]), H(vec["signature"]))

    def test_key_limits(self):
        def spki_key(n, e):
            return der.enc_seq(der.enc_int(n), der.enc_int(e))
        with self.assertRaises(UnsupportedError):
            rsa.parse_public_key(spki_key((1 << 511) + 1, 65537))
        for n, e in ((self.n, 1), (self.n, 4), (self.n + 1, 65537), (-self.n, 65537), (self.n, 2**40 + 1)):
            with self.assertRaises(ParseError):
                rsa.parse_public_key(spki_key(n, e))

    def test_mgf1(self):
        # MGF1 is counter-mode hashing: the first block is H(seed || 00000000).
        self.assertEqual(rsa.mgf1("sha256", b"seed", 40)[:32], hashlib.sha256(b"seed\0\0\0\0").digest())
        self.assertEqual(rsa.mgf1("sha256", b"seed", 40)[32:], hashlib.sha256(b"seed\0\0\0\1").digest()[:8])


class SignatureEdgeCases(unittest.TestCase):
    """Encodings and values a lenient verifier lets through.  Each must fail, with the
    one honest signature in each test as the control."""

    @classmethod
    def setUpClass(cls):
        data = json.loads((VECTORS / "THROWAWAY_rsa_test_key_not_secret.json").read_text())
        cls.n, cls.e, cls.d = int(data["n"], 16), data["e"], int(data["d"], 16)
        cls.key = rsa.RSAPublicKey(cls.n, cls.e)

    def rsa_sign(self, em: bytes) -> bytes:
        return pow(int.from_bytes(em, "big"), self.d, self.n).to_bytes(self.key.size, "big")

    def test_ecdsa_r_and_s_must_be_reduced(self):
        curve, q, digest, message, r, s = RFC6979[0]
        n = curve.n
        ec.verify_ecdsa(curve, q, digest, message, r, s)
        # r + n and s + n are the same residues; a verifier that forgets the range check takes them.
        for bad_r, bad_s in ((r + n, s), (r, s + n), (-r, s), (r, -s), (r - n, s), (r, s - n),
                             (0, 0), (n, n), (1 << 300, s)):
            with self.subTest(r=bad_r, s=bad_s), self.assertRaises(SignatureError):
                ec.verify_ecdsa(curve, q, digest, message, bad_r, bad_s)

    def test_ecdsa_complement_of_s_is_the_only_other_valid_signature(self):
        """(r, n - s) verifies for any valid (r, s); X.509 has no low-s rule and keystile adds none."""
        curve, q, digest, message, r, s = RFC6979[0]
        ec.verify_ecdsa(curve, q, digest, message, r, curve.n - s)
        with self.assertRaises(SignatureError):
            ec.verify_ecdsa(curve, q, digest, message, curve.n - r, s)

    def test_ecdsa_signature_value_must_be_strict_der(self):
        r, s = RFC6979[1][4], RFC6979[1][5]      # r has a high first bit, s does not
        good = der.enc_seq(der.enc_int(r), der.enc_int(s))
        self.assertEqual(ec.decode_signature(good), (r, s))
        r_raw, s_raw = r.to_bytes(32, "big"), s.to_bytes(32, "big")

        def tlv(tag: int, body: bytes, length: bytes | None = None) -> bytes:
            return bytes([tag]) + (length if length is not None else bytes([len(body)])) + body

        r_ok, s_ok = der.enc_int(r), der.enc_int(s)
        body = r_ok + s_ok
        bad = {
            "s with a redundant leading zero": tlv(0x30, r_ok + tlv(0x02, b"\x00" + s_raw)),
            "r padded with two zero octets": tlv(0x30, tlv(0x02, b"\x00\x00" + r_raw) + s_ok),
            "long-form length where short form fits": tlv(0x30, body, b"\x81" + bytes([len(body)])),
            "indefinite length": b"\x30\x80" + body + b"\x00\x00",
            "trailing octet after the SEQUENCE": good + b"\x00",
            "third element": tlv(0x30, body + der.enc_int(1)),
            "one element": tlv(0x30, r_ok),
            "empty SEQUENCE": b"\x30\x00",
            "empty INTEGER": tlv(0x30, b"\x02\x00" + s_ok),
            "SET instead of SEQUENCE": tlv(0x31, body),
            "OCTET STRING instead of INTEGER": tlv(0x30, tlv(0x04, r_raw) + s_ok),
            "raw r || s": r_raw + s_raw,
            "truncated": good[:-1],
            "nothing": b"",
        }
        for label, encoded in bad.items():
            with self.subTest(label), self.assertRaises(KeystileError):
                ec.decode_signature(encoded)
        # Without its sign octet r is a well-formed negative INTEGER; the range check refuses it.
        negative_r, same_s = ec.decode_signature(tlv(0x30, tlv(0x02, r_raw) + s_ok))
        self.assertEqual((negative_r, same_s), (r - (1 << 256), s))
        curve, q, digest, message = RFC6979[1][:4]
        with self.assertRaises(SignatureError):
            ec.verify_ecdsa(curve, q, digest, message, negative_r, same_s)

    def test_ecdsa_strictness_reaches_the_dispatcher(self):
        """The same checks through sig.verify_signature, with a real key and AlgorithmIdentifier."""
        curve, q, digest, message, r, s = RFC6979[0]
        point = b"\x04" + q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
        raw = der.enc_seq(der.enc_seq(der.enc_oid(sig.EC_KEY), der.enc_oid("1.2.840.10045.3.1.7")),
                          der.enc_bits(point))
        parts = der.decode(raw).sequence()
        spki = SubjectPublicKeyInfo(parse_algorithm(parts[0]), parts[1].as_bytes_bits(), raw)
        alg = parse_algorithm(der.decode(der.enc_seq(der.enc_oid("1.2.840.10045.4.3.2"))))
        sig.verify_signature(alg, spki, message, der.enc_seq(der.enc_int(r), der.enc_int(s)))
        padded = b"\x30\x47\x02\x21" + r.to_bytes(33, "big") + b"\x02\x22" + s.to_bytes(34, "big")
        for label, value in (("s + n", der.enc_seq(der.enc_int(r), der.enc_int(s + curve.n))),
                             ("r = 0", der.enc_seq(der.enc_int(0), der.enc_int(s))),
                             ("padded s", padded)):
            with self.subTest(label), self.assertRaises(KeystileError):
                sig.verify_signature(alg, spki, message, value)
        with_null = parse_algorithm(der.decode(der.enc_seq(der.enc_oid("1.2.840.10045.4.3.2"), der.enc_null())))
        with self.assertRaises(KeystileError):
            sig.verify_signature(with_null, spki, message, der.enc_seq(der.enc_int(r), der.enc_int(s)))

    def test_rsa_signature_octets(self):
        message = b"octet string rules"
        k = self.key.size
        t = rsa.digest_info("sha256", hashlib.sha256(message).digest())
        good = self.rsa_sign(b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t)
        rsa.verify_pkcs1_v15(self.key, "sha256", message, good)
        value = int.from_bytes(good, "big")
        bad = {
            "extra leading zero octet": b"\x00" + good,
            "trailing octet": good + b"\x00",
            "s + n, the same residue": (value + self.n).to_bytes(k + 1, "big")[-k:]
            if (value + self.n).bit_length() <= 8 * k else None,
            "s + n as k + 1 octets": (value + self.n).to_bytes(k + 1, "big"),
            "zero": bytes(k),
            "one": (1).to_bytes(k, "big"),
            "n - 1": (self.n - 1).to_bytes(k, "big"),
            "empty": b"",
        }
        for label, signature in bad.items():
            if signature is None:
                continue
            with self.subTest(label), self.assertRaises(SignatureError):
                rsa.verify_pkcs1_v15(self.key, "sha256", message, signature)

    def test_rsa_encoded_message_variants(self):
        """Encodings that carry the right digest but are not the one EMSA-PKCS1-v1_5 output."""
        message = b"one encoding only"
        k = self.key.size
        digest = hashlib.sha256(message).digest()
        oid = der.enc_oid("2.16.840.1.101.3.4.2.1")
        t = rsa.digest_info("sha256", digest)

        def em(info: bytes, fill: bytes = b"\xff") -> bytes:
            return b"\x00\x01" + fill * (k - len(info) - 3) + b"\x00" + info

        rsa.verify_pkcs1_v15(self.key, "sha256", message, self.rsa_sign(em(t)))
        algorithm = der.enc_seq(oid, der.enc_null())
        ber_length = b"\x30\x81" + bytes([len(t) - 2]) + t[2:]
        bad = {
            "DigestInfo with a BER long-form length": em(ber_length),
            "bare digest without DigestInfo": em(digest),
            "parameters are an empty SEQUENCE": em(der.enc_seq(der.enc_seq(oid, der.enc_seq()),
                                                               der.enc_octets(digest))),
            "garbage inside the parameters": em(der.enc_seq(der.enc_seq(oid, der.enc_octets(b"x" * 8)),
                                                            der.enc_octets(digest))),
            "digest followed by extra octets": em(der.enc_seq(algorithm, der.enc_octets(digest + b"\x00"))),
            "extra element after the digest": em(der.enc_seq(algorithm, der.enc_octets(digest), der.enc_null())),
            "seven padding octets": b"\x00\x01" + b"\xff" * 7 + b"\x00" + t + bytes(k - len(t) - 10),
            "no padding at all": bytes(k - len(t) - 1) + b"\x01" + t,
            "zero inside the padding": em(t)[:10] + b"\x00" + em(t)[11:],
            "first octet not zero": b"\x01" + em(t)[1:],
            "missing separator": b"\x00\x01" + b"\xff" * (k - len(t) - 2) + t,
            "SHA-384 DigestInfo under a SHA-256 algorithm": em(rsa.digest_info(
                "sha384", hashlib.sha384(message).digest())),
            "SHA-1 DigestInfo": em(der.enc_seq(der.enc_seq(der.enc_oid("1.3.14.3.2.26"), der.enc_null()),
                                               der.enc_octets(hashlib.sha1(message).digest()))),
        }
        for label, encoded in bad.items():
            self.assertEqual(len(encoded), k, label)
            if encoded[0] != 0:
                continue        # not below the modulus, so it cannot be signed; covered by the range test
            with self.subTest(label), self.assertRaises(SignatureError):
                rsa.verify_pkcs1_v15(self.key, "sha256", message, self.rsa_sign(encoded))

    def test_rsa_algorithm_parameters_must_be_null(self):
        message = b"parameters"
        k = self.key.size
        t = rsa.digest_info("sha256", hashlib.sha256(message).digest())
        signature = self.rsa_sign(b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t)
        raw = der.enc_seq(der.enc_seq(der.enc_oid(sig.RSA_KEY), der.enc_null()),
                          der.enc_bits(der.enc_seq(der.enc_int(self.n), der.enc_int(self.e))))
        parts = der.decode(raw).sequence()
        spki = SubjectPublicKeyInfo(parse_algorithm(parts[0]), parts[1].as_bytes_bits(), raw)
        oid = der.enc_oid("1.2.840.113549.1.1.11")
        sig.verify_signature(parse_algorithm(der.decode(der.enc_seq(oid, der.enc_null()))), spki, message, signature)
        for label, alg in (("absent", der.enc_seq(oid)), ("empty SEQUENCE", der.enc_seq(oid, der.enc_seq()))):
            with self.subTest(label), self.assertRaises(KeystileError):
                sig.verify_signature(parse_algorithm(der.decode(alg)), spki, message, signature)
        sha384 = parse_algorithm(der.decode(der.enc_seq(der.enc_oid("1.2.840.113549.1.1.12"), der.enc_null())))
        with self.assertRaises(SignatureError):
            sig.verify_signature(sha384, spki, message, signature)


class OpenSSLSignatureTests(unittest.TestCase):
    """Signatures made by the openssl CLI (tools/make_vectors.py), checked through sig.verify_signature."""

    V15 = {"sha256": "1.2.840.113549.1.1.11", "sha384": "1.2.840.113549.1.1.12", "sha512": "1.2.840.113549.1.1.13"}
    ECDSA = {"sha256": "1.2.840.10045.4.3.2", "sha384": "1.2.840.10045.4.3.3", "sha512": "1.2.840.10045.4.3.4"}
    HASH = {"sha256": "2.16.840.1.101.3.4.2.1", "sha384": "2.16.840.1.101.3.4.2.2", "sha512": "2.16.840.1.101.3.4.2.3"}

    def algorithm(self, vec) -> AlgorithmIdentifier:
        if vec["scheme"] == "pkcs1":
            raw = der.enc_seq(der.enc_oid(self.V15[vec["hash"]]), der.enc_null())
        elif vec["scheme"] == "pss":
            hash_alg = der.enc_seq(der.enc_oid(self.HASH[vec["hash"]]))
            parts = [der.enc_context(0, hash_alg, True),
                     der.enc_context(1, der.enc_seq(der.enc_oid(rsa.MGF1_OID), hash_alg), True)]
            if vec["salt"] != 20:
                parts.append(der.enc_context(2, der.enc_int(vec["salt"]), True))
            raw = der.enc_seq(der.enc_oid(sig.PSS), der.enc_seq(*parts))
        elif vec["key"] == "ed25519":
            raw = der.enc_seq(der.enc_oid(sig.ED25519))
        else:
            raw = der.enc_seq(der.enc_oid(self.ECDSA[vec["hash"]]))
        return parse_algorithm(der.decode(raw))

    def test_all_vectors(self):
        vectors = json.loads((VECTORS / "openssl_signatures.json").read_text())
        self.assertEqual(len(vectors), 75)
        seen = set()
        for vec in vectors:
            parts = der.decode(H(vec["spki"])).sequence()
            spki = SubjectPublicKeyInfo(parse_algorithm(parts[0]), parts[1].as_bytes_bits(), H(vec["spki"]))
            alg = self.algorithm(vec)
            message, signature = H(vec["message"]), H(vec["signature"])
            sig.verify_signature(alg, spki, message, signature)
            with self.assertRaises(SignatureError):
                sig.verify_signature(alg, spki, message + b"\x00", signature)
            flipped = bytearray(signature)
            flipped[len(flipped) // 2] ^= 0x10
            with self.assertRaises(KeystileError):
                sig.verify_signature(alg, spki, message, bytes(flipped))
            seen.add((vec["key"], vec["scheme"], vec["hash"]))
        self.assertEqual(len(seen), 19)


if __name__ == "__main__":
    unittest.main()
