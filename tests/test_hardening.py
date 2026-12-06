"""Cases where the safe answer is to reject, built by hand where openssl will not produce them.

Certificates and CRLs here are assembled with keystile's DER encoder and signed
with the published throwaway RSA key in tests/vectors.  Every entity shares
that one key, which is enough to exercise the validator's rules.
"""

import hashlib
import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from keystile import (Options, ValidationError, der, load_certificates, parse_certificate,
                      parse_crl, rsa, validate_path, verify)
from keystile import sig, validate
from keystile.errors import SignatureError
from keystile.nameconstraints import dns_may_cover, looks_like_host
from keystile.x509 import SubjectPublicKeyInfo, parse_algorithm

HERE = Path(__file__).resolve().parent
CORPUS = HERE.parent / "corpus"
KEY = json.loads((HERE / "vectors" / "THROWAWAY_rsa_test_key_not_secret.json").read_text())
N, E, D = int(KEY["n"], 16), KEY["e"], int(KEY["d"], 16)
T = datetime(2027, 1, 1, tzinfo=timezone.utc)
NOT_BEFORE, NOT_AFTER = datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2030, 1, 1, tzinfo=timezone.utc)
SHA256_RSA = der.enc_seq(der.enc_oid("1.2.840.113549.1.1.11"), der.enc_null())


def spki_for(n: int = N, e: int = E) -> bytes:
    return der.enc_seq(der.enc_seq(der.enc_oid(sig.RSA_KEY), der.enc_null()),
                       der.enc_bits(der.enc_seq(der.enc_int(n), der.enc_int(e))))


def sign(tbs: bytes) -> bytes:
    k = (N.bit_length() + 7) // 8
    t = rsa.digest_info("sha256", hashlib.sha256(tbs).digest())
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return pow(int.from_bytes(em, "big"), D, N).to_bytes(k, "big")


def name(cn: str, tag: int = der.UTF8_STRING) -> bytes:
    return der.enc_seq(der.enc_set(der.enc_seq(der.enc_oid("2.5.4.3"), der.enc_string(tag, cn))))


def extension(oid: str, value: bytes, critical: bool = False) -> bytes:
    parts = [der.enc_oid(oid)] + ([der.enc_bool(True)] if critical else []) + [der.enc_octets(value)]
    return der.enc_seq(*parts)


CA_EXTENSIONS = [extension("2.5.29.19", der.enc_seq(der.enc_bool(True)), True)]
_serial = [100]


def make_cert(subject: bytes, issuer: bytes, extensions=(), version: int = 3, spki: bytes | None = None,
              not_after: datetime = NOT_AFTER, serial: int | None = None, signed: bool = True):
    """A certificate signed with the throwaway key. `subject` and `issuer` are encoded Names.

    `signed=False` skips the private-key operation and leaves a signature of zeros,
    for bulk certificates whose own signature no test looks at.
    """
    _serial[0] += 1
    fields = []
    if version > 1:
        fields.append(der.enc_context(0, der.enc_int(version - 1), True))
    fields += [der.enc_int(serial or _serial[0]), SHA256_RSA, issuer,
               der.enc_seq(der.enc_time(NOT_BEFORE), der.enc_time(not_after)), subject,
               spki or spki_for()]
    if extensions:
        fields.append(der.enc_context(3, der.enc_seq(*extensions), True))
    tbs = der.enc_seq(*fields)
    signature = sign(tbs) if signed else bytes(256)
    return parse_certificate(der.enc_seq(tbs, SHA256_RSA, der.enc_bits(signature)))


def make_crl(issuer: bytes, entries=(), this_update: datetime = NOT_BEFORE,
             next_update: datetime | None = NOT_AFTER):
    """A v2 CRL signed with the throwaway key. `entries` are (serial, [entry extensions])."""
    revoked = [der.enc_seq(der.enc_int(serial), der.enc_time(NOT_BEFORE),
                           *([der.enc_seq(*exts)] if exts else [])) for serial, exts in entries]
    fields = [der.enc_int(1), SHA256_RSA, issuer, der.enc_time(this_update)]
    if next_update is not None:
        fields.append(der.enc_time(next_update))
    if revoked:
        fields.append(der.enc_seq(*revoked))
    tbs = der.enc_seq(*fields)
    return parse_crl(der.enc_seq(tbs, SHA256_RSA, der.enc_bits(sign(tbs))))


def corpus_cert(stem: str):
    return load_certificates((CORPUS / "certs" / f"{stem}.pem").read_bytes())[0]


def code_of(call) -> str:
    try:
        call()
    except ValidationError as exc:
        return exc.code
    return "ok"


class IssuerMustBeACA(unittest.TestCase):
    def setUp(self):
        self.root = make_cert(name("H Root"), name("H Root"), CA_EXTENSIONS)

    def test_hand_built_chain_validates(self):
        ca = make_cert(name("H CA"), name("H Root"), CA_EXTENSIONS)
        leaf = make_cert(name("H Leaf"), name("H CA"))
        result = verify(leaf, [self.root], [ca], Options(time=T))
        self.assertEqual(result.path, [self.root, ca, leaf])

    def test_version_1_intermediate_is_rejected(self):
        """RFC 5280 6.1.4 (k): a v1 certificate cannot prove it is a CA."""
        ca = make_cert(name("H V1 CA"), name("H Root"), version=1)
        self.assertEqual(ca.version, 1)
        leaf = make_cert(name("H Leaf"), name("H V1 CA"))
        self.assertEqual(code_of(lambda: validate_path([self.root, ca, leaf], Options(time=T))), "not-a-ca")
        self.assertEqual(code_of(lambda: verify(leaf, [self.root], [ca], Options(time=T))), "not-a-ca")

    def test_version_1_trust_anchor_is_allowed(self):
        """The caller vouches for a trust anchor out of band, so a v1 anchor may issue."""
        root = make_cert(name("H V1 Root"), name("H V1 Root"), version=1)
        leaf = make_cert(name("H Leaf"), name("H V1 Root"))
        self.assertEqual(code_of(lambda: validate_path([root, leaf], Options(time=T))), "ok")

    def test_version_3_anchor_without_basic_constraints_is_rejected(self):
        san = extension("2.5.29.17", der.enc_seq(der.enc_context(2, b"anchor.example")))
        root = make_cert(name("H Bare Root"), name("H Bare Root"), [san])
        leaf = make_cert(name("H Leaf"), name("H Bare Root"))
        self.assertEqual(code_of(lambda: validate_path([root, leaf], Options(time=T))), "not-a-ca")
        self.assertEqual(code_of(lambda: validate_path([root, leaf], Options(time=T, anchor_mode="key"))), "ok")

    def test_leaf_cannot_issue(self):
        middle = make_cert(name("H End Entity"), name("H Root"))
        leaf = make_cert(name("H Leaf"), name("H End Entity"))
        self.assertEqual(code_of(lambda: verify(leaf, [self.root], [middle], Options(time=T))), "not-a-ca")


class NameChaining(unittest.TestCase):
    def test_string_type_case_and_spacing_do_not_matter(self):
        """RFC 5280 7.1: PrintableString 'h  CHAIN root' names the same issuer as UTF8String 'H Chain Root'."""
        root = make_cert(name("H Chain Root"), name("H Chain Root"), CA_EXTENSIONS)
        leaf = make_cert(name("H Leaf"), name("h  CHAIN root", der.PRINTABLE_STRING))
        self.assertNotEqual(root.subject.raw, leaf.issuer.raw)
        self.assertEqual(verify(leaf, [root], [], Options(time=T)).path, [root, leaf])

    def test_different_name_same_key_does_not_chain(self):
        root = make_cert(name("H Chain Root"), name("H Chain Root"), CA_EXTENSIONS)
        leaf = make_cert(name("H Leaf"), name("H Chain Root 2"))
        self.assertEqual(code_of(lambda: validate_path([root, leaf], Options(time=T))), "name-chaining")
        self.assertEqual(code_of(lambda: verify(leaf, [root], [], Options(time=T))), "no-path")


class ValidityBoundaries(unittest.TestCase):
    def setUp(self):
        self.root = make_cert(name("H Root"), name("H Root"), CA_EXTENSIONS)
        self.leaf = make_cert(name("H Leaf"), name("H Root"), not_after=datetime(2028, 6, 1, tzinfo=timezone.utc))

    def at(self, when) -> str:
        return code_of(lambda: validate_path([self.root, self.leaf], Options(time=when)))

    def test_not_after_instant_is_already_expired(self):
        """One second stricter than RFC 5280 4.1.2.5, to match OpenSSL."""
        end = self.leaf.not_after
        self.assertEqual(self.at(end - timedelta(seconds=1)), "ok")
        self.assertEqual(self.at(end - timedelta(microseconds=1)), "ok")
        self.assertEqual(self.at(end), "expired")
        self.assertEqual(self.at(end + timedelta(seconds=1)), "expired")

    def test_not_before_is_inclusive(self):
        self.assertEqual(self.at(NOT_BEFORE), "ok")
        self.assertEqual(self.at(NOT_BEFORE - timedelta(microseconds=1)), "not-yet-valid")

    def test_other_time_zones_compare_as_instants(self):
        end = self.leaf.not_after.astimezone(timezone(timedelta(hours=5)))
        self.assertEqual(self.at(end - timedelta(seconds=1)), "ok")
        self.assertEqual(self.at(end), "expired")

    def test_naive_time_is_refused(self):
        self.assertEqual(self.at(datetime(2027, 1, 1)), "options")


class Purposes(unittest.TestCase):
    def chain(self, *stems):
        return [corpus_cert(s) for s in stems]

    def test_any_extended_key_usage_does_not_satisfy_a_named_purpose(self):
        path = self.chain("eku-root", "eku-ca", "eku-leaf-any")
        self.assertEqual(code_of(lambda: validate_path(path, Options(time=T))), "ok")
        for purpose in ("serverAuth", "clientAuth", "1.3.6.1.5.5.7.3.3"):
            self.assertEqual(code_of(lambda: validate_path(path, Options(time=T, purpose=purpose))), "purpose")

    def test_any_extended_key_usage_on_a_ca_does_not_either(self):
        path = self.chain("eku-root", "eku-ca-any", "eku-leaf-under-any-ca")
        self.assertEqual(code_of(lambda: validate_path(path, Options(time=T))), "ok")
        self.assertEqual(code_of(lambda: validate_path(path, Options(time=T, purpose="serverAuth"))), "purpose")

    def test_purpose_must_be_a_name_or_an_oid(self):
        path = self.chain("eku-root", "eku-ca", "eku-leaf-none")
        for purpose in ("serverauth", "", "1", "2.5.29.37.0", "anyExtendedKeyUsage", "1.2.x"):
            self.assertEqual(code_of(lambda: validate_path(path, Options(time=T, purpose=purpose))), "options")
        self.assertEqual(code_of(lambda: validate_path(path, Options(time=T, purpose="codeSigning"))), "ok")


class NameConstraintExtras(unittest.TestCase):
    def test_host_like_common_names(self):
        for text in ("www.example.com", "*.example.com", "a-b.c_d.example", "example.com.", "10.0.0.1"):
            self.assertTrue(looks_like_host(text), text)
        for text in ("localhost", "Example Org Server", "www.example.com/x", "a..b", ".example.com",
                     "*", "www.*.com", "user@example.com", "", "ex\u00e4mple.com"):
            self.assertFalse(looks_like_host(text), text)

    def test_wildcards_against_excluded_subtrees(self):
        self.assertTrue(dns_may_cover("*.example.com", "bad.example.com"))
        self.assertTrue(dns_may_cover("*.example.com", ".example.com"))
        self.assertTrue(dns_may_cover("*.EXAMPLE.com", "example.COM"))
        self.assertFalse(dns_may_cover("*.ok.example.com", "bad.example.com"))
        self.assertFalse(dns_may_cover("*.example.org", "example.com"))
        self.assertFalse(dns_may_cover("www.example.com", "bad.example.com"))

    def test_common_name_is_checked_for_the_target_only(self):
        """A CA whose CN happens to look like a host is not a host certificate."""
        nc = extension("2.5.29.30", der.enc_seq(der.enc_context(
            0, der.enc_seq(der.enc_context(2, b"example.com")), True)), True)
        root = make_cert(name("H Root"), name("H Root"), CA_EXTENSIONS + [nc])
        ca = make_cert(name("ca.example.org"), name("H Root"), CA_EXTENSIONS)
        inside = make_cert(name("www.example.com"), name("ca.example.org"))
        outside = make_cert(name("www.example.net"), name("ca.example.org"))
        padded = make_cert(name(" www.example.net "), name("ca.example.org"))
        self.assertEqual(code_of(lambda: validate_path([root, ca, inside], Options(time=T))), "ok")
        for leaf in (outside, padded):
            self.assertEqual(code_of(lambda: validate_path([root, ca, leaf], Options(time=T))),
                             "name-not-permitted")
        self.assertEqual(code_of(lambda: validate_path([root, ca], Options(time=T))), "name-not-permitted")


class KeyIdentifiers(unittest.TestCase):
    def test_contradicting_key_identifier_disqualifies_the_issuer(self):
        path = [corpus_cert(s) for s in ("pb-root", "pb-ca-k-other-ski", "pb-leaf-k")]
        with self.assertRaises(ValidationError) as caught:
            validate_path(path, Options(time=T))
        self.assertEqual((caught.exception.code, caught.exception.depth), ("key-identifier", 0))
        self.assertEqual(code_of(lambda: verify(path[2], [path[0]], [path[1]], Options(time=T))), "key-identifier")

    def test_issuer_and_serial_form(self):
        root, root2 = corpus_cert("pb-root"), corpus_cert("pb-root2")
        ca, cross, leaf = (corpus_cert(s) for s in ("pb-ca-s", "pb-ca-s-by-root2", "pb-leaf-s"))
        self.assertEqual(leaf.aki.serial, ca.serial)
        self.assertIsNone(validate.key_id_mismatch(leaf, ca))
        self.assertIn("serial", validate.key_id_mismatch(leaf, cross))
        self.assertEqual(code_of(lambda: validate_path([root, ca, leaf], Options(time=T))), "ok")
        self.assertEqual(code_of(lambda: validate_path([root2, cross, leaf], Options(time=T))), "key-identifier")

    def test_absent_identifiers_prove_nothing(self):
        root = make_cert(name("H Root"), name("H Root"), CA_EXTENSIONS)
        aki = extension("2.5.29.35", der.enc_seq(der.enc_context(0, b"\x01\x02\x03")))
        leaf = make_cert(name("H Leaf"), name("H Root"), [aki])
        self.assertIsNone(root.ski)
        self.assertEqual(code_of(lambda: validate_path([root, leaf], Options(time=T))), "ok")


    def test_named_issuer_must_match_even_when_the_serial_does(self):
        root = make_cert(name("H Root"), name("H Root"), CA_EXTENSIONS, serial=4242)

        def leaf_naming(issuer_of_issuer: bytes):
            names = der.enc_context(1, der.enc_context(4, issuer_of_issuer, True), True)
            aki = extension("2.5.29.35", der.enc_seq(names, der.enc_context(2, (4242).to_bytes(2, "big"))))
            return make_cert(name("H Leaf"), name("H Root"), [aki])

        good, bad = leaf_naming(name("H Root")), leaf_naming(name("H Elsewhere"))
        self.assertEqual((good.aki.serial, bad.aki.serial), (4242, 4242))
        self.assertEqual(code_of(lambda: verify(good, [root], [], Options(time=T))), "ok")
        self.assertEqual(code_of(lambda: validate_path([root, bad], Options(time=T))), "key-identifier")
        self.assertEqual(code_of(lambda: verify(bad, [root], [], Options(time=T))), "key-identifier")


class SearchLimits(unittest.TestCase):
    def test_crowded_pool_costs_one_signature_check(self):
        """3,000 same-name issuers with different keys: one is chosen, one signature is verified."""
        root = make_cert(name("H Root"), name("H Root"), CA_EXTENSIONS)
        leaf = make_cert(name("H Leaf"), name("H Crowd"))
        pool = [make_cert(name("H Crowd"), name("H Root"), CA_EXTENSIONS, spki=spki_for(N + 2 * i),
                          signed=False) for i in range(1, 3001)]
        calls = []
        original = sig.check_signed

        def counting(*args):
            calls.append(1)
            return original(*args)

        sig.check_signed = counting
        try:
            outcome = code_of(lambda: verify(leaf, [root], pool, Options(time=T)))
        finally:
            sig.check_signed = original
        self.assertEqual((outcome, len(calls)), ("signature", 1))

    def test_duplicate_pool_entries_cost_nothing(self):
        root = make_cert(name("H Root"), name("H Root"), CA_EXTENSIONS)
        ca = make_cert(name("H CA"), name("H Root"), CA_EXTENSIONS)
        leaf = make_cert(name("H Leaf"), name("H CA"))
        result = verify(leaf, [root], [ca] * 5000, Options(time=T))
        self.assertEqual(result.path, [root, ca, leaf])

    def test_long_chain_is_cut_off(self):
        """A chain of distinct names longer than MAX_PATH_CERTS is refused before any validation."""
        root = make_cert(name("H Root"), name("H Root"), CA_EXTENSIONS)
        count = validate.MAX_PATH_CERTS + 3
        pool = [make_cert(name(f"H Link {i}"), name(f"H Link {i - 1}") if i else name("H Root"),
                          CA_EXTENSIONS, signed=False) for i in range(count)]
        leaf = make_cert(name("H Leaf"), name(f"H Link {count - 1}"), signed=False)
        self.assertEqual(code_of(lambda: verify(leaf, [root], pool, Options(time=T))), "path-length")


class CRLEntries(unittest.TestCase):
    def setUp(self):
        self.root = make_cert(name("H CRL Root"), name("H CRL Root"), CA_EXTENSIONS)
        self.leaf = make_cert(name("H Leaf"), name("H CRL Root"), serial=7001)

    def check(self, *crls, when=T) -> str:
        return code_of(lambda: validate_path(
            [self.root, self.leaf], Options(time=when, crls=list(crls), crl_check="leaf")))

    def test_clean_and_revoked(self):
        self.assertEqual(self.check(make_crl(name("H CRL Root"), [(9, [])])), "ok")
        self.assertEqual(self.check(make_crl(name("H CRL Root"), [(7001, [])])), "revoked")
        self.assertEqual(self.check(make_crl(name("H Other"), [(9, [])])), "no-crl")

    def test_unknown_critical_entry_extension_spoils_the_whole_crl(self):
        """RFC 5280 5.3: such a CRL must not be used for any certificate, not only that entry."""
        odd = extension("1.3.6.1.4.1.55555.9.9", der.enc_null(), True)
        self.assertEqual(self.check(make_crl(name("H CRL Root"), [(9, [odd])])), "no-crl")
        benign = extension("1.3.6.1.4.1.55555.9.9", der.enc_null())
        self.assertEqual(self.check(make_crl(name("H CRL Root"), [(9, [benign])])), "ok")

    def test_certificate_issuer_entry_makes_the_crl_indirect(self):
        other = der.enc_seq(der.enc_context(4, name("H Someone Else"), True))
        indirect = extension("2.5.29.29", other, True)
        self.assertEqual(self.check(make_crl(name("H CRL Root"), [(9, [indirect]), (7001, [])])), "no-crl")

    def test_window(self):
        crl = make_crl(name("H CRL Root"), [(9, [])], this_update=T, next_update=T + timedelta(days=1))
        self.assertEqual(self.check(crl, when=T), "ok")
        self.assertEqual(self.check(crl, when=T - timedelta(seconds=1)), "no-crl")
        self.assertEqual(self.check(crl, when=T + timedelta(days=1, seconds=-1)), "ok")
        self.assertEqual(self.check(crl, when=T + timedelta(days=1)), "no-crl")   # nextUpdate itself, as OpenSSL
        self.assertEqual(self.check(crl, when=T + timedelta(days=1, seconds=1)), "no-crl")

    def test_issuer_needs_crl_sign_when_it_has_key_usage(self):
        usage = extension("2.5.29.15", der.enc_bits(b"\x04", 2), True)       # keyCertSign only
        root = make_cert(name("H NoCRL Root"), name("H NoCRL Root"), CA_EXTENSIONS + [usage])
        self.assertEqual(root.key_usage.bits, {"keyCertSign"})
        leaf = make_cert(name("H Leaf"), name("H NoCRL Root"))
        crl = make_crl(name("H NoCRL Root"), [(9, [])])
        self.assertEqual(code_of(lambda: validate_path(
            [root, leaf], Options(time=T, crls=[crl], crl_check="leaf"))), "no-crl")


class RSAForgery(unittest.TestCase):
    def test_cube_root_forgery_with_exponent_3(self):
        """Bleichenbacher 2006: with e = 3 a lenient verifier accepts the cube root of
        `00 01 FF 00 DigestInfo garbage`.  No private key is involved."""
        key = rsa.RSAPublicKey(N, 3)
        message = b"forged without a key"
        k = key.size
        t = rsa.digest_info("sha256", hashlib.sha256(message).digest())
        prefix = b"\x00\x01\xff\x00" + t
        target = int.from_bytes(prefix + b"\xff" * (k - len(prefix)), "big")
        low, high = 0, 1 << (target.bit_length() // 3 + 2)
        while low < high:                       # largest s with s^3 <= target
            mid = (low + high + 1) // 2
            if mid ** 3 <= target:
                low = mid
            else:
                high = mid - 1
        forged = low.to_bytes(k, "big")
        em = pow(low, 3, N).to_bytes(k, "big")
        self.assertEqual(em[:len(prefix)], prefix)          # the forgery really has the lenient shape
        with self.assertRaises(SignatureError):
            rsa.verify_pkcs1_v15(key, "sha256", message, forged)

    def test_pss_key_cannot_verify_pkcs1(self):
        alg = parse_algorithm(der.decode(SHA256_RSA))
        pss_spki = der.enc_seq(der.enc_seq(der.enc_oid(sig.PSS)),
                               der.enc_bits(der.enc_seq(der.enc_int(N), der.enc_int(E))))
        parts = der.decode(pss_spki).sequence()
        spki = SubjectPublicKeyInfo(parse_algorithm(parts[0]), parts[1].as_bytes_bits(), pss_spki)
        with self.assertRaises(SignatureError):
            sig.verify_signature(alg, spki, b"message", sign(b"message"))


if __name__ == "__main__":
    unittest.main()
