"""Certificate, extension, CRL and name parsing against known corpus contents."""

import unittest
from datetime import datetime, timezone
from pathlib import Path

from keystile import der, pem
from keystile.crl import load_crls
from keystile.errors import KeystileError
from keystile.names import GeneralName, parse_name
from keystile.nameconstraints import dns_within, email_within, ip_within, uri_host
from keystile.x509 import load_certificates, parse_certificate

CORPUS = Path(__file__).resolve().parent.parent / "corpus"
P1, P2, P3 = "1.3.6.1.4.1.55555.1.1", "1.3.6.1.4.1.55555.1.2", "1.3.6.1.4.1.55555.1.3"


def cert(name: str):
    return load_certificates((CORPUS / "certs" / f"{name}.pem").read_bytes())[0]


def cert_der(name: str) -> bytes:
    return pem.decode((CORPUS / "certs" / f"{name}.pem").read_text(), "CERTIFICATE")


def rebuild(blob: bytes, edit) -> bytes:
    """Re-encode a certificate after `edit` changed the list of raw TBS fields."""
    top = der.decode(blob).children()
    fields = edit([kid.raw for kid in top[0].children()])
    return der.enc_seq(der.enc_seq(*fields), top[1].raw, top[2].raw)


class CertificateTests(unittest.TestCase):
    def test_core_fields(self):
        c = cert("alg-rsa-sha256-leaf")
        self.assertEqual(c.version, 3)
        self.assertEqual(str(c.subject), "O=Keystile Corpus, CN=alg-rsa-sha256-leaf")
        self.assertEqual(str(c.issuer), "O=Keystile Corpus, CN=alg-rsa-sha256-ca")
        self.assertEqual(c.not_before, datetime(2026, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(c.not_after, datetime(2036, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(c.signature_algorithm.oid, "1.2.840.113549.1.1.11")
        self.assertEqual(c.spki.algorithm.oid, "1.2.840.113549.1.1.1")
        self.assertEqual(len(c.signature), 256)
        self.assertFalse(c.is_ca)
        self.assertEqual(c.aki.key_id, cert("alg-rsa-sha256-ca").ski.key_id)

    def test_generalized_time(self):
        self.assertEqual(cert("val-leaf-2051").not_after, datetime(2051, 1, 1, tzinfo=timezone.utc))

    def test_basic_constraints_and_key_usage(self):
        ca = cert("pl-ca1")
        self.assertTrue(ca.extensions["2.5.29.19"].critical)
        self.assertEqual((ca.basic_constraints.ca, ca.basic_constraints.path_len), (True, 1))
        self.assertEqual(ca.key_usage.bits, {"keyCertSign", "cRLSign"})
        self.assertIsNone(cert("pb-root").basic_constraints.path_len)
        self.assertEqual(cert("bc-ca-false").basic_constraints.ca, False)
        self.assertIsNone(cert("bc-ca-bare").basic_constraints)

    def test_usage_extensions(self):
        self.assertEqual(cert("eku-leaf-both").ext_key_usage.purposes,
                         ("1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"))
        self.assertEqual(cert("eku-leaf-any").ext_key_usage.purposes, ("2.5.29.37.0",))
        self.assertEqual(cert("eku-leaf-server").key_usage.bits, {"digitalSignature"})

    def test_alt_names(self):
        self.assertEqual(cert("nc-leaf-dns-two-names").subject_alt_name.names,
                         (GeneralName("dns", "a.example.com"), GeneralName("dns", "b.example.net")))
        self.assertEqual(cert("nc-leaf-ip-inside").subject_alt_name.names, (GeneralName("ip", bytes([10, 1, 1, 1])),))
        v6 = cert("nc-leaf-ip-v6").subject_alt_name.names[0]
        self.assertEqual(str(v6), "ip:2001:db8:0:0:0:0:0:1")
        self.assertEqual(cert("nc-leaf-mail-ok").subject_alt_name.names[0], GeneralName("email", "a@example.com"))
        self.assertEqual(cert("nc-leaf-uri-in").subject_alt_name.names[0].value,
                         "https://a.example.com:8443/path")

    def test_name_constraints(self):
        nc = cert("nc-ca-ip").name_constraints
        self.assertTrue(cert("nc-ca-ip").extensions["2.5.29.30"].critical)
        self.assertEqual(nc.permitted, (GeneralName("ip", bytes([10, 1, 0, 0, 255, 255, 0, 0])),))
        self.assertEqual(nc.excluded, (GeneralName("ip", bytes([10, 1, 2, 0, 255, 255, 255, 0])),))
        dn = cert("nc-ca-dn").name_constraints
        self.assertEqual(str(dn.permitted[0]), "dirName:O=Keystile Corpus, OU=Allowed")
        self.assertEqual(str(dn.excluded[0]), "dirName:O=Keystile Corpus, OU=Allowed, OU=Forbidden")

    def test_policy_extensions(self):
        self.assertEqual([p.oid for p in cert("pol-sub-p2p3").policies.policies], [P2, P3])
        self.assertEqual(cert("pol-ca-map-multi").policy_mappings.mappings, ((P1, P2), (P1, P3)))
        pc = cert("pol-ca-req2").policy_constraints
        self.assertEqual((pc.require_explicit, pc.inhibit_mapping), (2, None))
        pc = cert("pol-ca-inhmap0").policy_constraints
        self.assertEqual((pc.require_explicit, pc.inhibit_mapping), (None, 0))
        self.assertEqual(cert("pol-ca-inhibit1").inhibit_any_policy.skip_certs, 1)
        qualified = cert("pol-leaf-qualifier").policies.policies[0]
        self.assertEqual(qualified.qualifiers, (("1.3.6.1.5.5.7.2.1", "https://example.com/cps"),))

    def test_distribution_points_and_unknown_extensions(self):
        point = cert("crl-leaf-dp").crl_distribution_points.points[0]
        self.assertEqual(point.full_names, (GeneralName("uri", "http://crl.example.com/ca.crl"),))
        self.assertEqual(cert("ext-leaf-critical").unknown_critical(), ["1.3.6.1.4.1.55555.9.1"])
        self.assertEqual(cert("ext-leaf-noncritical").unknown_critical(), [])

    def test_every_corpus_certificate_parses(self):
        count = 0
        for path in sorted((CORPUS / "certs").glob("*.pem")):
            parsed = load_certificates(path.read_bytes())
            self.assertEqual(len(parsed), 1, path.name)
            count += 1
        self.assertGreater(count, 200)


class StrictnessTests(unittest.TestCase):
    BASE = "nc-leaf-dns-www"

    def assert_rejected(self, edit, fragment: str):
        with self.assertRaises(KeystileError) as caught:
            parse_certificate(rebuild(cert_der(self.BASE), edit))
        self.assertIn(fragment, str(caught.exception))

    def test_unedited_rebuild_parses(self):
        blob = cert_der(self.BASE)
        self.assertEqual(rebuild(blob, lambda f: f), blob)

    def test_explicit_default_version(self):
        self.assert_rejected(lambda f: [der.enc_context(0, der.enc_int(0), True)] + f[1:], "v1 is the default")

    def test_unknown_version(self):
        self.assert_rejected(lambda f: [der.enc_context(0, der.enc_int(3), True)] + f[1:], "unknown certificate version")

    def test_negative_serial(self):
        self.assert_rejected(lambda f: [f[0], der.enc_int(-5)] + f[2:], "negative")

    def test_oversized_serial(self):
        self.assert_rejected(lambda f: [f[0], der.enc_int(1 << 160)] + f[2:], "20 octets")

    def test_signature_algorithm_mismatch(self):
        other = der.enc_seq(der.enc_oid("1.2.840.10045.4.3.3"))
        self.assert_rejected(lambda f: f[:2] + [other] + f[3:], "differs from tbsCertificate.signature")

    def test_generalized_time_before_2050(self):
        early = der.enc_tlv(der.UNIVERSAL, False, der.GENERALIZED_TIME, b"20260101000000Z")
        late = der.enc_time(datetime(2036, 1, 1, tzinfo=timezone.utc))
        self.assert_rejected(lambda f: f[:4] + [der.enc_seq(early, late)] + f[5:], "must be encoded as UTCTime")

    def test_extensions_need_v3(self):
        self.assert_rejected(lambda f: f[1:], "extensions need version 3")

    def _with_extensions(self, change):
        def edit(fields):
            items = [kid.raw for kid in der.decode(fields[-1]).explicit().children()]
            return fields[:-1] + [der.enc_context(3, der.enc_seq(*change(items)), True)]
        return edit

    def test_duplicate_extension(self):
        self.assert_rejected(self._with_extensions(lambda items: items + [items[0]]), "appears twice")

    def test_explicit_critical_false(self):
        ext = der.enc_seq(der.enc_oid("1.3.6.1.4.1.55555.9.9"), der.enc_bool(False), der.enc_octets(b"\x05\x00"))
        self.assert_rejected(self._with_extensions(lambda items: items + [ext]), "critical FALSE")

    def test_empty_extensions(self):
        self.assert_rejected(self._with_extensions(lambda items: []), "must not be empty")

    def test_malformed_known_extension(self):
        cases = {
            "explicit cA FALSE": ("2.5.29.19", der.enc_seq(der.enc_bool(False)), "must be omitted"),
            "negative pathLen": ("2.5.29.19", der.enc_seq(der.enc_bool(True), der.enc_int(-1)), "non-negative"),
            "empty key usage": ("2.5.29.15", der.enc_bits(b""), "at least one bit"),
            "key usage bit 9": ("2.5.29.15", der.enc_bits(b"\x00\x40", 6), "unknown bit"),
            "empty EKU": ("2.5.29.37", der.enc_seq(), "must not be empty"),
            "empty name constraints": ("2.5.29.30", der.enc_seq(), "permitted or excluded"),
            "subtree minimum": ("2.5.29.30", der.enc_seq(der.enc_context(0, der.enc_seq(
                der.enc_context(2, b"a.example"), der.enc_context(0, b"\x01")), True)), "minimum and maximum"),
            "ip constraint length": ("2.5.29.30", der.enc_seq(der.enc_context(0, der.enc_seq(
                der.enc_context(7, bytes(4))), True)), "invalid length"),
            "duplicate policy": ("2.5.29.32", der.enc_seq(der.enc_seq(der.enc_oid(P1)),
                                                         der.enc_seq(der.enc_oid(P1))), "appears twice"),
            "empty policy constraints": ("2.5.29.36", der.enc_seq(), "must not be empty"),
            "negative inhibitAnyPolicy": ("2.5.29.54", der.enc_int(-1), "non-negative"),
        }
        for label, (oid, value, fragment) in cases.items():
            ext = der.enc_seq(der.enc_oid(oid), der.enc_octets(value))
            with self.subTest(label):
                self.assert_rejected(self._with_extensions(
                    lambda items, ext=ext, oid=oid: [i for i in items
                                                     if der.decode(i).children()[0].as_oid() != oid] + [ext]),
                    fragment)

    def test_empty_subject_needs_critical_san(self):
        self.assert_rejected(lambda f: f[:5] + [der.enc_seq()] + f[6:], "empty subject")


class NameTests(unittest.TestCase):
    def name(self, *pairs, tag=der.UTF8_STRING):
        return parse_name(der.decode(der.enc_seq(*[
            der.enc_set(der.enc_seq(der.enc_oid(oid), der.enc_string(tag, text))) for oid, text in pairs])))

    def test_comparison_rules(self):
        a = self.name(("2.5.4.10", "Example  Corp"), ("2.5.4.3", "Leaf"))
        b = self.name(("2.5.4.10", " example corp "), ("2.5.4.3", "LEAF"), tag=der.PRINTABLE_STRING)
        self.assertEqual(a, b)
        self.assertEqual(hash(a), hash(b))
        self.assertNotEqual(a, self.name(("2.5.4.3", "Leaf"), ("2.5.4.10", "Example Corp")))
        self.assertNotEqual(a, self.name(("2.5.4.10", "Example Corp")))
        self.assertTrue(a.is_within(self.name(("2.5.4.10", "EXAMPLE CORP"))))
        self.assertFalse(self.name(("2.5.4.10", "Example Corp")).is_within(a))
        self.assertEqual(str(self.name(("2.5.4.3", "a,b"))), "CN=a\\,b")

    def test_dns(self):
        self.assertTrue(dns_within("www.example.com", "example.com"))
        self.assertTrue(dns_within("EXAMPLE.com", "example.COM"))
        self.assertFalse(dns_within("notexample.com", "example.com"))
        self.assertFalse(dns_within("example.com", "www.example.com"))
        self.assertFalse(dns_within("example.com", ".example.com"))
        self.assertTrue(dns_within("a.b.example.com", ".example.com"))
        self.assertTrue(dns_within("anything.test", ""))

    def test_email_uri_ip(self):
        self.assertTrue(email_within("a@example.com", "example.com"))
        self.assertFalse(email_within("a@x.example.com", "example.com"))
        self.assertTrue(email_within("a@x.example.com", ".example.com"))
        self.assertTrue(email_within("Boss@EXAMPLE.com", "Boss@example.com"))
        self.assertFalse(email_within("boss@example.com", "Boss@example.com"))  # local part is case sensitive
        self.assertEqual(uri_host("https://user@Host.example.com:8443/p?q#f"), "Host.example.com")
        self.assertEqual(uri_host("ldap://[2001:db8::1]:389/x"), "[2001:db8::1]")
        with self.assertRaises(KeystileError):
            uri_host("mailto:a@example.com")
        self.assertTrue(ip_within(bytes([10, 1, 9, 9]), bytes([10, 1, 0, 0, 255, 255, 0, 0])))
        self.assertFalse(ip_within(bytes([10, 2, 9, 9]), bytes([10, 1, 0, 0, 255, 255, 0, 0])))
        self.assertFalse(ip_within(bytes(16), bytes([10, 1, 0, 0, 255, 255, 0, 0])))


class CRLTests(unittest.TestCase):
    def crl(self, name: str):
        return load_crls((CORPUS / "crls" / f"{name}.pem").read_bytes())[0]

    def test_fields(self):
        crl = self.crl("crl-ca-list")
        self.assertEqual(crl.version, 2)
        self.assertEqual(str(crl.issuer), "O=Keystile Corpus, CN=crl-ca")
        self.assertEqual(crl.this_update, datetime(2026, 12, 1, tzinfo=timezone.utc))
        self.assertEqual(crl.next_update, datetime(2027, 6, 1, tzinfo=timezone.utc))
        self.assertEqual(len(crl.revoked), 6)
        reasons = sorted(entry.reason for entry in crl.revoked.values())
        self.assertEqual(reasons, ["affiliationChanged", "certificateHold", "cessationOfOperation",
                                   "keyCompromise", "superseded", "unspecified"])
        self.assertEqual(crl.revoked[cert("crl-leaf-keyCompromise").serial].reason, "keyCompromise")
        self.assertNotIn(cert("crl-leaf-good").serial, crl.revoked)

    def test_issuing_distribution_point(self):
        idp = self.crl("crl-ca-onlyuser").idp
        self.assertTrue(idp.only_user_certs and not idp.only_ca_certs)
        self.assertTrue(self.crl("crl-ca-onlyuser").extensions["2.5.29.28"].critical)
        self.assertEqual(self.crl("crl-ca-somereasons").idp.only_some_reasons, {"keyCompromise"})
        self.assertEqual(self.crl("crl-ca-dp").idp.full_names,
                         (GeneralName("uri", "http://crl.example.com/ca.crl"),))
        self.assertEqual(self.crl("crl-ca-critical").unknown_critical(), ["1.3.6.1.4.1.55555.9.2"])

    def test_empty_crl(self):
        self.assertEqual(self.crl("crl-ca-revoked-list").revoked, {})


if __name__ == "__main__":
    unittest.main()
