import unittest
from datetime import datetime, timezone
from pathlib import Path

from keystile import der, pem
from keystile.errors import DERError, PEMError

CORPUS = Path(__file__).resolve().parent.parent / "corpus"
H = bytes.fromhex


class DecodeTests(unittest.TestCase):
    def test_known_values(self):
        self.assertEqual(der.decode(H("020100")).as_int(), 0)
        self.assertEqual(der.decode(H("02017f")).as_int(), 127)
        self.assertEqual(der.decode(H("02020080")).as_int(), 128)
        self.assertEqual(der.decode(H("020180")).as_int(), -128)
        self.assertEqual(der.decode(H("0202ff7f")).as_int(), -129)
        self.assertIs(der.decode(H("0101ff")).as_bool(), True)
        self.assertIs(der.decode(H("010100")).as_bool(), False)
        self.assertEqual(der.decode(H("06092a864886f70d01010b")).as_oid(), "1.2.840.113549.1.1.11")
        self.assertEqual(der.decode(H("0603883703")).as_oid(), "2.999.3")
        self.assertEqual(der.decode(H("0603551d13")).as_oid(), "2.5.29.19")
        self.assertEqual(der.decode(H("03020780")).named_bits(), {0})
        self.assertEqual(der.decode(H("030203a8")).as_bits(), (b"\xa8", 3))
        self.assertEqual(der.decode(H("0c03e282ac")).as_string(), "€")
        self.assertEqual(der.decode(H("1e0400480069")).as_string(), "Hi")
        self.assertEqual(der.decode(H("170d3236303130313030303030305a")).as_time(),
                         datetime(2026, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(der.decode(H("170d3530303130313030303030305a")).as_time().year, 1950)
        self.assertEqual(der.decode(H("180f32303531303130313132333034355a")).as_time(),
                         datetime(2051, 1, 1, 12, 30, 45, tzinfo=timezone.utc))

    def test_long_form_length_and_high_tag(self):
        body = bytes(200)
        node = der.decode(H("0481c8") + body)
        self.assertEqual(node.as_octets(), body)
        node = der.decode(H("0482012c") + bytes(300))
        self.assertEqual(len(node.content), 300)
        node = der.decode(H("9f8a2301aa"))  # context tag 1315, high-tag-number form
        self.assertEqual((node.cls, node.number, node.content), (der.CONTEXT, 1315, b"\xaa"))

    def test_rejects_non_der(self):
        bad = {
            "indefinite length": "30800201000000",
            "long form for short length": "30810302010 0".replace(" ", ""),
            "length with leading zero": "048200810 0".replace(" ", "") + "00" * 0x81,
            "five length octets": "04850000000001aa",
            "reserved length octet": "04ff",
            "non-minimal positive integer": "02020001",
            "non-minimal negative integer": "0202ffff",
            "empty integer": "0200",
            "boolean not 00/FF": "010101",
            "boolean two octets": "0102ffff",
            "non-empty null": "050100",
            "bit string unused > 7": "03020800",
            "bit string unused bits in empty string": "030101",
            "bit string non-zero padding": "030201ff",
            "bit string without unused octet": "0300",
            "oid with padded arc": "06028001",
            "oid truncated arc": "06022a86",
            "empty oid": "0600",
            "constructed octet string": "240304010a",
            "primitive sequence": "1000",
            "high tag form for small tag": "5f1e00",
            "high tag with padded number": "5f808100",
            "end-of-contents": "0000",
            "trailing bytes": "02010000",
            "truncated content": "0205010203",
            "truncated header": "02",
            "empty input": "",
        }
        for label, hexed in bad.items():
            with self.subTest(label), self.assertRaises(DERError):
                node = der.decode(H(hexed))
                for accessor in (node.as_int, node.as_bool, node.as_null, node.as_bits, node.as_oid,
                                 node.as_octets):
                    try:
                        accessor()
                    except DERError as exc:
                        if "expected universal tag" not in str(exc):
                            raise
                self.fail("accepted")

    def test_rejects_bad_strings_and_times(self):
        bad = {
            "printable with @": "130140",
            "invalid utf-8": "0c02c328",
            "ia5 with high bit": "160180",
            "bmp odd length": "1e03004800",
            "utctime without seconds": "170b323630313031303030305a",
            "utctime with offset": "1711323630313031303030303030" + "2b30303030",
            "utctime february 30": "170d3236303233303030303030305a",
            "utctime hour 24": "170d3236303130313234303030305a",
            "generalizedtime with fraction": "181132303531303130313030303030302e315a",
            "generalizedtime local": "180e3230353130313031303030303030",
        }
        for label, hexed in bad.items():
            node = der.decode(H(hexed))
            with self.subTest(label), self.assertRaises(DERError):
                node.as_time() if node.number in (23, 24) else node.as_string()

    def test_named_bits_reject_trailing_zero(self):
        with self.assertRaises(DERError):
            der.decode(H("03020680")).named_bits()  # two bits encoded, the last one is zero
        self.assertEqual(der.decode(H("03020680")).as_bits(), (b"\x80", 6))
        self.assertEqual(der.decode(H("03020640")).named_bits(), {1})

    def test_set_of_order(self):
        good = der.enc_set(der.enc_int(2), der.enc_int(1))
        self.assertEqual([n.as_int() for n in der.decode(good).set_of()], [1, 2])
        with self.assertRaises(DERError):
            der.decode(H("3106020102020101")).set_of()

    def test_depth_is_bounded(self):
        blob = b""
        for _ in range(der.MAX_DEPTH + 5):
            blob = der.enc_seq(blob)
        with self.assertRaises(DERError):
            list(der.walk(der.decode(blob)))
        # A deep chain of 2-byte headers that claims far more nesting than allowed.
        with self.assertRaises(DERError):
            list(der.walk(der.decode(b"\x30\x80" * 5000)))


class EncodeTests(unittest.TestCase):
    def test_known_encodings(self):
        self.assertEqual(der.enc_int(0), H("020100"))
        self.assertEqual(der.enc_int(128), H("02020080"))
        self.assertEqual(der.enc_int(-129), H("0202ff7f"))
        self.assertEqual(der.enc_int(-128), H("020180"))
        self.assertEqual(der.enc_oid("1.2.840.113549.1.1.11"), H("06092a864886f70d01010b"))
        self.assertEqual(der.enc_oid("2.999.3"), H("0603883703"))
        self.assertEqual(der.enc_length(127), H("7f"))
        self.assertEqual(der.enc_length(128), H("8180"))
        self.assertEqual(der.enc_length(65536), H("83010000"))
        self.assertEqual(der.enc_tag(der.CONTEXT, False, 1315), H("9f8a23"))
        self.assertEqual(der.enc_time(datetime(2049, 12, 31, 23, 59, 59, tzinfo=timezone.utc)),
                         H("170d3439313233313233353935395a"))
        self.assertEqual(der.enc_time(datetime(2050, 1, 1, tzinfo=timezone.utc)),
                         H("180f32303530303130313030303030305a"))

    def test_integer_round_trip(self):
        for value in [0, 1, -1, 127, 128, 255, 256, -127, -128, -129, 2**64, -2**64, 2**521 - 1]:
            self.assertEqual(der.decode(der.enc_int(value)).as_int(), value)

    def test_reencode_matches_openssl_output(self):
        files = sorted((CORPUS / "certs").glob("*.pem")) + sorted((CORPUS / "crls").glob("*.pem"))
        self.assertGreater(len(files), 200)
        for path in files:
            for _, blob in pem.decode_all(path.read_text()):
                self.assertEqual(der.reencode(der.decode(blob)), blob, path.name)


class PEMTests(unittest.TestCase):
    def test_round_trip(self):
        blob = bytes(range(256)) * 2
        text = pem.encode(blob, "CERTIFICATE")
        self.assertTrue(all(len(line) <= 64 for line in text.splitlines()))
        self.assertEqual(pem.decode_all("junk\n" + text + text), [("CERTIFICATE", blob)] * 2)

    def test_rejects_malformed(self):
        for text in ("-----BEGIN CERTIFICATE-----\nAAAA\n",
                     "-----BEGIN CERTIFICATE-----\nAA*A\n-----END CERTIFICATE-----\n",
                     "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n",
                     "-----BEGIN CERTIFICATE-----\nAAAA\n-----END X509 CRL-----\n",
                     "-----END CERTIFICATE-----\n"):
            with self.subTest(text), self.assertRaises(PEMError):
                pem.decode_all(text)
        with self.assertRaises(PEMError):
            pem.decode("no blocks here", "CERTIFICATE")


if __name__ == "__main__":
    unittest.main()
