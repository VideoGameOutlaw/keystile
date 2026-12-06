"""Hostile input: mutated DER must fail with KeystileError only, and quickly."""

import random
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from keystile import KeystileError, Options, der, pem, verify
from keystile.crl import parse_crl
from keystile.policy import MAX_NODES, PolicyState
from keystile.x509 import parse_certificate

CORPUS = Path(__file__).resolve().parent.parent / "corpus"
T = datetime(2027, 1, 1, tzinfo=timezone.utc)
HANG_SECONDS = 20.0   # a guard against hangs, far above the microseconds a parse takes
SEEDS = ["alg-rsa-sha256-leaf", "alg-pss-sha384-ca", "alg-p384-sha384-leaf", "alg-ed25519-leaf",
         "nc-ca-dn", "nc-leaf-ip-v6", "pol-ca-map-multi", "pol-leaf-qualifier", "crl-leaf-dp",
         "pol-ca-req0", "nc-ca-ip", "eku-leaf-both"]
CRL_SEEDS = ["crl-ca-list", "crl-ca-dp", "crl-ca-somereasons", "crl-rsa-list"]


def blob(kind: str, name: str) -> bytes:
    return pem.decode_all((CORPUS / kind / f"{name}.pem").read_text())[0][1]


def mutate(rng: random.Random, data: bytes) -> bytes:
    out = bytearray(data)
    for _ in range(rng.choice((1, 1, 1, 2, 3, 6))):
        kind = rng.randrange(7)
        pos = rng.randrange(len(out))
        if kind == 0:
            out[pos] ^= 1 << rng.randrange(8)
        elif kind == 1:
            out[pos] = rng.choice((0x00, 0x7F, 0x80, 0x81, 0x84, 0xFF, 0x30, 0xA0, 0x1F))
        elif kind == 2:
            del out[pos:pos + rng.randrange(1, 9)]
        elif kind == 3:
            filler = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 9)))
            out[pos:pos] = filler
        elif kind == 4:
            del out[pos:]
        elif kind == 5:
            other = rng.randrange(len(out))
            size = rng.randrange(1, 40)
            out[pos:pos + size] = out[other:other + size]
        else:
            out[pos:pos + 2] = b"\x30\x80"
        if not out:
            out = bytearray(b"\x00")
    return bytes(out)


class FuzzTests(unittest.TestCase):
    ROUNDS = 400  # per seed file

    def run_parser(self, parser, seeds: list[bytes], salt: int) -> tuple[int, int]:
        accepted = rejected = 0
        for index, seed in enumerate(seeds):
            rng = random.Random(salt * 1000 + index)
            for _ in range(self.ROUNDS):
                data = mutate(rng, seed)
                started = time.perf_counter()
                try:
                    parser(data)
                    accepted += 1
                except KeystileError:
                    rejected += 1
                # Anything else (IndexError, ValueError, RecursionError...) fails the test.
                self.assertLess(time.perf_counter() - started, HANG_SECONDS, "parser took too long")
        return accepted, rejected

    def test_mutated_certificates(self):
        accepted, rejected = self.run_parser(parse_certificate, [blob("certs", n) for n in SEEDS], 1)
        self.assertEqual(accepted + rejected, self.ROUNDS * len(SEEDS))
        self.assertGreater(rejected, accepted)  # most mutations break the structure
        self.assertGreater(accepted, 0)         # some only touch key or signature bits

    def test_mutated_crls(self):
        accepted, rejected = self.run_parser(parse_crl, [blob("crls", n) for n in CRL_SEEDS], 2)
        self.assertGreater(rejected, accepted)

    def test_generic_walk(self):
        def walk_all(data: bytes) -> None:
            for node in der.walk(der.decode(data)):
                if not node.constructed:
                    node.content
        self.run_parser(walk_all, [blob("certs", n) for n in SEEDS[:4]], 3)

    def test_mutated_certificates_never_verify(self):
        """A parseable mutant of a leaf must not validate (its signature no longer matches)."""
        root = parse_certificate(blob("certs", "alg-p256-sha256-root"))
        ca = parse_certificate(blob("certs", "alg-p256-sha256-ca"))
        seed = blob("certs", "alg-p256-sha256-leaf")
        verify(parse_certificate(seed), [root], [ca], Options(time=T))
        rng = random.Random(4)
        parsed = 0
        for _ in range(1500):
            data = mutate(rng, seed)
            if data == seed:
                continue
            try:
                target = parse_certificate(data)
            except KeystileError:
                continue
            parsed += 1
            with self.assertRaises(KeystileError):
                verify(target, [root], [ca, target], Options(time=T))
        self.assertGreater(parsed, 20)

    def test_random_bytes(self):
        rng = random.Random(5)
        for _ in range(3000):
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 64)))
            for parser in (parse_certificate, parse_crl):
                with self.assertRaises(KeystileError):
                    parser(data)

    def test_length_bombs(self):
        bombs = [b"\x30\x84\xff\xff\xff\xff", b"\x30\x84\x7f\xff\xff\xff" + bytes(100),
                 b"\x30\x80" * 100000, b"\x30\x82\xff\xff" * 20000, b"\xa0\x03" * 60000 + b"\x02\x01\x00"]
        nested = b"\x05\x00"
        for _ in range(3000):
            nested = der.enc_seq(nested)
        for data in bombs + [nested]:
            started = time.perf_counter()
            for parser in (parse_certificate, parse_crl, lambda d: list(der.walk(der.decode(d)))):
                with self.assertRaises(KeystileError):
                    parser(data)
            self.assertLess(time.perf_counter() - started, HANG_SECONDS)

    def test_policy_tree_is_bounded(self):
        """The tree refuses to grow past MAX_NODES instead of exhausting memory."""
        state = PolicyState(4, False, False, False)
        root = state.levels[0][0]
        with self.assertRaises(KeystileError):
            for index in range(MAX_NODES + 1):
                state._child(root, 1, f"1.2.{index}", (), {f"1.2.{index}"})


if __name__ == "__main__":
    unittest.main()
