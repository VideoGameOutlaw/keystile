"""Replay of the committed corpus: no openssl needed.

corpus/expected.json holds, for every case, the verdict keystile gave and the
verdict `openssl verify` gave when the corpus was generated.  The replay checks
that keystile still gives the same verdict for the same reason, and that every
disagreement with OpenSSL is a documented one, in the documented direction.
"""

import json
import unittest
from pathlib import Path

from keystile.corpus import load_cases, run_case

CORPUS = Path(__file__).resolve().parent.parent / "corpus"


class CorpusReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load_cases(CORPUS)
        cls.expected = {e["id"]: e for e in json.loads((CORPUS / "expected.json").read_text())["cases"]}
        cls.explained = json.loads((CORPUS / "disagreements.json").read_text())

    def test_every_case_has_a_verdict(self):
        self.assertEqual([c["id"] for c in self.cases], list(self.expected))
        self.assertGreaterEqual(len(self.cases), 180)

    def test_replay(self):
        for case in self.cases:
            want = self.expected[case["id"]]
            ok, code, _ = run_case(case, CORPUS)
            with self.subTest(case["id"]):
                self.assertEqual((ok, code), (want["keystile"], want["keystile_code"]))

    def test_disagreements_are_the_documented_ones(self):
        differing = {e["id"] for e in self.expected.values() if e["keystile"] != e["openssl"]}
        self.assertEqual(differing, set(self.explained))
        for case_id, note in self.explained.items():
            entry = self.expected[case_id]
            direction = "keystile-accepts" if entry["keystile"] else "keystile-rejects"
            self.assertEqual(note["direction"], direction, case_id)
            self.assertIn("RFC", note["reason"])

    def test_agreement_counts(self):
        agree = sum(1 for e in self.expected.values() if e["keystile"] == e["openssl"])
        self.assertEqual(agree, len(self.expected) - len(self.explained))
        accepted = sum(1 for e in self.expected.values() if e["openssl"])
        # The corpus must exercise both outcomes heavily.
        self.assertGreater(accepted, 60)
        self.assertGreater(len(self.expected) - accepted, 90)

    def test_keystile_accepts_nothing_openssl_rejects(self):
        """Every recorded disagreement is keystile refusing a path that OpenSSL accepts."""
        lenient = [e["id"] for e in self.expected.values() if e["keystile"] and not e["openssl"]]
        self.assertEqual(lenient, [])
        self.assertEqual({note["direction"] for note in self.explained.values()}, {"keystile-rejects"})


if __name__ == "__main__":
    unittest.main()
