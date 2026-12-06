import contextlib
import io
import json
import unittest
from pathlib import Path

from keystile.cli import main

CERTS = Path(__file__).resolve().parent.parent / "corpus" / "certs"
CRLS = Path(__file__).resolve().parent.parent / "corpus" / "crls"
P1 = "1.3.6.1.4.1.55555.1.1"


def run(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            status = main(list(argv))
        except SystemExit as exc:
            status = exc.code
    return status, out.getvalue()


def c(name: str) -> str:
    return str(CERTS / f"{name}.pem")


class CLITests(unittest.TestCase):
    def test_show(self):
        status, text = run("show", c("nc-ca-ip"))
        self.assertEqual(status, 0)
        self.assertIn("Subject:    O=Keystile Corpus, CN=nc-ca-ip", text)
        self.assertIn("nameConstraints (critical): permitted ip:10.1.0.0/255.255.0.0; "
                      "excluded ip:10.1.2.0/255.255.255.0", text)
        self.assertIn("basicConstraints (critical): CA=yes", text)
        status, text = run("show", "--json", c("pl-ca1"))
        self.assertEqual(json.loads(text)[0]["path_len"], 1)

    def test_verify_ok_and_fail(self):
        base = ["verify", "--roots", c("pol-root"), "--untrusted", c("pol-ca-p1"), "--at", "2027-01-01T00:00:00Z"]
        status, text = run(*base, "--policy", P1, "--explicit-policy", c("pol-leaf-p1"))
        self.assertEqual(status, 0)
        self.assertIn("OK O=Keystile Corpus, CN=pol-leaf-p1", text)
        self.assertIn(f"policies: {P1}", text)
        status, text = run(*base, "--policy", "1.3.6.1.4.1.55555.1.2", "--explicit-policy", c("pol-leaf-p1"))
        self.assertEqual(status, 1)
        self.assertIn("no-explicit-policy", text)
        status, text = run(*base[:-2], "--at", "1900000000", c("pol-leaf-p1"), "--json")
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(text)["path"][0]["role"], "trust anchor")
        status, text = run(*base[:-2], "--at", "2040-01-01", c("pol-leaf-p1"), "--json")
        self.assertEqual((status, json.loads(text)["code"]), (1, "expired"))

    def test_verify_crl(self):
        base = ["verify", "--roots", c("crl-root"), "--untrusted", c("crl-ca"), "--at", "1798761600",
                "--crl", str(CRLS / "crl-ca-list.pem")]
        self.assertEqual(run(*base, c("crl-leaf-good"))[0], 0)
        status, text = run(*base, c("crl-leaf-keyCompromise"))
        self.assertEqual(status, 1)
        self.assertIn("reason: keyCompromise", text)
        status, text = run(*base, "--crl-check", "chain", c("crl-leaf-good"))
        self.assertEqual(status, 1)
        self.assertIn("no-crl at depth 1", text)

    def test_bad_input_exits_2(self):
        status, text = run("show", str(Path(__file__)))
        self.assertEqual(status, 2)
        self.assertIn("keystile:", text)
        self.assertEqual(run("show", "/nonexistent/file.pem")[0], 2)


if __name__ == "__main__":
    unittest.main()
