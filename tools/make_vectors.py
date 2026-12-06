#!/usr/bin/env python3
"""Make tests/vectors/openssl_signatures.json: signatures produced by the openssl CLI.

Usage: python3 tools/make_vectors.py
Also writes tests/vectors/THROWAWAY_rsa_test_key_not_secret.json, a throwaway RSA key (n, e, d) that the
tests use to craft malformed signatures.  It protects nothing.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from keystile import der, pem  # noqa: E402

KEYS = {
    "rsa": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
    "rsa3072": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"],
    "p256": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
    "p384": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
    "ed25519": ["-algorithm", "ED25519"],
}
MESSAGES = [b"", b"abc", b"keystile differential vector", bytes(range(256)) * 3]


def run(*args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(args, input=data, capture_output=True, check=True).stdout


def main() -> None:
    out = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for name, genargs in KEYS.items():
            key = tmp / f"{name}.key"
            run("openssl", "genpkey", *genargs, "-out", str(key))
            spki = run("openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER")
            schemes = {"rsa": ["pkcs1", "pss"], "rsa3072": ["pkcs1", "pss"]}.get(name, ["plain"])
            hashes = ["sha256", "sha384", "sha512"] if name != "ed25519" else [None]
            for scheme in schemes:
                for digest in hashes:
                    for index, message in enumerate(MESSAGES):
                        if name == "ed25519" and not message:
                            continue  # pkeyutl refuses an empty raw input; RFC 8032 test 1 covers it
                        msg = tmp / "msg"
                        msg.write_bytes(message)
                        args = ["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(msg)]
                        if digest:
                            args += ["-digest", digest]
                        salt = None
                        if scheme == "pss":
                            salt = [32, 0, 20 + index, 48][index]
                            args += ["-pkeyopt", "rsa_padding_mode:pss", "-pkeyopt", f"rsa_pss_saltlen:{salt}",
                                     "-pkeyopt", f"rsa_mgf1_md:{digest}"]
                        out.append({"key": name, "scheme": scheme, "hash": digest, "salt": salt,
                                    "spki": spki.hex(), "message": message.hex(),
                                    "signature": run(*args).hex()})
            if name == "rsa":
                pkcs8 = pem.decode(key.read_text(), "PRIVATE KEY")
                inner = der.decode(der.decode(pkcs8).sequence()[2].as_octets()).sequence()
                (ROOT / "tests/vectors/THROWAWAY_rsa_test_key_not_secret.json").write_text(json.dumps(
                    {"note": "Throwaway RSA key, generated only for this test suite and published on "
                             "purpose. It protects nothing. The tests use the private exponent to sign "
                             "malformed encodings and hand-built certificates that openssl refuses to produce.",
                     "n": hex(inner[1].as_int()), "e": inner[2].as_int(), "d": hex(inner[3].as_int())},
                    indent=1) + "\n")
    (ROOT / "tests/vectors/openssl_signatures.json").write_text(json.dumps(out, indent=0) + "\n")
    print(f"{len(out)} signatures written")


if __name__ == "__main__":
    main()
