#!/usr/bin/env python3
"""Certificate factory: drives the `openssl` CLI to build the test corpus.

Usage: python3 tools/factory.py [WORKDIR]

Private keys and CA databases stay in WORKDIR (a temporary directory by
default).  Only certificates, CRLs and corpus/cases.json are written to the
repository.  Needs OpenSSL 3.4 or newer (for `x509 -not_before/-not_after`).
Run tools/differential.py afterwards to record the verdicts.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "corpus"
T = 1798761600            # 2027-01-01T00:00:00Z, the default validation time
NB, NA = "20260101000000Z", "20360101000000Z"
P1, P2, P3 = "1.3.6.1.4.1.55555.1.1", "1.3.6.1.4.1.55555.1.2", "1.3.6.1.4.1.55555.1.3"
ANY = "2.5.29.32.0"
KEYGEN = {
    "rsa": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
    "p256": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
    "p384": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
    "ed25519": ["-algorithm", "ED25519"],
}
CA_KU = "keyUsage=critical,keyCertSign,cRLSign"
IDS = "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid"


def run(*args: str, cwd: Path | None = None) -> str:
    done = subprocess.run(args, capture_output=True, text=True, cwd=cwd)
    if done.returncode:
        raise SystemExit(f"command failed: {' '.join(args)}\n{done.stderr}")
    return done.stdout


class Entity:
    def __init__(self, name: str, kind: str, key: Path, cert: Path, serial: int, subject: str):
        self.name, self.kind, self.key, self.cert = name, kind, key, cert
        self.serial, self.subject = serial, subject


class Factory:
    def __init__(self, work: Path):
        self.work = work
        self.serial = 0x1000
        self.cases: list[dict] = []
        self.files: dict[str, Path] = {}
        self.crl_count = 0

    def key(self, name: str, kind: str) -> Path:
        path = self.work / f"{name}.key"
        run("openssl", "genpkey", *KEYGEN[kind], "-out", str(path))
        return path

    def cert(self, name: str, issuer: Entity | None = None, kind: str = "p256", ext: str = "",
             nb: str = NB, na: str = NA, md: str | None = "sha256", pss: bool = False,
             reuse: Entity | None = None, subject: str | None = None,
             cn: str | None = None) -> Entity:
        """Issue a certificate. `issuer=None` self-signs. `reuse` shares another entity's key."""
        self.serial += 1
        key = reuse.key if reuse else self.key(name, kind)
        kind = reuse.kind if reuse else kind
        subject = subject or f"/O=Keystile Corpus/CN={cn or name}"
        csr, cert, cfg = (self.work / f"{name}.{s}" for s in ("csr", "pem", "cnf"))
        run("openssl", "req", "-new", "-key", str(key), "-subj", subject, "-out", str(csr))
        signer_kind = issuer.kind if issuer else kind
        args = ["openssl", "x509", "-req", "-in", str(csr), "-out", str(cert),
                "-set_serial", str(self.serial), "-not_before", nb, "-not_after", na]
        if issuer:
            args += ["-CA", str(issuer.cert), "-CAkey", str(issuer.key)]
        else:
            args += ["-key", str(key)]
        if signer_kind != "ed25519" and md:
            args += [f"-{md}"]
        if pss:
            args += ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest"]
        cfg.write_text("[v3]\n" + ext + "\n")
        args += ["-extfile", str(cfg), "-extensions", "v3"]
        run(*args)
        self.files[name] = cert
        return Entity(name, kind, key, cert, self.serial, subject)

    def ca(self, name: str, issuer: Entity | None = None, extra: str = "", pathlen: int | None = None,
           **kw) -> Entity:
        bc = "basicConstraints=critical,CA:TRUE" + (f",pathlen:{pathlen}" if pathlen is not None else "")
        return self.cert(name, issuer, ext="\n".join([bc, CA_KU, IDS, extra]), **kw)

    def leaf(self, name: str, issuer: Entity, extra: str = "", **kw) -> Entity:
        return self.cert(name, issuer, ext="\n".join([IDS, extra]), **kw)

    def crl(self, name: str, issuer: Entity, revoked: list[tuple[Entity, str]] = (),
            last: str = "20261201000000Z", nxt: str = "20270601000000Z", ext: str = "",
            signer: Entity | None = None) -> str:
        """A CRL from `issuer` (or signed by `signer`'s key under the issuer's certificate name)."""
        self.crl_count += 1
        home = self.work / f"crl-{name}"
        home.mkdir()
        lines = []
        for entity, reason in revoked:
            stamp = "261101000000Z" + (f",{reason}" if reason else "")
            lines.append(f"R\t360101000000Z\t{stamp}\t{entity.serial:X}\tunknown\t{entity.subject}\n")
        (home / "index.txt").write_text("".join(lines))
        (home / "crlnumber").write_text(f"{self.crl_count:02X}\n")
        (home / "ca.cnf").write_text(
            "[ca]\ndefault_ca=this\n[this]\ndatabase=index.txt\ncrlnumber=crlnumber\n"
            "default_md=sha256\ncrl_extensions=crlext\n[crlext]\nauthorityKeyIdentifier=keyid\n"
            + ext + "\n")
        out = self.work / f"{name}.crl.pem"
        signer = signer or issuer
        args = ["openssl", "ca", "-gencrl", "-config", "ca.cnf", "-cert", str(issuer.cert),
                "-keyfile", str(signer.key), "-crl_lastupdate", last, "-crl_nextupdate", nxt,
                "-out", str(out)]
        if signer.kind == "ed25519":
            args += ["-md", "null"]
        run(*args, cwd=home)
        self.files[name + ".crl"] = out
        return name + ".crl"

    def tamper(self, name: str, source: Entity) -> Entity:
        """Copy of a certificate with one bit of its signature flipped."""
        der = bytearray(subprocess.run(["openssl", "x509", "-in", str(source.cert), "-outform", "DER"],
                                       capture_output=True, check=True).stdout)
        der[-5] ^= 0x01
        raw = self.work / f"{name}.der"
        raw.write_bytes(bytes(der))
        out = self.work / f"{name}.pem"
        run("openssl", "x509", "-inform", "DER", "-in", str(raw), "-out", str(out))
        self.files[name] = out
        return Entity(name, source.kind, source.key, out, source.serial, source.subject)

    def tamper_crl(self, name: str, source: str) -> str:
        """Copy of a CRL with one bit of its signature flipped."""
        der = bytearray(subprocess.run(["openssl", "crl", "-in", str(self.files[source]), "-outform", "DER"],
                                       capture_output=True, check=True).stdout)
        der[-5] ^= 0x01
        raw = self.work / f"{name}.crl.der"
        raw.write_bytes(bytes(der))
        out = self.work / f"{name}.crl.pem"
        run("openssl", "crl", "-inform", "DER", "-in", str(raw), "-out", str(out))
        self.files[name + ".crl"] = out
        return name + ".crl"

    def case(self, case_id: str, about: str, target: Entity, roots: list[Entity],
             pool: list[Entity] = (), crls: list[str] = (), at: int = T, **flags) -> None:
        if any(c["id"] == case_id for c in self.cases):
            raise SystemExit(f"duplicate case id {case_id}")
        self.cases.append({"id": case_id, "about": about, "target": target.name,
                           "roots": [e.name for e in roots], "untrusted": [e.name for e in pool],
                           "crls": list(crls), "at": at, "flags": flags})

    def write(self) -> None:
        for sub in ("certs", "crls"):
            shutil.rmtree(CORPUS / sub, ignore_errors=True)
            (CORPUS / sub).mkdir(parents=True)
        used = set()
        for case in self.cases:
            used.update([case["target"], *case["roots"], *case["untrusted"], *case["crls"]])
        for name in sorted(used):
            source = self.files[name]
            if name.endswith(".crl"):
                shutil.copy(source, CORPUS / "crls" / f"{name[:-4]}.pem")
            else:
                # Keep only the PEM block, without openssl's text preamble.
                text = source.read_text()
                (CORPUS / "certs" / f"{name}.pem").write_text(text[text.index("-----BEGIN"):])
        (CORPUS / "cases.json").write_text(json.dumps(self.cases, indent=1) + "\n")
        print(f"{len(self.cases)} cases, {len(used)} files written to corpus/")


def main() -> None:
    import scenarios
    work = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.mkdtemp(prefix="keystile-factory-"))
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    factory = Factory(work)
    for build in scenarios.ALL:
        build(factory)
    factory.write()


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    main()
