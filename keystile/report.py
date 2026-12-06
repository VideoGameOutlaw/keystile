"""Plain-data views of certificates and validation results (CLI text and page JSON)."""

from __future__ import annotations

from . import extensions as ext, oids, sig
from .errors import KeystileError
from .validate import Result
from .x509 import Certificate


def _key(cert: Certificate) -> str:
    try:
        return sig.describe_key(cert.spki)
    except KeystileError:
        return f"unknown ({cert.spki.algorithm.oid})"


def certificate_summary(cert: Certificate) -> dict:
    """The fields a reader wants first, as JSON-friendly values."""
    out: dict = {
        "subject": str(cert.subject), "issuer": str(cert.issuer),
        "serial": f"{cert.serial:x}", "version": cert.version,
        "not_before": cert.not_before.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": cert.not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key": _key(cert), "signature": oids.name(cert.signature_algorithm.oid),
        "sha256": cert.fingerprint, "self_issued": cert.is_self_issued,
        "ca": cert.is_ca, "extensions": [],
    }
    bc = cert.basic_constraints
    out["path_len"] = bc.path_len if bc else None
    for extension in cert.extensions.values():
        out["extensions"].append({"name": oids.name(extension.oid), "critical": extension.critical,
                                  "value": describe_extension(extension.parsed, extension.value)})
    return out


def describe_extension(parsed: object, raw: bytes) -> str:
    """One line of text for a parsed extension value."""
    if parsed is None:
        return f"(not interpreted) {raw.hex()}"
    if isinstance(parsed, ext.BasicConstraints):
        return f"CA={'yes' if parsed.ca else 'no'}" + (
            f", pathLen={parsed.path_len}" if parsed.path_len is not None else "")
    if isinstance(parsed, ext.KeyUsage):
        return ", ".join(b for b in ext.KEY_USAGE_BITS if b in parsed.bits)
    if isinstance(parsed, ext.ExtKeyUsage):
        return ", ".join(oids.name(p) for p in parsed.purposes)
    if isinstance(parsed, ext.AltName):
        return ", ".join(str(n) for n in parsed.names)
    if isinstance(parsed, ext.NameConstraints):
        parts = [f"permitted {n}" for n in parsed.permitted] + [f"excluded {n}" for n in parsed.excluded]
        return "; ".join(parts)
    if isinstance(parsed, ext.CertificatePolicies):
        return ", ".join(oids.name(p.oid) + "".join(f" [{oids.name(q)}: {t}]" for q, t in p.qualifiers)
                         for p in parsed.policies)
    if isinstance(parsed, ext.PolicyMappings):
        return ", ".join(f"{a} -> {b}" for a, b in parsed.mappings)
    if isinstance(parsed, ext.PolicyConstraints):
        parts = []
        if parsed.require_explicit is not None:
            parts.append(f"requireExplicitPolicy={parsed.require_explicit}")
        if parsed.inhibit_mapping is not None:
            parts.append(f"inhibitPolicyMapping={parsed.inhibit_mapping}")
        return ", ".join(parts)
    if isinstance(parsed, ext.InhibitAnyPolicy):
        return f"skipCerts={parsed.skip_certs}"
    if isinstance(parsed, ext.AuthorityKeyIdentifier):
        return "keyid " + (parsed.key_id.hex() if parsed.key_id is not None else "(absent)")
    if isinstance(parsed, ext.SubjectKeyIdentifier):
        return parsed.key_id.hex()
    if isinstance(parsed, ext.CRLDistributionPoints):
        return "; ".join(", ".join(str(n) for n in p.full_names) or "(relative or issuer-only)"
                         for p in parsed.points)
    if isinstance(parsed, ext.AuthorityInfoAccess):
        return ", ".join(f"{oids.name(m)} {n}" for m, n in parsed.entries)
    return str(parsed)


def format_certificate(cert: Certificate) -> str:
    info = certificate_summary(cert)
    lines = [f"Subject:    {info['subject']}", f"Issuer:     {info['issuer']}",
             f"Serial:     {info['serial']}", f"Version:    v{info['version']}",
             f"Not before: {info['not_before']}", f"Not after:  {info['not_after']}",
             f"Public key: {info['key']}", f"Signature:  {info['signature']}",
             f"SHA-256:    {info['sha256']}"]
    if info["extensions"]:
        lines.append("Extensions:")
        for item in info["extensions"]:
            mark = " (critical)" if item["critical"] else ""
            lines.append(f"  {item['name']}{mark}: {item['value']}")
    return "\n".join(lines)


def result_summary(result: Result) -> dict:
    """A validated path with the per-step state, for the web page and --json."""
    certs = []
    for index, cert in enumerate(result.path):
        info = certificate_summary(cert)
        info["role"] = ("trust anchor" if index == 0 else
                        "target" if index == len(result.path) - 1 else "intermediate")
        info["state"] = {k: v for k, v in result.steps[index].items() if k != "tree"}
        certs.append(info)
    return {"path": certs, "policy_tree": result.policy_tree,
            "authority_policies": result.authority_policies,
            "user_policies": result.user_policies}
