# keystile

**[Open the live demo](https://videogameoutlaw.github.io/keystile/)**

keystile parses X.509 certificates and CRLs and validates certification paths the way RFC 5280 section 6 describes, using only the Python standard library.

![A validated path with a policy mapping, drawn next to its policy tree](docs/screenshot.png)

> Built by Claude Fable 5.2, published as an experiment.

It is an educational validator that has had no outside audit. Do not put it in front of anything that matters: it is not a replacement for a vetted TLS library, it does no hostname matching or OCSP, and it does nothing about side channels. See [Limitations](#limitations).

## Features

- Strict DER decoder and encoder: tag classes, high tag numbers, long-form lengths, and the minimal-encoding rules. Indefinite lengths, padded lengths and integers, constructed strings, non-canonical booleans, unsorted SET OF and encoded DEFAULT values are rejected.
- PEM reader and writer, and an OID registry.
- Full X.509 v3 parsing: names with their string types, UTCTime and GeneralizedTime under the RFC 5280 rules, SubjectPublicKeyInfo, and these extensions with criticality: basicConstraints, keyUsage, extKeyUsage, subjectAltName, issuerAltName, nameConstraints, certificatePolicies, policyMappings, policyConstraints, inhibitAnyPolicy, authority and subject key identifiers, CRL distribution points, authority information access.
- Signature verification written from the specifications on Python integers: RSA PKCS#1 v1.5 and RSA-PSS with SHA-256, SHA-384 and SHA-512, ECDSA on P-256 and P-384, and Ed25519. `hashlib` supplies the hashes; nothing else is borrowed.
- RFC 5280 path validation: basic constraints and pathLen, key usage, validity at a chosen time, name constraints (DNS, email, IP, directory name, URI), the full policy tree with mappings, requireExplicitPolicy, inhibitPolicyMapping, inhibitAnyPolicy and anyPolicy, and unknown critical extensions.
- Path building from a pool of intermediates: one path, chosen by the same rules `openssl verify` uses, with no backtracking.
- CRL checking: signature, issuer key usage, validity window, scope from the issuing distribution point, reason coverage and revocation reasons.
- A command line (`keystile show`, `keystile verify`) and a static page that draws validated paths and their policy trees.
- A corpus of 208 cases generated with the `openssl` CLI and replayed in CI, with the verdict of `openssl verify` recorded next to keystile's. keystile accepts none that OpenSSL rejects.

## Run it

Python 3.12, 3.13 or 3.14. There is nothing to install.

```sh
python -m keystile show corpus/certs/nc-ca-ip.pem

python -m keystile verify \
  --roots corpus/certs/pol-root.pem \
  --untrusted corpus/certs/pol-ca-map.pem --untrusted corpus/certs/pol-sub-p2.pem \
  --at 2027-01-01T00:00:00Z \
  --policy 1.3.6.1.4.1.55555.1.1 --explicit-policy \
  corpus/certs/pol-leaf-p2.pem
```

`verify` exits 0 when the path validates, 1 when it does not and 2 when an input cannot be read. Other options: `--inhibit-any`, `--inhibit-map`, `--purpose serverAuth|clientAuth|OID`, `--crl FILE` (repeatable, turns revocation checking on), `--crl-check leaf|chain`, `--anchor-mode certificate|key` and `--json`. `pip install .` adds a `keystile` command.

As a library:

```python
from datetime import datetime, timezone
import keystile

load = lambda path: keystile.load_certificates(open(path, "rb").read())
result = keystile.verify(
    load("leaf.pem")[0], roots=load("roots.pem"), pool=load("intermediates.pem"),
    opts=keystile.Options(time=datetime(2027, 1, 1, tzinfo=timezone.utc)))
print([str(c.subject) for c in result.path], result.user_policies)
```

Every failure the library reports is a subclass of `keystile.KeystileError`. A failed validation raises `ValidationError` with a short `code` such as `expired` or `name-not-permitted`, and the `depth` of the certificate at fault, counted from the target.

## Tests

```sh
python -m unittest discover -s tests -t .
```

The 133 tests need no network and no `openssl`. They cover:

- DER: known encodings, 27 kinds of BER-only input that must be rejected, and a byte-exact decode and re-encode of every corpus file.
- Signatures: RFC 8032 Ed25519 test vectors 1 to 3 and the RFC 6979 P-256 and P-384 vectors, typed in from the RFCs, plus 75 signatures made by `openssl pkeyutl` across every supported key and hash combination. The RFC 6979 private keys are also multiplied out to check the public keys. RSA forgeries (short padding with trailing bytes, DigestInfo without NULL or with a BER length, wrong block type, a wrong hash, the e = 3 cube root) and signature values outside `0 <= s < n` or of the wrong length must fail. For ECDSA, `r` or `s` equal to zero, negative, or not reduced below the group order must fail, and so must any ECDSA-Sig-Value that is not strict DER.
- The forgeries need a private key to sign with. `tests/vectors/THROWAWAY_rsa_test_key_not_secret.json` holds one, private exponent included. It was generated for this test suite, is published on purpose and protects nothing. No other private key is in the repository.
- Parsing: field values of corpus certificates and CRLs, and certificates rebuilt with one rule broken at a time.
- Validation: policy tree shapes, counters, error codes and depths, validity and CRL window boundaries, and the path builder's choices.
- Corpus replay: all 208 cases must give the recorded verdict and error code, and no recorded case may have keystile accepting where OpenSSL rejects.
- Hostile input: about 12,000 mutated or random inputs must either parse or raise `KeystileError`, each within two seconds. Nesting bombs and impossible lengths are rejected, mutated leaves that still parse must not validate, the policy tree has a hard size limit, and a path is cut off at 12 certificates.

The page check needs Node and Playwright 1.65.0: `node tools/page-check.cjs`. It opens the page at 375 and 1280 px, with and without Verdana as the font, and checks every example for drawn pixels, sideways overflow and console errors.

## Differential results

`tools/factory.py` drives `openssl` to build the hierarchies: RSA, RSA-PSS, ECDSA and Ed25519 chains, expired and not-yet-valid certificates, pathLen violations, missing CA bits, wrong extended key usage, name constraints of every supported kind, policy mappings and constraints, revoked certificates with CRLs of different scopes, and pools where the order of the intermediates decides the outcome. `tools/differential.py` then runs keystile and `openssl verify` on each case with matching flags (`-attime`, `-policy`, `-explicit_policy`, `-inhibit_any`, `-inhibit_map`, `-purpose`, `-crl_check`, `-crl_check_all`) and writes both verdicts to `corpus/expected.json`.

Measured against OpenSSL 3.6.3 on the committed corpus:

| | cases |
| --- | --- |
| total | 208 |
| same verdict | 205 |
| different verdict | 3 |
| OpenSSL accepts / rejects | 90 / 118 |
| keystile accepts / rejects | 87 / 121 |

In all three disagreements keystile rejects a path that OpenSSL accepts. There is no case where keystile accepts and OpenSSL rejects, and the test suite fails if one is recorded or if a disagreement has no explanation in `corpus/disagreements.json`.

| case | why keystile is stricter |
| --- | --- |
| `nc-dns-cn-outside-with-san` | RFC 5280 4.2.1.10 applies DNS name constraints to subjectAltName only. keystile also applies them to a host-like common name of the target, even when a subjectAltName is present. OpenSSL does so only when the certificate has no DNS name. |
| `nc-dns-wildcard-over-excluded` | `*.example.com` is not textually inside the excluded subtree `bad.example.com`, but it matches that host, so keystile refuses it. OpenSSL compares the strings. |
| `pol-map-from-any-inhibit-any` | RFC 5280 6.1.3 (d)(2): with anyPolicy inhibited from the start, a CA that asserts only anyPolicy leaves the policy tree empty. OpenSSL still builds a node from the CA's policy mapping. |

An earlier version of keystile accepted seven cases that OpenSSL rejects. Each was changed:

- A host-like subject common name is now checked against DNS name constraints.
- The notAfter instant counts as expired, and so does a CRL at its nextUpdate instant. RFC 5280 makes notAfter inclusive; keystile is one second stricter, as OpenSSL is.
- anyExtendedKeyUsage no longer satisfies a named purpose.
- A candidate issuer whose subject key identifier contradicts the child's authority key identifier is not used.
- The path builder no longer backtracks. It used to search every route through the pool and accept if any validated. It now builds the one path `openssl verify` would build and reports that path's result.

Two choices in the harness matter for these numbers. keystile always runs policy processing, so the harness always passes `-policy_check`. A user who names no policy means any-policy in RFC 5280 6.1.1 (c), while OpenSSL's default set is empty, so the harness passes `-policy anyPolicy` when a case names none. Without that, two more cases would differ.

To regenerate (needs OpenSSL 3.4 or newer; keys stay in a temporary directory and are never committed):

```sh
python tools/factory.py && python tools/differential.py --write && python tools/export_examples.py
```

## How it works

**DER.** `der.decode` reads one tag-length-value header and returns a `Node` that points into the original bytes. Children are parsed only when asked for, one level at a time, so the decoder never recurses and nesting is capped at 48 levels. Each typed accessor enforces the DER rule for its type: `as_int` refuses padded integers, `named_bits` refuses trailing zero bits, `set_of` checks the element order, and so on. The certificate parser walks the fixed ASN.1 structure with a small cursor and refuses anything left over.

**Signatures.** RSA verification computes `s^e mod n` and, for PKCS#1 v1.5, rebuilds the whole expected encoded message and compares it byte for byte, which leaves no lenient padding parser to fool. PSS follows EMSA-PSS-VERIFY step by step with MGF1. ECDSA keeps points in Jacobian coordinates over the prime field, uses the a = -3 doubling formula, validates that the public point is on the curve, and computes `u1*G + u2*Q` with one shared doubling chain. Ed25519 uses extended twisted Edwards coordinates, rejects non-canonical points and an unreduced `S`, and checks `[S]B = R + [k]A` by comparing encodings.

**Path building.** The builder walks up from the target and commits to one issuer at each step. It looks for certificates whose subject matches the current issuer name, among the trust anchors first and in the pool only when no anchor matches. A candidate whose key identifier, serial number or issuer name contradicts the child's authorityKeyIdentifier is dropped. Of the rest, the first one valid at the chosen time wins; if none is valid, the one that expires last. Signatures play no part in the choice. The path is complete when it reaches a self-signed certificate among the trust anchors. There is no backtracking: if the chosen path fails validation, that is the verdict, even when another order of the same certificates would have validated. This is what `openssl verify` does, and following it is how keystile avoids accepting a path OpenSSL would not. A pool certificate is never used twice, and a path is at most 12 certificates long.

**Path validation.** `validate_path` follows RFC 5280 6.1 with the step letters in comments. It carries the working issuer name and key, `max_path_length`, the name constraint set and the policy state from certificate to certificate. A certificate is valid from notBefore up to, but not including, notAfter. Permitted subtrees are kept as one list per CA, and a name must match in every list that mentions its type, which is equivalent to intersecting them. Self-issued intermediates are exempt from name constraints and from path length counting, as the RFC says.

**Policy tree.** `policy.py` stores the tree level by level. For each certificate it adds a child under every node whose expected set contains the policy, falls back to an anyPolicy parent, expands anyPolicy when it is not inhibited, and prunes childless nodes. Policy mappings rewrite the expected sets, or delete nodes when mapping is inhibited. After the last certificate the tree is intersected with the user's policies. Validation fails when an explicit policy is required and the tree is empty.

**Trust anchors.** RFC 5280 takes only a name and a key from the trust anchor. By default keystile also applies the anchor certificate's own validity dates, CA bits, pathLen and name constraints, as OpenSSL does. `--anchor-mode key` gives the plain RFC behaviour; in that mode keystile accepts, for example, a path under an expired root, which OpenSSL rejects. The differential run uses the default mode. Either way a trust anchor must be a self-signed certificate: an intermediate in the trust list is used only if the path continues to a self-signed anchor, as with OpenSSL without `-partial_chain`. Policies in the anchor certificate are never used.

**CRLs.** For each certificate checked, every supplied CRL from the same issuer is tested: issuer key usage, signature, validity window, unknown critical extensions, and scope from the issuing distribution point. A certificate passes only when it is on none of the usable CRLs and those CRLs together cover all revocation reasons.

**The page.** `tools/export_examples.py` validates seven corpus cases and writes `web/data.json`. The page is plain HTML, CSS and Canvas 2D; it draws that JSON and runs no validation of its own.

## Limitations

- Not a TLS library. There is no hostname matching, no OCSP, no certificate transparency, no network fetching of intermediates or CRLs.
- Not constant time. The arithmetic runs on Python integers and its timing depends on the values. That is acceptable for verifying public data and unacceptable for anything that touches a secret. There is no signing code in the library.
- Not audited. The differential corpus was generated by this project and compared with one OpenSSL version (3.6.3). It does not include the NIST PKITS suite or real-world certificates. Agreement on 208 hand-picked cases shows that the known differences are closed; it does not show that there are no others.
- The path builder does not backtrack. With several certificates for one CA name, the order of the pool can decide between success and failure, exactly as with `openssl verify`. RFC 4158 style path discovery is out of scope.
- Where OpenSSL is stricter than RFC 5280, keystile follows OpenSSL (notAfter instant, self-signed anchors, anyExtendedKeyUsage, key identifiers). A path that RFC 5280 alone would allow can be rejected.
- Algorithms are limited to those listed above. SHA-1, DSA, Ed448, other curves and explicit curve parameters are refused. RSA keys must be 1024 to 8192 bits. RSA signatures were tested against OpenSSL output, not against published RSA test vectors.
- The parser is stricter than much deployed software. Certificates with BER quirks, negative serial numbers, explicitly encoded defaults or GeneralizedTime before 2050 are rejected, and some certificates on the public web will not parse.
- CRL support covers complete, direct CRLs. Delta CRLs and indirect CRLs are recognised and skipped, so a hierarchy that depends on them fails closed.
- Name comparison uses Unicode NFKC, case folding and whitespace collapsing. That approximates the string preparation RFC 5280 7.1 refers to but does not implement it in full. Internationalised domain names and email addresses are compared as plain ASCII.
- Name constraints on otherName, x400Address, ediPartyName and registeredID are not implemented. A certificate carrying a name of one of those types fails when a constraint of the same type applies.
- Policy qualifiers are parsed and kept in the tree, but nothing interprets them.
- CI runs the tests on Python 3.12, 3.13 and 3.14. Local development used Python 3.14 and 3.11; 3.12 and 3.13 were not available locally. CI does not rerun the differential comparison, because it needs a recent OpenSSL; it replays the recorded verdicts.

## License

MIT. See [LICENSE](LICENSE).
