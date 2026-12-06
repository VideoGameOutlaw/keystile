"""The hierarchies and cases of the corpus. Each function takes the Factory."""

from __future__ import annotations

from datetime import datetime, timezone

from factory import ANY, CA_KU, IDS, P1, P2, P3


def at(text: str) -> int:
    return int(datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp())


def algorithms(f) -> None:
    combos = [("rsa-sha256", "rsa", "sha256", False), ("rsa-sha384", "rsa", "sha384", False),
              ("rsa-sha512", "rsa", "sha512", False), ("pss-sha256", "rsa", "sha256", True),
              ("pss-sha384", "rsa", "sha384", True), ("pss-sha512", "rsa", "sha512", True),
              ("p256-sha256", "p256", "sha256", False), ("p256-sha512", "p256", "sha512", False),
              ("p384-sha384", "p384", "sha384", False), ("p384-sha256", "p384", "sha256", False),
              ("ed25519", "ed25519", None, False)]
    for tag, kind, md, pss in combos:
        root = f.ca(f"alg-{tag}-root", kind=kind, md=md, pss=pss)
        ca = f.ca(f"alg-{tag}-ca", root, kind=kind, md=md, pss=pss)
        leaf = f.leaf(f"alg-{tag}-leaf", ca, kind=kind, md=md, pss=pss)
        bad = f.tamper(f"alg-{tag}-leaf-tampered", leaf)
        f.case(f"alg-{tag}-ok", f"three-certificate chain signed with {tag}", leaf, [root], [ca])
        f.case(f"alg-{tag}-tampered", f"{tag} leaf with one signature bit flipped", bad, [root], [ca])
        f.case(f"alg-{tag}-no-intermediate", "intermediate not supplied", leaf, [root])
    root = f.ca("alg-mixed-root", kind="rsa")
    ca1 = f.ca("alg-mixed-ca1", root, kind="p384")
    ca2 = f.ca("alg-mixed-ca2", ca1, kind="ed25519", md="sha384")
    leaf = f.leaf("alg-mixed-leaf", ca2, kind="p256")
    f.case("alg-mixed-ok", "RSA root, P-384 CA, Ed25519 CA, P-256 leaf", leaf, [root], [ca2, ca1])
    f.case("alg-mixed-missing-link", "one of two intermediates missing", leaf, [root], [ca2])


def validity(f) -> None:
    root = f.ca("val-root")
    ca = f.ca("val-ca", root)
    expired = f.leaf("val-leaf-expired", ca, na="20260601000000Z")
    future = f.leaf("val-leaf-future", ca, nb="20280101000000Z")
    far = f.leaf("val-leaf-2051", ca, na="20510101000000Z")
    f.case("val-expired", "leaf expired before the validation time", expired, [root], [ca])
    f.case("val-expired-earlier", "same leaf checked while it was valid", expired, [root], [ca],
           at=at("2026-03-01 00:00:00"))
    f.case("val-not-after-instant", "validation time equal to notAfter", expired, [root], [ca],
           at=at("2026-06-01 00:00:00"))
    f.case("val-not-after-plus-one", "one second after notAfter", expired, [root], [ca],
           at=at("2026-06-01 00:00:01"))
    f.case("val-future", "leaf not yet valid", future, [root], [ca])
    f.case("val-not-before-instant", "validation time equal to notBefore", future, [root], [ca],
           at=at("2028-01-01 00:00:00"))
    f.case("val-generalizedtime", "notAfter in 2051 uses GeneralizedTime", far, [root], [ca])
    f.case("val-all-expired", "validation time after every notAfter", far, [root], [ca],
           at=at("2040-01-01 00:00:00"))
    old_ca = f.ca("val-ca-expired", root, na="20260601000000Z")
    leaf2 = f.leaf("val-leaf-under-expired-ca", old_ca)
    f.case("val-ca-expired", "intermediate expired", leaf2, [root], [old_ca])
    old_root = f.ca("val-root-expired", na="20260601000000Z")
    ca3 = f.ca("val-ca-under-expired-root", old_root)
    leaf3 = f.leaf("val-leaf-under-expired-root", ca3)
    f.case("val-root-expired", "trust anchor certificate expired", leaf3, [old_root], [ca3])


def basic(f) -> None:
    root = f.ca("bc-root")
    leaf0 = f.leaf("bc-leaf-direct", root)
    f.case("bc-direct", "leaf issued directly by the root", leaf0, [root])
    f.case("bc-root-is-target", "the target is the trusted root itself", root, [root])
    other = f.ca("bc-other-root")
    f.case("bc-wrong-root", "chain ends at a root that is not trusted", leaf0, [other])
    f.case("bc-root-untrusted-in-pool", "the real root is only in the untrusted pool", leaf0, [other], [root])

    nobc = f.cert("bc-ca-nobc", root, ext="\n".join([CA_KU, IDS]))
    f.case("bc-no-basic-constraints", "issuer lacks basicConstraints",
           f.leaf("bc-leaf-nobc", nobc), [root], [nobc])
    cafalse = f.cert("bc-ca-false", root, ext="\n".join(["basicConstraints=critical,CA:FALSE", IDS]))
    f.case("bc-ca-false", "issuer has cA FALSE", f.leaf("bc-leaf-cafalse", cafalse), [root], [cafalse])
    noku = f.cert("bc-ca-noku", root, ext="\n".join(
        ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,digitalSignature,cRLSign", IDS]))
    f.case("bc-no-keycertsign", "issuer key usage lacks keyCertSign",
           f.leaf("bc-leaf-noku", noku), [root], [noku])
    nokuext = f.cert("bc-ca-nokuext", root, ext="\n".join(["basicConstraints=critical,CA:TRUE", IDS]))
    f.case("bc-no-keyusage-ext", "issuer has no keyUsage extension at all",
           f.leaf("bc-leaf-nokuext", nokuext), [root], [nokuext])
    bare = f.cert("bc-ca-bare", root, ext=IDS)
    f.case("bc-bare-intermediate", "intermediate with key identifiers as its only extensions",
           f.leaf("bc-leaf-bare-ca", bare), [root], [bare])
    bare_root = f.cert("bc-root-bare", ext="subjectKeyIdentifier=hash")
    f.case("bc-bare-root", "self-signed trust anchor certificate without basicConstraints",
           f.leaf("bc-leaf-bare-root", bare_root), [bare_root])

    root0 = f.ca("pl-root0", pathlen=0)
    f.case("pl-root0-leaf", "root pathLen 0, leaf directly below", f.leaf("pl-leaf-a", root0), [root0])
    ca_a = f.ca("pl-ca-a", root0)
    f.case("pl-root0-ca", "root pathLen 0 but an intermediate follows",
           f.leaf("pl-leaf-b", ca_a), [root0], [ca_a])
    ca0 = f.ca("pl-ca0", root, pathlen=0)
    f.case("pl-ca0-leaf", "intermediate pathLen 0, leaf below", f.leaf("pl-leaf-c", ca0), [root], [ca0])
    sub0 = f.ca("pl-sub-under-ca0", ca0)
    f.case("pl-ca0-sub", "intermediate pathLen 0 with a CA below it",
           f.leaf("pl-leaf-d", sub0), [root], [sub0, ca0])
    ca1 = f.ca("pl-ca1", root, pathlen=1)
    sub1 = f.ca("pl-sub1", ca1)
    f.case("pl-ca1-one-sub", "pathLen 1 with one CA below", f.leaf("pl-leaf-e", sub1), [root], [ca1, sub1])
    sub2 = f.ca("pl-sub2", sub1)
    f.case("pl-ca1-two-subs", "pathLen 1 with two CAs below",
           f.leaf("pl-leaf-f", sub2), [root], [sub2, ca1, sub1])
    rolled = f.ca("pl-ca0-rolled", ca0, pathlen=0, cn="pl-ca0")
    f.case("pl-self-issued", "self-issued key rollover certificate does not count against pathLen",
           f.leaf("pl-leaf-g", rolled), [root], [rolled, ca0])

    crit = "1.3.6.1.4.1.55555.9.1=critical,DER:0500"
    f.case("ext-unknown-critical-leaf", "leaf has an unknown critical extension",
           f.leaf("ext-leaf-critical", root, extra=crit), [root])
    f.case("ext-unknown-noncritical-leaf", "leaf has an unknown non-critical extension",
           f.leaf("ext-leaf-noncritical", root, extra="1.3.6.1.4.1.55555.9.1=DER:0500"), [root])
    critca = f.ca("ext-ca-critical", root, extra=crit)
    f.case("ext-unknown-critical-ca", "intermediate has an unknown critical extension",
           f.leaf("ext-leaf-under-critical", critca), [root], [critca])


def purposes(f) -> None:
    root = f.ca("eku-root")
    ca = f.ca("eku-ca", root)
    server = f.leaf("eku-leaf-server", ca, extra="extendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature")
    client = f.leaf("eku-leaf-client", ca, extra="extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature")
    both = f.leaf("eku-leaf-both", ca, extra="extendedKeyUsage=serverAuth,clientAuth")
    plain = f.leaf("eku-leaf-none", ca)
    anyeku = f.leaf("eku-leaf-any", ca, extra="extendedKeyUsage=anyExtendedKeyUsage")
    wrongku = f.leaf("eku-leaf-server-certsign", ca,
                     extra="extendedKeyUsage=serverAuth\nkeyUsage=critical,cRLSign")
    for leaf, tag in ((server, "server"), (client, "client"), (both, "both"), (plain, "none")):
        for purpose in ("sslserver", "sslclient"):
            f.case(f"eku-{tag}-as-{purpose}", f"leaf with EKU '{tag}' checked for {purpose}",
                   leaf, [root], [ca], purpose=purpose)
    f.case("eku-client-no-purpose", "clientAuth leaf with no purpose requested", client, [root], [ca])
    f.case("eku-any-as-sslserver", "leaf with only anyExtendedKeyUsage", anyeku, [root], [ca],
           purpose="sslserver")
    f.case("eku-keyusage-mismatch", "serverAuth leaf whose keyUsage only allows cRLSign",
           wrongku, [root], [ca], purpose="sslserver")
    ca_client = f.ca("eku-ca-clientonly", root, extra="extendedKeyUsage=clientAuth")
    leaf2 = f.leaf("eku-leaf-under-clientonly", ca_client, extra="extendedKeyUsage=serverAuth")
    f.case("eku-ca-restricts", "CA carries EKU clientAuth only, leaf wants serverAuth",
           leaf2, [root], [ca_client], purpose="sslserver")
    f.case("eku-ca-restricts-no-purpose", "same chain with no purpose requested", leaf2, [root], [ca_client])
    ca_any = f.ca("eku-ca-any", root, extra="extendedKeyUsage=anyExtendedKeyUsage")
    leaf3 = f.leaf("eku-leaf-under-any-ca", ca_any, extra="extendedKeyUsage=serverAuth")
    f.case("eku-ca-any-as-sslserver", "CA carries only anyExtendedKeyUsage, leaf has serverAuth",
           leaf3, [root], [ca_any], purpose="sslserver")
    f.case("eku-ca-any-no-purpose", "same chain with no purpose requested", leaf3, [root], [ca_any])
    f.case("eku-any-no-purpose", "leaf with only anyExtendedKeyUsage, no purpose requested",
           anyeku, [root], [ca])


def names(f) -> None:
    root = f.ca("nc-root")

    def san(name: str, issuer, value: str, **kw):
        return f.leaf(name, issuer, extra=f"subjectAltName={value}", **kw)

    dns = f.ca("nc-ca-dns", root,
               extra="nameConstraints=critical,permitted;DNS:example.com,excluded;DNS:bad.example.com")
    for tag, value in (("www", "DNS:www.example.com"), ("apex", "DNS:example.com"),
                       ("upper", "DNS:WWW.Example.COM"), ("org", "DNS:www.example.org"),
                       ("excluded", "DNS:x.bad.example.com"), ("suffix-trap", "DNS:notexample.com"),
                       ("two-names", "DNS:a.example.com,DNS:b.example.net"),
                       ("ip-unconstrained", "IP:192.0.2.7")):
        f.case(f"nc-dns-{tag}", f"permitted example.com, excluded bad.example.com; SAN {value}",
               san(f"nc-leaf-dns-{tag}", dns, value), [root], [dns])
    f.case("nc-dns-cn-only", "no SAN; the CN looks like a host name outside the permitted subtree",
           f.leaf("nc-leaf-dns-cn", dns, cn="www.example.org"), [root], [dns])
    f.case("nc-dns-cn-inside", "no SAN; the CN looks like a host name inside the permitted subtree",
           f.leaf("nc-leaf-dns-cn-in", dns, cn="www.example.com"), [root], [dns])
    f.case("nc-dns-cn-excluded", "no SAN; the CN looks like a host name inside the excluded subtree",
           f.leaf("nc-leaf-dns-cn-bad", dns, cn="x.bad.example.com"), [root], [dns])
    f.case("nc-dns-cn-not-a-host", "no SAN; the CN has a space and is not a host name",
           f.leaf("nc-leaf-dns-cn-text", dns, cn="Example Org Server"), [root], [dns])
    f.case("nc-dns-cn-outside-with-san", "SAN is permitted but the CN is a host name outside the subtree",
           san("nc-leaf-dns-cn-san", dns, "DNS:www.example.com", cn="www.example.org"), [root], [dns])
    f.case("nc-dns-wildcard-over-excluded", "wildcard SAN *.example.com also matches the excluded bad.example.com",
           san("nc-leaf-dns-wild", dns, "DNS:*.example.com"), [root], [dns])
    f.case("nc-dns-wildcard-clear", "wildcard SAN *.ok.example.com cannot match an excluded name",
           san("nc-leaf-dns-wild-ok", dns, "DNS:*.ok.example.com"), [root], [dns])
    dot = f.ca("nc-ca-dot", root, extra="nameConstraints=critical,permitted;DNS:.example.com")
    f.case("nc-dot-sub", "permitted .example.com; SAN a.example.com",
           san("nc-leaf-dot-sub", dot, "DNS:a.example.com"), [root], [dot])
    f.case("nc-dot-apex", "permitted .example.com; SAN example.com",
           san("nc-leaf-dot-apex", dot, "DNS:example.com"), [root], [dot])

    ip = f.ca("nc-ca-ip", root, extra="nameConstraints=critical,permitted;IP:10.1.0.0/255.255.0.0,"
              "excluded;IP:10.1.2.0/255.255.255.0")
    for tag, value in (("inside", "IP:10.1.1.1"), ("excluded", "IP:10.1.2.3"),
                       ("outside", "IP:192.168.0.1"), ("v6", "IP:2001:db8::1")):
        f.case(f"nc-ip-{tag}", f"permitted 10.1.0.0/16, excluded 10.1.2.0/24; SAN {value}",
               san(f"nc-leaf-ip-{tag}", ip, value), [root], [ip])
    ip6 = f.ca("nc-ca-ip6", root, extra="nameConstraints=critical,permitted;IP:2001:db8::/ffff:ffff::")
    f.case("nc-ip6-inside", "permitted 2001:db8::/32", san("nc-leaf-ip6-in", ip6, "IP:2001:db8:1::5"),
           [root], [ip6])
    f.case("nc-ip6-outside", "permitted 2001:db8::/32", san("nc-leaf-ip6-out", ip6, "IP:2001:db9::5"),
           [root], [ip6])

    mail = f.ca("nc-ca-email", root, extra="nameConstraints=critical,permitted;email:example.com")
    f.case("nc-email-host", "permitted host example.com", san("nc-leaf-mail-ok", mail, "email:a@example.com"),
           [root], [mail])
    f.case("nc-email-subdomain", "host constraint does not cover subdomains",
           san("nc-leaf-mail-sub", mail, "email:a@sub.example.com"), [root], [mail])
    f.case("nc-email-in-subject", "legacy emailAddress attribute in the subject is constrained too",
           f.leaf("nc-leaf-mail-dn", mail,
                  subject="/O=Keystile Corpus/CN=nc-leaf-mail-dn/emailAddress=a@other.example"),
           [root], [mail])
    maildot = f.ca("nc-ca-email-dot", root, extra="nameConstraints=critical,permitted;email:.example.com")
    f.case("nc-email-dot-sub", "permitted .example.com", san("nc-leaf-maildot-sub", maildot,
           "email:a@sub.example.com"), [root], [maildot])
    f.case("nc-email-dot-apex", "permitted .example.com does not cover the domain itself",
           san("nc-leaf-maildot-apex", maildot, "email:a@example.com"), [root], [maildot])
    box = f.ca("nc-ca-email-box", root, extra="nameConstraints=critical,excluded;email:boss@example.com")
    f.case("nc-email-box-excluded", "one mailbox excluded", san("nc-leaf-box-boss", box,
           "email:boss@example.com"), [root], [box])
    f.case("nc-email-box-other", "another mailbox on the same host", san("nc-leaf-box-other", box,
           "email:staff@example.com"), [root], [box])

    uri = f.ca("nc-ca-uri", root, extra="nameConstraints=critical,permitted;URI:.example.com")
    f.case("nc-uri-inside", "permitted URI host .example.com",
           san("nc-leaf-uri-in", uri, "URI:https://a.example.com:8443/path"), [root], [uri])
    f.case("nc-uri-outside", "permitted URI host .example.com",
           san("nc-leaf-uri-out", uri, "URI:https://a.example.org/"), [root], [uri])

    dn = f.ca("nc-ca-dn", root, extra="nameConstraints=critical,permitted;dirName:allowed,"
              "excluded;dirName:forbidden\n[allowed]\nO=Keystile Corpus\nOU=Allowed\n"
              "[forbidden]\nO=Keystile Corpus\n0.OU=Allowed\n1.OU=Forbidden")
    ok_dn = f.leaf("nc-leaf-dn-ok", dn, subject="/O=Keystile Corpus/OU=Allowed/CN=nc-leaf-dn-ok")
    f.case("nc-dn-inside", "subject inside the permitted directory subtree", ok_dn, [root], [dn])
    f.case("nc-dn-case", "directory names compare without regard to case and extra spaces",
           f.leaf("nc-leaf-dn-case", dn, subject="/O=KEYSTILE  corpus/OU=allowed/CN=nc-leaf-dn-case"),
           [root], [dn])
    f.case("nc-dn-outside", "subject outside the permitted directory subtree",
           f.leaf("nc-leaf-dn-out", dn), [root], [dn])
    f.case("nc-dn-excluded", "subject inside the excluded directory subtree",
           f.leaf("nc-leaf-dn-excl", dn,
                  subject="/O=Keystile Corpus/OU=Allowed/OU=Forbidden/CN=nc-leaf-dn-excl"), [root], [dn])
    rolled = f.ca("nc-ca-dn-rolled", dn, cn="nc-ca-dn")
    f.case("nc-self-issued-exempt", "self-issued intermediate is exempt from name constraints",
           f.leaf("nc-leaf-dn-rolled", rolled, subject="/O=Keystile Corpus/OU=Allowed/CN=nc-leaf-dn-rolled"),
           [root], [rolled, dn])

    sub = f.ca("nc-sub-narrow", dns, extra="nameConstraints=critical,permitted;DNS:a.example.com")
    f.case("nc-nested-inside", "two CAs narrow the DNS subtree; name inside both",
           san("nc-leaf-nested-in", sub, "DNS:x.a.example.com"), [root], [sub, dns])
    f.case("nc-nested-outer-only", "name inside the outer subtree but outside the inner one",
           san("nc-leaf-nested-out", sub, "DNS:b.example.com"), [root], [sub, dns])
    disjoint = f.ca("nc-sub-disjoint", dns, extra="nameConstraints=critical,permitted;DNS:example.org")
    f.case("nc-nested-disjoint", "permitted subtrees of two CAs do not intersect",
           san("nc-leaf-nested-disjoint", disjoint, "DNS:www.example.org"), [root], [disjoint, dns])

    ncroot = f.ca("nc-root-constrained", extra="nameConstraints=critical,permitted;DNS:example.com")
    ca2 = f.ca("nc-ca-under-constrained-root", ncroot)
    f.case("nc-root-inside", "constraints on the trust anchor certificate; name inside",
           san("nc-leaf-root-in", ca2, "DNS:www.example.com"), [ncroot], [ca2])
    f.case("nc-root-outside", "constraints on the trust anchor certificate; name outside",
           san("nc-leaf-root-out", ca2, "DNS:www.example.org"), [ncroot], [ca2])


def policies(f) -> None:
    root = f.ca("pol-root")
    pol = lambda *oids: "certificatePolicies=" + ",".join(oids)  # noqa: E731

    ca = f.ca("pol-ca-p1", root, extra=pol(P1))
    leaf = f.leaf("pol-leaf-p1", ca, extra=pol(P1))
    f.case("pol-plain", "P1 in CA and leaf, no policy flags", leaf, [root], [ca])
    f.case("pol-p1-explicit", "user policy P1, explicit", leaf, [root], [ca], policy=[P1], explicit_policy=True)
    f.case("pol-p2-explicit", "user policy P2 is not in the path", leaf, [root], [ca], policy=[P2],
           explicit_policy=True)
    f.case("pol-p2-not-explicit", "user policy P2, but no explicit policy required", leaf, [root], [ca],
           policy=[P2])
    f.case("pol-explicit-any-user", "explicit policy with user set any-policy", leaf, [root], [ca],
           explicit_policy=True)
    f.case("pol-two-user-policies", "user set {P2, P1}", leaf, [root], [ca], policy=[P2, P1],
           explicit_policy=True)
    leaf_q = f.leaf("pol-leaf-qualifier", ca, extra="certificatePolicies=@polsect\n[polsect]\n"
                    f"policyIdentifier={P1}\nCPS.1=https://example.com/cps")
    f.case("pol-qualifier", "leaf policy with a CPS qualifier", leaf_q, [root], [ca], policy=[P1],
           explicit_policy=True)
    leaf_other = f.leaf("pol-leaf-p2-under-p1", ca, extra=pol(P2))
    f.case("pol-leaf-outside-ca", "leaf asserts P2, CA only P1", leaf_other, [root], [ca], explicit_policy=True)
    f.case("pol-leaf-outside-ca-lax", "same chain, no explicit policy", leaf_other, [root], [ca])

    nopol = f.ca("pol-ca-none", root)
    leaf_b = f.leaf("pol-leaf-under-none", nopol, extra=pol(P1))
    f.case("pol-ca-without-policies", "CA has no policies, explicit required", leaf_b, [root], [nopol],
           explicit_policy=True)
    f.case("pol-ca-without-policies-lax", "CA has no policies, nothing required", leaf_b, [root], [nopol])

    req0 = f.ca("pol-ca-req0", root, extra="policyConstraints=critical,requireExplicitPolicy:0\n" + pol(P1))
    f.case("pol-require-explicit-ok", "requireExplicitPolicy 0, leaf has P1",
           f.leaf("pol-leaf-req0-p1", req0, extra=pol(P1)), [root], [req0])
    f.case("pol-require-explicit-wrong", "requireExplicitPolicy 0, leaf has P2",
           f.leaf("pol-leaf-req0-p2", req0, extra=pol(P2)), [root], [req0])
    f.case("pol-require-explicit-none", "requireExplicitPolicy 0, leaf has no policies",
           f.leaf("pol-leaf-req0-none", req0), [root], [req0])
    req2 = f.ca("pol-ca-req2", root, extra="policyConstraints=critical,requireExplicitPolicy:2")
    f.case("pol-require-skip2-short", "requireExplicitPolicy 2, one certificate below",
           f.leaf("pol-leaf-req2", req2), [root], [req2])
    sub2 = f.ca("pol-sub-req2", req2)
    f.case("pol-require-skip2-long", "requireExplicitPolicy 2, two certificates below",
           f.leaf("pol-leaf-req2-long", sub2), [root], [sub2, req2])
    leafreq = f.leaf("pol-leaf-own-req0", nopol, extra="policyConstraints=critical,requireExplicitPolicy:0")
    f.case("pol-leaf-requires-explicit", "the leaf itself carries requireExplicitPolicy 0",
           leafreq, [root], [nopol])

    anyca = f.ca("pol-ca-any", root, extra=pol(ANY))
    leaf_any = f.leaf("pol-leaf-under-any", anyca, extra=pol(P1))
    f.case("pol-any-explicit", "CA asserts anyPolicy, leaf P1", leaf_any, [root], [anyca], policy=[P1],
           explicit_policy=True)
    f.case("pol-any-inhibited", "same chain with inhibit-any-policy", leaf_any, [root], [anyca], policy=[P1],
           explicit_policy=True, inhibit_any=True)
    leaf_any2 = f.leaf("pol-leaf-any-under-p1", ca, extra=pol(ANY))
    f.case("pol-leaf-any", "leaf asserts anyPolicy under a P1 CA", leaf_any2, [root], [ca], policy=[P1],
           explicit_policy=True)
    f.case("pol-leaf-any-inhibited", "same with inhibit-any-policy", leaf_any2, [root], [ca], policy=[P1],
           explicit_policy=True, inhibit_any=True)
    f.case("pol-leaf-any-user-p2", "leaf anyPolicy under P1, user wants P2", leaf_any2, [root], [ca],
           policy=[P2], explicit_policy=True)
    inhibitors = {}
    for skip in (0, 1):
        inh = inhibitors[skip] = f.ca(f"pol-ca-inhibit{skip}", root, extra=f"inhibitAnyPolicy=critical,{skip}\n" + pol(P1))
        sub = f.ca(f"pol-sub-any-under-inhibit{skip}", inh, extra=pol(ANY))
        f.case(f"pol-inhibit-any-ext-{skip}", f"inhibitAnyPolicy {skip}, then a CA asserting anyPolicy",
               f.leaf(f"pol-leaf-inhibit{skip}", sub, extra=pol(P1)), [root], [sub, inh],
               policy=[P1], explicit_policy=True)
    rolled = f.ca("pol-ca-inhibit0-rolled", inhibitors[0], cn="pol-ca-inhibit0", extra=pol(ANY))
    f.case("pol-inhibit-any-self-issued", "anyPolicy in a self-issued CA certificate survives inhibitAnyPolicy 0",
           f.leaf("pol-leaf-inhibit0-rolled", rolled, extra=pol(P1)), [root], [rolled, inhibitors[0]],
           policy=[P1], explicit_policy=True)

    mapper = f.ca("pol-ca-map", root, extra=pol(P1) + f"\npolicyMappings={P1}:{P2}")
    sub_p2 = f.ca("pol-sub-p2", mapper, extra=pol(P2))
    leaf_p2 = f.leaf("pol-leaf-p2", sub_p2, extra=pol(P2))
    pool = [sub_p2, mapper]
    f.case("pol-map-user-p1", "P1 mapped to P2; user asks for P1", leaf_p2, [root], pool, policy=[P1],
           explicit_policy=True)
    f.case("pol-map-user-p2", "P1 mapped to P2; user asks for the subject-domain P2", leaf_p2, [root], pool,
           policy=[P2], explicit_policy=True)
    f.case("pol-map-inhibited", "same chain with inhibit-policy-mapping", leaf_p2, [root], pool,
           policy=[P1], explicit_policy=True, inhibit_map=True)
    f.case("pol-map-inhibited-lax", "mapping inhibited but no explicit policy required", leaf_p2, [root],
           pool, inhibit_map=True)
    sub_p1 = f.ca("pol-sub-p1-after-map", mapper, extra=pol(P1))
    f.case("pol-map-unmapped-below", "after mapping P1 to P2 the CA below still asserts P1",
           f.leaf("pol-leaf-p1-after-map", sub_p1, extra=pol(P1)), [root], [sub_p1, mapper],
           explicit_policy=True)
    inhmap = f.ca("pol-ca-inhmap0", root, extra="policyConstraints=critical,inhibitPolicyMapping:0\n" + pol(P1))
    mapper2 = f.ca("pol-ca-map-under-inhmap", inhmap, extra=pol(P1) + f"\npolicyMappings={P1}:{P2}")
    sub_b = f.ca("pol-sub-p2-b", mapper2, extra=pol(P2))
    f.case("pol-inhibit-mapping-ext", "inhibitPolicyMapping 0 above a mapping CA",
           f.leaf("pol-leaf-p2-b", sub_b, extra=pol(P2)), [root], [sub_b, mapper2, inhmap],
           policy=[P1], explicit_policy=True)
    anymap = f.ca("pol-ca-any-map", root, extra=pol(ANY) + f"\npolicyMappings={P1}:{P2}")
    sub_c = f.ca("pol-sub-p2-c", anymap, extra=pol(P2))
    leaf_c = f.leaf("pol-leaf-p2-c", sub_c, extra=pol(P2))
    f.case("pol-map-from-any", "mapping in a CA that asserts only anyPolicy", leaf_c, [root],
           [sub_c, anymap], policy=[P1], explicit_policy=True)
    f.case("pol-map-from-any-user-p2", "same chain, user asks for P2", leaf_c, [root],
           [sub_c, anymap], policy=[P2], explicit_policy=True)
    f.case("pol-map-from-any-inhibit-any", "same chain as pol-map-from-any, anyPolicy inhibited from the start",
           leaf_c, [root], [sub_c, anymap], policy=[P1], explicit_policy=True, inhibit_any=True)
    multi = f.ca("pol-ca-map-multi", root, extra=pol(P1) + f"\npolicyMappings={P1}:{P2},{P1}:{P3}")
    sub_d = f.ca("pol-sub-p2p3", multi, extra=pol(P2, P3))
    f.case("pol-map-two-targets", "P1 mapped to both P2 and P3; leaf has P3",
           f.leaf("pol-leaf-p3", sub_d, extra=pol(P3)), [root], [sub_d, multi], policy=[P1],
           explicit_policy=True)
    polroot = f.ca("pol-root-with-policy", extra=pol(P2))
    ca_r = f.ca("pol-ca-under-policy-root", polroot, extra=pol(P1))
    f.case("pol-anchor-policies-ignored", "policies in the trust anchor certificate do not constrain the path",
           f.leaf("pol-leaf-under-policy-root", ca_r, extra=pol(P1)), [polroot], [ca_r],
           policy=[P1], explicit_policy=True)


def revocation(f) -> None:
    root = f.ca("crl-root")
    ca = f.ca("crl-ca", root)
    good = f.leaf("crl-leaf-good", ca)
    reasons = ["keyCompromise", "superseded", "certificateHold", "cessationOfOperation",
               "affiliationChanged", ""]
    revoked = [(f.leaf(f"crl-leaf-{r or 'unspecified'}", ca), r) for r in reasons]
    crl_ca = f.crl("crl-ca-list", ca, revoked)
    ca_bad = f.ca("crl-ca-revoked", root)
    leaf_bad = f.leaf("crl-leaf-under-revoked-ca", ca_bad)
    crl_root = f.crl("crl-root-list", root, [(ca_bad, "cACompromise")])
    crl_ca_bad = f.crl("crl-ca-revoked-list", ca_bad)
    pool = [ca]
    f.case("crl-good", "leaf not on the CRL", good, [root], pool, [crl_ca], crl_check="leaf")
    for entity, reason in revoked:
        f.case(f"crl-revoked-{reason or 'unspecified'}", f"leaf revoked, reason {reason or 'absent'}",
               entity, [root], pool, [crl_ca], crl_check="leaf")
    f.case("crl-revoked-not-checked", "revoked leaf, revocation checking off", revoked[0][0], [root], pool,
           [crl_ca])
    f.case("crl-missing", "no CRL supplied", good, [root], pool, [], crl_check="leaf")
    f.case("crl-wrong-issuer", "only another issuer's CRL supplied", good, [root], pool, [crl_root],
           crl_check="leaf")
    f.case("crl-chain-missing-ca-crl", "check whole chain, CRL for the CA missing", good, [root], pool,
           [crl_ca], crl_check="chain")
    f.case("crl-chain-good", "check whole chain, both CRLs supplied", good, [root], pool,
           [crl_ca, crl_root], crl_check="chain")
    f.case("crl-ca-revoked-leaf-only", "CA revoked, only the leaf is checked", leaf_bad, [root], [ca_bad],
           [crl_ca_bad, crl_root], crl_check="leaf")
    f.case("crl-ca-revoked-chain", "CA revoked, whole chain checked", leaf_bad, [root], [ca_bad],
           [crl_ca_bad, crl_root], crl_check="chain")
    f.case("crl-expired", "validation time after nextUpdate", good, [root], pool, [crl_ca],
           at=at("2027-07-01 00:00:00"), crl_check="leaf")
    f.case("crl-not-yet-valid", "validation time before thisUpdate", good, [root], pool, [crl_ca],
           at=at("2026-11-15 00:00:00"), crl_check="leaf")
    f.case("crl-next-update-instant", "validation time equal to nextUpdate", good, [root], pool, [crl_ca],
           at=at("2027-06-01 00:00:00"), crl_check="leaf")
    f.case("crl-next-update-minus-one", "one second before nextUpdate", good, [root], pool, [crl_ca],
           at=at("2027-05-31 23:59:59"), crl_check="leaf")
    f.case("crl-this-update-instant", "validation time equal to thisUpdate", good, [root], pool, [crl_ca],
           at=at("2026-12-01 00:00:00"), crl_check="leaf")
    f.case("crl-bad-signature", "CRL with one signature bit flipped", good, [root], pool,
           [f.tamper_crl("crl-ca-list-tampered", crl_ca)], crl_check="leaf")
    f.case("crl-unknown-critical-ext", "CRL with an unknown critical extension", good, [root], pool,
           [f.crl("crl-ca-critical", ca, ext="1.3.6.1.4.1.55555.9.2=critical,DER:0500")], crl_check="leaf")

    idp = "issuingDistributionPoint=critical,@idp\n[idp]\n"
    f.case("crl-idp-onlyuser-leaf", "CRL limited to end-entity certificates, checking a leaf", good,
           [root], pool, [f.crl("crl-ca-onlyuser", ca, ext=idp + "onlyuser=TRUE")], crl_check="leaf")
    f.case("crl-idp-onlyca-leaf", "CRL limited to CA certificates, checking a leaf", good,
           [root], pool, [f.crl("crl-ca-onlyca", ca, ext=idp + "onlyCA=TRUE")], crl_check="leaf")
    f.case("crl-idp-onlyuser-ca", "root CRL limited to end-entity certificates, checking the CA", good,
           [root], pool, [crl_ca, f.crl("crl-root-onlyuser", root, ext=idp + "onlyuser=TRUE")],
           crl_check="chain")
    f.case("crl-idp-some-reasons", "CRL covering only keyCompromise", good, [root], pool,
           [f.crl("crl-ca-somereasons", ca, ext=idp + "onlysomereasons=keyCompromise")], crl_check="leaf")
    dp_crl = f.crl("crl-ca-dp", ca, ext=idp + "fullname=URI:http://crl.example.com/ca.crl")
    with_dp = f.leaf("crl-leaf-dp", ca, extra="crlDistributionPoints=URI:http://crl.example.com/ca.crl")
    other_dp = f.leaf("crl-leaf-other-dp", ca, extra="crlDistributionPoints=URI:http://crl.example.com/other.crl")
    f.case("crl-idp-dp-match", "CRL distribution point matches the certificate", with_dp, [root], pool,
           [dp_crl], crl_check="leaf")
    f.case("crl-idp-dp-mismatch", "certificate names a different distribution point", other_dp, [root],
           pool, [dp_crl], crl_check="leaf")
    f.case("crl-idp-dp-absent", "certificate has no distribution point, CRL is scoped to one", good,
           [root], pool, [dp_crl], crl_check="leaf")

    nosign = f.cert("crl-ca-nocrlsign", root, ext="\n".join(
        ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign", IDS]))
    f.case("crl-issuer-lacks-crlsign", "CRL issuer's key usage lacks cRLSign",
           f.leaf("crl-leaf-nocrlsign", nosign), [root], [nosign], [f.crl("crl-nocrlsign-list", nosign)],
           crl_check="leaf")
    rsa_ca = f.ca("crl-ca-rsa", root, kind="rsa")
    f.case("crl-rsa-revoked", "RSA-signed CRL revoking the leaf",
           (rl := f.leaf("crl-leaf-rsa", rsa_ca)), [root], [rsa_ca],
           [f.crl("crl-rsa-list", rsa_ca, [(rl, "keyCompromise")])], crl_check="leaf")
    ed_ca = f.ca("crl-ca-ed", root, kind="ed25519")
    f.case("crl-ed25519-good", "Ed25519-signed CRL", f.leaf("crl-leaf-ed", ed_ca), [root], [ed_ca],
           [f.crl("crl-ed-list", ed_ca)], crl_check="leaf")


def building(f) -> None:
    root = f.ca("pb-root")
    old = f.ca("pb-ca-old", root, na="20260601000000Z", cn="pb-ca")
    new = f.ca("pb-ca-new", root, reuse=old, cn="pb-ca")
    leaf = f.leaf("pb-leaf", new)
    f.case("pb-expired-twin-first", "expired and current certificates for the same CA key; expired listed first",
           leaf, [root], [old, new])
    f.case("pb-expired-twin-only", "only the expired CA certificate is available", leaf, [root], [old])

    ca_b = f.ca("pb-ca-b", root)
    ca_c = f.ca("pb-ca-c", ca_b)
    cross = f.ca("pb-ca-b-cross", ca_c, reuse=ca_b, cn="pb-ca-b")
    leaf_c = f.leaf("pb-leaf-c", ca_c)
    f.case("pb-loop", "cross-certificates form a loop B <- C <- B; loop certificate listed first, no backtracking",
           leaf_c, [root], [cross, ca_c, ca_b])
    f.case("pb-loop-only", "only the loop is available, no way out to the root", leaf_c, [root],
           [cross, ca_c])

    root2 = f.ca("pb-root2")
    cross_root = f.ca("pb-ca-b-by-root2", root2, reuse=ca_b, cn="pb-ca-b")
    f.case("pb-two-anchors", "CA cross-certified by two roots; the certificate from the untrusted root is listed first",
           leaf_c, [root2], [ca_b, ca_c, cross_root])
    f.case("pb-two-anchors-trusted-first", "CA cross-certified by two roots; the certificate from the trusted root is listed first",
           leaf_c, [root2], [cross_root, ca_c, ca_b])
    f.case("pb-anchor-not-self-signed", "the only trusted certificate is an intermediate",
           leaf_c, [ca_c], [])
    f.case("pb-anchor-intermediates-and-root", "intermediates and their root are all trusted",
           leaf_c, [ca_c, ca_b, root], [])
    f.case("pb-leaf-is-anchor", "the target is itself a trusted intermediate; its root is not trusted",
           ca_c, [ca_c], [ca_b])

    twin_a = f.ca("pb-twin-a", root, cn="pb-twin")
    twin_b = f.ca("pb-twin-b", root, cn="pb-twin")
    leaf_t = f.leaf("pb-leaf-twin", twin_b)
    f.case("pb-same-name-keyid", "two CAs share a name; key identifiers pick the right one",
           leaf_t, [root], [twin_a, twin_b])
    leaf_n = f.cert("pb-leaf-twin-noaki", twin_b, ext="subjectKeyIdentifier=hash\nauthorityKeyIdentifier=none")
    f.case("pb-same-name-no-keyid", "two CAs share a name, the leaf has no authorityKeyIdentifier, wrong CA listed first",
           leaf_n, [root], [twin_a, twin_b])
    f.case("pb-same-name-no-keyid-right-first", "two CAs share a name, the leaf has no authorityKeyIdentifier, right CA listed first",
           leaf_n, [root], [twin_b, twin_a])

    ca_k = f.ca("pb-ca-k", root)
    leaf_k = f.leaf("pb-leaf-k", ca_k)
    reski = f.cert("pb-ca-k-other-ski", root, reuse=ca_k, cn="pb-ca-k", ext="\n".join(
        ["basicConstraints=critical,CA:TRUE", CA_KU, "subjectKeyIdentifier=01:02:03:04:05:06",
         "authorityKeyIdentifier=keyid"]))
    f.case("pb-aki-mismatch", "issuer certificate has the right key but a different subjectKeyIdentifier",
           leaf_k, [root], [reski])

    full_ids = "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer:always"
    ca_s = f.ca("pb-ca-s", root)
    leaf_s = f.cert("pb-leaf-s", ca_s, ext=full_ids)
    cross_s = f.ca("pb-ca-s-by-root2", root2, reuse=ca_s, cn="pb-ca-s")
    f.case("pb-aki-issuer-serial-ok", "authorityKeyIdentifier names the issuer certificate by issuer and serial",
           leaf_s, [root], [ca_s])
    f.case("pb-aki-issuer-serial-other", "same key under another issuer and serial than the identifier names",
           leaf_s, [root2], [cross_s])

    strict = f.ca("pb-ca-n-constrained", root, cn="pb-ca-n",
                  extra="nameConstraints=critical,excluded;DNS:example.com")
    free = f.ca("pb-ca-n-free", root, reuse=strict, cn="pb-ca-n")
    leaf_nc = f.leaf("pb-leaf-n", free, extra="subjectAltName=DNS:www.example.com")
    f.case("pb-backtrack", "two certificates for one CA key; the first listed forbids the leaf's name, no backtracking",
           leaf_nc, [root], [strict, free])
    f.case("pb-backtrack-good-first", "two certificates for one CA key; the unconstrained one is listed first",
           leaf_nc, [root], [free, strict])
    f.case("pb-backtrack-only-bad", "only the constraining certificate is available",
           leaf_nc, [root], [strict])


ALL = [algorithms, validity, basic, purposes, names, policies, revocation, building]
