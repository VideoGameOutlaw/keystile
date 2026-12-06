"""Path validation details that the verdict alone does not show."""

import unittest
from datetime import datetime, timezone
from pathlib import Path

from keystile import Options, ValidationError, load_certificates, validate_path, verify
from keystile.oids import ANY_POLICY
from keystile.validate import build_path

CORPUS = Path(__file__).resolve().parent.parent / "corpus"
P1, P2, P3 = "1.3.6.1.4.1.55555.1.1", "1.3.6.1.4.1.55555.1.2", "1.3.6.1.4.1.55555.1.3"
T = datetime(2027, 1, 1, tzinfo=timezone.utc)


def cert(name: str):
    return load_certificates((CORPUS / "certs" / f"{name}.pem").read_bytes())[0]


def chain(*names: str):
    return [cert(n) for n in names]


def opts(**kw) -> Options:
    return Options(time=T, **kw)


def flat(tree: dict) -> list[tuple[int, str, tuple[str, ...]]]:
    out = [(tree["depth"], tree["policy"], tuple(tree["expected"]))]
    for kid in tree["children"]:
        out.extend(flat(kid))
    return out


class PolicyTreeTests(unittest.TestCase):
    def test_simple_tree(self):
        result = validate_path(chain("pol-root", "pol-ca-p1", "pol-leaf-p1"), opts())
        self.assertEqual(flat(result.policy_tree),
                         [(0, ANY_POLICY, (ANY_POLICY,)), (1, P1, (P1,)), (2, P1, (P1,))])
        self.assertEqual(result.user_policies, [P1])
        self.assertEqual(result.steps[0]["explicit_policy"], 3)
        self.assertEqual([s["explicit_policy"] for s in result.steps], [3, 2, 1])

    def test_tree_is_null_without_policies(self):
        result = validate_path(chain("pol-root", "pol-ca-none", "pol-leaf-under-none"), opts())
        self.assertIsNone(result.policy_tree)
        self.assertEqual(result.user_policies, [])

    def test_mapping_rewrites_expected_set(self):
        path = chain("pol-root", "pol-ca-map", "pol-sub-p2", "pol-leaf-p2")
        result = validate_path(path, opts(user_policies=frozenset({P1}), explicit_policy=True))
        self.assertEqual(flat(result.policy_tree),
                         [(0, ANY_POLICY, (ANY_POLICY,)), (1, P1, (P2,)), (2, P2, (P2,)), (3, P2, (P2,))])
        self.assertEqual(result.authority_policies, [P2])
        with self.assertRaises(ValidationError) as caught:
            validate_path(path, opts(user_policies=frozenset({P2}), explicit_policy=True))
        self.assertEqual(caught.exception.code, "no-explicit-policy")

    def test_mapping_to_two_targets(self):
        path = chain("pol-root", "pol-ca-map-multi", "pol-sub-p2p3", "pol-leaf-p3")
        result = validate_path(path, opts())
        self.assertEqual(flat(result.policy_tree),
                         [(0, ANY_POLICY, (ANY_POLICY,)), (1, P1, (P2, P3)), (2, P3, (P3,)), (3, P3, (P3,))])

    def test_mapping_under_any_policy_creates_node(self):
        path = chain("pol-root", "pol-ca-any-map", "pol-sub-p2-c", "pol-leaf-p2-c")
        tree = flat(validate_path(path, opts()).policy_tree)
        self.assertIn((1, P1, (P2,)), tree)
        self.assertIn((3, P2, (P2,)), tree)

    def test_any_policy_leaf_is_replaced_by_user_policies(self):
        path = chain("pol-root", "pol-ca-p1", "pol-leaf-any-under-p1")
        result = validate_path(path, opts())
        self.assertEqual(result.user_policies, [P1])
        result = validate_path(path, opts(user_policies=frozenset({P1, P2})))
        self.assertEqual(result.user_policies, [P1])

    def test_any_policy_ca_and_user_set(self):
        path = chain("pol-root", "pol-ca-any", "pol-leaf-under-any")
        result = validate_path(path, opts(user_policies=frozenset({P1}), explicit_policy=True))
        self.assertEqual(flat(result.policy_tree),
                         [(0, ANY_POLICY, (ANY_POLICY,)), (1, ANY_POLICY, (ANY_POLICY,)), (2, P1, (P1,))])
        with self.assertRaises(ValidationError):
            validate_path(path, opts(user_policies=frozenset({P1}), explicit_policy=True,
                                     inhibit_any_policy=True))

    def test_require_explicit_counter(self):
        result = validate_path(chain("pol-root", "pol-ca-req2", "pol-leaf-req2"), opts())
        self.assertEqual([s["explicit_policy"] for s in result.steps], [3, 2, 1])
        with self.assertRaises(ValidationError) as caught:
            validate_path(chain("pol-root", "pol-ca-req2", "pol-sub-req2", "pol-leaf-req2-long"), opts())
        self.assertEqual((caught.exception.code, caught.exception.depth), ("no-explicit-policy", 3))

    def test_inhibit_any_counter(self):
        path = chain("pol-root", "pol-ca-inhibit1", "pol-sub-any-under-inhibit1", "pol-leaf-inhibit1")
        result = validate_path(path, opts())
        self.assertEqual([s["inhibit_any_policy"] for s in result.steps], [4, 1, 0, 0])


class PathChecks(unittest.TestCase):
    def test_error_codes_and_depths(self):
        cases = [
            (("bc-root", "bc-ca-false", "bc-leaf-cafalse"), "not-a-ca", 1),
            (("bc-root", "bc-ca-noku", "bc-leaf-noku"), "key-usage", 1),
            (("bc-root", "pl-ca0", "pl-sub-under-ca0", "pl-leaf-d"), "path-length", 1),
            (("val-root", "val-ca", "val-leaf-expired"), "expired", 0),
            (("val-root", "val-ca-expired", "val-leaf-under-expired-ca"), "expired", 1),
            (("bc-root", "ext-ca-critical", "ext-leaf-under-critical"), "unknown-critical-extension", 1),
            (("nc-root", "nc-ca-dns", "nc-leaf-dns-excluded"), "name-excluded", 0),
            (("nc-root", "nc-ca-dn", "nc-leaf-dn-excl"), "name-excluded", 0),
            (("bc-root", "bc-ca-nokuext", "nc-leaf-dns-www"), "signature", 0),
        ]
        for names, code, depth in cases:
            with self.subTest(names):
                with self.assertRaises(ValidationError) as caught:
                    validate_path(chain(*names), opts())
                self.assertEqual((caught.exception.code, caught.exception.depth), (code, depth))

    def test_path_length_counter(self):
        result = validate_path(chain("bc-root", "pl-ca1", "pl-sub1", "pl-leaf-e"), opts())
        self.assertEqual([s["max_path_length"] for s in result.steps], [3, 1, 0, 0])

    def test_anchor_modes(self):
        """RFC 5280 6.1.1 (d) uses only the anchor's name and key; the default also applies its certificate."""
        path = chain("val-root-expired", "val-ca-under-expired-root", "val-leaf-under-expired-root")
        with self.assertRaises(ValidationError):
            validate_path(path, opts())
        validate_path(path, opts(anchor_mode="key"))
        path = chain("pl-root0", "pl-ca-a", "pl-leaf-b")
        with self.assertRaises(ValidationError):
            validate_path(path, opts())
        validate_path(path, opts(anchor_mode="key"))
        path = chain("nc-root-constrained", "nc-ca-under-constrained-root", "nc-leaf-root-out")
        with self.assertRaises(ValidationError):
            validate_path(path, opts())
        validate_path(path, opts(anchor_mode="key"))

    def test_name_chaining(self):
        with self.assertRaises(ValidationError) as caught:
            validate_path(chain("bc-other-root", "bc-leaf-direct"), opts())
        self.assertEqual(caught.exception.code, "signature")


class BuilderTests(unittest.TestCase):
    """The builder commits to one path, chosen the way `openssl verify` chooses."""

    def names(self, path) -> list[str]:
        return [str(c.subject).split("CN=")[1] for c in path]

    def test_no_backtracking_after_a_bad_choice(self):
        target, root = cert("pb-leaf-n"), [cert("pb-root")]
        with self.assertRaises(ValidationError) as caught:
            verify(target, root, chain("pb-ca-n-constrained", "pb-ca-n-free"), opts())
        self.assertEqual(caught.exception.code, "name-excluded")
        result = verify(target, root, chain("pb-ca-n-free", "pb-ca-n-constrained"), opts())
        self.assertEqual(result.path[1], cert("pb-ca-n-free"))

    def test_loop_is_a_dead_end(self):
        target, root = cert("pb-leaf-c"), [cert("pb-root")]
        for pool in (chain("pb-ca-b-cross", "pb-ca-c"), chain("pb-ca-b-cross", "pb-ca-c", "pb-ca-b")):
            with self.assertRaises(ValidationError) as caught:
                build_path(target, root, pool, T)
            self.assertEqual(caught.exception.code, "no-path")
        path = build_path(target, root, chain("pb-ca-b", "pb-ca-c", "pb-ca-b-cross"), T)
        self.assertEqual(self.names(path), ["pb-root", "pb-ca-b", "pb-ca-c", "pb-leaf-c"])

    def test_valid_twin_preferred(self):
        result = verify(cert("pb-leaf"), [cert("pb-root")], chain("pb-ca-old", "pb-ca-new"), opts())
        self.assertEqual(result.path[1], cert("pb-ca-new"))

    def test_expired_issuer_is_still_chosen_when_it_is_the_only_one(self):
        path = build_path(cert("pb-leaf"), [cert("pb-root")], chain("pb-ca-old"), T)
        self.assertEqual(path[1], cert("pb-ca-old"))
        with self.assertRaises(ValidationError) as caught:
            validate_path(path, opts())
        self.assertEqual((caught.exception.code, caught.exception.depth), ("expired", 1))

    def test_key_identifier_filters_candidates(self):
        result = verify(cert("pb-leaf-twin"), [cert("pb-root")], chain("pb-twin-a", "pb-twin-b"), opts())
        self.assertEqual(result.path[1], cert("pb-twin-b"))

    def test_signatures_do_not_steer_the_choice(self):
        target, root = cert("pb-leaf-twin-noaki"), [cert("pb-root")]
        self.assertIsNone(target.aki)
        with self.assertRaises(ValidationError) as caught:
            verify(target, root, chain("pb-twin-a", "pb-twin-b"), opts())
        self.assertEqual(caught.exception.code, "signature")
        self.assertEqual(verify(target, root, chain("pb-twin-b", "pb-twin-a"), opts()).path[1], cert("pb-twin-b"))

    def test_roots_are_searched_before_the_pool(self):
        pool = chain("pb-ca-b", "pb-ca-c", "pb-ca-b-by-root2")
        path = build_path(cert("pb-leaf-c"), chain("pb-root2", "pb-ca-b-by-root2"), pool, T)
        self.assertEqual(path, chain("pb-root2", "pb-ca-b-by-root2", "pb-ca-c", "pb-leaf-c"))

    def test_anchor_must_be_self_signed(self):
        with self.assertRaises(ValidationError) as caught:
            verify(cert("pb-leaf-c"), [cert("pb-ca-c")], [], opts())
        self.assertEqual(caught.exception.code, "no-path")
        result = verify(cert("pb-leaf-c"), chain("pb-ca-c", "pb-ca-b", "pb-root"), [], opts())
        self.assertEqual(self.names(result.path), ["pb-root", "pb-ca-b", "pb-ca-c", "pb-leaf-c"])

    def test_self_signed_target(self):
        root = cert("pb-root")
        self.assertEqual(verify(root, [root], [], opts()).path, [root])
        with self.assertRaises(ValidationError) as caught:
            verify(root, [cert("pb-root2")], [root], opts())
        self.assertEqual(caught.exception.code, "no-path")

    def test_dense_pool_costs_one_lookup_per_step(self):
        """200 pool entries and no reachable anchor: the builder verifies no signature at all."""
        from keystile import sig
        pool = chain("pb-ca-b-cross", "pb-ca-c", "pb-twin-a", "pb-twin-b") * 50
        calls = []
        original = sig.check_signed

        def counting(*args):
            calls.append(1)
            return original(*args)

        sig.check_signed = counting
        try:
            with self.assertRaises(ValidationError) as caught:
                verify(cert("pb-leaf-c"), [cert("bc-other-root")], pool, opts())
        finally:
            sig.check_signed = original
        self.assertEqual((caught.exception.code, calls), ("no-path", []))

    def test_no_roots(self):
        with self.assertRaises(ValidationError) as caught:
            verify(cert("pb-leaf"), [], chain("pb-ca-new"), opts())
        self.assertEqual(caught.exception.code, "no-path")


if __name__ == "__main__":
    unittest.main()
