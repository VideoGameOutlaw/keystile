"""The certificate policy tree of RFC 5280 section 6.1.

The tree is stored level by level: `levels[d]` lists the nodes of depth d.
Function and step names follow the RFC text so the two can be read side by
side.
"""

from __future__ import annotations

from .errors import ValidationError
from .oids import ANY_POLICY
from .x509 import Certificate

MAX_NODES = 4096


class PolicyNode:
    __slots__ = ("valid_policy", "qualifiers", "expected", "parent", "children")

    def __init__(self, valid_policy: str, qualifiers: tuple, expected: set[str],
                 parent: "PolicyNode | None"):
        self.valid_policy = valid_policy
        self.qualifiers = qualifiers
        self.expected = expected
        self.parent = parent
        self.children: list[PolicyNode] = []


class PolicyState:
    """valid_policy_tree plus the three counters explicit_policy, inhibit_anyPolicy, policy_mapping."""

    def __init__(self, n: int, explicit: bool, inhibit_any: bool, inhibit_mapping: bool):
        self.n = n
        self.levels: list[list[PolicyNode]] | None = [[PolicyNode(ANY_POLICY, (), {ANY_POLICY}, None)]]
        self.count = 1
        self.explicit_policy = 0 if explicit else n + 1
        self.inhibit_any_policy = 0 if inhibit_any else n + 1
        self.policy_mapping = 0 if inhibit_mapping else n + 1
        self.authority_policies: list[str] = []  # set by wrap_up, before the user set is applied

    # -- tree primitives ---------------------------------------------------
    def _child(self, parent: PolicyNode, depth: int, policy: str, qualifiers: tuple,
               expected: set[str]) -> None:
        self.count += 1
        if self.count > MAX_NODES:
            raise ValidationError("policy-tree-size", f"policy tree grew past {MAX_NODES} nodes")
        node = PolicyNode(policy, qualifiers, expected, parent)
        parent.children.append(node)
        while len(self.levels) <= depth:
            self.levels.append([])
        self.levels[depth].append(node)

    def _delete(self, node: PolicyNode, depth: int) -> None:
        """Delete a node and its whole subtree."""
        stack = [(node, depth)]
        while stack:
            cur, d = stack.pop()
            self.levels[d].remove(cur)
            self.count -= 1
            stack.extend((kid, d + 1) for kid in cur.children)
        if node.parent is not None:
            node.parent.children.remove(node)

    def _prune(self, max_depth: int) -> None:
        """Delete childless nodes of depth <= max_depth until none remain."""
        for depth in range(min(max_depth, len(self.levels) - 1), -1, -1):
            for node in [n for n in self.levels[depth] if not n.children]:
                self._delete(node, depth)
        if not self.levels[0]:
            self.levels = None

    def _level(self, depth: int) -> list[PolicyNode]:
        if self.levels is None or depth >= len(self.levels):
            return []
        return self.levels[depth]

    # -- 6.1.3 (d)-(f) -----------------------------------------------------
    def process(self, i: int, cert: Certificate) -> None:
        policies = cert.policies
        if policies is None:
            self.levels = None                                             # (e)
        elif self.levels is not None:
            any_qualifiers = None
            parents = list(self._level(i - 1))
            for info in policies.policies:                                 # (d)(1)
                if info.oid == ANY_POLICY:
                    any_qualifiers = info.qualifiers
                    continue
                matched = False
                for parent in parents:
                    if info.oid in parent.expected:                        # (i)
                        self._child(parent, i, info.oid, info.qualifiers, {info.oid})
                        matched = True
                if not matched:                                            # (ii)
                    for parent in parents:
                        if parent.valid_policy == ANY_POLICY:
                            self._child(parent, i, info.oid, info.qualifiers, {info.oid})
            if any_qualifiers is not None and (                            # (d)(2)
                    self.inhibit_any_policy > 0 or (i < self.n and cert.is_self_issued)):
                for parent in parents:
                    present = {kid.valid_policy for kid in parent.children}
                    for value in sorted(parent.expected - present):
                        self._child(parent, i, value, any_qualifiers, {value})
            self._prune(i - 1)                                             # (d)(3)
        if self.explicit_policy <= 0 and self.levels is None:              # (f)
            raise ValidationError("no-explicit-policy",
                                  "an explicit policy is required but the policy tree is empty", i)

    # -- 6.1.4 (a), (b), (h), (i), (j) --------------------------------------
    def prepare(self, i: int, cert: Certificate) -> None:
        mappings = cert.policy_mappings
        if mappings is not None:
            by_issuer: dict[str, set[str]] = {}
            for issuer_domain, subject_domain in mappings.mappings:
                if ANY_POLICY in (issuer_domain, subject_domain):          # (a)
                    raise ValidationError("policy-mapping", "anyPolicy must not be mapped", i)
                by_issuer.setdefault(issuer_domain, set()).add(subject_domain)
            for issuer_domain, targets in by_issuer.items():               # (b)
                if self.levels is None:
                    break
                nodes = [n for n in self._level(i) if n.valid_policy == issuer_domain]
                if self.policy_mapping > 0:                                # (b)(1)
                    for node in nodes:
                        node.expected = set(targets)
                    if not nodes:
                        for any_node in [n for n in self._level(i) if n.valid_policy == ANY_POLICY]:
                            self._child(any_node.parent, i, issuer_domain, any_node.qualifiers,
                                        set(targets))
                            break
                else:                                                      # (b)(2)
                    for node in nodes:
                        self._delete(node, i)
                    self._prune(i - 1)
        if not cert.is_self_issued:                                        # (h)
            self.explicit_policy = max(self.explicit_policy - 1, 0)
            self.policy_mapping = max(self.policy_mapping - 1, 0)
            self.inhibit_any_policy = max(self.inhibit_any_policy - 1, 0)
        constraints = cert.policy_constraints                             # (i)
        if constraints is not None:
            if constraints.require_explicit is not None:
                self.explicit_policy = min(self.explicit_policy, constraints.require_explicit)
            if constraints.inhibit_mapping is not None:
                self.policy_mapping = min(self.policy_mapping, constraints.inhibit_mapping)
        inhibit = cert.inhibit_any_policy                                  # (j)
        if inhibit is not None:
            self.inhibit_any_policy = min(self.inhibit_any_policy, inhibit.skip_certs)

    # -- 6.1.5 (a), (b), (g) ------------------------------------------------
    def wrap_up(self, cert: Certificate, user_policies: frozenset[str]) -> None:
        n = self.n
        self.explicit_policy = max(self.explicit_policy - 1, 0)            # (a)
        constraints = cert.policy_constraints                             # (b)
        if constraints is not None and constraints.require_explicit == 0:
            self.explicit_policy = 0
        self.authority_policies = self.leaf_policies()
        if self.levels is not None and ANY_POLICY not in user_policies:    # (g)(iii)
            def node_set() -> list[tuple[PolicyNode, int]]:
                return [(node, depth) for depth, level in enumerate(self.levels)
                        for node in level
                        if node.parent is not None and node.parent.valid_policy == ANY_POLICY]
            for node, depth in node_set():                                 # 2
                if node.valid_policy not in user_policies and node.valid_policy != ANY_POLICY \
                        and node in self.levels[depth]:
                    self._delete(node, depth)
            leaf_any = [node for node in self._level(n) if node.valid_policy == ANY_POLICY]
            if leaf_any:                                                   # 3
                present = {node.valid_policy for node, _ in node_set()}
                for policy in sorted(user_policies - present):
                    self._child(leaf_any[0].parent, n, policy, leaf_any[0].qualifiers, {policy})
                for node in leaf_any:
                    self._delete(node, n)
            self._prune(n - 1)                                             # 4
        if self.explicit_policy <= 0 and self.levels is None:
            raise ValidationError("no-explicit-policy",
                                  "an explicit policy is required but no acceptable policy remains", n)

    # -- outputs -----------------------------------------------------------
    def leaf_policies(self) -> list[str]:
        """Valid policies of the depth-n nodes (the constrained policy set)."""
        return sorted({node.valid_policy for node in self._level(self.n)})

    def counters(self) -> dict[str, int]:
        return {"explicit_policy": self.explicit_policy, "policy_mapping": self.policy_mapping,
                "inhibit_any_policy": self.inhibit_any_policy}

    def to_dict(self) -> dict | None:
        """The tree as nested dicts, or None when it is NULL."""
        if self.levels is None:
            return None

        def dump(node: PolicyNode, depth: int) -> dict:
            return {"policy": node.valid_policy, "depth": depth,
                    "expected": sorted(node.expected),
                    "qualifiers": [list(q) for q in node.qualifiers],
                    "children": [dump(kid, depth + 1) for kid in node.children]}
        return dump(self.levels[0][0], 0)
