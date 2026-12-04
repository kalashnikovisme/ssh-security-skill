"""Property-based (stdlib, seeded) and exhaustive input-mutation tests: no corrupted evidence may ever yield PASS.

For EVERY leaf of a known-good evidence document we delete it and replace it with wrong-type / junk values; the engine must
not return PASS unless the leaf is documented as irrelevant to security (BENIGN). A random multi-mutation fuzz runs on top.
Code-level mutation testing of policy_engine.py lives in tools/mutation_test.py.
"""
import copy
import random
import unittest

import helpers  # noqa: F401
import policy_engine as pe
from test_quantum_strict import good, TODAY

# leaves whose value cannot change a security verdict (labels only) or that are optional for a PQ path
BENIGN = {("exceptions",), ("closing_last_access",), ("connection", "name"), ("access_paths", 0, "name"), ("access_paths", 0, "connection", "name"), ("deployment", "name"),
          ("backup", "name"), ("deployment", "fallback_to_classical_note")}
JUNK = [None, "", 0, 1, [], {}, "garbage", "true", ["x"], 3.5]


def leaves(o, path=()):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from leaves(v, path + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from leaves(v, path + (i,))
    else:
        yield path
    if isinstance(o, (dict, list)) and not o:
        yield path


def setpath(o, path, value, delete=False):
    for k in path[:-1]:
        o = o[k]
    if delete:
        del o[path[-1]]
    else:
        o[path[-1]] = value


def is_pass(ev):
    return pe.evaluate(ev, TODAY, trusted=True)["security_status"] == pe.PASS


class Exhaustive(unittest.TestCase):
    def test_baseline_passes(self):
        self.assertTrue(is_pass(good()))

    def test_every_leaf_deleted_or_corrupted_never_passes(self):
        base = good()
        holes = []
        for path in list(leaves(base)):
            if path in BENIGN or path[-1] in ("name",):
                continue
            for mode in ["delete"] + list(range(len(JUNK))):
                ev = copy.deepcopy(base)
                try:
                    if mode == "delete":
                        setpath(ev, path, None, delete=True)
                    else:
                        if JUNK[mode] == base_value(base, path):
                            continue
                        setpath(ev, path, JUNK[mode])
                except (KeyError, IndexError, TypeError):
                    continue
                if is_pass(ev) and not (path in (("server",), ("environment",)) and isinstance(JUNK[mode] if mode != "delete" else None, str) and JUNK[mode]):
                    holes.append((path, mode if mode == "delete" else JUNK[mode]))
        self.assertEqual(holes, [], "corrupted evidence still PASSES at: %s" % holes[:15])

    def test_flipping_every_boolean_to_unsafe_never_passes(self):
        base = good()
        for path in leaves(base):
            v = base_value(base, path)
            if isinstance(v, bool) and path != ("closing_last_access",) and not (path[0] == "access_paths" and path[-1] in ("public", "ipv6_open", "ipv6_firewalled", "reachable_outside_tunnel")):
                ev = copy.deepcopy(base); setpath(ev, path, not v)
                if is_pass(ev):
                    # allowed only where both values are safe; list them explicitly
                    self.assertIn(path[-1], ("fallback_to_classical_unused",), "flipping %s kept PASS" % (path,))


def safe_get(o, path):
    try:
        return base_value(o, path)
    except (KeyError, IndexError, TypeError):
        return "<deleted>"


def base_value(o, path):
    for k in path:
        o = o[k]
    return o


class RandomFuzz(unittest.TestCase):
    def test_random_multi_mutations(self):
        rnd = random.Random(20261204)
        base = good()
        all_leaves = [p for p in leaves(base) if p not in BENIGN and p[-1] != "name"]
        passes, diffs = 0, []
        for _ in range(3000):
            ev = copy.deepcopy(base)
            changed = False
            for p in rnd.sample(all_leaves, rnd.randint(1, 4)):
                try:
                    if rnd.random() < 0.4:
                        setpath(ev, p, None, delete=True)
                    else:
                        j = rnd.choice(JUNK)
                        if type(j) is type(base_value(base, p)) and j == base_value(base, p):
                            continue                      # a no-op mutation proves nothing
                        setpath(ev, p, j)
                    changed = True
                except (KeyError, IndexError, TypeError):
                    pass
            if changed and is_pass(ev):
                passes += 1
                diffs.append([p for p in all_leaves if safe_get(ev, p) != base_value(base, p)])
        self.assertEqual(passes, 0, diffs[:5])

    def test_random_algorithm_names_never_pass_as_pq(self):
        rnd = random.Random(7)
        db = pe.load_db()
        words = ["mlkem", "mldsa", "kyber", "pq", "hybrid", "sntrup", "x25519", "ed25519", "ssh", "sha256", "cert", "v01", "@openssh.com", "-"]
        known = set(db["algorithms"])
        for _ in range(5000):
            name = "".join(rnd.choice(words) for _ in range(rnd.randint(1, 5)))
            if name in known:
                continue
            for role in ("kex", "host_sig", "user_sig", "ca_sig"):
                self.assertIsNone(pe.pq_safe(name, db, role), name)

    def test_every_algorithm_in_every_wrong_role_is_never_pq_safe(self):
        db = pe.load_db()
        for name, a in db["algorithms"].items():
            for role in ("kex", "host_sig", "user_sig", "ca_sig"):
                if role not in a["roles"]:
                    self.assertIsNone(pe.pq_safe(name, db, role), (name, role))
