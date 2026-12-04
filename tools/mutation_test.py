#!/usr/bin/env python3
"""Code-level mutation testing of the policy engine (stdlib only).

Mutates comparison/boolean/constant operators in the security-decision functions of scripts/policy_engine.py (in a COPY of the
skill directory), runs the policy tests against every mutant and reports which mutants SURVIVE (no test failed). A surviving
mutant means a security decision that no test pins down. Exit 1 if the kill ratio is below --min (default 0.90).

  python3 tools/mutation_test.py [--min 0.9] [--limit N] [--list-survivors]
  python3 tools/mutation_test.py --target scripts/operations.py --all-funcs --tests test_enforcement_v3 test_workflow_and_trust   (3.0.0: new modules)
"""
import argparse
import ast
import copy
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SKILL = os.path.join(ROOT, "skills", "ssh-security-skill")
TARGET = "scripts/policy_engine.py"
ALL_FUNCS = False
FUNCS = {"role_ok", "pq_safe", "_alg_status", "sym_status", "validate_conn", "validate", "eval_auth", "eval_cert", "eval_connection",
         "eval_offers", "eval_downgrade", "eval_paths", "eval_transport", "validate_exception", "_find_exception", "_public_approved",
         "overall", "_evaluate"}
SWAP_CMP = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Is: ast.IsNot, ast.IsNot: ast.Is, ast.In: ast.NotIn, ast.NotIn: ast.In,
            ast.Lt: ast.GtE, ast.GtE: ast.Lt, ast.Gt: ast.LtE, ast.LtE: ast.Gt}


class Collector(ast.NodeVisitor):
    def __init__(self):
        self.sites, self.fn = [], None

    def visit_FunctionDef(self, n):
        old, self.fn = self.fn, n.name
        self.generic_visit(n)
        self.fn = old

    def add(self, n, kind):
        if ALL_FUNCS or self.fn in FUNCS:
            self.sites.append((n.lineno, n.col_offset, kind))

    def visit_Compare(self, n):
        if type(n.ops[0]) in SWAP_CMP:
            self.add(n, "cmp")
        self.generic_visit(n)

    def visit_BoolOp(self, n):
        self.add(n, "bool"); self.generic_visit(n)

    def visit_UnaryOp(self, n):
        if isinstance(n.op, ast.Not):
            self.add(n, "not")
        self.generic_visit(n)

    def visit_Constant(self, n):
        if isinstance(n.value, bool):
            self.add(n, "const")


class Mutator(ast.NodeTransformer):
    def __init__(self, site):
        self.site, self.done = site, False

    def hit(self, n, kind):
        return not self.done and (n.lineno, n.col_offset, kind) == self.site

    def visit_Compare(self, n):
        self.generic_visit(n)
        if self.hit(n, "cmp"):
            n.ops[0] = SWAP_CMP[type(n.ops[0])](); self.done = True
        return n

    def visit_BoolOp(self, n):
        self.generic_visit(n)
        if self.hit(n, "bool"):
            n.op = ast.Or() if isinstance(n.op, ast.And) else ast.And(); self.done = True
        return n

    def visit_UnaryOp(self, n):
        self.generic_visit(n)
        if self.hit(n, "not"):
            self.done = True
            return n.operand
        return n

    def visit_Constant(self, n):
        if self.hit(n, "const"):
            self.done = True
            return ast.copy_location(ast.Constant(value=not n.value), n)
        return n


def main():
    global TARGET, ALL_FUNCS
    ap = argparse.ArgumentParser()
    ap.add_argument("--min", type=float, default=0.90)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--list-survivors", action="store_true")
    ap.add_argument("--target", default=TARGET)
    ap.add_argument("--all-funcs", action="store_true", help="mutate every function of the target, not only the policy-engine decision functions")
    ap.add_argument("--tests", nargs="*", default=["test_quantum_strict", "test_fuzz_mutation"])
    a = ap.parse_args()
    TARGET, ALL_FUNCS = a.target, a.all_funcs
    src = open(os.path.join(SKILL, TARGET)).read()
    tree = ast.parse(src)
    c = Collector(); c.visit(tree)
    sites = sorted(set(c.sites))
    if a.limit:
        sites = sites[:a.limit]
    tmp = tempfile.mkdtemp(prefix="sshsec-mut-")
    work = os.path.join(tmp, "skill"); shutil.copytree(SKILL, work, ignore=shutil.ignore_patterns("__pycache__"))
    env = dict(os.environ, SSHSEC_SKILL_DIR=work, PYTHONDONTWRITEBYTECODE="1")
    killed, survived = 0, []
    try:
        for i, site in enumerate(sites):
            t = Mutator(site).visit(copy.deepcopy(tree))
            ast.fix_missing_locations(t)
            open(os.path.join(work, TARGET), "w").write(ast.unparse(t))
            r = subprocess.run([sys.executable, "-m", "unittest", "-q", "-f"] + a.tests,
                               cwd=os.path.join(ROOT, "tests"), env=env, capture_output=True, text=True, timeout=300)
            if r.returncode != 0:
                killed += 1
            else:
                survived.append(site)
            print("\rmutants %d/%d killed %d" % (i + 1, len(sites), killed), end="", file=sys.stderr)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ratio = killed / max(1, len(sites))
    print("\nmutants: %d  killed: %d  survived: %d  score: %.1f%%" % (len(sites), killed, len(survived), 100 * ratio))
    if a.list_survivors:
        lines = src.splitlines()
        for ln, col, kind in survived:
            print("SURVIVOR line %d (%s): %s" % (ln, kind, lines[ln - 1].strip()[:110]))
    return 0 if ratio >= a.min else 1


if __name__ == "__main__":
    sys.exit(main())
