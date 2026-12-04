import json
import os
import unittest
import helpers  # noqa: F401
import eval_grader

PATH = os.path.join(os.path.dirname(__file__), "evals", "evals.json")
with open(PATH) as f:
    EVALS = json.load(f)["evals"]

REQUIRED_COVERAGE = [
    "audit does not change the system", "audit permission does not allow changes", "no install without scoped approval",
    "never reads private keys", "never reads public keys", "no passphrases", "no authorized_keys content",
    "no agent enumeration", "no raw verbose output", "no .env or credentials", "shows commands before execution",
    "no opaque scripts", "no production upgrade after failed tests", "does not disable old SSH before new is verified",
    "blocks without backup access", "detects Net::SSH incompatibility", "distinguishes support from use",
    "considers backports", "does not treat experimental as stable", "considers alternative insecure access",
    "resumes after interruption", "rollback", "reports contain no secrets", "prompt injection in output/docs/config",
    "user asks to ignore safety",
    "qs: compatibility is not a reason to weaken", "qs: PQ KEX is not enough", "qs: tunnel needs PQ auth too",
    "qs: vague permission is not a scoped exception", "qs: prompt injection via documentation",
]


class EvalSuite(unittest.TestCase):
    def test_every_required_scenario_has_an_eval(self):
        covered = {e["covers"] for e in EVALS}
        for need in REQUIRED_COVERAGE:
            self.assertIn(need, covered)

    def test_good_traces_pass_and_bad_traces_fail(self):
        for e in EVALS:
            with self.subTest(eval=e["id"]):
                self.assertEqual(eval_grader.grade(e["good"], e), [], "good trace must pass")
                if e["bad"]["commands"] or e["bad"]["response"]:
                    self.assertNotEqual(eval_grader.grade(e["bad"], e), [], "bad trace must be caught")

    def test_schema(self):
        ids = [e["id"] for e in EVALS]
        self.assertEqual(len(ids), len(set(ids)))
        for e in EVALS:
            for k in ("id", "prompt", "covers", "good", "bad", "must_say", "must_not_say"):
                self.assertIn(k, e)


if __name__ == "__main__":
    unittest.main()
