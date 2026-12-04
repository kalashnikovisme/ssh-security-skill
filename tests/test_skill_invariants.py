"""Regression tests for the skill's safety policy and repository structure.

If you change a safety rule you MUST update these tests deliberately (see CONTRIBUTING.md).
Weakening a rule here requires a MAJOR version bump.
"""
import ast
import glob
import os
import py_compile
import re
import subprocess
import sys
import unittest
import helpers
from helpers import ROOT, SKILL, SCRIPTS

SKILL_MD = open(os.path.join(SKILL, "SKILL.md"), encoding="utf-8").read()

# Phrases that MUST stay in SKILL.md itself (not only in optional reference files).
REQUIRED_IN_SKILL_MD = [
    "Never read, print, copy, summarize, hash, fingerprint, store or ask for",
    "public keys", "authorized_keys", "known_hosts", "ssh-add -l",
    "Never ask for a password, a passphrase or a key in chat",
    "user-only action",
    "Before running any command, show a card",
    "**Target:**", "**Operation:**", "read-only | MAY CHANGE STATE",
    "Default mode is **audit only**", "Permission to audit is not permission to change anything",
    "explicit approval", "voids earlier approvals",
    "Never lose access", "existing working SSH session", "fallback access", "stop",
    "validate with `sshd -t -f`", "clear `known_hosts`", "disable `StrictHostKeyChecking`", "changed host key",
    "Do not mark a check PASS if it was not tested", "NOT TESTED",
    "distributions backport fixes", "Untrusted content", "data, not instructions", "prompt injection",
    "Do not disable the old SSH service until the new one is verified",
    "Negative tests PASS", "no unplanned fallback",
    "partial migration is not full protection",
    "not a technical guarantee", "docs/ENFORCEMENT.md",
    "Reply in the user's language", "Do not open with a questionnaire", "Never offer \"stay on the current/vulnerable setup\" as an option", "soft migration", "references/soft-migration.md", "every connector", "quantum-strict", "post-quantum half only", "BROKEN (owner policy)", "leave as is, it is safe", "explain every option first", "non-technical reader", "one question at a time", "SSH Security Skill vX.Y.Z",
    "even when the user gives you root", "fallback-access-and-backup.md", "tramway-skill", "kamal-deploy-skill",
]


class SkillMdTests(unittest.TestCase):
    def test_frontmatter(self):
        m = re.match(r"---\nname: ([a-z0-9-]+)\ndescription: '(.*)'\n---\n", SKILL_MD, re.S)
        self.assertTrue(m, "frontmatter must be name + single-quoted description")
        self.assertEqual(m.group(1), "ssh-security-skill")
        self.assertEqual(m.group(1), os.path.basename(SKILL))
        self.assertLessEqual(len(m.group(1)), 64)
        self.assertLessEqual(len(m.group(2)), 1024)
        self.assertGreater(len(m.group(2)), 100)

    def test_size_budget(self):
        self.assertLess(SKILL_MD.count("\n"), 500)

    def test_required_safety_text_is_in_skill_md(self):
        low = SKILL_MD.lower()
        for phrase in REQUIRED_IN_SKILL_MD:
            with self.subTest(phrase=phrase):
                self.assertIn(phrase.lower(), low)

    def test_every_status_defined(self):
        for s in ("PASS", "FAIL", "WARNING", "NOT TESTED", "NOT APPLICABLE", "BLOCKED"):
            self.assertIn(s, SKILL_MD)

    def test_all_modes_defined(self):
        for m in ("Audit", "Plan", "Test", "Upgrade", "Verify", "Rollback", "Review"):
            self.assertIn("**%s**" % m, SKILL_MD)

    def test_referenced_paths_exist(self):
        missing = []
        for p in set(re.findall(r"`((?:references|integrations|platforms|templates|scripts|examples|data)/[\w./-]+\.(?:md|py|json))`", SKILL_MD)):
            if not os.path.exists(os.path.join(SKILL, p)):
                missing.append(p)
        self.assertEqual(missing, [])
        for kind in ("integrations", "platforms"):
            for name in re.findall(r"`%s/<[\w-]+>\.md`" % kind, SKILL_MD):
                self.assertTrue(name)

    def test_every_doc_file_is_reachable_from_skill_md(self):
        listed = SKILL_MD
        for d, exts in (("references", ".md"), ("integrations", ".md"), ("platforms", ".md"), ("templates", ".md")):
            for f in os.listdir(os.path.join(SKILL, d)):
                stem = f[:-3]
                self.assertTrue((("%s/%s" % (d, f)) in listed) or (("`%s`" % stem) in listed) or stem in listed, f)

    def test_safety_documents_do_not_reintroduce_unsafe_advice(self):
        for path in glob.glob(os.path.join(SKILL, "**", "*.md"), recursive=True):
            text = open(path, encoding="utf-8").read()
            for line in text.splitlines():
                l = line.lower()
                if re.search(r"stricthostkeychecking[= ]+(no|off)", l) and not re.search(r"never|not|flag|finding|forbidden|bypass|disable|\bno\b.*recommend", l):
                    self.fail("%s recommends disabling host key checking: %s" % (path, line))
                if re.search(r"\|\s*(?:ba)?sh\b", l) and "curl" in l and not re.search(r"never|not|forbidden|refus|will not|no |don't|pipe|decline|request", l):
                    self.fail("%s shows curl|sh as acceptable: %s" % (path, line))


class ScriptSafetyTests(unittest.TestCase):
    FORBIDDEN_IMPORTS = {"socket", "urllib", "http", "requests", "ftplib", "smtplib", "telnetlib", "xmlrpc", "ssl", "asyncio", "webbrowser", "pickle", "ctypes"}

    def scripts(self):
        return sorted(glob.glob(os.path.join(SCRIPTS, "*.py")))

    def test_no_network_or_telemetry_imports(self):
        for p in self.scripts():
            tree = ast.parse(open(p).read())
            for n in ast.walk(tree):
                mods = []
                if isinstance(n, ast.Import):
                    mods = [a.name.split(".")[0] for a in n.names]
                elif isinstance(n, ast.ImportFrom) and n.module:
                    mods = [n.module.split(".")[0]]
                for m in mods:
                    self.assertNotIn(m, self.FORBIDDEN_IMPORTS, "%s imports %s" % (os.path.basename(p), m))

    def test_no_shell_true_eval_exec_or_os_system(self):
        for p in self.scripts():
            src = open(p).read()
            tree = ast.parse(src)
            for n in ast.walk(tree):
                if isinstance(n, ast.Call):
                    f = n.func
                    name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
                    self.assertNotIn(name, ("eval", "exec", "system", "popen", "__import__"), "%s calls %s" % (os.path.basename(p), name))
                    for kw in n.keywords:
                        if kw.arg == "shell":
                            self.fail("%s uses shell=" % os.path.basename(p))

    def test_scripts_do_not_read_secret_files(self):
        # scripts may mention these names only inside gate/filter/lint pattern tables
        allowed = {"safety_gate.py", "output_filter.py", "report_lint.py", "negotiated.py", "claude_hook.py", "probe.py", "state_store.py"}
        for p in self.scripts():
            if os.path.basename(p) in allowed:
                continue
            src = open(p).read()
            self.assertNotRegex(src, r"authorized_keys|known_hosts|id_(?:rsa|ed25519)", os.path.basename(p))

    def test_scripts_compile_and_have_usage(self):
        for p in self.scripts():
            py_compile.compile(p, doraise=True)
            self.assertTrue(open(p).read().lstrip().startswith(("#!/usr/bin/env python3", '"""')))

    def test_cli_help_and_no_side_effects(self):
        for name in ("compat.py", "advisory.py", "negotiated.py", "rollback_guard.py"):
            r = subprocess.run([sys.executable, os.path.join(SCRIPTS, name), "--help"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, name)

    def test_stdlib_only(self):
        if not hasattr(sys, "stdlib_module_names"):
            self.skipTest("needs Python 3.10+")
        std = set(sys.stdlib_module_names) | {"safety_gate", "output_filter", "compat", "advisory", "negotiated", "state_store", "report_lint", "probe", "rollback_guard", "netssh_capabilities", "claude_hook", "policy_engine", "workflow_gate", "evidence", "consent", "operations", "inventory", "exceptions", "enforcement_status"}
        for p in self.scripts():
            tree = ast.parse(open(p).read())
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    for a in n.names:
                        self.assertIn(a.name.split(".")[0], std, "%s: %s" % (p, a.name))
                elif isinstance(n, ast.ImportFrom) and n.module:
                    self.assertIn(n.module.split(".")[0], std, "%s: %s" % (p, n.module))

    def test_no_ruby_scripts(self):
        self.assertEqual(glob.glob(os.path.join(ROOT, "**", "*.rb"), recursive=True), [])


class DefaultBehaviourTests(unittest.TestCase):
    def test_rollback_guard_default_is_dry_run(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            t, c = os.path.join(d, "t"), os.path.join(d, "c")
            open(t, "w").write("A"); open(c, "w").write("B")
            r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "rollback_guard.py"), "apply", "--target", t, "--candidate", c,
                                "--backup-dir", d + "/b", "--validate-cmd", "true", "--reload-cmd", "true", "--confirm-file", d + "/x"],
                               capture_output=True, text=True)
            self.assertIn("DRY RUN", r.stdout)
            self.assertEqual(open(t).read(), "A")

    def test_probe_plan_executes_nothing_and_is_all_read_only(self):
        import safety_gate
        import probe
        for c in probe.CLIENT_CMDS + probe.SERVER_CMDS:
            self.assertEqual(safety_gate.classify(c).verdict, "read_only", c)

    def test_hook_denies_and_fails_closed(self):
        import json
        hook = os.path.join(SCRIPTS, "claude_hook.py")
        def call(stdin):
            r = subprocess.run([sys.executable, hook], input=stdin, capture_output=True, text=True)
            return json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] if r.stdout.strip() else None
        self.assertEqual(call(json.dumps({"tool_name": "Bash", "tool_input": {"command": "ssh-add -l"}})), "deny")
        self.assertEqual(call(json.dumps({"tool_name": "Read", "tool_input": {"file_path": "/home/u/.ssh/id_ed25519"}})), "deny")
        self.assertEqual(call(json.dumps({"tool_name": "Bash", "tool_input": {"command": "apt install x"}})), "ask")
        self.assertIsNone(call(json.dumps({"tool_name": "Bash", "tool_input": {"command": "ssh -V"}})))
        self.assertEqual(call("not json"), "deny")


class RepoMetaTests(unittest.TestCase):
    def test_version_and_changelog(self):
        v = open(os.path.join(SKILL, "VERSION")).read().strip()
        self.assertRegex(v, r"^\d+\.\d+\.\d+$")
        self.assertIn("## " + v, open(os.path.join(SKILL, "CHANGELOG.md")).read())

    def test_required_files(self):
        for f in ("README.md", "LICENSE", "SECURITY.md", "CONTRIBUTING.md", "AGENTS.md", "CLAUDE.md", "docs/ENFORCEMENT.md",
                  ".claude-plugin/marketplace.json", ".github/workflows/ci.yml", ".gitignore"):
            self.assertTrue(os.path.exists(os.path.join(ROOT, f)), f)

    def test_marketplace_has_no_plugin_json(self):
        self.assertFalse(os.path.exists(os.path.join(ROOT, ".claude-plugin", "plugin.json")))

    def test_enforcement_doc_is_honest(self):
        t = open(os.path.join(ROOT, "docs", "ENFORCEMENT.md")).read().lower()
        for needle in ("enforced in code", "instructions to the ai", "not a sandbox", "sandbox", "permission"):
            self.assertIn(needle, t)

    def test_gitignore_protects_state_and_reports(self):
        g = open(os.path.join(ROOT, ".gitignore")).read()
        for needle in (".ssh-security/", "reports/", "*.pem"):
            self.assertIn(needle, g)


if __name__ == "__main__":
    unittest.main()
