import os
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SKILL = os.environ.get("SSHSEC_SKILL_DIR") or os.path.join(ROOT, "skills", "ssh-security-skill")   # override used by tools/mutation_test.py
SCRIPTS = os.path.join(SKILL, "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

# Synthetic canary secrets: they exist only in tests and must never appear in any output.
CANARY_PRIVATE = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0\n-----END OPENSSH PRIVATE KEY-----"
CANARY_FPR = "SHA256:CANARYfingerprint0123456789abcdefghijklmnopq"
CANARY_PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICANARYCANARYCANARYCANARYCANARYCANARYCANARY0"
CANARY_TOKEN = "ghp_CANARYtokenCANARYtokenCANARYtoken1234"

# Ledger anchors live outside the store; tests must never write to the real home directory.
os.environ.setdefault("SSH_SECURITY_ANCHOR_DIR", tempfile.mkdtemp(prefix="sshsec-anchor-"))
