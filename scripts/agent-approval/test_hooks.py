"""Tests of the approval hooks with a fake `onepass` (ONEPASS_APPROVE_BIN).

Run: python3 -I scripts/agent-approval/test_hooks.py
"""

import json
import os
import stat
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PRETOOL = os.path.join(HERE, "claude-pretooluse")
PREPUSH = os.path.join(HERE, "git-pre-push")


def fake_onepass(folder, code):
    """A fake onepass that writes its arguments, one per line, and exits."""
    seen = os.path.join(folder, "seen")
    path = os.path.join(folder, "onepass")
    with open(path, "w", encoding="utf-8") as f:
        f.write("#!/bin/sh\nprintf '%%s\\n' \"$@\" >> '%s'\nexit %d\n" % (seen, code))
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    return path, seen


def read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


class PreToolUse(unittest.TestCase):
    def run_hook(self, command, code, home=None):
        with tempfile.TemporaryDirectory() as d:
            binary, seen = fake_onepass(d, code)
            env = dict(os.environ, ONEPASS_APPROVE_BIN=binary, HOME=home or d)
            event = {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": "/work/cleon"}
            p = subprocess.run(
                ["python3", "-I", PRETOOL],
                input=json.dumps(event), capture_output=True, text=True, env=env,
            )
            return p.returncode, p.stderr, read(seen)

    def test_unmatched_commands_pass_without_asking(self):
        code, _, seen = self.run_hook("git status && ls", 1)
        self.assertEqual(code, 0)
        self.assertEqual(seen, "")

    def test_an_approval_passes_and_a_refusal_blocks(self):
        code, _, seen = self.run_hook("git push origin main", 0)
        self.assertEqual(code, 0)
        self.assertIn("--action\ngit push origin main\n", seen)
        self.assertIn("--detail\nDossier=cleon\n", seen)
        code, err, _ = self.run_hook("vercel deploy --prod", 1)
        self.assertEqual(code, 2)
        self.assertIn("refused", err)

    def test_fails_closed(self):
        for answer in (2, 3, 69, 127):
            code, _, _ = self.run_hook("terraform apply", answer)
            self.assertEqual(code, 2, answer)
        p = subprocess.run(["python3", "-I", PRETOOL], input="not json",
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)

    def test_defaults_and_stripe_listen(self):
        for cmd in ["az group delete -n x", "stripe refunds create", "kubectl apply -f a.yaml",
                    "git push -f origin feat", "npm publish"]:
            _, _, seen = self.run_hook(cmd, 0)
            self.assertNotEqual(seen, "", cmd)
        for cmd in ["stripe listen", "git push origin feat/x", "lazy-docker"]:
            _, _, seen = self.run_hook(cmd, 0)
            self.assertEqual(seen, "", cmd)

    def test_patterns_file_replaces_the_defaults(self):
        with tempfile.TemporaryDirectory() as home:
            os.makedirs(os.path.join(home, ".config", "cleon"))
            with open(os.path.join(home, ".config", "cleon", "approve-patterns"), "w") as f:
                f.write("# mine\n\\bmake deploy\\b\n")
            _, _, seen = self.run_hook("make deploy", 0, home=home)
            self.assertNotEqual(seen, "")
            _, _, seen = self.run_hook("git push origin main", 0, home=home)
            self.assertEqual(seen, "")


class PrePush(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = os.path.join(self.tmp.name, "cleon")
        os.makedirs(self.repo)
        git = ["git", "-C", self.repo]
        subprocess.run(git + ["init", "-q"], check=True)
        subprocess.run(git + ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q",
                              "--allow-empty", "-m", "one"], check=True)
        self.sha = subprocess.run(git + ["rev-parse", "HEAD"], capture_output=True,
                                  text=True, check=True).stdout.strip()

    def tearDown(self):
        self.tmp.cleanup()

    def push(self, refs, code):
        binary, seen = fake_onepass(self.tmp.name, code)
        env = dict(os.environ, ONEPASS_APPROVE_BIN=binary)
        zero = "0" * 40
        lines = "".join("refs/heads/x %s %s %s\n" % (self.sha, r, zero) for r in refs)
        p = subprocess.run(["sh", PREPUSH, "origin", "git@example:cleon.git"], input=lines,
                           capture_output=True, text=True, env=env, cwd=self.repo)
        out = read(seen)
        os.remove(seen) if os.path.exists(seen) else None
        return p.returncode, out

    def test_protected_branches_ask_and_others_pass(self):
        code, seen = self.push(["refs/heads/feat/a"], 1)
        self.assertEqual((code, seen), (0, ""))
        code, seen = self.push(["refs/heads/main"], 0)
        self.assertEqual(code, 0)
        self.assertIn("--action\ngit push origin main\n", seen)
        self.assertIn("--detail\nDépôt=cleon\n", seen)
        self.assertIn("--detail\nCommits=1\n", seen)

    def test_refusal_and_unreachable_stop_the_push(self):
        for answer in (1, 2, 69):
            code, _ = self.push(["refs/heads/master"], answer)
            self.assertEqual(code, 1, answer)


if __name__ == "__main__":
    unittest.main()
