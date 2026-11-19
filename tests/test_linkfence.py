"""Tests for linkfence, part 1: scan, classify, report, exit codes.

Standard library only. Every fixture lives in a temp dir. HOME is pointed at
the temp base for each CLI run so credential-dir severity and the git-repo
walk (which stops at HOME) never touch the real home directory.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PARENT = os.path.dirname(HERE)
sys.path.insert(0, PARENT)

import linkfence  # noqa: E402

SCRIPT = os.path.join(PARENT, "linkfence.py")


class FenceCase(unittest.TestCase):
    """Layout: <base>/project (the root), <base>/outside, <base>/.ssh. HOME=<base>."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = os.path.realpath(self._tmp.name)
        self.root = os.path.join(self.base, "project")
        self.outside = os.path.join(self.base, "outside")
        self.ssh = os.path.join(self.base, ".ssh")
        for d in (self.root, self.outside, self.ssh):
            os.makedirs(d)
        self.write(os.path.join(self.outside, "secret.txt"), "outside data\n")
        self.write(os.path.join(self.ssh, "id_test"), "fake key\n")

    def write(self, path, text=""):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def link(self, name, target):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.symlink(target, path)
        return path

    def run_cli(self, *args):
        env = dict(os.environ)
        env["HOME"] = self.base
        return subprocess.run(
            [sys.executable, SCRIPT] + list(args),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            env=env,
            cwd=self.base,
        )

    def run_json(self, *extra):
        proc = self.run_cli(self.root, "--json", *extra)
        return proc, json.loads(proc.stdout)


class TestClassification(FenceCase):
    def test_clean_tree_in_root_links_exit_zero(self):
        self.write(os.path.join(self.root, "src", "real.txt"), "x\n")
        self.link("alias.txt", os.path.join("src", "real.txt"))
        proc, report = self.run_json()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(report["counts"]["escaping"], 0)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["counts"]["inside"], 1)
        human = self.run_cli(self.root)
        self.assertEqual(human.returncode, 0)
        self.assertIn("0 escaping", human.stdout)

    def test_escape_to_outside_dir_is_high(self):
        self.link("esc", os.path.join(self.outside, "secret.txt"))
        proc, report = self.run_json()
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["severity"], "HIGH")
        self.assertEqual(finding["link"], "esc")
        self.assertEqual(report["counts"]["high"], 1)
        human = self.run_cli(self.root)
        self.assertEqual(human.returncode, 1)
        self.assertIn("HIGH  esc ->", human.stdout)

    def test_escape_to_fake_home_ssh_is_critical(self):
        self.link("keys", os.path.join(self.ssh, "id_test"))
        proc, report = self.run_json()
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(report["findings"][0]["severity"], "CRITICAL")
        self.assertIn(".ssh", report["findings"][0]["reason"])
        self.assertEqual(report["counts"]["critical"], 1)

    def test_dangling_escape_medium_and_in_root_low_with_strict(self):
        # Dangling and escaping: MEDIUM, exits 1 by default.
        self.link("gone_out", os.path.join("..", "no-such-outside-file"))
        proc, report = self.run_json()
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(report["findings"][0]["severity"], "MEDIUM")
        os.unlink(os.path.join(self.root, "gone_out"))

        # Dangling but in-root: LOW, exit 0 unless --strict.
        self.link("gone_in", "no-such-file-here")
        proc, report = self.run_json()
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["severity"], "LOW")
        self.assertEqual(proc.returncode, 0)
        strict = self.run_cli(self.root, "--strict")
        self.assertEqual(strict.returncode, 1)

    def test_link_loop_is_medium(self):
        self.link("a", "b")
        self.link("b", "a")
        proc, report = self.run_json()
        self.assertEqual(proc.returncode, 1)
        severities = {f["link"]: f["severity"] for f in report["findings"]}
        self.assertEqual(severities, {"a": "MEDIUM", "b": "MEDIUM"})
        self.assertTrue(all("loop" in f["reason"] for f in report["findings"]))

    def test_scan_direct_call_high_finding(self):
        self.link("esc", self.outside)
        findings, counts, tracked = linkfence.scan(self.root)
        self.assertEqual(counts["scanned"], 1)
        self.assertEqual(counts["escaping"], 1)
        self.assertEqual(tracked, [])
        self.assertEqual(findings[0]["link"], "esc")
        self.assertIn(findings[0]["severity"], ("HIGH", "CRITICAL"))


class TestWalk(FenceCase):
    def test_node_modules_skipped_by_default_and_reported_with_no_skip(self):
        self.link(os.path.join("node_modules", "pkg", "esc"),
                  os.path.join(self.outside, "secret.txt"))
        proc, report = self.run_json()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["counts"]["scanned"], 0)

        proc, report = self.run_json("--no-skip")
        self.assertEqual(proc.returncode, 1)
        links = [f["link"] for f in report["findings"]]
        self.assertEqual(links, [os.path.join("node_modules", "pkg", "esc")])

    def test_symlinked_directory_is_not_descended_into(self):
        # real/inner escapes; alias -> real is an in-root dir link.
        # If alias were descended, alias/inner would be reported too.
        self.link(os.path.join("real", "inner"), os.path.join(self.outside, "secret.txt"))
        self.link("alias", "real")
        proc, report = self.run_json()
        links = [f["link"] for f in report["findings"]]
        self.assertEqual(links, [os.path.join("real", "inner")])
        self.assertEqual(report["counts"]["scanned"], 2)
        self.assertEqual(report["counts"]["inside"], 1)


class TestAllowlist(FenceCase):
    def test_allowlist_file_suppresses_finding(self):
        self.link("esc", os.path.join(self.outside, "secret.txt"))
        self.link("other", os.path.join(self.outside, "secret.txt"))
        self.write(
            os.path.join(self.root, ".linkfence-allow"),
            "# shared settings, reviewed\n\nesc\n",
        )
        proc, report = self.run_json()
        links = [f["link"] for f in report["findings"]]
        self.assertEqual(links, ["other"])
        self.assertEqual(report["counts"]["allowed"], 1)
        self.assertEqual(proc.returncode, 1)

        os.unlink(os.path.join(self.root, "other"))
        proc, report = self.run_json()
        self.assertEqual(report["findings"], [])
        self.assertEqual(proc.returncode, 0)

    def test_allow_file_flag_overrides_default_path(self):
        self.link("esc", os.path.join(self.outside, "secret.txt"))
        custom = os.path.join(self.base, "custom-allow.txt")
        self.write(custom, "esc\n")
        proc, report = self.run_json("--allow-file", custom)
        self.assertEqual(report["findings"], [])
        self.assertEqual(proc.returncode, 0)


class TestOutput(FenceCase):
    def test_json_output_shape(self):
        self.link("esc", os.path.join(self.outside, "secret.txt"))
        proc = self.run_cli(self.root, "--json")
        report = json.loads(proc.stdout)
        for key in ("root", "counts", "findings", "tracked"):
            self.assertIn(key, report)
        self.assertEqual(report["root"], self.root)
        finding = report["findings"][0]
        for key in ("severity", "link", "target", "reason", "tracked"):
            self.assertIn(key, finding)
        self.assertIsInstance(finding["tracked"], bool)
        self.assertFalse(finding["tracked"])
        self.assertEqual(finding["target"], os.path.join(self.outside, "secret.txt"))

    def test_quiet_prints_only_summary_line(self):
        self.link("esc", os.path.join(self.outside, "secret.txt"))
        proc = self.run_cli(self.root, "--quiet")
        lines = proc.stdout.strip().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertIn("links scanned", lines[0])
        self.assertEqual(proc.returncode, 1)


class TestUsage(FenceCase):
    def test_missing_root_exits_two(self):
        proc = self.run_cli(os.path.join(self.base, "does-not-exist"))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not a directory", proc.stderr)

    def test_file_as_root_exits_two(self):
        proc = self.run_cli(os.path.join(self.outside, "secret.txt"))
        self.assertEqual(proc.returncode, 2)


class GitFenceCase(FenceCase):
    """FenceCase plus a real git repo at the root. Skips cleanly without git."""

    def setUp(self):
        super().setUp()
        if shutil.which("git") is None:
            raise unittest.SkipTest("git is not available")
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "user.name", "Test")
        self.git("config", "commit.gpgsign", "false")

    def git(self, *args):
        env = dict(os.environ)
        env["HOME"] = self.base
        proc = subprocess.run(
            ["git"] + list(args),
            cwd=self.root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            env=env,
        )
        if proc.returncode != 0:
            raise unittest.SkipTest("git %s failed: %s" % (args[0], proc.stderr.strip()))
        return proc

    def commit_all(self):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "fixture")


class TestGitTracked(GitFenceCase):
    def test_tracked_escaping_symlink_is_critical(self):
        self.link("esc", os.path.join(self.outside, "secret.txt"))
        self.commit_all()
        proc, report = self.run_json()
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["severity"], "CRITICAL")
        self.assertEqual(finding["link"], "esc")
        self.assertTrue(finding["tracked"])
        self.assertEqual(report["counts"]["critical"], 1)

    def test_tracked_in_root_symlink_is_listed_but_not_a_finding(self):
        self.write(os.path.join(self.root, "src", "real.txt"), "x\n")
        self.link("alias.txt", os.path.join("src", "real.txt"))
        self.commit_all()
        proc, report = self.run_json()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(report["findings"], [])
        self.assertEqual([t["link"] for t in report["tracked"]], ["alias.txt"])
        human = self.run_cli(self.root)
        self.assertEqual(human.returncode, 0)
        self.assertIn("Tracked symlinks", human.stdout)
        self.assertIn("alias.txt", human.stdout)


class TestFix(FenceCase):
    def test_fix_quarantines_only_the_link(self):
        target = os.path.join(self.outside, "secret.txt")
        self.link("esc", target)
        proc = self.run_cli(self.root, "--fix")
        # The escape existed before the fix, so this run still exits 1.
        self.assertEqual(proc.returncode, 1)
        self.assertIn("QUARANTINED", proc.stdout)

        # The target outside the root is untouched.
        with open(target, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "outside data\n")

        # The quarantine dir holds the moved link itself.
        moved = os.path.join(self.root, ".linkfence-quarantine", "1-esc")
        self.assertTrue(os.path.islink(moved))
        self.assertEqual(os.readlink(moved), target)

        # A stub text file sits at the original path and names the old target.
        original = os.path.join(self.root, "esc")
        self.assertFalse(os.path.islink(original))
        self.assertTrue(os.path.isfile(original))
        with open(original, "r", encoding="utf-8") as fh:
            stub = fh.read()
        self.assertIn(target, stub)
        self.assertIn("linkfence", stub)
        self.assertEqual(len(stub.splitlines()), 2)

        # A second run is clean.
        again = self.run_cli(self.root)
        self.assertEqual(again.returncode, 0)
        self.assertIn("0 escaping", again.stdout)

    def test_fix_leaves_dangling_links_and_loops_alone(self):
        self.link("gone", os.path.join("..", "no-such-outside-file"))
        self.link("a", "b")
        self.link("b", "a")
        proc = self.run_cli(self.root, "--fix")
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn("QUARANTINED", proc.stdout)
        for name in ("gone", "a", "b"):
            self.assertTrue(os.path.islink(os.path.join(self.root, name)), name)
            self.assertIn(name, proc.stdout)
        self.assertEqual(os.readlink(os.path.join(self.root, "gone")),
                         os.path.join("..", "no-such-outside-file"))
        self.assertFalse(os.path.exists(os.path.join(self.root, ".linkfence-quarantine")))

        # Still reported on a second run.
        again = self.run_cli(self.root)
        self.assertEqual(again.returncode, 1)
        self.assertIn("MEDIUM", again.stdout)

    def test_fix_with_json_keeps_stdout_valid_json(self):
        self.link("esc", os.path.join(self.outside, "secret.txt"))
        proc = self.run_cli(self.root, "--json", "--fix")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual([f["link"] for f in report["findings"]], ["esc"])
        self.assertNotIn("QUARANTINED", proc.stdout)
        self.assertIn("QUARANTINED", proc.stderr)
        self.assertTrue(os.path.islink(
            os.path.join(self.root, ".linkfence-quarantine", "1-esc")))


class TestGitDirSkip(FenceCase):
    def test_link_inside_dot_git_is_skipped_by_default(self):
        self.link(os.path.join(".git", "hooks", "pre-commit"),
                  os.path.join(self.outside, "secret.txt"))
        proc, report = self.run_json()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["counts"]["scanned"], 0)

        proc, report = self.run_json("--no-skip")
        self.assertEqual(proc.returncode, 1)
        self.assertEqual([f["link"] for f in report["findings"]],
                         [os.path.join(".git", "hooks", "pre-commit")])


class TestExitThreshold(FenceCase):
    def test_exit_one_with_findings_at_default_threshold(self):
        self.link("esc", os.path.join(self.outside, "secret.txt"))
        proc = self.run_cli(self.root)
        self.assertEqual(proc.returncode, 1)

    def test_exit_zero_when_only_low_findings_without_strict(self):
        self.link("gone_in", "no-such-file-here")
        proc, report = self.run_json()
        self.assertEqual([f["severity"] for f in report["findings"]], ["LOW"])
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(self.run_cli(self.root).returncode, 0)
        self.assertEqual(self.run_cli(self.root, "--strict").returncode, 1)


if __name__ == "__main__":
    unittest.main()
