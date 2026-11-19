#!/usr/bin/env python3
"""linkfence: audit a directory tree for symlinks that escape its boundary.

Stdlib only, no network. POSIX scope. Part 1: scan, classify, report.
"""

import argparse
import errno
import json
import os
import subprocess
import sys

SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
RANK = {name: i for i, name in enumerate(SEVERITIES)}

DEFAULT_SKIP = frozenset(
    [".git", "node_modules", "__pycache__", ".venv", "venv", "target", "dist", "build"]
)

ALLOW_NAME = ".linkfence-allow"
QUARANTINE_NAME = ".linkfence-quarantine"

CRED_DIRS = (".ssh", ".aws", ".gnupg", os.path.join(".config", "gcloud"), ".kube", ".docker")


def is_inside(path, root):
    """True if path is root itself or lies below it (both already canonical)."""
    if path == root:
        return True
    prefix = root if root.endswith(os.sep) else root + os.sep
    return path.startswith(prefix)


def home_dirs():
    """Return the set of plausible canonical home paths."""
    home = os.path.expanduser("~")
    return {home, os.path.realpath(home)}


def credential_dir_for(target):
    """Return the credential dir name (like '~/.ssh') that holds target, or None."""
    for home in sorted(home_dirs()):
        for rel in CRED_DIRS:
            for base in {os.path.join(home, rel), os.path.realpath(os.path.join(home, rel))}:
                if is_inside(target, base):
                    return "~/" + rel
    return None


def has_git_component(target):
    return ".git" in target.split(os.sep)


def inside_git_repo(target):
    """True if a .git dir or file exists at or above target, up to HOME."""
    homes = home_dirs()
    cur = target if os.path.isdir(target) else os.path.dirname(target)
    while True:
        if os.path.lexists(os.path.join(cur, ".git")):
            return True
        if cur in homes:
            return False
        parent = os.path.dirname(cur)
        if parent == cur:
            return False
        cur = parent


def classify_escape(target):
    """Return (severity, reason) for a live link whose target is outside root."""
    cred = credential_dir_for(target)
    if cred:
        return "CRITICAL", "target under " + cred
    if has_git_component(target):
        return "CRITICAL", "target inside a .git directory"
    if inside_git_repo(target):
        return "CRITICAL", "target inside another git repository"
    return "HIGH", "target outside root"


def classify_link(path, root):
    """Classify one symlink. Returns (kind, severity, target, reason).

    kind is one of 'inside', 'escape', 'dangling', 'loop'. severity and reason
    are None for 'inside'.
    """
    try:
        raw = os.readlink(path)
    except OSError:
        raw = "?"
    try:
        os.stat(path)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return "loop", "MEDIUM", raw, "symlink loop"
        if os.path.isabs(raw):
            lexical = os.path.normpath(raw)
        else:
            lexical = os.path.normpath(os.path.join(os.path.dirname(path), raw))
        if is_inside(lexical, root):
            return "dangling", "LOW", raw, "dangling, target does not exist"
        return "dangling", "MEDIUM", raw, "dangling, would escape root"
    try:
        target = os.path.realpath(path)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return "loop", "MEDIUM", raw, "symlink loop"
        return "dangling", "LOW", raw, "dangling, target does not exist"
    if is_inside(target, root):
        return "inside", None, target, None
    severity, reason = classify_escape(target)
    return "escape", severity, target, reason


def load_allowlist(path):
    """Read an allowlist file into a set of normalized relative paths."""
    allowed = set()
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return allowed
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        allowed.add(os.path.normpath(line))
    return allowed


def git_tracked_symlinks(root):
    """Return the set of root-relative paths of git-tracked symlinks (mode 120000).

    Empty if there is no .git directory, git is missing, or the command fails.
    """
    if not os.path.isdir(os.path.join(root, ".git")):
        return set()
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-s", "-z"],
            cwd=root,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return set()
    if proc.returncode != 0:
        return set()
    tracked = set()
    for entry in proc.stdout.split(b"\0"):
        meta, sep, path = entry.partition(b"\t")
        if not sep or not meta.startswith(b"120000"):
            continue
        tracked.add(os.path.normpath(os.fsdecode(path)))
    return tracked


def quarantine_link(root, finding):
    """Move one symlink into the quarantine dir and leave a stub file behind.

    Raises OSError on failure. Never follows the link or touches its target.
    """
    path = os.path.join(root, finding["link"])
    qdir = os.path.join(root, QUARANTINE_NAME)
    os.makedirs(qdir, exist_ok=True)
    base = os.path.basename(finding["link"])
    n = 1
    while os.path.lexists(os.path.join(qdir, "%d-%s" % (n, base))):
        n += 1
    dest = os.path.join(qdir, "%d-%s" % (n, base))
    os.rename(path, dest)
    try:
        with open(path, "x", encoding="utf-8") as fh:
            fh.write("linkfence quarantined this symlink\n")
            fh.write("original target: %s\n" % finding["target"])
    except OSError:
        try:
            os.rename(dest, path)
        except OSError:
            pass
        raise


def apply_fix(root, findings, out):
    """Quarantine every escaping HIGH or CRITICAL finding (dangling and loops never reach here)."""
    for f in findings:
        if f["severity"] not in ("HIGH", "CRITICAL"):
            continue
        try:
            quarantine_link(root, f)
        except OSError as exc:
            sys.stderr.write("FAILED TO QUARANTINE %s: %s\n" % (f["link"], exc))
            continue
        out.write("QUARANTINED %s -> %s\n" % (f["link"], f["target"]))


def new_counts():
    return {
        "scanned": 0,
        "inside": 0,
        "allowed": 0,
        "escaping": 0,
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }


def scan(root, allowed=None, use_skip=True):
    """Walk root and classify every symlink.

    Returns (findings, counts, tracked) where tracked lists git-tracked
    in-root symlinks (informational, never findings).
    """
    allowed = allowed or set()
    findings = []
    counts = new_counts()
    tracked = []
    tracked_set = git_tracked_symlinks(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        names = [(n, True) for n in dirnames] + [(n, False) for n in filenames]
        for name, _is_dir in names:
            path = os.path.join(dirpath, name)
            if not os.path.islink(path):
                continue
            rel = os.path.relpath(path, root)
            if rel in allowed:
                counts["allowed"] += 1
                continue
            counts["scanned"] += 1
            kind, severity, target, reason = classify_link(path, root)
            is_tracked = rel in tracked_set
            if kind == "inside":
                counts["inside"] += 1
                if is_tracked:
                    tracked.append({"link": rel, "target": target})
                continue
            if kind == "escape":
                counts["escaping"] += 1
                if is_tracked:
                    severity = "CRITICAL"
                    reason = "git-tracked symlink escapes root"
            counts[severity.lower()] += 1
            findings.append(
                {
                    "severity": severity,
                    "link": rel,
                    "target": target,
                    "reason": reason,
                    "tracked": is_tracked,
                }
            )
        # The quarantine dir holds already-handled links; never rescan it.
        dirnames[:] = [
            d
            for d in dirnames
            if not (d == QUARANTINE_NAME and dirpath == root)
        ]
        if use_skip:
            # Symlinked dirs are never descended anyway; only prune real dirs.
            dirnames[:] = [
                d
                for d in dirnames
                if d not in DEFAULT_SKIP or os.path.islink(os.path.join(dirpath, d))
            ]
    findings.sort(key=lambda f: (-RANK[f["severity"]], f["link"]))
    tracked.sort(key=lambda t: t["link"])
    return findings, counts, tracked


def summary_line(counts):
    return (
        "%d links scanned, %d escaping, %d critical, %d high, %d medium, %d low"
        % (
            counts["scanned"],
            counts["escaping"],
            counts["critical"],
            counts["high"],
            counts["medium"],
            counts["low"],
        )
    )


def build_parser():
    parser = argparse.ArgumentParser(
        prog="linkfence",
        description="Audit a directory tree for symlinks that escape its boundary.",
    )
    parser.add_argument("path", nargs="?", default=".", metavar="PATH",
                        help="directory to scan (default: current directory)")
    parser.add_argument("--fix", action="store_true",
                        help="quarantine escaping HIGH/CRITICAL symlinks into .linkfence-quarantine/")
    parser.add_argument("--json", action="store_true", help="print a JSON report")
    parser.add_argument("--strict", action="store_true",
                        help="lower the exit threshold from MEDIUM to LOW")
    parser.add_argument("--quiet", action="store_true",
                        help="print only the summary line (or JSON with --json)")
    parser.add_argument("--allow-file", metavar="FILE", default=None,
                        help="allowlist file (default: <root>/.linkfence-allow)")
    parser.add_argument("--no-skip", action="store_true",
                        help="do not skip .git, node_modules, build dirs and similar")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)

    if not os.path.isdir(args.path):
        sys.stderr.write("linkfence: not a directory: %s\n" % args.path)
        return 2
    root = os.path.realpath(args.path)
    if not os.access(root, os.R_OK | os.X_OK):
        sys.stderr.write("linkfence: cannot read directory: %s\n" % args.path)
        return 2

    allow_path = args.allow_file or os.path.join(root, ALLOW_NAME)
    allowed = load_allowlist(allow_path)

    findings, counts, tracked = scan(root, allowed, use_skip=not args.no_skip)

    if args.fix:
        # Keep stdout valid JSON when --json is set.
        apply_fix(root, findings, sys.stderr if args.json else sys.stdout)

    if args.json:
        report = {
            "root": root,
            "counts": counts,
            "findings": findings,
            "tracked": tracked,
        }
        print(json.dumps(report, indent=2))
    else:
        if not args.quiet:
            for f in findings:
                print("%s  %s -> %s  (%s)" % (f["severity"], f["link"], f["target"], f["reason"]))
            if tracked:
                print("Tracked symlinks (in-root):")
                for t in tracked:
                    print("  %s -> %s" % (t["link"], t["target"]))
        print(summary_line(counts))

    threshold = RANK["LOW"] if args.strict else RANK["MEDIUM"]
    if any(RANK[f["severity"]] >= threshold for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
