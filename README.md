# linkfence

Audit a directory tree for symlinks that point outside it, before an AI coding agent walks on them.

Single-file, stdlib-only Python CLI. No network, no LLM. 22 tests, all passing.

## The pain

An AI coding agent follows a symlink out of the project and deletes or overwrites real files on the other side. The agent thinks it is cleaning up inside the repo. The filesystem sees a path that leads somewhere else entirely.

Dated evidence (all verified Nov 18, 2026):

- Nov 15, 2026: a developer lost 49 files when Claude deleted and moved files through a symlink to a shared settings folder inside the project. The files were real and lived outside it. Write-up: https://hisashi.space/blog/claude-deleted-files/
- Sep 27, 2026: a subagent followed 614 Windows junctions and deleted 48,218 files.
- Mar 19, 2026: an NTFS junction wipe of about 165 GB / 1.59M files (GitHub issue #36339).
- Jul 8, 2026: Wiz disclosed GhostApproval across six AI coding agents (CVE-2026-12958 for Amazon Q, CVE-2026-50549 for Cursor).
- Oct 29, 2026: CVE-2026-122235 in the Jan agent.

No dedicated tool audits a tree for links escaping its boundary. `find -type l` lists links, but it is manual and it resolves nothing: you still have to work out by hand where each one lands and whether that is inside the project.

linkfence does that step. It resolves every symlink, checks whether the real target is inside the root, and ranks the ones that are not.

## Install

It is one file. Copy it somewhere on your PATH:

```
cp linkfence.py ~/.local/bin/linkfence
chmod +x ~/.local/bin/linkfence
```

Or run it in place with `python3 linkfence.py`. Needs Python 3 and nothing else. `git` is used only if present, to spot tracked symlinks.

## Usage

```
linkfence [PATH] [--fix] [--json] [--strict] [--quiet] [--allow-file FILE] [--no-skip]
```

| Flag | Meaning |
| --- | --- |
| `PATH` | Directory to scan. Defaults to the current directory. Resolved to its canonical path. |
| `--fix` | Quarantine escaping HIGH and CRITICAL links (see below). |
| `--json` | Print a JSON object: root, counts, findings (severity, link, target, reason, tracked), and tracked list. |
| `--strict` | Lower the exit threshold from MEDIUM to LOW. |
| `--quiet` | Print only the summary line (or only the JSON object with `--json`). |
| `--allow-file FILE` | Use FILE as the allowlist instead of `<root>/.linkfence-allow`. |
| `--no-skip` | Also scan `.git`, `node_modules`, `__pycache__`, `.venv`, `venv`, `target`, `dist`, `build`, which are skipped by default. |

The walk never follows a symlinked directory. The link itself is the finding, and linkfence does not descend into it.

### Severity

| Level | Meaning |
| --- | --- |
| CRITICAL | Target is under a credential dir (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gcloud`, `~/.kube`, `~/.docker`), has a `.git` component, or sits inside another git repository. Also any git-tracked symlink that escapes. |
| HIGH | Target is outside the root. |
| MEDIUM | Dangling link whose target would escape the root, or a link loop. |
| LOW | Dangling link whose target would stay inside the root. |

Links that resolve inside the root are counted but are not findings. Git-tracked symlinks that stay in-root are listed in their own informational section.

### Exit codes

- `0`: no findings at or above the threshold
- `1`: findings at or above the threshold
- `2`: usage error (bad path, unreadable root, bad flag)

The default threshold is MEDIUM. `--strict` lowers it to LOW.

### Allowlist

Put a `.linkfence-allow` file in the root. One relative link path per line. Lines starting with `#` and blank lines are ignored. A listed link is skipped entirely. A missing file is fine. `--allow-file FILE` points at a different file.

```
# shared docs are intentional
docs
```

### What --fix does

For each escaping HIGH or CRITICAL finding, `--fix` moves only the link itself into `.linkfence-quarantine/` as `<n>-<basename>`, and leaves a two-line stub text file at the original path (the original target, and a note that linkfence quarantined it). It never follows the link and never touches the target. Dangling links and loops are reported only, never fixed.

The run that fixes still reports the findings and exits 1, since the escape existed. A second run exits 0.

## Live demo

`demo/` holds `app.py`, an in-root link `ok` to `app.py`, a link `docs` to shared docs outside the project, and a link `keys` to `~/.ssh`.

```
$ python3 linkfence.py /tmp/fence-demo/demo
CRITICAL  keys -> /tmp/fence-demo/home/.ssh  (target under ~/.ssh)
HIGH  docs -> /tmp/fence-demo/shared/docs  (target outside root)
3 links scanned, 2 escaping, 1 critical, 1 high, 0 medium, 0 low
```

Three links scanned, the in-root `ok` passes, and the two escapes are ranked. The run exits 1.

## What it does not do

- Windows junctions are best effort only. Day 1 scope is POSIX.
- It does not sandbox the agent or block commands. That is blastradius.
- It does not checkpoint state. That is premise.
- It audits links, it does not watch them continuously. There is no daemon mode.

linkfence checks the ground the agent walks on. Run it before the tools that simulate commands or snapshot state.

## Hook wiring

Quickest form, a one-liner before an agent session:

```
linkfence . --strict
```

The exit code makes it a gate: 0 means clean, 1 means a link escapes, 2 means you called it wrong. In a shell script or CI step, `linkfence . --strict && start-agent` refuses to start the session when something escapes.

To run it as a Claude Code PreToolUse hook, point a hook command at it in `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Edit|Write",
        "hooks": [
          { "type": "command", "command": "linkfence \"$CLAUDE_PROJECT_DIR\" --strict --quiet || exit 2" }
        ]
      }
    ]
  }
}
```

Claude Code treats exit code 2 from a PreToolUse hook as a block, while other non-zero codes only log an error, so the `|| exit 2` turns any finding into a hard stop. Allowlist links you intend to keep in `.linkfence-allow` so the hook stays quiet on a known-good tree.
