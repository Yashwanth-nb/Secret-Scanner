#!/usr/bin/env python3
"""secretscan: find leaked secrets in staged changes or full git history.

Usage:
  secretscan.py staged         scan staged changes (used by the pre-commit hook)
  secretscan.py history        scan every commit on every branch
  secretscan.py install-hook   install pre-commit hook for this repo
  secretscan.py install-hook --global   ...for every repo on this machine

Suppress a false positive by adding `nosecret` in a comment on that line.
Exit code is 1 if anything is found, which blocks the commit in the hook.
"""
import argparse
import math
import os
import re
import stat
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass

# Known secret formats: name -> compiled regex
PATTERNS = {
    "AWS access key ID": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "Slack token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    "Stripe live key": re.compile(r"\b[sr]k_live_[0-9A-Za-z]{24,}\b"),
    "Private key block": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    "JWT": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
}

# Entropy check: only on lines that look like they assign a secret
KEYWORDS = re.compile(r"(key|secret|token|passw|pwd|credential|auth)", re.I)
CANDIDATE = re.compile(r"[A-Za-z0-9+/=_\-]{20,}")
ENTROPY_THRESHOLD = 4.3  # tune: lower = more findings, more false positives

# Files that are rarely worth scanning
SKIP_SUFFIXES = (".lock", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".min.js", ".svg")


@dataclass
class Finding:
    commit: str
    path: str
    line_no: int
    rule: str
    secret: str


def shannon_entropy(s: str) -> float:
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def redact(secret: str) -> str:
    """Never print the full secret: that would create a new leak in logs."""
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}{'*' * 8}{secret[-2:]}"


def scan_line(text: str):
    """Yield (rule, secret) for every suspicious thing in one line."""
    if "nosecret" in text:
        return
    seen = set()
    for rule, rx in PATTERNS.items():
        for m in rx.finditer(text):
            seen.add(m.group(0))
            yield rule, m.group(0)
    if KEYWORDS.search(text):
        for m in CANDIDATE.finditer(text):
            tok = m.group(0)
            if tok in seen or tok.startswith(("http", "/")):
                continue
            if shannon_entropy(tok) >= ENTROPY_THRESHOLD:
                yield "High-entropy string", tok


def parse_diff(lines):
    """Walk a unified diff (-U0) and yield (commit, path, line_no, added_text)."""
    commit, path, line_no = "staged", "", 0
    for raw in lines:
        line = raw.rstrip("\n")
        if line.startswith("commit:"):
            commit = line[7:15]
        elif line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("@@"):
            m = re.search(r"\+(\d+)", line)
            line_no = int(m.group(1)) if m else 0
        elif line.startswith("+") and not line.startswith("+++"):
            if path and not path.endswith(SKIP_SUFFIXES):
                yield commit, path, line_no, line[1:]
            line_no += 1


def run_git(args):
    proc = subprocess.Popen(
        ["git", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace",
    )
    for line in proc.stdout:
        yield line
    proc.wait()
    if proc.returncode != 0:
        sys.exit(f"git {' '.join(args)} failed: {proc.stderr.read().strip()}")


def scan(diff_lines):
    findings = []
    for commit, path, line_no, text in parse_diff(diff_lines):
        for rule, secret in scan_line(text):
            findings.append(Finding(commit, path, line_no, rule, secret))
    return findings


def report(findings, mode):
    if not findings:
        print("secretscan: no secrets found.")
        return 0
    print(f"secretscan: {len(findings)} possible secret(s) found:\n")
    for f in findings:
        where = f"{f.path}:{f.line_no}"
        prefix = f"[{f.commit}] " if mode == "history" else ""
        print(f"  {prefix}{where}  {f.rule}  {redact(f.secret)}")
    print("\nIf a secret is real, rotate/revoke it FIRST; removing it from git is not enough.")
    print("False positive? Add 'nosecret' in a comment on that line.")
    return 1


HOOK = """#!/bin/sh
# Installed by secretscan
"{python}" "{script}" staged || exit 1
# Global hooks replace per-repo hooks, so run the repo's own pre-commit too
local_hook="$(git rev-parse --git-common-dir)/hooks/pre-commit"
if [ -x "$local_hook" ]; then
  exec "$local_hook" "$@"
fi
"""


def write_hook(directory):
    os.makedirs(directory, exist_ok=True)
    hook_path = os.path.join(directory, "pre-commit")
    if os.path.exists(hook_path):
        with open(hook_path) as fh:
            if "Installed by secretscan" not in fh.read():
                sys.exit(f"{hook_path} exists and isn't ours; not overwriting it.")
    with open(hook_path, "w") as fh:
        fh.write(HOOK.format(python=sys.executable, script=os.path.abspath(__file__)))
    os.chmod(hook_path, os.stat(hook_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path


def install_hook(global_):
    if global_:
        directory = os.path.expanduser("~/.config/secretscan/hooks")
        existing = subprocess.run(["git", "config", "--global", "core.hooksPath"],
                                  capture_output=True, text=True).stdout.strip()
        if existing and os.path.abspath(os.path.expanduser(existing)) != directory:
            sys.exit(f"core.hooksPath is already set to {existing}; not changing it.")
        path = write_hook(directory)
        subprocess.check_call(["git", "config", "--global", "core.hooksPath", directory])
        print(f"Installed global hook at {path}\nEvery repo on this machine is now checked on commit.")
    else:
        hooks_dir = subprocess.check_output(
            ["git", "rev-parse", "--git-path", "hooks"], text=True).strip()
        print(f"Installed hook at {write_hook(hooks_dir)}")


def uninstall_global():
    subprocess.call(["git", "config", "--global", "--unset", "core.hooksPath"])
    print("Global hook disabled (core.hooksPath unset).")


def main():
    ap = argparse.ArgumentParser(description="Scan git changes for leaked secrets.")
    ap.add_argument("mode", choices=["staged", "history", "install-hook", "uninstall-hook"])
    ap.add_argument("--global", dest="global_", action="store_true",
                    help="with install-hook/uninstall-hook: apply to every repo")
    args = ap.parse_args()

    if args.mode == "install-hook":
        install_hook(args.global_)
        return 0
    if args.mode == "uninstall-hook":
        uninstall_global()
        return 0
    if args.mode == "staged":
        diff = run_git(["diff", "--cached", "-U0", "--no-color", "--diff-filter=ACM"])
    else:
        diff = run_git(["log", "-p", "--all", "-U0", "--no-color", "--format=commit:%H"])
    return report(scan(diff), args.mode)


if __name__ == "__main__":
    sys.exit(main())
