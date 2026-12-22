# secretscan

A small, dependency-free tool that finds leaked secrets (API keys, tokens, private keys) in your Git changes and **blocks the commit** before they reach your repository.

Accidentally committed credentials are one of the most common causes of real-world breaches. Once a key is pushed, it can be scraped within minutes, so the best place to catch it is *before* the commit exists.

## Features

- **Pre-commit protection:** scans staged changes and aborts the commit if anything suspicious is found.
- **History scanning:** audits every commit on every branch for secrets that were committed in the past.
- **Two detection layers:** precise regex rules for known formats, plus Shannon-entropy analysis for random-looking strings.
- **Safe output:** findings are redacted (`AKIA********LE`), so the scanner never writes full secrets to your terminal or CI logs.
- **Added lines only:** only newly added lines are scanned, giving accurate line numbers and fewer false alarms.
- **Install once, protect everything:** optional global hook covers every repository on your machine.
- **Zero dependencies:** one Python file, standard library only.

## Requirements

- Python 3.8 or newer
- Git

## Installation

### Option A: install as a command (recommended)

From the project folder:

```bash
pip install .
secretscan --help
```

### Option B: run the script directly

No installation needed:

```bash
python3 secretscan.py --help
```

> If you use Option B with a hook, don't move or delete `secretscan.py` afterwards, because the hook stores the path to it.

## Quick start

Protect a single repository:

```bash
cd your-repo
secretscan install-hook
```

Protect **every** repository on your machine:

```bash
secretscan install-hook --global
```

Now try committing a fake key:

```bash
echo 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"' > test.py
git add test.py
git commit -m "test"      # blocked
```

You should see something like:

```
secretscan: 1 possible secret(s) found:

  test.py:1  AWS access key ID  AKIA********LE
```

## Usage

```
secretscan staged                  scan staged changes (what the hook runs)
secretscan history                 scan every commit on every branch
secretscan install-hook            install a pre-commit hook in the current repo
secretscan install-hook --global   install a hook for every repo on this machine
secretscan uninstall-hook --global remove the global hook
```

(If you didn't install the package, replace `secretscan` with `python3 secretscan.py`.)

### Exit codes

| Code | Meaning |
|------|---------|
| `0`  | No secrets found |
| `1`  | One or more possible secrets found (this is what blocks a commit) |

### Example: history scan output

```
secretscan: 2 possible secret(s) found:

  [b87a0076] config.py:1  AWS access key ID  AKIA********LE
  [b87a0076] config.py:2  High-entropy string  q8Zr********eU
```

Each line shows the short commit hash, file and line number, the rule that matched, and the redacted value.

## What it detects

### Pattern rules

| Rule | Matches |
|------|---------|
| AWS access key ID | `AKIA…` / `ASIA…` followed by 16 uppercase letters or digits |
| GitHub token | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` tokens |
| Slack token | `xoxb-`, `xoxa-`, `xoxp-`, `xoxr-`, `xoxs-` tokens |
| Google API key | `AIza…` followed by 35 characters |
| Stripe live key | `sk_live_…` and `rk_live_…` |
| Private key block | `-----BEGIN [RSA/EC/DSA/OPENSSH] PRIVATE KEY-----` |
| JWT | Three base64url segments starting with `eyJ` |

### Entropy check

Secrets that match no known format (database passwords, custom tokens) are often long random strings. For lines containing a keyword such as `key`, `secret`, `token`, `passw`, `pwd`, `credential` or `auth`, the scanner looks at every token of 20+ characters and flags those with a Shannon entropy of **4.3 bits per character or higher**.

Restricting this check to keyword lines keeps false positives manageable. If you see too many, raise `ENTROPY_THRESHOLD` in `secretscan.py`; if you miss real secrets, lower it.

### Skipped files

Lines in these file types are ignored: `.lock`, `.png`, `.jpg`, `.jpeg`, `.gif`, `.pdf`, `.zip`, `.min.js`, `.svg`.

## Handling false positives

Add `nosecret` anywhere on the line, usually in a comment:

```python
EXAMPLE_KEY = "AKIAIOSFODNN7EXAMPLE"  # nosecret
```

Lines containing `nosecret` are skipped. Use this sparingly, and only for values you're sure are not real (test fixtures, documentation examples).

## How it works

1. **Collect changes.**
   `staged` runs `git diff --cached -U0`, and `history` runs `git log -p --all -U0`. Both produce unified diffs, so one parser handles them.
2. **Parse the diff.**
   The parser tracks the current file from `+++ b/<path>` lines and the line number from `@@ … +N @@` hunk headers, and yields only added lines.
3. **Scan each line.**
   Every line is checked against the regex rules, then (if it contains a keyword) against the entropy check.
4. **Report and exit.**
   Findings are printed with the value redacted. The process exits with `1` if there were any, which makes git abort the commit.

The hook itself is a short shell script that runs `secretscan.py staged` and exits non-zero on failure.

## Hook details

### Per-repository hook

`secretscan install-hook` writes `.git/hooks/pre-commit`. It will not overwrite a pre-commit hook it didn't create.

To remove it, delete `.git/hooks/pre-commit`.

### Global hook

`secretscan install-hook --global`:

- writes the hook to `~/.config/secretscan/hooks/pre-commit`
- sets `git config --global core.hooksPath` to that folder

Because `core.hooksPath` replaces each repo's own `.git/hooks`, the generated hook runs the scan first and then **hands control to the repo's own `pre-commit` hook** if one exists, so existing hooks keep working.

If `core.hooksPath` is already set to something else, the installer stops rather than change it.

To turn it off:

```bash
secretscan uninstall-hook --global
```

This unsets `core.hooksPath`. The hook file is left in place, and you can delete `~/.config/secretscan/` if you want it gone.

## Using with the `pre-commit` framework

If your team uses [pre-commit](https://pre-commit.com), add this to `.pre-commit-config.yaml` (after publishing the project to a Git host):

```yaml
repos:
  - repo: https://github.com/<you>/secretscan
    rev: v0.1.0
    hooks:
      - id: secretscan
```

Then run `pre-commit install`. The hook definition lives in `.pre-commit-hooks.yaml`.

## Using in CI

Hooks can be skipped, so run the same scan in CI as a backstop. Example GitHub Actions workflow:

```yaml
name: secretscan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0        # full history
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install .
      - run: secretscan history
```

## If a real secret is found

1. **Revoke or rotate it immediately.** Treat it as compromised, even if the repo is private.
2. Remove it from the code and load it from an environment variable or secrets manager instead.
3. Optionally remove it from history with a tool like [`git filter-repo`](https://github.com/newren/git-filter-repo). This is cleanup only, and it does **not** make a leaked key safe, because anyone may already have copied it.

## Limitations

- **Hooks can be bypassed** with `git commit --no-verify`, and they only exist on machines where they're installed. Use CI as a second line of defense.
- **Entropy detection is heuristic.** It can produce false positives (hashes, IDs) and can miss short or low-entropy secrets.
- **Text diffs only.** Secrets inside binary files, archives, or encoded blobs are not detected.
- **Limited rule set.** Only the formats in the table above are recognised. Tools such as [gitleaks](https://github.com/gitleaks/gitleaks) and [trufflehog](https://github.com/trufflesecurity/trufflehog) cover far more services, and running one alongside this tool is a good way to see what it misses.
- **Added lines only.** It doesn't scan files that are already in the working tree but were never changed.

## Testing safely

Use **fake secrets only**. Well-known dummy values include:

- `AKIAIOSFODNN7EXAMPLE` (AWS's documented example key)
- A random string you generate yourself, in the right format

Never commit a real credential to test the scanner. A good way to test is to create a temporary repo, add a file with a fake key, and confirm that both `secretscan staged` and `secretscan history` flag it and exit with code `1`.

## Troubleshooting

**The commit isn't being blocked.**
Check that the hook exists and is executable (`ls -l .git/hooks/pre-commit`). For the global hook, run `git config --global core.hooksPath` and confirm it points to `~/.config/secretscan/hooks`. Also check that you didn't commit with `--no-verify`.

**"core.hooksPath is already set".**
Another tool manages your hooks. Call `secretscan staged` from inside that tool's pre-commit hook instead.

**"pre-commit exists and isn't ours".**
You already have a hook in this repo. Add a line that runs `secretscan staged || exit 1` to it.

**Too many false positives.**
Raise `ENTROPY_THRESHOLD`, or mark known-safe lines with `nosecret`.

**`secretscan: command not found`.**
The pip scripts folder may not be on your `PATH`. Run `python3 -m pip show -f secretscan` to find it, or use `python3 secretscan.py` instead.

## Roadmap ideas

- Baseline file for known, accepted findings
- Path ignore file (e.g. `.secretscanignore`) for test fixtures
- JSON output for tooling
- More rules (Azure, GCP service accounts, Twilio, SendGrid, database URLs)
- Automated tests with generated fake secrets
- VS Code extension showing findings inline as you type

## Security note

This tool reduces the chance of leaking secrets but cannot guarantee it. Combine it with good habits: keep secrets out of source code, use a secrets manager, rotate keys regularly, and give each key the minimum permissions it needs.

## License

Choose a license before publishing (MIT is a common, permissive choice) and add a `LICENSE` file.
