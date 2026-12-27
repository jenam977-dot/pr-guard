# PR Guard

**Scan your GitHub Actions workflows for the PR/CI security mistakes that
leak secrets — and check for duplicate PRs before you open yours.**

AI agents now open pull requests faster than maintainers can review them,
and the dangerous workflow patterns are always the same: a
`pull_request_target` workflow that checks out fork code next to your
secrets, a PR title interpolated into a shell command, a third-party
action pinned to `@main` that can change under you overnight. PR Guard
finds those in one command, explains each in plain English, and tells you
the fix.

Zero dependencies. Python 3.10+. No token needed.

## Install

```bash
pip install actions-pr-guard
# or without a permanent install: pipx run --spec actions-pr-guard pr-guard --help
```

## Scan a repo

```bash
pr-guard scan .                  # scan .github/workflows/ in this repo
pr-guard scan path/to/repo
pr-guard scan .github/workflows/ci.yml
pr-guard scan . --format markdown   # paste into a PR or issue
pr-guard scan . --format json
pr-guard scan . --strict            # CI gate: fail on medium or worse
```

Example output against the deliberately vulnerable workflow in
[`examples/`](examples/):

```text
$ pr-guard scan examples/vulnerable-workflow.yml
PR Guard: 6 finding(s) in 1 workflow file(s)

[CRITICAL] PG001 examples/vulnerable-workflow.yml:11
  pull_request_target checks out the pull request head: untrusted fork
  code can run with access to repository secrets
  Fix: Do not check out the PR head in pull_request_target. ...
[HIGH] PG006 examples/vulnerable-workflow.yml:15
  PR/issue text is interpolated directly into a shell command
  (script injection): a crafted title or branch name can execute
  arbitrary commands
  Fix: Pass the value through an env: variable and quote it, ...
```

## Check for a duplicate PR before opening yours

Duplicate PRs waste maintainer time and get closed. Check first — no
token required (set `GITHUB_TOKEN` only to raise the API rate limit):

```bash
pr-guard dup owner/repo --title "Fix separatorcase duplicating a trailing separator"
```

```text
1 likely duplicate(s) in owner/repo:
  #12 (86% similar) Fix separatorcase duplicating a trailing separator
    https://github.com/owner/repo/pull/12 by @alice
```

## Rules

| Rule | Severity | What it catches |
|---|---|---|
| PG001 | critical | `pull_request_target` + checkout of PR head (the "pwn request": fork code runs beside your secrets) |
| PG002 | high | `pull_request_target` workflow using secrets |
| PG003 | high | `workflow_run` touching secrets or downloaded artifacts from the triggering run |
| PG004 | medium/high/low | Missing `permissions:` block, `write-all`, or write scopes to confirm |
| PG005 | medium/low | Actions pinned to a branch/tag instead of a full commit SHA; unpinned docker actions |
| PG006 | high | Script injection: PR/issue title, body, or branch name interpolated into `run:` |
| PG007 | low | Secret interpolated directly into a `run:` command instead of `env:` |
| PG008 | medium | `curl ... \| bash` style download-and-execute |
| PG009 | low | `actions/checkout` leaving the token in git config under `pull_request_target` |
| PG010 | high | Self-hosted runner taking pull request jobs |

## Exit codes (CI-friendly)

| Code | Meaning |
|---|---|
| 0 | Clean, or no likely duplicates |
| 1 | Finding at/above `--fail-on` severity (default `high`; `--strict` = medium), or likely duplicate found |
| 2 | Usage or runtime error (path not found, API rate limit, ...) |

Use it as a gate in your own CI — as a GitHub Action:

```yaml
- uses: actions/checkout@v4
- uses: jenam977-dot/pr-guard@v0.2.0
  with:
    fail-on: medium   # low | medium | high (default) | critical
```

Or directly:

```yaml
- run: pipx run --spec actions-pr-guard pr-guard scan . --strict
```

PR Guard scans its own workflows in CI (dogfooding).

## How it works

Line-based heuristics, no YAML parser, no dependencies — workflow files
are small and the dangerous patterns are visible directly. That keeps it
fast and runnable anywhere, at the cost of not understanding exotic YAML
(anchors, generated workflows). Treat it as a first-pass guard, not a
proof of safety. The duplicate check compares your planned title against
open PR titles via the public GitHub API (token overlap + string
similarity); it never prints your token.

## Contributing

Issues and pull requests are welcome. Please include a minimal reproduction
(input file or scenario) for bugs, and a failing test for behaviour changes.

```bash
pip install -e . pytest
python -m pytest -q
```

Keep changes small and deterministic: no network calls in tests, no new
runtime dependencies without discussion, and never print secret values in
reports or test output.

## License

MIT — see [LICENSE](LICENSE).
