"""PR Guard core: scan GitHub Actions workflow YAML for PR/CI security risks.

Zero dependencies. Line-based heuristics on purpose: workflow files are
small, and the dangerous patterns (triggers, secret use, checkout refs,
run-block interpolation) are visible without a full YAML parser. This also
means PR Guard runs anywhere Python 3.10+ runs, including in CI itself.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from pathlib import Path

SEVERITIES = ["low", "medium", "high", "critical"]


def severity_rank(name: str) -> int:
    return SEVERITIES.index(name)


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    message: str
    fix: str

    def to_dict(self) -> dict:
        return asdict(self)


# --- patterns ---------------------------------------------------------------

RE_PR_TARGET = re.compile(r"\bpull_request_target\b")
RE_WORKFLOW_RUN = re.compile(r"\bworkflow_run\b")
RE_PR = re.compile(r"(?<!\w)pull_request(?!_target)\b")
RE_SECRETS = re.compile(r"secrets\.[A-Za-z_][A-Za-z0-9_]*")
RE_HEAD_CHECKOUT = re.compile(
    r"github\.event\.pull_request\.head|github\.head_ref|"
    r"head\.sha|head\.ref|pull_request\.head"
)
RE_USES = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^'\"\s#]+)")
RE_SHA = re.compile(r"^[0-9a-f]{40}$")
RE_PERMISSIONS = re.compile(r"^\s*permissions\s*:")
RE_WRITE_ALL = re.compile(r"permissions\s*:\s*write-all")
RE_WRITE_SCOPE = re.compile(
    r"^\s*(contents|pull-requests|issues|packages|actions|checks|"
    r"statuses|deployments|security-events)\s*:\s*write\b"
)
RE_RUN = re.compile(r"^(\s*)-?\s*run\s*:\s*(.*)$")
RE_INJECTION = re.compile(
    r"\$\{\{\s*github\.(event\.(issue|pull_request|comment|review|"
    r"discussion|commits|head_commit)[^}]*\.(title|body|message|name)|"
    r"head_ref)\b"
)
RE_SECRET_IN_RUN = re.compile(r"\$\{\{\s*secrets\.")
RE_PIPE_SHELL = re.compile(r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b")
RE_SELF_HOSTED = re.compile(r"runs-on\s*:.*self-hosted")
RE_DOWNLOAD_ARTIFACT = re.compile(r"actions/download-artifact")
RE_PERSIST_FALSE = re.compile(r"persist-credentials\s*:\s*false")
RE_CHECKOUT = re.compile(r"actions/checkout@")


def _run_block_lines(lines: list[str]) -> set[int]:
    """Return 0-based indexes of lines that are shell code in run: steps."""
    in_run: set[int] = set()
    block_indent: int | None = None
    for i, line in enumerate(lines):
        m = RE_RUN.match(line)
        if m:
            indent, rest = len(m.group(1)), m.group(2).strip()
            in_run.add(i)
            # `run: |` / `run: >` starts an indented block on following lines
            block_indent = indent if rest in ("|", ">", "|-", ">-", "|+", ">+") else None
            continue
        if block_indent is not None:
            if not line.strip():
                in_run.add(i)
                continue
            indent = len(line) - len(line.lstrip())
            if indent > block_indent:
                in_run.add(i)
            else:
                block_indent = None
    return in_run


def scan_text(text: str, filename: str = "<workflow>") -> list[Finding]:
    lines = text.splitlines()
    findings: list[Finding] = []

    def add(rule, severity, line_no, message, fix):
        findings.append(Finding(rule, severity, filename, line_no, message, fix))

    def first_line(pattern: re.Pattern) -> int | None:
        for i, line in enumerate(lines, 1):
            if pattern.search(line):
                return i
        return None

    pr_target_line = first_line(RE_PR_TARGET)
    workflow_run_line = first_line(RE_WORKFLOW_RUN)
    pr_line = first_line(RE_PR)
    secret_lines = [i for i, l in enumerate(lines, 1) if RE_SECRETS.search(l)]
    head_line = first_line(RE_HEAD_CHECKOUT)
    run_lines = _run_block_lines(lines)

    # PG001/PG002: pull_request_target runs in the base repo context, with
    # secrets available. Checking out the PR head there runs untrusted fork
    # code next to those secrets -- the classic "pwn request".
    if pr_target_line and head_line:
        add(
            "PG001", "critical", head_line,
            "pull_request_target checks out the pull request head: "
            "untrusted fork code can run with access to repository secrets",
            "Do not check out the PR head in pull_request_target. Split "
            "into an unprivileged pull_request workflow plus a separate "
            "privileged step that never executes PR code.",
        )
    elif pr_target_line and secret_lines:
        add(
            "PG002", "high", secret_lines[0],
            "pull_request_target workflow uses secrets: it runs in the "
            "base repository context, so any PR-controlled input it "
            "executes can reach those secrets",
            "Keep secret-bearing steps free of PR-controlled code/input, "
            "or move them behind a maintainer-approved environment.",
        )

    # PG003: workflow_run also runs privileged after an unprivileged run.
    if workflow_run_line and (secret_lines or first_line(RE_DOWNLOAD_ARTIFACT)):
        add(
            "PG003", "high", workflow_run_line,
            "workflow_run workflow touches secrets or downloaded artifacts: "
            "artifacts and refs from the triggering (possibly fork) run "
            "are attacker-controlled",
            "Never execute code or trust file paths/refs from the "
            "triggering run's artifacts; validate everything you read.",
        )

    # PG004: token permissions.
    if not first_line(RE_PERMISSIONS):
        add(
            "PG004", "medium", 1,
            "no permissions block: GITHUB_TOKEN gets the repository "
            "default, which may be write-capable",
            "Add a top-level `permissions: contents: read` and widen "
            "per job only where needed.",
        )
    write_all_line = first_line(RE_WRITE_ALL)
    if write_all_line:
        add(
            "PG004", "high", write_all_line,
            "permissions: write-all gives the token write access to "
            "everything",
            "Replace write-all with the specific scopes the job needs.",
        )
    for i, line in enumerate(lines, 1):
        m = RE_WRITE_SCOPE.match(line)
        if m:
            add(
                "PG004", "low", i,
                f"token scope '{m.group(1)}: write' granted; confirm this "
                "job really needs it",
                "Drop to read unless the job pushes, comments, or "
                "publishes.",
            )

    # PG005: unpinned third-party actions.
    for i, line in enumerate(lines, 1):
        m = RE_USES.match(line)
        if not m:
            continue
        ref = m.group(1)
        if ref.startswith("./") or ref.startswith("../"):
            continue  # local action, reviewed with the repo
        if ref.startswith("docker://"):
            if "@sha256:" not in ref:
                add(
                    "PG005", "medium", i,
                    f"docker action '{ref}' is not pinned by digest",
                    "Pin docker actions as docker://image@sha256:<digest>.",
                )
            continue
        if "@" not in ref:
            add(
                "PG005", "medium", i,
                f"action '{ref}' has no ref pin at all",
                "Pin to a full 40-character commit SHA.",
            )
            continue
        version = ref.rsplit("@", 1)[1]
        if RE_SHA.match(version):
            continue
        severity = "medium" if version in ("main", "master", "latest", "HEAD") else "low"
        add(
            "PG005", severity, i,
            f"action '{ref}' is pinned to '{version}', a mutable ref that "
            "can change under you",
            "Pin to a full 40-character commit SHA and let Dependabot "
            "keep the pin fresh.",
        )

    # PG006/PG007/PG008: shell-step risks.
    for i in sorted(run_lines):
        line = lines[i]
        if RE_INJECTION.search(line):
            add(
                "PG006", "high", i + 1,
                "PR/issue text is interpolated directly into a shell "
                "command (script injection): a crafted title or branch "
                "name can execute arbitrary commands",
                "Pass the value through an env: variable and quote it, "
                "e.g. env: TITLE: ${{ github.event.pull_request.title }} "
                'then use "$TITLE".',
            )
        if RE_SECRET_IN_RUN.search(line):
            add(
                "PG007", "low", i + 1,
                "secret interpolated directly into a run command; it can "
                "leak into logs or process lists",
                "Pass secrets via env: and reference the variable.",
            )
        if RE_PIPE_SHELL.search(line):
            add(
                "PG008", "medium", i + 1,
                "downloading a script and piping it straight into a shell",
                "Download, verify a checksum/signature, then execute.",
            )

    # PG009: checkout credentials left on disk in a privileged trigger.
    if pr_target_line and first_line(RE_CHECKOUT) and not first_line(RE_PERSIST_FALSE):
        add(
            "PG009", "low", first_line(RE_CHECKOUT),
            "actions/checkout in pull_request_target leaves the token in "
            "the local git config by default",
            "Set persist-credentials: false unless a later step pushes.",
        )

    # PG010: self-hosted runners must never take fork PR jobs.
    self_hosted_line = first_line(RE_SELF_HOSTED)
    if self_hosted_line and (pr_line or pr_target_line):
        add(
            "PG010", "high", self_hosted_line,
            "self-hosted runner used for pull request jobs: fork code "
            "could run on your own machine/network",
            "Use GitHub-hosted or ephemeral, repo-scoped runners for PR "
            "jobs; never schedule fork PRs on persistent self-hosted "
            "machines.",
        )

    findings.sort(key=lambda f: (-severity_rank(f.severity), f.file, f.line))
    return findings


def find_workflows(path: Path) -> list[Path]:
    """Accept a repo dir, a workflows dir, or a single workflow file."""
    if path.is_file():
        return [path]
    candidates: list[Path] = []
    for sub in (path / ".github" / "workflows", path):
        if sub.is_dir():
            candidates.extend(sorted(sub.glob("*.yml")))
            candidates.extend(sorted(sub.glob("*.yaml")))
            if candidates:
                break
    return candidates


def scan_path(path: str | Path) -> tuple[list[Finding], list[Path]]:
    root = Path(path)
    files = find_workflows(root)
    findings: list[Finding] = []
    for f in files:
        text = f.read_text(encoding="utf-8", errors="replace")
        try:
            shown = str(f.relative_to(root)) if root.is_dir() else str(f)
        except ValueError:
            shown = str(f)
        findings.extend(scan_text(text, shown))
    findings.sort(key=lambda f: (-severity_rank(f.severity), f.file, f.line))
    return findings, files
