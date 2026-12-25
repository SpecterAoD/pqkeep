#!/usr/bin/env python3
"""Own strict rules for the workflow files (#181), standard library only, no YAML parser:
explicit top-level `permissions`, actions pinned to full commit SHAs, no
`pull_request_target`/`workflow_run` triggers, no serialized secrets, no `curl | sh`, no downloads
without a checksum, no secrets
and no write permissions in PR workflows (exception: CodeQL upload), reusable workflows
(`workflow_call`) without write permissions. Complements actionlint and zizmor, does
not replace them. Usage: `python3 scripts/check_actions_policy.py` (exit 1 on findings).
"""
from __future__ import annotations

import argparse
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
# Keys and values may be quoted and may stand in an inline mapping (`{ uses: … }`).
KEY = r"(?m)(?:^\s*(?:-\s*)?|[{,]\s*)[\"']?"
SHA_ACTION = re.compile(KEY + r"uses[\"']?\s*:\s*[\"']?([^\s#\"',}]+)")
PERMISSION = re.compile(r"(?m)^permissions:\s*(?:\{\s*\}|\n(?:[ \t]+[^\n]+\n)+)")
ON_BLOCK = re.compile(r"(?m)^(?:on|'on'|\"on\"):[^\n]*\n(?:(?:[ \t]+[^\n]*|[ \t]*)\n)*")
EVENT = re.compile(r"[A-Za-z_]+")
PRIVILEGED = ("pull_request_target", "workflow_run")
JOB = re.compile(r"(?m)^  (?![ #-])[^\n]*:[ \t]*(?:#[^\n]*)?\n(?:(?:   [^\n]*|[ \t]*)\n)*")
JOB_HEAD = re.compile(r"  [\"']?[A-Za-z_][\w-]*[\"']?:[ \t]*(?:#.*)?")
GUARD = re.compile(r"(?m)^    if:\s*github\.event_name != 'pull_request'\s*$")
UNSAFE = (
    (re.compile(r"toJSON\s*\(\s*secrets\s*\)", re.I), "secret serialization"),
    (re.compile(r"(?m)^\s*(?:-\s*run:\s*)?(?:curl|wget)\b[^\n]*\|\s*(?:ba)?sh\b"), "remote shell execution"),
)
SECRET_EXPR = re.compile(r"\$\{\{[^}]*\bsecrets\s*[.\[]")
# Downloads need a checksum in the same `run` step (#185): output via option, redirection or
# pipe counts as a download; comments do not count as a check.
RUN_KEY = re.compile(r"^(\s*)(?:-\s+)?run:\s*(.*)$")
# `wget` writes a file without any option.
DOWNLOAD = re.compile(r"\b(?:curl|wget)\b[^\n]*(?:\s-[a-zA-Z]*[oO]\b|--output\b|--remote-name\b|>|\|)"
                      r"|\bwget\b[^\n]*(?:://|\$)")
CHECKSUM = re.compile(r"sha256sum\s+(?:-c|--check)\b|--require-hashes\b|shasum\s+-a\s*256\s+-c\b")
WRITE_SCOPE = re.compile(KEY + r"([a-z-]+)[\"']?\s*:\s*[\"']?write\b")


def events(text: str) -> set[str]:
    """Triggers from `on`."""
    block = ON_BLOCK.search(text + "\n")
    lines = block.group(0).split("\n") if block else []
    return {word for line in lines for word in EVENT.findall(line.split("#", 1)[0])}


def unguarded_writes(text: str, name: str) -> list[str]:
    """Parts with write permission lacking their own PR guard; every job counts on its own,
    another job's guard does not carry over. Exception: CodeQL upload only in codeql.yml."""
    head, _, jobs = (text + "\n").partition("\njobs:")
    parts = [("top level", head)] + [(m.group(0).split(":", 1)[0].strip(), m.group(0))
                                     for m in JOB.finditer(jobs)]
    found = []
    for label, part in parts:
        writes = WRITE_SCOPE.findall(part)
        if not writes or (label != "top level" and GUARD.search(part)):
            continue
        if name == "codeql.yml" and set(writes) == {"security-events"}:
            continue
        found.append(label)
    return found


def jobs_readable(text: str) -> bool:
    """`unguarded_writes` finds jobs by their indentation; any other layout would hide them."""
    _, found, jobs = text.partition("\njobs:")
    first, *lines = jobs.split("\n")
    lines = [line for line in lines if line.strip() and not line.lstrip().startswith("#")]
    heads = lines[:1] + [line for line in lines[1:] if not line.startswith("   ")]
    return bool(found and lines) and not first.split("#", 1)[0].strip() and all(map(JOB_HEAD.fullmatch, heads))


def run_steps(text: str) -> list[str]:
    """Commands per `run` step, without comment lines, continuation lines (`\\`) joined."""
    lines, steps, i = text.split("\n"), [], 0
    while i < len(lines):
        match = RUN_KEY.match(lines[i])
        i += 1
        if not match:
            continue
        indent, rest = len(match.group(1)), match.group(2).strip()
        body = []
        if rest in ("", "|", "|-", "|+", ">", ">-", ">+"):
            while i < len(lines) and (not lines[i].strip()
                                      or len(lines[i]) - len(lines[i].lstrip()) > indent):
                body.append(lines[i])
                i += 1
        else:
            body.append(rest.strip("'\""))
        code = "\n".join(line for line in body if not line.strip().startswith("#"))
        steps.append(re.sub(r"\\\n\s*", " ", code))
    return steps


def audit(text: str, name: str) -> list[str]:
    """Findings of one workflow file."""
    problems: list[str] = []
    if not PERMISSION.search(text):
        problems.append("missing explicit top-level permissions")
    if not jobs_readable(text):
        problems.append("jobs must be indented by two spaces and come last")
    for action in SHA_ACTION.findall(text):
        if action.startswith("./"):
            continue
        if action.startswith("docker://"):
            if "@sha256:" not in action:
                problems.append(f"unpinned container action: {action}")
            continue
        if not re.fullmatch(r"[^@\s]+@[0-9a-f]{40}", action):
            problems.append(f"unpinned action: {action}")
    triggers = events(text)
    for trigger in PRIVILEGED:
        if trigger in triggers:
            problems.append(f"privileged trigger requires separate review: {trigger}")
    for pattern, description in UNSAFE:
        if pattern.search(text):
            problems.append(description)
    for step in run_steps(text):
        if DOWNLOAD.search(step) and not CHECKSUM.search(step):
            problems.append("download without checksum verification")
    code = "\n".join(line for line in text.split("\n") if not line.lstrip().startswith("#"))
    if "workflow_call" in triggers and WRITE_SCOPE.search(code):
        problems.append("reusable workflow requests write permission")
    if "pull_request" in triggers:
        # Real expressions only.
        if SECRET_EXPR.search(text):
            problems.append("PR-triggered workflow references repository secrets; review isolation")
        for label in unguarded_writes(text, name):
            problems.append(f"PR-triggered workflow contains write permission without PR guard: {label}")
    return [f"{name}: {problem}" for problem in problems]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--path", type=pathlib.Path, default=WORKFLOWS)
    args = parser.parse_args()
    paths = sorted(args.path.glob("*.yml")) + sorted(args.path.glob("*.yaml"))
    if not paths:
        print("No workflow files found", file=sys.stderr)
        return 2
    failures = []
    for path in paths:
        failures.extend(audit(path.read_text(encoding="utf-8"), path.name))
    for failure in failures:
        print(failure, file=sys.stderr)
    print(f"Audited {len(paths)} workflow files; {len(failures)} findings")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
