import json
import os
import re
import subprocess
from pathlib import Path, PurePosixPath
from urllib.parse import quote


MARKER = "<!-- fao-org-sca-report -->"
BLOCKING_RULES = {
    "Betterleaks": "potential secrets still present in code",
    "Semgrep": "findings at the configured blocking severity",
}
SEVERITY_ICONS = {
    "critical": "🔴",
    "error": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "warning": "🟡",
    "low": "🔵",
    "info": "🔵",
}
# Match the per-scanner comment budget used by the private report.
SECTION_BUDGET = 19_000


def escape_text(value):
    text = " ".join(str(value).split()) if value is not None else ""
    # Keep scanner-controlled text from adding Markdown structure or mentions.
    return re.sub(r"[^\w .:/-]", lambda char: f"&#{ord(char[0])};", text) or "—"


def file_reference(finding, repo_url, commit):
    file = finding.get("file")
    line = finding.get("line")
    has_line = type(line) is int and line > 0
    label = escape_text(file)
    if has_line:
        label = f"{label}:{line}"
    if not file or not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        return label
    path = PurePosixPath(file)
    if not path.parts or path.is_absolute() or ".." in path.parts:
        return label

    url = f"{repo_url}/blob/{commit}/{quote(path.as_posix())}"
    if has_line:
        url += f"#L{line}"
    return f"[{label}]({url})"


def code_finding(finding, repo_url, commit):
    disposition = "Blocking" if finding["blocking"] else "Non-blocking"
    severity = escape_text(finding.get("severity"))
    icon = SEVERITY_ICONS.get(severity.lower(), "⚪")
    status = finding.get("status")
    if status:
        severity += f" · {escape_text(status)}"
    location = file_reference(finding, repo_url, commit)
    message = escape_text(finding.get("message"))
    return f"- {icon} **{disposition} · {severity}** — {location}\n\n  {message}\n"


def render_section(tool, findings, blocking, artifact_url, repo_url, scan_sha):
    total = len(findings)
    label = f"{tool} · {total} findings"
    if blocking:
        label = f"🛑 {label} · {blocking} blocking"
    lines = [f"<details><summary>{label}</summary>", ""]
    remaining = SECTION_BUDGET
    ordered = sorted(findings, key=lambda finding: not finding["blocking"])
    for index, finding in enumerate(ordered):
        commit = scan_sha if tool == "Semgrep" else finding.get("commit")
        entry = code_finding(finding, repo_url, commit)
        remaining -= len(entry.encode("utf-8")) + 1
        if remaining < 0:
            lines += [
                "",
                f"Showing {index} of {total} findings due to GitHub's comment size limit. "
                f"[Download the full {tool} report]({artifact_url}).",
            ]
            break
        lines.append(entry)
    return lines + ["", "</details>", ""]


def render_report(reports, artifact_ids, run_url, head_sha, repo_url, scan_sha):
    counts = {
        tool: sum(finding["blocking"] for finding in findings)
        for tool, findings in reports.items()
        if findings is not None
    }
    total_blocking = sum(counts.values())
    unavailable = [tool for tool, findings in reports.items() if findings is None]
    lines = [MARKER, "## Security scan report", ""]
    if total_blocking:
        lines += [f"### 🛑 Blocking findings: {total_blocking}", ""]
        for tool, count in counts.items():
            if count:
                lines.append(f"- **{tool} ({count}):** {BLOCKING_RULES[tool]}")
        lines.append("")
    elif not unavailable:
        lines += ["### ✅ No blocking findings", ""]
    if unavailable:
        lines += [f"**⚠️ Report incomplete:** No results available for {', '.join(unavailable)}.", ""]

    lines += [
        "| Scanner | Findings | Blocking | Result |",
        "| --- | ---: | ---: | --- |",
    ]
    for tool, findings in reports.items():
        if findings is None:
            lines.append(f"| {tool} | — | — | ⚠️ Unavailable |")
            continue
        blocking = counts[tool]
        result = "🛑 Blocking" if blocking else "ℹ️ Non-blocking" if findings else "✅ Clear"
        lines.append(f"| {tool} | {len(findings)} | {blocking} | {result} |")

    lines.append("")
    if any(reports.values()):
        lines += ["Expand a scanner to review its findings. Blocking findings are listed first.", ""]
    for tool in sorted(reports, key=lambda tool: not counts.get(tool)):
        if reports[tool]:
            artifact_url = f"{run_url}/artifacts/{artifact_ids[tool]}"
            lines += render_section(tool, reports[tool], counts[tool], artifact_url, repo_url, scan_sha)

    lines.append(f"[View workflow run]({run_url}) · Commit `{head_sha[:12]}`")
    return "\n".join(lines)


def github_api(endpoint, *args, data=None):
    result = subprocess.run(
        ["gh", "api", endpoint, *args],
        input=json.dumps(data) if data is not None else None,
        capture_output=True,
        text=True,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or f"GitHub API request failed: {endpoint}")
    return json.loads(result.stdout)


def main():
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    pull = event["pull_request"]
    repo = os.environ["GITHUB_REPOSITORY"]
    head_sha = pull["head"]["sha"]
    repo_url = f'{os.environ["GITHUB_SERVER_URL"]}/{repo}'
    run_url = f'{repo_url}/actions/runs/{os.environ["GITHUB_RUN_ID"]}'
    # Semgrep scans the default PR checkout, which is the workflow's merge commit.
    scan_sha = os.environ["GITHUB_SHA"]
    report_dir = Path(os.environ["RUNNER_TEMP"]) / "sca-pr-reports"
    artifact_ids = {tool: os.environ[f"{tool.upper()}_ID"] for tool in BLOCKING_RULES}
    reports = dict.fromkeys(BLOCKING_RULES)
    for tool, artifact_id in artifact_ids.items():
        report_path = report_dir / tool.lower() / f"sca-{tool.lower()}.json"
        if artifact_id.isdigit() and os.environ[f"{tool.upper()}_DOWNLOADED"] == "true" and report_path.is_file():
            reports[tool] = json.loads(report_path.read_text())
    body = render_report(reports, artifact_ids, run_url, head_sha, repo_url, scan_sha)

    if os.environ["SUMMARY_ONLY"] == "true":
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as summary:
            summary.write(body + "\n")
        return

    comments_endpoint = f'repos/{repo}/issues/{pull["number"]}/comments'
    pages = github_api(f"{comments_endpoint}?per_page=100", "--paginate", "--slurp")
    existing = next(
        (
            comment for page in pages for comment in page
            if (comment.get("user") or {}).get("login") == "github-actions[bot]"
            and (comment.get("body") or "").startswith(MARKER)
        ),
        None,
    )

    # A slow or re-run workflow should not replace the report after a new push or retarget.
    current = github_api(f'repos/{repo}/pulls/{pull["number"]}')
    if current["head"]["sha"] != head_sha or current["base"]["ref"] != pull["base"]["ref"]:
        print("Skipping report: the PR changed since this scan started.")
        return
    if existing:
        endpoint = f'repos/{repo}/issues/comments/{existing["id"]}'
        github_api(endpoint, "--method", "PATCH", "--input", "-", data={"body": body})
    else:
        github_api(comments_endpoint, "--method", "POST", "--input", "-", data={"body": body})


if __name__ == "__main__":
    main()
