"""Report rendering for JSON, Markdown, and calendar CSV output."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict
from datetime import date
from typing import Any

from .models import AuditResult, Finding, RotationWindow, SecretRecord


def render_json(result: AuditResult) -> str:
    payload = {
        "generated_on": result.generated_on.isoformat(),
        "summary": _normalize(asdict(result.summary)),
        "findings": [_normalize(asdict(finding)) for finding in result.findings],
        "rotation_windows": [
            {
                "secret_id": secret.secret_id,
                "name": secret.name,
                "opens_on": window.opens_on.isoformat(),
                "due_on": window.due_on.isoformat(),
                "is_open": window.is_open,
            }
            for secret, window in result.rotation_windows
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_markdown(result: AuditResult) -> str:
    lines = [
        "# Secret Age Audit Report",
        "",
        f"- Generated on: `{result.generated_on.isoformat()}`",
        f"- Secrets checked: `{result.summary.total_secrets}`",
        f"- Findings: `{len(result.findings)}`",
        f"- Highest severity: `{result.summary.max_severity.value}`",
        "",
        "## Findings",
        "",
    ]
    if not result.findings:
        lines.extend(["No findings.", ""])
    else:
        lines.extend(
            [
                "| Severity | Code | Secret | Owner | System | Due | Message |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for finding in result.findings:
            lines.append(
                "| {severity} | {code} | {secret} | {owner} | {system} | {due} | {message} |".format(
                    severity=finding.severity.value,
                    code=finding.code,
                    secret=_escape_md(f"{finding.secret_id} ({finding.name})"),
                    owner=_escape_md(finding.owner or ""),
                    system=_escape_md(finding.system or ""),
                    due=finding.due_on.isoformat() if finding.due_on else "",
                    message=_escape_md(finding.message),
                )
            )
        lines.append("")

    lines.extend(["## Rotation Windows", ""])
    lines.extend(
        [
            "| Secret | Window Opens | Rotation Due | Status |",
            "| --- | --- | --- | --- |",
        ]
    )
    for secret, window in result.rotation_windows:
        status = "open" if window.is_open else "scheduled"
        lines.append(
            f"| {_escape_md(secret.secret_id)} | {window.opens_on.isoformat()} | {window.due_on.isoformat()} | {status} |"
        )
    lines.append("")
    return "\n".join(lines)


def render_calendar_csv(result: AuditResult) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(
        buffer,
        fieldnames=[
            "subject",
            "start_date",
            "end_date",
            "all_day_event",
            "description",
            "secret_id",
            "owner",
            "system",
            "risk",
        ],
        lineterminator="\n",
    )
    writer.writeheader()
    for secret, window in result.rotation_windows:
        writer.writerow(_calendar_row(secret, window, event="Rotation window opens", day=window.opens_on))
        writer.writerow(_calendar_row(secret, window, event="Rotation due", day=window.due_on))
    for finding in result.findings:
        if finding.due_on is None:
            continue
        writer.writerow(_finding_calendar_row(finding))
    return buffer.getvalue()


def render_report(result: AuditResult, output_format: str) -> str:
    if output_format == "json":
        return render_json(result)
    if output_format == "markdown":
        return render_markdown(result)
    if output_format == "csv":
        return render_calendar_csv(result)
    raise ValueError(f"Unsupported output format: {output_format}")


def _calendar_row(
    secret: SecretRecord, window: RotationWindow, *, event: str, day: date
) -> dict[str, str]:
    return {
        "subject": f"{event}: {secret.name}",
        "start_date": day.isoformat(),
        "end_date": day.isoformat(),
        "all_day_event": "TRUE",
        "description": f"{secret.kind} in {secret.system or 'unknown system'}; rotation due {window.due_on.isoformat()}",
        "secret_id": secret.secret_id,
        "owner": secret.owner or "",
        "system": secret.system or "",
        "risk": secret.risk.value,
    }


def _finding_calendar_row(finding: Finding) -> dict[str, str]:
    assert finding.due_on is not None
    return {
        "subject": f"{finding.code}: {finding.name}",
        "start_date": finding.due_on.isoformat(),
        "end_date": finding.due_on.isoformat(),
        "all_day_event": "TRUE",
        "description": finding.message,
        "secret_id": finding.secret_id,
        "owner": finding.owner or "",
        "system": finding.system or "",
        "risk": finding.risk.value if finding.risk else "",
    }


def _normalize(value: Any) -> Any:
    if isinstance(value, date):
        return value.isoformat()
    if hasattr(value, "value"):
        return value.value
    if isinstance(value, dict):
        return {key: _normalize(inner) for key, inner in value.items()}
    if isinstance(value, list):
        return [_normalize(inner) for inner in value]
    return value


def _escape_md(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")
