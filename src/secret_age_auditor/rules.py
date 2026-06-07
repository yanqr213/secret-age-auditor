"""Audit rules for secret age, ownership, expiration, and rotation windows."""

from __future__ import annotations

from collections import Counter
from datetime import date, timedelta

from .models import (
    AuditResult,
    AuditSummary,
    Finding,
    RotationWindow,
    SEVERITY_ORDER,
    SecretRecord,
    Severity,
)


def audit_secrets(
    secrets: list[SecretRecord] | tuple[SecretRecord, ...],
    *,
    today: date | None = None,
    expiring_days: int = 30,
) -> AuditResult:
    today = today or date.today()
    findings: list[Finding] = []
    rotation_windows: list[tuple[SecretRecord, RotationWindow]] = []

    for secret in secrets:
        rotation_due = secret.age_anchor + timedelta(days=secret.rotation_sla_days)
        window = RotationWindow(
            opens_on=rotation_due - timedelta(days=secret.rotation_window_days),
            due_on=rotation_due,
            is_open=today >= rotation_due - timedelta(days=secret.rotation_window_days),
        )
        rotation_windows.append((secret, window))

        if not secret.owner:
            findings.append(
                _finding(
                    secret,
                    code="NO_OWNER",
                    severity=Severity.MEDIUM,
                    message="Secret has no owner metadata.",
                )
            )

        if secret.expires_on is not None:
            days_until_expiry = (secret.expires_on - today).days
            if days_until_expiry < 0:
                findings.append(
                    _finding(
                        secret,
                        code="EXPIRED",
                        severity=Severity.CRITICAL,
                        message=f"Secret expired {-days_until_expiry} day(s) ago.",
                        due_on=secret.expires_on,
                        days_overdue=-days_until_expiry,
                    )
                )
            elif days_until_expiry <= expiring_days:
                findings.append(
                    _finding(
                        secret,
                        code="EXPIRING",
                        severity=max_severity(Severity.HIGH, secret.risk),
                        message=f"Secret expires in {days_until_expiry} day(s).",
                        due_on=secret.expires_on,
                        days_until_due=days_until_expiry,
                    )
                )

        days_until_rotation = (rotation_due - today).days
        if days_until_rotation < 0:
            findings.append(
                _finding(
                    secret,
                    code="STALE",
                    severity=max_severity(Severity.HIGH, secret.risk),
                    message=f"Secret rotation is overdue by {-days_until_rotation} day(s).",
                    due_on=rotation_due,
                    days_overdue=-days_until_rotation,
                )
            )
        elif window.is_open:
            findings.append(
                _finding(
                    secret,
                    code="ROTATION_WINDOW_OPEN",
                    severity=Severity.LOW,
                    message=f"Rotation window is open; due in {days_until_rotation} day(s).",
                    due_on=rotation_due,
                    days_until_due=days_until_rotation,
                )
            )

    findings_sorted = tuple(
        sorted(
            findings,
            key=lambda item: (-SEVERITY_ORDER[item.severity], item.secret_id, item.code),
        )
    )
    summary = _summary(tuple(secrets), findings_sorted, today)
    return AuditResult(
        generated_on=today,
        secrets=tuple(secrets),
        findings=findings_sorted,
        rotation_windows=tuple(rotation_windows),
        summary=summary,
    )


def max_severity(left: Severity, right: Severity) -> Severity:
    return left if SEVERITY_ORDER[left] >= SEVERITY_ORDER[right] else right


def exit_code_for_result(result: AuditResult) -> int:
    if not result.findings:
        return 0
    if any(finding.severity in (Severity.HIGH, Severity.CRITICAL) for finding in result.findings):
        return 2
    return 1


def _finding(
    secret: SecretRecord,
    *,
    code: str,
    severity: Severity,
    message: str,
    due_on: date | None = None,
    days_overdue: int | None = None,
    days_until_due: int | None = None,
) -> Finding:
    return Finding(
        code=code,
        severity=severity,
        secret_id=secret.secret_id,
        name=secret.name,
        message=message,
        due_on=due_on,
        days_overdue=days_overdue,
        days_until_due=days_until_due,
        owner=secret.owner,
        system=secret.system,
        risk=secret.risk,
    )


def _summary(
    secrets: tuple[SecretRecord, ...], findings: tuple[Finding, ...], today: date
) -> AuditSummary:
    by_code = Counter(finding.code for finding in findings)
    by_severity = Counter(finding.severity.value for finding in findings)
    max_seen = Severity.INFO
    for finding in findings:
        max_seen = max_severity(max_seen, finding.severity)
    return AuditSummary(
        total_secrets=len(secrets),
        generated_on=today,
        findings_by_code=dict(sorted(by_code.items())),
        findings_by_severity=dict(sorted(by_severity.items())),
        max_severity=max_seen,
    )
