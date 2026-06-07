"""Dataclasses shared across parser, rules, and report rendering."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class RotationWindow:
    """A period where rotation should start before the SLA deadline."""

    opens_on: date
    due_on: date
    is_open: bool


@dataclass(frozen=True)
class SecretRecord:
    """Metadata for a secret. The secret value itself must never be stored."""

    secret_id: str
    name: str
    kind: str
    created_on: date
    owner: str | None
    system: str | None
    risk: Severity
    rotation_sla_days: int
    expires_on: date | None = None
    rotation_window_days: int = 14
    last_rotated_on: date | None = None
    tags: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def age_anchor(self) -> date:
        return self.last_rotated_on or self.created_on


@dataclass(frozen=True)
class Finding:
    """An audit finding produced by one rule for one secret."""

    code: str
    severity: Severity
    secret_id: str
    name: str
    message: str
    due_on: date | None = None
    days_overdue: int | None = None
    days_until_due: int | None = None
    owner: str | None = None
    system: str | None = None
    risk: Severity | None = None


@dataclass(frozen=True)
class AuditSummary:
    total_secrets: int
    generated_on: date
    findings_by_code: dict[str, int]
    findings_by_severity: dict[str, int]
    max_severity: Severity


@dataclass(frozen=True)
class AuditResult:
    generated_on: date
    secrets: tuple[SecretRecord, ...]
    findings: tuple[Finding, ...]
    rotation_windows: tuple[tuple[SecretRecord, RotationWindow], ...]
    summary: AuditSummary
