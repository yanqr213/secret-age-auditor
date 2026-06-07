"""Manifest loading and validation.

The tool accepts JSON and a small YAML-like subset: JSON-compatible objects can
be written with indentation, lists, and scalar values. This avoids third-party
dependencies while keeping examples easy to read.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

from .models import SecretRecord, Severity


class ManifestError(ValueError):
    """Raised when a manifest cannot be parsed or validated."""


def load_manifest(path: str | Path) -> list[SecretRecord]:
    source = Path(path)
    text = source.read_text(encoding="utf-8")
    raw = _loads_json_or_simple_yaml(text)
    return parse_manifest(raw)


def parse_manifest(raw: Any) -> list[SecretRecord]:
    if isinstance(raw, dict):
        items = raw.get("secrets")
    elif isinstance(raw, list):
        items = raw
    else:
        raise ManifestError("Manifest must be an object with 'secrets' or a list.")

    if not isinstance(items, list):
        raise ManifestError("Manifest field 'secrets' must be a list.")

    records: list[SecretRecord] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise ManifestError(f"Secret at index {index} must be an object.")
        record = _parse_secret(item, index)
        if record.secret_id in seen:
            raise ManifestError(f"Duplicate secret id: {record.secret_id}")
        seen.add(record.secret_id)
        records.append(record)
    return records


def _parse_secret(item: dict[str, Any], index: int) -> SecretRecord:
    secret_id = _required_str(item, "id", index)
    name = _str_field(item, "name") or secret_id
    kind = _required_str(item, "kind", index)
    created_on = _date_field(item, "created_on", required=True, index=index)
    expires_on = _date_field(item, "expires_on", required=False, index=index)
    last_rotated_on = _date_field(item, "last_rotated_on", required=False, index=index)
    owner = _str_field(item, "owner")
    system = _str_field(item, "system")
    risk = _severity_field(item.get("risk", "medium"), index)
    rotation_sla_days = _positive_int(item, "rotation_sla_days", default=None, index=index)
    rotation_window_days = _positive_int(item, "rotation_window_days", default=14, index=index)
    tags = _tags_field(item.get("tags", []), index)
    metadata = item.get("metadata", {})
    if metadata is None:
        metadata = {}
    if not isinstance(metadata, dict):
        raise ManifestError(f"Secret at index {index} field 'metadata' must be an object.")

    forbidden = ("value", "secret", "token", "private_key", "password")
    present_forbidden = [key for key in forbidden if key in item and item.get(key)]
    if present_forbidden:
        names = ", ".join(sorted(present_forbidden))
        raise ManifestError(
            f"Secret '{secret_id}' includes forbidden secret material field(s): {names}."
        )

    return SecretRecord(
        secret_id=secret_id,
        name=name,
        kind=kind,
        created_on=created_on,
        expires_on=expires_on,
        last_rotated_on=last_rotated_on,
        owner=owner,
        system=system,
        risk=risk,
        rotation_sla_days=rotation_sla_days,
        rotation_window_days=rotation_window_days,
        tags=tags,
        metadata=dict(metadata),
    )


def _loads_json_or_simple_yaml(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError as json_error:
        try:
            return _parse_simple_yaml(text)
        except ManifestError:
            raise
        except Exception as exc:  # pragma: no cover - defensive guard
            raise ManifestError(f"Unable to parse manifest: {json_error.msg}") from exc


def _parse_simple_yaml(text: str) -> Any:
    lines = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if line.strip():
            lines.append(line)

    if not lines:
        raise ManifestError("Manifest is empty.")

    root: dict[str, Any] = {}
    current_key: str | None = None
    current_item: dict[str, Any] | None = None

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0 and stripped.endswith(":"):
            current_key = stripped[:-1]
            root[current_key] = []
            current_item = None
            continue
        if current_key is None:
            raise ManifestError(f"Unsupported YAML-like syntax at line {line_no}.")
        if indent == 2 and stripped.startswith("- "):
            payload = stripped[2:].strip()
            current_item = {}
            root[current_key].append(current_item)
            if payload:
                key, value = _split_yaml_pair(payload, line_no)
                current_item[key] = _parse_yaml_scalar(value)
            continue
        if indent >= 4 and current_item is not None:
            key, value = _split_yaml_pair(stripped, line_no)
            if value == "":
                current_item[key] = {}
            else:
                current_item[key] = _parse_yaml_scalar(value)
            continue
        raise ManifestError(f"Unsupported YAML-like syntax at line {line_no}.")

    return root


def _split_yaml_pair(text: str, line_no: int) -> tuple[str, str]:
    if ":" not in text:
        raise ManifestError(f"Expected key/value pair at line {line_no}.")
    key, value = text.split(":", 1)
    key = key.strip()
    if not key:
        raise ManifestError(f"Missing key at line {line_no}.")
    return key, value.strip()


def _parse_yaml_scalar(value: str) -> Any:
    if value in ("", "null", "Null", "NULL", "~"):
        return None
    if value in ("true", "True", "TRUE"):
        return True
    if value in ("false", "False", "FALSE"):
        return False
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part.strip()) for part in inner.split(",")]
    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        return value[1:-1]
    try:
        return int(value)
    except ValueError:
        return value


def _required_str(item: dict[str, Any], key: str, index: int) -> str:
    value = _str_field(item, key)
    if not value:
        raise ManifestError(f"Secret at index {index} requires non-empty '{key}'.")
    return value


def _str_field(item: dict[str, Any], key: str) -> str | None:
    value = item.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ManifestError(f"Field '{key}' must be a string.")
    stripped = value.strip()
    return stripped or None


def _date_field(item: dict[str, Any], key: str, *, required: bool, index: int) -> date | None:
    value = item.get(key)
    if value in (None, ""):
        if required:
            raise ManifestError(f"Secret at index {index} requires date field '{key}'.")
        return None
    if not isinstance(value, str):
        raise ManifestError(f"Secret at index {index} field '{key}' must be YYYY-MM-DD.")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ManifestError(
            f"Secret at index {index} field '{key}' must be YYYY-MM-DD."
        ) from exc


def _severity_field(value: Any, index: int) -> Severity:
    if not isinstance(value, str):
        raise ManifestError(f"Secret at index {index} field 'risk' must be a string.")
    try:
        return Severity(value.lower())
    except ValueError as exc:
        allowed = ", ".join(severity.value for severity in Severity)
        raise ManifestError(f"Secret at index {index} field 'risk' must be one of: {allowed}.") from exc


def _positive_int(
    item: dict[str, Any], key: str, *, default: int | None, index: int
) -> int:
    value = item.get(key, default)
    if value is None:
        raise ManifestError(f"Secret at index {index} requires integer field '{key}'.")
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ManifestError(f"Secret at index {index} field '{key}' must be a positive integer.")
    return value


def _tags_field(value: Any, index: int) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ManifestError(f"Secret at index {index} field 'tags' must be a list.")
    tags: list[str] = []
    for tag in value:
        if not isinstance(tag, str):
            raise ManifestError(f"Secret at index {index} field 'tags' must contain strings.")
        clean = tag.strip()
        if clean:
            tags.append(clean)
    return tuple(tags)
