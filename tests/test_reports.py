from __future__ import annotations

import csv
import io
import json
import unittest
from datetime import date

from secret_age_auditor.manifest import parse_manifest
from secret_age_auditor.reports import render_calendar_csv, render_json, render_markdown
from secret_age_auditor.rules import audit_secrets


class ReportTests(unittest.TestCase):
    def setUp(self) -> None:
        secrets = parse_manifest(
            [
                {
                    "id": "cert",
                    "name": "TLS cert",
                    "kind": "certificate",
                    "created_on": "2026-01-01",
                    "expires_on": "2026-06-10",
                    "rotation_sla_days": 90,
                    "owner": "sec@example.com",
                    "system": "edge",
                    "risk": "high",
                }
            ]
        )
        self.result = audit_secrets(secrets, today=date(2026, 6, 7), expiring_days=7)

    def test_json_report_is_structured(self) -> None:
        payload = json.loads(render_json(self.result))

        self.assertEqual(payload["summary"]["total_secrets"], 1)
        self.assertEqual(payload["findings"][0]["secret_id"], "cert")
        self.assertIn("rotation_windows", payload)

    def test_markdown_report_contains_tables(self) -> None:
        markdown = render_markdown(self.result)

        self.assertIn("# Secret Age Audit Report", markdown)
        self.assertIn("| Severity | Code | Secret | Owner | System | Due | Message |", markdown)
        self.assertIn("EXPIRING", markdown)

    def test_calendar_csv_contains_rotation_and_finding_rows(self) -> None:
        rows = list(csv.DictReader(io.StringIO(render_calendar_csv(self.result))))

        subjects = [row["subject"] for row in rows]
        self.assertIn("Rotation window opens: TLS cert", subjects)
        self.assertIn("Rotation due: TLS cert", subjects)
        self.assertIn("EXPIRING: TLS cert", subjects)


if __name__ == "__main__":
    unittest.main()
