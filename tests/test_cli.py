from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from secret_age_auditor.cli import EXIT_MANIFEST, main


class CliTests(unittest.TestCase):
    def _manifest(self, tmp: str, *, owner: str = "ops@example.com") -> Path:
        path = Path(tmp) / "secrets.json"
        path.write_text(
            json.dumps(
                {
                    "secrets": [
                        {
                            "id": "key",
                            "kind": "api_key",
                            "created_on": "2026-01-01",
                            "rotation_sla_days": 30,
                            "owner": owner,
                            "system": "ops",
                            "risk": "medium",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        return path

    def test_validate_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stdout = io.StringIO()
            code = main(["validate", str(self._manifest(tmp))], stdout=stdout)

        self.assertEqual(code, 0)
        self.assertIn("validated", stdout.getvalue())

    def test_audit_json_returns_high_findings_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stdout = io.StringIO()
            code = main(
                ["audit", str(self._manifest(tmp)), "--today", "2026-06-07", "--format", "json"],
                stdout=stdout,
            )

        payload = json.loads(stdout.getvalue())
        self.assertEqual(code, 2)
        self.assertEqual(payload["findings"][0]["code"], "STALE")

    def test_report_writes_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "audit.md"
            code = main(
                [
                    "report",
                    str(self._manifest(tmp)),
                    "--today",
                    "2026-06-07",
                    "--output",
                    str(output),
                ],
                stdout=io.StringIO(),
            )

            content = output.read_text(encoding="utf-8")

        self.assertEqual(code, 2)
        self.assertIn("Secret Age Audit Report", content)

    def test_calendar_writes_csv_and_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "calendar.csv"
            code = main(
                ["calendar", str(self._manifest(tmp)), "--today", "2026-06-07", "-o", str(output)],
                stdout=io.StringIO(),
            )

            content = output.read_text(encoding="utf-8")

        self.assertEqual(code, 0)
        self.assertIn("subject,start_date,end_date", content)

    def test_manifest_error_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text('{"secrets": [{"id": ""}]}', encoding="utf-8")
            stderr = io.StringIO()
            code = main(["validate", str(path)], stdout=io.StringIO(), stderr=stderr)

        self.assertEqual(code, EXIT_MANIFEST)
        self.assertIn("manifest error", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
