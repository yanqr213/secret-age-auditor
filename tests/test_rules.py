from __future__ import annotations

import unittest
from datetime import date

from secret_age_auditor.manifest import parse_manifest
from secret_age_auditor.models import Severity
from secret_age_auditor.rules import audit_secrets, exit_code_for_result


class RulesTests(unittest.TestCase):
    def test_expired_expiring_stale_no_owner_and_windows(self) -> None:
        secrets = parse_manifest(
            [
                {
                    "id": "expired-cert",
                    "kind": "certificate",
                    "created_on": "2026-01-01",
                    "expires_on": "2026-05-01",
                    "rotation_sla_days": 180,
                    "owner": "security@example.com",
                    "system": "edge",
                    "risk": "critical",
                },
                {
                    "id": "expiring-key",
                    "kind": "api_key",
                    "created_on": "2026-01-01",
                    "expires_on": "2026-06-20",
                    "rotation_sla_days": 365,
                    "owner": "app@example.com",
                    "system": "app",
                    "risk": "medium",
                },
                {
                    "id": "stale-no-owner",
                    "kind": "ssh_key",
                    "created_on": "2025-01-01",
                    "rotation_sla_days": 90,
                    "owner": "",
                    "system": "ci",
                    "risk": "high",
                },
                {
                    "id": "window",
                    "kind": "api_key",
                    "created_on": "2026-01-01",
                    "rotation_sla_days": 180,
                    "rotation_window_days": 30,
                    "owner": "ops@example.com",
                    "system": "ops",
                    "risk": "low",
                },
            ]
        )

        result = audit_secrets(secrets, today=date(2026, 6, 7), expiring_days=30)

        codes = [finding.code for finding in result.findings]
        self.assertIn("EXPIRED", codes)
        self.assertIn("EXPIRING", codes)
        self.assertIn("STALE", codes)
        self.assertIn("NO_OWNER", codes)
        self.assertIn("ROTATION_WINDOW_OPEN", codes)
        self.assertEqual(result.summary.total_secrets, 4)
        self.assertEqual(result.summary.max_severity, Severity.CRITICAL)
        self.assertEqual(exit_code_for_result(result), 2)

    def test_clean_result_has_zero_exit_code(self) -> None:
        secrets = parse_manifest(
            [
                {
                    "id": "fresh",
                    "kind": "api_key",
                    "created_on": "2026-06-01",
                    "rotation_sla_days": 90,
                    "owner": "ops@example.com",
                    "system": "ops",
                    "risk": "low",
                }
            ]
        )

        result = audit_secrets(secrets, today=date(2026, 6, 7))

        self.assertEqual(result.findings, ())
        self.assertEqual(exit_code_for_result(result), 0)


if __name__ == "__main__":
    unittest.main()
