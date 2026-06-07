from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from secret_age_auditor.manifest import ManifestError, load_manifest, parse_manifest
from secret_age_auditor.models import Severity


class ManifestTests(unittest.TestCase):
    def test_parse_json_object_manifest(self) -> None:
        records = parse_manifest(
            {
                "secrets": [
                    {
                        "id": "api",
                        "kind": "api_key",
                        "created_on": "2026-01-01",
                        "rotation_sla_days": 90,
                        "owner": "team@example.com",
                        "system": "billing",
                        "risk": "high",
                    }
                ]
            }
        )

        self.assertEqual(records[0].secret_id, "api")
        self.assertEqual(records[0].name, "api")
        self.assertEqual(records[0].risk, Severity.HIGH)

    def test_parse_simple_yaml_like_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "secrets.yaml"
            path.write_text(
                """
secrets:
  - id: ssh
    name: CI SSH key
    kind: ssh_key
    created_on: 2025-01-01
    rotation_sla_days: 365
    owner: platform@example.com
    system: ci
    risk: medium
    tags: [ci, deploy]
""".strip(),
                encoding="utf-8",
            )

            records = load_manifest(path)

        self.assertEqual(records[0].secret_id, "ssh")
        self.assertEqual(records[0].tags, ("ci", "deploy"))

    def test_rejects_secret_material_fields(self) -> None:
        with self.assertRaisesRegex(ManifestError, "forbidden secret material"):
            parse_manifest(
                [
                    {
                        "id": "bad",
                        "kind": "api_key",
                        "created_on": "2026-01-01",
                        "rotation_sla_days": 30,
                        "token": "do-not-store-this",
                    }
                ]
            )

    def test_rejects_duplicate_ids(self) -> None:
        manifest = [
            {"id": "same", "kind": "api_key", "created_on": "2026-01-01", "rotation_sla_days": 30},
            {"id": "same", "kind": "ssh_key", "created_on": "2026-01-02", "rotation_sla_days": 30},
        ]

        with self.assertRaisesRegex(ManifestError, "Duplicate secret id"):
            parse_manifest(manifest)


if __name__ == "__main__":
    unittest.main()
