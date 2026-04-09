from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from storage.vulns.sources.moodle.nvd_core_db import (
    BUNDLED_CORE_ADVISORY_DB_PATH,
    advisory_record_from_entry,
    affected_range_from_cpe_match,
    load_core_records,
    load_records_from_file,
)


class MoodleCoreAdvisoryDbTests(unittest.TestCase):
    def test_affected_range_from_cpe_match_builds_exact_version_from_cpe_version(self) -> None:
        affected_range = affected_range_from_cpe_match(
            {
                "vulnerable": True,
                "criteria": "cpe:2.3:a:moodle:moodle:4.1.0:*:*:*:*:*:*:*",
            }
        )

        self.assertIsNotNone(affected_range)
        self.assertEqual(
            [constraint.to_json() for constraint in affected_range.constraints],
            [{"operator": "==", "version": "4.1"}],
        )

    def test_affected_range_from_cpe_match_builds_supported_bound_variants(self) -> None:
        cases = [
            (
                {
                    "vulnerable": True,
                    "criteria": "cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "3.9.0",
                    "versionEndExcluding": "3.9.19",
                },
                [
                    {"operator": ">=", "version": "3.9"},
                    {"operator": "<", "version": "3.9.19"},
                ],
            ),
            (
                {
                    "vulnerable": True,
                    "criteria": "cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*",
                    "versionStartExcluding": "4.0.0",
                    "versionEndIncluding": "4.0.9",
                },
                [
                    {"operator": ">", "version": "4"},
                    {"operator": "<=", "version": "4.0.9"},
                ],
            ),
            (
                {
                    "vulnerable": True,
                    "criteria": "cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "5.0.0",
                },
                [{"operator": ">=", "version": "5"}],
            ),
            (
                {
                    "vulnerable": True,
                    "criteria": "cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*",
                    "versionEndIncluding": "4.5.9",
                },
                [{"operator": "<=", "version": "4.5.9"}],
            ),
        ]

        for cpe_match, expected in cases:
            with self.subTest(cpe_match=cpe_match):
                affected_range = affected_range_from_cpe_match(cpe_match)
                self.assertIsNotNone(affected_range)
                self.assertEqual([constraint.to_json() for constraint in affected_range.constraints], expected)

    def test_affected_range_from_cpe_match_ignores_non_moodle_and_non_vulnerable_entries(self) -> None:
        self.assertIsNone(
            affected_range_from_cpe_match(
                {
                    "vulnerable": False,
                    "criteria": "cpe:2.3:a:moodle:moodle:4.1.0:*:*:*:*:*:*:*",
                }
            )
        )
        self.assertIsNone(
            affected_range_from_cpe_match(
                {
                    "vulnerable": True,
                    "criteria": "cpe:2.3:a:mrbs:mrbs:1.2.3:*:*:*:*:*:*:*",
                }
            )
        )

    def test_affected_range_from_cpe_match_rejects_reversed_ranges(self) -> None:
        with self.assertRaises(ValueError):
            affected_range_from_cpe_match(
                {
                    "vulnerable": True,
                    "criteria": "cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "5.1.2",
                    "versionEndExcluding": "5.1.0",
                }
            )

    def test_advisory_record_from_entry_maps_nvd_like_fields_to_internal_contract(self) -> None:
        record = advisory_record_from_entry(
            {
                "cve": {
                    "id": "CVE-2026-26046",
                    "sourceIdentifier": "patrick@puiterwijk.org",
                    "published": "2026-02-21T06:17:00.203",
                    "lastModified": "2026-02-26T19:46:57.600",
                    "vulnStatus": "Analyzed",
                    "descriptions": [
                        {"lang": "en", "value": "English description"},
                        {"lang": "es", "value": "Descripcion"},
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "source": "patrick@puiterwijk.org",
                                "type": "Secondary",
                                "cvssData": {
                                    "version": "3.1",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
                                    "baseScore": 7.2,
                                    "baseSeverity": "HIGH",
                                }
                            }
                        ]
                    },
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "operator": "OR",
                                    "negate": False,
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*",
                                            "versionEndExcluding": "4.5.9",
                                        },
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*",
                                            "versionStartIncluding": "5.0.0",
                                            "versionEndExcluding": "5.0.5",
                                        },
                                    ],
                                }
                            ]
                        }
                    ],
                    "references": [
                        {"url": "https://example.test/CVE-2026-26046"},
                        {"url": "https://example.test/advisory"},
                    ],
                }
            },
            source="manual-fixture",
        )

        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.advisory_id, "CVE-2026-26046")
        self.assertEqual(record.product.to_json(), core_product_json())
        self.assertEqual(record.summary, "English description")
        self.assertEqual(record.severity, "high")
        self.assertEqual(record.source, "manual-fixture")
        self.assertEqual(
            record.references,
            ("https://example.test/CVE-2026-26046", "https://example.test/advisory"),
        )
        self.assertEqual(record.metadata["cvss"], 7.2)
        self.assertEqual(record.metadata["cvss_version"], "3.1")
        self.assertEqual(record.metadata["cvss_vector"], "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(record.metadata["cvss_source"], "patrick@puiterwijk.org")
        self.assertEqual(record.metadata["cvss_type"], "Secondary")
        self.assertEqual(record.metadata["cvss_metric_family"], "cvssMetricV31")
        self.assertEqual(record.metadata["published_at"], "2026-02-21T06:17:00.203")
        self.assertEqual(record.metadata["last_modified_at"], "2026-02-26T19:46:57.600")
        self.assertEqual(record.metadata["vuln_status"], "Analyzed")
        self.assertEqual(record.metadata["source_identifier"], "patrick@puiterwijk.org")
        self.assertEqual(len(record.affected_ranges), 2)
        self.assertEqual(
            [constraint.to_json() for constraint in record.affected_ranges[0].constraints],
            [{"operator": "<", "version": "4.5.9"}],
        )
        self.assertEqual(
            [constraint.to_json() for constraint in record.affected_ranges[1].constraints],
            [
                {"operator": ">=", "version": "5"},
                {"operator": "<", "version": "5.0.5"},
            ],
        )

    def test_advisory_record_from_entry_uses_description_fallback_and_skips_non_moodle_only_entries(self) -> None:
        record = advisory_record_from_entry(
            {
                "cve": {
                    "id": "CVE-2007-1647",
                    "descriptions": [
                        {"lang": "es", "value": "Descripcion primero"},
                    ],
                    "metrics": {},
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:moodle:moodle:1.5.2:*:*:*:*:*:*:*",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
            },
            source="manual-fixture",
        )

        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.summary, "Descripcion primero")
        self.assertEqual(record.severity, "medium")
        self.assertEqual(record.references, ())
        self.assertNotIn("cvss", record.metadata)

        skipped = advisory_record_from_entry(
            {
                "cve": {
                    "id": "CVE-SKIP-ME",
                    "descriptions": [{"lang": "en", "value": "Not a core record"}],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:mrbs:mrbs:1.2.3:*:*:*:*:*:*:*",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
            },
            source="manual-fixture",
        )
        self.assertIsNone(skipped)

    def test_advisory_record_from_entry_uses_cvss_v30_fallback_when_v31_is_missing(self) -> None:
        record = advisory_record_from_entry(
            {
                "cve": {
                    "id": "CVE-V30",
                    "descriptions": [{"lang": "en", "value": "CVSS v3.0 only"}],
                    "metrics": {
                        "cvssMetricV30": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "cvssData": {
                                    "version": "3.0",
                                    "vectorString": "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:H/A:N",
                                    "baseScore": 7.4,
                                    "baseSeverity": "HIGH",
                                }
                            }
                        ]
                    },
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:moodle:moodle:3.0.1:*:*:*:*:*:*:*",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
            },
            source="manual-fixture",
        )

        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.severity, "high")
        self.assertEqual(record.metadata["cvss"], 7.4)
        self.assertEqual(record.metadata["cvss_version"], "3.0")
        self.assertEqual(record.metadata["cvss_vector"], "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:H/A:N")
        self.assertEqual(record.metadata["cvss_source"], "nvd@nist.gov")
        self.assertEqual(record.metadata["cvss_type"], "Primary")
        self.assertEqual(record.metadata["cvss_metric_family"], "cvssMetricV30")

    def test_advisory_record_from_entry_uses_cvss_v2_fallback_when_only_v2_is_present(self) -> None:
        record = advisory_record_from_entry(
            {
                "cve": {
                    "id": "CVE-V2",
                    "descriptions": [{"lang": "en", "value": "CVSS v2 only"}],
                    "metrics": {
                        "cvssMetricV2": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "baseSeverity": "MEDIUM",
                                "cvssData": {
                                    "version": "2.0",
                                    "vectorString": "AV:N/AC:M/Au:N/C:P/I:P/A:P",
                                    "baseScore": 6.8,
                                },
                            }
                        ]
                    },
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:moodle:moodle:1.1.1:*:*:*:*:*:*:*",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
            },
            source="manual-fixture",
        )

        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(record.severity, "medium")
        self.assertEqual(record.metadata["cvss"], 6.8)
        self.assertEqual(record.metadata["cvss_version"], "2.0")
        self.assertEqual(record.metadata["cvss_vector"], "AV:N/AC:M/Au:N/C:P/I:P/A:P")
        self.assertEqual(record.metadata["cvss_source"], "nvd@nist.gov")
        self.assertEqual(record.metadata["cvss_type"], "Primary")
        self.assertEqual(record.metadata["cvss_metric_family"], "cvssMetricV2")

    def test_advisory_record_from_entry_skips_and_configuration_with_external_product_condition(self) -> None:
        record = advisory_record_from_entry(
            {
                "cve": {
                    "id": "CVE-2009-0502",
                    "descriptions": [{"lang": "en", "value": "Conjunctive external dependency"}],
                    "configurations": [
                        {
                            "operator": "AND",
                            "nodes": [
                                {
                                    "operator": "OR",
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:snoopy:snoopy:1.2.3:*:*:*:*:*:*:*",
                                        }
                                    ],
                                },
                                {
                                    "operator": "OR",
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:moodle:moodle:1.9.3:*:*:*:*:*:*:*",
                                        }
                                    ],
                                },
                            ],
                        }
                    ],
                }
            },
            source="manual-fixture",
        )

        self.assertIsNone(record)

    def test_advisory_record_from_entry_collects_ranges_from_nested_or_nodes(self) -> None:
        record = advisory_record_from_entry(
            {
                "cve": {
                    "id": "CVE-NESTED",
                    "descriptions": [{"lang": "en", "value": "Nested OR tree"}],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "operator": "OR",
                                    "nodes": [
                                        {
                                            "operator": "OR",
                                            "cpeMatch": [
                                                {
                                                    "vulnerable": True,
                                                    "criteria": "cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*",
                                                    "versionStartIncluding": "4.4.0",
                                                    "versionEndExcluding": "4.4.11",
                                                }
                                            ],
                                        }
                                    ],
                                }
                            ]
                        }
                    ],
                }
            },
            source="manual-fixture",
        )

        self.assertIsNotNone(record)
        assert record is not None
        self.assertEqual(len(record.affected_ranges), 1)
        self.assertEqual(
            [constraint.to_json() for constraint in record.affected_ranges[0].constraints],
            [
                {"operator": ">=", "version": "4.4"},
                {"operator": "<", "version": "4.4.11"},
            ],
        )

    def test_load_records_from_file_reads_vulnerabilities_payload_and_preserves_order(self) -> None:
        payload = {
            "source": "fixture",
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-ONE",
                        "descriptions": [{"lang": "en", "value": "First advisory"}],
                        "configurations": [
                            {
                                "nodes": [
                                    {
                                        "cpeMatch": [
                                            {
                                                "vulnerable": True,
                                                "criteria": "cpe:2.3:a:moodle:moodle:4.4.5:*:*:*:*:*:*:*",
                                            }
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                },
                {
                    "cve": {
                        "id": "CVE-TWO",
                        "descriptions": [{"lang": "en", "value": "Second advisory"}],
                        "configurations": [
                            {
                                "nodes": [
                                    {
                                        "cpeMatch": [
                                            {
                                                "vulnerable": True,
                                                "criteria": "cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*",
                                                "versionEndExcluding": "4.4.11",
                                            }
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                },
                {
                    "cve": {
                        "id": "CVE-SKIP",
                        "descriptions": [{"lang": "en", "value": "Skipped advisory"}],
                        "configurations": [
                            {
                                "nodes": [
                                    {
                                        "cpeMatch": [
                                            {
                                                "vulnerable": True,
                                                "criteria": "cpe:2.3:a:mrbs:mrbs:1.2.3:*:*:*:*:*:*:*",
                                            }
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                },
            ],
        }

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "moodle_vulns.json"
            path.write_text(json.dumps(payload), encoding="utf-8")

            records = load_records_from_file(path)
            alias_records = load_core_records(path)

        self.assertEqual([record.advisory_id for record in records], ["CVE-ONE", "CVE-TWO"])
        self.assertEqual([record.advisory_id for record in alias_records], ["CVE-ONE", "CVE-TWO"])
        self.assertTrue(all(record.product.to_json() == core_product_json() for record in records))

    def test_load_core_records_uses_bundled_db_by_default(self) -> None:
        self.assertTrue(BUNDLED_CORE_ADVISORY_DB_PATH.exists())

        records = load_core_records()

        self.assertGreater(len(records), 0)
        self.assertTrue(all(record.product.to_json() == core_product_json() for record in records[:5]))

    def test_load_records_from_file_rejects_invalid_top_level_shape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text(json.dumps({"source": "fixture"}), encoding="utf-8")

            with self.assertRaises(TypeError):
                load_records_from_file(path)

    def test_load_records_from_file_rejects_top_level_list_fallback_shape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text(json.dumps([{"cve": {"id": "CVE-ONE"}}]), encoding="utf-8")

            with self.assertRaises(TypeError):
                load_records_from_file(path)

    def test_load_records_from_file_rejects_non_dict_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text(json.dumps({"vulnerabilities": ["wrong"]}), encoding="utf-8")

            with self.assertRaises(TypeError):
                load_records_from_file(path)

    def test_advisory_record_from_entry_requires_wrapped_cve_object(self) -> None:
        with self.assertRaises(TypeError):
            advisory_record_from_entry(
                {
                    "id": "CVE-RAW",
                    "descriptions": [{"lang": "en", "value": "wrong shape"}],
                },
                source="manual-fixture",
            )


def core_product_json() -> dict[str, str]:
    return {
        "cms_name": "moodle",
        "component_type": "core",
        "component_name": "core",
    }


if __name__ == "__main__":
    unittest.main()
