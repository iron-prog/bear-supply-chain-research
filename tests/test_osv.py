import json

import pytest

from bear_research.osv import (
    deduplicate_advisories,
    load_osv,
    normalize_osv,
)


def test_shared_alias():
    advisories = [
        {
            "id": "GHSA-example",
            "aliases": ["CVE-2024-1234"],
        },
        {
            "id": "PYSEC-example",
            "aliases": ["CVE-2024-1234"],
        },
    ]

    result = normalize_osv({"vulns": advisories})

    assert result["raw_advisories"] == 2
    assert result["unique_vulnerability_groups"] == 1
    assert result["duplicate_advisory_records"] == 1


def test_transitive_alias_grouping():
    advisories = [
        {"id": "A", "aliases": ["B"]},
        {"id": "C", "aliases": ["D"]},
        {"id": "B", "aliases": ["C"]},
    ]

    groups = deduplicate_advisories(advisories)

    assert len(groups) == 1
    assert groups[0]["identifiers"] == ["A", "B", "C", "D"]


def test_unrelated_advisories():
    groups = deduplicate_advisories(
        [
            {"id": "A"},
            {"id": "B"},
        ]
    )

    assert len(groups) == 2


def test_duplicate_records():
    groups = deduplicate_advisories(
        [
            {"id": "A"},
            {"id": "A"},
        ]
    )

    assert len(groups) == 1
    assert groups[0]["record_count"] == 2
    assert groups[0]["advisory_ids"] == ["A"]


def test_preserve_summaries():
    groups = deduplicate_advisories(
        [
            {
                "id": "A",
                "aliases": ["B"],
                "summary": "First description",
            },
            {
                "id": "B",
                "summary": "Second description",
            },
        ]
    )

    assert groups[0]["summaries"] == [
        "First description",
        "Second description",
    ]


def test_deterministic_order():
    advisories = [
        {"id": "A", "aliases": ["B"]},
        {"id": "B", "aliases": ["C"]},
        {"id": "D"},
    ]

    assert deduplicate_advisories(advisories) == deduplicate_advisories(
        list(reversed(advisories))
    )


def test_empty_response():
    result = normalize_osv({})

    assert result["status"] == "available"
    assert result["raw_advisories"] == 0
    assert result["unique_vulnerability_groups"] == 0


def test_missing_response(tmp_path):
    result = load_osv(tmp_path / "missing.json")

    assert result["status"] == "missing"
    assert "raw_advisories" not in result


def test_invalid_json(tmp_path):
    path = tmp_path / "invalid.json"
    path.write_text("invalid JSON")

    assert load_osv(path)["status"] == "invalid_data"


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {"error": "request failed"},
        {"vulns": None},
        {"vulns": [{}]},
        {"vulns": [{"id": ""}]},
        {"vulns": [{"id": "A", "aliases": "B"}]},
        {"vulns": [{"id": "A", "aliases": [123]}]},
        {"vulns": [{"id": "A", "summary": 123}]},
        {"unexpected": True},
    ],
)
def test_invalid_response(tmp_path, payload):
    path = tmp_path / "response.json"
    path.write_text(json.dumps(payload))

    assert load_osv(path)["status"] == "invalid_data"


def test_valid_cached_response(tmp_path):
    path = tmp_path / "response.json"
    path.write_text(
        json.dumps(
            {
                "vulns": [{"id": "A"}],
            }
        )
    )

    result = load_osv(path)

    assert result["status"] == "available"
    assert result["unique_vulnerability_groups"] == 1


def test_five_vulnerability_groups():
    advisories = []

    for number in range(5):
        cve = f"CVE-2024-{1000 + number}"

        advisories.extend(
            [
                {
                    "id": f"GHSA-example-{number}",
                    "aliases": [cve],
                },
                {
                    "id": f"PYSEC-example-{number}",
                    "aliases": [cve],
                },
            ]
        )

    result = normalize_osv({"vulns": advisories})

    assert result["raw_advisories"] == 10
    assert result["unique_vulnerability_groups"] == 5
    assert result["duplicate_advisory_records"] == 5
