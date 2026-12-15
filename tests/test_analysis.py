import json

import pytest

from bear_research.analysis import (
    analyze_repositories,
    analyze_sample,
    load_sample,
)


def write_json(path, payload):
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_missing_repository_is_preserved(tmp_path):
    result = analyze_repositories(
        ["github.com/example/project"],
        tmp_path,
    )

    assert result["summary"]["sample_size"] == 1
    assert result["summary"]["scorecard_coverage"] == 0
    assert result["summary"]["sbom_coverage"] == 0
    assert result["repositories"][0]["sbom"]["status"] == "missing"


def test_shared_package_identity(tmp_path):
    purl = "pkg:pypi/example@1.0.0"

    payload = {
        "bomFormat": "CycloneDX",
        "components": [
            {"type": "library", "purl": purl},
        ],
    }

    write_json(tmp_path / "first-sbom.json", payload)
    write_json(tmp_path / "second-sbom.json", payload)

    result = analyze_repositories(
        [
            "github.com/example/first",
            "github.com/example/second",
        ],
        tmp_path,
    )

    summary = result["summary"]

    assert summary["available_sboms"] == 2
    assert summary["repository_package_identities"] == 2
    assert summary["global_unique_packages"] == 1
    assert summary["shared_package_identities"] == 1

    shared = result["shared_packages"][0]

    assert shared["purl"] == purl
    assert shared["repository_count"] == 2


def test_empty_sample_analysis(tmp_path):
    result = analyze_repositories([], tmp_path)

    assert result["summary"]["sample_size"] == 0
    assert result["summary"]["scorecard_coverage"] is None


def test_valid_sample(tmp_path):
    path = tmp_path / "sample.json"
    repositories = ["github.com/example/project"]

    write_json(path, {"repositories": repositories})

    assert load_sample(path) == repositories


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {},
        {"repositories": []},
        {"repositories": [123]},
        {"repositories": ["invalid"]},
        {"repositories": ["github.com/example/.."]},
        {
            "repositories": [
                "github.com/example/project",
                "github.com/example/project",
            ],
        },
        {
            "repositories": [
                "github.com/first/project",
                "github.com/second/project",
            ],
        },
    ],
)
def test_invalid_sample(tmp_path, payload):
    path = tmp_path / "sample.json"
    write_json(path, payload)

    with pytest.raises(ValueError):
        load_sample(path)


def test_historical_osv_is_separate(tmp_path):
    sample = tmp_path / "sample.json"

    write_json(
        sample,
        {"repositories": ["github.com/example/project"]},
    )

    write_json(
        tmp_path / "osv-sample.json",
        {"vulns": [{"id": "EXAMPLE-1"}]},
    )

    result = analyze_sample(sample, tmp_path)
    experiment = result["historical_osv_experiment"]

    assert experiment["version"] == "2.19.0"
    assert experiment["result"]["unique_vulnerability_groups"] == 1
    assert "vulnerabilities" not in result["repositories"][0]
    assert result["limitations"]
