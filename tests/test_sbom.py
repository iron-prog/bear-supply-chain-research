import json

import pytest

from bear_research.sbom import (
    classify_scope,
    extract_locations,
    load_sbom,
    normalize_purl,
    normalize_sbom,
)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/.github/workflows/test.yml", "ci"),
        ("/docs/requirements.txt", "documentation"),
        ("/tests/requirements.txt", "development"),
        ("/requirements-dev.txt", "development"),
        ("/uv.lock", "manifest"),
        ("/pyproject.toml", "manifest"),
        ("/random.txt", "unknown"),
    ],
)
def test_scope_classification(path, expected):
    assert classify_scope(path) == expected


@pytest.mark.parametrize("value", [None, "", "invalid", 123])
def test_invalid_purl(value):
    assert normalize_purl(value) is None


def test_valid_purl():
    assert normalize_purl("pkg:pypi/requests@2.19.0") == "pkg:pypi/requests@2.19.0"


def make_component(purl, location, ref):
    return {
        "type": "library",
        "purl": purl,
        "bom-ref": ref,
        "properties": [
            {
                "name": "syft:location:0:path",
                "value": location,
            },
        ],
    }


def test_extract_locations():
    component = make_component(
        "pkg:pypi/requests@2.19.0",
        "/docs/requirements.txt",
        "ref-1",
    )

    assert extract_locations(component) == ["/docs/requirements.txt"]


def test_duplicate_packages_preserve_occurrences():
    purl = "pkg:github/actions/checkout@v7.0.0"

    payload = {
        "components": [
            make_component(
                purl,
                "/.github/workflows/test.yml",
                "ref-1",
            ),
            make_component(
                purl,
                "/.github/workflows/build.yml",
                "ref-2",
            ),
        ],
    }

    result = normalize_sbom(payload)

    assert result["total_components"] == 2
    assert result["unique_packages"] == 1
    assert result["duplicate_entries"] == 1

    package = result["packages"][0]

    assert package["occurrences"] == 2
    assert package["scopes"] == ["ci"]
    assert len(package["locations"]) == 2
    assert len(package["bom_refs"]) == 2


def test_multiple_scopes_are_preserved():
    purl = "pkg:pypi/requests@2.19.0"

    result = normalize_sbom(
        {
            "components": [
                make_component(purl, "/uv.lock", "ref-1"),
                make_component(
                    purl,
                    "/docs/requirements.txt",
                    "ref-2",
                ),
            ],
        }
    )

    assert result["packages"][0]["scopes"] == [
        "documentation",
        "manifest",
    ]


def test_missing_and_invalid_purls():
    result = normalize_sbom(
        {
            "components": [
                {"type": "file", "name": "requirements.txt"},
                {"type": "library", "purl": "invalid"},
                {"type": "library"},
            ],
        }
    )

    assert result["file_components"] == 1
    assert result["missing_purls"] == 2
    assert result["invalid_purls"] == 1
    assert result["unique_packages"] == 0


def test_missing_graph_is_not_empty_dependency_claim():
    result = normalize_sbom({"components": []})

    assert result["dependency_records"] == 0
    assert result["graph_status"] == "not_reported"


def test_dependency_edges():
    result = normalize_sbom(
        {
            "components": [],
            "dependencies": [
                {"ref": "a", "dependsOn": ["b", "c"]},
                {"ref": "b", "dependsOn": []},
            ],
        }
    )

    assert result["dependency_records"] == 2
    assert result["dependency_edges"] == 2
    assert result["graph_status"] == "reported"


def test_missing_sbom(tmp_path):
    result = load_sbom(tmp_path / "missing.json")

    assert result["status"] == "missing"


def test_invalid_json(tmp_path):
    path = tmp_path / "invalid.json"
    path.write_text("invalid JSON")

    assert load_sbom(path)["status"] == "invalid_data"


def test_invalid_structure(tmp_path):
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps({"components": []}))

    assert load_sbom(path)["status"] == "invalid_data"


def test_valid_sbom(tmp_path):
    path = tmp_path / "valid.json"
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "components": [],
            }
        )
    )

    assert load_sbom(path)["status"] == "available"
