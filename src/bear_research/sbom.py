"""Normalize CycloneDX SBOMs and preserve dependency evidence."""

import json
from collections import Counter
from pathlib import Path
from typing import Any

from packageurl import PackageURL


def normalize_purl(value: Any) -> str | None:
    """Return a canonical package URL when available."""
    if not isinstance(value, str) or not value.strip():
        return None

    try:
        return PackageURL.from_string(value).to_string()
    except ValueError:
        return None


def extract_locations(component: dict[str, Any]) -> list[str]:
    """Extract source locations recorded by Syft."""
    locations = set()

    for prop in component.get("properties") or []:
        name = prop.get("name", "")
        value = prop.get("value")

        if (
            name.startswith("syft:location:")
            and name.endswith(":path")
            and isinstance(value, str)
        ):
            locations.add(value)

    return sorted(locations)


def classify_scope(location: str) -> str:
    """Infer dependency scope from source location."""
    path = location.lower().replace("\\", "/").strip("/")
    parts = path.split("/")
    filename = parts[-1]

    if path.startswith(".github/workflows/"):
        return "ci"

    if any(part in {"docs", "doc", "documentation"} for part in parts):
        return "documentation"

    if (
        any(part in {"test", "tests", "testing"} for part in parts)
        or filename.startswith("test_")
        or filename in {"requirements-test.txt", "requirements-dev.txt"}
    ):
        return "development"

    if filename in {
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "uv.lock",
        "poetry.lock",
        "requirements.txt",
    }:
        return "manifest"

    return "unknown"


def normalize_sbom(payload: dict[str, Any]) -> dict[str, Any]:
    """Build a deduplicated package inventory."""
    components = payload.get("components") or []
    packages = {}
    missing_purls = 0
    invalid_purls = 0
    file_components = 0
    raw_purl_entries = 0

    for component in components:
        if component.get("type") == "file":
            file_components += 1

        raw_purl = component.get("purl")

        if not raw_purl:
            missing_purls += 1
            continue

        raw_purl_entries += 1
        purl = normalize_purl(raw_purl)

        if purl is None:
            invalid_purls += 1
            continue

        locations = extract_locations(component)
        scopes = {classify_scope(path) for path in locations}

        if not scopes:
            scopes = {"unknown"}

        if purl not in packages:
            parsed = PackageURL.from_string(purl)

            packages[purl] = {
                "purl": purl,
                "name": parsed.name,
                "namespace": parsed.namespace,
                "version": parsed.version,
                "ecosystem": parsed.type,
                "occurrences": 0,
                "locations": set(),
                "scopes": set(),
                "bom_refs": set(),
            }

        package = packages[purl]
        package["occurrences"] += 1
        package["locations"].update(locations)
        package["scopes"].update(scopes)

        if component.get("bom-ref"):
            package["bom_refs"].add(component["bom-ref"])

    inventory = []

    for purl in sorted(packages):
        package = packages[purl]

        for key in ("locations", "scopes", "bom_refs"):
            package[key] = sorted(package[key])

        inventory.append(package)

    relationships = payload.get("dependencies") or []

    ecosystem_counts = Counter(package["ecosystem"] for package in inventory)

    scope_counts = Counter(
        scope for package in inventory for scope in package["scopes"]
    )

    return {
        "status": "available",
        "total_components": len(components),
        "file_components": file_components,
        "missing_purls": missing_purls,
        "invalid_purls": invalid_purls,
        "raw_purl_entries": raw_purl_entries,
        "unique_packages": len(inventory),
        "duplicate_entries": (raw_purl_entries - invalid_purls - len(inventory)),
        "dependency_records": len(relationships),
        "dependency_edges": sum(
            len(record.get("dependsOn") or []) for record in relationships
        ),
        "graph_status": ("reported" if relationships else "not_reported"),
        "ecosystem_counts": dict(sorted(ecosystem_counts.items())),
        "scope_counts": dict(sorted(scope_counts.items())),
        "packages": inventory,
    }


def load_sbom(path: Path) -> dict[str, Any]:
    """Load a cached CycloneDX SBOM."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"status": "missing", "packages": []}
    except (OSError, ValueError) as exc:
        return {
            "status": "invalid_data",
            "error": str(exc),
            "packages": [],
        }

    if (
        not isinstance(payload, dict)
        or payload.get("bomFormat") != "CycloneDX"
        or not isinstance(payload.get("components"), list)
        or not all(isinstance(component, dict) for component in payload["components"])
    ):
        return {
            "status": "invalid_data",
            "error": "Invalid CycloneDX SBOM structure",
            "packages": [],
        }

    return normalize_sbom(payload)
