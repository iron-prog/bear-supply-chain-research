"""Combine cached security evidence into reproducible research results."""

import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from bear_research.osv import load_osv
from bear_research.sbom import load_sbom
from bear_research.scorecard import load_scorecard


def load_sample(path: Path) -> list[str]:
    """Read and validate the repository sample."""
    payload = json.loads(path.read_text(encoding="utf-8"))

    if not isinstance(payload, dict):
        raise ValueError("Invalid sample manifest")

    repositories = payload.get("repositories")

    if not isinstance(repositories, list) or not repositories:
        raise ValueError("Repository sample must be a nonempty list")

    for repository in repositories:
        if not isinstance(repository, str):
            raise ValueError("Invalid repository identifier")

        parts = repository.split("/")

        if (
            len(parts) != 3
            or parts[0] != "github.com"
            or any(not part or part in {".", ".."} or "\\" in part for part in parts)
        ):
            raise ValueError(f"Invalid repository: {repository}")

    if len(set(repositories)) != len(repositories):
        raise ValueError("Duplicate repositories in sample")

    names = [repo.rsplit("/", 1)[-1] for repo in repositories]

    if len(set(names)) != len(names):
        raise ValueError("Repository cache filename collision")

    return repositories


def analyze_repositories(
    repositories: list[str],
    data_dir: Path,
) -> dict[str, Any]:
    """Analyze cached repository evidence without network access."""
    results = []
    package_repositories = defaultdict(set)
    ecosystem_counts = Counter()

    for repository in repositories:
        name = repository.rsplit("/", 1)[-1]

        scorecard = load_scorecard(
            repository,
            data_dir / f"{name}-scorecard.json",
        )

        sbom = load_sbom(
            data_dir / f"{name}-sbom.json",
        )

        for package in sbom["packages"]:
            package_repositories[package["purl"]].add(repository)
            ecosystem_counts[package["ecosystem"]] += 1

        results.append(
            {
                "repository": repository,
                "scorecard": scorecard,
                "sbom": sbom,
            }
        )

    shared_packages = [
        {
            "purl": purl,
            "repository_count": len(owners),
            "repositories": sorted(owners),
        }
        for purl, owners in package_repositories.items()
        if len(owners) > 1
    ]

    shared_packages.sort(
        key=lambda package: (
            -package["repository_count"],
            package["purl"],
        )
    )

    scorecards = [
        result["scorecard"]
        for result in results
        if result["scorecard"]["status"] == "available"
    ]

    sboms = [
        result["sbom"] for result in results if result["sbom"]["status"] == "available"
    ]

    count = len(repositories)

    summary = {
        "sample_size": count,
        "available_scorecards": len(scorecards),
        "available_sboms": len(sboms),
        "scorecard_coverage": len(scorecards) / count if count else None,
        "sbom_coverage": len(sboms) / count if count else None,
        "unavailable_checks": sum(item["unavailable_checks"] for item in scorecards),
        "raw_components": sum(item["total_components"] for item in sboms),
        "raw_package_entries": sum(item["raw_purl_entries"] for item in sboms),
        "repository_package_identities": sum(item["unique_packages"] for item in sboms),
        "duplicate_package_entries": sum(item["duplicate_entries"] for item in sboms),
        "file_components": sum(item["file_components"] for item in sboms),
        "missing_purls": sum(item["missing_purls"] for item in sboms),
        "global_unique_packages": len(package_repositories),
        "shared_package_identities": len(shared_packages),
        "reported_dependency_graphs": sum(
            item["graph_status"] == "reported" for item in sboms
        ),
        "dependency_records": sum(item["dependency_records"] for item in sboms),
        "dependency_edges": sum(item["dependency_edges"] for item in sboms),
        "ecosystem_counts": dict(sorted(ecosystem_counts.items())),
    }

    return {
        "summary": summary,
        "repositories": results,
        "shared_packages": shared_packages,
    }


def analyze_sample(
    sample_path: Path,
    data_dir: Path,
) -> dict[str, Any]:
    """Run the complete offline research analysis."""
    repositories = load_sample(sample_path)
    result = analyze_repositories(repositories, data_dir)

    result["historical_osv_experiment"] = {
        "package": "requests",
        "ecosystem": "PyPI",
        "version": "2.19.0",
        "purpose": "Advisory alias deduplication validation",
        "result": load_osv(data_dir / "osv-sample.json"),
    }

    result["limitations"] = [
        "Small convenience sample of Python repositories.",
        "Source SBOMs may omit resolved runtime dependencies.",
        "Package scope is inferred from source locations.",
        "Reported graphs may be incomplete.",
        "Shared package identity does not establish inherited risk.",
        "Missing evidence must not be interpreted as zero risk.",
        "Historical OSV results are not current repository findings.",
    ]

    return result
