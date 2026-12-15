"""Normalize OSV advisories using transitive alias grouping."""

import json
from pathlib import Path
from typing import Any


def deduplicate_advisories(
    advisories: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Group advisory records connected by shared identifiers."""
    parents: dict[str, str] = {}

    def find(identifier: str) -> str:
        parents.setdefault(identifier, identifier)

        while parents[identifier] != identifier:
            parents[identifier] = parents[parents[identifier]]
            identifier = parents[identifier]

        return identifier

    def union(left: str, right: str) -> None:
        left_root = find(left)
        right_root = find(right)

        if left_root != right_root:
            parents[max(left_root, right_root)] = min(left_root, right_root)

    for advisory in advisories:
        identifier = advisory["id"]
        find(identifier)

        for alias in advisory.get("aliases") or []:
            union(identifier, alias)

    groups: dict[str, dict[str, Any]] = {}

    for identifier in parents:
        root = find(identifier)

        group = groups.setdefault(
            root,
            {
                "identifiers": set(),
                "advisory_ids": set(),
                "summaries": set(),
                "record_count": 0,
            },
        )

        group["identifiers"].add(identifier)

    for advisory in advisories:
        group = groups[find(advisory["id"])]
        group["advisory_ids"].add(advisory["id"])
        group["record_count"] += 1

        if advisory.get("summary"):
            group["summaries"].add(advisory["summary"])

    results = []

    for group in groups.values():
        identifiers = sorted(group["identifiers"])
        cves = [
            identifier for identifier in identifiers if identifier.startswith("CVE-")
        ]

        results.append(
            {
                "group_id": cves[0] if cves else identifiers[0],
                "identifiers": identifiers,
                "advisory_ids": sorted(group["advisory_ids"]),
                "summaries": sorted(group["summaries"]),
                "record_count": group["record_count"],
            }
        )

    return sorted(results, key=lambda group: group["group_id"])


def normalize_osv(payload: dict[str, Any]) -> dict[str, Any]:
    """Summarize an OSV query response."""
    advisories = payload.get("vulns", [])
    groups = deduplicate_advisories(advisories)

    return {
        "status": "available",
        "raw_advisories": len(advisories),
        "unique_vulnerability_groups": len(groups),
        "duplicate_advisory_records": (len(advisories) - len(groups)),
        "vulnerabilities": groups,
    }


def valid_advisory(advisory: Any) -> bool:
    """Validate fields needed for alias grouping."""
    if not isinstance(advisory, dict):
        return False

    identifier = advisory.get("id")
    aliases = advisory.get("aliases", [])
    summary = advisory.get("summary")

    return (
        isinstance(identifier, str)
        and bool(identifier.strip())
        and isinstance(aliases, list)
        and all(isinstance(alias, str) and bool(alias.strip()) for alias in aliases)
        and (summary is None or isinstance(summary, str))
    )


def load_osv(path: Path) -> dict[str, Any]:
    """Load cached OSV data without treating errors as zero risk."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {
            "status": "missing",
            "vulnerabilities": [],
        }
    except (OSError, ValueError) as exc:
        return {
            "status": "invalid_data",
            "error": str(exc),
            "vulnerabilities": [],
        }

    if (
        not isinstance(payload, dict)
        or "error" in payload
        or not isinstance(payload.get("vulns", []), list)
        or not all(valid_advisory(advisory) for advisory in payload.get("vulns", []))
        or set(payload) - {"vulns"}
    ):
        return {
            "status": "invalid_data",
            "error": "Invalid or unsupported OSV response",
            "vulnerabilities": [],
        }

    return normalize_osv(payload)
