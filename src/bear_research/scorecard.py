"""Normalize OpenSSF Scorecard results without losing uncertainty."""

import json
from pathlib import Path
from typing import Any


def normalize_check(check: dict[str, Any]) -> dict[str, Any]:
    """Preserve check scores, status and original evidence."""
    score = check.get("score")
    reason = check.get("reason") or ""

    if type(score) is int and 0 <= score <= 10:
        status = "evaluated"
        normalized_score = score
    elif score == -1:
        normalized_score = None
        if "internal error" in reason.lower():
            status = "collection_error"
        else:
            status = "unavailable"
    else:
        normalized_score = None
        status = "unknown"

    return {
        "name": check.get("name"),
        "score": normalized_score,
        "raw_score": score,
        "status": status,
        "reason": reason,
        "details": check.get("details"),
    }


def normalize_scorecard(
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Normalize a repository-level Scorecard response."""
    checks = [normalize_check(check) for check in payload.get("checks", [])]

    evaluated = sum(check["status"] == "evaluated" for check in checks)

    return {
        "repository": payload.get("repo", {}).get("name"),
        "commit": payload.get("repo", {}).get("commit"),
        "date": payload.get("date"),
        "scorecard_version": payload.get("scorecard", {}).get("version"),
        "score": payload.get("score"),
        "status": "available",
        "total_checks": len(checks),
        "evaluated_checks": evaluated,
        "unavailable_checks": len(checks) - evaluated,
        "check_coverage": (evaluated / len(checks) if checks else None),
        "checks": checks,
    }


def load_scorecard(
    repository: str,
    path: Path,
) -> dict[str, Any]:
    """Load cached results while preserving missing repositories."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {
            "repository": repository,
            "status": "missing",
            "score": None,
            "checks": [],
        }
    except (OSError, ValueError) as exc:
        return {
            "repository": repository,
            "status": "invalid_data",
            "score": None,
            "error": str(exc),
            "checks": [],
        }

    if (
        not isinstance(payload, dict)
        or not isinstance(payload.get("repo"), dict)
        or payload["repo"].get("name") != repository
        or not isinstance(payload.get("checks"), list)
        or not all(isinstance(c, dict) for c in payload["checks"])
    ):
        return {
            "repository": repository,
            "status": "invalid_data",
            "score": None,
            "error": "Invalid Scorecard structure or repository mismatch",
            "checks": [],
        }

    return normalize_scorecard(payload)
