"""Record research input provenance and file integrity."""

import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git_commit(path):
    if not path.exists():
        return None

    return subprocess.check_output(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        text=True,
    ).strip()


def main():
    sample = json.loads((ROOT / "sample.json").read_text())

    repositories = []

    for repository in sample["repositories"]:
        name = repository.rsplit("/", 1)[-1]
        scorecard_path = DATA / f"{name}-scorecard.json"
        sbom_path = DATA / f"{name}-sbom.json"

        entry = {
            "repository": repository,
            "source_commit": git_commit(ROOT / "repos" / name),
            "scorecard_status": "missing",
            "sbom_status": "missing",
        }

        if scorecard_path.exists():
            payload = json.loads(scorecard_path.read_text())

            entry.update(
                {
                    "scorecard_status": "available",
                    "scorecard_date": payload.get("date"),
                    "scorecard_commit": payload.get("repo", {}).get("commit"),
                    "scorecard_version": payload.get("scorecard", {}).get("version"),
                    "scorecard_sha256": sha256(scorecard_path),
                }
            )

        if sbom_path.exists():
            payload = json.loads(sbom_path.read_text())

            entry.update(
                {
                    "sbom_status": "available",
                    "sbom_format": payload.get("bomFormat"),
                    "sbom_spec_version": payload.get("specVersion"),
                    "sbom_timestamp": payload.get("metadata", {}).get("timestamp"),
                    "sbom_tools": payload.get("metadata", {}).get("tools"),
                    "sbom_sha256": sha256(sbom_path),
                }
            )

        if name == "fastapi":
            entry["collection_note"] = (
                "Scorecard request returned HTTP 404 during initial collection."
            )

        if entry.get("scorecard_commit") and entry["source_commit"]:
            entry["source_commit_matches_scorecard"] = (
                entry["source_commit"] == entry["scorecard_commit"]
            )

        repositories.append(entry)

    manifest = {
        "sampling_method": "Convenience sample",
        "repositories": repositories,
        "historical_osv_query": {
            "endpoint": "https://api.osv.dev/v1/query",
            "method": "POST",
            "package": "requests",
            "ecosystem": "PyPI",
            "version": "2.19.0",
            "sha256": sha256(DATA / "osv-sample.json"),
        },
        "files": [
            {
                "path": str(path.relative_to(ROOT)),
                "sha256": sha256(path),
                "bytes": path.stat().st_size,
            }
            for path in sorted(DATA.glob("*.json"))
        ],
    }

    output = ROOT / "provenance.json"

    output.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")

    print(f"Provenance manifest written to {output}")
    print(f"Recorded {len(manifest['files'])} input files")

    for entry in repositories:
        print(
            entry["repository"],
            entry.get("source_commit_matches_scorecard", "unverified"),
        )


if __name__ == "__main__":
    main()
