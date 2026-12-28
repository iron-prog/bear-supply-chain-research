"""Capture a common evidence window for all Phase 3 dependency identities."""

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote
from zipfile import ZIP_DEFLATED, ZipFile

import httpx

from bear_research.native_resolution import analyze as native_analyze
from bear_research.study import graph_depths, read_capture, response
from bear_research.study_capture import (
    canonical_json,
    digest,
    get_record,
    key_id,
    osv_query,
    repo_candidates,
    source_spellings,
    version_key,
    version_url,
)


def inventories(provider, native):
    roots, records, _ = read_capture(provider)
    native_report = native_analyze(native, provider)
    provider_sets = {}
    for root in roots:
        status, body = response(
            records, "graph", key_id(root), version_url(root) + ":dependencies"
        )
        depths = None
        if status == "available":
            try:
                depths, meta = graph_depths(body, root)
                status = meta["status"]
            except (ValueError, KeyError, TypeError, AttributeError):
                status = "invalid_data"
        provider_sets[root] = (status, depths)
    return roots, provider_sets, native_report["cases"]


def needed_keys(roots, provider_sets, cases):
    keys = set(roots)
    for _, depths in provider_sets.values():
        keys.update(depths or {})
    for case in cases:
        keys.update(tuple(k) for k in case["native_dependency_versions"])
        for scan in case["syft"].values():
            keys.update(tuple(k) for k in scan["comparison"]["observed_only"])
    return sorted(keys)


def capture(
    provider, native, output, client, *, extra_keys=(), supplemental_sha256=None
):
    if output.exists():
        raise FileExistsError(output)
    roots, provider_sets, cases = inventories(provider, native)
    keys = sorted(set(needed_keys(roots, provider_sets, cases)) | set(extra_keys))
    manifest = {
        "schema": 1,
        "roots": [list(k) for k in roots],
        "provider_sha256": digest(provider.read_bytes()),
        "native_sha256": digest(native.read_bytes()),
        "queried_keys": [list(k) for k in keys],
        "started_at": datetime.now(UTC).isoformat(),
        "records": {},
    }
    if supplemental_sha256 is not None:
        manifest["supplemental_sha256"] = supplemental_sha256
    data = {}

    def store(kind, identifier, record):
        file = kind + "-" + digest(identifier.encode())[:24] + ".json"
        raw = canonical_json(record).encode()
        data[file] = raw
        manifest["records"].setdefault(kind, {})[identifier] = {
            "file": file,
            "sha256": digest(raw),
        }

    def get(url):
        return get_record(client, "GET", url)

    repos = set()
    with ThreadPoolExecutor(max_workers=8) as pool:
        for key, record in zip(
            keys, pool.map(get, map(version_url, keys)), strict=True
        ):
            store("version", key_id(key), record)
            if record["status"] == "available":
                try:
                    if version_key(record["body"]["versionKey"]) == key:
                        candidates = repo_candidates(record["body"])
                        repos.update(candidates)
                        for candidate in candidates:
                            repos.update(source_spellings(record["body"], candidate))
                except (KeyError, TypeError, ValueError):
                    pass
        print(
            f"Collected {len(keys)} version responses; "
            f"{len(repos)} repository spellings",
            flush=True,
        )
        repos = sorted(repos)
        urls = [f"https://api.securityscorecards.dev/projects/{repo}" for repo in repos]
        for repo, record in zip(repos, pool.map(get, urls), strict=True):
            store("scorecard", repo, record)
        ids = set()
        for start in range(0, len(keys), 50):
            request = {"queries": [osv_query(k) for k in keys[start : start + 50]]}
            record = get_record(
                client, "POST", "https://api.osv.dev/v1/querybatch", request
            )
            store("osv_batch", str(start // 50), record)
            if record["status"] == "available":
                results = record["body"].get("results")
                for result in results if isinstance(results, list) else []:
                    if isinstance(result, dict) and isinstance(
                        result.get("vulns", []), list
                    ):
                        ids.update(
                            v["id"]
                            for v in result.get("vulns", [])
                            if isinstance(v, dict) and isinstance(v.get("id"), str)
                        )
        ids = sorted(ids)
        for identifier, record in zip(
            ids,
            pool.map(
                get, ["https://api.osv.dev/v1/vulns/" + quote(i, safe="") for i in ids]
            ),
            strict=True,
        ):
            store("advisory", identifier, record)
    manifest["finished_at"] = datetime.now(UTC).isoformat()
    with ZipFile(output, "x", compression=ZIP_DEFLATED) as archive:
        for file, raw in sorted(data.items()):
            archive.writestr(file, raw)
        archive.writestr("manifest.json", canonical_json(manifest))
    print(f"Captured {len(data)} responses.", flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("provider", type=Path)
    parser.add_argument("native", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    try:
        with httpx.Client(timeout=25, follow_redirects=False) as client:
            capture(args.provider, args.native, args.output, client)
    except (OSError, ValueError, KeyError, TypeError, ImportError) as exc:
        print(f"Capture failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
