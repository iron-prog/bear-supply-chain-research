"""Capture prespecified benchmark graphs, native inventories and common evidence."""

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

import httpx

from bear_research import native_capture, phase4_go, propagation_capture
from bear_research.study import read_capture
from bear_research.study_capture import (
    canonical_json,
    digest,
    get_record,
    key_id,
    version_key,
    version_url,
)

SYSTEMS = {"PYPI", "NPM", "GO"}


def load_sample(path):
    obj = json.loads(path.read_text())
    if obj.get("schema") != 1 or not isinstance(obj.get("roots"), list):
        raise ValueError("unsupported benchmark sample")
    roots = []
    for row in obj["roots"]:
        if not isinstance(row.get("role"), str) or not row["role"].strip():
            raise ValueError("missing sample role")
        k = version_key(
            dict(zip(("system", "name", "version"), row["key"], strict=True))
        )
        roots.append(k)
    if len(roots) != len(set(roots)) or {r[0] for r in roots} != SYSTEMS:
        raise ValueError("duplicate or incomplete ecosystem sample")
    return roots


def go_roots(roots):
    return tuple((name, version) for system, name, version in roots if system == "GO")


def capture_graphs(sample, output, client):
    if output.exists():
        raise FileExistsError(output)
    roots = load_sample(sample)
    manifest = {
        "schema": 1,
        "roots": [list(k) for k in roots],
        "sample_sha256": digest(sample.read_bytes()),
        "started_at": datetime.now(UTC).isoformat(),
        "records": {"graph": {}},
    }

    def get(root):
        return get_record(client, "GET", version_url(root) + ":dependencies")

    data = {}
    with ThreadPoolExecutor(max_workers=5) as pool:
        for root, record in zip(roots, pool.map(get, roots), strict=True):
            file = "graph-" + digest(key_id(root).encode())[:24] + ".json"
            raw = canonical_json(record).encode()
            data[file] = raw
            manifest["records"]["graph"][key_id(root)] = {
                "file": file,
                "sha256": digest(raw),
            }
    manifest["finished_at"] = datetime.now(UTC).isoformat()
    with ZipFile(output, "x", compression=ZIP_DEFLATED) as z:
        for file, raw in sorted(data.items()):
            z.writestr(file, raw)
        z.writestr("manifest.json", canonical_json(manifest))


def validated_graphs(directory):
    sample = directory / "sample.json"
    roots = load_sample(sample)
    archived, records, manifest = read_capture(directory / "provider.zip")
    if roots != archived or manifest.get("sample_sha256") != digest(
        sample.read_bytes()
    ):
        raise ValueError("benchmark provider archive does not bind sample")
    if set(records.get("graph", {})) != {key_id(k) for k in roots}:
        raise ValueError("benchmark graph response matrix incomplete")
    return roots


def supplemental_keys(directory, roots):
    go = phase4_go.read(directory / "go.zip", go_roots(roots))
    return {tuple(r["key"]) for c in go["cases"] for r in c["osv_evidence"]} | {
        ("GO", *k) for c in go["cases"] for k in c["sbom"]["extra"]
    }


def collect(directory, stage):
    sample = directory / "sample.json"
    roots = load_sample(sample)
    if stage in {"graphs", "all"}:
        with httpx.Client(timeout=25, follow_redirects=False) as client:
            capture_graphs(sample, directory / "provider.zip", client)
    if stage in {"native", "all"}:
        validated_graphs(directory)
        native_capture.capture(directory / "provider.zip", directory / "native.zip")
    if stage in {"go", "all"}:
        phase4_go.capture(directory / "go.zip", go_roots(roots))
    if stage in {"security", "all"}:
        validated_graphs(directory)
        with httpx.Client(timeout=25, follow_redirects=False) as client:
            propagation_capture.capture(
                directory / "provider.zip",
                directory / "native.zip",
                directory / "security.zip",
                client,
                extra_keys=supplemental_keys(directory, roots),
                supplemental_sha256=digest((directory / "go.zip").read_bytes()),
            )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument(
        "--stage", choices=["graphs", "native", "go", "security", "all"], default="all"
    )
    a = parser.parse_args(argv)
    try:
        collect(a.directory, a.stage)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        ImportError,
        httpx.HTTPError,
    ) as exc:
        print(f"Benchmark capture failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
