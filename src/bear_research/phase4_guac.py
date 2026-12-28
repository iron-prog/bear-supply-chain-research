"""Project frozen evidence into a real GUAC graph and reconcile query results."""

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZIP_DEFLATED, BadZipFile, ZipFile

import httpx
from packageurl import PackageURL

from bear_research.native_resolution import provider_edges
from bear_research.phase4_go import distances
from bear_research.phase4_go import read as read_go
from bear_research.propagation import analyze as propagate
from bear_research.propagation import native_depths
from bear_research.propagation_capture import inventories
from bear_research.study import read_capture, response
from bear_research.study_capture import canonical_json, digest, key_id, version_url

TYPES = {"PYPI": "pypi", "NPM": "npm", "GO": "golang"}
SYSTEMS = {v: k for k, v in TYPES.items()}
COLLECTOR = "bear-phase4-projector"
PACKAGE_FIELDS = "type namespaces{namespace names{name versions{version purl}}}"
EDGE_FIELDS = (
    "package{"
    + PACKAGE_FIELDS
    + "} dependencyPackage{"
    + PACKAGE_FIELDS
    + "} dependencyType justification origin collector documentRef"
)
VULN_FIELDS = (
    "package{"
    + PACKAGE_FIELDS
    + "} vulnerability{type vulnerabilityIDs{vulnerabilityID}} "
    "metadata{timeScanned dbUri dbVersion scannerUri scannerVersion "
    "origin collector documentRef}"
)
PACKAGE_QUERY = "{packages(pkgSpec:{}){" + PACKAGE_FIELDS + "}}"
EDGE_QUERY = (
    "query($spec:IsDependencySpec!){IsDependency(isDependencySpec:$spec){"
    + EDGE_FIELDS
    + "}}"
)
VULN_QUERY = "{CertifyVuln(certifyVulnSpec:{}){" + VULN_FIELDS + "}}"
PACKAGE_MUTATION = (
    "mutation($p:[IDorPkgInput!]!){ingestPackages(pkgs:$p){packageVersionID}}"
)
EDGE_MUTATION = (
    "mutation($a:[IDorPkgInput!]!,$b:[IDorPkgInput!]!,$d:[IsDependencyInputSpec!]!)"
    "{ingestDependencies(pkgs:$a,depPkgs:$b,dependencies:$d)}"
)
VULN_MUTATION = (
    "mutation($p:[IDorPkgInput!]!,$v:[IDorVulnerabilityInput!]!,$m:[ScanMetadataInput!]!)"
    "{ingestCertifyVulns(pkgs:$p,vulnerabilities:$v,certifyVulns:$m)}"
)


def package_input(key):
    system, name, version = key
    namespace, _, leaf = name.rpartition("/")
    return {
        "packageInput": {
            "type": TYPES[system],
            "namespace": namespace,
            "name": leaf,
            "version": version,
        }
    }


def package_keys(packages):
    keys = set()
    for package in packages:
        for namespace in package["namespaces"]:
            for name in namespace["names"]:
                for version in name["versions"]:
                    p = PackageURL.from_string(version["purl"])
                    key = (
                        SYSTEMS[p.type],
                        "/".join(x for x in (p.namespace, p.name) if x),
                        p.version,
                    )
                    expected = (
                        SYSTEMS[package["type"]],
                        "/".join(
                            x for x in (namespace["namespace"], name["name"]) if x
                        ),
                        version["version"],
                    )
                    if key != expected or not key[2] or p.qualifiers or p.subpath:
                        raise ValueError(
                            "GUAC package PURL disagrees with graph fields"
                        )
                    keys.add(key)
    return keys


def single_key(package):
    keys = package_keys([package])
    if len(keys) != 1:
        raise ValueError("GUAC edge endpoint is not one exact package version")
    return next(iter(keys))


def plan(provider, native, evidence, go):
    report = propagate(provider, native, evidence)
    roots, provider_sets, cases = inventories(provider, native)
    _, records, _ = read_capture(provider)
    _, security_records, _ = read_capture(evidence)
    packages = {tuple(e["key"]) for e in report["evidence"]}
    scopes = {}
    provider_hash = digest(provider.read_bytes())
    native_hash = digest(native.read_bytes())
    go_hash = digest(go.read_bytes())

    def add(name, root, depths, edges, origin, archive_hash):
        scopes[name] = {
            "root": root,
            "depths": depths,
            "edges": edges,
            "origin": origin,
            "documentRef": f"sha256:{archive_hash}#{name}",
        }
        packages.add(root)
        packages.update(depths)

    for root in roots:
        status, depths = provider_sets[root]
        if status != "available":
            continue
        _, body = response(
            records, "graph", key_id(root), version_url(root) + ":dependencies"
        )
        add(
            "provider:" + key_id(root),
            root,
            depths,
            provider_edges(body, root),
            "deps.dev-frozen-graph",
            provider_hash,
        )
    for case in cases:
        if case["root"][0] != "NPM":
            continue  # Python native inventory has no graph; no fabricated edges.
        root = tuple(case["root"])
        details = case["native_details"]
        keys = {k: tuple(v) for k, v in details["location_identities"].items()}
        reachable = details["reachable_location_depths"]
        edges = {
            (keys[e["source"]], keys[e["target"]])
            for e in details["edges"]
            if e["source"] in reachable and e["target"] in reachable
        }
        add(
            "native:" + case["case"],
            root,
            native_depths(case),
            edges,
            "npm-frozen-lock-import-projection",
            native_hash,
        )
    go_evidence = {}
    for case in read_go(go)["cases"]:
        root = ("GO", *case["root"])
        depths = {("GO", *r["key"]): r["depth"] for r in case["imported_dependencies"]}
        edges = {(("GO", *a), ("GO", *b)) for a, b in case["module_import_edges"]}
        packages.update(("GO", *k) for k in case["selected_dependencies"])
        for row in case["osv_evidence"]:
            key = tuple(row["key"])
            if key in go_evidence:
                raise ValueError(
                    "overlapping Go identities require explicit evidence selection"
                )
            go_evidence[key] = row
        add(
            "go:" + key_id(root),
            root,
            depths,
            edges,
            "go-static-import-projection",
            go_hash,
        )
    # Only positive OSV responses are represented as vulnerability attestations.
    query_times = {}
    for rec in security_records["osv_batch"].values():
        for query in rec["request"]["queries"]:
            system = next(
                k
                for k, v in {"PYPI": "PyPI", "NPM": "npm", "GO": "Go"}.items()
                if v == query["package"]["ecosystem"]
            )
            query_times[(system, query["package"]["name"], query["version"])] = rec[
                "captured_at"
            ]
    evidence_hash = digest(evidence.read_bytes())
    vulns = {}
    statuses = {}

    def add_vulns(key, row, when, archive_hash):
        statuses[key] = row["status"]
        for identifier in row["ids"]:
            vulns[(key, identifier)] = {
                "timeScanned": when,
                "dbUri": "https://api.osv.dev",
                "dbVersion": "not-reported",
                "scannerUri": "https://api.osv.dev/v1/querybatch",
                "scannerVersion": "not-reported",
                "origin": "osv-frozen-query",
                "collector": COLLECTOR,
                "documentRef": "sha256:" + archive_hash,
            }

    for row in report["evidence"]:
        key = tuple(row["key"])
        if key[0] != "GO":
            add_vulns(key, row["osv"], query_times[key], evidence_hash)
    for key, row in go_evidence.items():
        add_vulns(key, row, row["captured_at"], go_hash)
    repositories = {
        tuple(row["key"]): row["repository"]
        for row in report["evidence"]
        if row["key"][0] != "GO" and row["repository"]
    }
    return packages, scopes, vulns, statuses, repositories


def call(client, url, query, variables=None):
    result = client.post(url, json={"query": query, "variables": variables or {}})
    result.raise_for_status()
    obj = result.json()
    if obj.get("errors") or not isinstance(obj.get("data"), dict):
        raise ValueError(f"GUAC GraphQL rejected operation: {obj.get('errors')}")
    return obj["data"]


def validate_url(url):
    p = urlsplit(url)
    if (
        p.scheme != "http"
        or p.hostname not in {"127.0.0.1", "localhost", "::1"}
        or p.path != "/query"
        or p.username
        or p.password
        or p.query
        or p.fragment
    ):
        raise ValueError(
            "GUAC experiment requires a local disposable http /query endpoint"
        )


def ingest(client, url, packages, scopes, vulns):
    if (
        call(client, url, PACKAGE_QUERY)["packages"]
        or call(client, url, EDGE_QUERY, {"spec": {}})["IsDependency"]
        or call(client, url, VULN_QUERY)["CertifyVuln"]
    ):
        raise ValueError("GUAC graph must be empty before experiment")
    p = sorted(packages)
    for i in range(0, len(p), 50):
        call(
            client,
            url,
            PACKAGE_MUTATION,
            {"p": [package_input(k) for k in p[i : i + 50]]},
        )
    for scope in scopes.values():
        edges = sorted(scope["edges"])
        for i in range(0, len(edges), 50):
            chunk = edges[i : i + 50]
            metadata = {
                "dependencyType": "DIRECT",
                "justification": "projected observed edge",
                "origin": scope["origin"],
                "collector": COLLECTOR,
                "documentRef": scope["documentRef"],
            }
            call(
                client,
                url,
                EDGE_MUTATION,
                {
                    "a": [package_input(a) for a, b in chunk],
                    "b": [package_input(b) for a, b in chunk],
                    "d": [metadata for _ in chunk],
                },
            )
    identifiers = sorted({identifier for _, identifier in vulns})
    for i in range(0, len(identifiers), 50):
        call(
            client,
            url,
            "mutation($v:[IDorVulnerabilityInput!]!){ingestVulnerabilities(vulns:$v){vulnerabilityNodeID}}",
            {
                "v": [
                    {"vulnerabilityInput": {"type": "osv", "vulnerabilityID": j}}
                    for j in identifiers[i : i + 50]
                ]
            },
        )
    entries = sorted(vulns.items())
    for i in range(0, len(entries), 50):
        chunk = entries[i : i + 50]
        call(
            client,
            url,
            VULN_MUTATION,
            {
                "p": [package_input(k) for (k, j), m in chunk],
                "v": [
                    {"vulnerabilityInput": {"type": "osv", "vulnerabilityID": j}}
                    for (k, j), m in chunk
                ],
                "m": [m for (k, j), m in chunk],
            },
        )


def capture(provider, native, evidence, go, output, url, version):
    validate_url(url)
    started = datetime.now(UTC).isoformat()
    packages, scopes, vulns, _statuses, _repositories = plan(
        provider, native, evidence, go
    )
    with httpx.Client(trust_env=False, timeout=60) as client:
        ingest(client, url, packages, scopes, vulns)
        captured = {
            "packages.json": call(client, url, PACKAGE_QUERY),
            "vulnerabilities.json": call(client, url, VULN_QUERY),
            "all-edges.json": call(client, url, EDGE_QUERY, {"spec": {}}),
        }
        for i, (_name, scope) in enumerate(sorted(scopes.items())):
            captured[f"scope-{i}.json"] = call(
                client, url, EDGE_QUERY, {"spec": {"documentRef": scope["documentRef"]}}
            )
    raw = {k: canonical_json(v).encode() for k, v in captured.items()}
    manifest = {
        "schema": 1,
        "guac_version": version,
        "started_at": started,
        "finished_at": datetime.now(UTC).isoformat(),
        "inputs": [digest(p.read_bytes()) for p in (provider, native, evidence, go)],
        "scopes": sorted(scopes),
        "files": {k: digest(v) for k, v in raw.items()},
    }
    with ZipFile(output, "x", compression=ZIP_DEFLATED) as archive:
        for k, v in sorted(raw.items()):
            archive.writestr(k, v)
        archive.writestr("manifest.json", canonical_json(manifest))


def read_capture_zip(snapshot):
    with ZipFile(snapshot) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        names = archive.namelist()
        if (
            manifest["schema"] != 1
            or len(names) != len(set(names))
            or set(names) != set(manifest["files"]) | {"manifest.json"}
        ):
            raise ValueError("GUAC archive inventory mismatch")
        data = {}
        for name, expected in manifest["files"].items():
            raw = archive.read(name)
            if Path(name).name != name or digest(raw) != expected:
                raise ValueError("GUAC evidence integrity failure")
            data[name] = json.loads(raw)
    return manifest, data


def compare_sets(expected, observed):
    return {
        "expected": len(expected),
        "observed": len(observed),
        "matches": len(expected & observed),
        "missing": sorted(expected - observed),
        "extra": sorted(observed - expected),
    }


def edge_record(row):
    if (
        row["collector"] != COLLECTOR
        or row["dependencyType"] != "DIRECT"
        or row["justification"] != "projected observed edge"
    ):
        raise ValueError("unexpected GUAC edge provenance")
    return (
        single_key(row["package"]),
        single_key(row["dependencyPackage"]),
        row["documentRef"],
        row["origin"],
    )


def advisory_key(identifier):
    """Known observed ID families; don't case-fold arbitrary opaque identifiers."""
    if re.fullmatch(
        r"(?i:GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|PYSEC-\d{4}-\d+|GO-\d{4}-\d+|CVE-\d{4}-\d+)",
        identifier,
    ):
        return identifier.lower()
    return identifier


def normalize_vulns(rows):
    normalized = {}
    for (key, identifier), metadata in rows.items():
        pair = (key, advisory_key(identifier))
        if pair in normalized:
            raise ValueError("advisory normalization collision")
        normalized[pair] = metadata
    return normalized


def shared_fanout(scopes, depths, repositories):
    owners = defaultdict(set)
    repo_owners = defaultdict(set)
    mapped = set()
    for name, scope in scopes.items():
        root = scope["root"]
        for dep in depths[name]:
            owners[dep].add(root)
            if dep in repositories:
                repo_owners[repositories[dep]].add(root)
                mapped.add(dep)
    shared = {
        (key, tuple(sorted(roots))) for key, roots in owners.items() if len(roots) > 1
    }
    cross = {
        (repo, tuple(sorted(roots)))
        for repo, roots in repo_owners.items()
        if len({r[0] for r in roots}) > 1
    }
    return shared, cross, len(mapped), len(owners)


def replay(provider, native, evidence, go, snapshot):
    packages, scopes, vulns, statuses, repositories = plan(
        provider, native, evidence, go
    )
    manifest, data = read_capture_zip(snapshot)
    if manifest["inputs"] != [
        digest(p.read_bytes()) for p in (provider, native, evidence, go)
    ] or manifest["scopes"] != sorted(scopes):
        raise ValueError("GUAC archive inputs mismatch")
    expected_files = {"packages.json", "vulnerabilities.json", "all-edges.json"} | {
        f"scope-{i}.json" for i in range(len(scopes))
    }
    if set(data) != expected_files:
        raise ValueError("GUAC query matrix incomplete")
    expected_edge_records = {
        (a, b, s["documentRef"], s["origin"])
        for s in scopes.values()
        for a, b in s["edges"]
    }
    global_edges = [edge_record(r) for r in data["all-edges.json"]["IsDependency"]]
    results = []
    scope_observed_depths = {}
    for i, (name, scope) in enumerate(sorted(scopes.items())):
        rows = [edge_record(r) for r in data[f"scope-{i}.json"]["IsDependency"]]
        if any(
            (doc, origin) != (scope["documentRef"], scope["origin"])
            for a, b, doc, origin in rows
        ):
            raise ValueError("GUAC scoped query leaked another evidence document")
        observed = {(a, b) for a, b, doc, origin in rows}
        depth = distances(scope["root"], observed)
        depth.pop(scope["root"])
        scope_observed_depths[name] = depth
        expected_depth = {k: d for k, d in scope["depths"].items() if d is not None}
        results.append(
            {
                "scope": name,
                "edges": compare_sets(scope["edges"], observed),
                "depths": compare_sets(set(expected_depth.items()), set(depth.items())),
                "unknown_depth_count": sum(d is None for d in scope["depths"].values()),
                "duplicate_edge_rows": len(rows) - len(observed),
            }
        )
    observed_vulns = {}
    for row in data["vulnerabilities.json"]["CertifyVuln"]:
        if row["vulnerability"]["type"] != "osv":
            raise ValueError("unexpected vulnerability type")
        key = single_key(row["package"])
        for ident in row["vulnerability"]["vulnerabilityIDs"]:
            pair = (key, ident["vulnerabilityID"])
            if pair in observed_vulns:
                raise ValueError("duplicate vulnerability attestation")
            observed_vulns[pair] = row["metadata"]
    # Preserve literal mismatch, then use only recognized ID-family normalization.
    normalized_expected = normalize_vulns(vulns)
    normalized_observed = normalize_vulns(observed_vulns)
    mismatches = []
    for pair in sorted(set(normalized_expected) & set(normalized_observed)):
        a, b = dict(normalized_expected[pair]), dict(normalized_observed[pair])
        if (
            datetime.fromisoformat(a.pop("timeScanned"))
            != datetime.fromisoformat(b.pop("timeScanned"))
            or a != b
        ):
            mismatches.append(pair)
    for result in results:
        name = result["scope"]
        expected_keys = {k for k, d in scopes[name]["depths"].items() if d is not None}
        observed_keys = set(scope_observed_depths[name])
        expected_pairs = {
            pair for pair in normalized_expected if pair[0] in expected_keys
        }
        observed_pairs = {
            pair for pair in normalized_observed if pair[0] in observed_keys
        }
        result["reachable_osv_attestations"] = compare_sets(
            expected_pairs, observed_pairs
        )
        result["reachable_osv_complete"] = sum(
            statuses.get(k) in {"match", "no_match"} for k in observed_keys
        )
        result["reachable_osv_unknown"] = (
            len(observed_keys) - result["reachable_osv_complete"]
        )
    fanout = {}
    for source in ("provider", "native", "go"):
        group = {name: s for name, s in scopes.items() if name.startswith(source + ":")}
        expected = {
            name: {k: d for k, d in s["depths"].items() if d is not None}
            for name, s in group.items()
        }
        observed = {name: scope_observed_depths[name] for name in group}
        e, ec, _, _ = shared_fanout(group, expected, repositories)
        o, oc, mapped, total = shared_fanout(group, observed, repositories)
        fanout[source] = {
            "shared_exact_identities": compare_sets(e, o),
            "cross_ecosystem_candidate_repositories": compare_sets(ec, oc),
            "repository_mapped_reachable_identities": mapped,
            "reachable_identities": total,
        }
    return {
        "schema": 1,
        "guac_version": manifest["guac_version"],
        "shared_fanout": fanout,
        "packages": compare_sets(
            packages, package_keys(data["packages.json"]["packages"])
        ),
        "all_scoped_edges": compare_sets(expected_edge_records, set(global_edges)),
        "duplicate_global_edge_rows": len(global_edges) - len(set(global_edges)),
        "vulnerability_attestations_literal": compare_sets(
            set(vulns), set(observed_vulns)
        ),
        "vulnerability_attestations": compare_sets(
            set(normalized_expected), set(normalized_observed)
        ),
        "vulnerability_provenance_mismatches": mismatches,
        "scopes": results,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["capture", "replay"])
    for name in ("provider", "native", "evidence", "go", "snapshot"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--url", default="http://127.0.0.1:8080/query")
    parser.add_argument("--guac-version", default="v1.1.0")
    parser.add_argument("--output", type=Path)
    a = parser.parse_args(argv)
    try:
        if a.mode == "capture":
            if a.snapshot.exists():
                raise FileExistsError(a.snapshot)
            capture(
                a.provider,
                a.native,
                a.evidence,
                a.go,
                a.snapshot,
                a.url,
                a.guac_version,
            )
        else:
            report = canonical_json(
                replay(a.provider, a.native, a.evidence, a.go, a.snapshot)
            )
            if a.output:
                a.output.write_text(report)
            else:
                print(report, end="")
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        httpx.HTTPError,
        BadZipFile,
    ) as exc:
        print(f"GUAC experiment failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
