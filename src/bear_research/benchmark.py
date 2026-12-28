"""Evaluate prespecified multi-ecosystem benchmark evidence, without network calls."""

import argparse
import sys
from collections import Counter, defaultdict
from pathlib import Path
from zipfile import BadZipFile

from packaging.version import InvalidVersion, Version

from bear_research.benchmark_capture import go_roots, validated_graphs
from bear_research.native_resolution import compare
from bear_research.phase4_go import read as read_go
from bear_research.propagation import exposure, native_depths, scope_summary
from bear_research.propagation_capture import inventories, needed_keys
from bear_research.study import (
    advisory_groups,
    parse_osv,
    read_capture,
    version_evidence,
)
from bear_research.study_capture import canonical_json, digest, key_id


def ratio(n, d):
    return n / d if d else None


def reconcile(reference, observed):
    result = compare(reference, observed)
    result["reference_recovery"] = ratio(len(reference & observed), len(reference))
    result["observed_agreement"] = ratio(len(reference & observed), len(observed))
    result["jaccard"] = ratio(len(reference & observed), len(reference | observed))
    return result


def scanner_observed(case, mode):
    reference = {tuple(k) for k in case["native_dependency_versions"]}
    scan = case["syft"][mode]["comparison"]
    return (reference - {tuple(k) for k in scan["reference_only"]}) | {
        tuple(k) for k in scan["observed_only"]
    }


def go_scanner_observed(case):
    reference = {("GO", *k) for k in case["selected_dependencies"]}
    scan = case["sbom"]
    return (reference - {("GO", *k) for k in scan["missing"]}) | {
        ("GO", *k) for k in scan["extra"]
    }


def control_faults(reference):
    """Synthetic one-fault controls over real sets, never claimed as live findings."""
    if not reference:
        return None
    keys = sorted(reference)
    key = keys[0]
    missing = set(reference) - {key}
    drift = (key[0], key[1], key[2] + "+bear.synthetic")
    if drift in reference:
        raise ValueError("fault identity collision")
    replaced = missing | {drift}
    omitted = reconcile(reference, missing)
    changed = reconcile(reference, replaced)
    return {
        "missing_detected": bool(omitted["reference_only"]),
        "equal_count_wrong_version_detected": len(replaced) == len(reference)
        and bool(changed["reference_only"])
        and bool(changed["observed_only"]),
        "equal_count_wrong_version_count_check_detected": len(replaced)
        != len(reference),
        "duplicate_rows_detected": len(keys + [key]) != len(set(keys + [key])),
    }


def row(root, profile, depths, provider, evidence, mode, observed, extra_scans=None):
    status, provider_depths = provider
    keys = set(depths)
    known_transitive = {k for k, d in depths.items() if d is not None and d >= 2}
    return {
        "root": list(root),
        "profile": profile,
        "native_scope": scope_summary(depths, evidence),
        "provider_status": status,
        "provider_scope": scope_summary(provider_depths, evidence)
        if provider_depths is not None
        else None,
        "provider_native": reconcile(set(provider_depths), keys)
        if status == "available"
        else None,
        "scanner_mode": mode,
        "scanner": reconcile(keys, observed),
        "scanner_missed_evidence": exposure(keys - observed, evidence),
        "additional_scanner_controls": extra_scans or {},
        "native_transitive_osv_positive": [
            list(k) for k in sorted(known_transitive) if evidence[k]["osv"]["ids"]
        ],
        "provider_transitive_osv_positive": [
            list(k)
            for k, d in sorted((provider_depths or {}).items())
            if d >= 2 and evidence[k]["osv"]["ids"]
        ],
        "root_osv": evidence[root]["osv"],
        "fault_controls": control_faults(keys),
    }


def aggregate_comparisons(comparisons):
    ref = sum(c["reference_count"] for c in comparisons)
    obs = sum(c["observed_count"] for c in comparisons)
    matches = sum(c["exact_matches"] for c in comparisons)
    nonempty = [
        c["reference_recovery"]
        for c in comparisons
        if c["reference_recovery"] is not None
    ]
    return {
        "cases": len(comparisons),
        "nonempty_reference_cases": len(nonempty),
        "reference_occurrences": ref,
        "observed_occurrences": obs,
        "matches": matches,
        "micro_recovery": ratio(matches, ref),
        "micro_observed_agreement": ratio(matches, obs),
        "macro_recovery": sum(nonempty) / len(nonempty) if nonempty else None,
        "empty_reference_cases": len(comparisons) - len(nonempty),
    }


def summarize_cases(cases):
    out = {}
    for system in ("PYPI", "NPM", "GO"):
        group = [r for r in cases if r["root"][0] == system]
        paired = [
            r["provider_native"] for r in group if r["provider_native"] is not None
        ]
        alternative_modes = sorted(
            {mode for r in group for mode in r["additional_scanner_controls"]}
        )
        out[system] = {
            "scanner_controls": {
                mode: aggregate_comparisons(
                    [
                        r["additional_scanner_controls"][mode]
                        for r in group
                        if mode in r["additional_scanner_controls"]
                    ]
                )
                for mode in alternative_modes
            },
            "cases": len(group),
            "provider_native": aggregate_comparisons(paired),
            "scanner": aggregate_comparisons([r["scanner"] for r in group]),
            "native_occurrences": sum(
                r["native_scope"]["inventory"]["denominator"] for r in group
            ),
            "native_osv_complete": sum(
                r["native_scope"]["inventory"]["osv_complete"] for r in group
            ),
            "native_osv_positive_occurrences": sum(
                r["native_scope"]["inventory"]["osv_match"]["observed"] for r in group
            ),
            "native_scorecard_available": sum(
                r["native_scope"]["inventory"]["scorecard_available"] for r in group
            ),
            "native_known_transitive_positive_occurrences": sum(
                len(r["native_transitive_osv_positive"]) for r in group
            ),
            "provider_known_transitive_positive_occurrences": sum(
                len(r["provider_transitive_osv_positive"]) for r in group
            ),
        }
    return out


def fanout(cases, evidence):
    owners = defaultdict(set)
    repository_owners = defaultdict(set)
    for r in cases:
        root = tuple(r["root"])
        for item in r["native_scope"]["dependency_depths"]:
            key = tuple(item["key"])
            owners[key].add(root)
            repo = evidence[key]["repository"]
            if repo:
                repository_owners[repo].add(root)
    return {
        "shared_exact_identities": [
            {"key": list(k), "roots": [list(r) for r in sorted(v)]}
            for k, v in sorted(owners.items())
            if len(v) > 1
        ],
        "cross_ecosystem_candidate_repositories": [
            {"repository": repo, "roots": [list(r) for r in sorted(v)]}
            for repo, v in sorted(repository_owners.items())
            if len({r[0] for r in v}) > 1
        ],
        "mapped_unique_dependencies": sum(
            bool(evidence[k]["repository"]) for k in owners
        ),
        "unique_dependencies": len(owners),
    }


def platform_controls(cases):
    profiles = defaultdict(dict)
    for case in cases:
        if case["root"][0] == "PYPI":
            profiles[tuple(case["root"])][case["profile"]] = {
                tuple(x["key"]) for x in case["native_scope"]["dependency_depths"]
            }
    return [
        {"root": list(root), "linux_windows": reconcile(p["linux"], p["windows"])}
        for root, p in sorted(profiles.items())
    ]


def analyze(directory):
    roots = validated_graphs(directory)
    provider_path = directory / "provider.zip"
    native_path = directory / "native.zip"
    security_path = directory / "security.zip"
    go_path = directory / "go.zip"
    _, provider_sets, native_cases = inventories(provider_path, native_path)
    _, graph_records, _ = read_capture(provider_path)
    root_observations = []
    for root in roots:
        record = graph_records["graph"][key_id(root)]
        if record["status"] == "available":
            selves = [
                n["versionKey"]
                for n in record["body"].get("nodes", [])
                if n.get("relation") == "SELF"
            ]
            for item in selves:
                actual = (item["system"], item["name"], item["version"])
                if actual != root:
                    equivalent = False
                    if root[0] == "PYPI" and actual[:2] == root[:2]:
                        try:
                            equivalent = Version(actual[2]) == Version(root[2])
                        except InvalidVersion:
                            pass
                    root_observations.append(
                        {
                            "requested": list(root),
                            "reported": list(actual),
                            "pep440_equivalent": equivalent,
                        }
                    )
    go_report = read_go(go_path, go_roots(roots))
    keys = set(needed_keys(roots, provider_sets, native_cases))
    for case in go_report["cases"]:
        keys.update(tuple(r["key"]) for r in case["osv_evidence"])
        keys.update(("GO", *k) for k in case["sbom"]["extra"])
    keys = sorted(keys)
    security_roots, records, manifest = read_capture(security_path)
    if (
        security_roots != roots
        or manifest.get("provider_sha256") != digest(provider_path.read_bytes())
        or manifest.get("native_sha256") != digest(native_path.read_bytes())
        or manifest.get("supplemental_sha256") != digest(go_path.read_bytes())
        or manifest["queried_keys"] != [list(k) for k in keys]
    ):
        raise ValueError("benchmark security evidence input binding mismatch")
    if set(records.get("version", {})) != {key_id(k) for k in keys}:
        raise ValueError("benchmark version matrix incomplete")
    osv = parse_osv(records)
    evidence = {k: version_evidence(records, k, osv) for k in keys}
    results = []
    for c in native_cases:
        root = tuple(c["root"])
        profile = c["case"].rsplit("-", 1)[1]
        mode = "requirements_projection" if root[0] == "PYPI" else "native_lock"
        depths = native_depths(c)
        scans = {
            m: reconcile(set(depths), scanner_observed(c, m))
            for m in c["syft"]
            if m != mode
        }
        results.append(
            row(
                root,
                profile,
                depths,
                provider_sets[root],
                evidence,
                mode,
                scanner_observed(c, mode),
                scans,
            )
        )
    for c in go_report["cases"]:
        root = ("GO", *c["root"])
        depths = {("GO", *k): None for k in c["selected_dependencies"]}
        depths.update(
            {("GO", *x["key"]): x["depth"] for x in c["imported_dependencies"]}
        )
        observed = go_scanner_observed(c)
        declared = {("GO", *k) for k in c["go_mod_dependencies"]}
        imported = {k for k, d in depths.items() if d is not None}
        results.append(
            row(
                root,
                "linux-amd64-selected",
                depths,
                provider_sets[root],
                evidence,
                "go_module_file_vs_selected",
                observed,
                {
                    "go_manifest": reconcile(declared, observed),
                    "go_static_import": reconcile(imported, observed),
                },
            )
        )
    controls = [r["fault_controls"] for r in results if r["fault_controls"] is not None]
    primary = [r for r in results if r["profile"] != "windows"]
    secondary = [r for r in results if r["profile"] != "linux"]
    unique_dependencies = {
        tuple(d["key"]) for r in primary for d in r["native_scope"]["dependency_depths"]
    }
    ids = {j for k in unique_dependencies for j in evidence[k]["osv"]["ids"]}
    return {
        "schema": 1,
        "inputs": {
            name: digest((directory / name).read_bytes())
            for name in (
                "sample.json",
                "provider.zip",
                "native.zip",
                "go.zip",
                "security.zip",
            )
        },
        "capture_started": manifest["started_at"],
        "capture_finished": manifest["finished_at"],
        "response_counts": {k: len(v) for k, v in sorted(records.items())},
        "provider_graph_statuses": dict(
            sorted(Counter(s for s, _ in provider_sets.values()).items())
        ),
        "root_count": len(roots),
        "provider_root_identity_discrepancies": root_observations,
        "case_count": len(results),
        "primary_linux": summarize_cases(primary),
        "secondary_windows": summarize_cases(secondary),
        "platform_controls": platform_controls(results),
        "primary_unique_dependency_evidence": exposure(unique_dependencies, evidence),
        "primary_shared_fanout": fanout(primary, evidence),
        "primary_advisory_alias_groups": advisory_groups(records, ids),
        "synthetic_fault_controls": {
            "nonempty_cases": len(controls),
            **{k: sum(c[k] for c in controls) for k in controls[0]},
        }
        if controls
        else {"nonempty_cases": 0},
        "cases": results,
        "evidence": [evidence[k] for k in keys],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--output", type=Path)
    a = parser.parse_args(argv)
    try:
        report = canonical_json(analyze(a.directory))
        if a.output:
            a.output.write_text(report, encoding="utf-8")
        else:
            print(report, end="")
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        BadZipFile,
    ) as exc:
        print(f"Benchmark replay failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
