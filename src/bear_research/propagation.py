"""Measure dependency exposure and evidence sensitivity, not exploitability."""

import argparse
import sys
from collections import defaultdict
from pathlib import Path
from zipfile import BadZipFile

from bear_research.propagation_capture import inventories, needed_keys
from bear_research.study import (
    advisory_groups,
    parse_osv,
    read_capture,
    version_evidence,
)
from bear_research.study_capture import canonical_json, digest

THRESHOLDS = (4, 6, 8)


def fraction(numerator, denominator):
    return numerator / denominator if denominator else None


def bounds(positive, unknown, total):
    return {
        "observed": positive,
        "possible_upper": positive + unknown,
        "lower_fraction": fraction(positive, total),
        "upper_fraction": fraction(positive + unknown, total),
    }


def weight(depth):
    """Illustrative depth-decay sensitivity: direct=4, second=2, deeper=1."""
    if type(depth) is not int or depth < 1:
        raise ValueError("invalid dependency depth")
    return 4 if depth == 1 else 2 if depth == 2 else 1


def exposure(keys, evidence, weights=None):
    """Count one observation per identity, or per explicitly supplied weight."""
    if weights is None:
        weights = dict.fromkeys(keys, 1)
    if set(weights) != set(keys) or any(
        type(v) is not int or v <= 0 for v in weights.values()
    ):
        raise ValueError("invalid weights")
    total = sum(weights.values())
    positive = unknown = complete = scored = 0
    low = dict.fromkeys(THRESHOLDS, 0)
    for key, w in weights.items():
        row = evidence[key]
        osv = row["osv"]
        if osv["status"] in {"match", "no_match"}:
            complete += w
        if osv["ids"]:
            positive += w
        elif osv["status"] != "no_match":
            unknown += w
        sc = row["scorecard"]
        if sc["status"] == "available":
            scored += w
            for t in THRESHOLDS:
                if sc["score"] < t:
                    low[t] += w
    return {
        "denominator": total,
        "osv_complete": complete,
        "osv_match": bounds(positive, unknown, total),
        "scorecard_available": scored,
        "scorecard_coverage": fraction(scored, total),
        "score_below_threshold": {
            str(t): bounds(low[t], total - scored, total) for t in THRESHOLDS
        },
    }


def scope_summary(depths, evidence):
    """Depth None is an unknown relationship, never an invented direct dependency."""
    known = {k: d for k, d in depths.items() if d is not None}
    buckets = {
        "direct": {k for k, d in known.items() if d == 1},
        "depth_2": {k for k, d in known.items() if d == 2},
        "depth_3_plus": {k for k, d in known.items() if d >= 3},
        "unknown_depth": set(depths) - set(known),
    }
    return {
        "inventory": exposure(depths, evidence),
        "depth_known": len(known),
        "depth_buckets": {
            name: exposure(keys, evidence) for name, keys in buckets.items()
        },
        "depth_weighted": exposure(
            known, evidence, {k: weight(d) for k, d in known.items()}
        )
        if len(known) == len(depths)
        else None,
        "dependency_depths": [
            {"key": list(k), "depth": d} for k, d in sorted(depths.items())
        ],
    }


def pooled_depth_exposure(scopes, evidence):
    """Compare direct-only and full root-scoped occurrences, not unique packages."""
    occurrence_depths = {
        (root, key): depth
        for root, depths in scopes.items()
        for key, depth in depths.items()
    }
    occurrence_evidence = {pair: evidence[pair[1]] for pair in occurrence_depths}
    direct = {pair for pair, depth in occurrence_depths.items() if depth == 1}
    transitive = {
        pair
        for pair, depth in occurrence_depths.items()
        if depth is not None and depth > 1
    }
    unknown = {pair for pair, depth in occurrence_depths.items() if depth is None}
    return {
        "root_count": len(scopes),
        "full": exposure(occurrence_depths, occurrence_evidence),
        "direct_only": exposure(direct, occurrence_evidence),
        "known_transitive": exposure(transitive, occurrence_evidence),
        "unknown_depth": exposure(unknown, occurrence_evidence),
        "depth_weighted": exposure(
            occurrence_depths,
            occurrence_evidence,
            {pair: weight(depth) for pair, depth in occurrence_depths.items()},
        )
        if not unknown
        else None,
    }


def native_depths(case):
    keys = {tuple(k): None for k in case["native_dependency_versions"]}
    if case["root"][0] == "NPM":
        details = case["native_details"]
        # Use Phase 2's path-level traversal; includes resolved peer edges.
        for path, depth in details["reachable_location_depths"].items():
            key = tuple(details["location_identities"][path])
            if key in keys and depth > 0:
                keys[key] = min(depth, keys[key]) if keys[key] is not None else depth
    return keys


def partition(provider, native, evidence):
    if provider is None:
        return None
    left, right = set(provider), set(native)
    return {
        "shared": exposure(left & right, evidence),
        "provider_only": exposure(left - right, evidence),
        "native_only": exposure(right - left, evidence),
        "provider_only_keys": [list(k) for k in sorted(left - right)],
        "native_only_keys": [list(k) for k in sorted(right - left)],
        "shared_depth_changes": [
            {"key": list(k), "provider": provider[k], "native": native[k]}
            for k in sorted(left & right)
            if native[k] is not None and provider[k] != native[k]
        ],
    }


def sbom_control(case, native, evidence):
    output = {}
    for mode, scan in case["syft"].items():
        comparison = scan["comparison"]
        observed = (set(native) - {tuple(k) for k in comparison["reference_only"]}) | {
            tuple(k) for k in comparison["observed_only"]
        }
        output[mode] = {
            "identity_recovery": fraction(comparison["exact_matches"], len(native)),
            "observed_inventory": exposure(observed, evidence),
            "missed_native_inventory": exposure(set(native) - observed, evidence),
        }
    return output


def shared_exposure(scopes, evidence, records):
    """Count each root once, even if many paths reach the same dependency."""
    owners = defaultdict(set)
    repos = defaultdict(set)
    advisory_owners = defaultdict(set)
    for root, depths in scopes.items():
        for key in depths:
            owners[key].add(root)
            row = evidence[key]
            if row["repository"]:
                repos[row["repository"]].add(root)
            for advisory in row["osv"]["ids"]:
                advisory_owners[advisory].add(root)
    groups = advisory_groups(records, set(advisory_owners))
    advisory_rows = []
    for group in groups["groups"]:
        affected = set().union(*(advisory_owners[i] for i in group["advisory_ids"]))
        advisory_rows.append(
            {
                "group_id": group["group_id"],
                "roots": [list(k) for k in sorted(affected)],
            }
        )
    return {
        "roots_in_scope": len(scopes),
        "unique_dependencies": exposure(set(owners), evidence),
        "root_dependency_occurrences": sum(len(v) for v in owners.values()),
        "shared_dependencies": [
            {
                "key": list(k),
                "roots": [list(r) for r in sorted(v)],
                "osv": evidence[k]["osv"],
            }
            for k, v in sorted(owners.items())
            if len(v) > 1
        ],
        "shared_candidate_repositories": [
            {"repository": repo, "roots": [list(r) for r in sorted(v)]}
            for repo, v in sorted(repos.items())
            if len(v) > 1
        ],
        "observed_advisory_groups": advisory_rows,
        "unavailable_advisory_details": groups["unavailable_advisory_details"],
        "alias_group_count": groups["alias_group_count"],
    }


def analyze(provider, native, snapshot):
    roots, provider_sets, cases = inventories(provider, native)
    evidence_roots, records, manifest = read_capture(snapshot)
    keys = needed_keys(roots, provider_sets, cases)
    if (
        manifest.get("provider_sha256") != digest(provider.read_bytes())
        or manifest.get("native_sha256") != digest(native.read_bytes())
        or roots != evidence_roots
        or manifest.get("queried_keys") != [list(k) for k in keys]
    ):
        raise ValueError("Phase 3 evidence does not match input snapshots")
    if set(records.get("version", {})) != {"|".join(k) for k in keys}:
        raise ValueError("incomplete version response inventory")
    osv = parse_osv(records)
    evidence = {k: version_evidence(records, k, osv) for k in keys}
    results = []
    profiles = {"linux": {}, "windows": {}}
    for case in cases:
        root = tuple(case["root"])
        status, depths = provider_sets[root]
        native_scope = native_depths(case)
        results.append(
            {
                "case": case["case"],
                "root": list(root),
                "provider_status": status,
                "root_own_scorecard": evidence[root]["scorecard"],
                "provider": scope_summary(depths, evidence)
                if depths is not None
                else None,
                "native": scope_summary(native_scope, evidence),
                "inventory_partition": partition(depths, native_scope, evidence),
                "sbom_controls": sbom_control(case, native_scope, evidence),
            }
        )
        for profile, scopes in profiles.items():
            if root[0] == "NPM" or case["case"].endswith("-" + profile):
                scopes[root] = native_scope
    # Only roots with complete provider graphs in paired comparisons.
    scenarios = {}
    for profile, scopes in profiles.items():
        paired = {
            r: depths
            for r, (status, depths) in provider_sets.items()
            if status == "available" and r in scopes
        }
        native_paired = {r: scopes[r] for r in paired}
        depth_pairs = {
            r: depths
            for r, depths in paired.items()
            if r[0] == "NPM" and all(d is not None for d in native_paired[r].values())
        }
        scenarios[profile] = {
            "root_scoped_provider": pooled_depth_exposure(paired, evidence),
            "root_scoped_native": pooled_depth_exposure(native_paired, evidence),
            "npm_depth_comparison": {
                "provider": pooled_depth_exposure(depth_pairs, evidence),
                "native": pooled_depth_exposure(
                    {r: native_paired[r] for r in depth_pairs}, evidence
                ),
            },
            "provider": shared_exposure(paired, evidence, records),
            "native": shared_exposure(
                {r: scopes[r] for r in paired}, evidence, records
            ),
            "excluded_roots": [list(r) for r in roots if r not in paired],
        }
    return {
        "schema": 1,
        "provider_sha256": manifest["provider_sha256"],
        "native_sha256": manifest["native_sha256"],
        "evidence_sha256": digest(snapshot.read_bytes()),
        "capture_started": manifest["started_at"],
        "capture_finished": manifest["finished_at"],
        "evidence": [evidence[k] for k in keys],
        "provider_root_statuses": [
            {"root": list(r), "status": provider_sets[r][0]} for r in roots
        ],
        "cases": results,
        "paired_root_scenarios": scenarios,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("provider", type=Path)
    parser.add_argument("native", type=Path)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        report = canonical_json(analyze(args.provider, args.native, args.evidence))
        if args.output:
            args.output.write_text(report, encoding="utf-8")
        else:
            print(report, end="")
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        BadZipFile,
    ) as exc:
        print(f"Propagation replay failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
