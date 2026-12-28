"""Stress-test an illustrative inherited-exposure index on frozen real evidence."""

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from fractions import Fraction
from itertools import combinations
from pathlib import Path

from bear_research.benchmark import analyze as benchmark
from bear_research.benchmark_capture import go_roots, validated_graphs
from bear_research.phase4_go import read as read_go
from bear_research.study_capture import canonical_json, digest

ZERO = Fraction(0)
ONE = Fraction(1)
UNKNOWN = (ZERO, ONE)
PROTOCOL = {
    "schema": 1,
    "osv_weights_percent": [0, 25, 50, 75, 100],
    "depth_policies": ["flat", "decay_unknown_deep", "decay_unknown_direct"],
    "baseline": {"osv_weight_percent": 50, "depth_policy": "flat"},
    "top_k": 3,
    "mask_percent": [0, 25, 50, 100],
    "mask_seeds": list(range(20)),
    "mask_channels": ["osv", "scorecard", "both"],
    "scope_controls": [
        "provider",
        "scanner",
        "python_raw_pylock",
        "go_manifest",
        "go_static_import",
        "python_windows",
    ],
    "mapping_controls": ["source_spelling", "strict_https_same_candidate"],
}


def components(row, *, mask_osv=False, mask_score=False, mapping="canonical"):
    """Known observed binary advisory state and inverse Scorecard, not probability."""
    osv = row["osv"]
    if mask_osv:
        vulnerability = UNKNOWN
    elif osv["ids"]:
        vulnerability = (ONE, ONE)
    elif osv["status"] == "no_match":
        vulnerability = (ZERO, ZERO)
    else:
        vulnerability = UNKNOWN
    if mapping == "canonical":
        sc = row["scorecard"]
    elif mapping == "source_spelling":
        sc = row["source_spelling_scorecard"]
    elif mapping == "strict_https_same_candidate":
        # Do not reassign ambiguous/different candidates or fetch new evidence.
        sc = (
            row["scorecard"]
            if (
                row["repository"]
                and row["https_only_candidates"] == [row["repository"]]
            )
            else {"status": "unmapped"}
        )
    else:
        raise ValueError("unknown mapping policy")
    if mask_score or sc["status"] != "available":
        maturity = UNKNOWN
    else:
        score = sc["score"]
        if type(score) not in (int, float) or not 0 <= score <= 10:
            raise ValueError("invalid Scorecard score")
        risk = ONE - Fraction(str(score)) / 10
        maturity = (risk, risk)
    return vulnerability, maturity


def depth_weight(depth, policy):
    if depth is not None and (type(depth) is not int or depth < 1):
        raise ValueError("invalid depth")
    if policy == "flat":
        return 1
    if policy not in {"decay_unknown_deep", "decay_unknown_direct"}:
        raise ValueError("unknown depth policy")
    if depth is None:
        return 1 if policy == "decay_unknown_deep" else 4
    return 4 if depth == 1 else 2 if depth == 2 else 1


def score_scope(
    scope,
    evidence,
    osv_weight=50,
    policy="flat",
    *,
    masked_osv=frozenset(),
    masked_repositories=frozenset(),
    mapping="canonical",
):
    """Return exact rational lower/upper bounds conditional on a fixed scope."""
    if type(osv_weight) is not int or not 0 <= osv_weight <= 100:
        raise ValueError("invalid OSV weight")
    if not scope:
        return None
    alpha = Fraction(osv_weight, 100)
    lower = upper = ZERO
    total = 0
    for key, depth in sorted(scope.items()):
        row = evidence[key]
        v, m = components(
            row,
            mask_osv=key in masked_osv,
            mask_score=row["repository"] in masked_repositories,
            mapping=mapping,
        )
        w = depth_weight(depth, policy)
        total += w
        lower += w * (alpha * v[0] + (ONE - alpha) * m[0])
        upper += w * (alpha * v[1] + (ONE - alpha) * m[1])
    return lower / total, upper / total


def midpoint(interval):
    return sum(interval, ZERO) / 2


def rank(intervals, top_k):
    """Exact competition midpoint ranks and conservative positional rank bounds."""
    valid = {k: v for k, v in intervals.items() if v is not None}
    mids = {k: midpoint(v) for k, v in valid.items()}
    result = {}
    for root, (lo, hi) in sorted(valid.items()):
        result[root] = {
            "midpoint_rank": 1 + sum(m > mids[root] for m in mids.values()),
            "best_position": 1 + sum(v[0] > hi for v in valid.values()),
            "worst_position": len(valid) - sum(v[1] < lo for v in valid.values()),
        }
    return {
        "ranks": result,
        "top_k_including_ties": sorted(
            k for k, r in result.items() if r["midpoint_rank"] <= top_k
        ),
        "certain_top_k_positions": sorted(
            k for k, r in result.items() if r["worst_position"] <= top_k
        ),
        "possible_top_k_positions": sorted(
            k for k, r in result.items() if r["best_position"] <= top_k
        ),
    }


def sign(a, b):
    return (a > b) - (a < b)


def compare_rankings(left, right, top_k):
    """Restrict rankings to the common nonempty cohort; account for ties explicitly."""
    available = sorted(
        k
        for k in left.keys() & right.keys()
        if left[k] is not None and right[k] is not None
    )
    a = {k: left[k] for k in available}
    b = {k: right[k] for k in available}
    ra = rank(a, top_k)
    rb = rank(b, top_k)
    at = set(ra["top_k_including_ties"])
    bt = set(rb["top_k_including_ties"])
    same = reversals = tie_changes = both_tied = 0
    for x, y in combinations(available, 2):
        p = sign(midpoint(a[x]), midpoint(a[y]))
        q = sign(midpoint(b[x]), midpoint(b[y]))
        if p == q:
            if p:
                same += 1
            else:
                both_tied += 1
        elif p and q:
            reversals += 1
        else:
            tie_changes += 1
    comparable = same + reversals
    return {
        "paired_roots": len(available),
        "compared_pairs": len(available) * (len(available) - 1) // 2,
        "concordant_strict_pairs": same,
        "strict_reversals": reversals,
        "tie_transitions": tie_changes,
        "tied_in_both": both_tied,
        "strict_pair_agreement": float(Fraction(same, comparable))
        if comparable
        else None,
        "max_midpoint_rank_shift": max(
            (
                abs(ra["ranks"][k]["midpoint_rank"] - rb["ranks"][k]["midpoint_rank"])
                for k in available
            ),
            default=None,
        ),
        "top_k_jaccard": float(Fraction(len(at & bt), len(at | bt)))
        if at | bt
        else None,
        "baseline_top_k": [list(k) for k in sorted(at)],
        "alternative_top_k": [list(k) for k in sorted(bt)],
        "paired_score_changes": [
            {
                "root": list(k),
                "midpoint_change": float(midpoint(b[k]) - midpoint(a[k])),
                "interval_width_change": float(b[k][1] - b[k][0] - a[k][1] + a[k][0]),
            }
            for k in available
        ],
        "excluded": [
            {
                "root": list(k),
                "baseline": "absent"
                if k not in left
                else "empty"
                if left[k] is None
                else "nonempty",
                "alternative": "absent"
                if k not in right
                else "empty"
                if right[k] is None
                else "nonempty",
            }
            for k in sorted(left.keys() | right.keys())
            if k not in a
        ],
    }


def describe(intervals, scope, top_k):
    ranks = rank(intervals, top_k)
    return {
        "roots": [
            {
                "root": list(k),
                "dependencies": len(scope[k]),
                "lower": float(v[0]) if v is not None else None,
                "upper": float(v[1]) if v is not None else None,
                "midpoint": float(midpoint(v)) if v is not None else None,
                "rank": ranks["ranks"].get(k),
            }
            for k, v in sorted(intervals.items())
        ],
        "rankable_roots": len(ranks["ranks"]),
        "mean_interval_width": mean_width(intervals),
        **{
            name: [list(k) for k in values]
            for name, values in ranks.items()
            if name != "ranks"
        },
    }


def mean_width(intervals):
    widths = [v[1] - v[0] for v in intervals.values() if v is not None]
    return float(sum(widths, ZERO) / len(widths)) if widths else None


def read_depths(scope):
    result = {}
    for item in scope["dependency_depths"]:
        key = tuple(item["key"])
        if key in result:
            raise ValueError("duplicate scope identity")
        result[key] = item["depth"]
    return result


def observed_scope(reference, comparison):
    missing = {tuple(k) for k in comparison["reference_only"]}
    extra = {tuple(k) for k in comparison["observed_only"]}
    if not missing <= reference.keys() or extra & reference.keys():
        raise ValueError("inconsistent scanner comparison")
    return {k: d for k, d in reference.items() if k not in missing} | dict.fromkeys(
        extra
    )


def scopes(report):
    native = {}
    alternatives = {name: {} for name in PROTOCOL["scope_controls"]}
    for case in report["cases"]:
        root = tuple(case["root"])
        current = read_depths(case["native_scope"])
        if root in current:
            raise ValueError("root in inherited scope")
        if case["profile"] == "windows":
            alternatives["python_windows"][root] = current
            continue
        if root in native:
            raise ValueError("duplicate primary root")
        native[root] = current
        if case["provider_status"] == "available":
            alternatives["provider"][root] = read_depths(case["provider_scope"])
        alternatives["scanner"][root] = observed_scope(current, case["scanner"])
        for mode, comp in case["additional_scanner_controls"].items():
            if mode == "go_static_import":
                # Known static-import depths come from the native Go archive.
                alternatives[mode][root] = {
                    k: d for k, d in current.items() if d is not None
                }
            elif mode == "native_lock" and root[0] == "PYPI":
                alternatives["python_raw_pylock"][root] = observed_scope(current, comp)
    return native, alternatives


def mask_group(groups, percent, seed, channel):
    """Fixed-size, nested masks via SHA-256; stable across Python hash seeds."""
    if not 0 <= percent <= 100:
        raise ValueError("invalid masking percent")
    ordered = sorted(
        groups,
        key=lambda g: (
            hashlib.sha256(canonical_json([channel, seed, g]).encode()).digest(),
            g,
        ),
    )
    return set(ordered[: len(ordered) * percent // 100])


def scores_for(scopes, evidence, **kwargs):
    return {root: score_scope(s, evidence, **kwargs) for root, s in scopes.items()}


def summarize(values):
    return {
        "min": min(values) if values else None,
        # Preserve deterministic summation across Python 3.11–3.13.
        "mean": float(sum((Fraction(str(v)) for v in values), ZERO) / len(values))
        if values
        else None,
        "max": max(values) if values else None,
    }


def masking_trials(native, evidence, baseline, protocol):
    keys = {k for scope in native.values() for k in scope}
    osv_groups = {k for k in keys if components(evidence[k])[0] != UNKNOWN}
    score_groups = {
        evidence[k]["repository"]
        for k in keys
        if evidence[k]["repository"] and components(evidence[k])[1] != UNKNOWN
    }
    top_k = protocol["top_k"]
    experiment = []
    for channel in protocol["mask_channels"]:
        for percent in protocol["mask_percent"]:
            trials = []
            for seed in protocol["mask_seeds"]:
                masked_osv = (
                    mask_group(osv_groups, percent, seed, "osv")
                    if (channel in ("osv", "both"))
                    else set()
                )
                masked_score = (
                    mask_group(score_groups, percent, seed, "scorecard")
                    if (channel in ("scorecard", "both"))
                    else set()
                )
                result = scores_for(
                    native,
                    evidence,
                    masked_osv=masked_osv,
                    masked_repositories=masked_score,
                )
                # Removing observations must widen, never shrink, conditional bounds.
                for root, v in baseline.items():
                    if v is not None and not (
                        result[root][0] <= v[0] <= v[1] <= result[root][1]
                    ):
                        raise ValueError("masking narrowed bounds")
                comparison = compare_rankings(baseline, result, top_k)
                result_ranks = rank(result, top_k)
                trials.append(
                    {
                        "seed": seed,
                        "masked_osv_identities": len(masked_osv),
                        "masked_scorecard_repositories": len(masked_score),
                        "mean_interval_width": mean_width(result),
                        "certain_top_k_count": len(
                            result_ranks["certain_top_k_positions"]
                        ),
                        "possible_top_k_count": len(
                            result_ranks["possible_top_k_positions"]
                        ),
                        "strict_reversals": comparison["strict_reversals"],
                        "tie_transitions": comparison["tie_transitions"],
                        "top_k_jaccard": comparison["top_k_jaccard"],
                        "max_midpoint_rank_shift": comparison[
                            "max_midpoint_rank_shift"
                        ],
                    }
                )
            experiment.append(
                {
                    "channel": channel,
                    "percent": percent,
                    "trials": trials,
                    "summary": {
                        name: summarize(
                            [t[name] for t in trials if t[name] is not None]
                        )
                        for name in (
                            "mean_interval_width",
                            "strict_reversals",
                            "tie_transitions",
                            "top_k_jaccard",
                            "max_midpoint_rank_shift",
                            "certain_top_k_count",
                            "possible_top_k_count",
                        )
                    },
                }
            )
    return {
        "eligible_osv_identities": len(osv_groups),
        "eligible_scorecard_repositories": len(score_groups),
        "experiments": experiment,
    }


def shared_evidence(native, evidence, baseline):
    """Single-group masks on evidence consumed by more than one sampled root."""
    keys = defaultdict(set)
    repos = defaultdict(set)
    for root, scope in native.items():
        for key in scope:
            row = evidence[key]
            if components(row)[0] != UNKNOWN:
                keys[key].add(root)
            if row["repository"] and components(row)[1] != UNKNOWN:
                repos[row["repository"]].add(root)
    results = []
    for channel, groups in (("osv", keys), ("scorecard", repos)):
        for group, owners in sorted(groups.items()):
            if len(owners) < 2:
                continue
            args = (
                {"masked_osv": {group}}
                if channel == "osv"
                else {"masked_repositories": {group}}
            )
            values = scores_for(native, evidence, **args)
            results.append(
                {
                    "channel": channel,
                    "group": list(group) if channel == "osv" else group,
                    "affected_roots": [
                        {
                            "root": list(root),
                            "interval_width_increase": float(
                                values[root][1]
                                - values[root][0]
                                - baseline[root][1]
                                + baseline[root][0]
                            ),
                        }
                        for root in sorted(owners)
                    ],
                }
            )
    return results


def analyze(benchmark_dir, protocol_path):
    protocol_bytes = protocol_path.read_bytes()
    protocol = json.loads(protocol_bytes)
    if protocol != PROTOCOL:
        raise ValueError("unsupported sensitivity protocol")
    report = benchmark(benchmark_dir)
    # Verify against Phase 5's archived report, not an unbound JSON input.
    frozen = benchmark_dir / "result.json"
    if canonical_json(report).encode() != frozen.read_bytes():
        raise ValueError("Phase 5 benchmark result differs")
    evidence = {tuple(r["key"]): r for r in report["evidence"]}
    native, alternatives = scopes(report)
    # Manifest scope is provided by Phase 5's verified native Go archive.
    go = read_go(benchmark_dir / "go.zip", go_roots(validated_graphs(benchmark_dir)))
    for case in go["cases"]:
        root = ("GO", *case["root"])
        alternatives["go_manifest"][root] = {
            ("GO", *k): native[root].get(("GO", *k))
            for k in case["go_mod_dependencies"]
        }
    top_k = protocol["top_k"]
    baseline = scores_for(native, evidence)
    grid = []
    for weight in protocol["osv_weights_percent"]:
        for policy in protocol["depth_policies"]:
            values = scores_for(native, evidence, osv_weight=weight, policy=policy)
            grid.append(
                {
                    "osv_weight_percent": weight,
                    "depth_policy": policy,
                    **describe(values, native, top_k),
                    "vs_baseline": compare_rankings(baseline, values, top_k),
                }
            )
    rank_ranges = []
    for root, value in sorted(baseline.items()):
        if value is None:
            continue
        items = [
            next(r["rank"] for r in scenario["roots"] if tuple(r["root"]) == root)
            for scenario in grid
        ]
        rank_ranges.append(
            {
                "root": list(root),
                "midpoint_rank_min": min(r["midpoint_rank"] for r in items),
                "midpoint_rank_max": max(r["midpoint_rank"] for r in items),
                "top_k_scenarios": sum(r["midpoint_rank"] <= top_k for r in items),
                "best_position_across_grid": min(r["best_position"] for r in items),
                "worst_position_across_grid": max(r["worst_position"] for r in items),
            }
        )
    scope_results = {}
    for name, alternative in alternatives.items():
        paired_baseline = {k: native[k] for k in alternative}
        left = scores_for(paired_baseline, evidence)
        right = scores_for(alternative, evidence)
        scope_results[name] = {
            "unavailable_provider_roots": [
                {"root": c["root"], "status": c["provider_status"]}
                for c in report["cases"]
                if c["profile"] != "windows" and c["provider_status"] != "available"
            ]
            if name == "provider"
            else [],
            "baseline": describe(left, paired_baseline, top_k),
            "alternative": describe(right, alternative, top_k),
            "comparison": compare_rankings(left, right, top_k),
        }
    mapping_results = {}
    for mapping in protocol["mapping_controls"]:
        values = scores_for(native, evidence, mapping=mapping)
        mapping_results[mapping] = {
            **describe(values, native, top_k),
            "vs_baseline": compare_rankings(baseline, values, top_k),
        }
    return {
        "schema": 1,
        "inputs": {
            **report["inputs"],
            "benchmark_result.json": digest(frozen.read_bytes()),
            "protocol.json": digest(protocol_bytes),
        },
        "baseline": describe(baseline, native, top_k),
        "weight_depth_grid": grid,
        "rank_ranges_across_grid": rank_ranges,
        "scope_controls": scope_results,
        "mapping_controls": mapping_results,
        "masking": masking_trials(native, evidence, baseline, protocol),
        "shared_evidence_masks": shared_evidence(native, evidence, baseline),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("benchmark", type=Path)
    parser.add_argument("protocol", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        result = canonical_json(analyze(args.benchmark, args.protocol))
        if args.output:
            args.output.write_text(result, encoding="utf-8")
        else:
            print(result, end="")
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"Sensitivity replay failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
