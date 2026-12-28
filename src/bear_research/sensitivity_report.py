"""Render the deterministic Phase 6 experiment report."""

import argparse
import sys
from pathlib import Path

from bear_research.sensitivity import analyze


def fmt(value, digits=3):
    return "N/A" if value is None else f"{value:.{digits}f}"


def root_name(key):
    return f"{key[0]}:{key[1]}@{key[2]}"


def render(report):
    base = report["baseline"]
    ranges = {tuple(r["root"]): r for r in report["rank_ranges_across_grid"]}
    lines = [
        "# Phase 6 — sensitivity and uncertainty results",
        "",
        "Recomputed from the real Phase 5 archives. Weight and mask experiments "
        "are counterfactual controls, not new API observations, failure rates or "
        "validated security predictions.",
        "",
        f"Rankable native roots: **{base['rankable_roots']}/{len(base['roots'])}**. "
        f"Mean conditional interval width: **{fmt(base['mean_interval_width'])}**.",
        "",
        "## Baseline: equal weights, flat depth",
        "",
        "| Root | Dependencies | Lower | Upper | Midpoint | Midpoint rank | "
        "Positional bounds | Rank range across grid |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in base["roots"]:
        ranks = r["rank"]
        envelope = ranges.get(tuple(r["root"]))
        pos = f"{ranks['best_position']}–{ranks['worst_position']}" if ranks else "N/A"
        grid = (
            f"{envelope['midpoint_rank_min']}–{envelope['midpoint_rank_max']}"
            if envelope
            else "N/A"
        )
        lines.append(
            f"| {root_name(r['root'])} | {r['dependencies']} | {fmt(r['lower'])} | "
            f"{fmt(r['upper'])} | {fmt(r['midpoint'])} | "
            f"{ranks['midpoint_rank'] if ranks else 'N/A'} | {pos} | {grid} |"
        )
    lines.extend(
        [
            "",
            "Certain top-three positions (conservative): "
            f"**{len(base['certain_top_k_positions'])}**; not ruled out: "
            f"**{len(base['possible_top_k_positions'])}**.",
            "",
            "Empty scope gives N/A, never a zero-risk ranking. Midpoint is merely "
            "a display convention, not an estimate of a missing value.",
            "",
            "## Weight and depth grid",
            "",
            "| OSV weight | Depth policy | Strict reversals | Tie transitions | "
            "Max midpoint rank shift | Top-three Jaccard |",
            "| ---: | --- | ---: | ---: | ---: | ---: |",
        ]
    )
    for x in report["weight_depth_grid"]:
        c = x["vs_baseline"]
        lines.append(
            f"| {x['osv_weight_percent']}% | {x['depth_policy']} | "
            f"{c['strict_reversals']} | {c['tie_transitions']} | "
            f"{c['max_midpoint_rank_shift']} | {fmt(c['top_k_jaccard'])} |"
        )
    lines.extend(
        [
            "",
            "## Actual alternative inventory scopes",
            "",
            "| Scope | Baseline nonempty | Alternative nonempty | Paired nonempty | "
            "Strict reversals | Top-three Jaccard | Max absolute midpoint change |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for name, item in sorted(report["scope_controls"].items()):
        c = item["comparison"]
        delta = max(
            (abs(r["midpoint_change"]) for r in c["paired_score_changes"]), default=None
        )
        lines.append(
            f"| {name} | {item['baseline']['rankable_roots']} | "
            f"{item['alternative']['rankable_roots']} | {c['paired_roots']} | "
            f"{c['strict_reversals']} | {fmt(c['top_k_jaccard'])} | {fmt(delta)} |"
        )
    lines.extend(
        [
            "",
            "Comparisons use only the common nonempty cohort. A zero-pair comparison "
            "does not demonstrate stability. Unavailable provider roots are listed "
            "separately in JSON; Go provider results are not fabricated.",
            "",
            "## Repository mapping controls",
            "",
            "| Policy | Mean width | Strict reversals | Top-three Jaccard |",
            "| --- | ---: | ---: | ---: |",
        ]
    )
    for name, item in sorted(report["mapping_controls"].items()):
        c = item["vs_baseline"]
        lines.append(
            f"| {name} | {fmt(item['mean_interval_width'])} | "
            f"{c['strict_reversals']} | {fmt(c['top_k_jaccard'])} |"
        )
    masking = report["masking"]
    lines.extend(
        [
            "",
            "## Deterministic missing-evidence stresses",
            "",
            f"Mask groups: {masking['eligible_osv_identities']} observed exact "
            f"identities and {masking['eligible_scorecard_repositories']} observed "
            "candidate repositories.",
            "",
            "| Channel | Removed | Mean width (min–max) | Mean reversals | "
            "Mean top-three Jaccard |",
            "| --- | ---: | ---: | ---: | ---: |",
        ]
    )
    for item in masking["experiments"]:
        s = item["summary"]
        w = s["mean_interval_width"]
        lines.append(
            f"| {item['channel']} | {item['percent']}% | {fmt(w['mean'])} "
            f"({fmt(w['min'])}–{fmt(w['max'])}) | "
            f"{fmt(s['strict_reversals']['mean'], 2)} | "
            f"{fmt(s['top_k_jaccard']['mean'])} |"
        )
    lines.extend(
        [
            "",
            "20 fixed hash seeds per cell. A complete two-channel outage produces "
            "all intervals [0, 1] and tied midpoint ranks, not evidence of stability. "
            "The extrema are observed scenario ranges, not confidence intervals.",
            "",
            "## Shared evidence: exploratory single-group masks",
            "",
        ]
    )
    for item in report["shared_evidence_masks"]:
        group = root_name(item["group"]) if item["channel"] == "osv" else item["group"]
        affected = ", ".join(
            f"{root_name(r['root'])} (+{fmt(r['interval_width_increase'])})"
            for r in item["affected_roots"]
        )
        lines.append(f"* {item['channel']} `{group}`: {affected}.")
    lines.extend(["", "## Input SHA-256", ""])
    lines.extend(f"* `{k}`: `{v}`" for k, v in sorted(report["inputs"].items()))
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("benchmark", type=Path)
    parser.add_argument("protocol", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        result = render(analyze(args.benchmark, args.protocol))
        if args.output:
            args.output.write_text(result, encoding="utf-8")
        else:
            print(result, end="")
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"Report failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
