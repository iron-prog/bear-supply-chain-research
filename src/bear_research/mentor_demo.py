"""Verify all frozen phases, then present a compact evidence-based walkthrough."""

import argparse
import json
import sys
from pathlib import Path

from bear_research.verify_research import verify


def read_result(base, name):
    return json.loads((base / name).read_text(encoding="utf-8"))


def matches(value):
    return f"{value['matches']}/{value['expected']}"


def recovery(value):
    return f"{value['matches']}/{value['reference_occurrences']}"


def render(base):
    """Summarize verified reports; caller must run verify before rendering."""
    mapping = read_result(base, "inherited-risk-study-v1/result.json")[
        "mapping_sensitivity"
    ]
    bench = read_result(base, "benchmark-v1/result.json")
    guac = read_result(base, "guac-graph-v1/guac-result.json")
    sens = read_result(base, "sensitivity-v1/result.json")
    scope = bench["primary_linux"]
    unique = bench["primary_unique_dependency_evidence"]
    baseline = sens["baseline"]
    fault = bench["synthetic_fault_controls"]
    reversals = max(
        r["vs_baseline"]["strict_reversals"] for r in sens["weight_depth_grid"]
    )
    mask_trials = sum(len(r["trials"]) for r in sens["masking"]["experiments"])
    depth_expected = sum(r["depths"]["expected"] for r in guac["scopes"])
    depth_matched = sum(r["depths"]["matches"] for r in guac["scopes"])
    dual = {
        r["percent"]: r["summary"]["mean_interval_width"]["mean"]
        for r in sens["masking"]["experiments"]
        if r["channel"] == "both"
    }
    lines = [
        "",
        "BEAR independent research pilot | verified frozen evidence",
        f"Roots: {bench['root_count']}; target cases: {bench['case_count']}; "
        f"security responses: {sum(bench['response_counts'].values())}",
        f"Primary native scope: {sum(r['native_occurrences'] for r in scope.values())} "
        f"occurrences, {unique['denominator']} unique identities",
        "",
        "1. Repository mapping (separate Phase 1 pilot)",
    ]
    for policy in ("https_only", "structured"):
        r = mapping[policy]
        lines.append(
            f"  {policy}: {r['scored_versions']}/{r['dependency_versions']} "
            "identities with Scorecard"
        )
    lines.extend(
        [
            "",
            "2. Scanner exact identity recovery (Phase 5; reference-specific)",
            "  Python raw pylock: "
            + recovery(scope["PYPI"]["scanner_controls"]["native_lock"]),
            "  Python requirements projection: " + recovery(scope["PYPI"]["scanner"]),
            "  npm native lock: " + recovery(scope["NPM"]["scanner"]),
            "  Go manifest: "
            + recovery(scope["GO"]["scanner_controls"]["go_manifest"]),
            "  Go selected modules: " + recovery(scope["GO"]["scanner"]),
            "  Go static imports: "
            + recovery(scope["GO"]["scanner_controls"]["go_static_import"]),
            f"  Synthetic equal-count version substitutions detected: "
            f"{fault['equal_count_wrong_version_detected']}/{fault['nonempty_cases']}; "
            f"count-only: {fault['equal_count_wrong_version_count_check_detected']}/"
            f"{fault['nonempty_cases']}",
            "",
            "3. Observed inherited exposure (Phase 5, roots excluded)",
            f"  OSV query complete: {unique['osv_complete']}/{unique['denominator']}; "
            f"positive: {unique['osv_match']['observed']}",
            f"  Scorecard available: {unique['scorecard_available']}/"
            f"{unique['denominator']}",
            f"  Below-6 Scorecard count: "
            f"{unique['score_below_threshold']['6']['observed']}–"
            f"{unique['score_below_threshold']['6']['possible_upper']} "
            "(conditional missing-evidence bound)",
        ]
    )
    for case in bench["cases"]:
        depths = {
            tuple(r["key"]): r["depth"]
            for r in case["native_scope"]["dependency_depths"]
        }
        for key in case["native_transitive_osv_positive"]:
            root = case["root"]
            lines.append(
                f"  {root[1]}@{root[2]}: {key[1]}@{key[2]}, "
                f"known depth {depths[tuple(key)]}"
            )
    lines.extend(
        [
            "",
            "4. GUAC round trip (separate Phase 4 pilot)",
            "  Packages: " + matches(guac["packages"]),
            "  Scoped edges: " + matches(guac["all_scoped_edges"]),
            f"  Depth observations: {depth_matched}/{depth_expected}",
            "  Literal advisory pairs: "
            + matches(guac["vulnerability_attestations_literal"]),
            "  Normalized advisory pairs: "
            + matches(guac["vulnerability_attestations"]),
            "",
            "5. Sensitivity (counterfactual trials on Phase 5 evidence)",
            f"  Rankable roots: {baseline['rankable_roots']}/{len(baseline['roots'])}; "
            f"certain top-three: {len(baseline['certain_top_k_positions'])}",
            f"  Maximum strict reversals: {reversals}",
            f"  Mask trials: {mask_trials}",
        ]
    )
    lines.extend(
        f"  Both channels masked {p}%: mean interval width {v:.3f}"
        for p, v in sorted(dual.items())
    )
    lines.extend(
        [
            "",
            "Interpretation: sample-specific observations, "
            "not calibrated risk probabilities.",
            "Empty scopes are unranked; no-match evidence is not proof of safety.",
            "Pilot GUAC results do not establish full benchmark compatibility.",
        ]
    )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--examples", type=Path, default=Path("examples"))
    args = parser.parse_args(argv)
    try:
        verify(args.examples)
        print(render(args.examples))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Mentor demo failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
