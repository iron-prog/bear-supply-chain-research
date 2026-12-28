"""Render the compact, deterministic benchmark results table."""

import argparse
import sys
from pathlib import Path

from bear_research.benchmark import analyze


def percent(value):
    return "N/A" if value is None else f"{value:.1%}"


def render(result):
    lines = [
        "# Phase 5 benchmark results",
        "",
        "Generated from verified frozen inputs; "
        "see the consolidated research report for methods.",
        "",
        f"Roots: **{result['root_count']}**; "
        f"native target cases: **{result['case_count']}**.",
        f"Security evidence responses: **{sum(result['response_counts'].values())}**.",
        "",
        "## Primary Linux scenario (one case per root)",
        "",
        "| Ecosystem | Native occurrences | OSV-positive occurrences | "
        "Scorecard available | Provider recovery | Scanner recovery |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for system in ("PYPI", "NPM", "GO"):
        x = result["primary_linux"][system]
        lines.append(
            f"| {system} | {x['native_occurrences']} | "
            f"{x['native_osv_positive_occurrences']} | "
            f"{x['native_scorecard_available']} | "
            f"{percent(x['provider_native']['micro_recovery'])} | "
            f"{percent(x['scanner']['micro_recovery'])} |"
        )
    lines.extend(
        [
            "",
            "Provider recovery compares native identities against "
            "complete provider graphs; "
            "scanner recovery uses the native scope as reference. "
            "Neither is ground truth.",
            "Go scanner recovery uses full selected module lists; "
            "manifest scope is a separate control.",
            "",
            "## All target cases",
            "",
            "| Root | Profile | Native occurrences | Provider status | OSV positives | "
            "Known depth | Scanner matches |",
            "| --- | --- | ---: | --- | ---: | ---: | ---: |",
        ]
    )
    for c in result["cases"]:
        inventory = c["native_scope"]["inventory"]
        scanner = c["scanner"]
        lines.append(
            f"| {c['root'][1]}@{c['root'][2]} | {c['profile']} | "
            f"{inventory['denominator']} | {c['provider_status']} | "
            f"{inventory['osv_match']['observed']} | "
            f"{c['native_scope']['depth_known']} | "
            f"{scanner['exact_matches']}/{scanner['reference_count']} |"
        )
    lines.extend(["", "## Platform changes", ""])
    for c in result["platform_controls"]:
        comp = c["linux_windows"]
        if comp["reference_only"] or comp["observed_only"]:
            lines.append(
                f"* {c['root'][1]}@{c['root'][2]}: Linux-only "
                f"{comp['reference_only']}; Windows-only {comp['observed_only']}."
            )
    lines.extend(["", "## Known-depth native transitive positives", ""])
    for c in result["cases"]:
        for key in c["native_transitive_osv_positive"]:
            lines.append(f"* {c['root'][1]}@{c['root'][2]}: {key[1]}@{key[2]}.")
    lines.extend(["", "## Input SHA-256 digests", ""])
    for name, sha in sorted(result["inputs"].items()):
        lines.append(f"* `{name}`: `{sha}`")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--output", type=Path)
    a = parser.parse_args(argv)
    try:
        report = render(analyze(a.directory))
        if a.output:
            a.output.write_text(report, encoding="utf-8")
        else:
            print(report, end="")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Report failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
