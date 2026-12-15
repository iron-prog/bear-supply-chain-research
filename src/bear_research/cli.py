"""Command-line interface for offline supply chain research."""

import argparse
import json
import sys
from pathlib import Path

from bear_research.analysis import analyze_sample


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bear-research",
        description="Analyze cached open-source security evidence.",
    )

    parser.add_argument(
        "--sample",
        type=Path,
        default=Path("sample.json"),
        help="Repository sample manifest",
    )

    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path("data"),
        help="Directory containing cached research data",
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("reports/analysis.json"),
        help="Output JSON report",
    )

    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Number of shared package identities to display",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.top < 0:
        parser.error("--top must be nonnegative")

    try:
        result = analyze_sample(
            args.sample,
            args.data_dir,
        )

        args.output.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        args.output.write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    except (OSError, ValueError) as exc:
        print(f"Analysis failed: {exc}", file=sys.stderr)
        return 1

    print("Research summary")
    print("================")

    for key, value in result["summary"].items():
        print(f"{key}: {value}")

    print("\nShared package identities")
    print("=========================")

    for package in result["shared_packages"][: args.top]:
        print(f"{package['repository_count']} repositories: {package['purl']}")

    print(f"\nReport written to {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
