"""Reproduce all frozen research phases; fail on any byte-level divergence."""

import argparse
import sys
from pathlib import Path

from bear_research import (
    benchmark,
    native_resolution,
    phase4_go,
    phase4_guac,
    propagation,
    sensitivity,
    sensitivity_report,
    study,
)
from bear_research.benchmark_report import render
from bear_research.study_capture import canonical_json


def verify(base):
    p1 = base / "inherited-risk-study-v1"
    p2 = base / "native-resolution-v1"
    p3 = base / "risk-propagation-v1"
    p4 = base / "guac-graph-v1"
    p5 = base / "benchmark-v1"
    p6 = base / "sensitivity-v1"
    provider = p1 / "snapshot.zip"
    native = p2 / "snapshot.zip"
    evidence = p3 / "snapshot.zip"
    go = p4 / "go-snapshot.zip"
    guac = p4 / "guac-snapshot.zip"
    tasks = (
        ("Phase 1", p1 / "result.json", lambda: study.analyze(provider)),
        (
            "Phase 2",
            p2 / "result.json",
            lambda: native_resolution.analyze(native, provider),
        ),
        (
            "Phase 3",
            p3 / "result.json",
            lambda: propagation.analyze(provider, native, evidence),
        ),
        ("Phase 4 Go", p4 / "go-result.json", lambda: phase4_go.read(go)),
        (
            "Phase 4 GUAC",
            p4 / "guac-result.json",
            lambda: phase4_guac.replay(provider, native, evidence, go, guac),
        ),
        ("Phase 5", p5 / "result.json", lambda: benchmark.analyze(p5)),
    )
    for name, path, compute in tasks:
        if canonical_json(compute()).encode() != path.read_bytes():
            raise ValueError(f"{name} frozen result differs")
        print(f"{name}: verified", flush=True)
    if render(benchmark.analyze(p5)).encode() != (p5 / "summary.md").read_bytes():
        raise ValueError("Phase 5 summary differs")
    print("Phase 5 Markdown summary: verified", flush=True)
    result = sensitivity.analyze(p5, p6 / "protocol.json")
    if canonical_json(result).encode() != (p6 / "result.json").read_bytes():
        raise ValueError("Phase 6 frozen result differs")
    print("Phase 6: verified", flush=True)
    if sensitivity_report.render(result).encode() != (p6 / "summary.md").read_bytes():
        raise ValueError("Phase 6 Markdown summary differs")
    print("Phase 6 Markdown summary: verified", flush=True)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--examples", type=Path, default=Path("examples"))
    args = p.parse_args(argv)
    try:
        verify(args.examples)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Verification failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
