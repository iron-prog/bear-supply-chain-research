"""Benchmark controls, integrity, aggregation and consolidated replay."""

import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

import httpx
import pytest

from bear_research import benchmark, benchmark_capture, verify_research
from bear_research.study import read_capture
from bear_research.study_capture import canonical_json

BASE = Path(__file__).resolve().parents[1] / "examples"
BENCH = BASE / "benchmark-v1"
A = ("PYPI", "demo", "1.0")
B = ("PYPI", "demo", "2.0")
C = ("PYPI", "other", "1")


def test_same_count_wrong_version_and_zero_denominators():
    c = benchmark.reconcile({A}, {B})
    assert c["reference_count"] == c["observed_count"] == 1
    assert c["reference_recovery"] == 0
    assert c["observed_agreement"] == 0
    assert c["jaccard"] == 0
    assert benchmark.reconcile(set(), set())["reference_recovery"] is None


def test_macro_vs_micro_recovery_and_empty_scope():
    rows = [
        benchmark.reconcile({A}, {A}),
        benchmark.reconcile({A, B, C}, {A}),
        benchmark.reconcile(set(), set()),
    ]
    result = benchmark.aggregate_comparisons(rows)
    assert result["micro_recovery"] == 0.5
    assert result["macro_recovery"] == pytest.approx(2 / 3)
    assert result["empty_reference_cases"] == 1
    assert benchmark.aggregate_comparisons([])["micro_recovery"] is None


def test_mutated_real_identity_set_controls():
    assert benchmark.control_faults(set()) is None
    assert benchmark.control_faults({A, C}) == {
        "missing_detected": True,
        "equal_count_wrong_version_detected": True,
        "equal_count_wrong_version_count_check_detected": False,
        "duplicate_rows_detected": True,
    }


def test_sample_fixed_and_balanced():
    roots = benchmark_capture.load_sample(BENCH / "sample.json")
    assert len(roots) == 15
    assert len(benchmark_capture.go_roots(roots)) == 5
    assert all(sum(k[0] == s for k in roots) == 5 for s in ("PYPI", "NPM", "GO"))


@pytest.mark.parametrize("change", ["duplicate", "role", "schema", "ecosystem"])
def test_invalid_sample_rejected(tmp_path, change):
    data = json.loads((BENCH / "sample.json").read_text())
    if change == "duplicate":
        data["roots"].append(data["roots"][0])
    elif change == "role":
        data["roots"][0]["role"] = ""
    elif change == "schema":
        data["schema"] = 2
    else:
        data["roots"] = [r for r in data["roots"] if r["key"][0] != "GO"]
    path = tmp_path / "sample.json"
    path.write_text(canonical_json(data))
    with pytest.raises(ValueError):
        benchmark_capture.load_sample(path)


def test_graph_capture_retains_failures_and_rejects_overwrite(tmp_path):
    sample = BENCH / "sample.json"
    dest = tmp_path / "provider.zip"
    with httpx.Client(
        transport=httpx.MockTransport(lambda r: httpx.Response(404))
    ) as c:
        benchmark_capture.capture_graphs(sample, dest, c)
        with pytest.raises(FileExistsError):
            benchmark_capture.capture_graphs(sample, dest, c)
    roots, records, meta = read_capture(dest)
    assert len(roots) == len(records["graph"]) == 15
    assert all(r["status"] == "not_found" for r in records["graph"].values())
    assert meta["sample_sha256"]
    (tmp_path / "sample.json").write_bytes(sample.read_bytes())
    assert benchmark_capture.validated_graphs(tmp_path) == roots
    (tmp_path / "sample.json").write_bytes(sample.read_bytes() + b" ")
    with pytest.raises(ValueError, match="bind sample"):
        benchmark_capture.validated_graphs(tmp_path)


def test_platform_controls_do_not_combine_targets():
    def case(profile, keys):
        return {
            "root": ["PYPI", "demo", "1"],
            "profile": profile,
            "native_scope": {
                "dependency_depths": [{"key": list(k), "depth": None} for k in keys]
            },
        }

    result = benchmark.platform_controls([case("linux", {A}), case("windows", {A, C})])
    assert result[0]["linux_windows"]["observed_only"] == [list(C)]


def test_full_frozen_benchmark_replay(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("unexpected network during replay")

    monkeypatch.setattr(httpx.Client, "request", blocked)
    result = benchmark.analyze(BENCH)
    assert canonical_json(result) == (BENCH / "result.json").read_text()
    assert result["root_count"] == 15
    assert result["case_count"] == 20
    assert result["provider_graph_statuses"] == {
        "available": 9,
        "invalid_data": 1,
        "not_found": 5,
    }
    assert result["primary_linux"]["GO"]["provider_native"]["cases"] == 0
    assert result["primary_linux"]["GO"]["provider_native"]["micro_recovery"] is None
    assert all(result["primary_linux"][s]["cases"] == 5 for s in ("PYPI", "NPM", "GO"))
    assert all(
        result["secondary_windows"][s]["cases"] == 5 for s in ("PYPI", "NPM", "GO")
    )
    assert (
        result["synthetic_fault_controls"][
            "equal_count_wrong_version_count_check_detected"
        ]
        == 0
    )


def test_security_input_binding(tmp_path):
    for name in ("sample.json", "provider.zip", "native.zip", "go.zip"):
        (tmp_path / name).write_bytes((BENCH / name).read_bytes())
    with (
        ZipFile(BENCH / "security.zip") as source,
        ZipFile(tmp_path / "security.zip", "w", compression=ZIP_DEFLATED) as target,
    ):
        manifest = json.loads(source.read("manifest.json"))
        manifest["supplemental_sha256"] = "wrong"
        for n in source.namelist():
            if n != "manifest.json":
                target.writestr(n, source.read(n))
        target.writestr("manifest.json", canonical_json(manifest))
    with pytest.raises(ValueError, match="binding mismatch"):
        benchmark.analyze(tmp_path)


def test_consolidated_verification_and_cli(monkeypatch, capsys):
    def blocked(*args, **kwargs):
        raise AssertionError("unexpected network")

    monkeypatch.setattr(httpx.Client, "request", blocked)
    assert verify_research.main(["--examples", str(BASE)]) == 0
    output = capsys.readouterr().out
    assert "Phase 5: verified" in output
    assert "Phase 4 GUAC: verified" in output


def test_cli_failure(tmp_path):
    assert benchmark.main([str(tmp_path)]) == 1
    assert verify_research.main(["--examples", str(tmp_path)]) == 1


def test_real_prespecified_controls_and_transitive_positive():
    result = benchmark.analyze(BENCH)
    assert result["provider_root_identity_discrepancies"] == [
        {
            "requested": ["PYPI", "idna", "3.10"],
            "reported": ["PYPI", "idna", "3.10.0"],
            "pep440_equivalent": True,
        }
    ]
    click = next(x for x in result["platform_controls"] if x["root"][1] == "click")
    assert click["linux_windows"]["observed_only"] == [["PYPI", "colorama", "0.4.6"]]
    zerolog = next(
        c for c in result["cases"] if c["root"][1] == "github.com/rs/zerolog"
    )
    assert zerolog["native_transitive_osv_positive"] == [
        ["GO", "golang.org/x/sys", "v0.12.0"]
    ]
    assert result["primary_unique_dependency_evidence"]["denominator"] == 118
    assert result["primary_unique_dependency_evidence"]["osv_match"]["observed"] == 9


def test_summary_renderer_and_cli(tmp_path):
    from bear_research import benchmark_report

    out = tmp_path / "summary.md"
    assert benchmark_report.main([str(BENCH), "--output", str(out)]) == 0
    assert out.read_bytes() == (BENCH / "summary.md").read_bytes()
    assert benchmark_report.main([str(tmp_path)]) == 1


def test_capture_stages_bind_exact_go_evidence(monkeypatch):
    calls = []
    monkeypatch.delenv("ALL_PROXY", raising=False)
    monkeypatch.delenv("all_proxy", raising=False)
    monkeypatch.setattr(
        benchmark_capture,
        "capture_graphs",
        lambda sample, out, client: calls.append(("graphs", sample, out)),
    )
    monkeypatch.setattr(
        benchmark_capture.native_capture,
        "capture",
        lambda provider, out: calls.append(("native", provider, out)),
    )
    monkeypatch.setattr(
        benchmark_capture.phase4_go,
        "capture",
        lambda out, roots: calls.append(("go", out, roots)),
    )

    def security(provider, native, out, client, **kwargs):
        calls.append(("security", provider, native, out, kwargs))

    monkeypatch.setattr(benchmark_capture.propagation_capture, "capture", security)
    benchmark_capture.collect(BENCH, "all")
    assert [c[0] for c in calls] == ["graphs", "native", "go", "security"]
    assert len(calls[2][2]) == 5
    extra = calls[3][-1]
    assert ("GO", "golang.org/x/sys", "v0.12.0") in extra["extra_keys"]
    assert extra["supplemental_sha256"]
    assert benchmark_capture.main([str(BENCH), "--stage", "security"]) == 0


def test_benchmark_cli_success_and_output(tmp_path):
    path = tmp_path / "result.json"
    assert benchmark.main([str(BENCH), "--output", str(path)]) == 0
    assert path.read_bytes() == (BENCH / "result.json").read_bytes()


def test_transitive_positive_is_depth_three():
    r = benchmark.analyze(BENCH)
    c = next(c for c in r["cases"] if c["root"][1] == "github.com/rs/zerolog")
    assert (
        next(
            x["depth"]
            for x in c["native_scope"]["dependency_depths"]
            if x["key"][1] == "golang.org/x/sys"
        )
        == 3
    )
