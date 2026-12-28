"""Exposure bounds, depth semantics and reproducible evidence regression."""

import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

import httpx
import pytest

from bear_research import propagation, propagation_capture
from bear_research.study import read_capture
from bear_research.study_capture import canonical_json

BASE = Path(__file__).resolve().parents[1] / "examples"
PROVIDER = BASE / "inherited-risk-study-v1/snapshot.zip"
NATIVE = BASE / "native-resolution-v1/snapshot.zip"
EVIDENCE = BASE / "risk-propagation-v1/snapshot.zip"
A = ("NPM", "a", "1.0.0")
B = ("NPM", "b", "1.0.0")
C = ("NPM", "c", "1.0.0")
D = ("NPM", "d", "1.0.0")
R = ("NPM", "root", "1.0.0")
S = ("NPM", "other", "1.0.0")


def row(status="no_match", ids=(), score=None, repo=None):
    return {
        "osv": {"status": status, "ids": list(ids)},
        "scorecard": {
            "status": "available" if score is not None else "missing",
            "score": score,
        },
        "repository": repo,
    }


def test_unknown_bounds_and_partial_positive_not_double_counted():
    evidence = {
        A: row("match", ["X"], 3),
        B: row("partial", ["Y"]),
        C: row("missing"),
        D: row("no_match", score=8),
    }
    out = propagation.exposure(evidence, evidence)
    assert out["osv_complete"] == 2
    assert out["osv_match"] == {
        "observed": 2,
        "possible_upper": 3,
        "lower_fraction": 0.5,
        "upper_fraction": 0.75,
    }
    assert out["score_below_threshold"]["4"]["observed"] == 1
    assert out["score_below_threshold"]["8"]["possible_upper"] == 3
    assert out["scorecard_coverage"] == 0.5


@pytest.mark.parametrize("depth,expected", [(1, 4), (2, 2), (3, 1), (100, 1)])
def test_weight(depth, expected):
    assert propagation.weight(depth) == expected


@pytest.mark.parametrize("depth", [0, -1, True, None, 1.2])
def test_invalid_depth(depth):
    with pytest.raises(ValueError, match="depth"):
        propagation.weight(depth)


@pytest.mark.parametrize("weights", [{A: 0}, {A: -1}, {A: True}, {B: 1}, {A: 1.5}])
def test_invalid_weights(weights):
    with pytest.raises(ValueError, match="weights"):
        propagation.exposure({A}, {A: row()}, weights)


def test_empty_scope_is_not_a_zero_fraction():
    out = propagation.scope_summary({}, {})
    assert out["inventory"]["denominator"] == 0
    assert out["inventory"]["osv_match"]["lower_fraction"] is None
    assert out["depth_weighted"]["scorecard_coverage"] is None


def test_transitive_positive_and_weighted_denominator():
    depth = {A: 1, B: 2, C: 4}
    evidence = {A: row(score=8), B: row("match", ["X"], 3), C: row("missing")}
    out = propagation.scope_summary(depth, evidence)
    assert out["depth_buckets"]["direct"]["osv_match"]["observed"] == 0
    assert out["depth_buckets"]["depth_2"]["osv_match"]["observed"] == 1
    weighted = out["depth_weighted"]
    assert weighted["denominator"] == 7
    assert weighted["osv_match"]["observed"] == 2
    assert weighted["osv_match"]["possible_upper"] == 3


def test_unknown_depth_not_direct_or_weighted():
    out = propagation.scope_summary({A: None}, {A: row("match", ["X"])})
    assert out["depth_known"] == 0
    assert out["depth_weighted"] is None
    assert out["depth_buckets"]["direct"]["denominator"] == 0
    assert out["depth_buckets"]["unknown_depth"]["osv_match"]["observed"] == 1


def test_pooled_occurrences_retain_distinct_root_denominators():
    out = propagation.pooled_depth_exposure(
        {R: {A: 1, B: 3}, S: {A: 2, B: None}}, {A: row("match", ["X"]), B: row()}
    )
    assert out["full"]["denominator"] == 4
    assert out["full"]["osv_match"]["observed"] == 2
    assert out["known_transitive"]["denominator"] == 2
    assert out["unknown_depth"]["denominator"] == 1
    assert out["depth_weighted"] is None


def test_native_paths_coalesce_minimum_depth_and_keep_unreachable():
    case = {
        "root": list(R),
        "native_dependency_versions": [list(A), list(B)],
        "native_details": {
            "location_identities": {"p": list(A), "q": list(A), "r": list(R)},
            "reachable_location_depths": {"p": 3, "q": 1, "r": 0},
        },
    }
    assert propagation.native_depths(case) == {A: 1, B: None}


def test_partition_memberships_and_shared_depth_changes():
    evidence = {A: row(), B: row("match", ["X"]), C: row()}
    out = propagation.partition({A: 2, B: 1}, {A: 1, C: None}, evidence)
    assert out["provider_only"]["osv_match"]["observed"] == 1
    assert out["native_only_keys"] == [list(C)]
    assert out["shared_depth_changes"] == [{"key": list(A), "provider": 2, "native": 1}]
    assert propagation.partition(None, {A: 1}, evidence) is None


def test_sbom_missing_observed_positive_not_a_negative():
    case = {
        "syft": {
            "native_lock": {
                "comparison": {
                    "reference_only": [list(A)],
                    "observed_only": [list(B)],
                    "exact_matches": 0,
                }
            }
        }
    }
    out = propagation.sbom_control(case, {A: 1}, {A: row("match", ["X"]), B: row()})
    scan = out["native_lock"]
    assert scan["identity_recovery"] == 0
    assert scan["missed_native_inventory"]["osv_match"]["observed"] == 1
    assert scan["observed_inventory"]["osv_match"]["observed"] == 0


def test_shared_roots_aliases_and_candidate_repositories():
    def record(i, alias):
        return {
            "method": "GET",
            "url": "https://api.osv.dev/v1/vulns/" + i,
            "status": "available",
            "http_status": 200,
            "body": {"id": i, "aliases": [alias]},
        }

    evidence = {
        A: row("match", ["GHSA-A"], repo="github.com/demo/a"),
        B: row("match", ["GHSA-B"], repo="github.com/demo/a"),
    }
    records = {
        "advisory": {
            "GHSA-A": record("GHSA-A", "CVE-1"),
            "GHSA-B": record("GHSA-B", "CVE-1"),
        }
    }
    out = propagation.shared_exposure({R: {A: 1, B: 2}, S: {A: 3}}, evidence, records)
    assert out["root_dependency_occurrences"] == 3
    assert out["unique_dependencies"]["denominator"] == 2
    assert out["alias_group_count"] == 1
    assert out["observed_advisory_groups"] == [
        {"group_id": "CVE-1", "roots": [list(S), list(R)]}
    ]
    assert (
        len(out["shared_dependencies"])
        == len(out["shared_candidate_repositories"])
        == 1
    )
    unknown = propagation.shared_exposure({R: {A: 1}}, evidence, {})
    assert unknown["alias_group_count"] is None
    assert unknown["unavailable_advisory_details"] == ["GHSA-A"]


def test_replay_frozen_byte_identical_and_real_controls(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("unexpected network")

    monkeypatch.setattr(httpx.Client, "request", blocked)
    report = propagation.analyze(PROVIDER, NATIVE, EVIDENCE)
    assert canonical_json(report) == EVIDENCE.with_name("result.json").read_text()
    s = report["paired_root_scenarios"]["linux"]
    assert s == report["paired_root_scenarios"]["windows"]
    assert s["provider"]["root_dependency_occurrences"] == 112
    assert s["native"]["root_dependency_occurrences"] == 106
    assert s["provider"]["alias_group_count"] == s["native"]["alias_group_count"] == 8
    assert s["root_scoped_native"]["depth_weighted"] is None
    assert s["root_scoped_native"]["unknown_depth"]["denominator"] == 16
    assert s["excluded_roots"][0][0] == "GO"


def test_evidence_binding_and_incomplete_inventory(tmp_path):
    for mutation in ("hash", "version"):
        path = tmp_path / (mutation + ".zip")
        with (
            ZipFile(EVIDENCE) as source,
            ZipFile(path, "w", compression=ZIP_DEFLATED) as target,
        ):
            manifest = json.loads(source.read("manifest.json"))
            omitted = None
            if mutation == "hash":
                manifest["native_sha256"] = "wrong"
            else:
                _, meta = manifest["records"]["version"].popitem()
                omitted = meta["file"]
            for name in source.namelist():
                if name not in ("manifest.json", omitted):
                    target.writestr(name, source.read(name))
            target.writestr("manifest.json", canonical_json(manifest))
        with pytest.raises(
            ValueError, match="evidence does not match|incomplete version"
        ):
            propagation.analyze(PROVIDER, NATIVE, path)


def test_capture_union_and_failures_with_mock_transport(tmp_path):
    path = tmp_path / "capture.zip"

    def handler(request):
        return httpx.Response(503, json={})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        propagation_capture.capture(PROVIDER, NATIVE, path, client)
        with pytest.raises(FileExistsError):
            propagation_capture.capture(PROVIDER, NATIVE, path, client)
    roots, records, manifest = read_capture(path)
    assert len(roots) == 7
    assert len(manifest["queried_keys"]) == 103
    assert len(records["version"]) == 103
    assert len(records["osv_batch"]) == 3
    report = propagation.analyze(PROVIDER, NATIVE, path)
    out = report["paired_root_scenarios"]["linux"]["provider"]["unique_dependencies"]
    assert out["osv_complete"] == 0
    assert out["osv_match"]["possible_upper"] == 93
    assert out["scorecard_available"] == 0


def test_cli(tmp_path):
    path = tmp_path / "result.json"
    assert (
        propagation.main(
            [str(PROVIDER), str(NATIVE), str(EVIDENCE), "--output", str(path)]
        )
        == 0
    )
    assert path.read_bytes() == EVIDENCE.with_name("result.json").read_bytes()
    assert (
        propagation.main([str(PROVIDER), str(NATIVE), str(tmp_path / "bad.zip")]) == 1
    )


def test_capture_successful_union_metadata_and_advisories(tmp_path, monkeypatch):
    monkeypatch.setattr(
        propagation_capture,
        "inventories",
        lambda *args: ([R], {R: ("available", {A: 1})}, []),
    )

    def handler(request):
        url = str(request.url)
        if url.endswith("/querybatch"):
            queries = json.loads(request.content)["queries"]
            return httpx.Response(
                200, json={"results": [{"vulns": [{"id": "GHSA-A"}]} for _ in queries]}
            )
        if url.endswith("/vulns/GHSA-A"):
            return httpx.Response(200, json={"id": "GHSA-A", "aliases": ["CVE-1"]})
        if "securityscorecards" in url:
            return httpx.Response(
                200,
                json={
                    "score": 6,
                    "repo": {"name": "github.com/demo/a", "commit": "abc"},
                    "date": "2026-12-28",
                },
            )
        name = "root" if "/root/" in url else "a"
        return httpx.Response(
            200,
            json={
                "versionKey": {"system": "NPM", "name": name, "version": "1.0.0"},
                "links": [{"label": "SOURCE_REPO", "url": "https://github.com/Demo/A"}],
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        path = tmp_path / "capture.zip"
        propagation_capture.capture(PROVIDER, NATIVE, path, client)
    _, records, _ = read_capture(path)
    assert set(records["scorecard"]) == {"github.com/Demo/A", "github.com/demo/a"}
    assert set(records["advisory"]) == {"GHSA-A"}
    assert len(records["version"]) == 2
