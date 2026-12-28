"""Exact arithmetic, invariants and real-evidence regression controls."""

import json
from fractions import Fraction as F
from itertools import product
from pathlib import Path

import pytest

from bear_research import sensitivity as s
from bear_research import sensitivity_report
from bear_research.study_capture import canonical_json

BASE = Path(__file__).resolve().parents[1] / "examples"
BENCH = BASE / "benchmark-v1"
PHASE = BASE / "sensitivity-v1"
A = ("NPM", "a", "1")
B = ("NPM", "b", "1")
C = ("NPM", "c", "1")
D = ("NPM", "d", "1")


def row(score=8, osv="no_match", ids=(), repo="github.com/acme/dep"):
    return {
        "osv": {"status": osv, "ids": list(ids)},
        "scorecard": {
            "status": "available" if score is not None else "not_found",
            "score": score,
        },
        "source_spelling_scorecard": {"status": "available", "score": 4},
        "repository": repo,
        "https_only_candidates": [repo],
    }


def test_exact_weighted_arithmetic():
    e = {A: row(8, "match", ["x"]), B: row(6)}
    assert s.score_scope({A: 1, B: 3}, e) == (F(2, 5), F(2, 5))
    assert s.score_scope({A: 1, B: 3}, e, policy="decay_unknown_deep") == (
        F(13, 25),
        F(13, 25),
    )
    assert s.score_scope({A: 1, B: 3}, e, osv_weight=100) == (F(1, 2), F(1, 2))


def test_unknown_is_interval_not_zero():
    e = {A: row(None, "missing"), B: row(4)}
    assert s.score_scope({A: None, B: None}, e) == (F(3, 20), F(13, 20))
    assert s.score_scope({}, e) is None


@pytest.mark.parametrize("weight", [0, 25, 50, 75, 100])
def test_bounds_cover_all_binary_endpoint_completions(weight):
    scope = {A: 1, B: 2, C: None}
    original = {A: row(None, "missing"), B: row(3), C: row(None)}
    bound = s.score_scope(scope, original, weight, "decay_unknown_direct")
    values = []
    for av, am, cm in product([0, 1], repeat=3):
        e = {
            A: row(10 * (1 - am), "match" if av else "no_match", ["x"] if av else []),
            B: original[B],
            C: row(10 * (1 - cm)),
        }
        lo, hi = s.score_scope(scope, e, weight, "decay_unknown_direct")
        assert lo == hi
        values.append(lo)
    assert bound == (min(values), max(values))


@pytest.mark.parametrize(
    "policy,expected",
    [
        ("flat", [1, 1, 1, 1]),
        ("decay_unknown_deep", [4, 2, 1, 1]),
        ("decay_unknown_direct", [4, 2, 1, 4]),
    ],
)
def test_depth_policies(policy, expected):
    assert [s.depth_weight(d, policy) for d in [1, 2, 3, None]] == expected


@pytest.mark.parametrize("depth", [0, -1, True, "1"])
def test_reject_invalid_depth(depth):
    with pytest.raises(ValueError, match="depth"):
        s.depth_weight(depth, "flat")


@pytest.mark.parametrize("weight", [-1, 101, True, 0.5])
def test_reject_invalid_mix(weight):
    with pytest.raises(ValueError, match="weight"):
        s.score_scope({A: 1}, {A: row()}, weight)


@pytest.mark.parametrize("score", [-1, 11, float("nan"), True, "8"])
def test_reject_invalid_score(score):
    with pytest.raises(ValueError, match="Scorecard"):
        s.components(row(score))


def test_mapping_policies():
    e = row()
    assert s.components(e, mapping="source_spelling")[1] == (F(3, 5), F(3, 5))
    e["https_only_candidates"] = ["other"]
    assert s.components(e, mapping="strict_https_same_candidate")[1] == s.UNKNOWN
    with pytest.raises(ValueError, match="mapping"):
        s.components(e, mapping="invalid")


def test_partial_positive_not_erased():
    e = row(5, "partial", ["known"])
    assert s.components(e)[0] == (F(1), F(1))
    assert s.components(e, mask_osv=True)[0] == s.UNKNOWN


def test_correlated_repository_masks_all_versions():
    e = {A: row(10), B: row(0), C: row(10, repo="other")}
    scope = {A: 1, B: 1, C: 1}
    assert s.score_scope(scope, e, masked_repositories={"github.com/acme/dep"}) == (
        F(0),
        F(1, 3),
    )
    assert (
        s.score_scope(
            scope,
            e,
            masked_osv={A, B, C},
            masked_repositories={"github.com/acme/dep", "other"},
        )
        == s.UNKNOWN
    )


def test_rank_ties_and_conservative_positions():
    intervals = {A: (F(0), F(1)), B: (F(1, 2), F(1, 2)), C: (F(0), F(0)), D: None}
    r = s.rank(intervals, 1)
    assert r["top_k_including_ties"] == [A, B]
    assert r["certain_top_k_positions"] == []
    assert r["possible_top_k_positions"] == [A, B]
    assert r["ranks"][B] == {
        "midpoint_rank": 1,
        "best_position": 1,
        "worst_position": 2,
    }
    assert D not in r["ranks"]


def test_rank_bounds_cover_all_endpoint_rankings():
    intervals = {A: (F(1, 4), F(3, 4)), B: (F(0), F(1, 2)), C: (F(1, 2), F(1))}
    ranks = s.rank(intervals, 2)["ranks"]
    for values in product(*intervals.values()):
        for k, val in zip(intervals, values, strict=True):
            best = 1 + sum(v > val for v in values)
            worst = len(values) - sum(v < val for v in values)
            assert (
                ranks[k]["best_position"] <= best <= worst <= ranks[k]["worst_position"]
            )


def test_pairwise_counts_and_exclusion():
    left = {A: (F(1), F(1)), B: (F(0), F(0)), C: (F(0), F(0)), D: None}
    right = {A: (F(0), F(0)), B: (F(1), F(1)), C: (F(0), F(0))}
    r = s.compare_rankings(left, right, 1)
    assert r["strict_reversals"] == 1
    assert r["tie_transitions"] == 2
    assert r["compared_pairs"] == 3
    assert r["top_k_jaccard"] == 0
    assert r["excluded"] == [
        {"root": list(D), "baseline": "empty", "alternative": "absent"}
    ]
    assert r["strict_pair_agreement"] == 0
    assert s.compare_rankings({A: None}, {A: None}, 1)["top_k_jaccard"] is None


def test_pairwise_uses_common_cohort_not_global_ranks():
    a = {A: (F(1), F(1)), B: (F(1, 2), F(1, 2)), C: (F(0), F(0))}
    b = {B: (F(1, 2), F(1, 2)), C: (F(0), F(0))}
    r = s.compare_rankings(a, b, 1)
    assert r["top_k_jaccard"] == 1
    assert r["max_midpoint_rank_shift"] == 0
    assert r["concordant_strict_pairs"] == 1


def test_mask_selection_is_nested_and_order_independent():
    groups = [("NPM", str(n), "1") for n in range(21)]
    for seed in [0, 1, 19]:
        small = s.mask_group(groups, 25, seed, "osv")
        large = s.mask_group(reversed(groups), 50, seed, "osv")
        assert len(small) == 5
        assert len(large) == 10
        assert small < large
        assert large == s.mask_group(groups, 50, seed, "osv")
        assert s.mask_group(groups, 100, seed, "osv") == set(groups)
    with pytest.raises(ValueError):
        s.mask_group(groups, 101, 0, "osv")


def test_scanner_scope_reconstruction_and_bad_input():
    assert s.observed_scope(
        {A: 1, B: 2}, {"reference_only": [list(A)], "observed_only": [list(C)]}
    ) == {B: 2, C: None}
    with pytest.raises(ValueError, match="inconsistent"):
        s.observed_scope({A: 1}, {"reference_only": [list(B)], "observed_only": []})


def test_duplicate_scope_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        s.read_depths(
            {
                "dependency_depths": [
                    {"key": list(A), "depth": 1},
                    {"key": list(A), "depth": 2},
                ]
            }
        )


@pytest.fixture(scope="module")
def real():
    return s.analyze(BENCH, PHASE / "protocol.json")


def test_frozen_real_report_and_markdown(real):
    assert canonical_json(real) == (PHASE / "result.json").read_text()
    assert sensitivity_report.render(real) == (PHASE / "summary.md").read_text()
    assert real["baseline"]["rankable_roots"] == 9
    assert sum(r["dependencies"] for r in real["baseline"]["roots"]) == 120
    assert len(real["baseline"]["certain_top_k_positions"]) == 0
    assert len(real["baseline"]["possible_top_k_positions"]) == 7
    assert len(real["weight_depth_grid"]) == 15
    assert (
        max(x["vs_baseline"]["strict_reversals"] for x in real["weight_depth_grid"])
        == 15
    )


def test_real_scope_and_mapping_controls(real):
    scopes = real["scope_controls"]
    assert scopes["provider"]["comparison"]["paired_roots"] == 6
    assert len(scopes["provider"]["unavailable_provider_roots"]) == 6
    assert scopes["python_raw_pylock"]["comparison"]["paired_roots"] == 0
    assert scopes["python_windows"]["alternative"]["rankable_roots"] == 4
    assert scopes["go_static_import"]["comparison"]["paired_roots"] == 2
    assert scopes["scanner"]["comparison"]["strict_reversals"] == 1
    assert (
        real["mapping_controls"]["strict_https_same_candidate"]["mean_interval_width"]
        > (real["baseline"]["mean_interval_width"])
    )


def test_real_mask_grid_and_shared_groups(real):
    masks = real["masking"]
    assert masks["eligible_osv_identities"] == 118
    assert masks["eligible_scorecard_repositories"] == 101
    assert sum(len(x["trials"]) for x in masks["experiments"]) == 240
    for item in masks["experiments"]:
        for t in item["trials"]:
            if item["percent"] == 0:
                assert t["strict_reversals"] == 0
                assert (
                    t["mean_interval_width"] == real["baseline"]["mean_interval_width"]
                )
            if item["percent"] == 100 and item["channel"] == "both":
                assert t["mean_interval_width"] == 1
                assert t["certain_top_k_count"] == 0
                assert t["possible_top_k_count"] == 9
                assert t["tie_transitions"] == 36
    assert len(real["shared_evidence_masks"]) == 4
    assert all(len(x["affected_roots"]) == 2 for x in real["shared_evidence_masks"])


def test_bad_protocol_rejected_before_benchmark(tmp_path):
    path = tmp_path / "p.json"
    path.write_text(json.dumps({"schema": 0}))
    with pytest.raises(ValueError, match="protocol"):
        s.analyze(tmp_path, path)
    assert s.main([str(tmp_path), str(path)]) == 1
    assert sensitivity_report.main([str(tmp_path), str(path)]) == 1


def test_cli_outputs(tmp_path, real, monkeypatch):
    monkeypatch.setattr(s, "analyze", lambda *_: real)
    monkeypatch.setattr(sensitivity_report, "analyze", lambda *_: real)
    path = tmp_path / "output"
    args = [str(BENCH), str(PHASE / "protocol.json"), "--output", str(path)]
    assert s.main(args) == 0
    assert path.read_text() == canonical_json(real)
    assert sensitivity_report.main(args) == 0
    assert path.read_text() == sensitivity_report.render(real)


def test_empty_cohort_stays_undefined():
    native = {A: {}}
    baseline = {A: None}
    protocol = {**s.PROTOCOL, "mask_seeds": [0]}
    result = s.masking_trials(native, {}, baseline, protocol)
    for item in result["experiments"]:
        assert item["summary"]["mean_interval_width"]["mean"] is None
        assert item["summary"]["top_k_jaccard"]["mean"] is None
        assert item["summary"]["certain_top_k_count"]["mean"] == 0


def test_benchmark_result_tampering_detected(tmp_path, monkeypatch):
    monkeypatch.setattr(s, "benchmark", lambda _: {"example": True})
    (tmp_path / "result.json").write_text("{}")
    with pytest.raises(ValueError, match="benchmark result differs"):
        s.analyze(tmp_path, PHASE / "protocol.json")


def test_summary_mean_uses_stable_decimal_arithmetic():
    assert s.summarize([0.1] * 20)["mean"] == 0.1
