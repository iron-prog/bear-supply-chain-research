"""Regression tests for graph, mapping, query, and archive evidence semantics."""

import json
from pathlib import Path
from zipfile import ZipFile

import httpx
import pytest

from bear_research.study import (
    advisory_groups,
    analyze,
    graph_depths,
    mapping_sensitivity,
    parse_osv,
    read_capture,
    scorecard,
    summarize,
    version_evidence,
)
from bear_research.study_capture import (
    canonical_json,
    digest,
    get_record,
    key_id,
    load_roots,
    osv_query,
    repo_candidates,
    version_key,
    version_url,
)

ROOT = ("PYPI", "root", "1.0")
A = ("PYPI", "a", "1.0")
B = ("PYPI", "b", "1.0")
REPO = "github.com/example/a"


def node(key, relation="INDIRECT", **kwargs):
    return {
        "versionKey": dict(zip(("system", "name", "version"), key, strict=True)),
        "relation": relation,
        **kwargs,
    }


def graph(nodes, links, **kwargs):
    return {
        "nodes": nodes,
        "edges": [{"fromNode": a, "toNode": b} for a, b in links],
        **kwargs,
    }


def record(url, body, method="GET", request=None):
    return {
        "url": url,
        "method": method,
        "request": request,
        "status": "available",
        "http_status": 200,
        "body": body,
    }


def osv_records(queries, results):
    return {
        "osv_batch": {
            "0": record(
                "https://api.osv.dev/v1/querybatch",
                {"results": results},
                "POST",
                {"queries": queries},
            )
        }
    }


def sc_record(score=5, name=REPO):
    return record(
        f"https://api.securityscorecards.dev/projects/{REPO}",
        {"repo": {"name": name, "commit": "abc"}, "date": "2026-12-01", "score": score},
    )


def mapped_evidence(key=A, *, score=5):
    body = node(key)["versionKey"]
    return {
        "version": {
            key_id(key): record(
                version_url(key),
                {
                    "versionKey": body,
                    "relatedProjects": [
                        {"relationType": "SOURCE_REPO", "projectKey": {"id": REPO}}
                    ],
                },
            )
        },
        "scorecard": {REPO: sc_record(score)},
    }


def test_shortest_path_cycle_and_root_exclusion():
    g = graph(
        [node(ROOT, "SELF"), node(A), node(B)], [(0, 1), (1, 2), (2, 1), (2, 0), (0, 2)]
    )
    depth, stats = graph_depths(g, ROOT)
    assert depth == {A: 1, B: 1}
    assert stats["status"] == "available"


def test_duplicate_node_does_not_invent_path():
    g = graph([node(ROOT, "SELF"), node(A), node(A), node(B)], [(0, 1), (2, 3)])
    depth, stats = graph_depths(g, ROOT)
    assert depth == {A: 1}
    assert stats["unreachable_nodes"] == 2
    assert stats["status"] == "partial"


def test_duplicate_identity_keeps_minimum_distance():
    g = graph([node(ROOT, "SELF"), node(A), node(B), node(A)], [(0, 1), (1, 2), (2, 3)])
    assert graph_depths(g, ROOT)[0] == {A: 1, B: 2}


def test_valid_dependency_free_root():
    assert graph_depths(graph([node(ROOT, "SELF")], []), ROOT)[0] == {}


@pytest.mark.parametrize("edge", [(0, 7), (False, 1), (-1, 1)])
def test_invalid_edges(edge):
    with pytest.raises(ValueError, match="edge index"):
        graph_depths(graph([node(ROOT, "SELF"), node(A)], [edge]), ROOT)


def test_root_identity_mismatch():
    with pytest.raises(ValueError, match="root mismatch"):
        graph_depths(graph([node(A, "SELF")], []), ROOT)


def test_graph_error_retained():
    _, stats = graph_depths(graph([node(ROOT, "SELF")], [], error="partial"), ROOT)
    assert stats["status"] == "partial"


def test_version_key_rejects_ambiguous_delimiter():
    with pytest.raises(ValueError):
        version_key({"system": "PYPI", "name": "x|y", "version": "1"})


def test_metadata_mapping_policy():
    body = {
        "links": [
            {"label": "SOURCE_REPO", "url": "git+https://github.com/x/y.git"},
            {"label": "HOMEPAGE", "url": "https://github.com/x/z"},
        ],
        "relatedProjects": [
            {"relationType": "SOURCE_REPO", "projectKey": {"id": "github.com/X/Y"}}
        ],
    }
    assert repo_candidates(body, "https_only") == []
    assert repo_candidates(body) == ["github.com/x/y"]


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com.evil.test/x/y",
        "https://user@github.com/x/y",
        "https://github.com/x/y/tree/main",
        "https://github.com/x/..",
        "https://github.com/x/y?x=1",
        "https://[broken",
    ],
)
def test_reject_unrelated_or_unsafe_links(url):
    assert repo_candidates({"links": [{"label": "SOURCE_REPO", "url": url}]}) == []


def test_conflicting_candidates_retained():
    body = {
        "links": [{"label": "SOURCE_REPO", "url": "https://github.com/x/y.git"}],
        "relatedProjects": [
            {"relationType": "SOURCE_REPO", "projectKey": {"id": "github.com/x/z"}}
        ],
    }
    assert repo_candidates(body) == ["github.com/x/y", "github.com/x/z"]


def test_osv_result_order_and_empty_result():
    results = parse_osv(
        osv_records([osv_query(A), osv_query(B)], [{"vulns": [{"id": "GHSA-a"}]}, {}])
    )
    assert results[A] == {"status": "match", "ids": ["GHSA-a"]}
    assert results[B] == {"status": "no_match", "ids": []}


def test_osv_partial_positive():
    results = parse_osv(
        osv_records(
            [osv_query(A)],
            [{"next_page_token": "x", "vulns": [{"id": "CVE-2020-1234"}]}],
        )
    )
    assert results[A]["status"] == "partial"
    assert results[A]["ids"] == ["CVE-2020-1234"]


def test_short_batch_cannot_be_no_match():
    assert parse_osv(osv_records([osv_query(A)], []))[A]["status"] == "invalid_data"


def test_duplicate_query_is_invalid():
    assert (
        parse_osv(osv_records([osv_query(A)] * 2, [{}, {}]))[A]["status"]
        == "invalid_data"
    )


@pytest.mark.parametrize("value", [None, -1, True, 11, float("nan")])
def test_invalid_score(value):
    assert (
        scorecard({"scorecard": {REPO: sc_record(value)}}, REPO)["status"]
        == "invalid_data"
    )


def test_wrong_scorecard_repository():
    r = sc_record(name="github.com/example/b")
    assert scorecard({"scorecard": {REPO: r}}, REPO)["status"] == "invalid_data"


def test_zero_score_is_valid():
    assert scorecard({"scorecard": {REPO: sc_record(0)}}, REPO)["score"] == 0


def test_metadata_version_mismatch():
    r = mapped_evidence()
    r["version"][key_id(A)]["body"]["versionKey"]["version"] = "2.0"
    assert version_evidence(r, A, {})["mapping_status"] == "invalid_data"


def test_threshold_bounds_and_dual_denominator():
    records = mapped_evidence()
    rows = [
        version_evidence(records, A, {A: {"status": "no_match", "ids": []}}),
        version_evidence(records, B, {}),
    ]
    summary = summarize(rows)
    assert summary["version_scorecard_coverage"] == 0.5
    assert summary["mapped_repository_scorecard_coverage"] == 1
    assert summary["score_below_threshold_bounds"]["6"]["upper_count"] == 2
    assert summary["score_below_threshold_bounds"]["6"]["lower_count"] == 1
    assert summary["osv_match_bounds"]["upper_count"] == 1
    assert mapping_sensitivity(rows, records)["structured"]["mapped_versions"] == 1
    assert mapping_sensitivity(rows, records)["https_only"]["mapped_versions"] == 0


def test_partial_positive_not_double_counted():
    rows = [version_evidence({}, A, {A: {"status": "partial", "ids": ["x"]}})]
    bounds = summarize(rows)["osv_match_bounds"]
    assert bounds["lower_count"] == bounds["upper_count"] == 1


def test_empty_denominators_are_null():
    summary = summarize([])
    assert summary["version_scorecard_coverage"] is None
    assert summary["osv_match_bounds"]["lower_fraction"] is None


def test_advisory_alias_union_and_missing_details():
    one = record("https://api.osv.dev/v1/vulns/A", {"id": "A", "aliases": ["B"]})
    two = record("https://api.osv.dev/v1/vulns/B", {"id": "B", "aliases": []})
    data = {"advisory": {"A": one, "B": two}}
    assert advisory_groups(data, {"A", "B"})["alias_group_count"] == 1
    assert advisory_groups(data, {"A", "C"})["alias_group_count"] is None


@pytest.mark.parametrize(
    ("status", "payload", "expected"),
    [
        (404, {}, "not_found"),
        (503, {}, "http_error"),
        (200, [], "invalid_data"),
        (200, {}, "available"),
    ],
)
def test_transport_status(status, payload, expected):
    with httpx.Client(
        transport=httpx.MockTransport(lambda _: httpx.Response(status, json=payload))
    ) as client:
        assert get_record(client, "GET", "https://example.test")["status"] == expected


def test_transport_exception():
    def fail(request):
        raise httpx.ConnectError("failed", request=request)

    with httpx.Client(transport=httpx.MockTransport(fail)) as client:
        assert (
            get_record(client, "GET", "https://example.test")["status"] == "unavailable"
        )


def test_bad_json():
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(200, content=b"not json")
        )
    ) as client:
        assert (
            get_record(client, "GET", "https://example.test")["status"]
            == "invalid_data"
        )


def test_sample_duplicate(tmp_path):
    path = tmp_path / "sample.json"
    path.write_text(json.dumps({"roots": [ROOT, ROOT]}))
    with pytest.raises(ValueError, match="duplicate"):
        load_roots(path)


def test_archive_traversal(tmp_path):
    path = tmp_path / "bad.zip"
    with ZipFile(path, "w") as archive:
        archive.writestr("../manifest.json", "{}")
    with pytest.raises(ValueError, match="member"):
        read_capture(path)


def test_capture_integrity_failure(tmp_path):
    meta = {"file": "record.json", "sha256": digest(b"{}")}
    manifest = {"schema": 1, "roots": [ROOT], "records": {"graph": {"root": meta}}}
    (tmp_path / "manifest.json").write_text(canonical_json(manifest))
    (tmp_path / "record.json").write_text('{"tampered":true}')
    with pytest.raises(ValueError, match="integrity failure"):
        read_capture(tmp_path)


def test_frozen_capture_replay():
    base = Path(__file__).resolve().parents[1] / "examples/inherited-risk-study-v1"
    result = canonical_json(analyze(base / "snapshot.zip"))
    assert result == (base / "result.json").read_text()


def test_capture_end_to_end_with_mock_services(tmp_path, monkeypatch):
    from bear_research import study_capture

    sample = tmp_path / "sample.json"
    sample.write_text(json.dumps({"roots": [ROOT]}))
    target = tmp_path / "capture"

    def handler(request):
        url = str(request.url)
        if url == version_url(ROOT) + ":dependencies":
            return httpx.Response(
                200, json=graph([node(ROOT, "SELF"), node(A)], [(0, 1)])
            )
        if url == version_url(ROOT):
            return httpx.Response(
                200, json={"versionKey": node(ROOT)["versionKey"], "links": []}
            )
        if url == version_url(A):
            return httpx.Response(
                200, json=mapped_evidence()["version"][key_id(A)]["body"]
            )
        if url == f"https://api.securityscorecards.dev/projects/{REPO}":
            return httpx.Response(200, json=sc_record()["body"])
        if url == "https://api.osv.dev/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            return httpx.Response(
                200,
                json={
                    "results": [
                        {"vulns": [{"id": "TEST-1"}]} if q == osv_query(A) else {}
                        for q in queries
                    ]
                },
            )
        if url == "https://api.osv.dev/v1/vulns/TEST-1":
            return httpx.Response(200, json={"id": "TEST-1", "aliases": []})
        raise AssertionError(url)

    client_type = httpx.Client
    monkeypatch.setattr(
        study_capture.httpx,
        "Client",
        lambda **kwargs: client_type(transport=httpx.MockTransport(handler), **kwargs),
    )
    assert study_capture.main([str(sample), str(target)]) == 0
    result = analyze(target)
    assert result["globally_unique_dependency_versions"]["dependency_versions"] == 1
    assert result["globally_unique_dependency_versions"]["osv_complete"] == 1
    assert result["advisories"]["alias_group_count"] == 1
    assert result["mapping_sensitivity"]["structured"]["scored_versions"] == 1
    assert result["root_threshold_sensitivity"]["6"]["root_score_unknown"] == 1


def test_capture_failed_sample(tmp_path):
    from bear_research.study_capture import main

    assert main([str(tmp_path / "missing"), str(tmp_path / "capture")]) == 1


def test_cli_replays_frozen_input(tmp_path, monkeypatch):
    from bear_research.study import main

    def blocked(*args, **kwargs):
        raise AssertionError("offline replay tried to connect")

    monkeypatch.setattr(httpx.Client, "request", blocked)
    base = Path(__file__).resolve().parents[1] / "examples/inherited-risk-study-v1"
    target = tmp_path / "result.json"
    assert main([str(base / "snapshot.zip"), "--output", str(target)]) == 0
    assert target.read_bytes() == (base / "result.json").read_bytes()
    assert main([str(tmp_path / "missing.zip")]) == 1


def test_unavailable_graph_root_not_zero_dependencies():
    from bear_research.study import root_threshold_sensitivity

    reports = [
        {
            "root_evidence": {"scorecard": {"status": "available", "score": 9}},
            "graph": {"status": "not_found"},
        }
    ]
    counts = root_threshold_sensitivity(reports)["8"]
    assert counts["inherited_evidence_unknown"] == 1
    assert "no_observed_dependency_match" not in counts


def test_invalid_http_evidence():
    r = mapped_evidence()
    r["version"][key_id(A)]["http_status"] = 403
    assert version_evidence(r, A, {})["metadata_status"] == "invalid_data"


def test_bad_token_not_valid_negative():
    results = parse_osv(osv_records([osv_query(A)], [{"next_page_token": []}]))
    assert results[A]["status"] == "invalid_data"


def test_source_spelling_case_control():
    from bear_research.study import casing_sensitivity
    from bear_research.study_capture import source_spellings

    records = mapped_evidence()
    body = records["version"][key_id(A)]["body"]
    body["links"] = [
        {"label": "SOURCE_REPO", "url": "git+https://github.com/Example/A.git"}
    ]
    assert source_spellings(body, REPO) == ["github.com/Example/A"]
    score = sc_record()
    score["url"] = "https://api.securityscorecards.dev/projects/github.com/Example/A"
    score["body"]["repo"]["name"] = "github.com/Example/A"
    records["scorecard"]["github.com/Example/A"] = score
    records["scorecard"][REPO]["status"] = "not_found"
    row = version_evidence(records, A, {})
    assert row["scorecard"]["status"] == "not_found"
    assert row["source_spelling_scorecard"]["status"] == "available"
    result = casing_sensitivity([row])
    assert result["different_source_spelling_versions"] == 1
    assert result["source_spelling_scored_versions"] == 1


def test_source_spelling_conflict_not_silently_selected():
    from bear_research.study_capture import source_spellings

    body = {
        "links": [
            {"label": "SOURCE_REPO", "url": "git+https://github.com/Example/A.git"},
            {"label": "SOURCE_REPO", "url": "https://github.com/example/a"},
            {"label": "SOURCE_REPO", "url": "https://github.com/Another/a"},
        ]
    }
    assert source_spellings(body, REPO) == ["github.com/Example/A", REPO]
