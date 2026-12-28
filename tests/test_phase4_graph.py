"""GO selection controls and real GUAC query replay regressions."""

import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

import httpx
import pytest

from bear_research import phase4_go as go
from bear_research import phase4_guac as guac
from bear_research.study_capture import canonical_json, digest

BASE = Path(__file__).resolve().parents[1] / "examples"
PROVIDER = BASE / "inherited-risk-study-v1/snapshot.zip"
NATIVE = BASE / "native-resolution-v1/snapshot.zip"
EVIDENCE = BASE / "risk-propagation-v1/snapshot.zip"
GO = BASE / "guac-graph-v1/go-snapshot.zip"
GUAC = BASE / "guac-graph-v1/guac-snapshot.zip"
INPUTS = (PROVIDER, NATIVE, EVIDENCE, GO)
ROOT = ("example.org/mod/v3", "v3.2.1")
DEP = ("example.org/dep", "v1.0.0")
A = ("GO", *ROOT)
B = ("GO", *DEP)


def stream(*rows):
    return "\n".join(json.dumps(r) for r in rows).encode()


def module_rows(*rows):
    return stream(
        {"Path": go.WRAPPER, "Main": True}, {"Path": ROOT[0], "Version": ROOT[1]}, *rows
    )


def test_selected_modules_keep_full_semantic_import_path():
    assert go.selected_modules(
        module_rows({"Path": DEP[0], "Version": DEP[1]}), ROOT
    ) == dict([ROOT, DEP])


@pytest.mark.parametrize(
    "extra",
    [
        {"Path": DEP[0], "Version": DEP[1], "Replace": {"Path": "./x"}},
        {"Path": DEP[0], "Version": DEP[1], "Error": {"Err": "failure"}},
        {"Path": ROOT[0], "Version": ROOT[1]},
        {"Path": DEP[0], "Version": "1.0.0"},
    ],
)
def test_selected_rejects_unsupported_resolution(extra):
    with pytest.raises(ValueError):
        go.selected_modules(module_rows(extra), ROOT)


def test_stream_and_root_mismatch():
    with pytest.raises(ValueError):
        go.stream(b"[]")
    with pytest.raises(ValueError, match="root"):
        go.selected_modules(module_rows(), (ROOT[0], "v3.0.0"))


def test_package_graph_static_edges_only_exclude_std_and_wrapper():
    raw = stream(
        {"ImportPath": "main", "Module": {"Path": go.WRAPPER}, "Imports": [ROOT[0]]},
        {
            "ImportPath": ROOT[0],
            "Module": {"Path": ROOT[0], "Version": ROOT[1]},
            "Imports": ["fmt", DEP[0]],
        },
        {"ImportPath": DEP[0], "Module": {"Path": DEP[0], "Version": DEP[1]}},
        {"ImportPath": "fmt", "Standard": True},
    )
    imported, edges = go.package_graph(raw, dict([ROOT, DEP]), ROOT)
    assert imported == {ROOT[0], DEP[0]}
    assert edges == {(ROOT[0], DEP[0])}


@pytest.mark.parametrize(
    "row",
    [
        {"ImportPath": ROOT[0], "Incomplete": True},
        {"ImportPath": ROOT[0], "Module": {"Path": ROOT[0], "Version": "v3.0.0"}},
        {
            "ImportPath": ROOT[0],
            "Module": {"Path": ROOT[0], "Version": ROOT[1]},
            "Imports": ["missing"],
        },
    ],
)
def test_package_errors_are_not_empty_success(row):
    with pytest.raises(ValueError):
        go.package_graph(stream(row), dict([ROOT, DEP]), ROOT)


def test_requirement_version_retained_separately_from_selection():
    edges = go.parse_graph(
        b"example.org/mod/v3@v3.2.1 example.org/dep@v0.9.0\n"
        b"example.org/mod/v3@v3.2.1 go@1.25.0\n",
        dict([ROOT, DEP]),
    )
    assert edges == [(ROOT[0] + "@" + ROOT[1], DEP[0], "v0.9.0", DEP[1])]
    with pytest.raises(ValueError):
        go.parse_graph(b"malformed", {})


def test_distances_cycle_and_diamond():
    assert go.distances(
        "a", {("a", "b"), ("a", "c"), ("b", "d"), ("c", "d"), ("d", "a")}
    ) == {"a": 0, "b": 1, "c": 1, "d": 2}


def test_go_frozen_replay_scope_controls():
    result = go.read(GO)
    assert canonical_json(result) == GO.with_name("go-result.json").read_text()
    cases = result["cases"]
    assert [c["sbom"]["expected_count"] for c in cases] == [6, 8]
    assert [c["sbom"]["go_mod_matches"] for c in cases] == [2, 3]
    assert [c["sbom"]["imported_count"] for c in cases] == [1, 0]
    assert all(c["sbom"]["root_present"] for c in cases)
    assert all(c["sbom"]["wrapper_present"] for c in cases)
    assert len(cases[0]["osv_evidence"]) == 7
    assert len(cases[1]["osv_evidence"]) == 9


def test_go_hash_rejected(tmp_path):
    path = tmp_path / "bad.zip"
    with ZipFile(GO) as src, ZipFile(path, "w", compression=ZIP_DEFLATED) as dest:
        for n in src.namelist():
            dest.writestr(n, src.read(n) + (b"changed" if n == "0-go.mod" else b""))
    with pytest.raises(ValueError, match="integrity"):
        go.read(path)


def graph_package(key):
    data = guac.package_input(key)["packageInput"]
    ns = data["namespace"]
    name = data["name"]
    version = data["version"]
    full = "/".join(x for x in (ns, name) if x)
    from packageurl import PackageURL

    purl = PackageURL(
        type=data["type"], namespace=ns or None, name=name, version=version
    ).to_string()
    assert full == key[1]
    return {
        "type": data["type"],
        "namespaces": [
            {
                "namespace": ns,
                "names": [
                    {"name": name, "versions": [{"version": version, "purl": purl}]}
                ],
            }
        ],
    }


@pytest.mark.parametrize(
    "key", [A, ("NPM", "@scope/pkg", "2.0.0"), ("PYPI", "idna", "3.22.0")]
)
def test_purl_identity_roundtrip(key):
    assert guac.single_key(graph_package(key)) == key


def test_purl_mismatch_rejected():
    p = graph_package(A)
    p["namespaces"][0]["names"][0]["versions"][0]["version"] = "different"
    with pytest.raises(ValueError, match="PURL"):
        guac.single_key(p)


def test_case_control_normalization_limited_and_collision_checked():
    assert guac.advisory_key("GHSA-ABCD-1234-EFGH") == "ghsa-abcd-1234-efgh"
    assert guac.advisory_key("PYSEC-2026-123") == "pysec-2026-123"
    assert guac.advisory_key("GO-2026-1234") == "go-2026-1234"
    assert guac.advisory_key("Opaque-ID") == "Opaque-ID"
    with pytest.raises(ValueError, match="collision"):
        guac.normalize_vulns({(A, "GO-2026-1234"): {}, (A, "go-2026-1234"): {}})


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1/query",
        "http://example.org/query",
        "http://localhost/other",
        "http://user@localhost/query",
        "http://localhost/query?a=1",
    ],
)
def test_guac_restrict_to_local_disposable_endpoint(url):
    with pytest.raises(ValueError, match="local"):
        guac.validate_url(url)


def test_guac_graphql_errors_and_nonempty_refusal():
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json={"errors": [{"message": "bad"}]})
        )
    ) as client:
        with pytest.raises(ValueError, match="rejected"):
            guac.call(client, "http://localhost/query", "{test}")
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json={"data": {"packages": [{}]}})
        )
    ) as client:
        with pytest.raises(ValueError, match="empty"):
            guac.ingest(client, "http://localhost/query", set(), {}, {})


def test_guac_frozen_live_query_replay(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("network access in replay")

    monkeypatch.setattr(httpx.Client, "request", blocked)
    result = guac.replay(*INPUTS, GUAC)
    assert canonical_json(result) == GUAC.with_name("guac-result.json").read_text()
    assert result["packages"]["matches"] == 118
    assert result["all_scoped_edges"]["matches"] == 345
    assert sum(s["depths"]["matches"] for s in result["scopes"]) == 203
    assert (
        result["vulnerability_attestations"]["matches"]
        == result["vulnerability_attestations"]["expected"]
    )
    assert result["vulnerability_provenance_mismatches"] == []
    assert all(
        s["reachable_osv_attestations"]["missing"] == [] for s in result["scopes"]
    )


def test_guac_scoped_leakage_rejected(tmp_path):
    path = tmp_path / "leak.zip"
    with ZipFile(GUAC) as src:
        manifest = json.loads(src.read("manifest.json"))
        files = {n: src.read(n) for n in manifest["files"]}
    files["scope-0.json"] = files["all-edges.json"]
    manifest["files"]["scope-0.json"] = digest(files["scope-0.json"])
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as dest:
        for n, b in files.items():
            dest.writestr(n, b)
        dest.writestr("manifest.json", canonical_json(manifest))
    with pytest.raises(ValueError, match="leaked"):
        guac.replay(*INPUTS, path)


def test_guac_archive_binding_and_hash(tmp_path):
    for key in ("hash", "input"):
        path = tmp_path / (key + ".zip")
        with ZipFile(GUAC) as src:
            manifest = json.loads(src.read("manifest.json"))
            raw = {n: src.read(n) for n in manifest["files"]}
        if key == "hash":
            raw["packages.json"] += b"tampered"
        else:
            manifest["inputs"][0] = "wrong"
        with ZipFile(path, "w", compression=ZIP_DEFLATED) as dest:
            for n, b in raw.items():
                dest.writestr(n, b)
            dest.writestr("manifest.json", canonical_json(manifest))
        with pytest.raises(ValueError, match="integrity|inputs mismatch"):
            guac.replay(*INPUTS, path)


def test_cli_offline_replay(tmp_path):
    out = tmp_path / "go.json"
    assert go.main(["replay", str(GO), "--output", str(out)]) == 0
    assert out.read_bytes() == GO.with_name("go-result.json").read_bytes()
    out = tmp_path / "guac.json"
    assert (
        guac.main(
            ["replay", *[str(p) for p in INPUTS], str(GUAC), "--output", str(out)]
        )
        == 0
    )
    assert out.read_bytes() == GUAC.with_name("guac-result.json").read_bytes()


def test_shared_fanout_counts_distinct_roots_and_repository_bridge():
    x = ("PYPI", "a", "1")
    y = ("NPM", "b", "1.0.0")
    scopes = {"one": {"root": x}, "two": {"root": y}}
    shared, cross, mapped, total = guac.shared_fanout(
        scopes,
        {"one": {A: 1}, "two": {A: 2, B: 1}},
        {A: "github.com/demo/a", B: "github.com/demo/b"},
    )
    assert shared == {(A, tuple(sorted([x, y])))}
    assert cross == {("github.com/demo/a", tuple(sorted([x, y])))}
    assert (mapped, total) == (2, 2)


def test_ingest_mutations_include_provenance_and_order():
    calls = []
    scope = {"edges": {(A, B)}, "origin": "test", "documentRef": "sha256:doc"}
    metadata = {
        "timeScanned": "2026-12-28T00:00:00Z",
        "origin": "osv",
        "documentRef": "doc",
    }

    def handler(request):
        body = json.loads(request.content)
        calls.append(body)
        q = body["query"]
        if "mutation" in q:
            return httpx.Response(200, json={"data": {"ok": True}})
        field = (
            "IsDependency"
            if "IsDependency" in q
            else "CertifyVuln"
            if "CertifyVuln" in q
            else "packages"
        )
        return httpx.Response(200, json={"data": {field: []}})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        guac.ingest(
            client,
            "http://localhost/query",
            {A, B},
            {"scope": scope},
            {(A, "GO-2026-1"): metadata},
        )
    assert len(calls) == 7
    assert calls[3]["variables"]["p"] == [guac.package_input(k) for k in sorted([A, B])]
    assert calls[4]["variables"]["d"][0]["documentRef"] == "sha256:doc"
    assert "ingestVulnerabilities" in calls[5]["query"]
    assert calls[6]["variables"]["m"] == [metadata]


def test_go_capture_replays_frozen_tool_outputs(tmp_path, monkeypatch):
    from types import SimpleNamespace

    with ZipFile(GO) as archive:
        raw = {n: archive.read(n) for n in archive.namelist()}
    manifest = json.loads(raw["manifest.json"])

    def run(args, cwd, **kwargs):
        assert kwargs["env"]["GOTOOLCHAIN"] == "local"
        if args == ["go", "version"]:
            return SimpleNamespace(stdout=manifest["go_version"].encode())
        if args == ["syft", "version"]:
            return SimpleNamespace(stdout=manifest["syft_version"].encode())
        prefix = cwd.name + "-"
        if args == ["go", "mod", "tidy"]:
            (cwd / "go.mod").write_bytes(raw[prefix + "go.mod"])
            (cwd / "go.sum").write_bytes(raw[prefix + "go.sum"])
            return SimpleNamespace(stdout=b"")
        command = tuple(args[:3])
        name = {
            ("go", "mod", "edit"): "mod.json",
            ("go", "list", "-m"): "modules.json",
            ("go", "list", "-deps"): "packages.json",
            ("go", "mod", "graph"): "graph.txt",
            ("syft", "scan", "dir:."): "sbom.json",
        }[command]
        return SimpleNamespace(stdout=raw[prefix + name])

    def get_record(client, method, url, query):
        return next(
            json.loads(raw[f"{i}-osv.json"])
            for i in range(2)
            if json.loads(raw[f"{i}-osv.json"])["request"] == query
        )

    monkeypatch.setattr(go.subprocess, "run", run)
    monkeypatch.setattr(go, "get_record", get_record)
    monkeypatch.delenv("ALL_PROXY", raising=False)
    monkeypatch.delenv("all_proxy", raising=False)
    out = tmp_path / "go.zip"
    go.capture(out)
    assert go.read(out) == go.read(GO)
    with pytest.raises(FileExistsError):
        go.capture(out)


def test_capture_query_matrix_with_recorded_live_responses(tmp_path, monkeypatch):
    packages, scopes, vulns, statuses, repos = guac.plan(*INPUTS)
    _, data = guac.read_capture_zip(GUAC)
    doc_index = {
        scopes[name]["documentRef"]: i for i, name in enumerate(sorted(scopes))
    }
    invoked = []

    def fake_ingest(client, url, p, s, v):
        assert p == packages and s == scopes and v == vulns
        invoked.append("ingest")

    def fake_call(client, url, query, variables=None):
        invoked.append(query)
        if query == guac.PACKAGE_QUERY:
            return data["packages.json"]
        if query == guac.VULN_QUERY:
            return data["vulnerabilities.json"]
        spec = variables["spec"]
        return (
            data[f"scope-{doc_index[spec['documentRef']]}.json"]
            if spec
            else data["all-edges.json"]
        )

    monkeypatch.setattr(guac, "ingest", fake_ingest)
    monkeypatch.setattr(guac, "call", fake_call)
    path = tmp_path / "guac.zip"
    guac.capture(*INPUTS, path, "http://127.0.0.1:8080/query", "v1.1.0")
    assert len(invoked) == 15
    assert guac.replay(*INPUTS, path) == guac.replay(*INPUTS, GUAC)
