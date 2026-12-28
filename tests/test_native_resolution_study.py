"""Native lock parsing, scope, exact identity and frozen evidence regressions."""

import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

import pytest

from bear_research.native_capture import isolated_env
from bear_research.native_resolution import (
    analyze,
    compare,
    identity,
    npm_edge_comparison,
    npm_inventory,
    npm_path_name,
    python_inventory,
    read_native,
    requirements_projection,
    resolve_npm_location,
    syft_inventory,
)
from bear_research.study_capture import canonical_json, digest

PYROOT = ("PYPI", "demo", "1.0")
NPMROOT = ("NPM", "demo", "1.0.0")
BASE = Path(__file__).resolve().parents[1] / "examples"
PROVIDER = BASE / "inherited-risk-study-v1/snapshot.zip"
NATIVE = BASE / "native-resolution-v1/snapshot.zip"


def pylock(*items):
    text = 'lock-version = "1.0"\n'
    for name, version, extra in items:
        text += (
            f'\n[[packages]]\nname = "{name}"\nversion = "{version}"\n'
            f'wheels = [{{url = "https://example.test/a.whl", hashes = '
            f'{{sha256 = "{"a" * 64}"}}}}]\n{extra}\n'
        )
    return text.encode()


def npm_entry(package, version, **kwargs):
    return {
        "version": version,
        "resolved": f"https://registry.npmjs.org/{package}/-/{package}-{version}.tgz",
        "integrity": "sha512-test",
        **kwargs,
    }


def npm_lock(entries):
    wrapper = {
        "name": "bear-study-wrapper",
        "version": "0.0.0",
        "dependencies": {"demo": "1.0.0"},
    }
    return {"lockfileVersion": 3, "packages": {"": wrapper, **entries}}


def encoded(value):
    return json.dumps(value).encode()


def test_python_exact_root_and_name_normalization():
    keys = python_inventory(pylock(("Demo", "1.0", ""), ("Foo_Bar", "2.0", "")), PYROOT)
    assert keys == {PYROOT, ("PYPI", "foo-bar", "2.0")}
    assert requirements_projection(keys) == "demo==1.0\nfoo-bar==2.0\n"


@pytest.mark.parametrize(
    "items",
    [
        [("other", "1.0", "")],
        [("demo", "1.0", ""), ("demo", "1.0", "")],
        [("demo", "1.0", ""), ("foo", "1.0", ""), ("foo", "2.0", "")],
        [("demo", "1.0", "marker = \"sys_platform == 'win32'\"")],
    ],
)
def test_python_rejects_incomplete_or_conditional_lock(items):
    with pytest.raises(ValueError):
        python_inventory(pylock(*items), PYROOT)


def test_python_rejects_missing_hash():
    raw = pylock(("demo", "1.0", "")).replace(b"a" * 64, b"bad")
    with pytest.raises(ValueError, match="hash"):
        python_inventory(raw, PYROOT)


@pytest.mark.parametrize(
    "path",
    [
        "packages/foo",
        "node_modules/../x",
        "node_modules/@scope",
        "node_modules/foo/node_modules/",
        "/node_modules/foo",
    ],
)
def test_npm_rejects_non_package_location(path):
    with pytest.raises(ValueError):
        npm_path_name(path)


def test_npm_scoped_nested_identity():
    assert (
        npm_path_name("node_modules/demo/node_modules/@scope/library")
        == "@scope/library"
    )


def test_npm_ancestor_resolution_and_peer_scope():
    paths = {
        "node_modules/demo",
        "node_modules/demo/node_modules/lib",
        "node_modules/lib",
        "node_modules/demo/node_modules/inner",
    }
    assert resolve_npm_location(paths, "node_modules/demo", "lib") == (
        "node_modules/demo/node_modules/lib"
    )
    assert resolve_npm_location(paths, "node_modules/demo", "lib", peer=True) == (
        "node_modules/lib"
    )
    assert resolve_npm_location(
        paths, "node_modules/demo/node_modules/inner", "lib"
    ) == ("node_modules/demo/node_modules/lib")
    assert resolve_npm_location(paths, "node_modules/demo", "missing") is None


def test_npm_nested_version_paths_and_missing_optional():
    entries = {
        "node_modules/demo": npm_entry(
            "demo",
            "1.0.0",
            dependencies={"lib": "1"},
            optionalDependencies={"optional": "1"},
        ),
        "node_modules/demo/node_modules/lib": npm_entry("lib", "1.0.0"),
        "node_modules/lib": npm_entry("lib", "2.0.0"),
        "node_modules/optional": {"optional": True},
    }
    keys, details = npm_inventory(encoded(npm_lock(entries)), NPMROOT)
    assert keys == {NPMROOT, ("NPM", "lib", "1.0.0"), ("NPM", "lib", "2.0.0")}
    assert details["unreachable_locations"] == ["node_modules/lib"]
    assert details["unresolved_edges"][0]["optional"]
    assert details["unversioned_optional_or_peer_locations"] == [
        "node_modules/optional"
    ]
    assert details["edges"][0]["target"] == "node_modules/demo/node_modules/lib"


def test_npm_duplicate_identity_occurrences_are_retained():
    entries = {
        "node_modules/demo": npm_entry("demo", "1.0.0", dependencies={"lib": "1"}),
        "node_modules/demo/node_modules/lib": npm_entry("lib", "1.0.0"),
        "node_modules/lib": npm_entry("lib", "1.0.0"),
    }
    keys, details = npm_inventory(encoded(npm_lock(entries)), NPMROOT)
    assert len(keys) == 2
    assert details["identity_duplicates"] == [
        {"identity": ["NPM", "lib", "1.0.0"], "locations": 2}
    ]


@pytest.mark.parametrize(
    "entry",
    [
        {"link": True},
        npm_entry("demo", "1.0.0", name="different"),
        {"version": "1.0.0", "resolved": "file:local", "integrity": "hash"},
        {"version": "1.0.0", "resolved": "https://registry.npmjs.org/demo"},
        {},
    ],
)
def test_npm_rejects_unsupported_entries(entry):
    with pytest.raises(ValueError):
        npm_inventory(encoded(npm_lock({"node_modules/demo": entry})), NPMROOT)


def test_npm_root_version_must_match():
    lock = npm_lock({"node_modules/demo": npm_entry("demo", "2.0.0")})
    with pytest.raises(ValueError, match="root mismatch"):
        npm_inventory(encoded(lock), NPMROOT)


def test_provider_edge_comparison_uses_exact_versions():
    lock = npm_lock(
        {
            "node_modules/demo": npm_entry("demo", "1.0.0", dependencies={"lib": "^1"}),
            "node_modules/lib": npm_entry("lib", "1.1.0"),
        }
    )
    _, details = npm_inventory(encoded(lock), NPMROOT)
    provider = {
        "nodes": [
            {
                "relation": "SELF",
                "versionKey": {"system": "NPM", "name": "demo", "version": "1.0.0"},
            },
            {
                "relation": "DIRECT",
                "versionKey": {"system": "NPM", "name": "lib", "version": "1.0.0"},
            },
        ],
        "edges": [{"fromNode": 0, "toNode": 1}],
    }
    result = npm_edge_comparison(details, provider, NPMROOT)
    assert result["provider_edges"] == result["native_dependency_edges"] == 1
    assert result["exact_identity_edge_matches"] == 0


def test_syft_purls_duplicate_invalid_and_other_ecosystem():
    sbom = {
        "bomFormat": "CycloneDX",
        "components": [
            {"purl": "pkg:npm/%40scope/thing@1.0.0"},
            {"purl": "pkg:npm/%40scope/thing@1.0.0"},
            {"purl": "pkg:pypi/foo@1.0"},
            {"name": "unversioned"},
            {"type": "file", "name": "package-lock.json"},
        ],
    }
    rows, details = syft_inventory(encoded(sbom), "NPM")
    assert rows == {("NPM", "@scope/thing", "1.0.0")}
    assert details["duplicate_identities"][0]["count"] == 2
    assert details["other_ecosystem_purls"] == ["pkg:pypi/foo@1.0"]
    assert details["invalid_or_unversioned_purls"] == [None]


def test_empty_cyclonedx_is_not_an_error():
    assert syft_inventory(encoded({"bomFormat": "CycloneDX"}), "PYPI")[0] == set()


def test_equal_counts_do_not_hide_version_drift():
    result = compare({("PYPI", "demo", "1")}, {("PYPI", "demo", "2")})
    assert result["reference_count"] == result["observed_count"] == 1
    assert result["exact_matches"] == 0
    assert result["same_name_different_version_sets"][0]["observed"] == ["2"]


def test_invalid_identity():
    with pytest.raises(ValueError):
        identity("PYPI", "demo", "1\n")
    with pytest.raises(ValueError):
        identity("NPM", "../demo", "1")


def test_archive_integrity_and_inventory(tmp_path):
    path = tmp_path / "archive.zip"
    manifest = {"schema": 1, "files": {"evidence": digest(b"original")}}
    with ZipFile(path, "w") as zip_file:
        zip_file.writestr("manifest.json", canonical_json(manifest))
        zip_file.writestr("evidence", b"changed")
    with pytest.raises(ValueError, match="integrity"):
        read_native(path)


def test_archive_traversal(tmp_path):
    path = tmp_path / "archive.zip"
    with ZipFile(path, "w") as zip_file:
        zip_file.writestr("../manifest.json", "{}")
    with pytest.raises(ValueError, match="unsafe"):
        read_native(path)


def test_provider_capture_binding(tmp_path):
    wrong = tmp_path / "wrong.zip"
    wrong.write_bytes(b"wrong")
    with pytest.raises(ValueError, match="provider snapshot mismatch"):
        analyze(NATIVE, wrong)


def test_isolated_configuration(monkeypatch):
    monkeypatch.setenv("UV_INDEX", "https://example.test/custom")
    monkeypatch.setenv("npm_config_ignore_scripts", "false")
    monkeypatch.setenv("SYFT_OVERRIDE_DEFAULT_CATALOGERS", "wrong")
    monkeypatch.setenv("NPM_CONFIG_HTTPS_PROXY", "http://example.test")
    env = isolated_env()
    assert "UV_INDEX" not in env
    assert "npm_config_ignore_scripts" not in env
    assert "SYFT_OVERRIDE_DEFAULT_CATALOGERS" not in env
    assert env["NPM_CONFIG_HTTPS_PROXY"] == "http://example.test"


def test_frozen_native_archive_replay():
    observed = canonical_json(analyze(NATIVE, PROVIDER))
    assert observed == (NATIVE.parent / "result.json").read_text()


def test_manifest_tampering_rejected(tmp_path):
    manifest, data = read_native(NATIVE)
    manifest["cases"][0]["projection"] = manifest["cases"][0]["input"]
    path = tmp_path / "bad.zip"
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as zip_file:
        for name, raw in data.items():
            zip_file.writestr(name, raw)
        zip_file.writestr("manifest.json", canonical_json(manifest))
    with pytest.raises(ValueError, match="projection"):
        analyze(path, PROVIDER)


def test_python_marker_evaluated_against_target_not_host():
    raw = pylock(
        ("demo", "1.0", ""),
        ("colorama", "0.4.6", "marker = \"sys_platform == 'win32'\""),
        ("typing-extensions", "4.16.0", "marker = \"python_full_version < '3.15'\""),
    )
    assert python_inventory(raw, PYROOT, "linux") == {
        PYROOT,
        ("PYPI", "typing-extensions", "4.16.0"),
    }
    assert python_inventory(raw, PYROOT, "windows") == {
        PYROOT,
        ("PYPI", "typing-extensions", "4.16.0"),
        ("PYPI", "colorama", "0.4.6"),
    }


def test_python_rejects_unspecified_platform_marker():
    raw = pylock(("demo", "1.0", "marker = \"platform_release == '22'\""))
    with pytest.raises(ValueError, match="target marker"):
        python_inventory(raw, PYROOT)


def test_capture_case_from_frozen_tool_outputs(tmp_path, monkeypatch):
    from bear_research import native_capture

    manifest, data = read_native(NATIVE)
    config = tmp_path / "config"
    config.mkdir()
    expected = next(c for c in manifest["cases"] if c["id"] == "flask-linux")
    root = tuple(expected["root"])

    def fake_run(command, cwd, env):
        if command[0] == "uv":
            assert "--no-build" in command
            (cwd / "pylock.toml").write_bytes(data[expected["lock"]])
            return ""
        assert command[0] == "syft"
        assert "--override-default-catalogers" in command
        label = (
            "native_lock"
            if (cwd / "pylock.toml").exists()
            else "requirements_projection"
        )
        return data[expected["sboms"][label]].decode()

    monkeypatch.setattr(native_capture, "run", fake_run)
    case, captured = native_capture.capture_case(root, "linux", {}, config)
    assert case["target"] == expected["target"]
    assert captured == {name: data[name] for name in captured}


def test_capture_npm_case_ignores_scripts(tmp_path, monkeypatch):
    from bear_research import native_capture

    manifest, data = read_native(NATIVE)
    expected = next(c for c in manifest["cases"] if c["id"] == "commander-npm")
    root = tuple(expected["root"])

    def fake_run(command, cwd, env):
        if command[0] == "npm":
            assert "--package-lock-only" in command
            assert "--ignore-scripts" in command
            (cwd / "package-lock.json").write_bytes(data[expected["lock"]])
            return ""
        assert command[0] == "syft"
        return data[expected["sboms"]["native_lock"]].decode()

    monkeypatch.setattr(native_capture, "run", fake_run)
    case, captured = native_capture.capture_case(root, "npm", {}, tmp_path)
    assert case["root"] == list(root)
    assert captured == {name: data[name] for name in captured}


def test_capture_manifest_hashes(tmp_path, monkeypatch):
    from bear_research import native_capture

    def fake_case(root, profile, env, config):
        label = root[1] + "-" + profile
        return {"id": label}, {label: b"example"}

    monkeypatch.setattr(native_capture, "capture_case", fake_case)
    monkeypatch.setattr(native_capture, "run", lambda *args: "test-version")
    output = tmp_path / "capture.zip"
    native_capture.capture(PROVIDER, output)
    manifest, data = read_native(output)
    assert len(manifest["cases"]) == len(data) == 9
    assert manifest["provider_archive_sha256"] == digest(PROVIDER.read_bytes())
    assert native_capture.main([str(PROVIDER), str(output)]) == 1


def test_offline_cli_replay_matches_snapshot(tmp_path, monkeypatch):
    import subprocess

    from bear_research.native_resolution import main

    def blocked(*args, **kwargs):
        raise AssertionError("unexpected executable during replay")

    monkeypatch.setattr(subprocess, "run", blocked)
    output = tmp_path / "report.json"
    assert main([str(NATIVE), str(PROVIDER), "--output", str(output)]) == 0
    assert output.read_bytes() == (NATIVE.parent / "result.json").read_bytes()
    assert main([str(tmp_path / "no.zip"), str(PROVIDER)]) == 1


def test_pep440_equivalent_spellings_are_not_raw_exact_matches():
    result = compare({("PYPI", "idna", "3.22.0")}, {("PYPI", "idna", "3.22")})
    assert result["exact_matches"] == 0
    assert result["pypi_pep440_equivalent_spellings"] == [
        {"name": "idna", "reference": "3.22.0", "observed": "3.22"}
    ]


def test_npm_malformed_double_separator():
    with pytest.raises(ValueError, match="location"):
        npm_path_name("node_modules/foo//node_modules/bar")


def test_incomplete_case_matrix_rejected(tmp_path):
    manifest, data = read_native(NATIVE)
    manifest["cases"].pop()
    path = tmp_path / "bad.zip"
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as archive:
        for name, raw in data.items():
            archive.writestr(name, raw)
        archive.writestr("manifest.json", canonical_json(manifest))
    with pytest.raises(ValueError, match="matrix incomplete"):
        analyze(path, PROVIDER)
