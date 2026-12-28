"""Compare native resolver locks with provider graphs and Syft inventories."""

import argparse
import json
import re
import sys
import tomllib
from collections import Counter, defaultdict, deque
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from packageurl import PackageURL
from packaging.markers import Marker
from packaging.version import InvalidVersion, Version

from bear_research.study import graph_depths, read_capture, response
from bear_research.study_capture import canonical_json, digest, key_id, version_url

WRAPPER = "bear-study-wrapper"
PY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
NPM_NAME = re.compile(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+")


def identity(system, name, version):
    if not isinstance(name, str) or not isinstance(version, str) or not version:
        raise ValueError("invalid package identity")
    if any(c.isspace() for c in version) or any(c in version for c in "|@/"):
        raise ValueError("invalid version")
    if system == "PYPI" and PY_NAME.fullmatch(name):
        return system, re.sub(r"[-_.]+", "-", name).lower(), version
    if system == "NPM" and NPM_NAME.fullmatch(name):
        return system, name, version
    raise ValueError("invalid package name")


def target_environment(profile):
    """Use explicit CPython 3.12.0 environments, never host marker defaults."""
    if profile not in {"linux", "windows"}:
        raise ValueError("unsupported Python target")
    windows = profile == "windows"
    return {
        "implementation_name": "cpython",
        "implementation_version": "3.12.0",
        "os_name": "nt" if windows else "posix",
        "platform_machine": "AMD64" if windows else "x86_64",
        "platform_python_implementation": "CPython",
        "platform_release": "",
        "platform_version": "",
        "platform_system": "Windows" if windows else "Linux",
        "python_full_version": "3.12.0",
        "python_version": "3.12",
        "sys_platform": "win32" if windows else "linux",
        "extra": "",
    }


def python_inventory(raw, root, profile="linux"):
    environment = target_environment(profile)
    lock = tomllib.loads(raw.decode("utf-8"))
    if lock.get("lock-version") != "1.0" or not isinstance(lock.get("packages"), list):
        raise ValueError("unsupported pylock schema")
    rows = []
    for entry in lock["packages"]:
        if any(k in entry for k in ("vcs", "directory", "archive")):
            raise ValueError("non-registry pylock entry")
        marker = entry.get("marker")
        if marker is not None:
            if not isinstance(marker, str) or re.search(
                r"\b(platform_release|platform_version|extras|dependency_groups)\b",
                marker,
            ):
                raise ValueError("unsupported target marker")
            if not Marker(marker).evaluate(environment=environment):
                continue
        key = identity("PYPI", entry["name"], entry["version"])
        wheels = entry.get("wheels", [])
        sdist = entry.get("sdist")
        artifacts = wheels + ([sdist] if sdist else [])
        if not artifacts or any(
            not re.fullmatch("[0-9a-f]{64}", a.get("hashes", {}).get("sha256", ""))
            for a in artifacts
        ):
            raise ValueError("pylock artifact hash unavailable")
        rows.append(key)
    if len(rows) != len(set(rows)) or root not in rows:
        raise ValueError("duplicate identity or missing root in pylock")
    if len({k[1] for k in rows}) != len(rows):
        raise ValueError("multiple versions in target-specific pylock")
    return set(rows)


def requirements_projection(keys):
    """Lossless name/version projection only; not a second resolution."""
    return "".join(f"{name}=={version}\n" for _, name, version in sorted(keys))


def npm_path_name(path):
    parts = path.split("node_modules/")
    if (
        parts[0]
        or any(not NPM_NAME.fullmatch(p.rstrip("/")) for p in parts[1:])
        or path != "/".join("node_modules/" + p.rstrip("/") for p in parts[1:])
        or any(p in {".", ".."} for p in path.split("/"))
    ):
        raise ValueError(f"unsupported npm location: {path}")
    name = parts[-1]
    if not NPM_NAME.fullmatch(name):
        raise ValueError("invalid npm location name")
    return name


def parent_path(path):
    head, _, _ = path.rpartition("node_modules/")
    return head.rstrip("/")


def resolve_npm_location(packages, location, name, peer=False):
    """Resolve from the lock's nested package paths, not deduplicated identities."""
    if not NPM_NAME.fullmatch(name):
        raise ValueError("invalid dependency name")
    current = parent_path(location) if peer else location
    while True:
        candidate = (current + "/" if current else "") + "node_modules/" + name
        if candidate in packages:
            return candidate
        if not current:
            return None
        current = parent_path(current)


def npm_inventory(raw, root):
    lock = json.loads(raw)
    packages = lock.get("packages")
    if lock.get("lockfileVersion") != 3 or not isinstance(packages, dict):
        raise ValueError("unsupported npm lock schema")
    wrapper = packages.get("")
    if not isinstance(wrapper, dict) or wrapper.get("name") != WRAPPER:
        raise ValueError("missing expected wrapper")
    if wrapper.get("dependencies") != {root[1]: root[2]}:
        raise ValueError("wrapper root pin mismatch")
    by_path = {}
    skipped = []
    for path, entry in packages.items():
        if path == "":
            continue
        name = npm_path_name(path)
        if entry.get("link") or entry.get("name", name) != name:
            raise ValueError("unsupported npm link or alias")
        if not entry.get("version"):
            if entry.get("optional") or entry.get("peer"):
                skipped.append(path)
                continue
            raise ValueError("npm package missing version")
        if not entry.get("resolved", "").startswith("https://registry.npmjs.org/"):
            raise ValueError("non-registry npm package")
        if not isinstance(entry.get("integrity"), str) or not entry["integrity"]:
            raise ValueError("npm integrity missing")
        by_path[path] = identity("NPM", name, entry["version"])
    root_path = "node_modules/" + root[1]
    if by_path.get(root_path) != root:
        raise ValueError("npm lock root mismatch")

    edges, unresolved = [], []
    for path, _key in sorted(by_path.items()):
        entry = packages[path]
        optional = entry.get("optionalDependencies", {})
        deps = dict(entry.get("dependencies", {}))
        deps.update(optional)
        peers = entry.get("peerDependencies", {})
        for kind, names in (("dependency", deps), ("peer", peers)):
            for name, requirement in sorted(names.items()):
                target = resolve_npm_location(by_path, path, name, peer=kind == "peer")
                is_optional = (
                    name in optional
                    if kind == "dependency"
                    else bool(
                        entry.get("peerDependenciesMeta", {})
                        .get(name, {})
                        .get("optional")
                    )
                )
                evidence = {
                    "source": path,
                    "name": name,
                    "requirement": requirement,
                    "kind": kind,
                    "optional": is_optional,
                }
                if target is None:
                    unresolved.append(evidence)
                else:
                    edges.append(dict(evidence, target=target))

    adjacency = defaultdict(set)
    for e in edges:
        adjacency[e["source"]].add(e["target"])
    depth = {root_path: 0}
    queue = deque([root_path])
    while queue:
        p = queue.popleft()
        for child in sorted(adjacency[p]):
            if child not in depth:
                depth[child] = depth[p] + 1
                queue.append(child)
    counts = Counter(by_path.values())
    return set(counts), {
        "lock_locations": len(by_path),
        "location_identities": {p: list(k) for p, k in sorted(by_path.items())},
        "reachable_location_depths": dict(sorted(depth.items())),
        "identity_duplicates": [
            {"identity": list(k), "locations": n}
            for k, n in sorted(counts.items())
            if n > 1
        ],
        "optional_locations": sum(bool(packages[p].get("optional")) for p in by_path),
        "peer_locations": sum(bool(packages[p].get("peer")) for p in by_path),
        "dev_locations": sum(bool(packages[p].get("dev")) for p in by_path),
        "unversioned_optional_or_peer_locations": sorted(skipped),
        "edges": edges,
        "unresolved_edges": unresolved,
        "unreachable_locations": sorted(by_path.keys() - depth.keys()),
    }


def syft_inventory(raw, system):
    data = json.loads(raw)
    if data.get("bomFormat") != "CycloneDX" or "components" not in data:
        # A valid empty SBOM can omit the component array.
        if data.get("bomFormat") != "CycloneDX":
            raise ValueError("invalid CycloneDX")
    components = data.get("components", [])
    if not isinstance(components, list):
        raise ValueError("invalid components")
    expected_type = {"NPM": "npm", "PYPI": "pypi"}[system]
    rows = Counter()
    outside = []
    invalid = []
    for c in components:
        if c.get("type") == "file":
            continue
        purl = c.get("purl")
        try:
            parsed = PackageURL.from_string(purl)
            if parsed.type != expected_type:
                outside.append(purl)
                continue
            name = "/".join(x for x in (parsed.namespace, parsed.name) if x)
            key = identity(system, name, parsed.version)
            rows[key] += 1
        except (TypeError, ValueError, AttributeError):
            invalid.append(purl)
    return set(rows), {
        "duplicate_identities": [
            {"identity": list(k), "count": n} for k, n in sorted(rows.items()) if n > 1
        ],
        "other_ecosystem_purls": outside,
        "invalid_or_unversioned_purls": invalid,
    }


def compare(reference, observed):
    ref_names = defaultdict(set)
    obs_names = defaultdict(set)
    for system, name, version in reference:
        ref_names[(system, name)].add(version)
    for system, name, version in observed:
        obs_names[(system, name)].add(version)
    equivalent = []
    for system, name, ref_version in sorted(reference - observed):
        if system != "PYPI":
            continue
        for obs_version in sorted(
            obs_names[(system, name)] - ref_names[(system, name)]
        ):
            try:
                if Version(ref_version) == Version(obs_version):
                    equivalent.append(
                        {
                            "name": name,
                            "reference": ref_version,
                            "observed": obs_version,
                        }
                    )
            except InvalidVersion:
                continue
    return {
        "pypi_pep440_equivalent_spellings": equivalent,
        "reference_count": len(reference),
        "observed_count": len(observed),
        "exact_matches": len(reference & observed),
        "reference_only": [list(k) for k in sorted(reference - observed)],
        "observed_only": [list(k) for k in sorted(observed - reference)],
        "same_name_different_version_sets": [
            {
                "system": system,
                "name": name,
                "reference": sorted(ref_names[(system, name)]),
                "observed": sorted(obs_names[(system, name)]),
            }
            for system, name in sorted(ref_names.keys() & obs_names.keys())
            if ref_names[(system, name)] != obs_names[(system, name)]
        ],
    }


def provider_edges(body, root):
    """Project reachable indexed edges into exact version-pair identities."""
    graph_depths(body, root)  # validates root and edge indices
    nodes = body["nodes"]
    keys = [
        identity(
            n["versionKey"]["system"],
            n["versionKey"]["name"],
            n["versionKey"]["version"],
        )
        for n in nodes
    ]
    start = next(i for i, n in enumerate(nodes) if n["relation"] == "SELF")
    adjacency = defaultdict(set)
    for e in body["edges"]:
        adjacency[e["fromNode"]].add(e["toNode"])
    seen = {start}
    queue = deque([start])
    edges = set()
    while queue:
        current = queue.popleft()
        for child in adjacency[current]:
            edges.add((keys[current], keys[child]))
            if child not in seen:
                seen.add(child)
                queue.append(child)
    return edges


def npm_edge_comparison(details, body, root):
    reference = provider_edges(body, root)
    keys = {p: tuple(k) for p, k in details["location_identities"].items()}
    reachable = details["reachable_location_depths"]
    observed = {
        (keys[e["source"]], keys[e["target"]])
        for e in details["edges"]
        if e["source"] in reachable and e["kind"] == "dependency"
    }
    return {
        "provider_edges": len(reference),
        "native_dependency_edges": len(observed),
        "exact_identity_edge_matches": len(reference & observed),
        "provider_only": [[list(a), list(b)] for a, b in sorted(reference - observed)],
        "native_only": [[list(a), list(b)] for a, b in sorted(observed - reference)],
        "peer_edges_reported_separately": sum(
            e["kind"] == "peer" for e in details["edges"]
        ),
    }


def read_native(path):
    with ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or any(Path(n).name != n for n in names):
            raise ValueError("unsafe or duplicate archive paths")
        manifest = json.loads(archive.read("manifest.json"))
        if manifest["schema"] != 1:
            raise ValueError("unsupported native archive schema")
        if set(names) != set(manifest["files"]) | {"manifest.json"}:
            raise ValueError("native archive inventory mismatch")
        data = {}
        for name, expected in manifest["files"].items():
            raw = archive.read(name)
            if digest(raw) != expected:
                raise ValueError(f"native evidence integrity failure: {name}")
            data[name] = raw
    return manifest, data


def analyze(native_path, provider_path):
    manifest, files = read_native(native_path)
    if digest(provider_path.read_bytes()) != manifest["provider_archive_sha256"]:
        raise ValueError("provider snapshot mismatch")
    roots, records, _ = read_capture(provider_path)
    expected_cases = {
        (tuple(root), profile)
        for root in roots
        for profile in (
            ("linux", "windows")
            if root[0] == "PYPI"
            else ("npm",)
            if root[0] == "NPM"
            else ()
        )
    }
    seen_cases = set()
    results = []
    by_case = {}
    wrapper = ("NPM", WRAPPER, "0.0.0")
    for case in manifest["cases"]:
        name = case["id"]
        root = tuple(case["root"])
        if root not in roots or name in by_case:
            raise ValueError("unexpected root or duplicate case")
        system = root[0]
        if system == "PYPI":
            if files[case["input"]].decode() != f"{root[1]}=={root[2]}\n":
                raise ValueError("Python input root mismatch")
            profile = {
                "x86_64-unknown-linux-gnu": "linux",
                "x86_64-pc-windows-msvc": "windows",
            }[case["target"]["platform"]]
            if case["target"]["python"] != "3.12.0":
                raise ValueError("unsupported Python version")
            native = python_inventory(files[case["lock"]], root, profile)
            details = {"native_graph_status": "not_reconstructed"}
        elif system == "NPM":
            profile = "npm"
            input_data = json.loads(files[case["input"]])
            if input_data.get("dependencies") != {root[1]: root[2]}:
                raise ValueError("npm manifest root mismatch")
            native, details = npm_inventory(files[case["lock"]], root)
        else:
            raise ValueError("unsupported native ecosystem")
        expected_name = root[1].replace("/", "-").replace("@", "") + "-" + profile
        if (
            name != expected_name
            or (root, profile) not in expected_cases
            or (root, profile) in seen_cases
        ):
            raise ValueError("unexpected native case")
        seen_cases.add((root, profile))
        expected_modes = (
            {"native_lock", "requirements_projection"}
            if system == "PYPI"
            else {"native_lock"}
        )
        if set(case["sboms"]) != expected_modes:
            raise ValueError("native case missing required SBOM mode")
        complete_native = native.copy()
        native.discard(root)
        status, body = response(
            records, "graph", key_id(root), version_url(root) + ":dependencies"
        )
        provider = None
        if status == "available":
            try:
                depths, graph = graph_depths(body, root)
                status = graph["status"]
                provider = {identity(*k) for k in depths}
            except (ValueError, KeyError, TypeError, AttributeError):
                status = "invalid_data"
        entry = {
            "case": name,
            "root": list(root),
            "target": case["target"],
            "native_dependency_versions": [list(k) for k in sorted(native)],
            "native_details": details,
            "provider_graph_status": status,
            "provider_comparison": compare(provider, native)
            if provider is not None
            else None,
            "syft": {},
        }
        if system == "NPM" and provider is not None:
            entry["provider_edge_comparison"] = npm_edge_comparison(details, body, root)
        for mode, file in case["sboms"].items():
            observed, metadata = syft_inventory(files[file], system)
            root_present = root in observed
            wrapper_present = wrapper in observed
            observed.discard(root)
            if system == "NPM":
                observed.discard(wrapper)
            entry["syft"][mode] = {
                "root_present": root_present,
                "wrapper_present": wrapper_present,
                "comparison": compare(native, observed),
                **metadata,
            }
        if system == "PYPI":
            if files[case["projection"]].decode() != requirements_projection(
                complete_native
            ):
                raise ValueError("requirements projection diverges from lock")
        results.append(entry)
        by_case[name] = native
    if seen_cases != expected_cases:
        raise ValueError("native case matrix incomplete")
    controls = []
    for root in sorted(
        {tuple(c["root"]) for c in manifest["cases"] if c["root"][0] == "PYPI"}
    ):
        linux = by_case[f"{root[1]}-linux"]
        windows = by_case[f"{root[1]}-windows"]
        controls.append(
            {"root": list(root), "linux_vs_windows": compare(linux, windows)}
        )
    return {
        "schema": 1,
        "capture_started": manifest["started_at"],
        "capture_finished": manifest["finished_at"],
        "tools": manifest["tools"],
        "provider_archive_sha256": manifest["provider_archive_sha256"],
        "cases": results,
        "python_platform_controls": controls,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("provider", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        report = canonical_json(analyze(args.native, args.provider))
        if args.output:
            args.output.write_text(report, encoding="utf-8")
        else:
            print(report, end="")
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        BadZipFile,
    ) as exc:
        print(f"Native replay failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
