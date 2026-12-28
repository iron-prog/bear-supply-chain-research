"""Capture and replay native Go module selection and static import inventories."""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from collections import defaultdict, deque
from datetime import UTC, datetime
from pathlib import Path
from zipfile import ZIP_DEFLATED, BadZipFile, ZipFile

import httpx
from packageurl import PackageURL

from bear_research.study import parse_osv
from bear_research.study_capture import canonical_json, digest, get_record, osv_query

ROOTS = (
    ("github.com/spf13/cobra", "v1.9.1"),
    ("github.com/emicklei/go-restful/v3", "v3.7.4"),
)
WRAPPER = "example.invalid/bear-study"
GO_ENV = {
    "GOTOOLCHAIN": "local",
    "GOWORK": "off",
    "GOENV": "off",
    "GOPROXY": "https://proxy.golang.org",
    "GOSUMDB": "sum.golang.org",
    "GOPRIVATE": "",
    "GONOSUMDB": "",
    "GONOPROXY": "",
    "GOOS": "linux",
    "GOARCH": "amd64",
    "CGO_ENABLED": "0",
    "GOFLAGS": "",
}


def stream(raw):
    decoder = json.JSONDecoder()
    text = raw.decode()
    result = []
    while text.strip():
        text = text.lstrip()
        value, end = decoder.raw_decode(text)
        if not isinstance(value, dict):
            raise ValueError("invalid Go JSON stream")
        result.append(value)
        text = text[end:]
    return result


def selected_modules(raw, root):
    selected = {}
    main = []
    for row in stream(raw):
        path = row["Path"]
        if row.get("Main"):
            main.append(path)
            continue
        if row.get("Replace") or row.get("Error") or path in selected:
            raise ValueError("unsupported Go replacement, error or duplicate module")
        version = row["Version"]
        if (
            not path
            or not version.startswith("v")
            or any(c.isspace() for c in path + version)
        ):
            raise ValueError("invalid Go module identity")
        selected[path] = version
    if main != [WRAPPER] or selected.get(root[0]) != root[1]:
        raise ValueError("Go root or wrapper mismatch")
    return selected


def package_graph(raw, selected, root):
    packages = {}
    modules = {}
    for row in stream(raw):
        name = row["ImportPath"]
        if name in packages or row.get("Error") or row.get("Incomplete"):
            raise ValueError("incomplete or duplicate Go package")
        packages[name] = row
        module = row.get("Module")
        if module:
            path = module["Path"]
            if path != WRAPPER:
                if (
                    module.get("Replace")
                    or selected.get(path) != module.get("Version")
                    or path not in selected
                ):
                    raise ValueError("Go package outside selected modules")
                modules[name] = path
    if root[0] not in modules.values():
        raise ValueError("Go root package missing")
    edges = set()
    for name, row in packages.items():
        for target in row.get("Imports", []):
            if target not in packages:
                raise ValueError("Go import target missing")
            left, right = modules.get(name), modules.get(target)
            if left and right and left != right:
                edges.add((left, right))
    return set(modules.values()), edges


def parse_graph(raw, selected):
    """Preserve declared requirement versions, not MVS-selected targets."""
    edges = set()
    for line in raw.decode().splitlines():
        parts = line.split()
        if len(parts) != 2:
            raise ValueError("malformed go mod graph")
        source, target = parts
        path, sep, version = target.rpartition("@")
        if not sep:
            raise ValueError("requirement without version")
        if path in {"go", "toolchain"}:
            continue
        edges.add((source, path, version, selected.get(path)))
    return sorted(edges, key=lambda x: (x[0], x[1], x[2]))


def distances(root, edges):
    adjacency = defaultdict(set)
    for left, right in edges:
        adjacency[left].add(right)
    depth = {root: 0}
    queue = deque([root])
    while queue:
        left = queue.popleft()
        for right in sorted(adjacency[left]):
            if right not in depth:
                depth[right] = depth[left] + 1
                queue.append(right)
    return depth


def analyze_case(root, files):
    selected = selected_modules(files["modules.json"], root)
    imported, edges = package_graph(files["packages.json"], selected, root)
    depth = distances(root[0], edges)
    if set(depth) != imported:
        raise ValueError("unreachable imported Go module")
    requirements = parse_graph(files["graph.txt"], selected)
    bom = json.loads(files["sbom.json"])
    if bom.get("bomFormat") != "CycloneDX":
        raise ValueError("invalid Go SBOM")
    go_mod = json.loads(files["mod.json"])
    if go_mod["Module"]["Path"] != WRAPPER or go_mod.get("Replace"):
        raise ValueError("invalid Go manifest scope")
    declared = {(r["Path"], r["Version"]) for r in go_mod["Require"]}
    if root not in declared or not declared <= set(selected.items()):
        raise ValueError("go.mod requirements differ from selected versions")
    observed = set()
    invalid = []
    wrapper_present = False
    for c in bom.get("components", []):
        if c.get("type") == "file":
            continue
        try:
            p = PackageURL.from_string(c.get("purl"))
            name = "/".join(x for x in (p.namespace, p.name) if x)
            if p.type == "golang" and name == WRAPPER:
                wrapper_present = True
                continue
            if p.type != "golang" or not p.version:
                raise ValueError("not versioned Go PURL")
            observed.add((name, p.version))
        except (ValueError, TypeError, AttributeError):
            invalid.append(c.get("purl"))
    reference = set(selected.items()) - {root}
    record = json.loads(files["osv.json"])
    query_keys = sorted(("GO", *k) for k in selected.items())
    if record["request"] != {"queries": [osv_query(k) for k in query_keys]}:
        raise ValueError("Go OSV request does not match selected modules")
    osv = parse_osv({"osv_batch": {"0": record}})
    root_present = root in observed
    observed.discard(root)
    observed = {k for k in observed if k[0] != WRAPPER}
    return {
        "root": list(root),
        "osv_evidence": [
            {
                "key": list(k),
                "captured_at": record["captured_at"],
                **osv.get(k, {"status": "missing", "ids": []}),
            }
            for k in query_keys
        ],
        "go_mod_dependencies": [list(k) for k in sorted(declared - {root})],
        "selected_dependencies": [list(k) for k in sorted(reference)],
        "imported_dependencies": [
            {"key": [k, selected[k]], "depth": depth[k]}
            for k in sorted(imported - {root[0]})
        ],
        "module_import_edges": [
            [list((a, selected[a])), list((b, selected[b]))] for a, b in sorted(edges)
        ],
        "module_requirements": [list(x) for x in requirements],
        "selected_not_imported": [
            list((k, selected[k])) for k in sorted(set(selected) - imported)
        ],
        "sbom": {
            "root_present": root_present,
            "wrapper_present": wrapper_present,
            "go_mod_matches": len((declared - {root}) & observed),
            "go_mod_count": len(declared - {root}),
            "imported_matches": len(
                {(k, selected[k]) for k in imported - {root[0]}} & observed
            ),
            "imported_count": len(imported - {root[0]}),
            "exact_matches": len(reference & observed),
            "expected_count": len(reference),
            "observed_count": len(observed),
            "missing": [list(k) for k in sorted(reference - observed)],
            "extra": [list(k) for k in sorted(observed - reference)],
            "invalid_purls": invalid,
        },
    }


def capture(output, roots=ROOTS):
    if output.exists():
        raise FileExistsError(output)
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GO") and not k.startswith("SYFT_")
    }
    env.update(GO_ENV)
    env["SYFT_CHECK_FOR_APP_UPDATE"] = "false"
    manifest = {
        "schema": 1,
        "go_env": GO_ENV,
        "cases": [],
        "files": {},
        "started_at": datetime.now(UTC).isoformat(),
    }
    data = {}

    def run(args, cwd):
        return subprocess.run(
            args, cwd=cwd, env=env, check=True, capture_output=True, timeout=180
        ).stdout

    manifest["go_version"] = run(["go", "version"], None).decode().strip()
    manifest["syft_version"] = run(["syft", "version"], None).decode().strip()
    with tempfile.TemporaryDirectory() as tmp:
        for i, root in enumerate(roots):
            work = Path(tmp) / str(i)
            work.mkdir()
            (work / "go.mod").write_text(
                f"module {WRAPPER}\n\ngo 1.25.0\n\nrequire {root[0]} {root[1]}\n"
            )
            (work / "main.go").write_text(
                f'package main\nimport _ "{root[0]}"\nfunc main() {{}}\n'
            )
            run(["go", "mod", "tidy"], work)
            files = {name: (work / name).read_bytes() for name in ("go.mod", "main.go")}
            files["go.sum"] = (
                (work / "go.sum").read_bytes() if (work / "go.sum").exists() else b""
            )
            files["mod.json"] = run(["go", "mod", "edit", "-json"], work)
            files["modules.json"] = run(["go", "list", "-m", "-json", "all"], work)
            files["packages.json"] = run(["go", "list", "-deps", "-json", "."], work)
            files["graph.txt"] = run(["go", "mod", "graph"], work)
            config = Path(tmp) / "syft.yaml"
            config.write_text("{}\n")
            files["sbom.json"] = run(
                [
                    "syft",
                    "scan",
                    "dir:.",
                    "--config",
                    str(config),
                    "--override-default-catalogers",
                    "go-module-file-cataloger",
                    "-o",
                    "cyclonedx-json",
                    "--quiet",
                ],
                work,
            )
            selected = selected_modules(files["modules.json"], root)
            queries = {
                "queries": [osv_query(("GO", *k)) for k in sorted(selected.items())]
            }
            with httpx.Client(timeout=25, follow_redirects=False) as client:
                record = get_record(
                    client, "POST", "https://api.osv.dev/v1/querybatch", queries
                )
            files["osv.json"] = canonical_json(record).encode()
            analyze_case(root, files)
            manifest["cases"].append({"root": list(root), "prefix": str(i) + "-"})
            for name, raw in files.items():
                filename = str(i) + "-" + name
                data[filename] = raw
                manifest["files"][filename] = digest(raw)
            print("Captured", root, flush=True)
    manifest["finished_at"] = datetime.now(UTC).isoformat()
    with ZipFile(output, "x", compression=ZIP_DEFLATED) as archive:
        for name, raw in sorted(data.items()):
            archive.writestr(name, raw)
        archive.writestr("manifest.json", canonical_json(manifest))


def read(path, roots=ROOTS):
    with ZipFile(path) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        names = archive.namelist()
        if (
            manifest["schema"] != 1
            or len(names) != len(set(names))
            or set(names) != set(manifest["files"]) | {"manifest.json"}
        ):
            raise ValueError("invalid Go archive inventory")
        data = {}
        for name, expected in manifest["files"].items():
            if Path(name).name != name:
                raise ValueError("unsafe Go evidence path")
            raw = archive.read(name)
            if digest(raw) != expected:
                raise ValueError("Go evidence integrity failure")
            data[name] = raw
    expected_files = {
        "go.mod",
        "go.sum",
        "main.go",
        "mod.json",
        "modules.json",
        "packages.json",
        "graph.txt",
        "sbom.json",
        "osv.json",
    }
    if set(data) != {
        f"{i}-{name}" for i in range(len(roots)) for name in expected_files
    }:
        raise ValueError("incomplete Go case evidence")
    if [c["prefix"] for c in manifest["cases"]] != [f"{i}-" for i in range(len(roots))]:
        raise ValueError("invalid Go case prefixes")
    if [tuple(c["root"]) for c in manifest["cases"]] != list(roots):
        raise ValueError("Go cases differ from fixed sample")
    return {
        "schema": 1,
        "go_version": manifest["go_version"],
        "syft_version": manifest["syft_version"],
        "cases": [
            analyze_case(
                tuple(c["root"]),
                {
                    name.removeprefix(c["prefix"]): raw
                    for name, raw in data.items()
                    if name.startswith(c["prefix"])
                },
            )
            for c in manifest["cases"]
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["capture", "replay"])
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.mode == "capture":
            capture(args.snapshot)
        else:
            report = canonical_json(read(args.snapshot))
            if args.output:
                args.output.write_text(report)
            else:
                print(report, end="")
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
        BadZipFile,
        ImportError,
    ) as exc:
        print(f"Go experiment failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
