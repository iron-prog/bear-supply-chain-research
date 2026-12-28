"""Run native lock-only resolution and lock-scoped Syft scans."""

import argparse
import os
import platform
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from bear_research.native_resolution import (
    WRAPPER,
    identity,
    npm_inventory,
    python_inventory,
    requirements_projection,
)
from bear_research.study import read_capture
from bear_research.study_capture import canonical_json, digest

TARGETS = {
    "linux": "x86_64-unknown-linux-gnu",
    "windows": "x86_64-pc-windows-msvc",
}


def isolated_env():
    """Preserve network/CA configuration, discard resolver behavior overrides."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith(("UV_", "PIP_", "NPM_CONFIG_", "SYFT_"))
        or k.upper()
        in {
            "UV_CERT",
            "NPM_CONFIG_PROXY",
            "NPM_CONFIG_HTTPS_PROXY",
            "NPM_CONFIG_NOPROXY",
            "NPM_CONFIG_CAFILE",
        }
    }
    env.update(
        SYFT_CHECK_FOR_APP_UPDATE="false",
        SYFT_GOLANG_USE_PACKAGES_LIB="false",
        UV_NO_ENV_FILE="1",
        NPM_CONFIG_UPDATE_NOTIFIER="false",
    )
    return env


def run(command, cwd, env):
    completed = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        check=True,
        text=True,
        capture_output=True,
        timeout=240,
    )
    return completed.stdout


def capture_case(root, profile, env, config_dir):
    system, name, version = root
    case_id = name.replace("/", "-").replace("@", "") + "-" + profile
    case = {"id": case_id, "root": list(root), "commands": [], "sboms": {}}
    evidence = {}

    def save(label, raw):
        filename = case_id + "-" + label
        evidence[filename] = raw
        return filename

    def exec_command(command, cwd):
        case["commands"].append(command)
        return run(command, cwd, env)

    def scan(directory, cataloger, label):
        sbom = exec_command(
            [
                "syft",
                "scan",
                "dir:.",
                "--config",
                str(config_dir / "syft.yaml"),
                "--override-default-catalogers",
                cataloger,
                "-o",
                "cyclonedx-json",
                "--quiet",
            ],
            directory,
        )
        # Machine-specific configuration path is not necessary for replay.
        case["commands"][-1][4] = "<empty-syft-config>"
        case["sboms"][label] = save(label + "-sbom.json", sbom.encode())

    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        if system == "PYPI":
            case["target"] = {"python": "3.12.0", "platform": TARGETS[profile]}
            input_text = f"{name}=={version}\n"
            (work / "requirements.in").write_text(input_text)
            case["input"] = save("requirements.in", input_text.encode())
            exec_command(
                [
                    "uv",
                    "--no-config",
                    "pip",
                    "compile",
                    "--no-build",
                    "--python-version",
                    "3.12.0",
                    "--python-platform",
                    TARGETS[profile],
                    "--default-index",
                    "https://pypi.org/simple",
                    "--format",
                    "pylock.toml",
                    "--output-file",
                    "pylock.toml",
                    "requirements.in",
                ],
                work,
            )
            raw = (work / "pylock.toml").read_bytes()
            keys = python_inventory(raw, root, profile)
            case["lock"] = save("pylock.toml", raw)
            # Isolate the original lock from the input and projection.
            lock_dir = work / "lock-only"
            lock_dir.mkdir()
            (lock_dir / "pylock.toml").write_bytes(raw)
            scan(lock_dir, "python-package-cataloger", "native_lock")
            projection = requirements_projection(keys)
            projected = work / "projection-only"
            projected.mkdir()
            (projected / "requirements.txt").write_text(projection)
            case["projection"] = save("requirements.txt", projection.encode())
            scan(projected, "python-package-cataloger", "requirements_projection")
        else:
            case["target"] = {
                "platform": platform.system().lower(),
                "machine": platform.machine(),
                "scope": "lock_inventory_including_optional_and_peer_metadata",
            }
            manifest = canonical_json(
                {
                    "name": WRAPPER,
                    "version": "0.0.0",
                    "private": True,
                    "dependencies": {name: version},
                }
            )
            (work / "package.json").write_text(manifest)
            case["input"] = save("package.json", manifest.encode())
            command = [
                "npm",
                "install",
                "--package-lock-only",
                "--ignore-scripts",
                "--no-audit",
                "--no-fund",
                "--omit=dev",
                "--include=optional",
                "--include=peer",
                "--lockfile-version=3",
                "--registry=https://registry.npmjs.org/",
                "--userconfig",
                str(config_dir / "user.npmrc"),
                "--globalconfig",
                str(config_dir / "global.npmrc"),
            ]
            exec_command(command, work)
            case["commands"][-1][-3] = "<empty-user-npmrc>"
            case["commands"][-1][-1] = "<empty-global-npmrc>"
            raw = (work / "package-lock.json").read_bytes()
            npm_inventory(raw, root)
            if (work / "node_modules").exists():
                raise ValueError("lock-only resolution unexpectedly installed modules")
            case["lock"] = save("package-lock.json", raw)
            lock_dir = work / "lock-only"
            lock_dir.mkdir()
            (lock_dir / "package-lock.json").write_bytes(raw)
            scan(lock_dir, "javascript-lock-cataloger", "native_lock")
        print(f"Captured {case_id}", flush=True)
    return case, evidence


def capture(provider, output):
    if output.exists():
        raise FileExistsError(output)
    roots, _, _ = read_capture(provider)
    roots = [identity(*root) for root in roots if root[0] in {"PYPI", "NPM"}]
    env = isolated_env()
    started = datetime.now(UTC).isoformat()
    with tempfile.TemporaryDirectory() as directory:
        config_dir = Path(directory)
        for name in ("user.npmrc", "global.npmrc"):
            (config_dir / name).write_text("")
        (config_dir / "syft.yaml").write_text("{}\n")
        tools = {
            name: run([name, flag], config_dir, env).strip()
            for name, flag in (
                ("uv", "--version"),
                ("npm", "--version"),
                ("node", "--version"),
                ("syft", "version"),
            )
        }
        tools["host"] = f"{platform.system()} {platform.machine()}"
        tools["python"] = platform.python_version()
        tasks = [
            (root, profile)
            for root in roots
            for profile in (TARGETS if root[0] == "PYPI" else ["npm"])
        ]
        cases = []
        data = {}
        with ThreadPoolExecutor(max_workers=3) as pool:
            futures = [
                pool.submit(capture_case, root, profile, env, config_dir)
                for root, profile in tasks
            ]
            for future in futures:
                case, evidence = future.result()
                cases.append(case)
                if data.keys() & evidence.keys():
                    raise ValueError("evidence filename collision")
                data.update(evidence)
    manifest = {
        "schema": 1,
        "started_at": started,
        "finished_at": datetime.now(UTC).isoformat(),
        "tools": tools,
        "cases": cases,
        "provider_archive_sha256": digest(provider.read_bytes()),
        "files": {name: digest(raw) for name, raw in sorted(data.items())},
    }
    # Do not publish a partial capture if a resolver/scan fails.
    with ZipFile(output, "x", compression=ZIP_DEFLATED, compresslevel=9) as archive:
        for name, raw in sorted(data.items()):
            archive.writestr(name, raw)
        archive.writestr("manifest.json", canonical_json(manifest))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("provider", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    try:
        capture(args.provider, args.output)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ) as exc:
        # Avoid printing arbitrary resolver stderr, which may contain host credentials.
        print(f"Native collection failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
