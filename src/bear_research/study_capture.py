"""Capture public versioned evidence for the inherited-risk pilot."""

import argparse
import hashlib
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, urlsplit

import httpx

SYSTEMS = {"PYPI": "PyPI", "NPM": "npm", "GO": "Go"}
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


def canonical_json(value):
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def version_key(value):
    if not isinstance(value, dict):
        raise ValueError("invalid version key")
    key = tuple(value.get(k) for k in ("system", "name", "version"))
    if key[0] not in SYSTEMS or not all(
        isinstance(v, str) and v and "|" not in v and not any(c.isspace() for c in v)
        for v in key
    ):
        raise ValueError("invalid version key")
    return key


def version_url(key):
    system, name, version = key
    return (
        f"https://api.deps.dev/v3/systems/{system.lower()}/packages/"
        f"{quote(name, safe='')}/versions/{quote(version, safe='')}"
    )


def osv_query(key):
    system, name, version = key
    return {"package": {"ecosystem": SYSTEMS[system], "name": name}, "version": version}


def repo_candidates(body, policy="structured"):
    """Compare strict HTTPS links with provider-normalized source project IDs."""
    if policy not in {"https_only", "structured"}:
        raise ValueError("unknown mapping policy")
    if not isinstance(body, dict):
        raise ValueError("invalid version metadata")
    links = body.get("links", [])
    if not isinstance(links, list):
        raise ValueError("invalid source links")
    repos = set()
    for item in links:
        if not isinstance(item, dict) or item.get("label") != "SOURCE_REPO":
            continue
        url = item.get("url")
        if not isinstance(url, str):
            continue
        # Parse only metadata; never fetch the supplied URL.
        try:
            p = urlsplit(url)
        except ValueError:
            continue
        path = p.path.strip("/").removesuffix(".git")
        if (
            p.scheme == "https"
            and p.netloc.lower() == "github.com"
            and not p.query
            and not p.fragment
            and REPO.fullmatch(path)
            and all(part not in {".", ".."} for part in path.split("/"))
        ):
            repos.add("github.com/" + path.lower())
    if policy == "structured":
        projects = body.get("relatedProjects", [])
        if not isinstance(projects, list):
            raise ValueError("invalid related projects")
        for item in projects:
            if not isinstance(item, dict) or item.get("relationType") != "SOURCE_REPO":
                continue
            project = item.get("projectKey")
            repo = project.get("id") if isinstance(project, dict) else None
            if not isinstance(repo, str) or not repo.startswith("github.com/"):
                continue
            path = repo.removeprefix("github.com/")
            if REPO.fullmatch(path) and all(
                part not in {".", ".."} for part in path.split("/")
            ):
                repos.add("github.com/" + path.lower())
    return sorted(repos)


def source_spellings(body, candidate):
    """Retain explicit source-link case for a single canonical candidate."""
    spellings = set()
    for item in body.get("links", []):
        if not isinstance(item, dict) or item.get("label") != "SOURCE_REPO":
            continue
        url = item.get("url")
        if not isinstance(url, str):
            continue
        try:
            parsed = urlsplit(url)
        except ValueError:
            continue
        path = parsed.path.strip("/").removesuffix(".git")
        if (
            parsed.scheme in {"https", "http", "git+https", "git+ssh", "git", "ssh"}
            and parsed.netloc.lower() in {"github.com", "git@github.com"}
            and not parsed.query
            and not parsed.fragment
            and REPO.fullmatch(path)
            and "github.com/" + path.lower() == candidate
        ):
            spellings.add("github.com/" + path)
    return sorted(spellings)


def key_id(key):
    return "|".join(key)


def load_roots(path):
    obj = json.loads(path.read_text())
    roots = [
        version_key(dict(zip(("system", "name", "version"), x, strict=True)))
        for x in obj["roots"]
    ]
    if not roots or len(set(roots)) != len(roots):
        raise ValueError("empty or duplicate sample")
    return roots


def get_record(client, method, url, request=None):
    """Return transport/result evidence; errors never become empty successes."""
    record = {
        "method": method,
        "url": url,
        "request": request,
        "captured_at": datetime.now(UTC).isoformat(),
    }
    try:
        response = client.request(method, url, json=request)
        record["http_status"] = response.status_code
        if response.status_code != 200:
            record["status"] = (
                "not_found" if response.status_code == 404 else "http_error"
            )
            return record
        body = response.json()
        if not isinstance(body, dict):
            record["status"] = "invalid_data"
        else:
            record.update(status="available", body=body)
    except httpx.HTTPError:
        record["status"] = "unavailable"
    except ValueError:
        record["status"] = "invalid_data"
    return record


def capture(sample, output):
    roots = load_roots(sample)
    output.mkdir(parents=True, exist_ok=False)
    manifest = {
        "schema": 1,
        "roots": [list(k) for k in roots],
        "started_at": datetime.now(UTC).isoformat(),
        "records": {},
    }

    def store(kind, identifier, record):
        name = kind + "-" + digest(identifier.encode())[:24] + ".json"
        raw = canonical_json(record).encode()
        (output / name).write_bytes(raw)
        manifest["records"].setdefault(kind, {})[identifier] = {
            "file": name,
            "sha256": digest(raw),
        }

    # Disable redirects; requests only go to fixed service hosts.
    with httpx.Client(timeout=25, follow_redirects=False) as client:

        def get(url):
            return get_record(client, "GET", url)

        all_keys = set(roots)
        for root, record in zip(
            roots,
            map(get, (version_url(k) + ":dependencies" for k in roots)),
            strict=True,
        ):
            store("graph", key_id(root), record)
            if record["status"] == "available":
                nodes = record["body"].get("nodes")
                for node in nodes if isinstance(nodes, list) else []:
                    try:
                        all_keys.add(version_key(node["versionKey"]))
                    except (KeyError, TypeError, ValueError):
                        # Graph validation in replay will reject malformed graphs.
                        continue

        keys = sorted(all_keys)
        print(
            f"Collected {len(roots)} graph responses; {len(keys)} version identities",
            flush=True,
        )
        repo_set = set()
        with ThreadPoolExecutor(max_workers=8) as pool:
            for key, record in zip(
                keys, pool.map(get, map(version_url, keys)), strict=True
            ):
                store("version", key_id(key), record)
                if record["status"] == "available":
                    try:
                        if version_key(record["body"]["versionKey"]) == key:
                            candidates = repo_candidates(record["body"])
                            repo_set.update(candidates)
                            for candidate in candidates:
                                repo_set.update(
                                    source_spellings(record["body"], candidate)
                                )
                    except (KeyError, ValueError, TypeError):
                        pass
            repos = sorted(repo_set)
            print(
                f"Collected version metadata; {len(repos)} candidate repositories",
                flush=True,
            )
            urls = [
                f"https://api.securityscorecards.dev/projects/{repo}" for repo in repos
            ]
            for repo, record in zip(repos, pool.map(get, urls), strict=True):
                store("scorecard", repo, record)

        # Request/response ordering is archived. No inferred empty result for
        # missing result rows, invalid responses or continuation tokens.
        for start in range(0, len(keys), 50):
            chunk = keys[start : start + 50]
            request = {"queries": [osv_query(key) for key in chunk]}
            record = get_record(
                client, "POST", "https://api.osv.dev/v1/querybatch", request
            )
            store("osv_batch", str(start // 50), record)

        ids = set()
        for item in manifest["records"]["osv_batch"].values():
            record = json.loads((output / item["file"]).read_text())
            if record["status"] == "available":
                results = record["body"].get("results")
                for result in results if isinstance(results, list) else []:
                    if isinstance(result, dict) and isinstance(
                        result.get("vulns", []), list
                    ):
                        ids.update(
                            v["id"]
                            for v in result.get("vulns", [])
                            if isinstance(v, dict) and isinstance(v.get("id"), str)
                        )
        with ThreadPoolExecutor(max_workers=8) as pool:
            ids = sorted(ids)
            urls = ["https://api.osv.dev/v1/vulns/" + quote(i, safe="") for i in ids]
            for identifier, record in zip(ids, pool.map(get, urls), strict=True):
                store("advisory", identifier, record)

    manifest["finished_at"] = datetime.now(UTC).isoformat()
    (output / "manifest.json").write_text(canonical_json(manifest), encoding="utf-8")
    print(
        f"Captured {sum(map(len, manifest['records'].values()))} responses.", flush=True
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    try:
        capture(args.sample, args.output)
    except (OSError, ValueError, KeyError, TypeError, ImportError) as exc:
        print(f"Collection failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
