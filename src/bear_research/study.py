"""Replay frozen dependency and evidence coverage, not a risk score."""

import argparse
import json
import math
import sys
from collections import Counter, defaultdict, deque
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from bear_research.osv import deduplicate_advisories, valid_advisory
from bear_research.study_capture import (
    SYSTEMS,
    canonical_json,
    digest,
    key_id,
    osv_query,
    repo_candidates,
    source_spellings,
    version_key,
    version_url,
)


def read_capture(path):
    """Read a folder or a flat ZIP without extracting paths."""
    if path.is_file():
        with ZipFile(path) as archive:
            names = archive.namelist()
            if len(names) != len(set(names)) or any(
                Path(n).name != n or not n.endswith(".json") for n in names
            ):
                raise ValueError("invalid archive member names")
            return _read_capture(archive.read, set(names))
    names = {p.name for p in path.glob("*.json")}
    return _read_capture(lambda name: (path / name).read_bytes(), names)


def _read_capture(read, names):
    manifest = json.loads(read("manifest.json"))
    if manifest["schema"] != 1:
        raise ValueError("unsupported capture schema")
    records = {}
    seen = set()
    for kind, entries in manifest["records"].items():
        records[kind] = {}
        for identifier, meta in entries.items():
            name = meta["file"]
            if (
                not isinstance(name, str)
                or Path(name).name != name
                or name in seen
                or not name.endswith(".json")
                or name == "manifest.json"
                or name not in names
            ):
                raise ValueError("invalid or duplicate evidence path")
            seen.add(name)
            raw = read(name)
            if digest(raw) != meta["sha256"]:
                raise ValueError(f"integrity failure: {name}")
            records[kind][identifier] = json.loads(raw)
    if seen != names - {"manifest.json"}:
        raise ValueError("untracked evidence files")
    roots = [
        version_key(dict(zip(("system", "name", "version"), x, strict=True)))
        for x in manifest["roots"]
    ]
    if not roots or len(set(roots)) != len(roots):
        raise ValueError("empty or duplicate sample")
    return roots, records, manifest


def response(records, kind, identifier, url, method="GET"):
    record = records.get(kind, {}).get(identifier)
    if record is None:
        return "missing", None
    if record.get("url") != url or record.get("method") != method:
        return "invalid_data", None
    status = record.get("status")
    if status != "available":
        return status if status in {
            "not_found",
            "http_error",
            "unavailable",
            "invalid_data",
        } else "invalid_data", None
    if record.get("http_status") != 200 or not isinstance(record.get("body"), dict):
        return "invalid_data", None
    return "available", record["body"]


def graph_depths(body, root):
    """Traverse actual node indices; coalesce identities only after traversal."""
    nodes = body["nodes"]
    edges = body["edges"]
    if not isinstance(nodes, list) or not isinstance(edges, list):
        raise ValueError("malformed graph")
    keys = [version_key(n["versionKey"]) for n in nodes]
    self_nodes = [i for i, n in enumerate(nodes) if n.get("relation") == "SELF"]
    if len(self_nodes) != 1 or keys[self_nodes[0]] != root:
        raise ValueError("graph root mismatch")
    start = self_nodes[0]
    adjacency = defaultdict(set)
    for edge in edges:
        source, target = edge["fromNode"], edge["toNode"]
        if any(type(i) is not int or not 0 <= i < len(nodes) for i in (source, target)):
            raise ValueError("invalid edge index")
        adjacency[source].add(target)
    distance = {start: 0}
    queue = deque([start])
    while queue:
        current = queue.popleft()
        for child in adjacency[current]:
            if child not in distance:
                distance[child] = distance[current] + 1
                queue.append(child)
    depth = {}
    for i, d in distance.items():
        if keys[i] != root:
            depth[keys[i]] = min(d, depth.get(keys[i], d))
    partial = bool(body.get("error")) or any(n.get("errors") for n in nodes)
    partial |= len(distance) != len(nodes)
    return depth, {
        "node_count": len(nodes),
        "edge_count": len(edges),
        "unreachable_nodes": len(nodes) - len(distance),
        "status": "partial" if partial else "available",
    }


def parse_osv(records):
    queries = {}
    duplicates = set()
    systems = {v: k for k, v in SYSTEMS.items()}
    for identifier, record in records.get("osv_batch", {}).items():
        request = record.get("request")
        if not isinstance(request, dict) or not isinstance(
            request.get("queries"), list
        ):
            continue
        status, body = response(
            records,
            "osv_batch",
            identifier,
            "https://api.osv.dev/v1/querybatch",
            "POST",
        )
        results = body.get("results") if body is not None else None
        valid = isinstance(results, list) and len(results) == len(request["queries"])
        for i, q in enumerate(request["queries"]):
            try:
                key = version_key(
                    {
                        "system": systems[q["package"]["ecosystem"]],
                        "name": q["package"]["name"],
                        "version": q["version"],
                    }
                )
                if q != osv_query(key):
                    continue
            except (KeyError, ValueError, TypeError):
                continue
            if key in queries:
                duplicates.add(key)
            if not valid:
                queries[key] = {
                    "status": status if status != "available" else "invalid_data",
                    "ids": [],
                }
                continue
            result = results[i]
            if not isinstance(result, dict) or set(result) - {
                "vulns",
                "next_page_token",
            }:
                queries[key] = {"status": "invalid_data", "ids": []}
                continue
            if "next_page_token" in result and not isinstance(
                result["next_page_token"], str
            ):
                queries[key] = {"status": "invalid_data", "ids": []}
                continue
            vulns = result.get("vulns", [])
            if not isinstance(vulns, list) or not all(
                isinstance(v, dict) and isinstance(v.get("id"), str) and v["id"].strip()
                for v in vulns
            ):
                queries[key] = {"status": "invalid_data", "ids": []}
                continue
            ids = sorted({v["id"] for v in vulns})
            # Truncated results cannot establish a negative or complete advisory count.
            queries[key] = {
                "status": "partial"
                if result.get("next_page_token")
                else ("match" if ids else "no_match"),
                "ids": ids,
            }
    for key in duplicates:
        queries[key] = {"status": "invalid_data", "ids": []}
    return queries


def scorecard(records, repo):
    status, body = response(
        records,
        "scorecard",
        repo,
        f"https://api.securityscorecards.dev/projects/{repo}",
    )
    if status != "available":
        return {"status": status, "score": None}
    score = body.get("score")
    source = body.get("repo")
    if (
        not isinstance(source, dict)
        or not isinstance(source.get("name"), str)
        or source["name"].lower() != repo.lower()
        or type(score) not in {int, float}
        or not math.isfinite(score)
        or not 0 <= score <= 10
        or not isinstance(source.get("commit"), str)
        or not source["commit"]
        or not isinstance(body.get("date"), str)
        or not body["date"]
    ):
        return {"status": "invalid_data", "score": None}
    return {
        "status": "available",
        "score": score,
        "commit": source["commit"],
        "date": body["date"],
    }


def version_evidence(records, key, osv):
    status, body = response(records, "version", key_id(key), version_url(key))
    candidates = []
    strict_candidates = []
    if status == "available":
        try:
            if version_key(body["versionKey"]) != key:
                raise ValueError("version mismatch")
            strict_candidates = repo_candidates(body, "https_only")
            candidates = repo_candidates(body)
        except (KeyError, TypeError, ValueError):
            status = "invalid_data"
    if status != "available":
        mapping = status
    else:
        mapping = (
            "candidate"
            if len(candidates) == 1
            else ("ambiguous" if candidates else "no_github_source")
        )
    repo = candidates[0] if mapping == "candidate" else None
    spellings = source_spellings(body, repo) if repo else []
    spelling = spellings[0] if len(spellings) == 1 else repo
    return {
        "key": list(key),
        "metadata_status": status,
        "mapping_status": mapping,
        "candidates": candidates,
        "https_only_candidates": strict_candidates,
        "repository": repo,
        "source_spellings": spellings,
        "source_spelling_scorecard": scorecard(records, spelling)
        if spelling
        else {"status": "unmapped", "score": None},
        "scorecard": scorecard(records, repo)
        if repo
        else {"status": "unmapped", "score": None},
        "osv": osv.get(key, {"status": "missing", "ids": []}),
    }


def mapping_sensitivity(rows, records):
    """Compare policies over the same identities and Scorecard responses."""
    output = {}
    for policy, field in (
        ("https_only", "https_only_candidates"),
        ("structured", "candidates"),
    ):
        repos = [
            r[field][0]
            for r in rows
            if len(r[field]) == 1 and r["metadata_status"] == "available"
        ]
        unique = set(repos)
        scored = {r for r in unique if scorecard(records, r)["status"] == "available"}
        n = len(rows)
        matched = sum(r in scored for r in repos)
        output[policy] = {
            "dependency_versions": n,
            "mapped_versions": len(repos),
            "scored_versions": matched,
            "scored_fraction": matched / n if n else None,
            "unique_candidate_repositories": len(unique),
            "scored_unique_repositories": len(scored),
        }
    return output


def casing_sensitivity(rows):
    """Compare lookup spelling, not candidate identity or underlying security."""
    changes = []
    for row in rows:
        repo = row["repository"]
        spellings = row["source_spellings"]
        if repo and len(spellings) == 1 and spellings[0] != repo:
            changes.append(
                {
                    "key": row["key"],
                    "canonical_repository": repo,
                    "source_spelling": spellings[0],
                    "lowercase_lookup": row["scorecard"],
                    "source_spelling_lookup": row["source_spelling_scorecard"],
                }
            )
    return {
        "dependency_versions": len(rows),
        "different_source_spelling_versions": len(changes),
        "lowercase_scored_versions": sum(
            r["scorecard"]["status"] == "available" for r in rows
        ),
        "source_spelling_scored_versions": sum(
            r["source_spelling_scorecard"]["status"] == "available" for r in rows
        ),
        "either_lookup_available_versions": sum(
            r["scorecard"]["status"] == "available"
            or r["source_spelling_scorecard"]["status"] == "available"
            for r in rows
        ),
        "changed_spelling_observations": changes,
    }


def summarize(rows):
    count = len(rows)
    scored = [row for row in rows if row["scorecard"]["status"] == "available"]
    repositories = {row["repository"] for row in rows if row["repository"]}
    scored_repos = {row["repository"] for row in scored}
    known = [row for row in rows if row["osv"]["status"] in {"match", "no_match"}]
    positives = [row for row in rows if row["osv"]["ids"]]
    unknown = count - len(known)

    def rate(n, denominator):
        return n / denominator if denominator else None

    def bounds(low, missing):
        return {
            "lower_count": low,
            "upper_count": low + missing,
            "lower_fraction": rate(low, count),
            "upper_fraction": rate(low + missing, count),
        }

    # Partial positive rows contribute known positives, not extra possible positives.
    unknown_without_positive = sum(
        row["osv"]["status"] not in {"match", "no_match"} and not row["osv"]["ids"]
        for row in rows
    )
    thresholds = {}
    for threshold in (4, 6, 8):
        low = sum(row["scorecard"]["score"] < threshold for row in scored)
        thresholds[str(threshold)] = bounds(low, count - len(scored))
    return {
        "dependency_versions": count,
        "osv_complete": len(known),
        "osv_unknown_or_partial": unknown,
        "osv_match_bounds": bounds(len(positives), unknown_without_positive),
        "osv_statuses": dict(
            sorted(Counter(row["osv"]["status"] for row in rows).items())
        ),
        "mapped_versions": sum(bool(row["repository"]) for row in rows),
        "scored_versions": len(scored),
        "version_scorecard_coverage": rate(len(scored), count),
        "mapped_unique_repositories": len(repositories),
        "scored_unique_repositories": len(scored_repos),
        "mapped_repository_scorecard_coverage": rate(
            len(scored_repos), len(repositories)
        ),
        "mapping_statuses": dict(
            sorted(Counter(row["mapping_status"] for row in rows).items())
        ),
        "scorecard_statuses": dict(
            sorted(Counter(row["scorecard"]["status"] for row in rows).items())
        ),
        "score_below_threshold_bounds": thresholds,
    }


def advisory_groups(records, ids):
    from urllib.parse import quote

    details = []
    missing = []
    for identifier in sorted(ids):
        status, body = response(
            records,
            "advisory",
            identifier,
            "https://api.osv.dev/v1/vulns/" + quote(identifier, safe=""),
        )
        if status == "available" and valid_advisory(body) and body["id"] == identifier:
            details.append(body)
        else:
            missing.append(identifier)
    groups = deduplicate_advisories(details)
    return {
        "observed_advisory_ids": sorted(ids),
        "unavailable_advisory_details": missing,
        "alias_group_count": len(groups) if not missing else None,
        "groups": groups,
    }


def root_threshold_sensitivity(reports):
    """Contrast root repository score with observed inherited advisory matches."""
    out = {}
    for threshold in (4, 6, 8):
        counts = Counter()
        for r in reports:
            sc = r["root_evidence"]["scorecard"]
            if sc["status"] != "available":
                counts["root_score_unknown"] += 1
            elif sc["score"] < threshold:
                counts["below_root_threshold"] += 1
            else:
                counts["at_or_above_root_threshold"] += 1
                rows = r.get("dependencies", [])
                if any(row["osv"]["ids"] for row in rows):
                    counts["with_observed_dependency_match"] += 1
                elif r["graph"]["status"] != "available" or any(
                    row["osv"]["status"] != "no_match" for row in rows
                ):
                    counts["inherited_evidence_unknown"] += 1
                else:
                    counts["no_observed_dependency_match"] += 1
        out[str(threshold)] = dict(sorted(counts.items()))
    return out


def analyze(directory):
    roots, records, manifest = read_capture(directory)
    osv = parse_osv(records)
    reports = []
    global_rows = {}
    occurrences = []
    shared = defaultdict(set)
    for root in roots:
        status, body = response(
            records, "graph", key_id(root), version_url(root) + ":dependencies"
        )
        report = {
            "root": list(root),
            "root_evidence": version_evidence(records, root, osv),
        }
        try:
            if status != "available":
                report["graph"] = {"status": status}
                reports.append(report)
                continue
            depths, report["graph"] = graph_depths(body, root)
        except (KeyError, TypeError, ValueError, AttributeError):
            report["graph"] = {"status": "invalid_data"}
            reports.append(report)
            continue
        rows = []
        for key in sorted(depths):
            if key not in global_rows:
                global_rows[key] = version_evidence(records, key, osv)
            evidence = global_rows[key]
            row = dict(evidence, depth=depths[key])
            rows.append(row)
            occurrences.append(row)
            shared[key].add(root)
        report["dependencies"] = rows
        report["summary"] = summarize(rows)
        report["mapping_sensitivity"] = mapping_sensitivity(rows, records)
        report["depth_buckets"] = {
            "direct": summarize([r for r in rows if r["depth"] == 1]),
            "depth_2": summarize([r for r in rows if r["depth"] == 2]),
            "depth_3_plus": summarize([r for r in rows if r["depth"] >= 3]),
        }
        report["advisories"] = advisory_groups(
            records, {i for r in rows for i in r["osv"]["ids"]}
        )
        reports.append(report)
    union = list(global_rows.values())
    return {
        "schema": 1,
        "capture_started": manifest["started_at"],
        "capture_finished": manifest["finished_at"],
        "sample_size": len(roots),
        "root_threshold_sensitivity": root_threshold_sensitivity(reports),
        "depth_occurrences": {
            "direct": summarize([r for r in occurrences if r["depth"] == 1]),
            "depth_2": summarize([r for r in occurrences if r["depth"] == 2]),
            "depth_3_plus": summarize([r for r in occurrences if r["depth"] >= 3]),
        },
        "graph_statuses": dict(
            sorted(Counter(r["graph"]["status"] for r in reports).items())
        ),
        "root_scoped_occurrences": summarize(occurrences),
        "globally_unique_dependency_versions": summarize(union),
        "mapping_sensitivity": mapping_sensitivity(union, records),
        "casing_sensitivity": casing_sensitivity(union),
        "mapping_sensitivity_by_ecosystem": {
            system: mapping_sensitivity(
                [r for r in union if r["key"][0] == system], records
            )
            for system in sorted({r["key"][0] for r in union})
        },
        "ecosystem_occurrences": {
            system: summarize([r for r in occurrences if r["key"][0] == system])
            for system in sorted({r["key"][0] for r in occurrences})
        },
        "shared_identities": [
            {
                "key": list(k),
                "roots": [list(r) for r in sorted(owners)],
                "osv": global_rows[k]["osv"],
            }
            for k, owners in sorted(shared.items())
            if len(owners) > 1
        ],
        "advisories": advisory_groups(
            records, {i for r in union for i in r["osv"]["ids"]}
        ),
        "roots": reports,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        rendered = canonical_json(analyze(args.capture))
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            print(rendered, end="")
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        BadZipFile,
    ) as exc:
        print(f"Replay failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
