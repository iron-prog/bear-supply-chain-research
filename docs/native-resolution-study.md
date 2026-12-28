# Phase 2: native dependency resolution and SBOM reconciliation

## Research question

How much does the choice of a dependency evidence source change the
exact package versions and relationships available for inherited-risk
analysis? A provider graph is useful, but not necessarily the graph
that a native resolver would produce for a particular consumer today.
Neither is an SBOM automatically a complete inventory.

This pilot follows the [Phase 1 study](inherited-risk-study.md).
It uses all six PyPI/npm roots from the original frozen sample, with
two explicit Python targets and one npm lock-only target. The prior
Go provider request was unavailable; Go is deliberately not included
in this experiment. This complements, rather than replaces, the
working group's ecosystem-specific SBOM validation research.

## Reproduce

Python 3.11+, uv, and the committed lock are sufficient for offline
analysis and regression tests (after initial dependency setup).
There is no network access or subprocess resolution during replay.

From the repository root:

```sh
uv sync --locked
uv run --offline --no-sync python -m bear_research.native_resolution \
  examples/native-resolution-v1/snapshot.zip \
  examples/inherited-risk-study-v1/snapshot.zip \
  --output /tmp/bear-native-replayed.json
cmp /tmp/bear-native-replayed.json examples/native-resolution-v1/result.json
uv run --offline --no-sync pytest -q
```

The native archive contains original input manifests, resolver locks,
raw CycloneDX JSON reports, the exact argument arrays and target
metadata, timestamps, tool versions, and SHA-256 hashes of every
evidence file. The analyzer checks the archive inventory and hashes,
requires the expected case matrix and SBOM modes, and checks the
SHA-256 of the Phase 1 archive before joining evidence. The report is
deterministically generated from these two archives. This is
integrity checking, not a signature or a trusted timestamp.

Native snapshot SHA-256:
`e20a559782a53342cd0b46fad566090d3c8463d4907ba91895273113a42634cd`.

### Fresh experiment (network required)

The archived run took place on 2026-12-28, 16:33:48–16:34:51 UTC.
Tools: Linux x86_64; Python 3.12.16; uv 0.13.15;
Node v24.24.0; npm 11.21.3; Syft 1.57.2 (Linux amd64).
The Python *resolution* target is CPython 3.12.0, independent of
the interpreter executing this code. Syft was installed from the
official release archive and its published Linux amd64 archive
SHA-256 was verified. See the archived manifest for full version output.

With these tools on PATH, run:

```sh
out="$(mktemp -d)"
uv run --offline --no-sync python -m bear_research.native_capture \
  examples/inherited-risk-study-v1/snapshot.zip "$out/native.zip"
uv run --offline --no-sync python -m bear_research.native_resolution \
  "$out/native.zip" examples/inherited-risk-study-v1/snapshot.zip \
  --output "$out/result.json"
```

Here the uv run flags govern the Python project environment, not
the child resolvers: live collection accesses PyPI and npm.
The output ZIP must not already exist. Fresh resolution is not
expected to be byte-identical to frozen evidence: registry data,
transitive dependency releases, target platform and tool versions
can change. On macOS, npm host metadata also differs. Do not overwrite
the archived evidence with a new run.

## Method

1. Use the original pinned root versions and available provider
   graphs from the SHA-bound Phase 1 archive.
2. **Python:** uv pip compile, with explicit CPython 3.12.0 and
   Linux x86_64 or Windows x86_64; PEP 751 pylock output; default
   index PyPI, no package builds. Evaluate supported environment
   markers against the declared target, not host defaults. Keep
   registry artifact hash metadata; reject unsupported direct sources,
   missing SHA-256, duplicate selected identity or incorrect root.
   Scan the isolated original lock using Syft's
   python-package-cataloger. As a separate scanner-input control,
   project the already selected exact identities into requirements.txt
   and scan it in isolation. This is not a second resolution.
3. **npm:** create a private synthetic wrapper depending on one
   exact root; npm install --package-lock-only --ignore-scripts
   --omit=dev --include=optional --include=peer, with public npm
   registry and v3 lock. No package install or lifecycle execution.
   Scan only package-lock.json using javascript-lock-cataloger.
   Preserve each physical node_modules location, resolve dependency
   and peer edges with ancestor lookup, and report unreachable
   locations, missing edges, optional/peer/dev flags, and duplicate
   identities. Keep peers separate from the edge-overlap comparison.
   Lock metadata is not proof of actual installed packages.
4. Extract CycloneDX package identities using PURLs. Exclude the
   explicitly identified experiment root and npm wrapper from the
   dependency denominator, while reporting their presence. Exclude
   file components; expose invalid/unversioned PURLs, duplicates and
   other ecosystems. Compare sets, not row counts.
5. Compare literal exact version identities with the reachable
   provider graph. Python package names use PEP 503 normalization;
   version strings are retained. Report PEP 440 equivalent spellings
   separately rather than silently conflating them or calling them
   distinct releases. For npm, compare reachable dependency edges
   projected to exact source/target version pairs (peer edges
   excluded from native projection). Python locks are inventories
   only: their graph is explicitly not reconstructed.

Resolver and scanner behavior overrides from environment are removed
where practical, explicit empty npm/Syft configs are used, and
proxy/CA settings are retained. This is experimental isolation, not a
security sandbox. Registry metadata is untrusted; artifact hashes are
recorded, not verified by downloading all tarballs or wheels.

## Observed results

Counts below exclude the root and wrapper. Matches are literal
name/version identities, not semver compatibility or vulnerability
matches. A dash means the experiment has no projection scan.

| Root | Target | Provider | Native | Exact provider/native matches | Native-lock SBOM matches | Projection SBOM matches |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| requests 2.32.5 | Linux | 4 | 4 | 2 | 0 | 4 |
| requests 2.32.5 | Windows | 4 | 4 | 2 | 0 | 4 |
| Flask 3.1.2 | Linux | 6 | 6 | 6 | 0 | 6 |
| Flask 3.1.2 | Windows | 6 | 6 | 6 | 0 | 6 |
| HTTPX 0.28.1 | Linux | 6 | 6 | 5 | 0 | 6 |
| HTTPX 0.28.1 | Windows | 6 | 6 | 5 | 0 | 6 |
| Express 4.21.2 | Linux host | 71 | 68 | 67 | 68 | — |
| Axios 1.7.9 | Linux host | 25 | 22 | 21 | 22 | — |
| Commander 12.1.0 | Linux host | 0 | 0 | 0 | 0 | — |

* Across six Python target cases, the selected cataloger found
  zero of 32 native dependency occurrences in the isolated pylock
  format, versus 32 of 32 in the exact requirements projection.
  This is a cataloger/input-format observation, not a general
  support claim for Syft, and not validation against installed code.
* npm lock-only scans matched all 90 dependency occurrences
  (68 + 22 + 0). Commander is a genuine no-dependency control:
  the root and wrapper were both observed, and no invented
  nonzero percentage is reported.
* The raw provider/native comparison is 114 exact matches out of
  128 provider occurrences across nine cases, with 122 native
  occurrences. These are per-case counts (not unique across cases).
  Requests and HTTPX expose idna 3.22.0 vs 3.22, which are PEP 440
  equivalent spellings in four cases; requests also has urllib3
  2.8.0 vs 2.8.1. npm has get-intrinsic 1.3.1 vs 1.3.0 and
  differences in the transitive closure. Equal counts can hide
  identity differences.
* The three Python platform pairs had identical selected identity
  sets for these versions and target profiles. This is a negative
  control, not evidence that OS markers never affect resolution.
  A synthetic marker-positive regression test verifies that
  Windows-only dependencies are selected only for Windows.

| npm root | Provider edge pairs | Native dependency edge pairs | Exact pairs shared |
| --- | ---: | ---: | ---: |
| Express | 128 | 125 | 112 |
| Axios | 37 | 34 | 23 |
| Commander | 0 | 0 | 0 |

The complete report includes which exact identities and edges differ.
Different provider vintages, resolution semantics, normalized strings,
and graph scope can explain these differences; this study does not
attribute them to provider defects, package compromise or exposure.

## Limitations and next research questions

* Small convenience sample; Python and npm only. No Go, Maven,
  Rust, multiple Python interpreter versions, installed environments,
  application runtime reachability or build-time scope evaluation.
* Registry locks are not actual installed inventories. npm lock
  locations may cover platform-conditional optional packages; no
  npm dependency range solver is reimplemented.
* Pylock does not provide a reconstructed native dependency graph
  in this implementation. The requirements projection loses
  metadata/edges and is intended only for exact identity comparison.
* Cataloger override and isolated filenames are intentional controls;
  results are not comparisons against default full-project Syft scans.
* No vulnerability or Scorecard risk score is inferred from these
  mismatches. A next step is to quantify how the evidence choice
  propagates into Phase 1 inherited-risk joins under the same policy,
  and extend real target-differentiating controls and ecosystem coverage.

References: [uv dependency locking](https://docs.astral.sh/uv/pip/compile/),
[npm package-lock format](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json),
[PEP 751](https://peps.python.org/pep-0751/),
[Python version specifiers](https://packaging.python.org/en/latest/specifications/version-specifiers/),
[OpenSSF BEAR](https://github.com/ossf/wg-bear).
