# Supply Chain Risk Research Prototype

An independent reproducible investigation of inherited software
supply-chain evidence, aligned with the OpenSSF BEAR working group's
research. It evaluates dependency identity, evidence availability,
resolution scope and graph reconciliation across PyPI, npm and Go.

**Start here:** [consolidated technical research report](docs/BEAR-research-report.md) ·
[generated benchmark results](examples/benchmark-v1/summary.md).

```sh
uv sync --locked
uv run --offline --no-sync python -m bear_research.verify_research
uv run --offline --no-sync pytest -q
```

After environment setup, the command replays every research phase
without network access or native tooling. CI checks the frozen output.

## Phase 7: mentor-facing reproducible demonstration

Start with the [five-minute walkthrough](docs/mentor-demo.md) and
[architecture and module map](docs/research-architecture.md). After
setup, this one command verifies all six phases and shows the key
results from the archived evidence:

```sh
uv run --offline --no-sync python -m bear_research.mentor_demo
```

The expected transcript is versioned in `examples/mentor-demo-v1/`.
The project remains an independent BEAR-aligned research prototype:
the small, purposive sample and illustrative risk model do not support
population or predictive security claims.

## Phase 6: sensitivity, uncertainty and robustness

An illustrative inherited-exposure index is stress-tested against
15 weight/depth scenarios, six alternative captured inventory scopes,
two repository mapping policies and 240 deterministic missing-evidence
trials. Nine roots have nonempty primary inventories; none has a
guaranteed top-three position under baseline conditional bounds.
Masking half of observed evidence groups in both channels widens the
mean interval from 0.087 to 0.530. This is a counterfactual experiment
on the real Phase 5 captures, not a calibrated risk prediction.

[Methodology and limitations](docs/risk-sensitivity-study.md) ·
[Generated results](examples/sensitivity-v1/summary.md).

## Phase 5: expanded multi-ecosystem benchmark

15 pinned roots, 20 native target cases and 375 common-window
security-evidence responses. The primary scenario contains 118
distinct dependency identities (120 root-scoped occurrences).

| Key result | Observation |
| --- | ---: |
| Distinct OSV-positive dependency identities | 9/118 |
| Distinct identities with Scorecard observations | 102/118 |
| Go manifest vs selected-list SBOM recovery | 8/8 vs 8/21 |
| Provider graph strict availability | 9/15 |
| Known-depth transitive-positive control | Zerolog → x/sys v0.12.0 |

The provider returned idna 3.10.0 for an idna 3.10 graph request;
the literal identity discrepancy is reported separately from PEP 440
equivalence. The Windows Click case adds colorama. All findings are
scoped to the captured convenience sample, not population risk claims.


## Featured research: repository mapping and inherited evidence

**New reproducible empirical pilot (2026-12-28):** seven pinned root
versions, 260 archived public API responses, six available graphs,
93 distinct dependency versions and 112 root-scoped occurrences.

| Main finding | Observed result |
| --- | --- |
| Scorecard coverage under strict HTTPS-only mapping | 19/93 (20.4%) |
| Coverage using structured source-project metadata | 76/93 (81.7%) |
| At least one case-variant Scorecard lookup available | 79/93 |
| Exact-version OSV matches | 3/93 |
| Go graph availability control | Not available (HTTP 404) |

The same dependency set is used in both mapping policies. The 61.3
percentage-point coverage change reflects a join-policy difference,
not a change in repository security. Candidate metadata is not proof
of release ownership; this convenience sample is not representative.

[Read the methodology, findings and limitations](docs/inherited-risk-study.md).

Reproduce the complete frozen analysis from a fresh clone (no API calls
after dependency setup):

```sh
uv sync --locked
uv run --offline --no-sync python -m bear_research.study \
  examples/inherited-risk-study-v1/snapshot.zip \
  --output /tmp/bear-study-replayed.json
cmp /tmp/bear-study-replayed.json examples/inherited-risk-study-v1/result.json
uv run --offline --no-sync pytest -q
```

## Phase 2: native resolver and SBOM reconciliation

Nine live lock-only experiments with the same six PyPI/npm roots
as Phase 1, comparing native resolver evidence, provider graphs and
isolated Syft cataloger output.

| Evidence control | Observed dependency occurrences |
| --- | ---: |
| Python isolated pylock scan | 0/32 |
| Python exact requirements projection scan | 32/32 |
| npm isolated package-lock scan | 90/90 |

These measurements apply to the captured Syft version, catalogers,
files and target profiles. They are not installed/runtime inventories.

[Methodology, exact findings and reproducibility](docs/native-resolution-study.md).

```sh
uv run --offline --no-sync python -m bear_research.native_resolution \
  examples/native-resolution-v1/snapshot.zip \
  examples/inherited-risk-study-v1/snapshot.zip \
  --output /tmp/bear-native-replayed.json
cmp /tmp/bear-native-replayed.json examples/native-resolution-v1/result.json
```

## Phase 3: inherited exposure and depth sensitivity

A new common-window capture of 257 public API responses joins the
frozen provider graphs and native locks to identical security evidence.

| Paired six-root comparison | Provider | Native |
| --- | ---: | ---: |
| Dependency occurrences | 112 | 106 |
| Shared exact dependency identities | 19 | 16 |
| Distinct OSV-positive dependencies | 3 | 3 |
| Scorecard below 6, missing-evidence bounds | 49–76 | 47–72 |

The provider's 64 deeper dependency occurrences added 32 known
below-threshold repository signals and 25 missing scores, but no
observed OSV-positive identities in this sample. These are exposure
observations, not validated risk scores or runtime vulnerabilities.

[Method, evidence, results and limitations](docs/risk-propagation-study.md).

```sh
uv run --offline --no-sync python -m bear_research.propagation \
  examples/inherited-risk-study-v1/snapshot.zip \
  examples/native-resolution-v1/snapshot.zip \
  examples/risk-propagation-v1/snapshot.zip \
  --output /tmp/bear-propagation-replayed.json
cmp /tmp/bear-propagation-replayed.json examples/risk-propagation-v1/result.json
```

## Phase 4: GUAC graph round trip and Go scope reconciliation

A real GUAC v1.1.0 in-memory GraphQL experiment validates the
frozen Phase 1–3 evidence and two independently resolved Go roots.

| Graph validation | Recovered |
| --- | ---: |
| Exact package-version identities | 118/118 |
| Provenance-scoped dependency edges | 345/345 |
| Dependency-depth observations | 203/203 |
| Literal OSV identifier pairs | 0/49 |
| ID-family-normalized OSV identifier pairs | 49/49 |

The server lowercased advisory IDs; literal differences are retained,
and only recognized ID families are normalized. Go Syft scans matched
5/5 manifest dependencies but 5/14 selected module-list dependencies;
the static import inventory was narrower still.

[Live experiment, offline replay and limitations](docs/guac-graph-study.md).

```sh
uv run --offline --no-sync python -m bear_research.phase4_guac replay \
  examples/inherited-risk-study-v1/snapshot.zip \
  examples/native-resolution-v1/snapshot.zip \
  examples/risk-propagation-v1/snapshot.zip \
  examples/guac-graph-v1/go-snapshot.zip \
  examples/guac-graph-v1/guac-snapshot.zip \
  --output /tmp/bear-guac-replayed.json
cmp /tmp/bear-guac-replayed.json examples/guac-graph-v1/guac-result.json
```

---

An independent exploratory Python prototype for investigating
shared software dependencies and the quality of supply chain
security evidence.

Inspired by the OpenSSF BEAR mentorship project on measuring
inherited supply chain risk across open-source ecosystems.

## Motivation

Combining repository security scores, software inventories and
vulnerability data requires careful treatment of missing evidence,
duplicate package identities, dependency scope and advisory aliases.

This prototype explores these challenges before attempting
transitive risk measurement.

## Features

- OpenSSF Scorecard normalization
- CycloneDX SBOM parsing
- Canonical Package URL normalization
- Package identity deduplication
- Source-location-based dependency scope classification
- Transitive OSV advisory alias grouping
- Cross-repository package overlap analysis
- Offline JSON report generation
- Input provenance and SHA-256 integrity tracking
- Go manifest SBOM identity and selected-module coverage validation
- Document-scoped GUAC SBOM ingestion and relationship validation

## Architecture

    Scorecard JSON ---> Scorecard normalization --+
                                                  |
    CycloneDX SBOM ---> Package normalization ----+--> Analysis
                                                  |       |
    OSV JSON ---------> Alias deduplication ------+       v
                                                     JSON report

The historical OSV experiment is kept separate from repository
vulnerability exposure measurements.

## Getting started

Requirements:

- Python 3.11 or newer
- uv

Install the project:

    uv sync --locked

Run tests:

    uv run pytest

Run linting:

    uv run ruff check src tests scripts

Generate a report using locally collected input data:

    uv run bear-research --top 15

Run offline:

    uv run --offline --no-sync bear-research

## Go SBOM identity pilot

The independent [Go validation pilot](docs/go-validation.md) compares
manifest-only Syft CycloneDX SBOMs against exact Go module identities.
It includes reduced evidence from four pinned public repositories and
an offline comparison command (`bear-go-validate`). To recollect
evidence from clean checkouts, use `bear-go-collect`.

## GUAC ingestion audit

The [GUAC validation pilot](docs/guac-validation.md) verifies digest-bound
SBOM package identities and separates source-declared relationships
from GUAC-derived graph records. The published actual snapshots can be
compared offline using `bear-guac-validate compare`; live capture uses
the same command with the `capture` subcommand.

## Input data

The analysis expects the following files in the data directory:

    django-scorecard.json
    django-sbom.json
    flask-scorecard.json
    flask-sbom.json
    requests-scorecard.json
    requests-sbom.json
    urllib3-scorecard.json
    urllib3-sbom.json
    osv-sample.json

Raw inputs and cloned upstream repositories are excluded from Git.

Missing files are reported explicitly. Running without the original
inputs will not reproduce the published exploratory findings.

The provenance manifest records input hashes and available source
revision information.

## Preliminary findings

- Five repositories sampled
- Four available Scorecard results and SBOMs
- 390 raw SBOM components
- 264 globally unique package identities
- 24 shared package identities
- Dependency graphs reported by only two of four SBOMs
- Ten historical OSV advisory records grouped into five
  vulnerability groups

See [research findings](docs/findings.md) for methodology,
interpretation and limitations.

## Validation

The initial implementation passed 77 automated tests with
99% statement coverage.

Repeated offline executions produced byte-identical reports.

## Project status

This is an exploratory research prototype, not a production
security scanner or an official OpenSSF project.

Resolved runtime dependency analysis, OSV matching and inherited-risk
measurement remain future work. The GUAC integration is an initial
document-level experiment, not a production graph pipeline.
