# Inherited supply chain risk research

How much does the choice of dependency inventory affect what we know
about a project's inherited security exposure?

This project compares native dependency resolution, dependency graphs
and Syft SBOMs for selected PyPI, npm and Go packages. It then joins
these inventories with OSV advisories and OpenSSF Scorecard observations
to examine which security signals are available, which are missing and
how the results change with dependency scope.

This is an independent study related to the
[OpenSSF BEAR working group](https://github.com/ossf/wg-bear).

## What the experiments found

The main benchmark covers **15 version-pinned packages**, five per
ecosystem, across 20 resolution cases. The primary Linux inventory
contains 118 distinct dependency versions, excluding the root packages.
The underlying security evidence includes 375 archived API responses.

| Experiment | Observed result |
| --- | --- |
| Scorecard repository mapping (earlier 93-identity pilot) | 19/93 identities had scores with strict HTTPS mapping; 76/93 with structured source metadata |
| Python SBOM identity recovery | 0/13 from raw pylock files; 13/13 from exact requirements projections |
| npm SBOM identity recovery | 86/86 dependency occurrences from native lockfiles |
| Go SBOM identity recovery | 8/8 manifest dependencies; 8/21 selected modules; 4/4 static import dependencies |
| Security evidence in the main benchmark | 9/118 distinct dependencies had OSV matches; 102/118 had Scorecard observations |

The Go result illustrates why the reference inventory matters. A scanner
can recover every declared module and still omit modules in Go's selected
dependency list. The static import inventory is narrower again. Those
sets answer different questions, so their recovery rates should not be
treated as interchangeable measures of scanner accuracy.

A separate live GUAC GraphQL experiment recovered all 118 package
identities and 345 scoped dependency edges. Advisory identifiers required
normalization: 0/49 literal pairs matched, compared with 49/49 after
normalizing recognized ID families.

The uncertainty experiment also found that none of the nine roots with
nonempty primary inventories had a guaranteed top-three exposure rank
under the baseline bounds. Masking half the observed evidence groups
in both channels increased the mean interval width from 0.087 to 0.530.

See the [benchmark results](examples/benchmark-v1/summary.md) and
[sensitivity results](examples/sensitivity-v1/summary.md) for the full
measurements and their denominators.

## Reproduce the results

Requires Python 3.11 or newer and [uv](https://docs.astral.sh/uv/).

From the research branch checkout:

```sh
uv sync --locked
uv run --offline --no-sync python -m bear_research.mentor_demo
uv run --offline --no-sync pytest -q
```

The demonstration verifies the archived evidence and regenerated reports
before printing the findings. Compare its output with the
[expected transcript](examples/mentor-demo-v1/expected.txt).

The initial environment setup may need network access. After setup, the
replay uses committed captures; no API tokens, Go, npm, Syft or GUAC
installation is needed. CI runs the report verification and tests on
Python 3.11, 3.12 and 3.13.

To verify the reports directly without printing the research summary:

```sh
uv run --offline --no-sync python -m bear_research.verify_research
```

## How the analysis works

```mermaid
flowchart TD
    A["Pinned package versions"] --> B["Native resolution and provider graphs"]
    A --> C["Syft SBOMs"]
    B --> D["Compare exact package identities and scope"]
    C --> D
    D --> E["OSV and Scorecard evidence"]
    D --> F["GUAC graph reconciliation"]
    E --> G["Exposure and missing-evidence bounds"]
    G --> H["Reproducible reports"]
    F --> H
```

Package identity, repository mapping, advisory identity and dependency
depth are kept separate throughout the analysis. Missing observations
are not counted as safe packages.

## Research documentation

- [Technical report](docs/BEAR-research-report.md) — research questions, sample, methodology and results.
- [Repository mapping](docs/inherited-risk-study.md) — how package metadata affects Scorecard coverage.
- [Native resolution](docs/native-resolution-study.md) — lockfile and SBOM identity comparisons.
- [Inherited exposure](docs/risk-propagation-study.md) — shared dependencies, depth and evidence availability.
- [Go and GUAC graph experiments](docs/guac-graph-study.md) — module scope and graph reconciliation.
- [Risk sensitivity](docs/risk-sensitivity-study.md) — alternative assumptions and missing-evidence trials.
- [Architecture and module map](docs/research-architecture.md) — implementation and data flow.
- [Walkthrough](docs/mentor-demo.md) — commands and expected output.

The original exploratory SBOM CLI and its findings are documented
separately in [the initial study](docs/findings.md).

## Limitations

The benchmark is a small, deliberately selected sample, not a random
survey of the three ecosystems. The security observations refer to the
captured versions and dates. OSV matches do not establish exploitability,
and repository Scorecard scores do not measure package-version risk.
The exposure index is illustrative rather than a calibrated prediction
of security incidents. The GUAC experiment uses direct GraphQL projection,
not native file ingestion.

This repository is an independent research prototype, not an official
OpenSSF deliverable or a production security scanner.

See [development notes](docs/development.md) for the AI-assisted
development process, validation practices and application policy considerations.
