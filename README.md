# Supply Chain Risk Research Prototype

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

Resolved runtime dependency analysis, GUAC integration and
inherited-risk measurement remain future work.
