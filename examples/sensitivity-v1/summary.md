# Phase 6 — sensitivity and uncertainty results

Recomputed from the real Phase 5 archives. Weight and mask experiments are counterfactual controls, not new API observations, failure rates or validated security predictions.

Rankable native roots: **9/15**. Mean conditional interval width: **0.087**.

## Baseline: equal weights, flat depth

| Root | Dependencies | Lower | Upper | Midpoint | Midpoint rank | Positional bounds | Rank range across grid |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| GO:github.com/emicklei/go-restful/v3@v3.7.4 | 8 | 0.316 | 0.316 | 0.316 | 3 | 2–5 | 1–4 |
| GO:github.com/google/uuid@v1.6.0 | 0 | N/A | N/A | N/A | N/A | N/A | N/A |
| GO:github.com/pkg/errors@v0.9.1 | 0 | N/A | N/A | N/A | N/A | N/A | N/A |
| GO:github.com/rs/zerolog@v1.33.0 | 7 | 0.289 | 0.361 | 0.325 | 2 | 1–7 | 2–7 |
| GO:github.com/spf13/cobra@v1.9.1 | 6 | 0.194 | 0.361 | 0.278 | 7 | 1–9 | 3–7 |
| NPM:axios@1.7.9 | 22 | 0.177 | 0.381 | 0.279 | 6 | 1–9 | 3–7 |
| NPM:commander@12.1.0 | 0 | N/A | N/A | N/A | N/A | N/A | N/A |
| NPM:express@4.17.1 | 49 | 0.299 | 0.309 | 0.304 | 5 | 3–7 | 2–7 |
| NPM:lodash@4.17.21 | 0 | N/A | N/A | N/A | N/A | N/A | N/A |
| NPM:yargs@17.7.2 | 15 | 0.305 | 0.305 | 0.305 | 4 | 3–7 | 2–5 |
| PYPI:click@8.1.7 | 0 | N/A | N/A | N/A | N/A | N/A | N/A |
| PYPI:flask@3.1.2 | 6 | 0.151 | 0.234 | 0.193 | 9 | 7–9 | 4–9 |
| PYPI:idna@3.10 | 0 | N/A | N/A | N/A | N/A | N/A | N/A |
| PYPI:requests@2.19.0 | 4 | 0.336 | 0.586 | 0.461 | 1 | 1–4 | 1–8 |
| PYPI:rich@13.9.4 | 3 | 0.245 | 0.245 | 0.245 | 8 | 6–8 | 4–8 |

Certain top-three positions (conservative): **0**; not ruled out: **7**.

Empty scope gives N/A, never a zero-risk ranking. Midpoint is merely a display convention, not an estimate of a missing value.

## Weight and depth grid

| OSV weight | Depth policy | Strict reversals | Tie transitions | Max midpoint rank shift | Top-three Jaccard |
| ---: | --- | ---: | ---: | ---: | ---: |
| 0% | flat | 14 | 0 | 7 | 0.200 |
| 0% | decay_unknown_deep | 13 | 0 | 7 | 0.200 |
| 0% | decay_unknown_direct | 15 | 0 | 7 | 0.200 |
| 25% | flat | 8 | 0 | 4 | 0.500 |
| 25% | decay_unknown_deep | 5 | 0 | 2 | 0.500 |
| 25% | decay_unknown_direct | 10 | 0 | 5 | 0.500 |
| 50% | flat | 0 | 0 | 0 | 1.000 |
| 50% | decay_unknown_deep | 3 | 0 | 2 | 0.500 |
| 50% | decay_unknown_direct | 7 | 0 | 5 | 0.500 |
| 75% | flat | 2 | 0 | 2 | 0.500 |
| 75% | decay_unknown_deep | 3 | 0 | 3 | 0.500 |
| 75% | decay_unknown_direct | 5 | 0 | 3 | 0.500 |
| 100% | flat | 2 | 15 | 5 | 0.500 |
| 100% | decay_unknown_deep | 3 | 15 | 5 | 0.500 |
| 100% | decay_unknown_direct | 3 | 15 | 5 | 0.500 |

## Actual alternative inventory scopes

| Scope | Baseline nonempty | Alternative nonempty | Paired nonempty | Strict reversals | Top-three Jaccard | Max absolute midpoint change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| go_manifest | 3 | 3 | 3 | 0 | 1.000 | 0.130 |
| go_static_import | 3 | 2 | 2 | 0 | 1.000 | 0.130 |
| provider | 6 | 6 | 6 | 0 | 1.000 | 0.046 |
| python_raw_pylock | 3 | 0 | 0 | 0 | N/A | N/A |
| python_windows | 3 | 4 | 3 | 0 | 1.000 | 0.000 |
| scanner | 9 | 9 | 9 | 1 | 1.000 | 0.130 |

Comparisons use only the common nonempty cohort. A zero-pair comparison does not demonstrate stability. Unavailable provider roots are listed separately in JSON; Go provider results are not fabricated.

## Repository mapping controls

| Policy | Mean width | Strict reversals | Top-three Jaccard |
| --- | ---: | ---: | ---: |
| source_spelling | 0.084 | 0 | 1.000 |
| strict_https_same_candidate | 0.220 | 4 | 0.500 |

## Deterministic missing-evidence stresses

Mask groups: 118 observed exact identities and 101 observed candidate repositories.

| Channel | Removed | Mean width (min–max) | Mean reversals | Mean top-three Jaccard |
| --- | ---: | ---: | ---: | ---: |
| osv | 0% | 0.087 (0.087–0.087) | 0.00 | 1.000 |
| osv | 25% | 0.206 (0.162–0.235) | 7.65 | 0.515 |
| osv | 50% | 0.327 (0.299–0.376) | 10.10 | 0.410 |
| osv | 100% | 0.587 (0.587–0.587) | 14.00 | 0.200 |
| scorecard | 0% | 0.087 (0.087–0.087) | 0.00 | 1.000 |
| scorecard | 25% | 0.187 (0.157–0.225) | 3.20 | 0.675 |
| scorecard | 50% | 0.291 (0.253–0.339) | 4.15 | 0.500 |
| scorecard | 100% | 0.500 (0.500–0.500) | 2.00 | 0.500 |
| both | 0% | 0.087 (0.087–0.087) | 0.00 | 1.000 |
| both | 25% | 0.306 (0.258–0.349) | 8.10 | 0.490 |
| both | 50% | 0.530 (0.497–0.577) | 9.95 | 0.425 |
| both | 100% | 1.000 (1.000–1.000) | 0.00 | 0.333 |

20 fixed hash seeds per cell. A complete two-channel outage produces all intervals [0, 1] and tied midpoint ranks, not evidence of stability. The extrema are observed scenario ranges, not confidence intervals.

## Shared evidence: exploratory single-group masks

* osv `NPM:mime-db@1.52.0`: NPM:axios@1.7.9 (+0.023), NPM:express@4.17.1 (+0.010).
* osv `NPM:mime-types@2.1.35`: NPM:axios@1.7.9 (+0.023), NPM:express@4.17.1 (+0.010).
* scorecard `github.com/jshttp/mime-db`: NPM:axios@1.7.9 (+0.023), NPM:express@4.17.1 (+0.010).
* scorecard `github.com/jshttp/mime-types`: NPM:axios@1.7.9 (+0.023), NPM:express@4.17.1 (+0.010).

## Input SHA-256

* `benchmark_result.json`: `b8f5a3358fb60c494cdf47ff7627f133af5e7ba76306e923d9ec4878953d4170`
* `go.zip`: `eb2db48b3dd19cdfd533afe73e4934ad8fe89de9c29b32b862f20e678f7f43ce`
* `native.zip`: `34b28a370e8614e1670148906ec5dde3467ac78fe4c79f1b219cf26d346dbf1f`
* `protocol.json`: `addc676d8d353686f3a95ab47fbf3b57a08976079a7561c896ca7c0cfedcd87c`
* `provider.zip`: `c1b57153af850cddc8fb561c21483b7e241a7c09c27b1fe21ba2cabf8b6a65ac`
* `sample.json`: `79b5f232e340d92474839cfc5e52a3caa387e98c5887bac154502abf3dd7daca`
* `security.zip`: `02897614691fd462da758a9d0f4ecb348c1662e4cb941cbc2d4b85f65bfb6907`
