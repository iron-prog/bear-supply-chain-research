# Phase 5 benchmark results

Generated from verified frozen inputs; see the consolidated research report for methods.

Roots: **15**; native target cases: **20**.
Security evidence responses: **375**.

## Primary Linux scenario (one case per root)

| Ecosystem | Native occurrences | OSV-positive occurrences | Scorecard available | Provider recovery | Scanner recovery |
| --- | ---: | ---: | ---: | ---: | ---: |
| PYPI | 13 | 2 | 10 | 69.2% | 100.0% |
| NPM | 86 | 6 | 76 | 95.5% | 100.0% |
| GO | 21 | 1 | 18 | N/A | 38.1% |

Provider recovery compares native identities against complete provider graphs; scanner recovery uses the native scope as reference. Neither is ground truth.
Go scanner recovery uses full selected module lists; manifest scope is a separate control.

## All target cases

| Root | Profile | Native occurrences | Provider status | OSV positives | Known depth | Scanner matches |
| --- | --- | ---: | --- | ---: | ---: | ---: |
| requests@2.19.0 | linux | 4 | available | 2 | 0 | 4/4 |
| requests@2.19.0 | windows | 4 | available | 2 | 0 | 4/4 |
| click@8.1.7 | linux | 0 | available | 0 | 0 | 0/0 |
| click@8.1.7 | windows | 1 | available | 0 | 0 | 1/1 |
| flask@3.1.2 | linux | 6 | available | 0 | 0 | 6/6 |
| flask@3.1.2 | windows | 6 | available | 0 | 0 | 6/6 |
| idna@3.10 | linux | 0 | invalid_data | 0 | 0 | 0/0 |
| idna@3.10 | windows | 0 | invalid_data | 0 | 0 | 0/0 |
| rich@13.9.4 | linux | 3 | available | 0 | 0 | 3/3 |
| rich@13.9.4 | windows | 3 | available | 0 | 0 | 3/3 |
| express@4.17.1 | npm | 49 | available | 6 | 49 | 49/49 |
| axios@1.7.9 | npm | 22 | available | 0 | 22 | 22/22 |
| commander@12.1.0 | npm | 0 | available | 0 | 0 | 0/0 |
| lodash@4.17.21 | npm | 0 | available | 0 | 0 | 0/0 |
| yargs@17.7.2 | npm | 15 | available | 0 | 15 | 15/15 |
| github.com/spf13/cobra@v1.9.1 | linux-amd64-selected | 6 | not_found | 0 | 1 | 2/6 |
| github.com/emicklei/go-restful/v3@v3.7.4 | linux-amd64-selected | 8 | not_found | 0 | 0 | 3/8 |
| github.com/google/uuid@v1.6.0 | linux-amd64-selected | 0 | not_found | 0 | 0 | 0/0 |
| github.com/pkg/errors@v0.9.1 | linux-amd64-selected | 0 | not_found | 0 | 0 | 0/0 |
| github.com/rs/zerolog@v1.33.0 | linux-amd64-selected | 7 | not_found | 1 | 3 | 3/7 |

## Platform changes

* click@8.1.7: Linux-only []; Windows-only [['PYPI', 'colorama', '0.4.6']].

## Known-depth native transitive positives

* github.com/rs/zerolog@v1.33.0: golang.org/x/sys@v0.12.0.

## Input SHA-256 digests

* `go.zip`: `eb2db48b3dd19cdfd533afe73e4934ad8fe89de9c29b32b862f20e678f7f43ce`
* `native.zip`: `34b28a370e8614e1670148906ec5dde3467ac78fe4c79f1b219cf26d346dbf1f`
* `provider.zip`: `c1b57153af850cddc8fb561c21483b7e241a7c09c27b1fe21ba2cabf8b6a65ac`
* `sample.json`: `79b5f232e340d92474839cfc5e52a3caa387e98c5887bac154502abf3dd7daca`
* `security.zip`: `02897614691fd462da758a9d0f4ecb348c1662e4cb941cbc2d4b85f65bfb6907`
