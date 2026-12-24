# Evaluation of v0.1.0

All numbers were measured on 24 December 2026 with the code of this repository. Every rate has its denominator. The sets are described in the [methodology](../../corpus/methodology.md).

Get the dataset numbers again with:

```sh
go run ./internal/tools/evaluate -labels corpus/labels/reviewed-v0.1.0.json dataset/v0.1.0/reviewed
go run ./internal/tools/evaluate dataset/v0.1.0/snapshot
```

## Collection

| | Reviewed | Snapshot |
|---|---:|---:|
| Asked for | 40 | 300 |
| Complete | 40 | 295 (98.3 %) |
| Placeholder versions that were never published | 0 | 4 |
| Over the default size limit | 0 | 1 |
| Failed for another reason | 0 | 0 |

The module over the limit is `google.golang.org/api@v0.276.0`, 379 MB unpacked.

All hashes that were compared matched the checksum log.

## Licence files

| Result for a file | Reviewed | Snapshot |
|---|---:|---:|
| Detected | 59 | 343 |
| Partial | 5 | 14 |
| Not identified | 2 | 9 |

One module of the snapshot has no licence file (`github.com/grafana/k6-cloud-openapi-client-go`).

### Compared with labels

60 files of the reviewed set have a clear label. The detector names the same licences for 59 of them (98.3 %). The miss is `LICENSE` in Terraform 1.6.0, which has the BUSL-1.1 text.

This number is weaker than it looks. A script prepared the labels, no person has confirmed them, and the script was corrected after a first comparison. The [methodology](../../corpus/methodology.md#labels) has the details. It also says nothing about whether a licence applies to a module.

## Comparison with deps.dev

| Licence comparisons | Reviewed | Snapshot |
|---|---:|---:|
| Different scope | 40 | 294 |
| of these, with the same set of licences | 39 (97.5 %) | 286 (97.3 %) |
| Not enough evidence | 0 | 2 |
| Not comparable | 0 | 1 |
| Same scope | 0 | 0 |

deps.dev speaks about a version, the detector about files. So there is no pair with the same scope, and **a disagreement rate can't be given**.

The high share of equal sets is expected, because both use the same matcher. It isn't a sign that both are right. Terraform 1.6.0 is in the 97.5 %, and both miss the licence that matters.

In all eight snapshot modules with different sets, the detector names everything that deps.dev names and something more. The extra licences come from further files in the zip, for example a second licence file or a folder with third-party licences.

The mirror and deps.dev name the same repository in all 30 and 258 cases that could be compared. Both derive it from the module path, so this isn't independent either.

## Evidence

Each claim names the digest of at least one file or answer. All digests of all claims (474 and 3,173) are described in the record they belong to. The datasets contain digests only and no files, so the share of claims with the bytes included is 0 % by design. In a full bundle, all bytes of claims are included.

## Reproducibility

| Test | Result |
|---|---|
| Both datasets built three times from the same captures, with Go 1.27.5 and 1.26.12, other time zone, other locale, empty environment | Same bytes each time |
| Full bundle of the 40 reviewed modules (118.6 MB) replayed without network by builds with both Go versions | 40 of 40 reproduced, same output |
| Claim IDs of both datasets computed again by a short Python script that follows only the [format description](../evidence-format/README.md#claim-ids) | 3,639 of 3,639 equal. 8 claims have text left out for publication and can't be computed. |

All of this ran on one computer. CI runs the tests on Linux, macOS and Windows, including a replay of the committed sample bundles, but not a rebuild of the datasets.

## Speed and memory

Intel i5-12450HX (12 threads), 11 GiB of memory, SSD, Linux 7.0, Go 1.27.5. This is a faster machine than the one the targets were written for (4 cores, 8 GiB).

| | Target | Measured |
|---|---|---|
| Offline replay, zip of 0.86 MiB, 20 runs | under 1 s | median 31 ms, 95th percentile 52 ms |
| Inspection with a filled cache, same module, 20 runs | under 2 s | median 37 ms, 95th percentile 43 ms |
| 100 small modules from a local server (21.6 MiB) | under 512 MiB | 0.8 s, 128 MiB at the peak |
| Replay of the 40 reviewed modules (118.6 MB) | | 4.8 to 5.0 s, 139 MiB |
| 300 modules from the public services, most files cached | | 3 min 42 s, about 130 MiB |

Not included in the first three rows: the licence matcher needs about one second to start, once per run. A single `inspect` with a filled cache therefore takes a little over a second.

The public services are asked at most twice per second each, which sets the speed of a first collection.

## What was not measured

- Whether reviewers are faster or make fewer mistakes with a report. That needs people, see the [interview guide](interview-guide.md).
- How often the detector is wrong on files that no one labelled
- Any rate for all Go modules
