# ADR-004: Licence detector

Status: Draft, awaiting maintainer sign-off

## Question

Which detector do we use, and what do we claim about its results?

## Decision

`github.com/google/licensecheck` v0.3.1, called as a library. Its version, our settings and the version of the SPDX list are part of every report and of the detector's claim source.

A result is about one file. A match under 75 % coverage is `partial`. Text without a match is `unidentified`. Several texts in one file are listed without AND or OR. `SPDX-License-Identifier` lines are read separately and kept as written.

## Reasons

licensecheck is written in Go, has no dependencies, gives the same result every time and works offline. pkg.go.dev uses it too, so differences are easier to explain.

## Weak points

- It doesn't know every text. In the reviewed corpus it doesn't recognise BUSL-1.1.
- deps.dev uses the same detector. Agreement between the two is therefore no independent confirmation. Comparisons are marked with `shared_detector_lineage`.
- It takes about a second to start.

## Alternatives

ScanCode looks at many more kinds of files, but it is a large Python program and would be a heavy dependency. Its results could be added later as statements from another source. go-licenses uses a different classifier; it reported "no license found" for MIT-0 and BUSL-1.1 texts in our comparison.
