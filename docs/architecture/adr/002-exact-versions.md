# ADR-002: Exact versions only

Status: Draft, awaiting maintainer sign-off

## Question

Should the tool accept `latest`, branches or short versions and resolve them?

## Decision

No. A module is a path and a canonical version, checked with `golang.org/x/mod/module` and `semver`. Anything else is an error before the first request.

The original spelling of the path is kept in reports. The escaped form is used in URLs only. The package URL is lower case as its specification asks, so it is never used as the only key.

## Reasons

`latest` means something else tomorrow. A report about it can't be compared or replayed. Resolving versions correctly also needs the logic of the `go` command, and doing it slightly differently would be worse than not doing it.

## Consequence

Users with a branch or short version have to run `go list -m` first. The error message says so.
