# ADR-003: Checksum log client

Status: Draft, awaiting maintainer sign-off

## Question

How do we check hashes against `sum.golang.org`?

## Decision

Use the client in `golang.org/x/mod/sumdb` with the public key built in. Our code gives it the network, through the egress policy, and a cache directory for tiles and the last tree head.

`go.sum` and the log are separate checks. If they differ, both values are kept and it is an integrity failure.

A lookup proof can be stored in the bundle with `--sumdb-proof` and checked offline (level L3). This is experimental.

## Alternatives

- **Run `go mod download`.** It would do the check, but it reports a yes or no and not what was compared. It also needs a Go installation and reads the user's environment.
- **Read the lookup page over HTTPS.** Easy and wrong. Without the signature and the inclusion proof it only shows what the server said.

## Consequences

- Go 1.26 can't verify the second signature of the log, ML-DSA-44. Reports from such builds say so.
- L3 shows that a record was in the log under one signed tree head. It doesn't show that everybody saw the same log.
