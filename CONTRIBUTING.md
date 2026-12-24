# Contributing

Bug reports, test cases and small fixes are welcome. For anything larger, please open an issue first so that we can agree on the approach.

## Before you start

- Read [docs/development.md](docs/development.md) for the code layout and how to run the tests.
- Read the [trust model](docs/trust-model.md) if your change touches hashes, the checksum log, bundles or policy.

## Pull requests

Say what the problem is, what the change does, how you tested it and what it does not cover. If you add test data, say where it comes from and under which terms.

Run these before you push:

```sh
go test ./...
./scripts/check.sh
```

The tests need no network. Please keep it that way. A test that contacts a real service has to be off by default.

Changes to these parts need a second reviewer when one is available: network access, zip reading, hash and log checks, bundle reading, policy evaluation.

## Bugs in verification

If you think the tool reports something wrong as verified, follow [SECURITY.md](SECURITY.md). Otherwise a fixture that shows the wrong result is the best report. Copy a file in [testdata/modules](testdata/modules) and change it. No Go code is needed.

## New sources, detectors and schema fields

- **A new metadata source** needs a consumer who asked for it, fixtures of real responses, a statement of the scope its claims have, and its terms of use.
- **A detector change** needs its version recorded, a comparison over the reviewed corpus, and a note on which claims change.
- **A schema change** needs an architecture decision record and updated examples. See [schema evolution](docs/evidence-format/README.md#versions).

## Code

Keep packages small and use the standard library where it is enough. Exported names in `evidence`, `inspector`, `config` and `schema` are public API and are described in [docs/library.md](docs/library.md).

By contributing you agree that your work is licensed under Apache-2.0.
