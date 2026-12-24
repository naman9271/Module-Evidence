# ModuleEvidence

ModuleEvidence records what can be checked about one exact Go module version: its hashes, the licence files inside its zip, and what other sources say about it. Every statement is kept with its source, its scope and the digest of the bytes behind it. The result fits in one file that someone else can check without network access.

It is a command line tool and a Go library.

## Why

Go already makes sure you get the same bytes as everyone else. Licence tools already name licences. What is hard is to answer a later question such as "why does our report say MPL-2.0 for this version, and can I check that myself?"

Here is a real case. Terraform changed its licence with v1.6.0:

```text
$ moduleevidence inspect github.com/hashicorp/terraform@v1.6.0 --depsdev
MODULE       github.com/hashicorp/terraform@v1.6.0
STATUS       complete
ZIP          structure valid; checksum log: matches; go.sum: no entry
MOD          checksum log: matches; go.sum: no entry
LICENSE      LICENSE: text not identified
             docs/plugin-protocol/LICENSE: MPL-2.0 (detected, file scope)
             internal/ipaddr/LICENSE: BSD-3-Clause (detected, file scope)
             ...
             1321 source files declare BUSL-1.1
COMPARISON   license: scope difference; api.deps.dev/v3 (license.asserted) speaks about module_version
             (BSD-3-Clause, MPL-2.0); the detector speaks about 6 archive files (BSD-3-Clause, MPL-2.0);
             the identifier sets are the same, but the scopes are not; the text of 1 archive file was not
             identified; source file headers also declare BUSL-1.1, MPL-1.1, which api.deps.dev/v3 does not name
POLICY       review required (default-v1)
```

A list that says "BSD-3-Clause, MPL-2.0" is not wrong about the files it could read. It leaves out the file that matters most. ModuleEvidence shows the gap and names the file to open.

The output above is shortened. The [gap report](docs/research/gap-report.md) shows what other tools print for the same modules.

## What it does not do

- It gives no legal advice and no verdict on compliance. It reports what a detector found in a file.
- It does not say that code is safe, or who published it. A matching checksum log means that everyone sees the same bytes.
- It does not resolve versions, build SBOMs or run module code.

See the [trust model](docs/trust-model.md) and the [known limitations](docs/limitations.md).

## Install

You need Go 1.26 or later.

```sh
go install github.com/naman9271/Module-Evidence/cmd/moduleevidence@v0.1.0
```

This works once v0.1.0 has been tagged. Until then, build from a checkout:

```sh
go build -o moduleevidence ./cmd/moduleevidence
```

## Use

```sh
moduleevidence inspect golang.org/x/mod@v0.22.0
moduleevidence inspect golang.org/x/mod@v0.22.0 --bundle full --out xmod.bundle
moduleevidence verify xmod.bundle --replay
```

The last command needs no network. It checks every digest, computes the hashes again and runs the licence detector again on the files in the bundle.

You can try it on a sample bundle from this repository:

```sh
sh examples/offline-audit/run.sh
```

Other commands import the output of `go list -m -json all`, compare two bundles, check a policy in CI, attach evidence to a CycloneDX file and build a public dataset. The [quickstart](docs/quickstart.md) goes through them.

## Documentation

| | |
|---|---|
| [Quickstart](docs/quickstart.md) | First inspection, offline check, dependency review |
| [Commands](docs/cli.md) and [configuration](docs/configuration.md) | Flags, exit codes, policy file |
| [Trust model](docs/trust-model.md) | What each check does and does not establish |
| [Licence evidence](docs/licence-evidence.md) | How to read detected, declared, asserted and missing |
| [Evidence format](docs/evidence-format/README.md) | Reports, claims, IDs, bundles, schemas |
| [Integrations](docs/integrations.md) | Inventories, SBOMs, CI |
| [Library](docs/library.md) | Using the Go packages |
| [Dataset](dataset/README.md) | The public reference data |
| [Privacy](docs/privacy.md) and [threat model](docs/threat-model.md) | What leaves your machine, and what is defended |
| [Operations](docs/operations.md) | Cache, limits, troubleshooting |
| [Development](docs/development.md) | Code layout, tests, fuzzing |

## Status

Version 0.1.0 has not been released yet. The evidence format may still change before 1.0. The [release notes for maintainers](docs/release.md) list what is done and what is still open, including the independent security review and pilot use.

## Licence

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). The dataset has its own terms, see [dataset/README.md](dataset/README.md).
