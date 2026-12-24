# Commands

```text
moduleevidence <command> [flags] [arguments]
```

Flags can come before or after the argument. Run `moduleevidence <command> -h` for the short version of this page.

Results go to standard output. Progress and errors go to standard error. With `--out`, the result goes to a file that is written completely or not at all, and an existing file is only replaced with `--force`.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Done, and the policy passed. Findings that only ask for review also exit with 0. |
| 1 | Internal error |
| 2 | Wrong arguments, configuration or input that is not supported, for example a signed SBOM |
| 3 | A policy rule failed, or `diff --exit-code` found changes |
| 4 | A hash does not match, a bundle was changed or is invalid, or a dataset is invalid |
| 5 | Something that was asked for could not be collected or replayed |
| 130, 143 | Stopped by Ctrl-C or by SIGTERM |

If several apply, integrity (4) wins over internal (1), then incomplete (5), then policy (3). Treat anything other than 0 as "not done".

## Flags shared by several commands

| Flag | Meaning |
|---|---|
| `--config file` | Configuration and policy, see [configuration](configuration.md). No file is read unless you name it. |
| `--format table\|json\|jsonl` | Output format. JSON follows the published schemas. |
| `--out file`, `--force` | Write to a file; replace it if it exists |
| `--no-color` | No terminal styling. `NO_COLOR` works too. |
| `--offline` | No network requests of any kind |
| `--strict` | Apply the built-in `strict-integrity-v1` policy: hashes must match the authenticated checksum log and collection must be complete |

These belong to the commands that collect evidence (`inspect`, `collect`, `dataset build`):

| Flag | Meaning |
|---|---|
| `--depsdev` | Also read what deps.dev reports for the version |
| `--lifecycle` | Also record retraction and deprecation, as seen today |
| `--sumdb-proof` | Experimental. Keep the checksum log proof so that it can be checked offline. |
| `--private pattern` | Module path pattern that is never sent to a public service. Same syntax as `GOPRIVATE`. Repeatable. |
| `--proxy URL` | Another module proxy. Its host becomes an allowed host. |
| `--allow-host host` | Allow requests to this host. Repeatable. |
| `--allow-local-host host:port` | Allow plain HTTP and a private address for this one host. For local mirrors and tests. |
| `--max-bytes n` | Largest module zip to download |
| `--timeout duration` | Time limit per request |
| `--workers n` | Modules collected at the same time |
| `--cache-dir dir`, `--no-cache` | Where files are kept, or a temporary cache |

## inspect

```sh
moduleevidence inspect MODULE@VERSION [flags]
```

Collects evidence for one exact version and prints a report.

| Flag | Meaning |
|---|---|
| `--go-sum file` | Compare with the hashes in this trusted `go.sum`. The zip and the go.mod file have separate entries. |
| `--bundle minimal\|full` | Write a bundle to `--out`. Minimal has reports and digests. Full also has the files needed for a replay, including the module zip. |
| `--directory` | Write the bundle as a directory instead of a tar file |
| `--zip`, `--mod`, `--info file` | Use local files instead of downloading them. Together with `--offline` nothing is fetched. |
| `--assertions file` | Add licence statements from a JSON file, see [licence evidence](licence-evidence.md#statements-from-other-sources). Repeatable. |

```sh
moduleevidence inspect github.com/BurntSushi/toml@v1.4.0 --strict --go-sum go.sum
moduleevidence inspect example.org/m@v1.0.0 --offline --zip m.zip --mod m.mod
```

## verify

```sh
moduleevidence verify BUNDLE [--replay] [--manifest-pin sha256:...]
```

Checks a bundle. This command has no network code path, so `--offline` changes nothing.

| Flag | Meaning |
|---|---|
| `--replay` | Compute the hashes and licence findings again from the embedded files and compare them with the report. Exits with 5 if files are missing and with 4 if the results differ. |
| `--manifest-pin digest` | The manifest digest you received some other way |

## inventory

```sh
go list -m -json all | moduleevidence inventory --input - --out inventory.json
```

Turns the output of `go list -m -json all` into an inventory. The tool never runs `go` itself.

| Flag | Meaning |
|---|---|
| `--input file` | The list, or `-` for standard input. Required. |
| `--go-sum file` | Take expected hashes from this `go.sum`. Lines for versions that are not selected are ignored. |
| `--scope module\|workspace\|vendor` | How the list was made. Worked out from the input if you leave it out. |
| `--go-version text` | The Go version that made the list, for the record |

## collect

```sh
moduleevidence collect --inventory inventory.json --out project.bundle
moduleevidence collect --manifest corpus.json --out corpus.bundle
```

Collects evidence for many modules into one bundle. Failures are listed in the bundle.

| Flag | Meaning |
|---|---|
| `--inventory file` | An inventory |
| `--manifest file` | A corpus file with explicit versions. Use one of the two. |
| `--bundle minimal\|full` | Bundle profile, `minimal` by default |
| `--resume` | Continue an interrupted run with the same input and output |
| `--directory` | Write a directory instead of a tar file |

## diff

```sh
moduleevidence diff BEFORE AFTER [--exit-code]
```

Compares two bundles or reports. Changes in claims are listed apart from observations that differ between any two runs. A module that a bundle lists without a report is compared too, so it is never shown as removed. With `--exit-code` the command exits with 3 if there are real changes.

## policy check

```sh
moduleevidence policy check EVIDENCE [--policy file] [--baseline file]
```

| Flag | Meaning |
|---|---|
| `--policy file` | Policy file. Without it the built-in `default-v1` is used. |
| `--baseline file` | Evidence whose findings are already accepted. Only new findings count. |

The rules are described in [configuration](configuration.md#policy-rules).

The policy is applied to what the bundle says. It does not check that the statements follow from the files, and `--strict` doesn't change that. If the bundle comes from somebody else, set `require_offline_replay: true` in the policy, or run `verify --replay` first.

## enrich

```sh
moduleevidence enrich app.cdx.json --evidence project.bundle --out app.enriched.cdx.json
```

Adds evidence to a CycloneDX 1.6 JSON file and writes a sidecar with the full claims. Other formats and signed files are not changed; use `--sidecar-only` for them. See [integrations](integrations.md#sboms).

| Flag | Meaning |
|---|---|
| `--evidence file` | Bundle or report |
| `--sidecar file` | Name of the sidecar. The default is the `--out` name with `.evidence.json` added. |
| `--sidecar-only` | Write only the sidecar, to `--out` |

## dataset build, dataset validate

```sh
moduleevidence dataset build --manifest corpus.json --out dataset --depsdev --lifecycle
moduleevidence dataset build --manifest corpus.json --evidence dataset.capture.bundle --out again
moduleevidence dataset validate dataset
```

The first form collects evidence, keeps it in a capture bundle and builds the dataset from that bundle. The second form uses only the capture and gives the same bytes again.

| Flag | Meaning |
|---|---|
| `--manifest file` | Corpus file |
| `--evidence bundle` | Build from this capture, without network access |
| `--capture file` | Where to keep the capture of an online run |
| `--corrections file` | Corrections to publish with the dataset |
| `--license id` | Licence of the compilation, `CC-BY-4.0` by default |
| `--resume` | Continue an interrupted run |

## cache status, gc, pin, unpin

```sh
moduleevidence cache status
moduleevidence cache gc --dry-run
moduleevidence cache gc --apply --older-than 720h
moduleevidence cache pin project.bundle
moduleevidence cache unpin sha256:...
```

`gc` only shows what it would remove unless you give `--apply`. Files that a pinned bundle refers to are kept. See [operations](operations.md#cache).

## schema

```sh
moduleevidence schema report
```

Prints a published JSON Schema. A wrong name prints the list of names.

## version

Prints the versions of the tool, the evidence schema and the licence detector, and the Go version it was built with.

## Environment

| Variable | Effect |
|---|---|
| `GOPRIVATE`, `GONOPROXY` | Matching modules are treated as private. Values set with `go env -w` count too. |
| `GONOSUMDB` | Matching modules are not looked up in the checksum log |
| `GOENV` | Where the file of `go env -w` is |
| `MODULEEVIDENCE_CACHE` | Cache directory, if `--cache-dir` is not given |
| `NO_COLOR` | No terminal styling |

`HTTP_PROXY` and `HTTPS_PROXY` are not used. Nothing else is read from the environment, and no configuration is picked up from the current directory.
