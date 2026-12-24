# Quickstart

This takes about ten minutes. You need Go 1.26 or later and, for the first two steps, network access to `proxy.golang.org` and `sum.golang.org`.

## 1. Inspect one version

```sh
moduleevidence inspect golang.org/x/mod@v0.22.0 --bundle full --out xmod.bundle
```

```text
MODULE       golang.org/x/mod@v0.22.0
STATUS       complete
ZIP          structure valid; checksum log: matches; go.sum: no entry
MOD          checksum log: matches; go.sum: no entry
LICENSE      LICENSE: BSD-3-Clause (detected, file scope)
             PATENTS: GooglePatentsFile (partial, file scope)
PATENTS      PATENTS: present (digest recorded)
CLAIMS       8 recorded; licence claims: 2 detected
OFFLINE      L2 with a full bundle; L3 not included
LIMITS       checksum_log_proof_not_included, info_metadata_unauthenticated
POLICY       passed (default-v1)
```

The version has to be exact. `latest`, branch names and short versions such as `v1` are refused before any request is made.

Read it like this:

- **ZIP** and **MOD** are two separate files with two separate hashes. Both match what the Go checksum log recorded. `go.sum: no entry` means that you gave no `go.sum` to compare with. Use `--go-sum go.sum` for that.
- **LICENSE** lines are about single files. "Detected" means that a text matcher recognised the words.
- **LIMITS** lists what this report does not establish. The codes are explained in [limitations](limitations.md).

A full bundle contains the module zip, which has its own licence. Check it before you pass the bundle on. `--bundle minimal` leaves the files out and keeps the digests.

## 2. Check it without network access

```sh
moduleevidence verify xmod.bundle --replay
```

```text
BUNDLE       passed
MANIFEST     sha256:7d35... (not pinned)
PROFILE      full; 5 embedded files checked
LEVEL        L2 achieved, L2 offered
MODULE       golang.org/x/mod@v0.22.0: replay reproduced, 8 of 8 claims reproduced, log proof not included
LIMITS       manifest_is_not_signed, mutable_sources_are_not_refreshed
```

All hashes and licence findings were computed again from the files in the bundle.

"Not pinned" is a warning. Someone who changes a bundle can also rebuild its manifest. If you send a bundle, send the manifest digest some other way, and let the receiver run:

```sh
moduleevidence verify xmod.bundle --replay --manifest-pin sha256:...
```

## 3. See a failure

The repository has a sample bundle that was changed on purpose. From a checkout:

```sh
moduleevidence verify testdata/bundles/tampered.bundle --config testdata/bundles/config.yaml
echo $?
```

It prints `BUNDLE FAILED` with the reasons, and the exit code is 4. The [exit codes](cli.md#exit-codes) are meant for scripts.

## 4. Look at your own project

```sh
go list -m -json all | moduleevidence inventory --input - --out inventory.json
moduleevidence collect --inventory inventory.json --out project.bundle
moduleevidence policy check project.bundle
```

The tool never runs `go` itself. It reads what you give it. Modules that match `GOPRIVATE`, `GONOPROXY` or `--private` are not looked up anywhere. They are listed as not collected, and the exit code is then 5.

Collection makes two requests per second to each server, so a hundred modules take a few minutes. Finished modules are cached. Run the same command with `--resume` if it was interrupted.

## 5. Review a dependency update

Collect a bundle before and after the update, then:

```sh
moduleevidence diff before.bundle after.bundle
moduleevidence policy check after.bundle --baseline before.bundle
```

`diff` separates real changes from things that differ on every run, such as timestamps. With `--baseline`, the policy only reports findings that are new.

To try it with sample data, run `sh examples/dependency-review/run.sh`. The same folder has a GitHub workflow.

## Next

- [Licence evidence](licence-evidence.md) explains the different kinds of licence statements.
- [Trust model](trust-model.md) explains what the hash checks are worth.
- [Integrations](integrations.md) covers SBOMs and CI.
