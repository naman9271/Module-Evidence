# ADR-009: Where the module list comes from

Status: Draft, awaiting maintainer sign-off

## Question

To look at the dependencies of a project we need the selected versions. Who works them out?

## Decision

The user runs `go list -m -json all` and gives us the output. The tool never runs `go`.

`go.sum` is accepted for expected hashes only, never as a list of dependencies.

## Reasons

A repository can influence what `go` does through `go.env`, `toolchain` lines, `GOFLAGS` and `go.work`. Running it in a checkout that isn't trusted should be the user's choice and happen in an environment the user controls. `go.sum` keeps entries for versions that weren't selected, so it would list modules that aren't used.

## Consequences

- The list is trusted as given. The inventory says so.
- Replacements keep both identities. Local ones are listed and not collected, and the local path is left out.
- A list describes modules, not packages or a built program.
