# ADR-007: Cache and bundle layout

Status: Draft, awaiting maintainer sign-off

## Question

How are files stored locally, and how are they handed to someone else?

## Decision

The cache is a directory with files named by their SHA-256. A bundle is a tar file, or a directory with the same layout, with a manifest that lists every file, its size, its digest and whether it is included.

- Files are written under a temporary name, checked and then renamed.
- Digests are checked at every read.
- File names in a bundle are made from digests. A name that doesn't fit the pattern is refused, so a bundle can't write anywhere else.
- `minimal` has reports only. `full` adds the inputs for a replay.
- The tar file has fixed times, owners and order. The same content gives the same bytes.

## Alternatives

Zip would work too, but its central directory allows two readers to see different content. A database such as SQLite makes the cache faster to query and harder to inspect or repair. No need for it has come up.

## Consequence

The manifest isn't signed. It shows damage, not authorship. Signing is left to tools made for it.
