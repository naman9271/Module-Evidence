# Operations

## Cache

Downloaded files and reports are kept so that a second run is fast and `--offline` works. The place is, in this order: `--cache-dir`, `MODULEEVIDENCE_CACHE`, the cache directory of your system (`~/.cache/moduleevidence` on Linux). `--no-cache` uses a temporary directory that is removed at the end.

| Part | Content |
|---|---|
| `blobs/sha256` | Files, stored under their SHA-256 |
| `manifests` | Reports |
| `index` | What was fetched for which module. Can be rebuilt. |
| `sumdb` | Tiles and the last tree head of the checksum log |
| `pins` | Digests that a bundle needs |
| `locks`, `tmp` | Locks and unfinished files |

Only your user can read the directory. Files are checked against their digest each time they are read, so a damaged file is fetched again and never used. A file gets its final name after it is complete, so a crash leaves only something in `tmp`.

The tool refuses a directory that has content but wasn't made by it. That keeps `gc` away from your files.

### Cleaning up

```sh
moduleevidence cache status
moduleevidence cache gc
moduleevidence cache gc --apply --older-than 720h
```

`gc` removes files that no report and no pinned bundle needs. It shows what it would do, and only `--apply` removes anything. It refuses to run while another run uses the cache.

The size limit is 2 GiB (`cache_bytes`). When the cache is full, new files are still analysed but not kept. The report is then incomplete and says `cache_quota_exceeded`. Nothing is removed on its own.

To start over, delete the directory. You lose the stored tree head of the checksum log, so the next run can't compare against it.

## Network

A run talks to at most three servers by default: `proxy.golang.org`, `sum.golang.org` and, with `--depsdev`, `api.deps.dev`. Large zips come from `storage.googleapis.com` through a redirect.

Each server gets at most 2 requests per second and 2 at the same time. A module needs three or four requests, more with `--lifecycle`, so expect about one new module per second. Failed requests are tried 3 times, and `Retry-After` is respected.

To go through a mirror in your network:

```sh
moduleevidence inspect example.org/m@v1.2.3 --proxy https://goproxy.example.org
```

The checksum log is still asked directly. Behind a firewall that blocks it, the result is `unavailable` and the exit code is 5.

## Offline

`--offline` blocks requests before a connection is opened, and `verify` can't open any. For a machine without network, bring a full bundle, or the files themselves for `inspect --zip --mod --info`.

## Resources

Archives are read from disk and not held in memory as a whole. Collecting 300 modules took about 130 MiB of memory at its peak. The [evaluation](research/evaluation-v0.1.0.md) has more numbers.

The licence matcher needs about a second to start. This happens once per run.

## Troubleshooting

| You see | Do this |
|---|---|
| `zip_not_found`, `mod_not_found` | Check path and version, with exact letter case. Pseudo-versions such as `v0.0.0-00010101000000-000000000000` are placeholders and never exist. |
| `sumdb_not_found` | The log doesn't know this version. Normal for private modules, suspicious for public ones. |
| `sumdb_network_error`, `sumdb_timeout`, `sumdb_server_error` | Try again. If the network blocks the log, nothing can replace it except `--go-sum`, which is a weaker check. |
| Exit code 5 from `collect` | See which modules are incomplete in the output. Run it again with `--resume`. |
| `zip_limit_exceeded` | Raise `max_uncompressed_bytes` or `max_zip_bytes` if you trust the module |
| Module treated as private | `GOPRIVATE` or `GONOPROXY` matches it. See `go env GOPRIVATE`. |
| Exit code 4 | Don't use the module or the bundle. Compare the two hashes in the report. If your `go.sum` differs from the log, find out when that line was added. |
| Replay `unsupported_version` | The bundle was made with another detector version. Use the tool version named in the report. |
| Replay `mismatch` | The claims don't follow from the files in the bundle. Don't use it. `verify` lists the differences. |
| Text not identified | Open the file. The licence matcher doesn't know the text. |
| "directory is not a moduleevidence cache" | `--cache-dir` points at something else. Pick an empty directory. |

## Security problems

See [SECURITY.md](../SECURITY.md).
