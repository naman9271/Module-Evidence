# Privacy

There is no telemetry, no account and no update check. The tool uses the network only for the commands `inspect`, `collect` and `dataset build`, and `--offline` turns that off too.

## What is sent, and to whom

| Server | When | What it learns |
|---|---|---|
| `proxy.golang.org`, or the proxy you set | Always | Module path and version |
| `storage.googleapis.com` | When the mirror redirects there | An address that contains the module |
| `sum.golang.org` | Unless `sources.sumdb` is off | Module path and version |
| `api.deps.dev` | With `--depsdev` | Module path and version |

All of them see your IP address. No cookies, tokens, proxy passwords or `.netrc` entries are sent.

Collecting an inventory shows the public modules your project depends on to these servers. The `go` command does the same when it downloads them. If that matters to you, run your own proxy and set `proxy_url`, or work from local files with `--offline`.

## Private modules

Module names can be secrets. The tool compares each path with the private patterns before any request, and private modules don't reach any server. Patterns come from `GOPRIVATE`, `GONOPROXY`, `--private` and `network.private_patterns`.

`GONOSUMDB` only switches off the checksum log.

A private module that has no pattern looks just like a public one. Set `GOPRIVATE` before you import an inventory.

To record evidence for a private module, use local files:

```sh
moduleevidence inspect corp.example/m@v1.0.0 --offline --zip m.zip --mod m.mod
```

## What ends up in files

- Reports contain module paths and versions, including private ones that you listed in an inventory. Read them before you publish them.
- Local directories are not recorded. A local `replace` directive shows up as "local", without the path.
- Signed download addresses are stored without their query part.
- A full bundle contains the module zip.
- The cache is readable only by you.

`dataset build` refuses modules that match a private pattern, and evidence that came from local files.
