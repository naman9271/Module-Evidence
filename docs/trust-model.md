# Trust model

The tool never gives a total score. Each check answers one question, and the report shows the answers side by side.

## What each check means

| Field in `assurance` | Question | A good answer does not mean |
|---|---|---|
| `bytes` | Are the files here? | that they are the right files |
| `zip_structure` | Does the zip follow the Go rules, within the limits? | that the content is harmless |
| `zip_vs_baseline`, `mod_vs_baseline` | Do the hashes match your `go.sum`? | that your `go.sum` was right to begin with |
| `zip_vs_sumdb`, `mod_vs_sumdb` | Do the hashes match a record in the checksum log, with a valid signature and proof? | that the code is safe, or who wrote it |
| `source_origin` | Which repository does the mirror name? | that the zip was made from that repository. The value is never better than `claimed`. |
| `license_evidence` | Was licence text found and recognised? | which licence applies to the module |

`unavailable` and `not_checked` are not failures, and they are never shown as a success either.

## Two hashes for one zip

The raw SHA-256 covers the zip file as it was downloaded. The Go `h1` hash covers the names and contents of the files inside. The same content packed in a different way has the same `h1` and another SHA-256. `go.sum` and the checksum log use `h1`. Bundles use SHA-256.

The go.mod file is served separately and has its own `h1`. For old modules without a go.mod file the mirror makes one up. The report then has a `manifest.synthesized` claim.

## go.sum and the checksum log

These are two separate opinions, and the tool keeps both. If they differ, that is an integrity failure, and neither one is preferred or corrected.

The checksum log is read with the client from `golang.org/x/mod/sumdb`, the same code the `go` command uses. An HTTPS answer alone is not enough: the signed tree head and the inclusion proof have to check out against the built-in key.

If the log can't be reached, the result is `unavailable`. By default this makes the collection incomplete, with exit code 5.

The tree head that was seen is stored in the cache, so that a later run notices if the log shows a different history. A fresh cache starts without that memory.

`sum.golang.org` signs with two keys. The second one uses ML-DSA-44, a scheme that programs built with Go 1.26 can't check. Such builds check the Ed25519 signature and say so in the limitations. The report lists which keys were checked.

## What can be checked offline

| Level | What you need | What you can conclude |
|---|---|---|
| L0 | A minimal bundle | You can read the claims. The files behind them are absent. |
| L1 | The referenced files | The files match the manifest |
| L2 | All inputs, and a compatible version of the tool | You get the same hashes, licence findings, limitations and summary |
| L3 | A checksum log proof as well | The log contained these hashes under a tree head with a valid signature |

L3 is experimental and has to be asked for with `--sumdb-proof`. It says nothing about whether the log showed the same history to everybody. That would take tree heads from an independent observer.

A bundle that was collected online with a matching log is not L3 by itself. Without the proof, the match is just a statement by whoever made the bundle.

## Who made this bundle?

The tool can't tell. A bundle is not signed. Its manifest detects damage and careless edits, but someone who changes a file can write a new manifest too. Two things help:

- Send the manifest digest over another channel and check it with `--manifest-pin`.
- Sign the bundle file with a tool made for that, such as Sigstore's `cosign sign-blob`.

A signature shows who signed. It does not make the claims true.

## Rejected files

If an integrity check fails, the report keeps the hashes and the reason but no licence findings, and the files never go into a bundle.
