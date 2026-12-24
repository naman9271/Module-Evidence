# Threat model

## What is protected

- The meaning of "matches" and "verified" in a report
- Names of private modules, and local paths
- The machine the tool runs on, including CI runners
- The cache, the bundles and the published dataset

## Who might attack

Someone who controls a module, a proxy, an API answer, a bundle that you received, a file in your cache, or a pull request to your repository. We assume that your operating system, your user account, the tool itself and the built-in key of the checksum log are fine.

## Threats and answers

| Threat | Answer | Checked by |
|---|---|---|
| Zip with `../`, absolute paths, links, duplicate or case-colliding names | Zips are checked with the Go rules and read in place. Nothing is unpacked. | T17, T18, T20, fuzzing |
| Zip bomb | Limits on packed size, unpacked size, number of entries, size of each file, and time. The bytes that come out are counted; sizes in the header aren't trusted. | T19 |
| Changed module content | Go hashes are compared with `go.sum` and the log. A mismatch is exit code 4. | T09, T15 |
| Forged checksum log answer | Signature and inclusion proof are checked against the built-in key | T13, T56 |
| Private module name leaks | Private patterns are applied before anything is sent, including the `GOPRIVATE` settings of Go. A pattern or a Go settings file that can't be read stops the program. | T16 |
| Redirect or DNS answer that points into your network | Fixed list of hosts, HTTPS only, every redirect is checked, and private addresses are refused when connecting | T35 |
| Credentials leak | None are read or sent. `.netrc`, proxy variables and tokens are ignored. URLs with user names are refused. | T35, unit tests |
| Poisoned cache | Digests are computed again at each read. A bad file is dropped and fetched again. A batch continues only with reports from the same kind of run, so an offline report never stands in for an online one. | T37, unit tests |
| Bundle that was changed or built to confuse | Strict parser, no duplicate keys, unknown fields or sparse files, size limits, every reference has to resolve, file names come from digests | T32, T33, T34, fuzzing |
| Claims in a bundle that don't follow from its files | `--replay` computes the claims, hashes, limitations and the summary again. Detector limits outside the allowed range are refused. | T30, T32 |
| Thousands of licence tags to fill the memory | At most 32 different tags per file and 500 per module; more makes the report incomplete | Unit tests |
| Escape sequences in file names or licence text | Escaped before printing, in tables and in JSON | T38, fuzzing |
| Code of a module runs | The tool has no code for it: it doesn't build, test, unpack or call `go` | T17, code review |
| Pull request steals secrets from CI | The example uses `pull_request`, no secrets, read-only permissions, pinned actions, and the policy from the base branch | T54 |
| `cache gc` deletes your files | Only works in directories with its own marker file, shows its plan first, keeps pinned files, and refuses if a directory was replaced by a link | T53 |
| Missing evidence looks like a good result | Everything that was asked for and is missing makes the report incomplete, with exit code 5 | T14, T26, T27 |

T numbers are acceptance cases, see [traceability](traceability.md).

## What is not covered

- **A malicious author.** A correct hash of bad code is still a correct hash.
- **A checksum log that shows different histories to different people.** The cached tree head only helps you notice it between your own runs, with or without `--sumdb-proof`.
- **An author of a bundle who lies.** Statements from outside services are recorded, and a dishonest author can record what they like. Replay checks what can be computed. For the rest, pin the manifest digest or use a signature.
- **A text written to trick the detector.** Someone can write a licence that looks like MIT to a matcher and isn't. Low coverage and extra text are shown, but read the file if it matters.
- **Someone with access to your account.** They can change the cache, the configuration and the program.
- **Public hosts see your requests.** `proxy.golang.org` and the others learn which public modules you look at. Use a mirror or `--offline` if that matters.

## Status

This was written together with the code. Nobody outside the project has reviewed it yet. That review is on the list for the [stable release](release.md#before-a-stable-release).
