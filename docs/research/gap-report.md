# Gap report

What do existing tools say about the same modules, and what is missing? Run on 24 December 2026.

## Short answer

The tools we tried list licences well and agree in most cases. What none of them gave us is a record that says which file a statement comes from, with the digest of that file, how it was found and what could not be read, in a form that another person can check again without network access.

That gap is real but narrow. We have not yet asked users whether it matters to them.

## Setup

| Tool | Version | Command |
|---|---|---|
| go-licenses | v2.0.1 | `go-licenses report .` |
| cyclonedx-gomod | v1.12.0 | `cyclonedx-gomod app -licenses -json -output bom.json .` (needs a Git repository) |
| deps.dev | API v3 | `GET https://api.deps.dev/v3/systems/go/packages/{path}/versions/{version}` |
| ModuleEvidence | 0.1.0 | `moduleevidence inspect MODULE@VERSION --depsdev` |

go-licenses and cyclonedx-gomod work on a project, so we made two that differ only in the Terraform version. Go was 1.27.5 on Linux amd64.

```text
module example.org/gapa

go 1.26.0

require (
	github.com/BurntSushi/toml v1.4.0
	github.com/awslabs/amazon-eks-ami/nodeadm v0.0.0-20240212193458-d97e2ad07de4
	github.com/hashicorp/terraform v1.5.7
	github.com/klauspost/compress v1.17.9
	github.com/pkg/errors v0.8.1
	gopkg.in/yaml.v3 v3.0.1
)
```

```go
package main

import (
	"fmt"

	"github.com/BurntSushi/toml"
	"github.com/awslabs/amazon-eks-ami/nodeadm/api"
	"github.com/hashicorp/terraform/version"
	"github.com/klauspost/compress/s2"
	"github.com/pkg/errors"
	"gopkg.in/yaml.v3"
)

func main() {
	fmt.Println(toml.Marshal, api.GroupName, version.Version, s2.Encode, errors.New, yaml.Marshal)
}
```

`go mod tidy` selects `pkg/errors` v0.9.1, because Terraform needs it. The second project requires `terraform v1.6.0`.

## Results

| Module | go-licenses | cyclonedx-gomod | deps.dev | ModuleEvidence |
|---|---|---|---|---|
| toml v1.4.0 | MIT | MIT | MIT | `COPYING`: MIT |
| nodeadm (nested) | Unknown | MIT-0 | MIT-0 | `LICENSE`: MIT-0 |
| terraform v1.5.7 | MPL-2.0 | MPL-2.0 | MPL-2.0, BSD-3-Clause | `LICENSE`: MPL-2.0, and other files |
| terraform v1.6.0 | Unknown | none, with a warning | MPL-2.0, BSD-3-Clause | `LICENSE`: text not identified. 1,321 source files declare BUSL-1.1. |
| compress v1.17.9 | MIT, Apache-2.0, BSD-3-Clause | Apache-2.0 | BSD-3-Clause, Apache-2.0, MIT | All three in `LICENSE`, and other files |
| yaml.v3 v3.0.1 | MIT | Apache-2.0 | MIT, Apache-2.0 | Both in `LICENSE` |

go-licenses reports packages, so its lines are for the packages that the project imports.

## Three cases

### 1. A nested module with an unknown licence

[Issue 186](https://github.com/google/go-licenses/issues/186) of go-licenses reports that a licence in the repository root is ignored for a nested module, and names this version of `nodeadm`. It was open on the day of the test.

We get the same result, "no license found". But for this version the cause is another one. The module zip has a `LICENSE` file, and go-licenses finds it. Its classifier doesn't know the MIT-0 text. To check this, we put the same text into a plain module without nesting: still Unknown. With a BSD-2-Clause text in the same place, the licence is found.

We didn't test the other repository that is named in the issue.

To find this out, we had to locate the file in the module cache, read it, and build two test modules. ModuleEvidence shows the file, its digest and the match directly.

### 2. A licence change between two releases

Terraform moved from MPL-2.0 to the Business Source License with v1.6.0.

- go-licenses says Unknown. This is correct and visible, but there is no reason given beyond "no license found".
- cyclonedx-gomod leaves the licence out and prints a warning. The SBOM itself doesn't show that a file was there and not understood.
- deps.dev gives the same two licences for v1.5.7 and v1.6.0. They come from other files in the module. The change can't be seen.
- ModuleEvidence doesn't recognise the text either, because it uses the same matcher as deps.dev. It does say that `LICENSE` exists and wasn't identified, and that 1,321 source files declare BUSL-1.1.

This is the strongest case for keeping evidence per file.

### 3. One file, two licences

The `LICENSE` file of yaml.v3 says that some files are MIT and the rest is Apache-2.0. go-licenses prints MIT, cyclonedx-gomod prints Apache-2.0, deps.dev prints both. All three are based on the same file. Without the file and the position of the matches, a reader can't tell why they differ.

## Can someone else check the result later?

| | go-licenses | cyclonedx-gomod | deps.dev | ModuleEvidence |
|---|---|---|---|---|
| Works offline | Yes, with a filled module cache. One link lookup fails. | Yes, with a filled module cache | No | Yes, from a full bundle |
| Names the licence file | As a link to the repository | No | No | Path in the zip |
| Digest of the licence file | No | No | No | Yes |
| Digest of the module | No | SHA-256 made from the Go `h1` hash | No | SHA-256 of the zip, Go `h1` |
| Version of the detector in the output | No | Version of the tool | No | Detector, settings, SPDX list |
| Says that a text wasn't recognised | "Unknown" | Warning on the screen only | No | Yes, with file and digest |
| Repeat and compare automatically | No | No | No | `verify --replay` |

The others have strengths that ModuleEvidence doesn't: go-licenses knows which packages are really imported and can collect licence texts for distribution. cyclonedx-gomod makes complete SBOMs and is the right tool for that. deps.dev covers millions of packages in several languages and has dependency graphs and advisories.

## What it takes to look into a difference

We didn't measure the time of real reviewers. As a rough guide, this is what was needed to explain each case by hand:

| Case | By hand | With a report |
|---|---|---|
| nodeadm | Find the module cache folder, open the file, identify the text, two control projects | One command, then read one file |
| terraform v1.6.0 | Notice that something is wrong at all, open the file, search the headers | One command, then read one file |
| yaml.v3 | Open the file | One command. Reading the file is still needed. |

## Options

1. **Standalone tool.** What this repository has.
2. **Add per-file evidence to cyclonedx-gomod.** CycloneDX has `evidence.licenses` and could hold more, but digests of files and replay don't fit into it today.
3. **Report the missing texts.** MIT-0 to the classifier of go-licenses, BUSL-1.1 to licensecheck. This helps everyone and is worth doing in any case.

Nobody upstream has been contacted. Doing that, and asking users, comes before more features. See [ADR-001](../architecture/adr/001-standalone-project.md) and the [interview guide](interview-guide.md).
