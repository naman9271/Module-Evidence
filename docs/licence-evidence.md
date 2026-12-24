# Licence evidence

This page explains how to read the licence part of a report. It is not legal advice, and neither is the report.

## Four kinds of statement

| Kind | Example | Who says it |
|---|---|---|
| Detected | `LICENSE: MIT (detected, file scope)` | A text matcher that compared one file with known licence texts |
| Declared | `12 source files declare Apache-2.0` | The author, in an `SPDX-License-Identifier` line |
| Asserted | `api.deps.dev/v3 ... MIT` | Someone else, for the version as a whole |
| Missing | `no licence file found` | Nobody |

They stay separate. The tool never turns "detected in this file" into "the licence of this module".

## Common cases

**One MIT file at the top.** The report says that this file holds the MIT text. Other files in the module may have other terms.

**Two licence files.** Both are listed. The tool does not guess whether you need both or can choose, because the files don't say.

**`SPDX-License-Identifier: MIT OR Apache-2.0`.** Here the author did say. The expression is kept as it is, for the file that carries it.

**Text not identified.** The file exists and its digest is recorded, but the matcher doesn't know the text. Open it. A well-known example is the Business Source License in Terraform 1.6.0.

**Partial.** Part of the text matched and too much was left over. Often there are extra terms. Open the file.

**No licence file.** The evidence is missing. It does not mean public domain, and it does not mean that you have no rights.

**Only a NOTICE file.** Its presence is recorded. No licence is made up from it.

**A module below the repository root.** When Go packs such a module, it copies the `LICENSE` file from the repository root if the module has none of its own. The zip looks the same either way. The claim therefore says `repository_root_inheritance: unknown`.

## Which files are looked at

File names decide, at any depth in the zip:

| Role | Names |
|---|---|
| Licence | `LICENSE`, `LICENCE`, `LICENSES`, `UNLICENSE`, `COPYING`, with endings such as `.md`, `.txt` or `-MIT`; names that end in `-LICENSE` or `.LICENSE`; everything in a `LICENSES` folder |
| Notice | `NOTICE`, `THIRD_PARTY` and similar |
| Copyright, attribution, patents | `COPYRIGHT`, `AUTHORS`, `CONTRIBUTORS`, `CREDITS`, `PATENTS` and similar |

Source files such as `license.go` are left out. The rules prefer to find too much: a list of licence names called `license_ids.txt` is also looked at and then shows up as "text not identified". Licence text in a file with an ordinary name, for example in a README, is not found.

Go files are searched for `SPDX-License-Identifier` lines. Files with the same expression are put together into one claim.

## The detector

Texts are matched with [google/licensecheck](https://github.com/google/licensecheck), which pkg.go.dev and deps.dev use as well. The report records its version, its settings and the version of the SPDX list. `coverage_bp` is the share of the file that matched, in hundredths of a percent. It is a measurement of text, not a probability.

Because deps.dev uses the same matcher, agreement between the two is weak support. Such comparisons are marked with `shared_detector_lineage`.

The matcher prints some old SPDX identifiers such as `GPL-2.0`. The text alone doesn't say whether "only" or "or later" applies. Look for the notice in the source files.

## Statements from other sources

`--assertions` adds statements from a file, for example the result of an earlier review:

```json
{
  "schema_version": "0.1.0",
  "kind": "assertions",
  "source": {"id": "example-review", "description": "Manual review, December 2026"},
  "assertions": [
    {
      "path": "example.org/m",
      "version": "v1.0.0",
      "expression": "MIT",
      "scope": {"kind": "archive_file", "path": "LICENSE"}
    }
  ]
}
```

They are recorded as what that source says and compared like any other.

## Comparisons

| Result | Meaning |
|---|---|
| `agreement` | Same scope, same identifiers |
| `disagreement` | Same scope, different identifiers. Both claims stay in the report. |
| `scope_difference` | The two talk about different things, such as one file and the whole version. Not a conflict by itself. |
| `not_comparable` | Same scope, but a list can't be matched with an expression, or a tag doesn't say which part of a file it covers |
| `insufficient_evidence` | One side has nothing definite |
| `source_unavailable` | A source was asked and didn't answer |

Each comparison names the claims it is about, says why it came out this way and suggests what to look at. It never says who is right.
