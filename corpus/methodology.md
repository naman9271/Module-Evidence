# Corpus

There are three sets with different purposes. Numbers from one say nothing about another.

| Set | Size | Purpose |
|---|---:|---|
| [Fixtures](../testdata/README.md) | 53 | Made-up modules with a known right answer |
| [Reviewed](manifests/reviewed-v0.1.0.json) | 40 | Real modules picked by hand to cover difficult cases, with labels |
| [Snapshot](manifests/snapshot-v0.1.0.json) | 300 | A random sample from a defined population |

## Reviewed set

Each entry has a group and a reason. There are nested modules, uppercase paths, pseudo-versions, `+incompatible` versions, modules without a go.mod file, files with several licences, unusual file names, NOTICE files, projects whose licence changed, a deprecated module, and eight ordinary modules as a control.

Because the entries were picked for being difficult, a rate over this set doesn't describe Go modules in general.

### Labels

[labels/reviewed-v0.1.0.json](labels/reviewed-v0.1.0.json) says which licence texts are in each of 61 files. They were prepared with [labels/prepare.py](labels/prepare.py), which looks for typical sentences of each licence. It doesn't share code with the detector or use its results.

Three things to know:

- **No person has confirmed the labels yet.** `reviewed_by` is empty for that reason.
- The sentence list was corrected after a first comparison. It had missed texts inside comment characters, "License, version 2.0" in lower case, and BSD texts with other names in the third clause. That affected nine files. For each of them the file was read, and the detector had been right. A comparison that is corrected after seeing the results is weaker than one that isn't.
- One file, `SQLITE-LICENSE`, has no label that fits. It is marked as uncertain and left out of the count.

To confirm the labels, read each file at its path in the module zip, correct the entry if needed, and put your name in `reviewed_by`.

## Snapshot set

The population are the 1,693 module versions named by `require` lines in the go.mod files of eleven widely used Go programs, without the modules of the reviewed set. The programs are listed in the `selection_method` field.

The versions are ordered by a SHA-256 hash of a fixed text and the module name and version. The first 300 are taken. Anyone can repeat this:

```sh
go run ./internal/tools/selectcorpus -h
```

A rate over this set is an estimate for that population, not for all Go modules. The population leans towards libraries that big programs use. The go.mod files include indirect dependencies and versions that lose the version selection.

Four entries are placeholders (`v0.0.0-00010101000000-000000000000`) that go.mod files use together with a local `replace`. They were never published. They stay in the sample and count as not collected, because taking them out afterwards would change the sample.

## Changing a set

A published set is never edited. Make a new version of the file, and say in the [dataset changelog](../dataset/CHANGELOG.md) what changed and why.
