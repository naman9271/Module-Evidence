# Rights

This page explains what we think may be published, and why. It was written by the project and is not legal advice. Someone who knows the subject should still review it. This has not happened yet.

| Material | Published? | Reason |
|---|---|---|
| Module paths, versions, hashes, sizes, file names | Yes | Facts |
| Licence identifiers found by the detector | Yes | Our own result, with SPDX identifiers |
| `SPDX-License-Identifier` expressions | Yes | Short factual statements |
| Licence identifiers and links from deps.dev | Yes, with attribution | Google offers generated deps.dev data under CC-BY 4.0 |
| Repository addresses from the module mirror | Yes | Facts. They can contain user names, as Go module paths do. |
| Result of the checksum log comparison | Yes | Fact |
| Module source and zips | No | Each has its own licence. Get them from the mirror. |
| Licence and notice texts | No | They belong to their authors, and the digest is enough to identify them |
| Retraction and deprecation messages | No | Free text by other people. Only the state is published. |
| Raw answers of deps.dev and the mirror | No | Only the fields above are taken from them |
| Capture bundles | No | They contain the texts above |

The compilation is offered under CC-BY-4.0. Attribution is listed in the `manifest.json` of each dataset, and each dataset has a `RIGHTS.md`.

The labels and the corpus files are part of this repository and licensed under Apache-2.0.

`dataset validate` checks that no unexpected field or free text is in a dataset. Two tests do the same with made-up data (T52).

If you want something corrected or removed, see [how to ask](../dataset/README.md#corrections).
