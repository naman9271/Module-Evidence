# Dataset changelog

## 0.1.0

First version, collected on 24 December 2026.

- `reviewed`: 40 module versions, 474 claims
- `snapshot`: 300 module versions, 3,173 claims. Five records are incomplete: four placeholder versions that were never published, and one module over the size limit.
- No corrections
- Before the first tag, a tag in `modernc.org/libc@v1.80.1` that is not valid SPDX was removed from two more fields of its claim. The claim ID is the same.

Known issues:

- The BUSL-1.1 text of `github.com/hashicorp/terraform@v1.6.0` is not identified by the detector.
- Labels of the reviewed set were prepared by a script and not yet confirmed by a person.
