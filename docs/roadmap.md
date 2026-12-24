# Roadmap

## Before v0.1.0

- Sign off or change the draft [decisions](architecture/README.md#decisions)
- Let someone other than the author read the [labels](../corpus/labels) and the [rights notes](../corpus/RIGHTS.md)
- Talk to a few people who review dependencies ([interview guide](research/interview-guide.md)) and to at least two upstream projects

If the talks show that existing tools are enough, the useful parts should go upstream and this project should stop.

## Then

- Find a second maintainer
- Fix what the first users run into
- Independent security review of network access, zip reading and bundle verification
- Freeze the evidence format for 1.0
- Report the texts that the detector misses to licensecheck

## Maybe, if someone needs it

| Idea | What it would have to respect |
|---|---|
| Module list from a Go binary | The list in a binary is a statement by whoever built it |
| Compare a module with its Git revision or Software Heritage | Needs a fixed revision and a clear rule for comparing trees |
| Known vulnerabilities as a source | With date and version, and no statement about whether your code is affected |
| Independent tree heads for the checksum log | Would make L3 useful against a split log |
| in-toto attestation around a report | Signing stays in other tools |
| Licence results from ScanCode as another source | Marked as such, not merged |
| Other ecosystems, HTTP API | Only with someone who will use and help maintain them |

## Not planned

Trust scores, malware detection, legal conclusions, a hosted service, crawling all modules, telemetry.
