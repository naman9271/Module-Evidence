# Security

## Reporting a problem

Please report privately, not in a public issue. Open the repository's **Security** tab on GitHub and choose **Report a vulnerability**.

Useful details are the version, the command, the module or bundle involved and what you expected. Don't send private module names or source if a small made-up case shows the same problem.

You should get a first answer within seven days. We agree on a disclosure date with you before anything is published. A release is held back while a serious report is open.

## What counts

The most serious class of bug is a false success: a mismatch, a tampered bundle or missing evidence that is reported as verified. Please report these even if you see no way to exploit them.

Also in scope:

- a private module path sent to a public service
- a file written outside the output or cache directory
- code from an inspected module being run
- a hostile archive, bundle or response that crashes the tool or uses resources beyond the configured limits
- escape sequences from a module that reach the terminal

A licence detector that names the wrong licence is a normal bug. Open an issue for it.

## Supported versions

Before 1.0 only the latest release gets fixes. See [docs/release.md](docs/release.md) for Go versions and platforms.

The [threat model](docs/threat-model.md) lists what the tool defends against and what it does not.
