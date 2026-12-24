# Dependency review

Compares the evidence before and after an update and applies a policy to what is new.

```sh
sh run.sh
```

Without arguments it uses two sample bundles, in which one module changes from MIT to ISC. Give two bundles to compare your own.

## In GitHub Actions

[workflow.yml](workflow.yml) does the same for pull requests that change `go.mod` or `go.sum`. To use it:

1. Copy it to `.github/workflows/` in your repository.
2. Copy [policy.yaml](policy.yaml) to the root of your repository and remove the example exception. It has to be on the base branch, because the workflow reads it from there. A pull request can't loosen its own rules.
3. Set `MODULEEVIDENCE_VERSION` to a published release. Until v0.1.0 is out, the workflow can't install the tool.

It uses no secrets and read-only permissions, so it's safe for pull requests from forks. It runs `go list -m`, which downloads modules but doesn't run their code. The bundles are kept as build artifacts and name all your dependencies.

This workflow has been checked by a test for these properties. It hasn't been used in a real repository yet.
