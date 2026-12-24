# SBOM enrichment

Adds evidence to a CycloneDX file. No network needed.

```sh
sh run.sh
```

The sample SBOM has a module that matches the evidence and parts that don't. The match gets detected licences and hashes. Everything else stays as it was. The sidecar has the full claims and explains each component that wasn't matched.

With your own files:

```sh
moduleevidence enrich app.cdx.json --evidence project.bundle --out app.enriched.cdx.json
```

See [integrations](../../docs/integrations.md#sboms) for the mapping.
