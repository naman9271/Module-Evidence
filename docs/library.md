# Go library

| Package | Use it to |
|---|---|
| `evidence` | Read and check documents, compute claim IDs |
| `inspector` | Collect evidence, read, write and verify bundles, compare, evaluate policy, enrich SBOMs |
| `config` | Load or build settings |
| `schema` | Get the JSON Schemas and validate documents |

Everything under `internal` can change at any time.

## Verify a bundle and read it

```go
cfg := config.Default()
result, err := inspector.VerifyBundle(ctx, "project.bundle", inspector.VerifyOptions{Config: cfg, Replay: true})
if err != nil {
	return err
}
if !result.Passed {
	return errors.New(strings.Join(result.Problems, "; "))
}
reports, manifest, digest, err := inspector.ReadBundle("project.bundle")
```

`VerifyBundle` returns an error if the bundle can't be read at all. A bundle that can be read but doesn't hold up gives `Passed: false` with `Problems`. Check both. Also compare `result.AchievedLevel` with the level you need, since a minimal bundle passes at L0.

[examples/library-consumer](../examples/library-consumer/README.md) is a complete program in its own module.

## Collect evidence

```go
i, err := inspector.New(ctx, inspector.Options{Config: config.Strict(), CacheDir: dir})
if err != nil {
	return err
}
defer i.Close()
res, err := i.Inspect(ctx, inspector.Request{Path: "golang.org/x/mod", Version: "v0.22.0"})
if err != nil {
	return err
}
if res.IntegrityFailure() {
	return errors.New("hashes do not match")
}
if res.Report.Run.Completion != evidence.Complete {
	log.Print("missing: ", res.Report.Run.IncompleteCause)
}
```

## Rules

**Errors.** An error means that there is no report: wrong input, a cancelled context, a cache problem. A server that is down or a hash that doesn't match gives a report that says so. Use `errors.Is` with `ErrInvalidModule`, `ErrInvalidInventory`, `ErrBundleInvalid` and the others listed by `go doc`.

**Context.** Cancelling the context stops downloads, zip reading and batches. Matching a single licence file can't be interrupted. Its input is limited by `max_file_bytes`.

**Network.** Only `Inspect` and `InspectAll` use the network, and only the hosts in the configuration. `Options.Offline` turns it off. The library doesn't read `GOPRIVATE` by itself. Call `cfg.ApplyGoPrivacy(os.Getenv)` if you want that, and stop if it returns an error.

**Concurrency.** An `Inspector` can be used from several goroutines. `InspectAll` has its own workers.

**Ownership.** Reports belong to you. Don't change one that you have shared. Changing a claim makes its ID wrong, and `Validate` notices.

**Files.** A `Result` doesn't keep files open. Files in the cache belong to the cache. Call `WriteBundle` before `Close`.

**First use.** The licence matcher builds its tables on first use, which takes about a second per process.

**Trust.** Nothing the library returns is a statement about safety or licence compliance. See the [trust model](trust-model.md).

## Stability

Before 1.0, names can change in a minor version. The changelog lists it. Documents that were written stay readable according to the [schema rules](evidence-format/README.md#versions).
