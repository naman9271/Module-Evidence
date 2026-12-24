# Library consumer

A small program in its own Go module. It verifies a bundle, reads the claims and prints which licences were found in which files. It uses only the public packages and doesn't call the command.

```sh
go test ./...
go run . -bundle ../../testdata/bundles/full.bundle -config ../../testdata/bundles/config.yaml
```

The `replace` line in `go.mod` points at this checkout. In your own project, leave it out and require a released version.
