package cli

import (
	"bytes"
	"context"
	"io"
	"os"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/atomicfile"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
	"github.com/naman9271/Module-Evidence/internal/report"
)

type document struct {
	json  any
	raw   []byte
	lines []any
	table func(*report.Table)
}

func (d document) render(format string, color bool) ([]byte, error) {
	switch format {
	case "json":
		if d.raw != nil {
			return d.raw, nil
		}
		return evidence.Encode(d.json)
	case "jsonl":
		items := d.lines
		if items == nil {
			items = []any{d.json}
		}
		var out []byte
		for _, item := range items {
			line, err := jsonx.MarshalLine(item)
			if err != nil {
				return nil, err
			}
			out = append(out, line...)
		}
		return out, nil
	}
	var buf bytes.Buffer
	t := report.NewTable(&buf, color)
	d.table(t)
	return buf.Bytes(), t.Err()
}

func (a *App) emit(d document, o outputFlags, color bool) error {
	if o.out == "" {
		data, err := d.render(o.format, color)
		if err != nil {
			return err
		}
		_, err = a.Stdout.Write(data)
		return err
	}
	format := o.format
	if format == "" {
		format = "json"
	}
	data, err := d.render(format, false)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(o.out, data, o.force); err != nil {
		return err
	}
	a.progress("wrote %s (%s)", o.out, jsonx.Digest(data))
	return nil
}

const maxDocument = 256 << 20

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxDocument+1))
	if err == nil && len(data) > maxDocument {
		err = usagef("%s is larger than %d bytes", path, maxDocument)
	}
	return data, err
}

func isReport(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false, err
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	head := make([]byte, 1)
	if _, err := io.ReadFull(f, head); err != nil {
		return false, nil
	}
	return head[0] == '{', nil
}

func (a *App) loadEvidence(ctx context.Context, path string, verify *inspector.VerifyOptions) (inspector.EvidenceSet, error) {
	set := inspector.EvidenceSet{ReplayLevel: evidence.L0}
	single, err := isReport(path)
	if err != nil {
		return set, err
	}
	if single {
		data, err := readFile(path)
		if err != nil {
			return set, err
		}
		r, err := evidence.DecodeReport(data)
		if err != nil {
			return set, err
		}
		set.Digest = jsonx.Digest(data)
		set.Results = []*inspector.Result{{Report: r, Data: data, Digest: set.Digest}}
		return set, nil
	}
	results, manifest, digest, err := inspector.ReadBundle(path)
	if err != nil {
		return set, err
	}
	set.Results, set.Attempts, set.Digest = results, manifest.Attempts, digest
	if verify == nil {
		return set, nil
	}
	v, err := inspector.VerifyBundle(ctx, path, *verify)
	if err != nil {
		return set, err
	}
	if !v.Passed {
		return set, &inspector.TamperError{Problems: verificationProblems(v)}
	}
	set.ReplayLevel = v.AchievedLevel
	return set, nil
}

func verificationProblems(v *evidence.BundleVerification) []string {
	out := append([]string{}, v.Problems...)
	for _, r := range v.Reports {
		for _, p := range r.Problems {
			out = append(out, r.Module+": "+p)
		}
	}
	if len(out) == 0 {
		out = append(out, "replay did not reproduce the recorded claims")
	}
	return out
}
