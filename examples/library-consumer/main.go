package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
)

func main() {
	path := flag.String("bundle", "../../testdata/bundles/full.bundle", "evidence bundle to read")
	rules := flag.String("config", "../../testdata/bundles/config.yaml", "configuration with limits and trusted log keys")
	flag.Parse()
	if err := run(context.Background(), os.Stdout, *path, *rules); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, w io.Writer, path, rules string) error {
	cfg, err := config.Load(rules)
	if err != nil {
		return err
	}
	result, err := inspector.VerifyBundle(ctx, path, inspector.VerifyOptions{Config: cfg, Replay: true})
	if err != nil {
		return err
	}
	if !result.Passed {
		return fmt.Errorf("bundle failed verification: %s", strings.Join(result.Problems, "; "))
	}
	fmt.Fprintf(w, "bundle verified at level %s without network access\n", result.AchievedLevel)
	reports, _, _, err := inspector.ReadBundle(path)
	if err != nil {
		return err
	}
	for _, r := range reports {
		fmt.Fprintf(w, "%s\n", r.Report.Module)
		for _, line := range licenseFacts(r.Report) {
			fmt.Fprintf(w, "  %s\n", line)
		}
	}
	return nil
}

func licenseFacts(r *evidence.Report) []string {
	var out []string
	for _, c := range r.Claims {
		switch c.Predicate {
		case evidence.PredicateLicenseDetected:
			out = append(out, fmt.Sprintf("file %s: text detected as %s", c.Scope.Path, orUnknown(c.Value.SPDXCandidates)))
		case evidence.PredicateLicenseAsserted:
			out = append(out, fmt.Sprintf("%s says %s for the whole module version", c.Source.ID, orUnknown(c.Value.SPDXCandidates)))
		}
	}
	for _, c := range r.Comparisons {
		if c.Topic == "license" && c.Status != evidence.Agreement {
			out = append(out, fmt.Sprintf("%s: %s", c.Status, c.Rationale))
		}
	}
	slices.Sort(out)
	return out
}

func orUnknown(ids []string) string {
	if len(ids) == 0 {
		return "unknown"
	}
	return strings.Join(ids, ", ")
}
