package main

import (
	"bytes"
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/dataset"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "evaluate:", err)
		os.Exit(1)
	}
}

type tally map[string]int

func run(args []string, w io.Writer) error {
	f := flag.NewFlagSet("evaluate", flag.ContinueOnError)
	labels := f.String("labels", "", "file with expected licence observations")
	bundle := f.String("bundle", "", "evidence bundle to measure byte coverage on")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 1 {
		return errors.New("usage: evaluate [-labels file] [-bundle file] dataset-directory")
	}
	dir := f.Arg(0)
	m, err := dataset.Validate(dir)
	if err != nil {
		return err
	}
	records, err := decode(filepath.Join(dir, dataset.RecordsFile), evidence.DecodeDatasetRecord)
	if err != nil {
		return err
	}
	claims, err := decode(filepath.Join(dir, dataset.ClaimsFile), evidence.DecodeDatasetClaim)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "%s %s, captured %s to %s\n", m.Name, m.Version, m.CapturedFrom.Format("2006-01-02 15:04"), m.CapturedTo.Format("2006-01-02 15:04 MST"))
	coverage(w, records)
	comparisons(w, records)
	fmt.Fprintf(w, "\nEvidence\n")
	ratio(w, "claims whose evidence digests all appear in the record", m.Quality.ClaimsWithResolvableEvidence, len(claims))
	if *bundle != "" {
		if err := byteCoverage(w, *bundle); err != nil {
			return err
		}
	}
	observations(w, claims)
	if *labels != "" {
		return agreement(w, *labels, claims)
	}
	return nil
}

func decode[T any](path string, one func([]byte) (*T, error)) ([]*T, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []*T
	for line := range bytes.Lines(data) {
		v, err := one(bytes.TrimRight(line, "\n"))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, v)
	}
	return out, nil
}

func ratio(w io.Writer, name string, n, of int) {
	if of == 0 {
		fmt.Fprintf(w, "  %s: none to measure\n", name)
		return
	}
	fmt.Fprintf(w, "  %s: %d of %d (%.1f%%)\n", name, n, of, 100*float64(n)/float64(of))
}

func counts(w io.Writer, t tally) {
	keys := slices.SortedFunc(maps.Keys(t), func(a, b string) int { return cmp.Or(t[b]-t[a], strings.Compare(a, b)) })
	for _, k := range keys {
		fmt.Fprintf(w, "  %s: %d\n", k, t[k])
	}
}

func coverage(w io.Writer, records []*evidence.DatasetRecord) {
	complete := 0
	reasons, limits := tally{}, tally{}
	for _, r := range records {
		if r.Status == evidence.Complete {
			complete++
		} else {
			reasons[fmt.Sprintf("%s, %s", r.Status, r.Reason)]++
		}
		for _, l := range r.Limitations {
			limits[l]++
		}
	}
	fmt.Fprintf(w, "\nCoverage\n")
	ratio(w, "complete records", complete, len(records))
	counts(w, reasons)
	fmt.Fprintf(w, "\nLimitations (records)\n")
	counts(w, limits)
}

func comparisons(w io.Writer, records []*evidence.DatasetRecord) {
	table := map[string]tally{}
	same, scoped, modules := 0, 0, map[string]bool{}
	for _, r := range records {
		for _, c := range r.Comparisons {
			if table[c.Topic] == nil {
				table[c.Topic] = tally{}
			}
			table[c.Topic][string(c.Status)]++
			if c.Topic == "license" && c.Status == evidence.ScopeDifference {
				scoped++
				if strings.Contains(c.Rationale, "identifier sets are the same") {
					same++
				}
			}
			if c.Status == evidence.Disagreement {
				modules[r.Module.String()] = true
			}
		}
	}
	for _, topic := range slices.Sorted(maps.Keys(table)) {
		t := table[topic]
		fmt.Fprintf(w, "\nComparisons about %s\n", topic)
		counts(w, t)
		ratio(w, "disagreements among comparable pairs of the same scope", t[string(evidence.Disagreement)], t[string(evidence.Disagreement)]+t[string(evidence.Agreement)])
	}
	ratio(w, "licence scope differences with equal identifier sets", same, scoped)
	for _, name := range slices.Sorted(maps.Keys(modules)) {
		fmt.Fprintf(w, "  disagreement in %s\n", name)
	}
}

func byteCoverage(w io.Writer, path string) error {
	results, manifest, _, err := inspector.ReadBundle(path)
	if err != nil {
		return err
	}
	included := map[string]bool{}
	for _, b := range manifest.Blobs {
		included[b.Digest] = b.Embedded
	}
	full, total := 0, 0
	for _, r := range results {
		for _, c := range r.Report.Claims {
			total++
			if !slices.ContainsFunc(c.Evidence, func(d string) bool { return !included[d] }) {
				full++
			}
		}
	}
	ratio(w, "claims whose evidence bytes are all in the bundle", full, total)
	return nil
}

func observations(w io.Writer, claims []*evidence.DatasetClaim) {
	predicates, detections := tally{}, tally{}
	withFile := map[string]bool{}
	for _, c := range claims {
		predicates[string(c.Claim.Predicate)]++
		if c.Claim.Predicate == evidence.PredicateLicenseDetected {
			detections[c.Claim.Value.Determination]++
			withFile[c.Claim.Subject] = true
		}
	}
	fmt.Fprintf(w, "\nClaims\n")
	counts(w, predicates)
	fmt.Fprintf(w, "\nLicence texts\n")
	counts(w, detections)
	fmt.Fprintf(w, "  modules with at least one: %d\n", len(withFile))
}

type labelSet struct {
	PreparedBy string `json:"prepared_by"`
	ReviewedBy string `json:"reviewed_by"`
	Labels     []struct {
		Path        string   `json:"path"`
		Version     string   `json:"version"`
		File        string   `json:"file"`
		SHA256      string   `json:"sha256"`
		Identifiers []string `json:"identifiers"`
		Uncertain   bool     `json:"uncertain"`
	} `json:"labels"`
}

func agreement(w io.Writer, path string, claims []*evidence.DatasetClaim) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var set labelSet
	if err := jsonx.DecodeStrict(data, jsonx.DefaultLimits, &set); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	type key struct{ path, version, file string }
	found := map[key]*evidence.DatasetClaim{}
	for _, c := range claims {
		if c.Claim.Predicate == evidence.PredicateLicenseDetected {
			found[key{c.Module.Path, c.Module.Version, c.Claim.Scope.Path}] = c
		}
	}
	agree, certain, uncertain := 0, 0, 0
	var notes []string
	for _, l := range set.Labels {
		k := key{l.Path, l.Version, l.File}
		c := found[k]
		delete(found, k)
		if l.Uncertain {
			uncertain++
			continue
		}
		certain++
		var got []string
		if c != nil {
			if !slices.Contains(c.Claim.Evidence, l.SHA256) {
				return fmt.Errorf("%s@%s %s: the label describes other bytes", l.Path, l.Version, l.File)
			}
			got = c.Claim.Value.SPDXCandidates
		}
		if want := slices.Sorted(slices.Values(l.Identifiers)); slices.Equal(got, want) {
			agree++
		} else {
			notes = append(notes, fmt.Sprintf("%s@%s %s: label %v, detector %v", l.Path, l.Version, l.File, want, got))
		}
	}
	fmt.Fprintf(w, "\nDetector against labels (prepared by %s, reviewed by %s)\n", set.PreparedBy, cmp.Or(set.ReviewedBy, "nobody yet"))
	ratio(w, "files where the identifiers agree", agree, certain)
	fmt.Fprintf(w, "  files with an uncertain label, left out: %d\n  detected files without a label: %d\n", uncertain, len(found))
	for _, n := range notes {
		fmt.Fprintf(w, "  %s\n", n)
	}
	return nil
}
