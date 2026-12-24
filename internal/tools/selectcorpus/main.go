package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/modfile"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/identity"
)

const maxMod = 4 << 20

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "selectcorpus:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	sources := flag.String("sources", "", "file with one source module@version per line")
	seed := flag.String("seed", "", "text mixed into the ordering hash")
	count := flag.Int("count", 300, "number of module versions to select")
	name := flag.String("name", "", "corpus name")
	version := flag.String("version", "", "corpus version")
	exclude := flag.String("exclude", "", "corpus file whose modules are left out")
	flag.Parse()
	refs, err := readSources(*sources)
	if err != nil {
		return err
	}
	population, err := collect(ctx, refs)
	if err != nil {
		return err
	}
	left := ""
	if *exclude != "" {
		left = " Module versions listed in " + filepath.Base(*exclude) + " are left out of the population."
		if population, err = without(population, *exclude); err != nil {
			return err
		}
	}
	chosen, digest := pick(population, *seed, *count)
	c := evidence.Corpus{
		SchemaVersion: evidence.SchemaVersion, Kind: evidence.KindCorpus, Name: *name, Version: *version,
		SelectionMethod: fmt.Sprintf("Uniform sample without replacement of %d from a population of %d module versions: the union of the require directives in the go.mod files of %s. The population is ordered by SHA-256 of %q, a NUL byte and module@version, and the first %d are taken. SHA-256 of the sorted population: %s.%s",
			len(chosen), len(population), join(refs), *seed, len(chosen), digest, left),
	}
	for _, ref := range chosen {
		c.Modules = append(c.Modules, evidence.CorpusModule{Path: ref.Path, Version: ref.Version, Stratum: "sampled"})
	}
	data, err := evidence.Encode(c)
	if err != nil {
		return err
	}
	if _, err := evidence.DecodeCorpus(data); err != nil {
		return err
	}
	_, err = os.Stdout.Write(data)
	return err
}

func join(refs []identity.Ref) string {
	out := make([]string, len(refs))
	for i, r := range refs {
		out[i] = r.String()
	}
	return strings.Join(out, ", ")
}

func readSources(path string) ([]identity.Ref, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []identity.Ref
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ref, err := identity.Parse(line)
		if err != nil {
			return nil, err
		}
		out = append(out, ref)
	}
	return out, sc.Err()
}

func collect(ctx context.Context, refs []identity.Ref) ([]identity.Ref, error) {
	seen := make(map[identity.Ref]bool)
	for _, ref := range refs {
		data, err := fetchMod(ctx, ref)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", ref, err)
		}
		f, err := modfile.ParseLax("go.mod", data, nil)
		if err != nil {
			return nil, err
		}
		n := 0
		for _, r := range f.Require {
			if item, err := identity.New(r.Mod.Path, r.Mod.Version); err == nil && !seen[item] {
				seen[item] = true
				n++
			}
		}
		fmt.Fprintf(os.Stderr, "%s: %d requirements, %d new\n", ref, len(f.Require), n)
	}
	out := make([]identity.Ref, 0, len(seen))
	for ref := range seen {
		out = append(out, ref)
	}
	slices.SortFunc(out, func(a, b identity.Ref) int { return strings.Compare(a.String(), b.String()) })
	return out, nil
}

func fetchMod(ctx context.Context, ref identity.Ref) ([]byte, error) {
	path, version, err := ref.Escaped()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, config.DefaultProxy+"/"+path+"/@v/"+version+".mod", nil)
	if err != nil {
		return nil, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxy answered %s", res.Status)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxMod+1))
	if err == nil && len(data) > maxMod {
		err = fmt.Errorf("go.mod is larger than %d bytes", maxMod)
	}
	return data, err
}

func without(population []identity.Ref, path string) ([]identity.Ref, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := evidence.DecodeCorpus(data)
	if err != nil {
		return nil, err
	}
	skip := make(map[identity.Ref]bool)
	for _, m := range c.Modules {
		skip[identity.Ref{Path: m.Path, Version: m.Version}] = true
	}
	return slices.DeleteFunc(population, func(r identity.Ref) bool { return skip[r] }), nil
}

func pick(population []identity.Ref, seed string, count int) ([]identity.Ref, string) {
	all := sha256.New()
	keys := make(map[identity.Ref]string)
	for _, r := range population {
		fmt.Fprintln(all, r.String())
		sum := sha256.Sum256([]byte(seed + "\x00" + r.String()))
		keys[r] = hex.EncodeToString(sum[:])
	}
	ordered := slices.Clone(population)
	slices.SortFunc(ordered, func(a, b identity.Ref) int { return strings.Compare(keys[a], keys[b]) })
	ordered = ordered[:min(count, len(ordered))]
	slices.SortFunc(ordered, func(a, b identity.Ref) int { return strings.Compare(a.String(), b.String()) })
	return ordered, "sha256:" + hex.EncodeToString(all.Sum(nil))
}
