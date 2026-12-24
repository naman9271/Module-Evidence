package gosum

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
)

const maxBytes = 64 << 20

var ErrMalformed = errors.New("malformed go.sum")

type Pins struct {
	Zip []string
	Mod []string
}

type Baseline struct {
	Digest  string
	Ignored int
	pins    map[identity.Ref]*Pins
}

func Load(path string) (*Baseline, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrMalformed, maxBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

func Parse(data []byte) (*Baseline, error) {
	b := &Baseline{Digest: jsonx.Digest(data), pins: make(map[identity.Ref]*Pins)}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 3 {
			return nil, fmt.Errorf("%w: line %d has %d fields, want 3", ErrMalformed, n, len(fields))
		}
		version, isMod := strings.CutSuffix(fields[1], "/go.mod")
		ref, err := identity.New(fields[0], version)
		if err != nil {
			b.Ignored++
			continue
		}
		if strings.HasPrefix(fields[2], "h1:") && !ValidH1(fields[2]) {
			return nil, fmt.Errorf("%w: line %d has an invalid h1 value", ErrMalformed, n)
		}
		p := b.pins[ref]
		if p == nil {
			p = new(Pins)
			b.pins[ref] = p
		}
		if isMod {
			p.Mod = appendUnique(p.Mod, fields[2])
		} else {
			p.Zip = appendUnique(p.Zip, fields[2])
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return b, nil
}

func ValidH1(s string) bool {
	enc, ok := strings.CutPrefix(s, "h1:")
	if !ok {
		return false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(enc)
	return err == nil && len(raw) == 32
}

func appendUnique(list []string, s string) []string {
	for _, have := range list {
		if have == s {
			return list
		}
	}
	return append(list, s)
}

func (b *Baseline) Lookup(ref identity.Ref) Pins {
	if p := b.pins[ref]; p != nil {
		return *p
	}
	return Pins{}
}

func (b *Baseline) Refs() []identity.Ref {
	out := make([]identity.Ref, 0, len(b.pins))
	for r := range b.pins {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Version < out[j].Version
	})
	return out
}

type Verdict string

const (
	Match      Verdict = "match"
	Mismatch   Verdict = "mismatch"
	NoBaseline Verdict = "no_baseline"
)

func Compare(pins []string, actual string) (Verdict, string) {
	var known []string
	for _, p := range pins {
		if strings.HasPrefix(p, "h1:") {
			known = append(known, p)
		}
	}
	if len(known) == 0 {
		return NoBaseline, ""
	}
	for _, p := range known {
		if p != actual {
			return Mismatch, p
		}
	}
	return Match, actual
}
