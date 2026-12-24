package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const maxGoEnvBytes = 16 << 20

var privacyVariables = []string{"GOPRIVATE", "GONOPROXY", "GONOSUMDB"}

func (c *Config) ApplyGoPrivacy(lookup func(string) string) error {
	values, err := goEnvFile(lookup)
	if err != nil {
		return fmt.Errorf("%w: GOPRIVATE could not be determined: %w", ErrInvalid, err)
	}
	for _, name := range privacyVariables {
		if v := lookup(name); v != "" {
			values[name] = v
		}
	}
	private := slices.Concat(split(values["GOPRIVATE"]), split(values["GONOPROXY"]))
	c.Network.PrivatePatterns = union(c.Network.PrivatePatterns, private)
	c.Network.NoSumDBPatterns = union(c.Network.NoSumDBPatterns, split(values["GONOSUMDB"]))
	return nil
}

func split(list string) []string {
	var out []string
	for p := range strings.SplitSeq(list, ",") {
		if p = strings.TrimSpace(p); p != "" && p != "none" {
			out = append(out, p)
		}
	}
	return out
}

func union(a, b []string) []string {
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}

func goEnvFile(lookup func(string) string) (map[string]string, error) {
	values := make(map[string]string)
	path := lookup("GOENV")
	if path == "off" {
		return values, nil
	}
	if path == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return values, nil
		}
		path = filepath.Join(dir, "go", "env")
	}
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return values, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxGoEnvBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxGoEnvBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxGoEnvBytes)
	}
	for line := range strings.Lines(string(data)) {
		if name, value, ok := strings.Cut(strings.TrimRight(line, "\r\n"), "="); ok && slices.Contains(privacyVariables, name) {
			values[name] = value
		}
	}
	return values, nil
}
