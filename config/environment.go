package config

import (
	"bufio"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var privacyVariables = []string{"GOPRIVATE", "GONOPROXY", "GONOSUMDB"}

func (c *Config) ApplyGoPrivacy(lookup func(string) string) {
	values := goEnvFile(lookup)
	for _, name := range privacyVariables {
		if v := lookup(name); v != "" {
			values[name] = v
		}
	}
	private := slices.Concat(split(values["GOPRIVATE"]), split(values["GONOPROXY"]))
	c.Network.PrivatePatterns = union(c.Network.PrivatePatterns, private)
	c.Network.NoSumDBPatterns = union(c.Network.NoSumDBPatterns, split(values["GONOSUMDB"]))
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

func goEnvFile(lookup func(string) string) map[string]string {
	values := make(map[string]string)
	path := lookup("GOENV")
	if path == "off" {
		return values
	}
	if path == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return values
		}
		path = filepath.Join(dir, "go", "env")
	}
	f, err := os.Open(path)
	if err != nil {
		return values
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if name, value, ok := strings.Cut(sc.Text(), "="); ok && slices.Contains(privacyVariables, name) {
			values[name] = value
		}
	}
	return values
}
