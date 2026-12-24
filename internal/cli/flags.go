package cli

import (
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/internal/store"
)

var errHelp = errors.New("help requested")

type list []string

func (l *list) String() string { return strings.Join(*l, ",") }

func (l *list) Set(s string) error {
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*l = append(*l, part)
		}
	}
	return nil
}

type flags struct {
	*flag.FlagSet
	arguments string
}

func (a *App) flags(name, arguments string) *flags {
	f := &flags{FlagSet: flag.NewFlagSet(name, flag.ContinueOnError), arguments: arguments}
	f.SetOutput(a.Stderr)
	f.Usage = func() {
		fmt.Fprintf(f.Output(), "Usage: moduleevidence %s\n\nFlags:\n", strings.TrimSpace(name+" "+arguments))
		f.PrintDefaults()
	}
	return f
}

func (f *flags) parse(args []string, positionals int) ([]string, error) {
	var out []string
	for {
		if err := f.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, errHelp
			}
			return nil, usageError{err}
		}
		rest := f.Args()
		if len(rest) == 0 {
			break
		}
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" {
			out = append(out, rest...)
			break
		}
		out = append(out, rest[0])
		args = rest[1:]
	}
	if len(out) != positionals {
		want := f.arguments
		if want == "" {
			want = "no arguments"
		}
		return nil, usagef("expected %s, got %d arguments; run with -h for help", want, len(out))
	}
	return out, nil
}

func (f *flags) set() map[string]bool {
	out := make(map[string]bool)
	f.Visit(func(x *flag.Flag) { out[x.Name] = true })
	return out
}

type outputFlags struct {
	format string
	out    string
	force  bool
}

func (o *outputFlags) register(f *flags, what string) {
	f.StringVar(&o.format, "format", "", "output format: table, json or jsonl")
	f.StringVar(&o.out, "out", "", what)
	f.BoolVar(&o.force, "force", false, "replace an existing output file")
}

func (o *outputFlags) check() error {
	if !slices.Contains([]string{"", "table", "json", "jsonl"}, o.format) {
		return usagef("unknown format %q, want table, json or jsonl", o.format)
	}
	return o.checkTarget(o.out)
}

func (o *outputFlags) checkTarget(path string) error {
	if path == "" || o.force {
		return nil
	}
	if _, err := os.Lstat(path); err == nil {
		return usagef("%s already exists; use --force to replace it", path)
	}
	return nil
}

type collectFlags struct {
	config    string
	strict    bool
	offline   bool
	proxy     string
	allow     list
	local     list
	private   list
	maxBytes  int64
	timeout   time.Duration
	workers   int
	depsDev   bool
	lifecycle bool
	proof     bool
	cacheDir  string
	noCache   bool
	noColor   bool
}

func (c *collectFlags) register(f *flags) {
	f.StringVar(&c.config, "config", "", "configuration and policy `file` (YAML)")
	f.BoolVar(&c.strict, "strict", false, "apply the built-in strict-integrity-v1 policy: hashes must match the authenticated checksum log")
	f.BoolVar(&c.offline, "offline", false, "make no network requests of any kind")
	f.StringVar(&c.proxy, "proxy", "", "Go module proxy `URL`; its host becomes an allowed host")
	f.Var(&c.allow, "allow-host", "allow requests to this `host`; repeatable")
	f.Var(&c.local, "allow-local-host", "allow plain HTTP and private addresses for this `host:port`; for local mirrors and tests")
	f.Var(&c.private, "private", "module path `pattern` that must never be sent to a public service; repeatable")
	f.Int64Var(&c.maxBytes, "max-bytes", 0, "largest module zip to download, in `bytes`")
	f.DurationVar(&c.timeout, "timeout", 0, "time limit for each request, for example 45s")
	f.IntVar(&c.workers, "workers", 0, "modules collected at the same time")
	f.BoolVar(&c.depsDev, "depsdev", false, "also read version metadata from deps.dev")
	f.BoolVar(&c.lifecycle, "lifecycle", false, "also record retraction and deprecation as seen now")
	f.BoolVar(&c.proof, "sumdb-proof", false, "experimental: keep the checksum log proof for offline checking")
	f.StringVar(&c.cacheDir, "cache-dir", "", "cache `directory` (default: the user cache directory)")
	f.BoolVar(&c.noCache, "no-cache", false, "use a temporary cache that is removed afterwards")
	f.BoolVar(&c.noColor, "no-color", false, "plain output without terminal styling")
}

func (a *App) config(c *collectFlags, set map[string]bool) (config.Config, error) {
	cfg := config.Default()
	if c.config != "" {
		var err error
		if cfg, err = config.Load(c.config); err != nil {
			return cfg, err
		}
	}
	if c.strict {
		cfg = cfg.WithStrictIntegrity()
	}
	n := &cfg.Network
	if c.proxy != "" {
		n.ProxyURL = c.proxy
		host, err := config.HostOf(c.proxy)
		if err != nil {
			return cfg, usageError{err}
		}
		n.AllowedHosts = append(n.AllowedHosts, host)
	}
	n.AllowedHosts = append(n.AllowedHosts, c.allow...)
	n.LocalHosts = append(n.LocalHosts, c.local...)
	n.PrivatePatterns = append(n.PrivatePatterns, c.private...)
	if set["max-bytes"] {
		cfg.Limits.MaxZipBytes = c.maxBytes
	}
	if set["timeout"] {
		seconds := int(math.Ceil(c.timeout.Seconds()))
		n.TimeoutSeconds, n.ArchiveTimeoutSeconds = seconds, seconds
	}
	if set["workers"] {
		n.Workers = c.workers
	}
	for name, target := range map[string]struct{ from, to *bool }{
		"depsdev": {&c.depsDev, &cfg.Sources.DepsDev}, "lifecycle": {&c.lifecycle, &cfg.Sources.Lifecycle}, "sumdb-proof": {&c.proof, &cfg.Sources.SumDBProof},
	} {
		if set[name] {
			*target.to = *target.from
		}
	}
	if err := cfg.ApplyGoPrivacy(a.Getenv); err != nil {
		return cfg, err
	}
	return cfg, cfg.Validate()
}

func (a *App) cachePath(dir string, disabled bool) (string, error) {
	switch {
	case disabled && dir != "":
		return "", usagef("--no-cache and --cache-dir cannot be used together")
	case disabled:
		return "", nil
	case dir != "":
		return dir, nil
	}
	if env := a.Getenv("MODULEEVIDENCE_CACHE"); env != "" {
		return env, nil
	}
	return store.DefaultDir()
}

func (a *App) useColor(disabled bool) bool {
	return a.Color && !disabled && a.Getenv("NO_COLOR") == "" && a.Getenv("TERM") != "dumb"
}
