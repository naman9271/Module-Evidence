package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/dataset"
	"github.com/naman9271/Module-Evidence/internal/egress"
	"github.com/naman9271/Module-Evidence/internal/report"
	"github.com/naman9271/Module-Evidence/internal/store"
)

const (
	ExitOK         = 0
	ExitInternal   = 1
	ExitUsage      = 2
	ExitPolicy     = 3
	ExitIntegrity  = 4
	ExitIncomplete = 5
	ExitInterrupt  = 130
	ExitTerminated = 143
)

type App struct {
	Stdout io.Writer
	Stderr io.Writer
	Stdin  io.Reader
	Getenv func(string) string
	Now    func() time.Time
	Color  bool
	Tune   func(*inspector.Options)
}

type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

func usagef(format string, args ...any) error {
	return usageError{fmt.Errorf(format, args...)}
}

type command struct {
	name    string
	summary string
	run     func(*App, context.Context, []string) (int, error)
}

func commands() []command {
	return []command{
		{"inspect", "collect evidence for one exact module version", (*App).inspect},
		{"verify", "check an evidence bundle and optionally replay it", (*App).verify},
		{"inventory", "import the output of go list -m -json all", (*App).inventory},
		{"collect", "collect evidence for every module in an inventory or corpus", (*App).collect},
		{"diff", "compare two evidence files", (*App).diff},
		{"policy", "evaluate a policy: policy check", (*App).policy},
		{"enrich", "attach evidence to an existing CycloneDX or SPDX file", (*App).enrich},
		{"dataset", "build or validate a public dataset: dataset build, dataset validate", (*App).dataset},
		{"cache", "manage the local cache: cache status, gc, pin, unpin", (*App).cache},
		{"schema", "print a published JSON Schema", (*App).schema},
		{"version", "print version information", (*App).version},
	}
}

func (a *App) Run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		a.usage(a.Stderr)
		return ExitUsage
	}
	switch args[0] {
	case "help", "-h", "-help", "--help":
		a.usage(a.Stdout)
		return ExitOK
	}
	for _, c := range commands() {
		if c.name != args[0] {
			continue
		}
		code, err := c.run(a, ctx, args[1:])
		if errors.Is(err, errHelp) {
			return ExitOK
		}
		if err != nil {
			fmt.Fprintf(a.Stderr, "moduleevidence %s: %s\n", c.name, report.Safe(err.Error()))
			return classify(err)
		}
		return code
	}
	fmt.Fprintf(a.Stderr, "moduleevidence: unknown command %q\n", args[0])
	a.usage(a.Stderr)
	return ExitUsage
}

func (a *App) usage(w io.Writer) {
	fmt.Fprint(w, "moduleevidence records and checks evidence about exact Go module versions.\n\nUsage:\n  moduleevidence <command> [flags] [arguments]\n\nCommands:\n")
	for _, c := range commands() {
		fmt.Fprintf(w, "  %-10s %s\n", c.name, c.summary)
	}
	fmt.Fprint(w, "\nExit codes:\n  0 success   1 internal error   2 usage or configuration   3 policy violation\n  4 integrity failure or invalid evidence   5 collection incomplete\n\nRun moduleevidence <command> -h for the flags of a command.\n")
}

func classify(err error) int {
	var usage usageError
	switch {
	case errors.As(err, &usage),
		errors.Is(err, config.ErrInvalid),
		errors.Is(err, inspector.ErrInvalidModule),
		errors.Is(err, inspector.ErrInvalidInventory),
		errors.Is(err, inspector.ErrUnsupportedBOM),
		errors.Is(err, inspector.ErrSignedBOM),
		errors.Is(err, egress.ErrPrivate),
		errors.Is(err, dataset.ErrRights),
		errors.Is(err, dataset.ErrMissing),
		errors.Is(err, store.ErrNotStore),
		errors.Is(err, os.ErrExist),
		errors.Is(err, os.ErrNotExist):
		return ExitUsage
	case errors.Is(err, inspector.ErrBundleTampered),
		errors.Is(err, inspector.ErrBundleInvalid),
		errors.Is(err, inspector.ErrBundleLimit),
		errors.Is(err, evidence.ErrInvalidDocument),
		errors.Is(err, evidence.ErrUnsupportedSchema),
		errors.Is(err, dataset.ErrInvalid):
		return ExitIntegrity
	}
	return ExitInternal
}

type verdict struct {
	integrity  bool
	internal   bool
	incomplete bool
	policy     bool
}

func (v verdict) code() int {
	switch {
	case v.integrity:
		return ExitIntegrity
	case v.internal:
		return ExitInternal
	case v.incomplete:
		return ExitIncomplete
	case v.policy:
		return ExitPolicy
	}
	return ExitOK
}

func (v *verdict) addPolicy(p *evidence.PolicyResult) {
	v.integrity = v.integrity || p.IntegrityFailure
	v.incomplete = v.incomplete || p.Incomplete
	v.policy = v.policy || p.Outcome == evidence.PolicyFail
}

func (a *App) progress(format string, args ...any) {
	for i := range args {
		if s, ok := args[i].(string); ok {
			args[i] = report.Safe(s)
		}
	}
	fmt.Fprintf(a.Stderr, format+"\n", args...)
}
