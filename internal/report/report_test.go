package report_test

import (
	"bytes"
	"strings"
	"testing"
	"unicode"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/report"
	"github.com/naman9271/Module-Evidence/internal/testkit/capture"
)

func TestT38Safe(t *testing.T) {
	for in, want := range map[string]string{
		"plain text":         "plain text",
		"Zoë 日本":             "Zoë 日本",
		"\x1b[31mred\x1b[0m": `\x1b[31mred\x1b[0m`,
		"a\nb\tc\r":          `a\x0ab\x09c\x0d`,
		"\x7f":               `\x7f`,
		"\u009b31m":          `\u009b31m`,
		"left\u202eright":    `left\u202eright`,
		"zero\u200bwidth":    `zero\u200bwidth`,
		"bad\xffbyte":        `bad\xffbyte`,
	} {
		if got := report.Safe(in); got != want {
			t.Errorf("Safe(%q) = %q, want %q", in, got, want)
		}
	}
	if got := report.Safe(strings.Repeat("a", 5000)); len(got) != 2003 {
		t.Errorf("%d bytes", len(got))
	}
}

func FuzzT38Safe(f *testing.F) {
	f.Add("\x1b]0;title\x07")
	f.Fuzz(func(t *testing.T, s string) {
		for _, r := range report.Safe(s) {
			if !unicode.IsPrint(r) {
				t.Fatalf("%U survived", r)
			}
		}
	})
}

func clean(t *testing.T, out string) {
	t.Helper()
	for _, r := range out {
		if r != '\n' && !unicode.IsPrint(r) {
			t.Fatalf("output contains %U", r)
		}
	}
}

func TestT38ReportWithControlCharacters(t *testing.T) {
	res := capture.Fixture(t, "control-characters")
	var buf bytes.Buffer
	table := report.NewTable(&buf, false)
	table.Module(res.Report, res.Digest)
	table.Batch([]*evidence.Report{res.Report}, []evidence.Attempt{{Path: "example.org/\x1b[2J", Version: "v1.0.0", Status: evidence.Incomplete, Reason: "\x1b[31m"}})
	if table.Err() != nil {
		t.Fatal(table.Err())
	}
	clean(t, buf.String())
}

func TestTables(t *testing.T) {
	a, b := capture.Fixture(t, "root-mit"), capture.Fixture(t, "no-license")
	set := inspector.EvidenceSet{Results: []*inspector.Result{a, b}}
	p, err := inspector.EvaluatePolicy(set, config.Default(), inspector.PolicyOptions{Now: capture.Now})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inspector.ReadInventory(strings.NewReader(`{"Path":"example.org/a","Version":"v1.0.0","Replace":{"Path":"./a"}}`), inspector.InventoryOptions{Now: capture.Now})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		draw func(*report.Table)
		want []string
	}{
		"module":    {func(t *report.Table) { t.Module(a.Report, a.Digest) }, []string{a.Report.Module.String(), "LICENSE: MIT (detected, file scope)"}},
		"unknown":   {func(t *report.Table) { t.Module(b.Report, b.Digest) }, []string{"this says nothing about which terms apply"}},
		"policy":    {func(t *report.Table) { t.Policy(p) }, []string{"license.unknown"}},
		"diff":      {func(t *report.Table) { t.Diff(inspector.Diff(set, inspector.EvidenceSet{})) }, []string{b.Report.Module.String()}},
		"inventory": {func(t *report.Table) { t.Inventory(inv) }, []string{"example.org/a"}},
		"verification": {func(t *report.Table) {
			t.Verification(&evidence.BundleVerification{Passed: false, Problems: []string{"file is missing"}, AchievedLevel: evidence.LevelNone})
		}, []string{"file is missing"}},
	} {
		var plain, styled bytes.Buffer
		c.draw(report.NewTable(&plain, false))
		c.draw(report.NewTable(&styled, true))
		clean(t, plain.String())
		for _, w := range c.want {
			if !strings.Contains(plain.String(), w) {
				t.Errorf("%s lacks %q:\n%s", name, w, plain.String())
			}
		}
		if strings.Contains(strings.ToLower(plain.String()), "compliant") {
			t.Errorf("%s claims compliance", name)
		}
		if styled.Len() < plain.Len() {
			t.Errorf("%s: styled output loses text", name)
		}
	}
}
