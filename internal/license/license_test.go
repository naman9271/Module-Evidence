package license

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/naman9271/Module-Evidence/internal/testkit/texts"
)

func TestClassify(t *testing.T) {
	for name, want := range map[string]Role{
		"LICENSE": RoleLicense, "license": RoleLicense, "LICENCE.md": RoleLicense, "UNLICENSE": RoleLicense, "LICENSE-APACHE": RoleLicense,
		"LICENSE.txt": RoleLicense, "MIT-LICENSE.txt": RoleLicense, "SQLITE-LICENSE": RoleLicense, "testify.LICENSE": RoleLicense, "foo.COPYING": RoleLicense, "COPYING": RoleLicense, "COPYING.LESSER": RoleLicense, "a/b/LICENSE": RoleLicense,
		"NOTICE": RoleNotice, "NOTICE.txt": RoleNotice, "THIRD_PARTY_NOTICES.md": RoleNotice, "COPYRIGHT": RoleCopyright, "AUTHORS": RoleAttribution,
		"CREDITS": RoleAttribution, "PATENTS": RolePatents,
		"license.go": "", "licenses.json": "", "notice.go": "", "README.md": "", "copying.c": "", "LICENSE.png": "", "licensecheck": "", "unlicensed.md": "", "checklicense": "", ".tool/check-license": "",
	} {
		c, ok := Classify(name)
		if ok != (want != "") || c.Role != want {
			t.Errorf("Classify(%q) = %q %v, want %q", name, c.Role, ok, want)
		}
		if ok && (c.Path != name || c.Rule == "") {
			t.Errorf("Classify(%q) = %+v", name, c)
		}
	}
}

func TestSortCandidatesPrefersTheRoot(t *testing.T) {
	list := []Candidate{{Path: "z/LICENSE"}, {Path: "a/b/LICENSE"}, {Path: "NOTICE"}, {Path: "LICENSE"}}
	SortCandidates(list)
	if list[0].Path != "LICENSE" || list[1].Path != "NOTICE" || list[2].Path != "a/b/LICENSE" {
		t.Errorf("%v", list)
	}
}

func TestT24Detect(t *testing.T) {
	cfg := DefaultConfig()
	for id, want := range map[string]string{"Apache-2.0": "Apache-2.0", "BSD-3-Clause": "BSD-3-Clause", "ISC": "ISC", "MPL-2.0": "MPL-2.0", "0BSD": "0BSD"} {
		d := Detect([]byte(texts.License(id)), cfg)
		if d.Determination != Detected || !slices.Contains(d.SPDX, want) {
			t.Errorf("%s: %+v", id, d)
		}
	}
	for _, text := range []string{"", "All rights reserved.", "\x00\x01\x02\xff"} {
		if d := Detect([]byte(text), cfg); d.Determination == Detected || len(d.SPDX) > 0 {
			t.Errorf("Detect(%q) = %+v", text, d)
		}
	}
	d := Detect([]byte(texts.MIT("A")), cfg)
	strict := cfg
	strict.MinCoverageBP = 10000
	if d.CoverageBP < 10000 && Detect([]byte(texts.MIT("A")), strict).Determination != Partial {
		t.Error("the coverage threshold has no effect")
	}
}

func TestT23ScanHeaders(t *testing.T) {
	text := "// SPDX-License-Identifier: MIT OR Apache-2.0\n" +
		"/* SPDX-License-Identifier: BSD-3-Clause */\n" +
		"# SPDX-License-Identifier: ISC\r\n" +
		"<!-- SPDX-License-Identifier: MIT -->\n" +
		"const s = \"SPDX-License-Identifier: GPL-3.0-only\"\n" +
		"// see SPDX-License-Identifier: GPL-3.0-only\n" +
		"// SPDX-License-Identifier:\n" +
		"// SPDX-License-Identifier: Made-Up\n" +
		"# SPDX-License-Identifier: ISC\n"
	var got []string
	headers, truncated := ScanHeaders([]byte(text))
	if truncated {
		t.Error("a short list was cut")
	}
	for _, h := range headers {
		if h.Valid {
			got = append(got, h.Expression)
		} else {
			got = append(got, "!"+h.Raw)
		}
	}
	if want := []string{"MIT OR Apache-2.0", "BSD-3-Clause", "ISC", "MIT", "!Made-Up"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestScanHeadersIsBounded(t *testing.T) {
	var many strings.Builder
	for i := range 10 * MaxFileHeaders {
		fmt.Fprintf(&many, "// SPDX-License-Identifier: x%d\n", i)
	}
	if headers, truncated := ScanHeaders([]byte(many.String())); len(headers) != MaxFileHeaders || !truncated || headers[0].Raw != "x0" {
		t.Errorf("%d headers, truncated %v", len(headers), truncated)
	}
	same := "// SPDX-License-Identifier: " + strings.Repeat("?", maxHeaderText)
	if headers, _ := ScanHeaders([]byte(same + "a\n" + same + "b\n")); len(headers) != 1 {
		t.Errorf("%d headers with the same recorded text", len(headers))
	}
	if got := string(WholeLines([]byte("a\nb"))) + "|" + string(WholeLines([]byte("ab"))); got != "a\n|" {
		t.Errorf("%q", got)
	}
}

func TestConfigSupport(t *testing.T) {
	c := DefaultConfig()
	if !c.Supported() {
		t.Fatal("the default configuration is not supported")
	}
	c.MaxCandidates = 7
	if !c.Supported() {
		t.Error("limits must not change support")
	}
	a, _ := DefaultConfig().Digest()
	b, _ := c.Digest()
	if a == b {
		t.Error("limits do not change the digest")
	}
	c.DetectorVersion = "v9.0.0"
	if c.Supported() {
		t.Error("another detector version is reported as supported")
	}
}

func FuzzScanHeaders(f *testing.F) {
	f.Add([]byte("// SPDX-License-Identifier: MIT\n"))
	f.Add([]byte("# SPDX-License-Identifier: (MIT OR ISC) AND x\r\n\xff"))
	f.Fuzz(func(t *testing.T, data []byte) {
		headers, _ := ScanHeaders(data)
		if len(headers) > MaxFileHeaders {
			t.Fatalf("%d headers", len(headers))
		}
		for _, h := range headers {
			if h.Raw == "" || len(h.Raw) > 512 {
				t.Fatalf("bad header %+v", h)
			}
		}
	})
}
