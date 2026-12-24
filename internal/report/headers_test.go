package report

import (
	"testing"

	"github.com/naman9271/Module-Evidence/evidence"
)

func TestHeaderFilesUsesTheFullCount(t *testing.T) {
	one, many := 1, 1321
	for want, v := range map[string]evidence.ClaimValue{
		"1 source file declares":    {Count: &one, Files: make([]evidence.FileRef, 1)},
		"1321 source files declare": {Count: &many, Files: make([]evidence.FileRef, 500), Truncated: true},
		"2 source files declare":    {Files: make([]evidence.FileRef, 2)},
	} {
		if got := headerFiles(v); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
