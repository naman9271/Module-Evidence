package inspector_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/testkit/capture"
)

func TestLivePublicServices(t *testing.T) {
	if os.Getenv("MODULEEVIDENCE_LIVE") == "" {
		t.Skip("set MODULEEVIDENCE_LIVE=1 to contact the public Go services")
	}
	cfg := config.Strict()
	cfg.Sources = config.Sources{SumDB: true, SumDBProof: true, DepsDev: true, Lifecycle: true}
	i := capture.Inspector(t, cfg, func(o *inspector.Options) { o.Now, o.RetryBackoff = nil, time.Second })
	for name, want := range map[string][2]string{
		"golang.org/x/mod@v0.22.0":          {"h1:D4nJWe9zXqHOmWqj4VMOJhvzj7bEZg4wEYa759z1pH4=", "h1:6SkKJ3Xj0I0BrPOZoBy3bdMptDDU9oJrpohJ3eWZ1fY="},
		"github.com/BurntSushi/toml@v1.4.0": {"h1:kuoIxZQy2WRRk1pttg9asf+WVv6tWQuBNVmK8+nqPr0=", "h1:ukJfTF/6rtPPRCnwkur4qwRxa8vTRFBF0uk2lLoLwho="},
	} {
		path, version, _ := strings.Cut(name, "@")
		r := capture.Run(t, i, inspector.Request{Path: path, Version: version}).Report
		got := map[evidence.ArtifactKind]string{}
		for _, a := range r.Artifacts {
			got[a.Kind] = a.GoH1
		}
		if r.Run.Completion != evidence.Complete || r.Assurance.ZipVsSumDB != "match" || got[evidence.ArtifactZip] != want[0] || got[evidence.ArtifactMod] != want[1] {
			t.Errorf("%s: %s %v %+v %v", name, r.Run.Completion, r.Run.IncompleteCause, r.Assurance, got)
		}
	}
}
