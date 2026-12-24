package inspector_test

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
)

func ExampleVerifyBundle() {
	cfg, err := config.Load("../testdata/bundles/config.yaml")
	if err != nil {
		log.Fatal(err)
	}
	result, err := inspector.VerifyBundle(context.Background(), "../testdata/bundles/full.bundle", inspector.VerifyOptions{Config: cfg, Replay: true})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(result.Passed, result.AchievedLevel)
	// Output: true L3
}

func ExampleReadBundle() {
	reports, _, _, err := inspector.ReadBundle("../testdata/bundles/full.bundle")
	if err != nil {
		log.Fatal(err)
	}
	for _, r := range reports {
		for _, c := range r.Report.Claims {
			if c.Predicate == evidence.PredicateLicenseDetected {
				fmt.Println(r.Report.Module, c.Scope.Path, strings.Join(c.Value.SPDXCandidates, ", "))
			}
		}
	}
	// Output:
	// example.test/greeting@v1.0.0 LICENSE MIT
	// example.test/greeting@v1.1.0 LICENSE ISC
}

func ExampleDiff() {
	var sets []inspector.EvidenceSet
	for _, name := range []string{"before", "after"} {
		reports, manifest, digest, err := inspector.ReadBundle("../testdata/bundles/" + name + ".bundle")
		if err != nil {
			log.Fatal(err)
		}
		sets = append(sets, inspector.EvidenceSet{Digest: digest, Results: reports, Attempts: manifest.Attempts, ReplayLevel: manifest.ReplayLevel})
	}
	d := inspector.Diff(sets[0], sets[1])
	for _, m := range d.Changed {
		fmt.Println(m.Path, m.BeforeVersion, "->", m.AfterVersion, len(m.Substantive) > 0)
	}
	// Output: example.test/greeting v1.0.0 -> v1.1.0 true
}
