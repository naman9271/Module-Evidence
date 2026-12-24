package inspector_test

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/inspector"
	"github.com/naman9271/Module-Evidence/internal/testkit"
	"github.com/naman9271/Module-Evidence/internal/testkit/capture"
	"github.com/naman9271/Module-Evidence/internal/testkit/texts"
)

func filler(seed uint64, size int) string {
	r := rand.New(rand.NewPCG(seed, 1))
	var b strings.Builder
	b.WriteString("package filler\n\n// SPDX-License-Identifier: MIT\n\nvar data = []int{\n")
	for b.Len() < size {
		fmt.Fprintf(&b, "\t%d,\n", r.Uint64()>>2)
	}
	b.WriteString("}\n")
	return b.String()
}

func benchModule(n, files, size int) testkit.Module {
	path, version := fmt.Sprintf("example.org/bench/m%03d", n), "v1.0.0"
	mod := "module " + path + "\n\ngo 1.26\n"
	content := map[string]string{"go.mod": mod, "LICENSE": texts.MIT("The Example Authors")}
	for i := range files {
		content[fmt.Sprintf("p%d/data.go", i)] = filler(uint64(n*1000+i), size)
	}
	return testkit.Module{Path: path, Version: version, Mod: mod, Zip: testkit.ModuleZip(path, version, content)}
}

func percentiles(b *testing.B, samples []time.Duration) {
	slices.Sort(samples)
	at := func(p float64) float64 {
		return float64(samples[min(len(samples)-1, int(p*float64(len(samples))))].Microseconds()) / 1000
	}
	b.ReportMetric(at(0.5), "ms-median")
	b.ReportMetric(at(0.95), "ms-p95")
}

func BenchmarkOfflineReplay(b *testing.B) {
	m := benchModule(0, 10, 200<<10)
	i := capture.Inspector(b, testkit.New(b, m).Config())
	res := capture.Run(b, i, inspector.Request{Path: m.Path, Version: m.Version})
	path, _ := capture.Bundle(b, i, evidence.ProfileFull, res)
	b.ReportAllocs()
	var samples []time.Duration
	for b.Loop() {
		start := time.Now()
		v, err := inspector.VerifyBundle(b.Context(), path, inspector.VerifyOptions{Config: config.Default(), Replay: true})
		if err != nil || !v.Passed || v.Reports[0].Replay != evidence.ReplayReproduced {
			b.Fatalf("%+v %v", v, err)
		}
		samples = append(samples, time.Since(start))
	}
	percentiles(b, samples)
	b.ReportMetric(float64(len(m.Zip))/(1<<20), "MiB-zip")
}

func BenchmarkWarmInspect(b *testing.B) {
	m := benchModule(0, 10, 200<<10)
	i := capture.Inspector(b, testkit.New(b, m).Config())
	req := inspector.Request{Path: m.Path, Version: m.Version}
	capture.Run(b, i, req)
	b.ReportAllocs()
	var samples []time.Duration
	for b.Loop() {
		start := time.Now()
		capture.Run(b, i, req)
		samples = append(samples, time.Since(start))
	}
	percentiles(b, samples)
	b.ReportMetric(float64(len(m.Zip))/(1<<20), "MiB-zip")
}

func BenchmarkBatch100(b *testing.B) {
	var modules []testkit.Module
	var requests []inspector.Request
	total := 0
	for n := range 100 {
		m := benchModule(n, 5, 100<<10)
		modules, total = append(modules, m), total+len(m.Zip)
		requests = append(requests, inspector.Request{Path: m.Path, Version: m.Version})
	}
	s := testkit.New(b, modules...)
	b.ReportAllocs()
	for b.Loop() {
		i := capture.Inspector(b, s.Config())
		outcomes, err := i.InspectAll(b.Context(), requests, inspector.BatchOptions{})
		if err != nil {
			b.Fatal(err)
		}
		for _, o := range outcomes {
			if o.Err != nil || o.Result.Report.Run.Completion != evidence.Complete {
				b.Fatalf("%+v", o)
			}
		}
	}
	b.ReportMetric(float64(total)/(1<<20), "MiB-zips")
	if peak := peakRSS(); peak > 0 {
		b.ReportMetric(peak, "MiB-peak-rss")
	}
}

func peakRSS() float64 {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for line := range bytes.Lines(data) {
		if f := strings.Fields(string(line)); len(f) == 3 && f[0] == "VmHWM:" {
			kib, _ := strconv.ParseFloat(f[1], 64)
			return kib / 1024
		}
	}
	return 0
}
