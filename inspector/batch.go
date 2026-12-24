package inspector

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/naman9271/Module-Evidence/evidence"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
)

type Outcome struct {
	Request Request
	Result  *Result
	Err     error
	Resumed bool
}

func (o Outcome) Attempt() evidence.Attempt {
	a := evidence.Attempt{Path: o.Request.Path, Version: o.Request.Version}
	if o.Err != nil {
		a.Status = evidence.Incomplete
		a.Reason = o.Err.Error()
		return a
	}
	a.Status = o.Result.Report.Run.Completion
	a.ReportDigest = o.Result.Digest
	a.Reason = strings.Join(o.Result.Report.Run.IncompleteCause, ", ")
	if a.Status == evidence.Rejected {
		a.Reason = strings.Join(o.Result.Report.IntegrityProblems(), ", ")
	}
	return a
}

type BatchOptions struct {
	Workers int
	Resume  map[string]string
	Done    func(Outcome)
}

func (i *Inspector) InspectAll(ctx context.Context, requests []Request, opts BatchOptions) ([]Outcome, error) {
	workers := opts.Workers
	if workers <= 0 {
		workers = i.cfg.Network.Workers
	}
	out := make([]Outcome, len(requests))
	jobs := make(chan int)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for range min(workers, max(len(requests), 1)) {
		wg.Go(func() {
			for n := range jobs {
				o := i.one(ctx, requests[n], opts.Resume)
				out[n] = o
				if opts.Done != nil && !errors.Is(o.Err, context.Canceled) {
					mu.Lock()
					opts.Done(o)
					mu.Unlock()
				}
			}
		})
	}
feed:
	for n := range requests {
		select {
		case jobs <- n:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (i *Inspector) one(ctx context.Context, req Request, resume map[string]string) Outcome {
	if digest := resume[req.Path+"@"+req.Version]; digest != "" {
		if r, err := i.Load(digest); err == nil && r.Report.Run.Completion == evidence.Complete && r.Report.Run.ConfigDigest == i.cfgDigest && r.Report.Run.BaselineDigest == req.BaselineDigest {
			return Outcome{Request: req, Result: r, Resumed: true}
		}
	}
	r, err := i.Inspect(ctx, req)
	return Outcome{Request: req, Result: r, Err: err}
}

func (i *Inspector) Load(digest string) (*Result, error) {
	data, err := i.store.Manifest(digest)
	if err != nil {
		return nil, err
	}
	report, err := evidence.DecodeReport(data)
	if err != nil {
		return nil, err
	}
	return &Result{Report: report, Data: data, Digest: digest}, nil
}

func digestOf(data []byte) string {
	return jsonx.Digest(data)
}
