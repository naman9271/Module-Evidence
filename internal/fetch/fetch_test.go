package fetch

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/naman9271/Module-Evidence/internal/egress"
)

func server(t *testing.T, h http.HandlerFunc) (*httptest.Server, *Client) {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	c := New(Options{
		Policy:   &egress.Policy{LocalHosts: []string{strings.TrimPrefix(s.URL, "http://")}},
		Attempts: 3, PerHost: 4, RequestsPerSecond: 10000, BaseBackoff: time.Millisecond, MaxBackoff: 5 * time.Millisecond,
	})
	t.Cleanup(c.Close)
	return s, c
}

func get(t *testing.T, c *Client, url string, limit int64) ([]byte, *Response, error) {
	t.Helper()
	return c.Bytes(t.Context(), Request{URL: url, MaxBytes: limit, Timeout: 2 * time.Second})
}

func TestSuccess(t *testing.T) {
	s, c := server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Referer") != "" {
			t.Errorf("unexpected headers %v", r.Header)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		fmt.Fprint(w, "hello")
	})
	data, resp, err := get(t, c, s.URL+"/x?token=secret", 100)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "hello" || resp.Size != 5 || resp.Attempts != 1 || resp.MediaType != "application/json" || strings.Contains(resp.URL, "secret") {
		t.Errorf("%q %+v", data, resp)
	}
	if resp.SHA256 != "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" {
		t.Errorf("digest %s", resp.SHA256)
	}
}

func TestStatusOutcomes(t *testing.T) {
	var calls atomic.Int32
	s, c := server(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var code int
		_, _ = fmt.Sscanf(r.URL.Path, "/%d", &code)
		w.WriteHeader(code)
	})
	for code, want := range map[int]struct {
		outcome Outcome
		calls   int32
	}{404: {NotFound, 1}, 410: {NotFound, 1}, 401: {Forbidden, 1}, 403: {Forbidden, 1}, 429: {RateLimited, 3}, 500: {ServerError, 3}, 503: {ServerError, 3}, 418: {Unexpected, 1}, 204: {Unexpected, 1}} {
		calls.Store(0)
		_, _, err := get(t, c, fmt.Sprintf("%s/%d", s.URL, code), 100)
		if OutcomeOf(err) != want.outcome || calls.Load() != want.calls {
			t.Errorf("%d: %v after %d calls, want %s after %d", code, err, calls.Load(), want.outcome, want.calls)
		}
	}
}

func TestT45RetriesThenSucceeds(t *testing.T) {
	var calls atomic.Int32
	s, c := server(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, "ok")
	})
	data, resp, err := get(t, c, s.URL, 10)
	if err != nil || string(data) != "ok" || resp.Attempts != 3 {
		t.Errorf("%q %+v %v", data, resp, err)
	}
}

func TestRetryDoesNotMixBodies(t *testing.T) {
	var calls atomic.Int32
	s, c := server(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Content-Length", "100")
			fmt.Fprint(w, "partial")
			return
		}
		fmt.Fprint(w, "whole")
	})
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := c.ToFile(t.Context(), Request{URL: s.URL, MaxBytes: 1000, Timeout: time.Second}, f); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(f.Name()); string(data) != "whole" {
		t.Errorf("file holds %q", data)
	}
}

func TestT19SizeLimit(t *testing.T) {
	var calls atomic.Int32
	s, c := server(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/chunked" {
			for range 50 {
				fmt.Fprint(w, strings.Repeat("x", 100))
				w.(http.Flusher).Flush()
			}
			return
		}
		fmt.Fprint(w, strings.Repeat("x", 101))
	})
	for _, p := range []string{"/sized", "/chunked"} {
		calls.Store(0)
		if _, _, err := get(t, c, s.URL+p, 100); OutcomeOf(err) != LimitExceeded || calls.Load() != 1 {
			t.Errorf("%s: %v after %d calls", p, err, calls.Load())
		}
	}
	if _, _, err := get(t, c, s.URL+"/sized", 101); err != nil {
		t.Errorf("limit is inclusive, got %v", err)
	}
}

func TestT35Redirects(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("a blocked host was contacted") }))
	defer other.Close()
	s, c := server(t, func(w http.ResponseWriter, r *http.Request) {
		target := map[string]string{
			"/ok": "/end", "/other": other.URL, "/metadata": "http://169.254.169.254/latest/meta-data/", "/file": "file:///etc/passwd",
			"/loop": "/loop", "/userinfo": "http://u:p@" + r.Host + "/end",
		}[r.URL.Path]
		if target == "" {
			fmt.Fprint(w, "end")
			return
		}
		http.Redirect(w, r, target, http.StatusFound)
	})
	if data, resp, err := get(t, c, s.URL+"/ok", 10); err != nil || string(data) != "end" || !strings.HasSuffix(resp.FinalURL, "/end") {
		t.Errorf("%q %+v %v", data, resp, err)
	}
	for _, p := range []string{"/other", "/metadata", "/file", "/userinfo", "/loop"} {
		if _, _, err := get(t, c, s.URL+p, 10); OutcomeOf(err) != Blocked {
			t.Errorf("%s: %v (%s), want blocked", p, err, OutcomeOf(err))
		}
	}
}

func TestTimeoutAndCancel(t *testing.T) {
	block := make(chan struct{})
	s, c := server(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	})
	defer close(block)
	_, _, err := c.Bytes(t.Context(), Request{URL: s.URL, MaxBytes: 10, Timeout: 20 * time.Millisecond})
	if OutcomeOf(err) != Timeout {
		t.Errorf("timeout gives %v (%s)", err, OutcomeOf(err))
	}
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(20*time.Millisecond, cancel)
	_, _, err = c.Bytes(ctx, Request{URL: s.URL, MaxBytes: 10, Timeout: 10 * time.Second})
	if OutcomeOf(err) != Canceled || !errors.Is(err, context.Canceled) {
		t.Errorf("cancel gives %v (%s)", err, OutcomeOf(err))
	}
}

func TestOfflineMakesNoRequest(t *testing.T) {
	seen := 0
	c := New(Options{Policy: &egress.Policy{Offline: true, AllowedHosts: []string{"proxy.example"}}, Observer: func(string, int) { seen++ }})
	defer c.Close()
	_, _, err := c.Bytes(t.Context(), Request{URL: "https://proxy.example/x", MaxBytes: 10, Timeout: time.Second})
	if OutcomeOf(err) != OfflineDenied || seen != 0 {
		t.Errorf("%v, %d requests", err, seen)
	}
}

func TestRateLimit(t *testing.T) {
	s, _ := server(t, func(w http.ResponseWriter, r *http.Request) {})
	c := New(Options{Policy: &egress.Policy{LocalHosts: []string{strings.TrimPrefix(s.URL, "http://")}}, Attempts: 1, PerHost: 8, RequestsPerSecond: 50})
	defer c.Close()
	start := time.Now()
	for range 6 {
		_, _, _ = get(t, c, s.URL, 10)
	}
	if d := time.Since(start); d < 80*time.Millisecond {
		t.Errorf("6 requests at 50 per second took only %v", d)
	}
}

func TestRetryAfterForms(t *testing.T) {
	if retryAfter("7") != 7*time.Second || retryAfter("nonsense") != 0 || retryAfter("-3") != 0 {
		t.Error("retryAfter is wrong for seconds")
	}
	when := time.Now().Add(time.Minute).UTC().Format(http.TimeFormat)
	if d := retryAfter(when); d < 50*time.Second || d > time.Minute {
		t.Errorf("retryAfter(date) = %v", d)
	}
}
