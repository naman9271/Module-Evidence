package fetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/naman9271/Module-Evidence/internal/egress"
)

type Outcome string

const (
	OK            Outcome = "ok"
	NotFound      Outcome = "not_found"
	Forbidden     Outcome = "forbidden"
	RateLimited   Outcome = "rate_limited"
	ServerError   Outcome = "server_error"
	NetworkError  Outcome = "network_error"
	Timeout       Outcome = "timeout"
	LimitExceeded Outcome = "limit_exceeded"
	Blocked       Outcome = "blocked_by_policy"
	OfflineDenied Outcome = "offline"
	Canceled      Outcome = "canceled"
	Unexpected    Outcome = "unexpected_status"
)

type Error struct {
	Outcome    Outcome
	Status     int
	URL        string
	Attempts   int
	retryAfter time.Duration
	Err        error
}

func (e *Error) Error() string {
	msg := fmt.Sprintf("fetch %s: %s", e.URL, e.Outcome)
	if e.Status != 0 {
		msg += fmt.Sprintf(" (HTTP %d)", e.Status)
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *Error) Unwrap() error { return e.Err }

func OutcomeOf(err error) Outcome {
	var fe *Error
	switch {
	case err == nil:
		return OK
	case errors.As(err, &fe):
		return fe.Outcome
	case errors.Is(err, egress.ErrOffline):
		return OfflineDenied
	case errors.Is(err, egress.ErrBlocked), errors.Is(err, egress.ErrPrivate):
		return Blocked
	case errors.Is(err, context.Canceled):
		return Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return Timeout
	}
	return NetworkError
}

type Options struct {
	Policy            *egress.Policy
	MaxRedirects      int
	Attempts          int
	PerHost           int
	RequestsPerSecond float64
	BaseBackoff       time.Duration
	MaxBackoff        time.Duration
	UserAgent         string
	Now               func() time.Time
	Observer          func(u string, attempt int)
}

type Client struct {
	opts  Options
	http  *http.Client
	mu    sync.Mutex
	hosts map[string]*hostState
}

type hostState struct {
	slots chan struct{}
	mu    sync.Mutex
	next  time.Time
}

type Request struct {
	URL      string
	MaxBytes int64
	Timeout  time.Duration
}

type Response struct {
	URL        string
	FinalURL   string
	Status     int
	MediaType  string
	Size       int64
	SHA256     string
	Attempts   int
	ObservedAt time.Time
}

func New(opts Options) *Client {
	if opts.MaxRedirects <= 0 {
		opts.MaxRedirects = 3
	}
	if opts.Attempts <= 0 {
		opts.Attempts = 3
	}
	if opts.PerHost <= 0 {
		opts.PerHost = 2
	}
	if opts.BaseBackoff <= 0 {
		opts.BaseBackoff = 500 * time.Millisecond
	}
	if opts.MaxBackoff <= 0 {
		opts.MaxBackoff = 30 * time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	c := &Client{opts: opts, hosts: make(map[string]*hostState)}
	c.http = &http.Client{
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            opts.Policy.DialContext,
			DisableCompression:     true,
			ForceAttemptHTTP2:      true,
			MaxIdleConnsPerHost:    opts.PerHost,
			IdleConnTimeout:        60 * time.Second,
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  30 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > opts.MaxRedirects {
				return fmt.Errorf("%w: more than %d redirects", egress.ErrBlocked, opts.MaxRedirects)
			}
			req.Header.Del("Referer")
			return opts.Policy.CheckRedirect(req.URL)
		},
	}
	return c
}

func (c *Client) Close() {
	c.http.CloseIdleConnections()
}

func (c *Client) host(name string) *hostState {
	c.mu.Lock()
	defer c.mu.Unlock()
	h := c.hosts[name]
	if h == nil {
		h = &hostState{slots: make(chan struct{}, c.opts.PerHost)}
		c.hosts[name] = h
	}
	return h
}

func (c *Client) acquire(ctx context.Context, h *hostState) error {
	select {
	case h.slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if c.opts.RequestsPerSecond <= 0 {
		return nil
	}
	interval := time.Duration(float64(time.Second) / c.opts.RequestsPerSecond)
	h.mu.Lock()
	now := time.Now()
	start := h.next
	if start.Before(now) {
		start = now
	}
	h.next = start.Add(interval)
	h.mu.Unlock()
	if err := sleep(ctx, time.Until(start)); err != nil {
		<-h.slots
		return err
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type sink interface {
	io.Writer
	reset() error
}

type fileSink struct{ *os.File }

func (s fileSink) reset() error {
	if _, err := s.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return s.Truncate(0)
}

type memorySink struct{ data []byte }

func (s *memorySink) Write(p []byte) (int, error) {
	s.data = append(s.data, p...)
	return len(p), nil
}

func (s *memorySink) reset() error {
	s.data = s.data[:0]
	return nil
}

func (c *Client) ToFile(ctx context.Context, req Request, f *os.File) (*Response, error) {
	return c.do(ctx, req, fileSink{f})
}

func (c *Client) Bytes(ctx context.Context, req Request) ([]byte, *Response, error) {
	s := new(memorySink)
	resp, err := c.do(ctx, req, s)
	if err != nil {
		return nil, nil, err
	}
	return s.data, resp, nil
}

func (c *Client) do(ctx context.Context, req Request, out sink) (*Response, error) {
	u, err := url.Parse(req.URL)
	if err != nil {
		return nil, &Error{Outcome: Blocked, URL: "(unparsable)", Err: egress.ErrBlocked}
	}
	shown := egress.Redact(u)
	if err := c.opts.Policy.CheckURL(u); err != nil {
		return nil, &Error{Outcome: OutcomeOf(err), URL: shown, Err: err}
	}
	h := c.host(u.Host)
	for attempt := 1; ; attempt++ {
		if err := out.reset(); err != nil {
			return nil, err
		}
		resp, ferr := c.once(ctx, req, u, h, out, attempt)
		if ferr == nil {
			resp.URL = shown
			resp.Attempts = attempt
			return resp, nil
		}
		ferr.URL = shown
		ferr.Attempts = attempt
		if attempt >= c.opts.Attempts || !retryable(ferr) || ctx.Err() != nil {
			return nil, ferr
		}
		if err := sleep(ctx, c.backoff(attempt, ferr.retryAfter)); err != nil {
			return nil, ferr
		}
	}
}

func (c *Client) backoff(attempt int, retryAfter time.Duration) time.Duration {
	d := c.opts.BaseBackoff << (attempt - 1)
	d = d/2 + rand.N(d/2+1)
	return min(max(d, retryAfter), c.opts.MaxBackoff)
}

func retryable(e *Error) bool {
	switch e.Outcome {
	case RateLimited, ServerError, NetworkError, Timeout:
		return true
	}
	return false
}

func (c *Client) once(ctx context.Context, req Request, u *url.URL, h *hostState, out io.Writer, attempt int) (*Response, *Error) {
	if err := c.acquire(ctx, h); err != nil {
		return nil, &Error{Outcome: OutcomeOf(err), Err: err}
	}
	defer func() { <-h.slots }()

	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, &Error{Outcome: Blocked, Err: errors.New("request could not be built")}
	}
	if c.opts.UserAgent != "" {
		hr.Header.Set("User-Agent", c.opts.UserAgent)
	}
	if c.opts.Observer != nil {
		c.opts.Observer(egress.Redact(u), attempt)
	}
	observed := c.opts.Now().UTC()
	resp, err := c.http.Do(hr)
	if err != nil {
		return nil, transportError(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, statusError(resp)
	}
	if resp.ContentLength > req.MaxBytes {
		return nil, &Error{Outcome: LimitExceeded, Status: resp.StatusCode, Err: fmt.Errorf("declared length %d exceeds limit %d", resp.ContentLength, req.MaxBytes)}
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, sum), io.LimitReader(resp.Body, req.MaxBytes+1))
	if err != nil {
		return nil, transportError(ctx, err)
	}
	if n > req.MaxBytes {
		return nil, &Error{Outcome: LimitExceeded, Status: resp.StatusCode, Err: fmt.Errorf("body exceeds limit %d", req.MaxBytes)}
	}
	return &Response{
		FinalURL:   egress.Redact(resp.Request.URL),
		Status:     resp.StatusCode,
		MediaType:  mediaType(resp.Header.Get("Content-Type")),
		Size:       n,
		SHA256:     "sha256:" + hex.EncodeToString(sum.Sum(nil)),
		ObservedAt: observed,
	}, nil
}

func mediaType(header string) string {
	t, _, err := mime.ParseMediaType(header)
	if err != nil || len(t) > 100 {
		return ""
	}
	return t
}

func statusError(resp *http.Response) *Error {
	e := &Error{Status: resp.StatusCode, retryAfter: retryAfter(resp.Header.Get("Retry-After"))}
	switch code := resp.StatusCode; {
	case code == http.StatusNotFound || code == http.StatusGone:
		e.Outcome = NotFound
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		e.Outcome = Forbidden
	case code == http.StatusTooManyRequests:
		e.Outcome = RateLimited
	case code == http.StatusRequestTimeout || code >= 500:
		e.Outcome = ServerError
	default:
		e.Outcome = Unexpected
	}
	return e
}

func retryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 && n < 1<<20 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(time.Until(t), 0)
	}
	return 0
}

func transportError(ctx context.Context, err error) *Error {
	e := &Error{Err: scrub(err)}
	var ne net.Error
	switch {
	case errors.Is(err, egress.ErrOffline):
		e.Outcome = OfflineDenied
	case errors.Is(err, egress.ErrBlocked):
		e.Outcome = Blocked
	case errors.Is(err, context.Canceled):
		e.Outcome = Canceled
	case errors.Is(err, context.DeadlineExceeded), errors.Is(ctx.Err(), context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		e.Outcome = Timeout
	default:
		e.Outcome = NetworkError
	}
	return e
}

func scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
