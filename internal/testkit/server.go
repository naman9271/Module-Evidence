package testkit

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/sumdb/note"

	"github.com/naman9271/Module-Evidence/config"
	"github.com/naman9271/Module-Evidence/internal/archive"
)

const LogName = "sum.example.test"

type Module struct {
	Path    string
	Version string
	Files   map[string]string
	Zip     []byte
	Mod     string
	Info    string
	DepsDev string
	LogZip  string
	LogMod  string
	NoLog   bool
}

func (m Module) name() string { return m.Path + "@" + m.Version }

type Server struct {
	*httptest.Server
	Key string

	mu       sync.Mutex
	modules  map[string]Module
	override map[string]http.HandlerFunc
	requests []string
}

func New(t testing.TB, modules ...Module) *Server {
	t.Helper()
	return start(t, nil, rand.Reader, modules)
}

func NewSample(t testing.TB, modules ...Module) *Server {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:18080")
	if err != nil {
		t.Skipf("the sample port is in use: %v", err)
	}
	return start(t, l, strings.NewReader(strings.Repeat("moduleevidence synthetic sample ", 4)), modules)
}

func start(t testing.TB, l net.Listener, random io.Reader, modules []Module) *Server {
	t.Helper()
	signer, verifier, err := note.GenerateKey(random, LogName)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Key: verifier, modules: make(map[string]Module), override: make(map[string]http.HandlerFunc)}
	log := http.StripPrefix("/sumdb", sumdb.NewServer(sumdb.NewTestServer(signer, s.gosum)))
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests = append(s.requests, r.URL.Path)
		custom := s.override[r.URL.Path]
		if custom == nil && strings.HasPrefix(r.URL.Path, "/sumdb/") {
			custom = s.override["/sumdb/"]
		}
		s.mu.Unlock()
		switch {
		case custom != nil:
			custom(w, r)
		case strings.HasPrefix(r.URL.Path, "/sumdb/"):
			log.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/v3/"):
			s.depsDev(w, r)
		default:
			s.proxy(w, r)
		}
	}))
	if l != nil {
		s.Listener.Close()
		s.Listener = l
	}
	s.Start()
	t.Cleanup(s.Close)
	for _, m := range modules {
		s.Add(m)
	}
	return s
}

func (s *Server) Add(m Module) {
	if m.Zip == nil {
		m.Zip = ModuleZip(m.Path, m.Version, m.Files)
	}
	if m.Mod == "" {
		m.Mod = m.Files["go.mod"]
	}
	if m.Mod == "" {
		m.Mod = "module " + m.Path + "\n"
	}
	if m.Info == "" {
		m.Info = fmt.Sprintf(`{"Version":%q,"Time":"2024-01-02T03:04:05Z"}`, m.Version)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.modules[m.name()] = m
}

func (s *Server) Handle(path string, h http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.override[path] = h
}

func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

func (s *Server) ResetRequests() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = nil
}

func (s *Server) Host() string {
	return strings.TrimPrefix(s.URL, "http://")
}

func (s *Server) Config() config.Config {
	c := config.Default()
	c.Network.ProxyURL = s.URL
	c.Network.DepsDevURL = s.URL
	c.Network.LocalHosts = []string{s.Host()}
	c.Network.AllowedHosts = nil
	c.Network.RedirectHosts = nil
	c.Network.RequestsPerSecondPerHost = 1000
	c.Network.ConnectionsPerHost = 8
	c.Verification.SumDB = &config.TrustRoot{Name: LogName, URL: s.URL + "/sumdb", Keys: []string{s.Key}}
	return c
}

func (s *Server) lookup(path, version string) (Module, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.modules[path+"@"+version]
	return m, ok
}

func HashZip(zip []byte) (string, error) {
	dir, err := os.MkdirTemp("", "testkit-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "m.zip")
	if err := os.WriteFile(path, zip, 0o600); err != nil {
		return "", err
	}
	return dirhash.HashZip(path, dirhash.Hash1)
}

func (s *Server) gosum(path, version string) ([]byte, error) {
	m, ok := s.lookup(path, version)
	if !ok || m.NoLog {
		return nil, os.ErrNotExist
	}
	var err error
	if m.LogZip == "" {
		if m.LogZip, err = HashZip(m.Zip); err != nil {
			return nil, err
		}
	}
	if m.LogMod == "" {
		if m.LogMod, err = archive.ModHash([]byte(m.Mod)); err != nil {
			return nil, err
		}
	}
	return fmt.Appendf(nil, "%s %s %s\n%s %s/go.mod %s\n", path, version, m.LogZip, path, version, m.LogMod), nil
}

func (s *Server) proxy(w http.ResponseWriter, r *http.Request) {
	esc, rest, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/@")
	path, err := module.UnescapePath(esc)
	if !ok || err != nil {
		http.NotFound(w, r)
		return
	}
	switch rest {
	case "v/list":
		fmt.Fprint(w, s.versions(path))
		return
	case "latest":
		s.latest(w, r, path)
		return
	}
	file := strings.TrimPrefix(rest, "v/")
	ext := filepath.Ext(file)
	version, err := module.UnescapeVersion(strings.TrimSuffix(file, ext))
	m, found := s.lookup(path, version)
	if err != nil || !found {
		http.NotFound(w, r)
		return
	}
	switch ext {
	case ".info":
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, m.Info)
	case ".mod":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, m.Mod)
	case ".zip":
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(m.Zip)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) versions(path string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, m := range s.modules {
		if m.Path == path && !module.IsPseudoVersion(m.Version) {
			out = append(out, m.Version+"\n")
		}
	}
	slices.Sort(out)
	return strings.Join(out, "")
}

func (s *Server) latest(w http.ResponseWriter, r *http.Request, path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	best := ""
	for _, m := range s.modules {
		if m.Path == path && m.Version > best {
			best = m.Version
		}
	}
	if best == "" {
		http.NotFound(w, r)
		return
	}
	fmt.Fprint(w, s.modules[path+"@"+best].Info)
}

func (s *Server) depsDev(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(r.URL.EscapedPath(), "/")
	if len(parts) != 8 {
		http.NotFound(w, r)
		return
	}
	path, err1 := url.PathUnescape(parts[5])
	version, err2 := url.PathUnescape(parts[7])
	m, ok := s.lookup(path, version)
	if errors.Join(err1, err2) != nil || !ok || m.DepsDev == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, m.DepsDev)
}

func DepsDev(path, version string, licenses ...string) string {
	doc := map[string]any{
		"versionKey": map[string]string{"system": "GO", "name": path, "version": version},
		"licenses":   licenses,
		"links":      []map[string]string{{"label": "SOURCE_REPO", "url": "https://" + path}},
	}
	data, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return string(data)
}

func Context(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return ctx
}
