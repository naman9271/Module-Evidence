package sumdb

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/naman9271/Module-Evidence/internal/atomicfile"
	"github.com/naman9271/Module-Evidence/internal/fetch"
	"github.com/naman9271/Module-Evidence/internal/filelock"
	"github.com/naman9271/Module-Evidence/internal/identity"
)

const (
	publicName  = "sum.golang.org"
	ed25519Key  = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"
	mldsa44Key  = "sum.golang.org+c987407f+BjyK38Wvx91l/CPqPVRHgDgf+rabx7zGT36P7NdCmNXM6+rCZk6v9WdNxHntHWHwZAB5lDBTv3uxgOl8mpeDbKX/VXY991yo62slcnoNhfjIR6gT5oxK2KxOwZMDeLPhvh+G0Ny8ehSKrRvZYZ2XNZUvEUmN/jU++vV+/Ts035az2yRTt4s0Io1LKK+tvfQ22T6734wPEDrV1ZcPwQv9kADPjQn/FxUowpn3OMdmQP0IG0rfhZEXCoG84/xd0ayEOl8nldLxfLsPxXbN2QbRKRiDj4A44F+BuaoxAd8WHtt51U7ilFG5QMn23Vgmx2DBnG47TWo2RRCdpWax88SQEmMYJHP1t7n7ktqBNWstR3G90hYoVYuX9cxOcjy+p2aUHTtCAvQ+MKGJX3q5eOnHipOfI7sLCI8IC3QeTwVld5nXqXe/6OH+txkT1OASnZuHQHI81J8HresXzyszoINLcRDPFRUpan9Q1hZFpn0luDhA1x2jmby5Y7Gl7wHM/xACBy3GRI2XRwJQhnaEOLJS6cuAp4SYyjyK835rlHMqfJOx6qm/Qy2TBhaDiyS9r+JH3nKb+xVVn6rGL+38XN7uNVPnjQMKcwv3d5uNuRtuozRUTeEQ1DvVJn18iT6tq8pae6CIQCbu2aIinDD5WaKylu7hy4DZDzZEhZwzzliTsNL2tIdApwTwF/k2D6/Q1KvV/xdxBkMn+Q8vTbX9ls30vdDrqnGDpdlxVY3dNJBNsVzA5PrpSlaSnNBlxS8ZXM1xJA+HYzqHXxY6rVxL3Sd4A83htY3vAPF00JdFqvI7NUMmAyoIE0Bpa0rWlcoW/6+AO30z0B3GGnAMiz/j99ZdfD6bOktFDs+ARSqI22hFe7kUR7lpjYe7dGV/0LlOBODY6d+8zQ/4c1PujCsngXPteB2iyxWiBzcpFIXl+MRSPUC4QWLMuiyz6+6h5ldC0Ojkfoi+Xrrdnywjmfc3IxWVxIioOl6EepIJ8Eu/y4YL2Bw4VlFiJCMeMOboBEQbkf2VI90K+u8CC6KHwg4QPIa3HSChFtvQJemiT9RyiR6bXJLNtY15HhSLsxLCxwgvtcUP5U7i5xiM+f4SrXykb7fCbCKOu9BidtYHsiDKfu6xKnopDSpCP4qv+eo38lfyJx1hqXhwH3Wlp+GAX2tTkFlhcIkhRSwrMN86OFuRMsMhPLVGuVNJM8knVMmIDKrneM5J05H4gCzzFGKg9ybW+3sZGLHw4bCphv4qI+QxE3OqQ7jhtmor4mZi2RVerllNHbGkqeBXUuEYry+ibkhyGT6+VnF11+EIiFq0KJK7JuDQOC/916vHbLQrSAQOG5eci5sb+tUodS3ISLnKCYMVzPbjRYfU2f1N0XrWZGsxb4UXeAm7YVBQMvXiJQY7krMXFURBc+6KuN4/VBNjgjZIj+XhG78EjKni4wLiAn1SGV0AQQyhSrjjkSRu8C3tLmxRKmsqyepm/GAQdAGO6+M43eER2JwDgGQLXGUdF3WZ/ziBkIaTGE2mp84yXdeFjqArBQ8TPtdwwCHyvpx7MuFd2IZRx1K/oFX9JwWOkcE1N7V3tXpKZKwcar715OdvGYKDQlcqz7uZRgjU+LRv4FqEjTmRccsYX52nkhYNXHOYyAdODq1SkFErCYwIpf+HxaJRWDG/ovO8nUnYB6umC/vnJ4KUoFRxFtflXquGP6EwsEQAamWlWXsgvd3vsEkpT7UB+N4TGfL9Z7yLydgU2LaKunwRAtA="
	checkpoint  = "/latest"
	maxResponse = 1 << 20
	fetchMarker = "sumdb-fetch:"
	localMarker = "sumdb-local:"

	LocalError fetch.Outcome = "local_cache_error"
)

type TrustRoot struct {
	Name string
	URL  string
	Keys []string
}

func PublicTrustRoot() TrustRoot {
	return TrustRoot{Name: publicName, URL: "https://" + publicName, Keys: []string{ed25519Key, mldsa44Key}}
}

func (t TrustRoot) KeyIDs() []string {
	var ids []string
	for _, k := range t.Keys {
		ids = append(ids, keyID(k))
	}
	return ids
}

func keyID(vkey string) string {
	name, rest, _ := strings.Cut(vkey, "+")
	hash, _, _ := strings.Cut(rest, "+")
	return name + "+" + hash
}

type verifiers struct {
	primary  string
	required []note.Verifier
	ids      []string
	skipped  []string
}

func (t TrustRoot) verifiers() (*verifiers, error) {
	if len(t.Keys) == 0 {
		return nil, errors.New("checksum database trust root has no keys")
	}
	v := new(verifiers)
	for i, key := range t.Keys {
		verifier, err := note.NewVerifier(key)
		if err != nil {
			if i > 0 && t.isKnownUnsupported(key) {
				v.skipped = append(v.skipped, keyID(key))
				continue
			}
			return nil, fmt.Errorf("checksum database key %s: %w", keyID(key), err)
		}
		if verifier.Name() != t.Name {
			return nil, fmt.Errorf("checksum database key %s does not belong to %s", keyID(key), t.Name)
		}
		if v.primary == "" {
			v.primary = key
		}
		v.required = append(v.required, verifier)
		v.ids = append(v.ids, keyID(key))
	}
	return v, nil
}

func (t TrustRoot) isKnownUnsupported(key string) bool {
	return key == mldsa44Key
}

func (v *verifiers) check(msg []byte) error {
	for i, ver := range v.required {
		if _, err := note.Open(msg, note.VerifierList(ver)); err != nil {
			return fmt.Errorf("checkpoint signature by %s could not be verified: %w", v.ids[i], err)
		}
	}
	return nil
}

type Status string

const (
	Verified             Status = "verified"
	Unavailable          Status = "unavailable"
	AuthenticationFailed Status = "authentication_failed"
)

type Checkpoint struct {
	TreeSize int64
	RootHash string
}

type Proof struct {
	Path string
	Data []byte
}

type Record struct {
	Status      Status
	Zip         string
	Mod         string
	Checkpoint  *Checkpoint
	VerifiedBy  []string
	SkippedKeys []string
	Outcome     fetch.Outcome
	Reason      string
	Proof       []Proof
	ObservedAt  time.Time
}

type Config struct {
	Root     TrustRoot
	Fetch    *fetch.Client
	CacheDir string
	Timeout  time.Duration
	Now      func() time.Time
}

type Client struct {
	cfg  Config
	keys *verifiers
	ops  *remoteOps
	db   *sumdb.Client
}

func New(ctx context.Context, cfg Config) (*Client, error) {
	keys, err := cfg.Root.verifiers()
	if err != nil {
		return nil, err
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	c := &Client{cfg: cfg, keys: keys}
	c.ops = c.newOps(ctx, cfg.CacheDir, false)
	c.db = sumdb.NewClient(c.ops)
	return c, nil
}

func (c *Client) newOps(ctx context.Context, dir string, capture bool) *remoteOps {
	return &remoteOps{ctx: ctx, client: c, dir: dir, capture: capture, memory: make(map[string][]byte)}
}

func (c *Client) Lookup(ref identity.Ref) Record {
	return lookup(c.db, c.ops, ref, c.keys, c.cfg.Now())
}

func (c *Client) LookupWithProof(ctx context.Context, ref identity.Ref) Record {
	ops := c.newOps(ctx, "", true)
	rec := lookup(sumdb.NewClient(ops), ops, ref, c.keys, c.cfg.Now())
	if rec.Status != Verified {
		return rec
	}
	known := c.compareWithStoredHead(ctx, ref, ops.captured())
	if known.Status != Verified {
		return known
	}
	if known.Zip != rec.Zip || known.Mod != rec.Mod {
		known.Status, known.VerifiedBy, known.Zip, known.Mod = AuthenticationFailed, nil, "", ""
		known.Reason = "the checksum database gave two different answers for one version"
		return known
	}
	rec.Proof = ops.proof()
	return rec
}

func (c *Client) compareWithStoredHead(ctx context.Context, ref identity.Ref, responses map[string][]byte) Record {
	ops := c.newOps(ctx, c.cfg.CacheDir, false)
	ops.head = c.ops.latest()
	ops.given = responses
	return lookup(sumdb.NewClient(ops), ops, ref, c.keys, c.cfg.Now())
}

type operations interface {
	sumdb.ClientOps
	latest() []byte
}

func lookup(db *sumdb.Client, ops operations, ref identity.Ref, keys *verifiers, now time.Time) Record {
	rec := Record{VerifiedBy: keys.ids, SkippedKeys: keys.skipped, ObservedAt: now.UTC()}
	zipLines, err := db.Lookup(ref.Path, ref.Version)
	if err == nil {
		var modLines []string
		modLines, err = db.Lookup(ref.Path, ref.Version+"/go.mod")
		if err == nil {
			rec.Zip = hashField(zipLines)
			rec.Mod = hashField(modLines)
		}
	}
	if err != nil {
		rec.VerifiedBy = nil
		rec.Status, rec.Outcome, rec.Reason = classify(err)
		return rec
	}
	if rec.Zip == "" || rec.Mod == "" {
		rec.VerifiedBy = nil
		rec.Status = AuthenticationFailed
		rec.Reason = "record does not contain both an h1 module hash and an h1 go.mod hash"
		return rec
	}
	rec.Status = Verified
	rec.Outcome = fetch.OK
	rec.Checkpoint = parseCheckpoint(ops.latest())
	return rec
}

func hashField(lines []string) string {
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) == 3 && strings.HasPrefix(f[2], "h1:") {
			return f[2]
		}
	}
	return ""
}

func classify(err error) (Status, fetch.Outcome, string) {
	msg := err.Error()
	if i := strings.Index(msg, fetchMarker); i >= 0 {
		rest := msg[i+len(fetchMarker):]
		outcome, _, _ := strings.Cut(rest, ":")
		return Unavailable, fetch.Outcome(outcome), "checksum database request failed: " + outcome
	}
	if strings.Contains(msg, localMarker) {
		return Unavailable, LocalError, "the local checksum database cache could not be used"
	}
	first, _, _ := strings.Cut(msg, "\n")
	return AuthenticationFailed, "", first
}

func parseCheckpoint(msg []byte) *Checkpoint {
	text, _, ok := strings.Cut(string(msg), "\n\n")
	if !ok {
		return nil
	}
	tree, err := tlog.ParseTree([]byte(text + "\n"))
	if err != nil {
		return nil
	}
	return &Checkpoint{TreeSize: tree.N, RootHash: hex.EncodeToString(tree.Hash[:])}
}

type remoteOps struct {
	ctx     context.Context
	client  *Client
	dir     string
	capture bool

	mu     sync.Mutex
	memory map[string][]byte
	seen   map[string][]byte
	head   []byte
	given  map[string][]byte
}

func (o *remoteOps) ReadRemote(path string) ([]byte, error) {
	if data, ok := o.given[path]; ok {
		return data, nil
	}
	data, _, err := o.client.cfg.Fetch.Bytes(o.ctx, fetch.Request{
		URL:      strings.TrimRight(o.client.cfg.Root.URL, "/") + path,
		MaxBytes: maxResponse,
		Timeout:  o.client.cfg.Timeout,
	})
	if err != nil {
		return nil, fmt.Errorf("%s%s: %v", fetchMarker, fetch.OutcomeOf(err), err)
	}
	if err := checkLookup(path, data, o.client.keys); err != nil {
		return nil, err
	}
	if o.capture {
		o.mu.Lock()
		if o.seen == nil {
			o.seen = make(map[string][]byte)
		}
		o.seen[path] = data
		o.mu.Unlock()
	}
	return data, nil
}

func checkLookup(path string, data []byte, keys *verifiers) error {
	if !strings.HasPrefix(path, "/lookup/") {
		return nil
	}
	_, _, tree, err := tlog.ParseRecord(data)
	if err != nil {
		return err
	}
	return keys.check(tree)
}

func (o *remoteOps) captured() map[string][]byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make(map[string][]byte)
	for path, data := range o.seen {
		if strings.HasPrefix(path, "/lookup/") {
			out[path] = data
		}
	}
	return out
}

func (o *remoteOps) proof() []Proof {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]Proof, 0, len(o.seen))
	for p, d := range o.seen {
		out = append(out, Proof{Path: p, Data: d})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func (o *remoteOps) latest() []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.head
}

func (o *remoteOps) ReadConfig(file string) ([]byte, error) {
	if file == "key" {
		return []byte(o.client.keys.primary), nil
	}
	if !strings.HasSuffix(file, checkpoint) {
		return nil, fmt.Errorf("unknown checksum database config %q", file)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.readHead(file)
}

func (o *remoteOps) readHead(file string) ([]byte, error) {
	if o.dir == "" {
		return o.head, nil
	}
	data, err := atomicfile.ReadFile(o.cachePath(file))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, local(err)
	}
	if len(data) > 0 {
		o.head = data
	}
	return data, nil
}

func (o *remoteOps) WriteConfig(file string, old, new []byte) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.dir != "" {
		unlock, err := filelock.Exclusive(o.cachePath(file) + ".lock")
		if err != nil {
			return local(err)
		}
		defer unlock()
	}
	current, err := o.readHead(file)
	if err != nil {
		return err
	}
	if string(current) != string(old) {
		return sumdb.ErrWriteConflict
	}
	if o.dir != "" {
		if err := writeAtomic(o.cachePath(file), new); err != nil {
			return local(err)
		}
	}
	o.head = new
	return nil
}

func (o *remoteOps) cachePath(file string) string {
	return filepath.Join(o.dir, filepath.FromSlash(file))
}

func (o *remoteOps) ReadCache(file string) ([]byte, error) {
	if _, replaced := o.given[lookupPath(file)]; o.capture || replaced {
		return nil, os.ErrNotExist
	}
	o.mu.Lock()
	data, ok := o.memory[file]
	o.mu.Unlock()
	if ok {
		return data, nil
	}
	if o.dir == "" || !filepath.IsLocal(filepath.FromSlash(file)) {
		return nil, os.ErrNotExist
	}
	data, err := atomicfile.ReadFile(o.cachePath(file))
	if err != nil {
		return nil, err
	}
	if path := lookupPath(file); path != "" {
		if err := checkLookup(path, data, o.client.keys); err != nil {
			return nil, err
		}
	}
	return data, nil
}

func lookupPath(file string) string {
	if i := strings.Index(file, "/lookup/"); i >= 0 {
		return file[i:]
	}
	return ""
}

func (o *remoteOps) WriteCache(file string, data []byte) {
	if o.capture {
		return
	}
	if o.dir == "" || !filepath.IsLocal(filepath.FromSlash(file)) {
		o.mu.Lock()
		o.memory[file] = data
		o.mu.Unlock()
		return
	}
	_ = writeAtomic(o.cachePath(file), data)
}

func (o *remoteOps) Log(string) {}

func (o *remoteOps) SecurityError(string) {}

func local(err error) error {
	return fmt.Errorf("%s %w", localMarker, err)
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return atomicfile.Rename(f.Name(), path)
}
