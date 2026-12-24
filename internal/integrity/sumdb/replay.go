package sumdb

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/sumdb"

	"github.com/naman9271/Module-Evidence/internal/fetch"
	"github.com/naman9271/Module-Evidence/internal/identity"
	"github.com/naman9271/Module-Evidence/internal/jsonx"
)

const MaxProofFiles = 64

func VerifyProof(root TrustRoot, ref identity.Ref, proof []Proof) (Record, error) {
	keys, err := root.verifiers()
	if err != nil {
		return Record{}, err
	}
	if len(proof) == 0 || len(proof) > MaxProofFiles {
		return Record{}, fmt.Errorf("checksum log proof has %d files, want 1 to %d", len(proof), MaxProofFiles)
	}
	ops := &proofOps{keys: keys, files: make(map[string][]byte, len(proof))}
	for _, p := range proof {
		if !strings.HasPrefix(p.Path, "/lookup/") && !strings.HasPrefix(p.Path, "/tile/") {
			return Record{}, fmt.Errorf("unexpected checksum log proof path %q", p.Path)
		}
		if _, dup := ops.files[p.Path]; dup {
			return Record{}, fmt.Errorf("duplicate checksum log proof path %q", p.Path)
		}
		ops.files[p.Path] = p.Data
	}
	rec := lookup(sumdb.NewClient(ops), ops, ref, keys, time.Time{})
	if rec.Status == Unavailable {
		rec.Status = AuthenticationFailed
		rec.Reason = "checksum log proof is incomplete"
	}
	return rec, nil
}

type proofOps struct {
	keys  *verifiers
	files map[string][]byte
	mu    sync.Mutex
	head  []byte
}

func (o *proofOps) ReadRemote(path string) ([]byte, error) {
	data, ok := o.files[path]
	if !ok {
		return nil, fmt.Errorf("%s%s: %s is not part of the proof", fetchMarker, fetch.NotFound, path)
	}
	if err := checkLookup(path, data, o.keys); err != nil {
		return nil, err
	}
	return data, nil
}

func (o *proofOps) ReadConfig(file string) ([]byte, error) {
	if file == "key" {
		return []byte(o.keys.primary), nil
	}
	return o.latest(), nil
}

func (o *proofOps) WriteConfig(_ string, old, new []byte) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if string(o.head) != string(old) {
		return sumdb.ErrWriteConflict
	}
	o.head = new
	return nil
}

func (o *proofOps) latest() []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.head
}

func (o *proofOps) ReadCache(string) ([]byte, error) { return nil, os.ErrNotExist }
func (o *proofOps) WriteCache(string, []byte)        {}
func (o *proofOps) Log(string)                       {}
func (o *proofOps) SecurityError(string)             {}

type proofDocument struct {
	Format string      `json:"format"`
	Files  []proofFile `json:"files"`
}

type proofFile struct {
	Path string `json:"path"`
	Data []byte `json:"data"`
}

const proofFormat = "go-checksum-log-responses-v1"

func EncodeProof(proof []Proof) []byte {
	doc := proofDocument{Format: proofFormat}
	for _, p := range proof {
		doc.Files = append(doc.Files, proofFile(p))
	}
	data, err := json.Marshal(doc)
	if err != nil {
		panic("sumdb: proof cannot be encoded: " + err.Error())
	}
	return data
}

func DecodeProof(data []byte) ([]Proof, error) {
	var doc proofDocument
	if err := jsonx.DecodeStrict(data, jsonx.Limits{MaxBytes: 16 << 20, MaxDepth: 8}, &doc); err != nil {
		return nil, fmt.Errorf("checksum log proof: %w", err)
	}
	if doc.Format != proofFormat {
		return nil, fmt.Errorf("checksum log proof: unsupported format %q", doc.Format)
	}
	var out []Proof
	for _, f := range doc.Files {
		out = append(out, Proof(f))
	}
	return out, nil
}
