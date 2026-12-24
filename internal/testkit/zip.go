package testkit

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"io"
	"maps"
	"slices"
	"time"
)

type Entry struct {
	Name  string
	Data  []byte
	Store bool
	Mode  uint32
	Time  time.Time
}

func RawZip(entries []Entry) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	zw.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) { return flate.NewWriter(w, flate.BestCompression) })
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.Name, Method: zip.Deflate, Modified: e.Time}
		if e.Store {
			h.Method = zip.Store
		}
		if e.Mode != 0 {
			h.ExternalAttrs = e.Mode << 16
			h.CreatorVersion = 3 << 8
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			panic(err)
		}
		if _, err := w.Write(e.Data); err != nil {
			panic(err)
		}
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func Entries(path, version string, files map[string]string) []Entry {
	names := slices.Sorted(maps.Keys(files))
	out := make([]Entry, 0, len(names))
	for _, n := range names {
		out = append(out, Entry{Name: path + "@" + version + "/" + n, Data: []byte(files[n])})
	}
	return out
}

func ModuleZip(path, version string, files map[string]string) []byte {
	return RawZip(Entries(path, version, files))
}
