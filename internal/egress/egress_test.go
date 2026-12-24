package egress

import (
	"errors"
	"net/netip"
	"net/url"
	"testing"
)

func parse(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestCheckURL(t *testing.T) {
	p := &Policy{AllowedHosts: []string{"proxy.example", "Other.example:8443"}, RedirectHosts: []string{"cdn.example"}, LocalHosts: []string{"127.0.0.1:9000"}}
	for raw, ok := range map[string]bool{
		"https://proxy.example/x":         true,
		"https://PROXY.example/x":         true,
		"https://proxy.example:443/x":     true,
		"https://other.example:8443/":     true,
		"http://127.0.0.1:9000/":          true,
		"https://127.0.0.1:9000/":         true,
		"http://proxy.example/x":          false,
		"https://proxy.example:444/x":     false,
		"https://other.example/":          false,
		"https://cdn.example/":            false,
		"https://evil.example/":           false,
		"https://proxy.example.evil.org/": false,
		"https://evil.org/proxy.example":  false,
		"https://user:pw@proxy.example/x": false,
		"http://127.0.0.1:9001/":          false,
		"file:///etc/passwd":              false,
		"https:proxy.example":             false,
		"ftp://proxy.example/":            false,
	} {
		err := p.CheckURL(parse(t, raw))
		if (err == nil) != ok {
			t.Errorf("CheckURL(%s) = %v, want ok = %v", raw, err, ok)
		}
		if err != nil && !errors.Is(err, ErrBlocked) {
			t.Errorf("CheckURL(%s) = %v, want ErrBlocked", raw, err)
		}
	}
	if err := p.CheckRedirect(parse(t, "https://cdn.example/signed")); err != nil {
		t.Errorf("redirect host refused: %v", err)
	}
	offline := &Policy{Offline: true, AllowedHosts: []string{"proxy.example"}, LocalHosts: []string{"127.0.0.1:9000"}}
	for _, raw := range []string{"https://proxy.example/", "http://127.0.0.1:9000/"} {
		if err := offline.CheckURL(parse(t, raw)); !errors.Is(err, ErrOffline) {
			t.Errorf("offline policy returned %v", err)
		}
	}
	if _, err := offline.DialContext(t.Context(), "tcp", "127.0.0.1:9000"); !errors.Is(err, ErrOffline) {
		t.Errorf("offline dial returned %v", err)
	}
}

func TestDialRefusesPrivateAddresses(t *testing.T) {
	p := &Policy{AllowedHosts: []string{"localhost"}}
	if _, err := p.DialContext(t.Context(), "tcp", "localhost:9"); !errors.Is(err, ErrBlocked) {
		t.Errorf("dialing localhost returned %v", err)
	}
}

func TestIsPublicAddress(t *testing.T) {
	for addr, want := range map[string]bool{
		"142.250.1.1": true, "2607:f8b0::1": true,
		"127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false, "169.254.169.254": false, "100.64.0.1": false,
		"0.0.0.0": false, "224.0.0.1": false, "255.255.255.255": false, "192.0.2.1": false, "198.18.0.1": false,
		"::1": false, "::": false, "fe80::1": false, "fc00::1": false, "ff02::1": false, "2001:db8::1": false,
		"::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false, "64:ff9b::a00:1": false,
	} {
		if got := IsPublicAddress(netip.MustParseAddr(addr)); got != want {
			t.Errorf("IsPublicAddress(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		"https://user:secret@h.example/p?X-Goog-Signature=abc#f": "https://h.example/p",
		"https://h.example/p": "https://h.example/p",
	} {
		if got := Redact(parse(t, in)); got != want {
			t.Errorf("Redact(%s) = %s", in, got)
		}
	}
}

func TestT16PrivatePatterns(t *testing.T) {
	p := &Policy{PrivatePatterns: []string{"corp.example", "*.internal.example/team"}, NoSumDBPatterns: []string{"example.org/nolog"}}
	for path, private := range map[string]bool{
		"corp.example/x": true, "corp.example": true, "a.internal.example/team/x": true, "a.internal.example/other": false,
		"corp.example.org/x": false, "example.org/nolog": false,
	} {
		if p.IsPrivate(path) != private {
			t.Errorf("IsPrivate(%s) = %v", path, !private)
		}
	}
	if !p.SkipsSumDB("example.org/nolog/x") || !p.SkipsSumDB("corp.example/x") || p.SkipsSumDB("example.org/x") {
		t.Error("SkipsSumDB is wrong")
	}
}

func TestValidateHost(t *testing.T) {
	for _, ok := range []string{"a.example", "a.example:8080", "127.0.0.1:1", "[::1]:80"} {
		if err := ValidateHost(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "https://a.example", "*.example", "a.example/x", "u@a.example", "a.example:notaport"} {
		if ValidateHost(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
