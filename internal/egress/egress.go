package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/mod/module"
)

var (
	ErrOffline = errors.New("network access is disabled in offline mode")
	ErrPrivate = errors.New("module matches a private pattern; no public service may be contacted")
	ErrBlocked = errors.New("blocked by egress policy")
)

type Policy struct {
	Offline         bool
	AllowedHosts    []string
	RedirectHosts   []string
	LocalHosts      []string
	PrivatePatterns []string
	NoSumDBPatterns []string
}

func (p *Policy) IsPrivate(path string) bool {
	return module.MatchPrefixPatterns(strings.Join(p.PrivatePatterns, ","), path)
}

func (p *Policy) SkipsSumDB(path string) bool {
	return p.IsPrivate(path) || module.MatchPrefixPatterns(strings.Join(p.NoSumDBPatterns, ","), path)
}

func (p *Policy) CheckURL(u *url.URL) error {
	return p.check(u, p.AllowedHosts)
}

func (p *Policy) CheckRedirect(u *url.URL) error {
	return p.check(u, append(slices.Clone(p.AllowedHosts), p.RedirectHosts...))
}

func (p *Policy) check(u *url.URL, hosts []string) error {
	if p.Offline {
		return ErrOffline
	}
	if u.User != nil {
		return fmt.Errorf("%w: URL carries credentials", ErrBlocked)
	}
	if u.Host == "" || u.Opaque != "" {
		return fmt.Errorf("%w: URL has no host", ErrBlocked)
	}
	local := matchHost(u, p.LocalHosts)
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return fmt.Errorf("%w: scheme %q is not allowed for host %q", ErrBlocked, u.Scheme, u.Host)
	}
	if !local && !matchHost(u, hosts) {
		return fmt.Errorf("%w: host %q is not on the allowlist", ErrBlocked, u.Host)
	}
	return nil
}

func matchHost(u *url.URL, hosts []string) bool {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}
	for _, allowed := range hosts {
		h, p := splitHost(allowed)
		if h != host {
			continue
		}
		if p == "" && port == "443" || p == port {
			return true
		}
	}
	return false
}

func splitHost(s string) (host, port string) {
	s = strings.ToLower(strings.TrimSpace(s))
	if h, p, err := net.SplitHostPort(s); err == nil {
		return h, p
	}
	return strings.Trim(s, "[]"), ""
}

func ValidateHost(s string) error {
	h, p := splitHost(s)
	if h == "" || strings.ContainsAny(h, "/*?@ ") {
		return fmt.Errorf("invalid host %q: use a plain host or host:port without scheme or wildcards", s)
	}
	if p != "" {
		if _, err := net.LookupPort("tcp", p); err != nil {
			return fmt.Errorf("invalid port in host %q", s)
		}
	}
	return nil
}

func (p *Policy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if p.Offline {
		return nil, ErrOffline
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if !p.isLocalAddress(address) {
		dialer.Control = func(_, resolved string, _ syscall.RawConn) error {
			return checkResolved(resolved)
		}
	}
	return dialer.DialContext(ctx, network, address)
}

func (p *Policy) isLocalAddress(address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	host = strings.ToLower(host)
	for _, allowed := range p.LocalHosts {
		h, pt := splitHost(allowed)
		if h == host && (pt == port || pt == "" && port == "443") {
			return true
		}
	}
	return false
}

func checkResolved(resolved string) error {
	ap, err := netip.ParseAddrPort(resolved)
	if err != nil {
		return fmt.Errorf("%w: unparsable address %q", ErrBlocked, resolved)
	}
	if !IsPublicAddress(ap.Addr()) {
		return fmt.Errorf("%w: address %s is not publicly routable", ErrBlocked, ap.Addr())
	}
	return nil
}

var reserved = parsePrefixes(
	"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
	"::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "fec0::/10",
)

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

func parsePrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func IsPublicAddress(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if nat64.Contains(addr) {
		b := addr.As16()
		return IsPublicAddress(netip.AddrFrom4([4]byte(b[12:16])))
	}
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, prefix := range reserved {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

func Redact(u *url.URL) string {
	clean := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}
	return clean.String()
}
