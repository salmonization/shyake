package outbound

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const (
	// RequestTimeout is the maximum wait time for outbound relay and lookup requests (SPEC.md §10.3, §11.1).
	RequestTimeout = 15 * time.Second

	// MaxIdentityResponseBytes caps the response body of remote identity lookups.
	MaxIdentityResponseBytes = 1 << 20

	// MaxRelayResponseBytes caps the response body of remote relay and burn calls.
	MaxRelayResponseBytes = 64 << 10
)

var (
	// ErrRefusedHost indicates that a host resolved to a reserved IP address (SPEC.md §10.5).
	ErrRefusedHost = errors.New("outbound: host refused by SSRF policy")

	// ErrRedirect indicates that the remote host answered with an HTTP redirect (SPEC.md §10.5).
	ErrRedirect = errors.New("outbound: HTTP redirects are not followed")
)

var extraReservedPrefixes = mustParsePrefixes(
	"0.0.0.0/8",
	"100.64.0.0/10",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"240.0.0.0/4",
	"255.255.255.255/32",
	"100::/64",
	"2001::/32",
	"2001:db8::/32",
	"2002::/16",
	"fec0::/10",
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// IsReservedIP reports whether addr is a loopback, private, link-local, unique local, multicast,
// unspecified, or otherwise reserved address (SPEC.md §10.5).
func IsReservedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	for _, p := range extraReservedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Response holds the status code and body of an outbound HTTP response.
type Response struct {
	StatusCode int
	Body       []byte
}

// Client performs SSRF-guarded outbound HTTP requests to peer instances (SPEC.md §10.5).
type Client struct {
	devAllows func(host string) bool
	resolver  *net.Resolver
	timeout   time.Duration
}

// New creates an outbound Client. devAllows names canonical hosts permitted at reserved addresses
// and over plain HTTP (SPEC.md §10.5).
func New(devAllows func(host string) bool) *Client {
	return &Client{
		devAllows: devAllows,
		resolver:  net.DefaultResolver,
		timeout:   RequestTimeout,
	}
}

// Do sends an HTTP request to targetHost at the given relative API path (after /_shyake/v1/).
// It enforces SPEC.md §10.5: DNS resolution and IP validation before dialing, dialing only the
// checked IP, no redirects, and HTTPS unless targetHost is in dev_allow_hosts.
func (c *Client) Do(ctx context.Context, method, targetHost, relPath string, body []byte, maxRespBytes int64) (*Response, error) {
	devAllowed := c.devAllows != nil && c.devAllows(targetHost)

	name, port := splitHostPort(targetHost, devAllowed)
	checkedIP, err := c.resolveAndCheck(ctx, name, devAllowed)
	if err != nil {
		return nil, err
	}

	scheme := "https"
	if devAllowed {
		scheme = "http"
	}

	rawURL := scheme + "://" + targetHost + "/_shyake/v1/" + relPath

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Host = targetHost
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	dialAddr := net.JoinHostPort(checkedIP.String(), port)
	dialer := &net.Dialer{Timeout: c.timeout}
	transport := &http.Transport{
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, dialAddr)
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: name,
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	httpClient := &http.Client{
		Transport: transport,
		Timeout:   c.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return ErrRedirect
		},
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		if errors.Is(err, ErrRedirect) {
			return nil, ErrRedirect
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(respBody)) > maxRespBytes {
		return nil, fmt.Errorf("outbound: response body exceeds limit %d", maxRespBytes)
	}

	return &Response{
		StatusCode: resp.StatusCode,
		Body:       respBody,
	}, nil
}

func splitHostPort(host string, devAllowed bool) (name, port string) {
	if h, p, ok := strings.Cut(host, ":"); ok {
		return h, p
	}
	if devAllowed {
		return host, "80"
	}
	return host, "443"
}

func (c *Client) resolveAndCheck(ctx context.Context, name string, devAllowed bool) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(name); err == nil {
		ip = ip.Unmap()
		if !devAllowed && IsReservedIP(ip) {
			return netip.Addr{}, ErrRefusedHost
		}
		return ip, nil
	}

	addrs, err := c.resolver.LookupIPAddr(ctx, name)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("outbound: no addresses for %s", name)
	}

	var first netip.Addr
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			return netip.Addr{}, ErrRefusedHost
		}
		ip = ip.Unmap()
		if !devAllowed && IsReservedIP(ip) {
			return netip.Addr{}, ErrRefusedHost
		}
		if !first.IsValid() {
			first = ip
		}
	}
	if !first.IsValid() {
		return netip.Addr{}, ErrRefusedHost
	}
	return first, nil
}
