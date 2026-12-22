// Package fed makes the outbound requests of an instance: relays, relayed
// burns, and identity lookups (SPEC.md §10.5). It resolves each host before
// it connects, refuses reserved addresses, connects only to the addresses it
// checked, never follows redirects, and uses HTTPS.
package fed

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/salmonization/shyake/lib/go/shyake"
)

// Timeout is how long the instance waits for another instance (SPEC.md
// §10.3 step 2, §11.1 step 6).
const Timeout = 15 * time.Second

// maxAnswer is how much of an answer the instance reads. A longer answer
// counts as none (SPEC.md §10.5).
const maxAnswer = 1048576

// ErrRefused is a host that SPEC.md §10.5 does not let the instance reach.
var ErrRefused = errors.New("fed: host refused")

// Answer is the status and body of another instance's answer.
type Answer struct {
	Status int
	Body   []byte
}

// Client makes outbound requests. Dev names the hosts of the development
// setting of SPEC.md §10.5: only those may resolve to reserved addresses,
// and only those are reached over plain HTTP.
type Client struct {
	dev      map[string]bool
	http     *http.Client
	resolver *net.Resolver
}

type dialKey struct{}

// New returns a Client. dev is the dev_allow_hosts setting.
func New(dev []string) *Client {
	c := &Client{dev: map[string]bool{}, resolver: net.DefaultResolver}
	for _, h := range dev {
		c.dev[h] = true
	}
	d := &net.Dialer{Timeout: Timeout}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, hostport string) (net.Conn, error) {
			addrs, _ := ctx.Value(dialKey{}).([]netip.AddrPort)
			if len(addrs) == 0 {
				return nil, ErrRefused
			}
			var errs []error
			for _, ap := range addrs {
				conn, err := d.DialContext(ctx, network, ap.String())
				if err == nil {
					return conn, nil
				}
				errs = append(errs, err)
			}
			return nil, errors.Join(errs...)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   Timeout,
		ResponseHeaderTimeout: Timeout,
	}
	c.http = &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c
}

// Do sends a request to path under https://<host>/_shyake/v1/ and returns the
// answer, a redirect included. It returns ErrRefused, before it connects, for
// a host that resolves to a reserved address. Any other error means that no
// answer came, or one longer than maxAnswer, which counts as none.
func (c *Client) Do(ctx context.Context, method, host, path string, body []byte) (*Answer, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	addrs, err := c.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	scheme := "https"
	if c.dev[host] {
		scheme = "http"
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(
		context.WithValue(ctx, dialKey{}, addrs), method,
		scheme+"://"+host+"/_shyake/v1/"+path, rd,
	)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxAnswer {
		return nil, errors.New("fed: answer too large")
	}
	return &Answer{resp.StatusCode, b}, nil
}

// resolve returns the addresses of a canonical host, with port 443 when the
// host names none. It refuses the host when any address is reserved, unless
// the development setting names the host.
func (c *Client) resolve(ctx context.Context, host string) ([]netip.AddrPort, error) {
	name, portText, hasPort := cutPort(host)
	port := uint16(443)
	if hasPort {
		p, err := strconv.ParseUint(portText, 10, 16)
		if err != nil {
			return nil, ErrRefused
		}
		port = uint16(p)
	}
	ips, err := c.resolver.LookupNetIP(ctx, "ip", name)
	if err != nil {
		return nil, fmt.Errorf("fed: resolve: %w", err)
	}
	if len(ips) == 0 {
		return nil, errors.New("fed: no address")
	}
	out := make([]netip.AddrPort, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if !c.dev[host] && shyake.ReservedAddr(ip) {
			return nil, ErrRefused
		}
		out = append(out, netip.AddrPortFrom(ip, port))
	}
	return out, nil
}

func cutPort(host string) (name, port string, ok bool) {
	for i := len(host) - 1; i >= 0; i-- {
		if host[i] == ':' {
			return host[:i], host[i+1:], true
		}
	}
	return host, "", false
}
