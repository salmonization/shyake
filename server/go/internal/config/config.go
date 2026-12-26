package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"

	"github.com/salmonization/shyake/lib/go/shyake"
)

const (
	DefaultListen          = "127.0.0.1:8080"
	DefaultPowBits         = 22
	DefaultMaxEnvelopeSize = 262144
	DefaultMaxMailboxBytes = 256 << 20
	DefaultRateLimit       = 600
	DefaultNotifyChannels  = 8

	DefaultSenderSharePercent = 25
	DefaultHostSharePercent   = 50
)

// SPEC.md §12.2.
type Invite struct {
	Code      string `json:"code"`
	MaxUses   int    `json:"max_uses"`
	ExpiresAt uint64 `json:"expires_at"`
}

type Config struct {
	Host                string   `json:"host"`
	Port                int      `json:"port"`
	Listen              string   `json:"listen"`
	TLSCert             string   `json:"tls_cert"`
	TLSKey              string   `json:"tls_key"`
	DataDir             string   `json:"data_dir"`
	Registration        string   `json:"registration"`
	Invites             []Invite `json:"invites"`
	ReservedLocals      []string `json:"reserved_locals"`
	Federation          string   `json:"federation"`
	FederationAllowlist []string `json:"federation_allowlist"`
	PowBits             int      `json:"pow_bits"`
	MaxEnvelopeSize     int      `json:"max_envelope_size"`
	DevAllowHosts       []string `json:"dev_allow_hosts"`
	MaxMailboxBytes     int64    `json:"max_mailbox_bytes"`
	SenderSharePercent  int      `json:"sender_share_percent"`
	HostSharePercent    int      `json:"host_share_percent"`
	RateLimit           int      `json:"rate_limit"`
	ClientIPHeader      string   `json:"client_ip_header"`
	Notify              string   `json:"notify"`
	NotifyChannels      int      `json:"notify_channels"`
}

// SPEC.md §9.6.
func (c *Config) NotifyOn() bool { return c.Notify == "on" }

func Load(path string, suite bool) (*Config, error) {
	//nolint:gosec // G304: the operator names the configuration file.
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw, suite)
}

func Parse(raw []byte, suite bool) (*Config, error) {
	c := &Config{
		SenderSharePercent: DefaultSenderSharePercent,
		HostSharePercent:   DefaultHostSharePercent,
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if dec.More() {
		return nil, errors.New("config: trailing data")
	}
	c.defaults(suite)
	if err := c.check(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return c, nil
}

func (c *Config) defaults(suite bool) {
	if c.Listen == "" {
		c.Listen = DefaultListen
		if c.Port != 0 {
			c.Listen = "127.0.0.1:" + strconv.Itoa(c.Port)
		}
	}
	if c.Registration == "" {
		c.Registration = shyake.RegistrationClosed
	}
	if c.Federation == "" {
		c.Federation = shyake.FederationOpen
	}
	if c.PowBits == 0 {
		c.PowBits = DefaultPowBits
	}
	if c.MaxEnvelopeSize == 0 {
		c.MaxEnvelopeSize = DefaultMaxEnvelopeSize
	}
	if c.MaxMailboxBytes == 0 {
		c.MaxMailboxBytes = DefaultMaxMailboxBytes
	}
	if c.Notify == "" {
		c.Notify = "on"
	}
	if c.NotifyChannels == 0 {
		c.NotifyChannels = DefaultNotifyChannels
	}
	switch {
	case suite:
		c.RateLimit = 0
	case c.RateLimit == 0:
		c.RateLimit = DefaultRateLimit
	case c.RateLimit < 0:
		c.RateLimit = 0
	}
}

func (c *Config) check() error {
	if _, err := shyake.ParseHost(c.Host); err != nil {
		return fmt.Errorf("host %q is not a canonical host", c.Host)
	}
	if c.DataDir == "" {
		return errors.New("data_dir is required")
	}
	switch c.Registration {
	case shyake.RegistrationOpen, shyake.RegistrationInvite, shyake.RegistrationClosed:
	default:
		return fmt.Errorf("unknown registration %q", c.Registration)
	}
	switch c.Federation {
	case shyake.FederationOpen, shyake.FederationAllowlist, shyake.FederationOff:
	default:
		return fmt.Errorf("unknown federation %q", c.Federation)
	}
	if c.PowBits < shyake.MinPowBits || c.PowBits > shyake.MaxPowBits {
		return fmt.Errorf(
			"pow_bits %d is outside %d to %d",
			c.PowBits, shyake.MinPowBits, shyake.MaxPowBits,
		)
	}
	if c.MaxEnvelopeSize < shyake.MinEnvelopeSize ||
		c.MaxEnvelopeSize > shyake.MaxEnvelopeSize {
		return fmt.Errorf(
			"max_envelope_size %d is outside %d to %d",
			c.MaxEnvelopeSize, shyake.MinEnvelopeSize, shyake.MaxEnvelopeSize,
		)
	}
	if c.MaxMailboxBytes < 0 {
		return errors.New("max_mailbox_bytes is negative")
	}
	if c.SenderSharePercent < 1 || c.SenderSharePercent > 100 {
		return fmt.Errorf(
			"sender_share_percent %d is outside 1 to 100", c.SenderSharePercent,
		)
	}
	if c.HostSharePercent < 1 || c.HostSharePercent > 100 {
		return fmt.Errorf("host_share_percent %d is outside 1 to 100", c.HostSharePercent)
	}
	if c.Notify != "on" && c.Notify != "off" {
		return fmt.Errorf("unknown notify %q", c.Notify)
	}
	if c.NotifyChannels < 1 {
		return errors.New("notify_channels is less than 1")
	}
	seen := map[string]bool{}
	for _, inv := range c.Invites {
		if !ValidInvite(inv.Code) {
			return fmt.Errorf(
				"invite code %q is not 1 to 64 printable ASCII characters",
				inv.Code,
			)
		}
		if seen[inv.Code] {
			return fmt.Errorf("invite code %q appears twice", inv.Code)
		}
		seen[inv.Code] = true
		if inv.MaxUses < 1 {
			return fmt.Errorf("invite code %q has max_uses below 1", inv.Code)
		}
	}
	for _, l := range c.ReservedLocals {
		if _, err := shyake.ParseAddress(l + "@" + c.Host); err != nil {
			return fmt.Errorf("reserved local %q is not a canonical local part", l)
		}
	}
	for _, list := range [][]string{c.FederationAllowlist, c.DevAllowHosts} {
		for _, h := range list {
			if _, err := shyake.ParseHost(h); err != nil {
				return fmt.Errorf("host %q is not a canonical host", h)
			}
		}
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("tls_cert and tls_key go together")
	}
	ap, err := netip.ParseAddrPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen %q is not an IP address and port", c.Listen)
	}
	if c.TLSCert == "" && !ap.Addr().IsLoopback() {
		return fmt.Errorf(
			"listen %q: plain HTTP is served only on a loopback address (SPEC.md §3.5)",
			c.Listen,
		)
	}
	return nil
}

// SPEC.md §12.2.
func ValidInvite(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
