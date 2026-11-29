package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/salmonization/shyake/lib/go/shyake"
)

// DefaultMaxMailboxBytes is the default per-account mailbox quota (100 MiB).
const DefaultMaxMailboxBytes = 100 * 1024 * 1024

// DefaultMaxEnvelopeSize is the recommended maximum envelope size (SPEC.md §12.4).
const DefaultMaxEnvelopeSize = 262144

// DefaultPowBits is the recommended proof-of-work difficulty (SPEC.md §13.1).
const DefaultPowBits = 22

// InviteConfig defines a pre-seeded invite code (SPEC.md §12.2).
type InviteConfig struct {
	Code      string `json:"code"`
	MaxUses   int    `json:"max_uses"`
	ExpiresAt uint64 `json:"expires_at,omitempty"`
}

// Config holds the runtime configuration for a Shyake instance.
type Config struct {
	Host                string         `json:"host"`
	Listen              string         `json:"listen,omitempty"`
	Port                int            `json:"port,omitempty"`
	DataDir             string         `json:"data_dir"`
	Registration        string         `json:"registration"`
	Invites             []InviteConfig `json:"invites,omitempty"`
	ReservedLocals      []string       `json:"reserved_locals,omitempty"`
	Federation          string         `json:"federation"`
	FederationAllowlist []string       `json:"federation_allowlist,omitempty"`
	PowBits             int            `json:"pow_bits"`
	MaxEnvelopeSize     int            `json:"max_envelope_size"`
	DevAllowHosts       []string       `json:"dev_allow_hosts,omitempty"`
	MaxMailboxBytes     int64          `json:"max_mailbox_bytes,omitempty"`
	Implementation      string         `json:"implementation,omitempty"`
	DisableRateLimit    bool           `json:"disable_rate_limit,omitempty"`

	reservedSet    map[string]struct{}
	allowlistSet   map[string]struct{}
	devAllowSet    map[string]struct{}
}

// LoadFile reads a JSON configuration file and validates all fields.
// When suiteMode is true, rate limiting is disabled and listen defaults to 127.0.0.1:<port>.
func LoadFile(path string, suiteMode bool) (*Config, error) {
	// #nosec G304 -- config path comes from operator CLI flag or SHYAKE_SUITE_CONFIG.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if suiteMode {
		cfg.DisableRateLimit = true
		if cfg.Port <= 0 || cfg.Port > 65535 {
			return nil, errors.New("config: port must be 1..65535 in suite mode")
		}
		cfg.Listen = fmt.Sprintf("127.0.0.1:%d", cfg.Port)
	} else {
		if cfg.Listen == "" {
			if cfg.Port > 0 && cfg.Port <= 65535 {
				cfg.Listen = fmt.Sprintf("127.0.0.1:%d", cfg.Port)
			} else {
				cfg.Listen = "127.0.0.1:8080"
			}
		}
		if cfg.PowBits == 0 {
			cfg.PowBits = DefaultPowBits
		}
		if cfg.MaxEnvelopeSize == 0 {
			cfg.MaxEnvelopeSize = DefaultMaxEnvelopeSize
		}
		if cfg.Registration == "" {
			cfg.Registration = shyake.RegistrationClosed
		}
		if cfg.Federation == "" {
			cfg.Federation = shyake.FederationOpen
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks every configuration field against SPEC.md bounds and builds lookup sets.
func (c *Config) Validate() error {
	host, err := shyake.ParseHost(c.Host)
	if err != nil {
		return fmt.Errorf("config: invalid host %q: %w", c.Host, err)
	}
	c.Host = host

	if strings.TrimSpace(c.DataDir) == "" {
		return errors.New("config: data_dir is required")
	}

	switch c.Registration {
	case shyake.RegistrationOpen, shyake.RegistrationInvite, shyake.RegistrationClosed:
	default:
		return fmt.Errorf("config: invalid registration policy %q", c.Registration)
	}

	switch c.Federation {
	case shyake.FederationOpen, shyake.FederationAllowlist, shyake.FederationOff:
	default:
		return fmt.Errorf("config: invalid federation policy %q", c.Federation)
	}

	if c.PowBits < shyake.MinPowBits || c.PowBits > shyake.MaxPowBits {
		return fmt.Errorf("config: pow_bits %d out of range [%d, %d]", c.PowBits, shyake.MinPowBits, shyake.MaxPowBits)
	}

	if c.MaxEnvelopeSize < shyake.MinEnvelopeSize || c.MaxEnvelopeSize > shyake.MaxEnvelopeSize {
		return fmt.Errorf("config: max_envelope_size %d out of range [%d, %d]", c.MaxEnvelopeSize, shyake.MinEnvelopeSize, shyake.MaxEnvelopeSize)
	}

	if c.MaxMailboxBytes <= 0 {
		c.MaxMailboxBytes = DefaultMaxMailboxBytes
	}

	c.reservedSet = make(map[string]struct{}, len(c.ReservedLocals))
	for _, local := range c.ReservedLocals {
		c.reservedSet[local] = struct{}{}
	}

	c.allowlistSet = make(map[string]struct{}, len(c.FederationAllowlist))
	for _, h := range c.FederationAllowlist {
		canon, err := shyake.ParseHost(h)
		if err != nil {
			return fmt.Errorf("config: invalid federation_allowlist host %q: %w", h, err)
		}
		c.allowlistSet[canon] = struct{}{}
	}

	c.devAllowSet = make(map[string]struct{}, len(c.DevAllowHosts))
	for _, h := range c.DevAllowHosts {
		canon, err := shyake.ParseHost(h)
		if err != nil {
			return fmt.Errorf("config: invalid dev_allow_hosts entry %q: %w", h, err)
		}
		c.devAllowSet[canon] = struct{}{}
	}

	return nil
}

// IsReservedLocal reports whether local is reserved by operator configuration (SPEC.md §12.2).
func (c *Config) IsReservedLocal(local string) bool {
	_, ok := c.reservedSet[local]
	return ok
}

// FederationAllows reports whether federation policy permits exchanging traffic with host (SPEC.md §12.3).
func (c *Config) FederationAllows(host string) bool {
	switch c.Federation {
	case shyake.FederationOpen:
		return true
	case shyake.FederationAllowlist:
		_, ok := c.allowlistSet[host]
		return ok
	default:
		return false
	}
}

// DevAllows reports whether host is explicitly listed in dev_allow_hosts (SPEC.md §10.5).
func (c *Config) DevAllows(host string) bool {
	_, ok := c.devAllowSet[host]
	return ok
}

// MaxMailBodySize returns the request body size ceiling for POST mail and POST relay (SPEC.md §9.1).
func (c *Config) MaxMailBodySize() int64 {
	return int64((c.MaxEnvelopeSize*4+2)/3 + 4096)
}
