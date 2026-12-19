package suite

import (
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

const (
	minBinaryFragmentLen = 32
	maxViolationLineLen  = 200
)

var (
	loopbackAddrRe = regexp.MustCompile(`127\.0\.0\.1:\d+`)
	staticTargets  = map[string]bool{
		"instance":   true,
		"accounts":   true,
		"mail":       true,
		"burn":       true,
		"blocks":     true,
		"notify":     true,
		"relay":      true,
		"relay/burn": true,
	}
	binaryBodyFields = []string{
		"identity_key",
		"recovery_key",
		"endorsement",
		"statement",
		"envelope",
	}
)

// LogViolation describes one forbidden value found in an instance's logs
// (SPEC.md §13.4).
type LogViolation struct {
	Instance string
	Kind     string
	Match    string
	Line     string
}

// clientLoopbackIP is the distinct loopback address used by suite clients on
// hosts that support binding it, so an unported client IP in logs is
// distinguishable from the 127.0.0.1 host addresses of instances.
const clientLoopbackIP = "127.0.0.2"

// LogAuditor collects sensitive values from requests sent during a suite run
// and scans instance logs for leaks forbidden by SPEC.md §13.4.
type LogAuditor struct {
	mu            sync.Mutex
	addresses     map[string]struct{}
	mailIDs       map[string]struct{}
	bodyFragments map[string]struct{}
	invites       map[string]struct{}
	targets       map[string]struct{}
	allowedHosts  map[string]struct{}
	clientIP      string
}

// NewLogAuditor returns an empty LogAuditor.
func NewLogAuditor() *LogAuditor {
	return &LogAuditor{
		addresses:     make(map[string]struct{}),
		mailIDs:       make(map[string]struct{}),
		bodyFragments: make(map[string]struct{}),
		invites:       make(map[string]struct{}),
		targets:       make(map[string]struct{}),
		allowedHosts:  make(map[string]struct{}),
	}
}

// SetClientIP records a dedicated client IP (without port) that MUST NOT
// appear anywhere in instance logs (SPEC.md §13.4).
func (a *LogAuditor) SetClientIP(ip string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.clientIP = ip
	a.mu.Unlock()
}

// AllowHost records a 127.0.0.1:<port> host belonging to an instance or mock
// peer so it is not flagged as a client network address.
func (a *LogAuditor) AllowHost(host string) {
	if a == nil || host == "" {
		return
	}
	a.mu.Lock()
	a.allowedHosts[host] = struct{}{}
	a.mu.Unlock()
}

// RecordAddress records a full account address that MUST NOT appear in logs.
func (a *LogAuditor) RecordAddress(addr string) {
	if a == nil || addr == "" {
		return
	}
	a.mu.Lock()
	a.addresses[addr] = struct{}{}
	a.mu.Unlock()
}

// RecordMailID records a 64-char hex Mail ID that MUST NOT appear in logs.
func (a *LogAuditor) RecordMailID(id string) {
	if a == nil || len(id) != 64 {
		return
	}
	a.mu.Lock()
	a.mailIDs[id] = struct{}{}
	a.mu.Unlock()
}

// RecordBinaryBase64 records a leading fragment of at least 32 characters from
// a base64url-encoded binary value in a request body.
func (a *LogAuditor) RecordBinaryBase64(b64 string) {
	if a == nil || len(b64) < minBinaryFragmentLen {
		return
	}
	frag := b64[:minBinaryFragmentLen]
	a.mu.Lock()
	a.bodyFragments[frag] = struct{}{}
	a.mu.Unlock()
}

// RecordInvite records an invite code that MUST NOT appear in logs.
func (a *LogAuditor) RecordInvite(code string) {
	if a == nil || code == "" {
		return
	}
	a.mu.Lock()
	a.invites[code] = struct{}{}
	a.mu.Unlock()
}

// RecordTarget records a raw request target unless it is one of the static
// endpoint paths that can legitimately appear as a route pattern.
func (a *LogAuditor) RecordTarget(rawTarget string) {
	if a == nil || rawTarget == "" || staticTargets[rawTarget] {
		return
	}
	a.mu.Lock()
	a.targets[rawTarget] = struct{}{}
	a.mu.Unlock()
}

// RecordRequest inspects a raw HTTP request sent by Client.DoRaw and records
// its request target, addresses, Mail IDs, binary body fragments, and invite.
func (a *LogAuditor) RecordRequest(rawTarget string, headers map[string]string, body []byte) {
	if a == nil {
		return
	}
	a.RecordTarget(rawTarget)

	if addr := headers["Shyake-Address"]; addr != "" {
		a.RecordAddress(addr)
	}
	if strings.HasPrefix(rawTarget, "mail/") {
		rest := strings.TrimPrefix(rawTarget, "mail/")
		if idx := strings.IndexByte(rest, '?'); idx >= 0 {
			rest = rest[:idx]
		}
		if _, err := shyake.ParseMailID(rest); err == nil {
			a.RecordMailID(rest)
		}
	}
	if strings.HasPrefix(rawTarget, "accounts/") {
		rest := strings.TrimPrefix(rawTarget, "accounts/")
		if idx := strings.IndexAny(rest, "/?"); idx >= 0 {
			rest = rest[:idx]
		}
		if strings.Contains(rest, "@") {
			a.RecordAddress(rest)
		}
	}
	if strings.HasPrefix(rawTarget, "blocks/") {
		rest := strings.TrimPrefix(rawTarget, "blocks/")
		if idx := strings.IndexByte(rest, '?'); idx >= 0 {
			rest = rest[:idx]
		}
		if strings.Contains(rest, "@") {
			a.RecordAddress(rest)
		}
	}

	if len(body) == 0 {
		return
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return
	}
	for _, field := range binaryBodyFields {
		s, ok := obj[field].(string)
		if !ok {
			continue
		}
		a.RecordBinaryBase64(s)
		switch field {
		case "envelope":
			rawEnv, err := shyake.DecodeBase64(s)
			if err != nil {
				continue
			}
			a.RecordMailID(shyake.MailIDOf(rawEnv).String())
			if env, err := shyake.ParseEnvelope(rawEnv); err == nil {
				a.RecordAddress(env.Header.Sender.String())
				a.RecordAddress(env.Header.Recipient.String())
			}
		case "statement":
			rawStmt, err := shyake.DecodeBase64(s)
			if err != nil {
				continue
			}
			if bs, err := shyake.ParseBurnStatement(rawStmt); err == nil {
				a.RecordAddress(bs.Actor.String())
				a.RecordMailID(bs.MailID.String())
			} else if rs, err := shyake.ParseReplacementStatement(rawStmt); err == nil {
				a.RecordAddress(rs.Address.String())
			}
		}
	}
	if inv, ok := obj["invite"].(string); ok && inv != "" {
		a.RecordInvite(inv)
	}
	if rawLinks, ok := obj["links"].([]any); ok {
		for _, item := range rawLinks {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			for _, field := range []string{
				"identity_key",
				"recovery_key",
				"signature",
				"openpgp_signature",
			} {
				if s, ok := m[field].(string); ok {
					a.RecordBinaryBase64(s)
				}
			}
		}
	}
}

// Check scans logs from instanceName and returns all SPEC.md §13.4 violations.
func (a *LogAuditor) Check(instanceName, logs string) []LogViolation {
	if a == nil || logs == "" {
		return nil
	}

	a.mu.Lock()
	addresses := mapKeys(a.addresses)
	mailIDs := mapKeys(a.mailIDs)
	fragments := mapKeys(a.bodyFragments)
	invites := mapKeys(a.invites)
	targets := mapKeys(a.targets)
	clientIP := a.clientIP
	allowed := make(map[string]struct{}, len(a.allowedHosts))
	for k := range a.allowedHosts {
		allowed[k] = struct{}{}
	}
	a.mu.Unlock()

	var violations []LogViolation
	for line := range strings.SplitSeq(logs, "\n") {
		if line == "" {
			continue
		}
		snippet := truncateLine(line)
		add := func(kind, match string) {
			violations = append(violations, LogViolation{
				Instance: instanceName,
				Kind:     kind,
				Match:    match,
				Line:     snippet,
			})
		}

		for _, addr := range addresses {
			if strings.Contains(line, addr) {
				add("address", addr)
			}
		}
		for _, id := range mailIDs {
			if strings.Contains(line, id) {
				add("mail_id", id)
			}
		}
		for _, frag := range fragments {
			if strings.Contains(line, frag) {
				add("body_binary", frag)
			}
		}
		for _, code := range invites {
			if strings.Contains(line, code) {
				add("invite", code)
			}
		}
		for _, tgt := range targets {
			if strings.Contains(line, tgt) {
				add("request_target", tgt)
			}
		}
		if clientIP != "" && strings.Contains(line, clientIP) {
			add("client_addr", clientIP)
		}
		for _, m := range loopbackAddrRe.FindAllString(line, -1) {
			if _, ok := allowed[m]; !ok {
				add("client_addr", m)
			}
		}
	}
	return violations
}

// AssertClean fails t if inst's logs contain any value forbidden by SPEC.md §13.4.
func (a *LogAuditor) AssertClean(t *testing.T, instanceName string, inst *Instance) {
	t.Helper()
	if a == nil || inst == nil {
		return
	}
	for _, v := range a.Check(instanceName, inst.Logs()) {
		t.Errorf(
			"SPEC.md §13.4 log leak in %s [%s] (matched %q): %s",
			v.Instance,
			v.Kind,
			v.Match,
			v.Line,
		)
	}
}

func mapKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func truncateLine(s string) string {
	if len(s) <= maxViolationLineLen {
		return s
	}
	return s[:maxViolationLineLen] + "..."
}
