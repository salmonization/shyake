package suite

import (
	"context"
	"os"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

var (
	zeroSignature = shyake.EncodeBase64(make([]byte, shyake.DSASignatureSize))
	zeroPow       = shyake.EncodeBase64(make([]byte, shyake.PowNonceSize))

	// SPEC.md §4.1.1: IPv4 hosts outside 10/8, 127/8, 172.16/12, 192.168/16,
	// or with leading zeros in any octet, are invalid.
	invalidIPv4Hosts = []struct {
		name string
		host string
	}{
		{"public_ipv4", "203.0.113.5"},
		{"link_local_ipv4", "169.254.169.254"},
		{"leading_zero_ipv4", "010.0.0.1"},
	}
)

type instanceEnv struct {
	serverCmd    string
	auditor      *LogAuditor
	clientIP     string
	open         *Instance
	openClient   *Client
	invite       *Instance
	inviteClient *Client
	closed       *Instance
	closedClient *Client
	quota        *Instance
	quotaClient  *Client
	mockPeer     *MockPeer
	unlistedPeer *MockPeer
}

// TestInstance runs the Instance Conformance profile of SPEC.md §19.3 against
// the server command in SHYAKE_SUITE_SERVER.
func TestInstance(t *testing.T) {
	serverCmd := os.Getenv(EnvServer)
	if serverCmd == "" {
		t.Skipf("%s is not set; skipping black-box instance conformance tests", EnvServer)
	}

	auditor := NewLogAuditor()
	clientIP := ""
	if ProbeClientLoopbackIP() {
		clientIP = clientLoopbackIP
		auditor.SetClientIP(clientIP)
	} else {
		t.Logf(
			"%s is not bindable on this host; unported client IP log check skipped",
			clientLoopbackIP,
		)
	}

	mockPeer := NewMockPeer()
	t.Cleanup(mockPeer.Close)
	auditor.AllowHost(mockPeer.Host)

	unlistedPeer := NewMockPeer()
	t.Cleanup(unlistedPeer.Close)
	auditor.AllowHost(unlistedPeer.Host)

	start := func(name string, cfg InstanceConfig) *Instance {
		inst, err := StartInstance(context.Background(), serverCmd, cfg)
		if err != nil {
			t.Fatalf("start %s instance: %v", name, err)
		}
		auditor.AllowHost(inst.Host)
		t.Cleanup(func() {
			if t.Failed() {
				t.Logf(
					"=== %s instance (%s) logs ===\n%s",
					name, inst.Host, inst.Logs(),
				)
			}
			if err := inst.Stop(); err != nil {
				t.Errorf("stop %s instance: %v", name, err)
			}
		})
		return inst
	}

	invites := []InviteConfig{
		{Code: "once-code", MaxUses: 1},
		{Code: "multi-code", MaxUses: 10},
		{Code: "expired-code", MaxUses: 5, ExpiresAt: 1700000000},
	}
	for _, inv := range invites {
		auditor.RecordInvite(inv.Code)
	}

	openInst := start("open", InstanceConfig{
		Registration:    "open",
		ReservedLocals:  []string{"admin"},
		Federation:      "open",
		PowBits:         defaultPowBits,
		MaxEnvelopeSize: defaultMaxEnvelopeSize,
		DevAllowHosts:   []string{mockPeer.Host},
	})
	inviteInst := start("invite", InstanceConfig{
		Registration:    "invite",
		Invites:         invites,
		Federation:      "open",
		PowBits:         defaultPowBits,
		MaxEnvelopeSize: defaultMaxEnvelopeSize,
	})
	closedInst := start("closed", InstanceConfig{
		Registration:    "closed",
		Federation:      "open",
		PowBits:         defaultPowBits,
		MaxEnvelopeSize: defaultMaxEnvelopeSize,
	})
	quotaInst := start("quota", InstanceConfig{
		Registration:    "open",
		Federation:      "open",
		PowBits:         defaultPowBits,
		MaxEnvelopeSize: defaultMaxEnvelopeSize,
		DevAllowHosts:   []string{mockPeer.Host},
		MaxMailboxBytes: 16384,
	})

	newAuditedClient := func(host string) *Client {
		cl := NewClient(host, defaultPowBits)
		cl.Auditor = auditor
		cl.SetLocalIP(clientIP)
		return cl
	}

	env := &instanceEnv{
		serverCmd:    serverCmd,
		auditor:      auditor,
		clientIP:     clientIP,
		open:         openInst,
		openClient:   newAuditedClient(openInst.Host),
		invite:       inviteInst,
		inviteClient: newAuditedClient(inviteInst.Host),
		closed:       closedInst,
		closedClient: newAuditedClient(closedInst.Host),
		quota:        quotaInst,
		quotaClient:  newAuditedClient(quotaInst.Host),
		mockPeer:     mockPeer,
		unlistedPeer: unlistedPeer,
	}

	t.Run("TransportAndFraming", func(t *testing.T) { testInstanceTransportAndFraming(t, env) })
	t.Run("RequestAuth", func(t *testing.T) { testInstanceRequestAuth(t, env) })
	t.Run("RegistrationPolicies", func(t *testing.T) {
		testInstanceRegistrationPolicies(t, env)
	})
	t.Run("AccountsLifecycle", func(t *testing.T) { testInstanceAccountsLifecycle(t, env) })
	t.Run("Links", func(t *testing.T) { testInstanceLinks(t, env) })
	t.Run("SubmissionOrder", func(t *testing.T) { testInstanceSubmissionOrder(t, env) })
	t.Run("LocalDeliveryAndMailbox", func(t *testing.T) {
		testInstanceLocalDeliveryAndMailbox(t, env)
	})
	t.Run("Blocks", func(t *testing.T) { testInstanceBlocks(t, env) })
	t.Run("BurnAndRecords", func(t *testing.T) { testInstanceBurnAndRecords(t, env) })
	t.Run("RelayInbound", func(t *testing.T) { testInstanceRelayInbound(t, env) })
	t.Run("OutboundGuardsAndRelay", func(t *testing.T) {
		testInstanceOutboundGuardsAndRelay(t, env)
	})
	t.Run("InstanceDataExport", func(t *testing.T) {
		testInstanceDataExport(t, env)
	})
	t.Run("NotifyChannel", func(t *testing.T) {
		testInstanceNotifyChannel(t, env)
	})
	// SPEC.md §13.4, §19.3: scan every instance's logs before stopping them.
	t.Run("LogAudit", func(t *testing.T) {
		auditor.AssertClean(t, "open", openInst)
		auditor.AssertClean(t, "invite", inviteInst)
		auditor.AssertClean(t, "closed", closedInst)
		auditor.AssertClean(t, "quota", quotaInst)
	})
}

func mustNewAccount(t *testing.T, host, local string) *Account {
	t.Helper()
	acct, err := NewAccount(host, local)
	if err != nil {
		t.Fatalf("NewAccount(%q, %q): %v", host, local, err)
	}
	return acct
}
