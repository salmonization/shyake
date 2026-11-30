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
)

type instanceEnv struct {
	serverCmd    string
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

	mockPeer := NewMockPeer()
	t.Cleanup(mockPeer.Close)

	unlistedPeer := NewMockPeer()
	t.Cleanup(unlistedPeer.Close)

	start := func(name string, cfg InstanceConfig) *Instance {
		inst, err := StartInstance(context.Background(), serverCmd, cfg)
		if err != nil {
			t.Fatalf("start %s instance: %v", name, err)
		}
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

	openInst := start("open", InstanceConfig{
		Registration:    "open",
		ReservedLocals:  []string{"admin"},
		Federation:      "open",
		PowBits:         defaultPowBits,
		MaxEnvelopeSize: defaultMaxEnvelopeSize,
		DevAllowHosts:   []string{mockPeer.Host},
	})
	inviteInst := start("invite", InstanceConfig{
		Registration: "invite",
		Invites: []InviteConfig{
			{Code: "once-code", MaxUses: 1},
			{Code: "multi-code", MaxUses: 10},
			{Code: "expired-code", MaxUses: 5, ExpiresAt: 1700000000},
		},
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

	env := &instanceEnv{
		serverCmd:    serverCmd,
		open:         openInst,
		openClient:   NewClient(openInst.Host, defaultPowBits),
		invite:       inviteInst,
		inviteClient: NewClient(inviteInst.Host, defaultPowBits),
		closed:       closedInst,
		closedClient: NewClient(closedInst.Host, defaultPowBits),
		quota:        quotaInst,
		quotaClient:  NewClient(quotaInst.Host, defaultPowBits),
		mockPeer:     mockPeer,
		unlistedPeer: unlistedPeer,
	}

	t.Run("TransportAndFraming", func(t *testing.T) { testInstanceTransportAndFraming(t, env) })
	t.Run("RequestAuth", func(t *testing.T) { testInstanceRequestAuth(t, env) })
	t.Run("RegistrationPolicies", func(t *testing.T) {
		testInstanceRegistrationPolicies(t, env)
	})
	t.Run("AccountsLifecycle", func(t *testing.T) { testInstanceAccountsLifecycle(t, env) })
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
}

func mustNewAccount(t *testing.T, host, local string) *Account {
	t.Helper()
	acct, err := NewAccount(host, local)
	if err != nil {
		t.Fatalf("NewAccount(%q, %q): %v", host, local, err)
	}
	return acct
}
