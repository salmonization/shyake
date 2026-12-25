package suite

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

func TestMockPeerEndpointsAndOverrides(t *testing.T) {
	mp := NewMockPeer()
	defer mp.Close()

	acct, err := NewNamedAccount(mp.Host, "salmon")
	if err != nil {
		t.Fatalf("NewNamedAccount: %v", err)
	}
	mp.AddAccount(acct)

	resp, err := http.Get(mp.BaseURL + "instance")
	if err != nil {
		t.Fatalf("GET instance: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET instance status = %d, want 200", resp.StatusCode)
	}
	descBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read descriptor body: %v", err)
	}
	desc, err := shyake.ParseInstanceDescriptor(descBody)
	if err != nil {
		t.Fatalf("ParseInstanceDescriptor: %v", err)
	}
	if desc.Host != mp.Host || desc.Protocol != 1 {
		t.Fatalf("unexpected descriptor: %+v", desc)
	}

	acctResp, err := http.Get(mp.BaseURL + "accounts/" + acct.Address.String())
	if err != nil {
		t.Fatalf("GET account: %v", err)
	}
	defer func() { _ = acctResp.Body.Close() }()
	if acctResp.StatusCode != http.StatusOK {
		t.Fatalf("GET account status = %d, want 200", acctResp.StatusCode)
	}
	acctBody, err := io.ReadAll(acctResp.Body)
	if err != nil {
		t.Fatalf("read identity body: %v", err)
	}
	idResp, err := shyake.ParseIdentity(acctBody, acct.Address)
	if err != nil {
		t.Fatalf("ParseIdentity: %v", err)
	}
	if idResp.Address != acct.Address {
		t.Fatalf("identity address = %q, want %q", idResp.Address, acct.Address)
	}

	envBytes, err := CraftEnvelope(
		acct.Identity, acct.Address, acct.Address, NowUnix(),
		DummyKeySlot(), DummyKeySlot(), CraftValidPaddedSealedContent(1024),
	)
	if err != nil {
		t.Fatalf("CraftEnvelope: %v", err)
	}
	relayBody, _ := json.Marshal(map[string]string{
		"envelope": shyake.EncodeBase64(envBytes),
		"pow":      shyake.EncodeBase64(make([]byte, 16)),
	})
	relayResp, err := http.Post(
		mp.BaseURL+"relay", "application/json", bytes.NewReader(relayBody),
	)
	if err != nil {
		t.Fatalf("POST relay: %v", err)
	}
	defer func() { _ = relayResp.Body.Close() }()
	if relayResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST relay status = %d, want 201", relayResp.StatusCode)
	}
	if got := len(mp.RecordedRelays()); got != 1 {
		t.Fatalf("RecordedRelays = %d, want 1", got)
	}

	stmtBytes, err := CraftBurnStatement(
		acct.Identity, shyake.MailIDOf(envBytes), acct.Address, NowUnix(),
	)
	if err != nil {
		t.Fatalf("CraftBurnStatement: %v", err)
	}
	burnBody, _ := json.Marshal(map[string]string{
		"statement": shyake.EncodeBase64(stmtBytes),
	})
	burnResp, err := http.Post(
		mp.BaseURL+"relay/burn", "application/json", bytes.NewReader(burnBody),
	)
	if err != nil {
		t.Fatalf("POST relay/burn: %v", err)
	}
	defer func() { _ = burnResp.Body.Close() }()
	if burnResp.StatusCode != http.StatusOK {
		t.Fatalf("POST relay/burn status = %d, want 200", burnResp.StatusCode)
	}
	if got := len(mp.RecordedBurns()); got != 1 {
		t.Fatalf("RecordedBurns = %d, want 1", got)
	}

	mp.SetRelayHandler(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusForbidden, "blocked", "blocked by recipient")
	})
	refusedResp, err := http.Post(
		mp.BaseURL+"relay", "application/json", bytes.NewReader(relayBody),
	)
	if err != nil {
		t.Fatalf("POST relay refused: %v", err)
	}
	defer func() { _ = refusedResp.Body.Close() }()
	if refusedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST relay refused status = %d, want 403", refusedResp.StatusCode)
	}

	mp.ResetRecords()
	if mp.TotalRequests() != 0 ||
		len(mp.RecordedRelays()) != 0 ||
		len(mp.RecordedBurns()) != 0 {
		t.Fatal("ResetRecords did not clear counters")
	}
}
