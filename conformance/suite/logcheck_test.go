package suite

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

func TestLogAuditorCatchesAllCategories(t *testing.T) {
	aud := NewLogAuditor()
	aud.AllowHost("127.0.0.1:18080")
	aud.AllowHost("127.0.0.1:18081")

	addr := "salmon@127.0.0.1:18080"
	mailID := strings.Repeat("a1", 32)
	b64Body := shyake.EncodeBase64([]byte("0123456789abcdef0123456789abcdef0123456789abcdef"))
	invite := "secret-invite-code"
	target := "mail?folder=inbox&after=cur99"

	aud.RecordAddress(addr)
	aud.RecordMailID(mailID)
	aud.RecordBinaryBase64(b64Body)
	aud.RecordInvite(invite)
	aud.RecordTarget(target)

	leakyLogs := strings.Join([]string{
		`{"level":"INFO","msg":"req","addr":"` + addr + `"}`,
		`{"level":"INFO","msg":"req","mail_id":"` + mailID + `"}`,
		`{"level":"INFO","msg":"req","body":"` + b64Body[:40] + `"}`,
		`{"level":"INFO","msg":"req","invite":"` + invite + `"}`,
		`{"level":"INFO","msg":"req","target":"` + target + `"}`,
		`{"level":"INFO","msg":"req","remote":"127.0.0.1:54321"}`,
	}, "\n")

	violations := aud.Check("open", leakyLogs)
	seen := make(map[string]bool)
	for _, v := range violations {
		seen[v.Kind] = true
	}

	wantKinds := []string{
		"address",
		"mail_id",
		"body_binary",
		"invite",
		"request_target",
		"client_addr",
	}
	for _, kind := range wantKinds {
		if !seen[kind] {
			t.Errorf(
				"expected violation kind %q to be caught; got %+v",
				kind, violations,
			)
		}
	}
}

func TestLogAuditorAllowsRouteOnlyLogs(t *testing.T) {
	aud := NewLogAuditor()
	aud.AllowHost("127.0.0.1:18080")
	aud.AllowHost("127.0.0.1:18081")
	aud.SetClientIP(clientSourceLoopbackIP)

	acct, err := NewNamedAccount("127.0.0.1:18080", "salmon")
	if err != nil {
		t.Fatalf("NewNamedAccount: %v", err)
	}
	idPub := acct.Identity.PublicKey()
	regBody, _ := json.Marshal(map[string]string{
		"identity_key": shyake.EncodeBase64(idPub[:]),
		"endorsement":  shyake.EncodeBase64(acct.Endorsement.Marshal()),
		"invite":       "once-code",
	})
	hdrs := map[string]string{"Shyake-Address": acct.Address.String()}
	aud.RecordRequest("accounts", hdrs, regBody)
	aud.RecordRequest("instance", nil, nil)
	aud.RecordRequest("notify", nil, nil)
	aud.RecordRequest("mail?folder=inbox&limit=10", hdrs, nil)

	startLine := `{"level":"INFO","msg":"shyake-server started",` +
		`"host":"127.0.0.1:18080","listen":"127.0.0.1:18080"}`
	putEndLine := `{"level":"INFO","msg":"request",` +
		`"route":"PUT accounts/{address}/endorsement","status":200,"ms":2}`
	cleanLogs := strings.Join([]string{
		startLine,
		`{"level":"INFO","msg":"request","route":"GET instance","status":200,"ms":0}`,
		`{"level":"INFO","msg":"request","route":"POST accounts","status":201,"ms":3}`,
		`{"level":"INFO","msg":"request","route":"GET mail","status":200,"ms":1}`,
		`{"level":"INFO","msg":"request","route":"GET mail/{mail_id}","status":404,"ms":0}`,
		`{"level":"INFO","msg":"request","route":"GET notify","status":101,"ms":0}`,
		putEndLine,
	}, "\n")

	if violations := aud.Check("open", cleanLogs); len(violations) != 0 {
		t.Fatalf("expected 0 violations on clean logs, got %+v", violations)
	}
}

func TestLogAuditorCatchesUnportedClientIP(t *testing.T) {
	aud := NewLogAuditor()
	aud.AllowHost("127.0.0.1:18080")
	aud.SetClientIP(clientSourceLoopbackIP)

	logs := `{"level":"INFO","msg":"request","ip":"127.0.0.2","status":200}`
	violations := aud.Check("open", logs)
	if len(violations) != 1 || violations[0].Kind != "client_addr" ||
		violations[0].Match != clientSourceLoopbackIP {
		t.Fatalf(
			"got violations %+v, want one client_addr for %s",
			violations, clientSourceLoopbackIP,
		)
	}

	if !ProbeClientLoopbackIP() {
		t.Skipf("%s is not bindable on this host", clientSourceLoopbackIP)
	}

	var gotRemoteIP string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err == nil {
			gotRemoteIP = host
		}
		writeJSON(w, http.StatusOK, map[string]any{})
	}))
	defer srv.Close()

	cl := NewClient(strings.TrimPrefix(srv.URL, "http://"), defaultPowBits)
	cl.SetLocalIP(clientSourceLoopbackIP)
	resp, err := cl.DoRaw(context.Background(), http.MethodGet, "instance", cl.Host, nil, nil)
	if err != nil {
		t.Fatalf("DoRaw with local IP: %v", err)
	}
	resp.AssertStatus(t, http.StatusOK)
	if gotRemoteIP != clientSourceLoopbackIP {
		t.Fatalf("server saw remote IP %q, want %q", gotRemoteIP, clientSourceLoopbackIP)
	}
}

func TestLogAuditorExtractsAddressesFromBodyObjects(t *testing.T) {
	aud := NewLogAuditor()

	sender := mustNewNamedAccount(t, "127.0.0.1:18080", "salmon")
	remoteRecip := mustNewNamedAccount(t, "127.0.0.1:19090", "flat_white")
	burnActor := mustNewNamedAccount(t, "127.0.0.1:19091", "espresso")
	repAcct := mustNewNamedAccount(t, "127.0.0.1:18080", "macchiato")

	rawEnv, mailID := SealMail(t, sender, remoteRecip, 0, "subj", "body")
	mailBody, _ := json.Marshal(map[string]string{
		"envelope": shyake.EncodeBase64(rawEnv),
	})
	aud.RecordRequest("mail", nil, mailBody)

	burnStmt, err := shyake.SignBurn(burnActor.Identity, mailID, burnActor.Address, NowUnix())
	if err != nil {
		t.Fatalf("SignBurn: %v", err)
	}
	burnRaw, _ := burnStmt.Marshal()
	burnBody, _ := json.Marshal(map[string]string{
		"statement": shyake.EncodeBase64(burnRaw),
	})
	aud.RecordRequest("relay/burn", nil, burnBody)

	newID, _ := shyake.NewSigningKey()
	newRec, _ := shyake.NewSigningKey()
	repStmt, err := shyake.SignReplacement(
		repAcct.Recovery, repAcct.Address, repAcct.Fingerprint(),
		newID.PublicKey(), newRec.PublicKey(), NowUnix(),
	)
	if err != nil {
		t.Fatalf("SignReplacement: %v", err)
	}
	repRaw, _ := repStmt.Marshal()
	repBody, _ := json.Marshal(map[string]string{
		"statement": shyake.EncodeBase64(repRaw),
	})
	aud.RecordRequest("accounts", nil, repBody)

	for _, addr := range []string{
		sender.Address.String(),
		remoteRecip.Address.String(),
		burnActor.Address.String(),
		repAcct.Address.String(),
	} {
		line := `{"level":"INFO","msg":"leak","a":"` + addr + `"}`
		vs := aud.Check("open", line)
		if len(vs) == 0 || vs[0].Kind != "address" || vs[0].Match != addr {
			t.Errorf("expected address leak for %q, got %+v", addr, vs)
		}
	}
}

func TestLogAuditorIgnoresMalformedBodyPayloads(t *testing.T) {
	aud := NewLogAuditor()
	aud.RecordRequest("mail", nil, []byte(`{"envelope":"not!base64"}`))
	aud.RecordRequest("mail", nil, []byte(`{"envelope":"AAAA"}`))
	aud.RecordRequest("burn", nil, []byte(`{"statement":"AAAA"}`))

	cleanLine := `{"level":"INFO","msg":"request","route":"POST mail","status":400}`
	if vs := aud.Check("open", cleanLine); len(vs) != 0 {
		t.Fatalf("expected 0 violations after malformed bodies, got %+v", vs)
	}
}
