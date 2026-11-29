package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/config"
	"github.com/salmonization/shyake/server/go/internal/store"
)

func newTestServer(t *testing.T, logBuf *bytes.Buffer) (*Server, *config.Config) {
	t.Helper()
	cfg := &config.Config{
		Host:             "eee.coffee",
		DataDir:          t.TempDir(),
		Registration:     shyake.RegistrationOpen,
		Federation:       shyake.FederationOpen,
		PowBits:          16,
		MaxEnvelopeSize:  65536,
		DisableRateLimit: true,
		Implementation:   "shyake-server-go test",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate config: %v", err)
	}
	st, err := store.Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	var logger *slog.Logger
	if logBuf != nil {
		logger = slog.New(slog.NewJSONHandler(logBuf, nil))
	}
	return New(cfg, st, logger), cfg
}

func registerTestUser(t *testing.T, srv *Server, host, local string) (shyake.Address, *shyake.SigningKey, *shyake.KEMKey, *shyake.VerifiedEndorsement) {
	t.Helper()
	addr, err := shyake.ParseAddress(local + "@" + host)
	if err != nil {
		t.Fatalf("parse addr: %v", err)
	}
	idKey, _ := shyake.NewSigningKey()
	recKey, _ := shyake.NewSigningKey()
	kemKey, _ := shyake.NewKEMKey()
	now := uint64(time.Now().Unix())
	end, err := shyake.SignEndorsement(idKey, kemKey.PublicKey(), now, now+3600)
	if err != nil {
		t.Fatalf("sign endorsement: %v", err)
	}

	idPub := idKey.PublicKey()
	recPub := recKey.PublicKey()
	body, _ := json.Marshal(map[string]string{
		"identity_key": shyake.EncodeBase64(idPub[:]),
		"recovery_key": shyake.EncodeBase64(recPub[:]),
		"endorsement":  shyake.EncodeBase64(end.Marshal()),
	})
	fp := shyake.FingerprintOf(idPub, recPub)
	nonce, err := shyake.MintPow(context.Background(), shyake.RegistrationChallenge(fp, addr), 16)
	if err != nil {
		t.Fatalf("mint pow: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://"+host+"/_shyake/v1/accounts", bytes.NewReader(body))
	req.Host = host
	req.RequestURI = "/_shyake/v1/accounts"
	req.Header.Set("Shyake-Address", addr.String())
	req.Header.Set("Shyake-Key", "identity")
	req.Header.Set("Shyake-Time", strconv.FormatUint(now, 10))
	req.Header.Set("Shyake-Pow", shyake.EncodeBase64(nonce[:]))
	sig, err := shyake.SignRequest(idKey, &shyake.Request{
		Method:  http.MethodPost,
		Host:    host,
		Path:    "accounts",
		Address: addr,
		Key:     shyake.KeyIdentity,
		Time:    now,
		Body:    body,
	})
	if err != nil {
		t.Fatalf("sign request: %v", err)
	}
	req.Header.Set("Shyake-Signature", shyake.EncodeBase64(sig[:]))

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register %s: status=%d body=%s", addr, rec.Code, rec.Body.String())
	}
	return addr, idKey, kemKey, end
}

func TestLogsNeverContainSensitiveData(t *testing.T) {
	var logBuf bytes.Buffer
	srv, cfg := newTestServer(t, &logBuf)

	addr, idKey, _, end := registerTestUser(t, srv, cfg.Host, "salmon")

	// Fetch account and submit a mail to self.
	getReq := httptest.NewRequest(http.MethodGet, "http://"+cfg.Host+"/_shyake/v1/accounts/"+addr.String(), nil)
	getReq.Host = cfg.Host
	getReq.RequestURI = "/_shyake/v1/accounts/" + addr.String()
	getReq.RemoteAddr = "198.51.100.77:54321"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, getReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("get account: status=%d", rec.Code)
	}

	now := uint64(time.Now().Unix())
	env, err := shyake.SealEnvelope(idKey, shyake.Header{
		Sender:    addr,
		Recipient: addr,
		CreatedAt: now,
	}, end, end, &shyake.Content{
		ContentType: "text/plain",
		Subject:     "secret-subject-marker",
		Body:        "secret-body-marker",
	})
	if err != nil {
		t.Fatalf("seal envelope: %v", err)
	}
	envBytes, _ := env.Marshal()
	mailID := shyake.MailIDOf(envBytes)
	pow, _ := shyake.MintPow(context.Background(), shyake.MailChallenge(mailID), 16)
	body, _ := json.Marshal(map[string]string{"envelope": shyake.EncodeBase64(envBytes)})

	postReq := httptest.NewRequest(http.MethodPost, "http://"+cfg.Host+"/_shyake/v1/mail", bytes.NewReader(body))
	postReq.Host = cfg.Host
	postReq.RequestURI = "/_shyake/v1/mail"
	postReq.RemoteAddr = "198.51.100.77:54322"
	postReq.Header.Set("Shyake-Address", addr.String())
	postReq.Header.Set("Shyake-Key", "identity")
	postReq.Header.Set("Shyake-Time", strconv.FormatUint(now, 10))
	postReq.Header.Set("Shyake-Pow", shyake.EncodeBase64(pow[:]))
	sig, _ := shyake.SignRequest(idKey, &shyake.Request{
		Method:  http.MethodPost,
		Host:    cfg.Host,
		Path:    "mail",
		Address: addr,
		Key:     shyake.KeyIdentity,
		Time:    now,
		Body:    body,
	})
	postReq.Header.Set("Shyake-Signature", shyake.EncodeBase64(sig[:]))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, postReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("post mail: status=%d body=%s", rec.Code, rec.Body.String())
	}

	logs := logBuf.String()
	for _, forbidden := range []string{
		"salmon",
		addr.String(),
		mailID.String(),
		"198.51.100.77",
		"secret-subject-marker",
		"secret-body-marker",
	} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("logs leaked sensitive string %q:\n%s", forbidden, logs)
		}
	}
}

func TestHTTPLongPollReturnsOnArrival(t *testing.T) {
	srv, cfg := newTestServer(t, nil)
	sender, sID, _, sEnd := registerTestUser(t, srv, cfg.Host, "salmon")
	rcpt, rID, _, rEnd := registerTestUser(t, srv, cfg.Host, "flat_white")

	now := uint64(time.Now().Unix())
	target := "mail?folder=inbox&wait=5"
	pollReq := httptest.NewRequest(http.MethodGet, "http://"+cfg.Host+"/_shyake/v1/"+target, nil)
	pollReq.Host = cfg.Host
	pollReq.RequestURI = "/_shyake/v1/" + target
	pollReq.Header.Set("Shyake-Address", rcpt.String())
	pollReq.Header.Set("Shyake-Key", "identity")
	pollReq.Header.Set("Shyake-Time", strconv.FormatUint(now, 10))
	sig, _ := shyake.SignRequest(rID, &shyake.Request{
		Method:  http.MethodGet,
		Host:    cfg.Host,
		Path:    target,
		Address: rcpt,
		Key:     shyake.KeyIdentity,
		Time:    now,
	})
	pollReq.Header.Set("Shyake-Signature", shyake.EncodeBase64(sig[:]))

	done := make(chan *httptest.ResponseRecorder, 1)
	start := time.Now()
	go func() {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, pollReq)
		done <- rec
	}()

	// Deliver a mail shortly after starting the long-poll.
	env, err := shyake.SealEnvelope(sID, shyake.Header{
		Sender:    sender,
		Recipient: rcpt,
		CreatedAt: now,
	}, rEnd, sEnd, &shyake.Content{
		ContentType: "text/plain",
		Subject:     "hi",
		Body:        "hello",
	})
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	envBytes, _ := env.Marshal()
	mailID := shyake.MailIDOf(envBytes)
	pow, _ := shyake.MintPow(context.Background(), shyake.MailChallenge(mailID), 16)
	body, _ := json.Marshal(map[string]string{"envelope": shyake.EncodeBase64(envBytes)})

	time.Sleep(50 * time.Millisecond)

	postReq := httptest.NewRequest(http.MethodPost, "http://"+cfg.Host+"/_shyake/v1/mail", bytes.NewReader(body))
	postReq.Host = cfg.Host
	postReq.RequestURI = "/_shyake/v1/mail"
	postReq.Header.Set("Shyake-Address", sender.String())
	postReq.Header.Set("Shyake-Key", "identity")
	postReq.Header.Set("Shyake-Time", strconv.FormatUint(now, 10))
	postReq.Header.Set("Shyake-Pow", shyake.EncodeBase64(pow[:]))
	postSig, _ := shyake.SignRequest(sID, &shyake.Request{
		Method:  http.MethodPost,
		Host:    cfg.Host,
		Path:    "mail",
		Address: sender,
		Key:     shyake.KeyIdentity,
		Time:    now,
		Body:    body,
	})
	postReq.Header.Set("Shyake-Signature", shyake.EncodeBase64(postSig[:]))
	postRec := httptest.NewRecorder()
	srv.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusCreated {
		t.Fatalf("post mail: status=%d body=%s", postRec.Code, postRec.Body.String())
	}

	select {
	case rec := <-done:
		elapsed := time.Since(start)
		if elapsed > 2*time.Second {
			t.Fatalf("long-poll took too long (%v), expected prompt wake", elapsed)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("long-poll status=%d body=%s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), mailID.String()) {
			t.Fatalf("long-poll response missing delivered mail_id: %s", rec.Body.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("long-poll did not return after delivery")
	}
}

func FuzzParseQueryStrict(f *testing.F) {
	f.Add("folder=inbox")
	f.Add("folder=inbox&limit=50&wait=10&after=0")
	f.Add("folder=inbox&folder=sent")
	f.Add("folder=")
	f.Add("=inbox")
	f.Add("")
	f.Fuzz(func(t *testing.T, q string) {
		params, ok := parseQueryStrict(q)
		if !ok {
			return
		}
		for k, v := range params {
			if k == "" || v == "" {
				t.Fatalf("empty key or value accepted for %q", q)
			}
		}
	})
}

func FuzzParseStrictUint(f *testing.F) {
	f.Add("0")
	f.Add("100")
	f.Add("18446744073709551615")
	f.Add("18446744073709551616")
	f.Add("-1")
	f.Add("+1")
	f.Add("1e5")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		n, ok := parseStrictUint(s)
		if !ok {
			return
		}
		for i := 0; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				t.Fatalf("non-digit accepted: %q -> %d", s, n)
			}
		}
	})
}
