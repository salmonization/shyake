package suite

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/salmonization/shyake/lib/go/shyake"
)

// Client sends HTTP requests to one Shyake instance during conformance tests.
type Client struct {
	Host    string
	PowBits int
	HTTP    *http.Client
	Auditor *LogAuditor
}

// ProbeClientLoopbackIP checks whether this host allows binding 127.0.0.2 so
// suite clients can use a distinct source IP for unported client IP log checks.
func ProbeClientLoopbackIP() bool {
	ln, err := net.Listen("tcp", clientLoopbackIP+":0")
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// NewClient returns a Client targeting host with redirects disabled.
func NewClient(host string, powBits int) *Client {
	if powBits == 0 {
		powBits = defaultPowBits
	}
	return &Client{
		Host:    host,
		PowBits: powBits,
		HTTP: &http.Client{
			Timeout: 35 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// SetLocalIP configures c's HTTP transport to dial from ip.
func (c *Client) SetLocalIP(ip string) {
	if ip == "" {
		return
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return
	}
	tr, ok := http.DefaultTransport.(*http.Transport)
	var cloned *http.Transport
	if ok {
		cloned = tr.Clone()
	} else {
		cloned = &http.Transport{}
	}
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		LocalAddr: &net.TCPAddr{IP: parsed},
	}
	cloned.DialContext = dialer.DialContext
	c.HTTP.Transport = cloned
}

// Resp holds an HTTP response from an instance.
type Resp struct {
	Status  int
	Headers http.Header
	Body    []byte
}

// AssertStatus fails t if r.Status != want.
func (r *Resp) AssertStatus(t *testing.T, want int) {
	t.Helper()
	if r.Status != want {
		t.Fatalf("status = %d, want %d; body: %s", r.Status, want, string(r.Body))
	}
}

// AssertError checks status and the JSON error code (SPEC.md §9.2), without
// checking the free-text message.
func (r *Resp) AssertError(t *testing.T, wantStatus int, wantCode string) {
	t.Helper()
	if r.Status != wantStatus {
		t.Fatalf(
			"status = %d, want %d (error %q); body: %s",
			r.Status, wantStatus, wantCode, string(r.Body),
		)
	}
	var obj map[string]any
	if err := json.Unmarshal(r.Body, &obj); err != nil {
		t.Fatalf("error response is not a JSON object: %v; body: %s", err, string(r.Body))
	}
	gotCode, ok := obj["error"].(string)
	if !ok {
		t.Fatalf("error response missing string 'error' field; body: %s", string(r.Body))
	}
	if gotCode != wantCode {
		t.Fatalf("error = %q, want %q; body: %s", gotCode, wantCode, string(r.Body))
	}
	if _, ok := obj["message"].(string); !ok {
		t.Fatalf("error response missing string 'message' field; body: %s", string(r.Body))
	}
}

// DecodeJSON unmarshals r.Body into dst and fails t on error.
func (r *Resp) DecodeJSON(t *testing.T, dst any) {
	t.Helper()
	if err := json.Unmarshal(r.Body, dst); err != nil {
		t.Fatalf("decode JSON: %v; body: %s", err, string(r.Body))
	}
}

// DoRaw sends an HTTP request with an unnormalized raw target after
// /_shyake/v1/ and an explicit Host header (SPEC.md §9.1).
func (c *Client) DoRaw(
	ctx context.Context,
	method, rawTarget, hostHeader string,
	headers map[string]string,
	body []byte,
) (*Resp, error) {
	c.Auditor.RecordRequest(rawTarget, headers, body)
	if hostHeader == "" {
		hostHeader = c.Host
	}
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+c.Host+"/", bodyReader)
	if err != nil {
		return nil, err
	}
	req.URL = &url.URL{
		Scheme: "http",
		Host:   c.Host,
		Opaque: "/_shyake/v1/" + rawTarget,
	}
	req.Host = hostHeader
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	httpResp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = httpResp.Body.Close() }()

	respBody, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, err
	}
	return &Resp{
		Status:  httpResp.StatusCode,
		Headers: httpResp.Header,
		Body:    respBody,
	}, nil
}

// DoSigned signs a request per SPEC.md §9.3 and sends it.
func (c *Client) DoSigned(
	ctx context.Context,
	method, target string,
	acct *Account,
	keyKind shyake.KeyKind,
	ts uint64,
	pow string,
	body []byte,
) (*Resp, error) {
	if ts == 0 {
		ts = NowUnix()
	}
	signer := acct.Identity
	if keyKind == shyake.KeyRecovery {
		signer = acct.Recovery
	}
	q := &shyake.Request{
		Method:  method,
		Host:    c.Host,
		Path:    target,
		Address: acct.Address,
		Key:     keyKind,
		Time:    ts,
		Body:    body,
	}
	sig, err := shyake.SignRequest(signer, q)
	if err != nil {
		return nil, fmt.Errorf("sign request: %w", err)
	}
	headers := map[string]string{
		"Shyake-Address":   acct.Address.String(),
		"Shyake-Key":       keyKind.String(),
		"Shyake-Time":      strconv.FormatUint(ts, 10),
		"Shyake-Signature": shyake.EncodeBase64(sig[:]),
	}
	if pow != "" {
		headers["Shyake-Pow"] = pow
	}
	return c.DoRaw(ctx, method, target, c.Host, headers, body)
}

// MintPowB64 mines a proof-of-work nonce for challenge at powBits and returns
// its base64url text form (SPEC.md §13.1).
func MintPowB64(t *testing.T, challenge []byte, powBits int) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nonce, err := shyake.MintPow(ctx, challenge, powBits)
	if err != nil {
		t.Fatalf("MintPow(bits=%d): %v", powBits, err)
	}
	return shyake.EncodeBase64(nonce[:])
}

// MustRegister registers acct on c's instance and asserts 201 Created
// (SPEC.md §9.5.3).
func (c *Client) MustRegister(t *testing.T, acct *Account, invite string) {
	t.Helper()
	resp := c.Register(t, acct, invite)
	resp.AssertStatus(t, http.StatusCreated)
}

// Register sends POST accounts for acct (SPEC.md §9.5.3).
func (c *Client) Register(t *testing.T, acct *Account, invite string) *Resp {
	t.Helper()
	idPub := acct.Identity.PublicKey()
	recPub := acct.Recovery.PublicKey()
	payload := map[string]any{
		"identity_key": shyake.EncodeBase64(idPub[:]),
		"recovery_key": shyake.EncodeBase64(recPub[:]),
		"endorsement":  shyake.EncodeBase64(acct.Endorsement.Marshal()),
	}
	if invite != "" {
		payload["invite"] = invite
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal register: %v", err)
	}
	pow := MintPowB64(
		t, shyake.RegistrationChallenge(acct.Fingerprint(), acct.Address), c.PowBits,
	)
	resp, err := c.DoSigned(
		context.Background(), http.MethodPost, "accounts",
		acct, shyake.KeyIdentity, 0, pow, body,
	)
	if err != nil {
		t.Fatalf("POST accounts: %v", err)
	}
	return resp
}

// SealMail constructs a valid signed envelope from sender to recip using
// lib/go/shyake (SPEC.md §6.5).
func SealMail(
	t *testing.T,
	sender, recip *Account,
	createdAt uint64,
	subject, bodyText string,
) ([]byte, shyake.MailID) {
	t.Helper()
	if createdAt == 0 {
		createdAt = NowUnix()
	}
	h := shyake.Header{
		Sender:    sender.Address,
		Recipient: recip.Address,
		CreatedAt: createdAt,
	}
	content := &shyake.Content{
		ContentType: shyake.ContentTypeText,
		Subject:     subject,
		Body:        bodyText,
	}
	env, err := shyake.SealEnvelope(
		sender.Identity, h, recip.Endorsement, sender.Endorsement, content,
	)
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}
	raw, err := env.Marshal()
	if err != nil {
		t.Fatalf("Envelope.Marshal: %v", err)
	}
	return raw, shyake.MailIDOf(raw)
}

// SubmitEnvelope sends POST mail for rawEnv with a valid PoW (SPEC.md §9.5.7).
func (c *Client) SubmitEnvelope(t *testing.T, sender *Account, rawEnv []byte, powBits int) *Resp {
	t.Helper()
	if powBits == 0 {
		powBits = c.PowBits
	}
	mailID := shyake.MailIDOf(rawEnv)
	pow := MintPowB64(t, shyake.MailChallenge(mailID), powBits)
	body, err := json.Marshal(map[string]string{
		"envelope": shyake.EncodeBase64(rawEnv),
	})
	if err != nil {
		t.Fatalf("marshal mail: %v", err)
	}
	resp, err := c.DoSigned(
		context.Background(), http.MethodPost, "mail",
		sender, shyake.KeyIdentity, 0, pow, body,
	)
	if err != nil {
		t.Fatalf("POST mail: %v", err)
	}
	return resp
}

// MustSubmitMail seals and submits a mail from sender to recip and asserts 201.
func (c *Client) MustSubmitMail(
	t *testing.T,
	sender, recip *Account,
	subject, bodyText string,
) ([]byte, shyake.MailID) {
	t.Helper()
	rawEnv, mailID := SealMail(t, sender, recip, 0, subject, bodyText)
	resp := c.SubmitEnvelope(t, sender, rawEnv, c.PowBits)
	resp.AssertStatus(t, http.StatusCreated)
	var out struct {
		MailID string `json:"mail_id"`
	}
	resp.DecodeJSON(t, &out)
	if out.MailID != mailID.String() {
		t.Fatalf("POST mail returned mail_id %q, want %q", out.MailID, mailID.String())
	}
	return rawEnv, mailID
}

// MailboxListResponse is the JSON shape of GET mail (SPEC.md §9.5.8).
type MailboxListResponse struct {
	Entries []MailboxEntry `json:"entries"`
	Cursor  string         `json:"cursor"`
}

// MailboxEntry is one entry in GET mail (SPEC.md §9.5.8).
type MailboxEntry struct {
	MailID     string `json:"mail_id"`
	Sender     string `json:"sender"`
	Recipient  string `json:"recipient"`
	CreatedAt  uint64 `json:"created_at"`
	ReceivedAt uint64 `json:"received_at"`
	Size       int    `json:"size"`
}

// MailGetResponse is the JSON shape of GET mail/<mail_id> (SPEC.md §9.5.9).
type MailGetResponse struct {
	Envelope   string   `json:"envelope"`
	Folders    []string `json:"folders"`
	ReceivedAt uint64   `json:"received_at"`
}

// BlocksResponse is the JSON shape of GET blocks (SPEC.md §9.5.10).
type BlocksResponse struct {
	Blocks []string `json:"blocks"`
}

// BurnResponse is the JSON shape of POST burn (SPEC.md §11.1 step 7).
type BurnResponse struct {
	Relay string `json:"relay"`
}
