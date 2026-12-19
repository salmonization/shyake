package suite

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/salmonization/shyake/lib/go/shyake"
)

const (
	notifyCloseBadMessage   websocket.StatusCode = 4000
	notifyCloseLoginFailed  websocket.StatusCode = 4001
	notifyCloseAccountGone  websocket.StatusCode = 4002
	notifyCloseTooManyConns websocket.StatusCode = 4003
	notifyMaxMessageBytes                        = 8192
)

func fetchDescriptor(t *testing.T, c *Client) *shyake.InstanceDescriptor {
	t.Helper()
	resp, err := c.DoRaw(
		context.Background(), http.MethodGet, "instance", c.Host, nil, nil,
	)
	if err != nil {
		t.Fatalf("GET instance: %v", err)
	}
	resp.AssertStatus(t, http.StatusOK)
	desc, err := shyake.ParseInstanceDescriptor(resp.Body)
	if err != nil {
		t.Fatalf("ParseInstanceDescriptor: %v; body: %s", err, string(resp.Body))
	}
	return desc
}

func dialNotify(
	ctx context.Context,
	c *Client,
	target string,
	headers http.Header,
) (*websocket.Conn, *Resp, error) {
	c.Auditor.RecordTarget(target)
	hc := &http.Client{
		Transport:     c.HTTP.Transport,
		CheckRedirect: c.HTTP.CheckRedirect,
	}
	opts := &websocket.DialOptions{
		HTTPClient: hc,
		HTTPHeader: headers,
		Host:       c.Host,
	}
	conn, httpResp, err := websocket.Dial(ctx, "ws://"+c.Host+"/_shyake/v1/"+target, opts)
	if httpResp == nil {
		return conn, nil, err
	}
	var body []byte
	if err != nil && httpResp.Body != nil {
		body, _ = io.ReadAll(httpResp.Body)
	}
	return conn, &Resp{
		Status:  httpResp.StatusCode,
		Headers: httpResp.Header,
		Body:    body,
	}, err
}

func openNotifyChannel(
	t *testing.T,
	c *Client,
	headers http.Header,
) (*websocket.Conn, [shyake.NotifyChallengeSize]byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, httpResp, err := dialNotify(ctx, c, "notify", headers)
	if err != nil {
		body := ""
		status := 0
		if httpResp != nil {
			status = httpResp.Status
			body = string(httpResp.Body)
		}
		t.Fatalf("dial GET notify: %v (status=%d body=%s)", err, status, body)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })

	typ, msg, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read notify challenge: %v", err)
	}
	if typ != websocket.MessageText {
		t.Fatalf("challenge frame type = %v, want text", typ)
	}
	var out struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(msg, &out); err != nil {
		t.Fatalf("unmarshal challenge: %v; raw: %s", err, string(msg))
	}
	raw, err := shyake.DecodeBase64(out.Challenge)
	if err != nil {
		t.Fatalf("DecodeBase64 challenge: %v; raw: %q", err, out.Challenge)
	}
	if len(raw) != shyake.NotifyChallengeSize {
		t.Fatalf("challenge length = %d, want %d", len(raw), shyake.NotifyChallengeSize)
	}
	c.Auditor.RecordBinaryBase64(out.Challenge)
	var chal [shyake.NotifyChallengeSize]byte
	copy(chal[:], raw)
	return conn, chal
}

func buildNotifyLoginJSON(
	t *testing.T,
	c *Client,
	acct *Account,
	chal [shyake.NotifyChallengeSize]byte,
) []byte {
	t.Helper()
	sig, err := shyake.SignNotifyLogin(acct.Identity, &shyake.NotifyLogin{
		Host:      c.Host,
		Address:   acct.Address,
		Challenge: chal,
	})
	if err != nil {
		t.Fatalf("SignNotifyLogin: %v", err)
	}
	sigB64 := shyake.EncodeBase64(sig[:])
	c.Auditor.RecordAddress(acct.Address.String())
	c.Auditor.RecordBinaryBase64(sigB64)
	payload, err := json.Marshal(map[string]string{
		"address":   acct.Address.String(),
		"signature": sigB64,
	})
	if err != nil {
		t.Fatalf("marshal login: %v", err)
	}
	return payload
}

func assertNotifyReady(t *testing.T, conn *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	typ, msg, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read ready: %v (close=%d)", err, websocket.CloseStatus(err))
	}
	if typ != websocket.MessageText {
		t.Fatalf("ready frame type = %v, want text", typ)
	}
	var obj map[string]any
	if err := json.Unmarshal(msg, &obj); err != nil {
		t.Fatalf("unmarshal ready: %v; raw: %s", err, string(msg))
	}
	ready, ok := obj["ready"].(bool)
	if !ok || !ready || len(obj) != 1 {
		t.Fatalf("ready message = %s, want {\"ready\":true}", string(msg))
	}
}

func loginNotifyChannel(
	t *testing.T,
	c *Client,
	acct *Account,
	headers http.Header,
) *websocket.Conn {
	t.Helper()
	conn, chal := openNotifyChannel(t, c, headers)
	payload := buildNotifyLoginJSON(t, c, acct, chal)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := conn.Write(ctx, websocket.MessageText, payload); err != nil {
		t.Fatalf("write notify login: %v", err)
	}
	assertNotifyReady(t, conn)
	return conn
}

func assertNotifyClosed(
	t *testing.T,
	conn *websocket.Conn,
	want websocket.StatusCode,
	timeout time.Duration,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	typ, msg, err := conn.Read(ctx)
	if err == nil {
		t.Fatalf("got message (%v) %q, want close %d", typ, string(msg), want)
	}
	got := websocket.CloseStatus(err)
	if got != want {
		t.Fatalf("close code = %d (err=%v), want %d", got, err, want)
	}
}

func writeAndExpectClose(
	t *testing.T,
	conn *websocket.Conn,
	typ websocket.MessageType,
	data []byte,
	want websocket.StatusCode,
	timeout time.Duration,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if err := conn.Write(ctx, typ, data); err != nil {
		if got := websocket.CloseStatus(err); got == want {
			return
		}
		// Server may have already queued a close frame before write errored.
		assertNotifyClosed(t, conn, want, timeout)
		return
	}
	assertNotifyClosed(t, conn, want, timeout)
}

func readNotifyFolder(t *testing.T, conn *websocket.Conn, timeout time.Duration) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	typ, msg, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read notification: %v (close=%d)", err, websocket.CloseStatus(err))
	}
	if typ != websocket.MessageText {
		t.Fatalf("notification frame type = %v, want text", typ)
	}
	var obj map[string]any
	if err := json.Unmarshal(msg, &obj); err != nil {
		t.Fatalf("unmarshal notification: %v; raw: %s", err, string(msg))
	}
	folder, ok := obj["folder"].(string)
	if !ok || len(obj) != 1 || (folder != "inbox" && folder != "sent") {
		t.Fatalf("notification = %s, want {\"folder\":\"inbox\"|\"sent\"}", string(msg))
	}
	return folder
}

func assertTextPingPong(t *testing.T, conn *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := conn.Write(ctx, websocket.MessageText, []byte("ping")); err != nil {
		t.Fatalf("write text ping: %v", err)
	}
	typ, msg, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read text pong: %v", err)
	}
	if typ != websocket.MessageText || string(msg) != "pong" {
		t.Fatalf("got (%v) %q, want text \"pong\"", typ, string(msg))
	}
}

func testInstanceNotifyChannel(t *testing.T, env *instanceEnv) {
	c := env.openClient
	desc := fetchDescriptor(t, c)

	// SPEC.md §4.1.10, §9.6: when the descriptor does not set notify to true,
	// GET notify MUST answer 400 bad_request, and remaining channel tests skip.
	if !desc.Notify {
		resp, err := c.DoRaw(
			context.Background(), http.MethodGet, "notify", c.Host, nil, nil,
		)
		if err != nil {
			t.Fatalf("GET notify (disabled): %v", err)
		}
		resp.AssertError(t, http.StatusBadRequest, "bad_request")

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, wsResp, wsErr := dialNotify(ctx, c, "notify", nil)
		if wsErr == nil {
			_ = conn.CloseNow()
			t.Fatal("WebSocket upgrade to GET notify succeeded when notify is false")
		}
		if wsResp == nil {
			t.Fatalf("dial GET notify (disabled): no HTTP response: %v", wsErr)
		}
		wsResp.AssertError(t, http.StatusBadRequest, "bad_request")

		t.Skip("instance descriptor does not advertise notify: true (SPEC.md §9.6)")
	}

	// SPEC.md §9.6 Opening: query rejected, non-upgrade rejected, arbitrary
	// Origin allowed, 32-byte unique challenges per channel.
	t.Run("Opening", func(t *testing.T) {
		t.Run("query_rejected", func(t *testing.T) {
			bg := context.Background()
			resp, err := c.DoRaw(bg, http.MethodGet, "notify?foo=bar", c.Host, nil, nil)
			if err != nil {
				t.Fatalf("GET notify?foo=bar: %v", err)
			}
			resp.AssertError(t, http.StatusBadRequest, "bad_request")

			ctx, cancel := context.WithTimeout(bg, 5*time.Second)
			defer cancel()
			conn, wsResp, wsErr := dialNotify(ctx, c, "notify?foo=bar", nil)
			if wsErr == nil {
				_ = conn.CloseNow()
				t.Fatal("WS upgrade with query succeeded, want 400 bad_request")
			}
			if wsResp == nil {
				t.Fatalf("dial notify?foo=bar: no HTTP response: %v", wsErr)
			}
			wsResp.AssertError(t, http.StatusBadRequest, "bad_request")
		})

		t.Run("non_upgrade_rejected", func(t *testing.T) {
			resp, err := c.DoRaw(
				context.Background(), http.MethodGet, "notify", c.Host, nil, nil,
			)
			if err != nil {
				t.Fatalf("plain GET notify: %v", err)
			}
			resp.AssertError(t, http.StatusBadRequest, "bad_request")
		})

		t.Run("other_origin_allowed", func(t *testing.T) {
			acct := mustNewAccount(t, env.open.Host, "")
			c.MustRegister(t, acct, "")
			hdrs := http.Header{"Origin": []string{"https://other.example"}}
			_ = loginNotifyChannel(t, c, acct, hdrs)
		})

		t.Run("unique_32_byte_challenges", func(t *testing.T) {
			_, chal1 := openNotifyChannel(t, c, nil)
			_, chal2 := openNotifyChannel(t, c, nil)
			if chal1 == chal2 {
				t.Fatal("two notification channels received the same challenge")
			}
		})

		// SPEC.md §9.6, docs/DECISIONS.md D49: a WebSocket upgrade requires
		// one Upgrade header with the single ASCII-case-insensitive token
		// websocket, Connection with token Upgrade, one 16-byte base64
		// Sec-WebSocket-Key, and Sec-WebSocket-Version: 13. Platforms may
		// handle Connection, key, or version before the instance sees them,
		// so those malformed cases accept 400 bad_request or the platform's
		// answer (101, non-JSON 400, or 426), while wrong versions still
		// require Sec-WebSocket-Version: 13.
		t.Run("Handshake", func(t *testing.T) {
			validKey := base64.StdEncoding.EncodeToString(make([]byte, 16))
			shortKey := base64.StdEncoding.EncodeToString(make([]byte, 15))

			strictCases := []struct {
				name    string
				headers []rawHeader
			}{
				{
					"upgrade_h2c",
					[]rawHeader{
						{"Connection", "Upgrade"},
						{"Upgrade", "h2c"},
						{"Sec-WebSocket-Key", validKey},
						{"Sec-WebSocket-Version", "13"},
					},
				},
				{
					"upgrade_list",
					[]rawHeader{
						{"Connection", "Upgrade"},
						{"Upgrade", "h2c, websocket"},
						{"Sec-WebSocket-Key", validKey},
						{"Sec-WebSocket-Version", "13"},
					},
				},
				{
					"upgrade_two_headers",
					[]rawHeader{
						{"Connection", "Upgrade"},
						{"Upgrade", "websocket"},
						{"Upgrade", "websocket"},
						{"Sec-WebSocket-Key", validKey},
						{"Sec-WebSocket-Version", "13"},
					},
				},
				{
					"upgrade_kelvin",
					[]rawHeader{
						{"Connection", "Upgrade"},
						{"Upgrade", "websoc\u212Aet"},
						{"Sec-WebSocket-Key", validKey},
						{"Sec-WebSocket-Version", "13"},
					},
				},
				{
					"upgrade_long_s",
					[]rawHeader{
						{"Connection", "Upgrade"},
						{"Upgrade", "web\u017Focket"},
						{"Sec-WebSocket-Key", validKey},
						{"Sec-WebSocket-Version", "13"},
					},
				},
			}
			for _, tc := range strictCases {
				t.Run(tc.name, func(t *testing.T) {
					r, conn, _ := sendRawNotifyHandshake(
						t, c, env.clientIP, tc.headers,
					)
					if conn != nil {
						_ = conn.Close()
					}
					r.AssertError(t, http.StatusBadRequest, "bad_request")
					t.Logf("observed: 400 bad_request (JSON)")
				})
			}

			relaxedCases := []struct {
				name             string
				headers          []rawHeader
				allow101         bool
				allowPlain400    bool
				requireVersion13 bool
			}{
				{
					"missing_connection",
					[]rawHeader{
						{"Upgrade", "websocket"},
						{"Sec-WebSocket-Key", validKey},
						{"Sec-WebSocket-Version", "13"},
					},
					true, true, false,
				},
				{
					"connection_keep_alive",
					[]rawHeader{
						{"Connection", "keep-alive"},
						{"Upgrade", "websocket"},
						{"Sec-WebSocket-Key", validKey},
						{"Sec-WebSocket-Version", "13"},
					},
					true, true, false,
				},
				{
					"missing_key",
					[]rawHeader{
						{"Connection", "Upgrade"},
						{"Upgrade", "websocket"},
						{"Sec-WebSocket-Version", "13"},
					},
					true, true, false,
				},
				{
					"short_key_15_bytes",
					[]rawHeader{
						{"Connection", "Upgrade"},
						{"Upgrade", "websocket"},
						{"Sec-WebSocket-Key", shortKey},
						{"Sec-WebSocket-Version", "13"},
					},
					true, true, false,
				},
				{
					"invalid_base64_key",
					[]rawHeader{
						{"Connection", "Upgrade"},
						{"Upgrade", "websocket"},
						{"Sec-WebSocket-Key", "not!base64!key!!"},
						{"Sec-WebSocket-Version", "13"},
					},
					true, true, false,
				},
				{
					"duplicate_key",
					[]rawHeader{
						{"Connection", "Upgrade"},
						{"Upgrade", "websocket"},
						{"Sec-WebSocket-Key", validKey},
						{"Sec-WebSocket-Key", validKey},
						{"Sec-WebSocket-Version", "13"},
					},
					true, true, false,
				},
				{
					"missing_version",
					[]rawHeader{
						{"Connection", "Upgrade"},
						{"Upgrade", "websocket"},
						{"Sec-WebSocket-Key", validKey},
					},
					false, true, false,
				},
				{
					"version_8",
					[]rawHeader{
						{"Connection", "Upgrade"},
						{"Upgrade", "websocket"},
						{"Sec-WebSocket-Key", validKey},
						{"Sec-WebSocket-Version", "8"},
					},
					false, true, true,
				},
				{
					"two_versions",
					[]rawHeader{
						{"Connection", "Upgrade"},
						{"Upgrade", "websocket"},
						{"Sec-WebSocket-Key", validKey},
						{"Sec-WebSocket-Version", "13"},
						{"Sec-WebSocket-Version", "8"},
					},
					false, false, true,
				},
			}
			for _, tc := range relaxedCases {
				t.Run(tc.name, func(t *testing.T) {
					r, conn, _ := sendRawNotifyHandshake(
						t, c, env.clientIP, tc.headers,
					)
					if conn != nil {
						_ = conn.Close()
					}
					ver := r.Headers.Get("Sec-WebSocket-Version")
					switch r.Status {
					case http.StatusBadRequest:
						if json.Valid(r.Body) {
							r.AssertError(
								t, http.StatusBadRequest,
								"bad_request",
							)
							t.Logf(
								"observed: 400 bad_request "+
									"(JSON), version=%q",
								ver,
							)
						} else if tc.allowPlain400 {
							body := strings.TrimSpace(string(r.Body))
							t.Logf(
								"observed: 400 non-JSON (%q), "+
									"version=%q",
								body, ver,
							)
						} else {
							t.Fatalf(
								"status = 400 non-JSON, want "+
									"JSON bad_request or 426; "+
									"body: %s",
								string(r.Body),
							)
						}
					case http.StatusSwitchingProtocols:
						if !tc.allow101 {
							t.Fatalf(
								"status = 101, not allowed for %s",
								tc.name,
							)
						}
						t.Logf("observed: 101 Switching Protocols")
					case http.StatusUpgradeRequired:
						body := strings.TrimSpace(string(r.Body))
						t.Logf(
							"observed: 426 Upgrade Required (%q), "+
								"version=%q",
							body, ver,
						)
					default:
						t.Fatalf(
							"status = %d, unexpected handshake "+
								"answer; body: %s",
							r.Status, string(r.Body),
						)
					}
					if tc.requireVersion13 && ver != "13" {
						t.Fatalf("version = %q, want 13", ver)
					}
				})
			}

			t.Run("valid_tokens_case_and_list", func(t *testing.T) {
				hdrs := []rawHeader{
					{"Connection", "keep-alive, Upgrade"},
					{"Upgrade", "WebSocket"},
					{"Sec-WebSocket-Key", validKey},
					{"Sec-WebSocket-Version", "13"},
				}
				r, conn, br := sendRawNotifyHandshake(t, c, env.clientIP, hdrs)
				if conn != nil {
					defer func() { _ = conn.Close() }()
				}
				r.AssertStatus(t, http.StatusSwitchingProtocols)
				msg := readRawWSTextFrame(t, br)
				var out struct {
					Challenge string `json:"challenge"`
				}
				if err := json.Unmarshal(msg, &out); err != nil {
					t.Fatalf("unmarshal challenge: %v (%s)", err, string(msg))
				}
				raw, err := shyake.DecodeBase64(out.Challenge)
				if err != nil {
					t.Fatalf("decode challenge: %v (%q)", err, out.Challenge)
				}
				if len(raw) != shyake.NotifyChallengeSize {
					t.Fatalf(
						"challenge length = %d, want %d",
						len(raw), shyake.NotifyChallengeSize,
					)
				}
				c.Auditor.RecordBinaryBase64(out.Challenge)
				// Send a minimal masked RFC 6455 close frame before closing TCP.
				_, _ = conn.Write([]byte{0x88, 0x80, 0x00, 0x00, 0x00, 0x00})
			})
		})
	})

	// SPEC.md §9.6 Login, Rules: valid login gets ready; invalid logins close
	// with 4001; protocol errors and messages > 8192 bytes close with 4000.
	t.Run("Login", func(t *testing.T) {
		acct := mustNewAccount(t, env.open.Host, "")
		other := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, acct, "")
		c.MustRegister(t, other, "")

		t.Run("valid_login", func(t *testing.T) {
			_ = loginNotifyChannel(t, c, acct, nil)
		})

		t.Run("LoginRejected4001", func(t *testing.T) {
			sendLogin := func(t *testing.T, conn *websocket.Conn, addr, sigB64 string) {
				t.Helper()
				body, err := json.Marshal(map[string]string{
					"address":   addr,
					"signature": sigB64,
				})
				if err != nil {
					t.Fatalf("marshal login: %v", err)
				}
				writeAndExpectClose(
					t, conn, websocket.MessageText, body,
					notifyCloseLoginFailed, 5*time.Second,
				)
			}

			t.Run("wrong_signature", func(t *testing.T) {
				conn, chal := openNotifyChannel(t, c, nil)
				login := &shyake.NotifyLogin{
					Host:      c.Host,
					Address:   acct.Address,
					Challenge: chal,
				}
				sig, err := shyake.SignNotifyLogin(other.Identity, login)
				if err != nil {
					t.Fatalf("SignNotifyLogin: %v", err)
				}
				sigB64 := shyake.EncodeBase64(sig[:])
				sendLogin(t, conn, acct.Address.String(), sigB64)
			})

			t.Run("wrong_challenge", func(t *testing.T) {
				conn, chal := openNotifyChannel(t, c, nil)
				badChal := chal
				badChal[0] ^= 0xff
				login := &shyake.NotifyLogin{
					Host:      c.Host,
					Address:   acct.Address,
					Challenge: badChal,
				}
				sig, err := shyake.SignNotifyLogin(acct.Identity, login)
				if err != nil {
					t.Fatalf("SignNotifyLogin: %v", err)
				}
				sigB64 := shyake.EncodeBase64(sig[:])
				sendLogin(t, conn, acct.Address.String(), sigB64)
			})

			t.Run("wrong_host", func(t *testing.T) {
				conn, chal := openNotifyChannel(t, c, nil)
				login := &shyake.NotifyLogin{
					Host:      "other.example",
					Address:   acct.Address,
					Challenge: chal,
				}
				sig, err := shyake.SignNotifyLogin(acct.Identity, login)
				if err != nil {
					t.Fatalf("SignNotifyLogin: %v", err)
				}
				sigB64 := shyake.EncodeBase64(sig[:])
				sendLogin(t, conn, acct.Address.String(), sigB64)
			})

			t.Run("recovery_key", func(t *testing.T) {
				conn, chal := openNotifyChannel(t, c, nil)
				login := &shyake.NotifyLogin{
					Host:      c.Host,
					Address:   acct.Address,
					Challenge: chal,
				}
				sig, err := shyake.SignNotifyLogin(acct.Recovery, login)
				if err != nil {
					t.Fatalf("SignNotifyLogin: %v", err)
				}
				sigB64 := shyake.EncodeBase64(sig[:])
				sendLogin(t, conn, acct.Address.String(), sigB64)
			})

			t.Run("wrong_context", func(t *testing.T) {
				conn, chal := openNotifyChannel(t, c, nil)
				login := &shyake.NotifyLogin{
					Host:      c.Host,
					Address:   acct.Address,
					Challenge: chal,
				}
				sb, err := login.SigningBytes()
				if err != nil {
					t.Fatalf("SigningBytes: %v", err)
				}
				sig, err := SignRaw(acct.Identity, CtxRequest, sb)
				if err != nil {
					t.Fatalf("SignRaw: %v", err)
				}
				sigB64 := shyake.EncodeBase64(sig[:])
				sendLogin(t, conn, acct.Address.String(), sigB64)
			})

			t.Run("unknown_account", func(t *testing.T) {
				ghost := mustNewAccount(t, env.open.Host, "")
				conn, chal := openNotifyChannel(t, c, nil)
				payload := buildNotifyLoginJSON(t, c, ghost, chal)
				writeAndExpectClose(
					t, conn, websocket.MessageText, payload,
					notifyCloseLoginFailed, 5*time.Second,
				)
			})

			t.Run("noncanonical_address", func(t *testing.T) {
				conn, chal := openNotifyChannel(t, c, nil)
				login := &shyake.NotifyLogin{
					Host:      c.Host,
					Address:   acct.Address,
					Challenge: chal,
				}
				sig, err := shyake.SignNotifyLogin(acct.Identity, login)
				if err != nil {
					t.Fatalf("SignNotifyLogin: %v", err)
				}
				upperAddr := strings.ToUpper(acct.Address.Local()) +
					"@" + acct.Address.Host()
				sigB64 := shyake.EncodeBase64(sig[:])
				sendLogin(t, conn, upperAddr, sigB64)
			})

			t.Run("destroyed_account", func(t *testing.T) {
				doomed := mustNewAccount(t, env.open.Host, "")
				c.MustRegister(t, doomed, "")
				respDel, err := c.DoSigned(
					context.Background(), http.MethodDelete,
					"accounts/"+doomed.Address.String(),
					doomed, shyake.KeyRecovery, 0, "", nil,
				)
				if err != nil {
					t.Fatalf("DELETE doomed: %v", err)
				}
				respDel.AssertStatus(t, http.StatusOK)

				conn, chal := openNotifyChannel(t, c, nil)
				payload := buildNotifyLoginJSON(t, c, doomed, chal)
				writeAndExpectClose(
					t, conn, websocket.MessageText, payload,
					notifyCloseLoginFailed, 5*time.Second,
				)
			})

			t.Run("undecodable_signature", func(t *testing.T) {
				conn, _ := openNotifyChannel(t, c, nil)
				sendLogin(t, conn, acct.Address.String(), "!!not-base64!!")
			})
		})

		t.Run("ProtocolErrors4000", func(t *testing.T) {
			t.Run("binary_message", func(t *testing.T) {
				conn, _ := openNotifyChannel(t, c, nil)
				writeAndExpectClose(
					t, conn, websocket.MessageBinary, []byte("hello"),
					notifyCloseBadMessage, 5*time.Second,
				)
			})

			t.Run("not_json", func(t *testing.T) {
				conn, _ := openNotifyChannel(t, c, nil)
				writeAndExpectClose(
					t, conn, websocket.MessageText, []byte("{not json"),
					notifyCloseBadMessage, 5*time.Second,
				)
			})

			t.Run("json_array", func(t *testing.T) {
				conn, _ := openNotifyChannel(t, c, nil)
				writeAndExpectClose(
					t, conn, websocket.MessageText, []byte("[]"),
					notifyCloseBadMessage, 5*time.Second,
				)
			})

			t.Run("missing_signature", func(t *testing.T) {
				conn, _ := openNotifyChannel(t, c, nil)
				body, _ := json.Marshal(map[string]string{
					"address": acct.Address.String(),
				})
				writeAndExpectClose(
					t, conn, websocket.MessageText, body,
					notifyCloseBadMessage, 5*time.Second,
				)
			})

			t.Run("address_number", func(t *testing.T) {
				conn, chal := openNotifyChannel(t, c, nil)
				login := &shyake.NotifyLogin{
					Host:      c.Host,
					Address:   acct.Address,
					Challenge: chal,
				}
				sig, err := shyake.SignNotifyLogin(acct.Identity, login)
				if err != nil {
					t.Fatalf("SignNotifyLogin: %v", err)
				}
				body, _ := json.Marshal(map[string]any{
					"address":   123,
					"signature": shyake.EncodeBase64(sig[:]),
				})
				writeAndExpectClose(
					t, conn, websocket.MessageText, body,
					notifyCloseBadMessage, 5*time.Second,
				)
			})

			t.Run("post_ready_message", func(t *testing.T) {
				conn := loginNotifyChannel(t, c, acct, nil)
				writeAndExpectClose(
					t, conn, websocket.MessageText, []byte(`{"hello":"world"}`),
					notifyCloseBadMessage, 5*time.Second,
				)
			})
		})

		t.Run("MessageSizeLimit", func(t *testing.T) {
			padLogin := func(t *testing.T, payload []byte, want int) []byte {
				t.Helper()
				if len(payload) > want {
					t.Fatalf("login size %d > %d", len(payload), want)
				}
				pad := strings.Repeat(" ", want-len(payload))
				return append(append([]byte(nil), payload...), pad...)
			}

			t.Run("exact_8192_bytes", func(t *testing.T) {
				conn, chal := openNotifyChannel(t, c, nil)
				raw := buildNotifyLoginJSON(t, c, acct, chal)
				payload := padLogin(t, raw, notifyMaxMessageBytes)
				bg := context.Background()
				ctx, cancel := context.WithTimeout(bg, 5*time.Second)
				defer cancel()
				err := conn.Write(ctx, websocket.MessageText, payload)
				if err != nil {
					t.Fatalf("write 8192-byte login: %v", err)
				}
				assertNotifyReady(t, conn)
			})

			t.Run("oversized_8193_bytes", func(t *testing.T) {
				conn, chal := openNotifyChannel(t, c, nil)
				raw := buildNotifyLoginJSON(t, c, acct, chal)
				payload := padLogin(t, raw, notifyMaxMessageBytes+1)
				writeAndExpectClose(
					t, conn, websocket.MessageText, payload,
					notifyCloseBadMessage, 5*time.Second,
				)
			})
		})
	})

	// SPEC.md §9.6 Keeping the channel open: text ping -> pong before and
	// after login; RFC 6455 protocol ping -> pong.
	t.Run("Ping", func(t *testing.T) {
		acct := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, acct, "")

		t.Run("text_ping_before_and_after_login", func(t *testing.T) {
			conn, chal := openNotifyChannel(t, c, nil)
			assertTextPingPong(t, conn)

			payload := buildNotifyLoginJSON(t, c, acct, chal)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := conn.Write(ctx, websocket.MessageText, payload); err != nil {
				t.Fatalf("write login after ping: %v", err)
			}
			assertNotifyReady(t, conn)
			assertTextPingPong(t, conn)
		})

		t.Run("protocol_ping", func(t *testing.T) {
			conn := loginNotifyChannel(t, c, acct, nil)
			bg := context.Background()
			readCtx, cancelRead := context.WithCancel(bg)
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _, _ = conn.Read(readCtx)
			}()

			pingCtx, cancelPing := context.WithTimeout(bg, 5*time.Second)
			defer cancelPing()
			err := conn.Ping(pingCtx)
			cancelRead()
			_ = conn.CloseNow()
			<-done
			if err != nil {
				t.Fatalf("protocol ping: %v", err)
			}
		})
	})

	// SPEC.md §9.6 Notifications: inbox for recipient, sent for sender, both
	// for self-mail, and no cross-account leakage.
	t.Run("Notifications", func(t *testing.T) {
		t.Run("sender_and_recipient", func(t *testing.T) {
			flatWhite := mustNewAccount(t, env.open.Host, "")
			salmon := mustNewAccount(t, env.open.Host, "")
			c.MustRegister(t, flatWhite, "")
			c.MustRegister(t, salmon, "")

			chSender := loginNotifyChannel(t, c, flatWhite, nil)
			chRecip := loginNotifyChannel(t, c, salmon, nil)

			c.MustSubmitMail(t, flatWhite, salmon, "notify", "hello")

			if got := readNotifyFolder(t, chRecip, 5*time.Second); got != "inbox" {
				t.Fatalf("recipient notification folder = %q, want inbox", got)
			}
			if got := readNotifyFolder(t, chSender, 5*time.Second); got != "sent" {
				t.Fatalf("sender notification folder = %q, want sent", got)
			}
		})

		t.Run("self_mail", func(t *testing.T) {
			selfAcct := mustNewAccount(t, env.open.Host, "")
			c.MustRegister(t, selfAcct, "")
			ch := loginNotifyChannel(t, c, selfAcct, nil)

			c.MustSubmitMail(t, selfAcct, selfAcct, "self notify", "body")

			seen := map[string]bool{}
			deadline := time.Now().Add(5 * time.Second)
			for !seen["inbox"] || !seen["sent"] {
				rem := time.Until(deadline)
				if rem <= 0 {
					t.Fatalf("self-mail folders timed out; saw %v", seen)
				}
				seen[readNotifyFolder(t, ch, rem)] = true
			}
		})

		t.Run("no_cross_account_leak", func(t *testing.T) {
			env.mockPeer.SetRelayHandler(nil)
			acctA := mustNewAccount(t, env.open.Host, "")
			acctB := mustNewAccount(t, env.open.Host, "")
			c.MustRegister(t, acctA, "")
			c.MustRegister(t, acctB, "")
			remote := mustNewAccount(t, env.mockPeer.Host, "")
			env.mockPeer.AddAccount(remote)

			chB := loginNotifyChannel(t, c, acctB, nil)

			// First mail: inbound relay to acctA creates only an inbox entry
			// for acctA on this instance.
			rawToA, idToA := SealMail(t, remote, acctA, 0, "to A", "body")
			powToA := MintPowB64(t, shyake.MailChallenge(idToA), c.PowBits)
			relayBody, _ := json.Marshal(map[string]string{
				"envelope": shyake.EncodeBase64(rawToA),
				"pow":      powToA,
			})
			respRelay, err := c.DoRaw(
				context.Background(), http.MethodPost,
				"relay", c.Host, nil, relayBody,
			)
			if err != nil {
				t.Fatalf("POST relay to acctA: %v", err)
			}
			respRelay.AssertStatus(t, http.StatusCreated)

			// Second mail: outbound from acctB to mockPeer creates only a sent
			// entry for acctB. The first message on chB MUST be sent, not inbox.
			c.MustSubmitMail(t, acctB, remote, "from B", "body")

			if got := readNotifyFolder(t, chB, 5*time.Second); got != "sent" {
				t.Fatalf("acctB first notification = %q, want sent", got)
			}
		})
	})

	// SPEC.md §9.6 Rules: replacing identity or destroying an account closes
	// all its channels with 4002, while leaving other accounts' channels open.
	t.Run("CloseOnReplaceAndDestroy", func(t *testing.T) {
		t.Run("identity_replacement", func(t *testing.T) {
			acct := mustNewAccount(t, env.open.Host, "")
			bystander := mustNewAccount(t, env.open.Host, "")
			c.MustRegister(t, acct, "")
			c.MustRegister(t, bystander, "")

			ch1 := loginNotifyChannel(t, c, acct, nil)
			ch2 := loginNotifyChannel(t, c, acct, nil)
			chOther := loginNotifyChannel(t, c, bystander, nil)

			newID, err := shyake.NewSigningKey()
			if err != nil {
				t.Fatalf("NewSigningKey: %v", err)
			}
			newRec, err := shyake.NewSigningKey()
			if err != nil {
				t.Fatalf("NewSigningKey rec: %v", err)
			}
			newKEM, err := shyake.NewKEMKey()
			if err != nil {
				t.Fatalf("NewKEMKey: %v", err)
			}
			now := NowUnix()
			newEnd, err := shyake.SignEndorsement(
				newID, newKEM.PublicKey(), now-60, now+30*24*3600,
			)
			if err != nil {
				t.Fatalf("SignEndorsement: %v", err)
			}
			stmt, err := shyake.SignReplacement(
				acct.Recovery, acct.Address, acct.Fingerprint(),
				newID.PublicKey(), newRec.PublicKey(), now,
			)
			if err != nil {
				t.Fatalf("SignReplacement: %v", err)
			}
			stmtRaw, _ := stmt.Marshal()
			repBody, _ := json.Marshal(map[string]string{
				"statement":   shyake.EncodeBase64(stmtRaw),
				"endorsement": shyake.EncodeBase64(newEnd.Marshal()),
			})
			respRep, err := c.DoSigned(
				context.Background(), http.MethodPost,
				"accounts/"+acct.Address.String()+"/replacement",
				acct, shyake.KeyRecovery, 0, "", repBody,
			)
			if err != nil {
				t.Fatalf("POST replacement: %v", err)
			}
			respRep.AssertStatus(t, http.StatusOK)

			assertNotifyClosed(t, ch1, notifyCloseAccountGone, 5*time.Second)
			assertNotifyClosed(t, ch2, notifyCloseAccountGone, 5*time.Second)
			assertTextPingPong(t, chOther)
		})

		t.Run("account_destruction", func(t *testing.T) {
			doomed := mustNewAccount(t, env.open.Host, "")
			bystander := mustNewAccount(t, env.open.Host, "")
			c.MustRegister(t, doomed, "")
			c.MustRegister(t, bystander, "")

			ch1 := loginNotifyChannel(t, c, doomed, nil)
			ch2 := loginNotifyChannel(t, c, doomed, nil)
			chOther := loginNotifyChannel(t, c, bystander, nil)

			respDel, err := c.DoSigned(
				context.Background(), http.MethodDelete,
				"accounts/"+doomed.Address.String(),
				doomed, shyake.KeyRecovery, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("DELETE doomed: %v", err)
			}
			respDel.AssertStatus(t, http.StatusOK)

			assertNotifyClosed(t, ch1, notifyCloseAccountGone, 5*time.Second)
			assertNotifyClosed(t, ch2, notifyCloseAccountGone, 5*time.Second)
			assertTextPingPong(t, chOther)
		})
	})

	// SPEC.md §9.6 Rules: an instance SHOULD allow at least 8 logged-in
	// channels per account and closes a channel over its limit with 4003.
	// The suite assumes the default per-account limit of 8 (suite README).
	t.Run("ChannelLimit", func(t *testing.T) {
		acct := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, acct, "")

		conns := make([]*websocket.Conn, 0, 8)
		for range 8 {
			conns = append(conns, loginNotifyChannel(t, c, acct, nil))
		}
		defer func() {
			for _, conn := range conns {
				_ = conn.CloseNow()
			}
		}()

		ch9, chal9 := openNotifyChannel(t, c, nil)
		payload9 := buildNotifyLoginJSON(t, c, acct, chal9)
		writeAndExpectClose(
			t, ch9, websocket.MessageText, payload9,
			notifyCloseTooManyConns, 5*time.Second,
		)
	})

	// SPEC.md §9.6 Rules, §13.4: opening a channel logs GET notify once, and
	// login, ping, and closing emit no extra notify lines or account address.
	t.Run("Logging", func(t *testing.T) {
		logAcct := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, logAcct, "")

		before := len(env.open.Logs())
		conn, chal := openNotifyChannel(t, c, nil)
		payload := buildNotifyLoginJSON(t, c, logAcct, chal)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := conn.Write(ctx, websocket.MessageText, payload); err != nil {
			t.Fatalf("write notify login: %v", err)
		}
		assertNotifyReady(t, conn)
		assertTextPingPong(t, conn)
		_ = conn.Close(websocket.StatusNormalClosure, "")

		// Wait briefly for the server to flush request logs.
		var delta string
		if strings.Contains(env.open.Logs(), "GET ") {
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				all := env.open.Logs()
				if len(all) > before {
					delta = all[before:]
					if strings.Contains(delta, "GET notify") {
						break
					}
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
		time.Sleep(150 * time.Millisecond)
		allLogs := env.open.Logs()
		if len(allLogs) >= before {
			delta = allLogs[before:]
		}

		var notifyLines []string
		for _, line := range strings.Split(delta, "\n") {
			if strings.Contains(line, "notify") {
				notifyLines = append(notifyLines, line)
			}
			if strings.Contains(line, logAcct.Address.String()) {
				t.Fatalf("notify log leaked address %q: %s", logAcct.Address, line)
			}
		}
		if len(notifyLines) > 1 {
			t.Fatalf(
				"got %d notify log lines for one channel, want at most 1:\n%s",
				len(notifyLines), delta,
			)
		}
		if len(notifyLines) == 1 && !strings.Contains(notifyLines[0], "GET notify") {
			t.Fatalf("notify log line missing \"GET notify\": %s", notifyLines[0])
		}
		if strings.Contains(allLogs, "GET ") && len(notifyLines) != 1 {
			t.Fatalf("expected 1 GET notify log line, got 0:\n%s", delta)
		}
	})

	// SPEC.md §9.6 Rules: login timeout (10s) and late login (10.5s) both
	// close with 4001. Run in parallel so both 10s waits overlap.
	t.Run("Timeouts", func(t *testing.T) {
		t.Run("NoLoginTimeout", func(t *testing.T) {
			t.Parallel()
			conn, _ := openNotifyChannel(t, c, nil)
			start := time.Now()
			assertNotifyClosed(t, conn, notifyCloseLoginFailed, 20*time.Second)
			if elapsed := time.Since(start); elapsed > 20*time.Second {
				t.Fatalf("no-login close took %v, expected <= 20s", elapsed)
			}
		})

		t.Run("LateLogin", func(t *testing.T) {
			t.Parallel()
			acct := mustNewAccount(t, env.open.Host, "")
			c.MustRegister(t, acct, "")
			conn, chal := openNotifyChannel(t, c, nil)
			time.Sleep(10500 * time.Millisecond)

			payload := buildNotifyLoginJSON(t, c, acct, chal)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			writeErr := conn.Write(ctx, websocket.MessageText, payload)
			if writeErr != nil {
				if websocket.CloseStatus(writeErr) == notifyCloseLoginFailed {
					return
				}
				if errors.Is(writeErr, context.DeadlineExceeded) {
					t.Fatalf("write late login timed out: %v", writeErr)
				}
			}
			assertNotifyClosed(t, conn, notifyCloseLoginFailed, 5*time.Second)
		})
	})
}

type rawHeader struct {
	name  string
	value string
}

func sendRawNotifyHandshake(
	t *testing.T,
	c *Client,
	clientIP string,
	headers []rawHeader,
) (*Resp, net.Conn, *bufio.Reader) {
	t.Helper()
	c.Auditor.RecordTarget("notify")

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if ip := net.ParseIP(clientIP); ip != nil {
		dialer.LocalAddr = &net.TCPAddr{IP: ip}
	}
	conn, err := dialer.Dial("tcp", c.Host)
	if err != nil {
		t.Fatalf("dial %s: %v", c.Host, err)
	}
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		_ = conn.Close()
		t.Fatalf("SetDeadline: %v", err)
	}

	var req strings.Builder
	fmt.Fprintf(&req, "GET /_shyake/v1/notify HTTP/1.1\r\nHost: %s\r\n", c.Host)
	for _, h := range headers {
		fmt.Fprintf(&req, "%s: %s\r\n", h.name, h.value)
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		_ = conn.Close()
		t.Fatalf("write handshake request: %v", err)
	}

	br := bufio.NewReader(conn)
	httpResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read handshake response: %v", err)
	}
	if httpResp.StatusCode == http.StatusSwitchingProtocols {
		return &Resp{
			Status:  httpResp.StatusCode,
			Headers: httpResp.Header,
		}, conn, br
	}
	body, err := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read handshake body: %v", err)
	}
	return &Resp{
		Status:  httpResp.StatusCode,
		Headers: httpResp.Header,
		Body:    body,
	}, nil, nil
}

func readRawWSTextFrame(t *testing.T, br *bufio.Reader) []byte {
	t.Helper()
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		t.Fatalf("read WS frame header: %v", err)
	}
	if hdr[0]&0x80 == 0 || hdr[0]&0x0f != 1 {
		t.Fatalf("WS frame byte0 = 0x%02x, want final text frame (0x81)", hdr[0])
	}
	if hdr[1]&0x80 != 0 {
		t.Fatalf("server WS frame must not be masked (byte1 = 0x%02x)", hdr[1])
	}
	n := int(hdr[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			t.Fatalf("read WS 16-bit length: %v", err)
		}
		n = int(binary.BigEndian.Uint16(ext[:]))
	case 127:
		t.Fatal("unexpected 64-bit WS frame length for challenge")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(br, payload); err != nil {
		t.Fatalf("read WS frame payload (%d bytes): %v", n, err)
	}
	return payload
}
