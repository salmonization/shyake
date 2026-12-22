package suite

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

func testInstanceTransportAndFraming(t *testing.T, env *instanceEnv) {
	c := env.openClient

	// SPEC.md §4.1.10, §9.1, §9.5.1: GET instance answers the Instance
	// Descriptor, decoded strictly by ParseInstanceDescriptor.
	t.Run("GetInstanceDescriptor", func(t *testing.T) {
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
		if desc.Protocol != 1 {
			t.Fatalf("protocol = %d, want 1", desc.Protocol)
		}
		if desc.Host != env.open.Host {
			t.Fatalf("host = %q, want %q", desc.Host, env.open.Host)
		}
		if desc.Registration != "open" {
			t.Fatalf("registration = %q, want open", desc.Registration)
		}
		if desc.Federation != "open" {
			t.Fatalf("federation = %q, want open", desc.Federation)
		}
		if desc.MaxEnvelopeSize != defaultMaxEnvelopeSize {
			t.Fatalf(
				"max_envelope_size = %d, want %d",
				desc.MaxEnvelopeSize, defaultMaxEnvelopeSize,
			)
		}
		if desc.PowBits != defaultPowBits {
			t.Fatalf("pow_bits = %d, want %d", desc.PowBits, defaultPowBits)
		}
		// SPEC.md §4.1.10, docs/DECISIONS.md D50: implementation is at most
		// 128 bytes.
		if len(desc.Implementation) > 128 {
			t.Fatalf(
				"implementation length = %d bytes, want <= 128 (%q)",
				len(desc.Implementation), desc.Implementation,
			)
		}
	})

	// SPEC.md §4.1.1, §9.1: An instance serves exactly one host and MUST answer
	// 421 wrong_host to a request whose host is not the host it serves.
	t.Run("WrongHost", func(t *testing.T) {
		for _, badHost := range []string{
			"other.example",
			"localhost:" + strconv.Itoa(env.open.Config.Port),
		} {
			resp, err := c.DoRaw(
				context.Background(), http.MethodGet, "instance", badHost, nil, nil,
			)
			if err != nil {
				t.Fatalf("GET instance with Host %q: %v", badHost, err)
			}
			resp.AssertError(t, http.StatusMisdirectedRequest, "wrong_host")
		}
	})

	// SPEC.md §9.1: An instance MUST answer 400 bad_request to a target that
	// does not match the target grammar, to a method and path that no endpoint
	// has, to an undefined query parameter, and to a repeated query parameter.
	t.Run("RequestTargetGrammarAndRouting", func(t *testing.T) {
		cases := []struct {
			name   string
			method string
			target string
		}{
			{"trailing_slash", http.MethodGet, "instance/"},
			{"percent_encoded", http.MethodGet, "accounts%2Ffoo"},
			{"unknown_endpoint", http.MethodGet, "nonexistent"},
			{"wrong_method", http.MethodDelete, "instance"},
			{"unknown_query_param", http.MethodGet, "instance?foo=bar"},
			{"empty_query_value", http.MethodGet, "instance?foo="},
			{"double_question_mark", http.MethodGet, "instance?a=1?b=2"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				resp, err := c.DoRaw(
					context.Background(), tc.method,
					tc.target, c.Host, nil, nil,
				)
				if err != nil {
					t.Fatalf("%s %s: %v", tc.method, tc.target, err)
				}
				resp.AssertError(t, http.StatusBadRequest, "bad_request")
			})
		}

		// SPEC.md §9.1: platforms may resolve . and .. segments, merge empty
		// segments, or decode percent-encoded letters and digits before the
		// instance sees the target; accept 400 bad_request or GET instance.
		rewrittenToInstance := []struct {
			name   string
			target string
		}{
			{"empty_segment", "/instance"},
			{"dot_segment", "./instance"},
			{"dotdot_segment", "accounts/../instance"},
			{"percent_encoded_letter", "inst%61nce"},
		}
		for _, tc := range rewrittenToInstance {
			t.Run(tc.name, func(t *testing.T) {
				resp, err := c.DoRaw(
					context.Background(), http.MethodGet,
					tc.target, c.Host, nil, nil,
				)
				if err != nil {
					t.Fatalf("GET %s: %v", tc.target, err)
				}
				switch resp.Status {
				case http.StatusBadRequest:
					resp.AssertError(t, http.StatusBadRequest, "bad_request")
				case http.StatusOK:
					desc, err := shyake.ParseInstanceDescriptor(resp.Body)
					if err != nil {
						t.Fatalf(
							"ParseInstanceDescriptor: %v; body: %s",
							err, string(resp.Body),
						)
					}
					if desc.Host != env.open.Host {
						t.Fatalf(
							"descriptor host = %q, want %q",
							desc.Host, env.open.Host,
						)
					}
				default:
					t.Fatalf(
						"status = %d, want 400 bad_request or 200 "+
							"instance descriptor; body: %s",
						resp.Status, string(resp.Body),
					)
				}
			})
		}

		// SPEC.md §9.1: repeated query parameter answers 400 bad_request.
		acct := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, acct, "")
		resp, err := c.DoSigned(
			context.Background(), http.MethodGet,
			"mail?folder=inbox&folder=inbox", acct, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET mail repeated param: %v", err)
		}
		resp.AssertError(t, http.StatusBadRequest, "bad_request")

		// SPEC.md §9.1: '%' is not in pchar and platforms do not decode %40,
		// so a percent-encoded '@' in an existing account path MUST answer
		// 400 bad_request rather than 200.
		t.Run("percent_encoded_at", func(t *testing.T) {
			target := "accounts/" + acct.Address.Local() + "%40" + acct.Address.Host()
			respAt, err := c.DoRaw(
				context.Background(), http.MethodGet,
				target, c.Host, nil, nil,
			)
			if err != nil {
				t.Fatalf("GET %s: %v", target, err)
			}
			respAt.AssertError(t, http.StatusBadRequest, "bad_request")
		})
	})

	// SPEC.md §9.1: A body is a JSON object in UTF-8; invalid UTF-8, escaped
	// unpaired surrogates, repeated member names in any object, and wrong types
	// answer 400 bad_request across the whole body, unknown members included.
	// Unknown members and the size of numbers in them MUST be ignored.
	t.Run("StrictJSONBodies", func(t *testing.T) {
		acct := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, acct, "")
		target := "accounts/" + acct.Address.String() + "/endorsement"

		now := NowUnix()
		newKEM, err := shyake.NewKEMKey()
		if err != nil {
			t.Fatalf("NewKEMKey: %v", err)
		}
		newEnd, err := shyake.SignEndorsement(
			acct.Identity, newKEM.PublicKey(), now, now+30*24*3600,
		)
		if err != nil {
			t.Fatalf("SignEndorsement: %v", err)
		}
		endB64 := shyake.EncodeBase64(newEnd.Marshal())

		rawInvalidUTF8 := append(
			append([]byte(`{"endorsement":"`+endB64+`","note":"`), 0xff),
			[]byte(`"}`)...,
		)

		badBodies := []struct {
			name string
			body []byte
		}{
			{"invalid_json", []byte(`{not json`)},
			{"array_not_object", []byte(`[]`)},
			{"wrong_case_member", []byte(`{"Endorsement":"` + endB64 + `"}`)},
			{
				"duplicate_member",
				[]byte(`{"endorsement":"` + endB64 +
					`","endorsement":"` + endB64 + `"}`),
			},
			{
				"escaped_duplicate_member",
				[]byte(`{"endorsement":"` + endB64 +
					`","endorse\u006dent":"` + endB64 + `"}`),
			},
			{"unpaired_surrogate", []byte(`{"endorsement":"\ud800"}`)},
			{
				"unknown_unpaired_surrogate",
				[]byte(`{"endorsement":"` + endB64 + `","note":"\ud800"}`),
			},
			{
				"member_name_unpaired_surrogate",
				[]byte(`{"endorsement":"` + endB64 + `","\udc00":1}`),
			},
			{"unknown_raw_invalid_utf8", rawInvalidUTF8},
			{
				"unknown_nested_duplicate_member",
				[]byte(`{"endorsement":"` + endB64 + `","x":{"a":1,"a":2}}`),
			},
			{"wrong_type", []byte(`{"endorsement":123}`)},
			{"trailing_garbage", []byte(`{"endorsement":"` + endB64 + `"} {}`)},
		}
		for _, tc := range badBodies {
			t.Run(tc.name, func(t *testing.T) {
				resp, err := c.DoSigned(
					context.Background(), http.MethodPut, target,
					acct, shyake.KeyIdentity, 0, "", tc.body,
				)
				if err != nil {
					t.Fatalf("PUT endorsement (%s): %v", tc.name, err)
				}
				resp.AssertError(t, http.StatusBadRequest, "bad_request")
			})
		}

		// SPEC.md §9.1: MUST ignore members it does not know.
		t.Run("unknown_member_ignored", func(t *testing.T) {
			body := []byte(`{"endorsement":"` + endB64 + `","unknown_future_field":42}`)
			resp, err := c.DoSigned(
				context.Background(), http.MethodPut, target,
				acct, shyake.KeyIdentity, 0, "", body,
			)
			if err != nil {
				t.Fatalf("PUT endorsement with unknown field: %v", err)
			}
			resp.AssertStatus(t, http.StatusOK)
		})

		// SPEC.md §9.1: MUST NOT reject a body for the size of a number in an
		// unknown member.
		t.Run("unknown_large_numbers_ignored", func(t *testing.T) {
			kem2, err := shyake.NewKEMKey()
			if err != nil {
				t.Fatalf("NewKEMKey: %v", err)
			}
			end2, err := shyake.SignEndorsement(
				acct.Identity, kem2.PublicKey(), now+1, now+30*24*3600,
			)
			if err != nil {
				t.Fatalf("SignEndorsement: %v", err)
			}
			end2B64 := shyake.EncodeBase64(end2.Marshal())
			body := []byte(`{"endorsement":"` + end2B64 + `","x":1E+400,"y":-1E-400}`)
			resp, err := c.DoSigned(
				context.Background(), http.MethodPut, target,
				acct, shyake.KeyIdentity, 0, "", body,
			)
			if err != nil {
				t.Fatalf("PUT endorsement with large unknown numbers: %v", err)
			}
			resp.AssertStatus(t, http.StatusOK)

			respGet, err := c.DoRaw(
				context.Background(), http.MethodGet,
				"accounts/"+acct.Address.String(), c.Host, nil, nil,
			)
			if err != nil {
				t.Fatalf("GET account after unknown_large_numbers_ignored: %v", err)
			}
			respGet.AssertStatus(t, http.StatusOK)
			idResp, err := shyake.ParseIdentity(respGet.Body, acct.Address)
			if err != nil {
				t.Fatalf("ParseIdentity: %v; body: %s", err, string(respGet.Body))
			}
			if !bytes.Equal(idResp.Endorsement.Marshal(), end2.Marshal()) {
				t.Fatal("stored endorsement did not update to new endorsement")
			}
		})

		// SPEC.md §9.1: JSON nesting depth limit is 64 with the body's object
		// at depth 1; depth 64 succeeds and depth 65 (empty or with a value)
		// answers 400 bad_request.
		t.Run("JSONNestingDepth", func(t *testing.T) {
			submitWithX := func(t *testing.T, xJSON string) *Resp {
				t.Helper()
				rawEnv, mailID := SealMail(t, acct, acct, 0, "depth", "body")
				pow := MintPowB64(t, shyake.MailChallenge(mailID), c.PowBits)
				envB64 := shyake.EncodeBase64(rawEnv)
				body := []byte(`{"envelope":"` + envB64 + `","x":` + xJSON + `}`)
				r, err := c.DoSigned(
					context.Background(), http.MethodPost, "mail",
					acct, shyake.KeyIdentity, 0, pow, body,
				)
				if err != nil {
					t.Fatalf("POST mail depth: %v", err)
				}
				return r
			}
			nested := func(n int, inner string) string {
				return strings.Repeat("[", n) + inner + strings.Repeat("]", n)
			}

			t.Run("depth_64", func(t *testing.T) {
				submitWithX(t, nested(63, "1")).AssertStatus(t, http.StatusCreated)
			})
			t.Run("depth_65_empty", func(t *testing.T) {
				submitWithX(t, nested(64, "")).
					AssertError(t, http.StatusBadRequest, "bad_request")
			})
			t.Run("depth_65_value", func(t *testing.T) {
				submitWithX(t, nested(64, "1")).
					AssertError(t, http.StatusBadRequest, "bad_request")
			})
		})

		// SPEC.md §9.1, §9.5.7: missing REQUIRED member envelope on POST mail
		// answers 400 bad_request.
		t.Run("missing_envelope", func(t *testing.T) {
			r, err := c.DoSigned(
				context.Background(), http.MethodPost, "mail",
				acct, shyake.KeyIdentity, 0, zeroPow, []byte(`{}`),
			)
			if err != nil {
				t.Fatalf("POST mail missing envelope: %v", err)
			}
			r.AssertError(t, http.StatusBadRequest, "bad_request")
		})
	})

	// SPEC.md §9.1: SHOULD reject a non-mail request body larger than 65536
	// bytes with 413 envelope_too_large or 400 bad_request.
	t.Run("OversizedNonMailBody", func(t *testing.T) {
		acct := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, acct, "")
		bigBody := []byte(`{"endorsement":"` + strings.Repeat("A", 70000) + `"}`)
		target := "accounts/" + acct.Address.String() + "/endorsement"
		resp, err := c.DoSigned(
			context.Background(), http.MethodPut, target,
			acct, shyake.KeyIdentity, 0, "", bigBody,
		)
		if err != nil {
			t.Fatalf("PUT oversized body: %v", err)
		}
		if resp.Status != http.StatusBadRequest &&
			resp.Status != http.StatusRequestEntityTooLarge {
			t.Fatalf(
				"status = %d, want 400 or 413; body: %s",
				resp.Status, string(resp.Body),
			)
		}
	})
}

func testInstanceRequestAuth(t *testing.T, env *instanceEnv) {
	c := env.openClient
	acct := mustNewAccount(t, env.open.Host, "")
	c.MustRegister(t, acct, "")

	// SPEC.md §9.3, §9.2: missing auth headers on signed endpoint -> 401 auth_failed.
	t.Run("MissingHeaders", func(t *testing.T) {
		resp, err := c.DoRaw(
			context.Background(), http.MethodGet, "blocks", c.Host, nil, nil,
		)
		if err != nil {
			t.Fatalf("GET blocks unsigned: %v", err)
		}
		resp.AssertError(t, http.StatusUnauthorized, "auth_failed")
	})

	// SPEC.md §9.3 check 1, §13.2: Shyake-Time within ±300 seconds passes;
	// outside ±300 seconds answers 401 time_out_of_window.
	t.Run("TimeWindowEdges", func(t *testing.T) {
		now := NowUnix()

		respPastOK, err := c.DoSigned(
			context.Background(), http.MethodGet, "blocks",
			acct, shyake.KeyIdentity, now-295, "", nil,
		)
		if err != nil {
			t.Fatalf("GET blocks now-295: %v", err)
		}
		respPastOK.AssertStatus(t, http.StatusOK)

		respFutureOK, err := c.DoSigned(
			context.Background(), http.MethodGet, "blocks",
			acct, shyake.KeyIdentity, now+295, "", nil,
		)
		if err != nil {
			t.Fatalf("GET blocks now+295: %v", err)
		}
		respFutureOK.AssertStatus(t, http.StatusOK)

		respTooOld, err := c.DoSigned(
			context.Background(), http.MethodGet, "blocks",
			acct, shyake.KeyIdentity, now-305, "", nil,
		)
		if err != nil {
			t.Fatalf("GET blocks now-305: %v", err)
		}
		respTooOld.AssertError(t, http.StatusUnauthorized, "time_out_of_window")

		respTooNew, err := c.DoSigned(
			context.Background(), http.MethodGet, "blocks",
			acct, shyake.KeyIdentity, now+305, "", nil,
		)
		if err != nil {
			t.Fatalf("GET blocks now+305: %v", err)
		}
		respTooNew.AssertError(t, http.StatusUnauthorized, "time_out_of_window")
	})

	// SPEC.md §9.3 check 2: unknown account -> 401 auth_failed.
	t.Run("UnknownAccount", func(t *testing.T) {
		ghost := mustNewAccount(t, env.open.Host, "")
		resp, err := c.DoSigned(
			context.Background(), http.MethodGet, "blocks",
			ghost, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET blocks unknown account: %v", err)
		}
		resp.AssertError(t, http.StatusUnauthorized, "auth_failed")
	})

	// SPEC.md §9.3 check 3: bad signature -> 401 auth_failed.
	t.Run("BadSignature", func(t *testing.T) {
		other := mustNewAccount(t, env.open.Host, "")
		now := NowUnix()
		q := &shyake.Request{
			Method:  http.MethodGet,
			Host:    c.Host,
			Path:    "blocks",
			Address: acct.Address,
			Key:     shyake.KeyIdentity,
			Time:    now,
		}
		badSig, err := shyake.SignRequest(other.Identity, q)
		if err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		headers := map[string]string{
			"Shyake-Address":   acct.Address.String(),
			"Shyake-Key":       shyake.KeyIdentity.String(),
			"Shyake-Time":      strconv.FormatUint(now, 10),
			"Shyake-Signature": shyake.EncodeBase64(badSig[:]),
		}
		resp, err := c.DoRaw(
			context.Background(), http.MethodGet, "blocks", c.Host, headers, nil,
		)
		if err != nil {
			t.Fatalf("GET blocks bad sig: %v", err)
		}
		resp.AssertError(t, http.StatusUnauthorized, "auth_failed")
	})

	// SPEC.md §9.3 check 4: recovery key rejected on identity endpoints;
	// identity key rejected on recovery endpoints.
	t.Run("WrongKeyKind", func(t *testing.T) {
		respRecOnMail, err := c.DoSigned(
			context.Background(), http.MethodGet, "blocks",
			acct, shyake.KeyRecovery, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET blocks with recovery key: %v", err)
		}
		respRecOnMail.AssertError(t, http.StatusUnauthorized, "auth_failed")

		respIDOnDelete, err := c.DoSigned(
			context.Background(), http.MethodDelete,
			"accounts/"+acct.Address.String(), acct, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("DELETE account with identity key: %v", err)
		}
		respIDOnDelete.AssertError(t, http.StatusUnauthorized, "auth_failed")
	})

	// SPEC.md §9.3 check 2, §9.2: when the path holds an address after
	// accounts/, it MUST be the requesting account's address (401 auth_failed).
	t.Run("CrossAccountAccessRefused", func(t *testing.T) {
		victim := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, victim, "")

		body, _ := json.Marshal(map[string]string{
			"endorsement": shyake.EncodeBase64(acct.Endorsement.Marshal()),
		})
		resp, err := c.DoSigned(
			context.Background(), http.MethodPut,
			"accounts/"+victim.Address.String()+"/endorsement",
			acct, shyake.KeyIdentity, 0, "", body,
		)
		if err != nil {
			t.Fatalf("PUT other endorsement: %v", err)
		}
		resp.AssertError(t, http.StatusUnauthorized, "auth_failed")

		respDel, err := c.DoSigned(
			context.Background(), http.MethodDelete,
			"accounts/"+victim.Address.String(), acct, shyake.KeyRecovery, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("DELETE other account: %v", err)
		}
		respDel.AssertError(t, http.StatusUnauthorized, "auth_failed")
	})

	// SPEC.md §9.3: before check 1, every auth header is present and has its
	// form (Shyake-Time decimal without leading zero <= 2^53-1, Shyake-Key
	// exact case, Shyake-Signature valid signature bytes), else 401 auth_failed.
	t.Run("HeaderFormsBeforeCheck1", func(t *testing.T) {
		now := NowUnix()
		qNow := &shyake.Request{
			Method:  http.MethodGet,
			Host:    c.Host,
			Path:    "blocks",
			Address: acct.Address,
			Key:     shyake.KeyIdentity,
			Time:    now,
		}
		sigNow, err := shyake.SignRequest(acct.Identity, qNow)
		if err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		validSig := shyake.EncodeBase64(sigNow[:])
		staleTime := strconv.FormatUint(now-400, 10)
		shortSig := shyake.EncodeBase64(make([]byte, shyake.DSASignatureSize-1))

		base := func(timeVal string) map[string]string {
			return map[string]string{
				"Shyake-Address":   acct.Address.String(),
				"Shyake-Key":       shyake.KeyIdentity.String(),
				"Shyake-Time":      timeVal,
				"Shyake-Signature": validSig,
			}
		}

		cases := []struct {
			name    string
			headers map[string]string
		}{
			{"time_leading_zero", base("0" + strconv.FormatUint(now, 10))},
			{"time_plus_sign", base("+5")},
			{"time_exponent", base("1e3")},
			{"time_2_53", base("9007199254740992")},
			{
				"key_wrong_case",
				map[string]string{
					"Shyake-Address":   acct.Address.String(),
					"Shyake-Key":       "Identity",
					"Shyake-Time":      staleTime,
					"Shyake-Signature": validSig,
				},
			},
			{
				"signature_undecodable",
				map[string]string{
					"Shyake-Address":   acct.Address.String(),
					"Shyake-Key":       shyake.KeyIdentity.String(),
					"Shyake-Time":      staleTime,
					"Shyake-Signature": "!!not-base64!!",
				},
			},
			{
				"signature_wrong_length",
				map[string]string{
					"Shyake-Address":   acct.Address.String(),
					"Shyake-Key":       shyake.KeyIdentity.String(),
					"Shyake-Time":      staleTime,
					"Shyake-Signature": shortSig,
				},
			},
			{
				"missing_address",
				map[string]string{
					"Shyake-Key":       shyake.KeyIdentity.String(),
					"Shyake-Time":      staleTime,
					"Shyake-Signature": validSig,
				},
			},
			{
				"missing_key",
				map[string]string{
					"Shyake-Address":   acct.Address.String(),
					"Shyake-Time":      staleTime,
					"Shyake-Signature": validSig,
				},
			},
			{
				"missing_time",
				map[string]string{
					"Shyake-Address":   acct.Address.String(),
					"Shyake-Key":       shyake.KeyIdentity.String(),
					"Shyake-Signature": validSig,
				},
			},
			{
				"missing_signature",
				map[string]string{
					"Shyake-Address": acct.Address.String(),
					"Shyake-Key":     shyake.KeyIdentity.String(),
					"Shyake-Time":    staleTime,
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r, err := c.DoRaw(
					context.Background(), http.MethodGet,
					"blocks", c.Host, tc.headers, nil,
				)
				if err != nil {
					t.Fatalf("GET blocks (%s): %v", tc.name, err)
				}
				r.AssertError(t, http.StatusUnauthorized, "auth_failed")
			})
		}

		// Contrast: well-formed Shyake-Time 400s off answers time_out_of_window.
		t.Run("valid_time_400s_off", func(t *testing.T) {
			r, err := c.DoRaw(
				context.Background(), http.MethodGet,
				"blocks", c.Host, base(staleTime), nil,
			)
			if err != nil {
				t.Fatalf("GET blocks stale time: %v", err)
			}
			r.AssertError(t, http.StatusUnauthorized, "time_out_of_window")
		})
	})

	// SPEC.md §9.1, §9.3: path address is checked first (400 address_invalid),
	// then the request body (400 bad_request), then request authentication
	// (401 auth_failed).
	t.Run("BodyBeforeAuth", func(t *testing.T) {
		badSigHeaders := func(kind shyake.KeyKind) map[string]string {
			return map[string]string{
				"Shyake-Address":   acct.Address.String(),
				"Shyake-Key":       kind.String(),
				"Shyake-Time":      strconv.FormatUint(NowUnix(), 10),
				"Shyake-Signature": zeroSignature,
			}
		}

		cases := []struct {
			name     string
			method   string
			target   string
			key      shyake.KeyKind
			wantCode string
		}{
			{
				"endorsement", http.MethodPut,
				"accounts/" + acct.Address.String() + "/endorsement",
				shyake.KeyIdentity, "bad_request",
			},
			{
				"replacement", http.MethodPost,
				"accounts/" + acct.Address.String() + "/replacement",
				shyake.KeyRecovery, "bad_request",
			},
			{
				"burn", http.MethodPost,
				"burn",
				shyake.KeyIdentity, "bad_request",
			},
			{
				"path_address_before_body", http.MethodPut,
				"accounts/NotCanonical@" + env.open.Host + "/endorsement",
				shyake.KeyIdentity, "address_invalid",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r, err := c.DoRaw(
					context.Background(), tc.method, tc.target,
					c.Host, badSigHeaders(tc.key), []byte(`{}`),
				)
				if err != nil {
					t.Fatalf("%s %s: %v", tc.method, tc.target, err)
				}
				r.AssertError(t, http.StatusBadRequest, tc.wantCode)
			})
		}
	})

	// SPEC.md §9.1, §9.3, §9.5.8–§9.5.10: path and query value forms are checked
	// before request authentication (400), while storage-backed checks such as
	// whether a well-formed cursor was issued by this instance come after auth.
	t.Run("TargetParamsBeforeAuth", func(t *testing.T) {
		badSigHeaders := func() map[string]string {
			return map[string]string{
				"Shyake-Address":   acct.Address.String(),
				"Shyake-Key":       shyake.KeyIdentity.String(),
				"Shyake-Time":      strconv.FormatUint(NowUnix(), 10),
				"Shyake-Signature": zeroSignature,
			}
		}

		cases := []struct {
			name     string
			method   string
			target   string
			wantCode string
		}{
			{"mail_bad_folder", http.MethodGet, "mail?folder=junk", "bad_request"},
			{
				"mail_limit_zero", http.MethodGet,
				"mail?folder=inbox&limit=0", "bad_request",
			},
			{
				"mail_wait_31", http.MethodGet,
				"mail?folder=inbox&wait=31", "bad_request",
			},
			{
				"mail_after_bad_char", http.MethodGet,
				"mail?folder=inbox&after=a@b", "bad_request",
			},
			{
				"mail_after_too_long", http.MethodGet,
				"mail?folder=inbox&after=" + strings.Repeat("A", 129),
				"bad_request",
			},
			{
				"mail_id_63_hex", http.MethodGet,
				"mail/" + strings.Repeat("a", 63),
				"bad_request",
			},
			{
				"mail_id_uppercase", http.MethodGet,
				"mail/" + strings.Repeat("a", 63) + "A",
				"bad_request",
			},
			{
				"put_block_bad_address", http.MethodPut,
				"blocks/NotCanonical@eee.coffee",
				"address_invalid",
			},
			{
				"delete_block_bad_address", http.MethodDelete,
				"blocks/NotCanonical@eee.coffee",
				"address_invalid",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r, err := c.DoRaw(
					context.Background(), tc.method, tc.target,
					c.Host, badSigHeaders(), nil,
				)
				if err != nil {
					t.Fatalf("%s %s: %v", tc.method, tc.target, err)
				}
				r.AssertError(t, http.StatusBadRequest, tc.wantCode)
			})
		}

		foreignTarget := "mail?folder=inbox&after=AAAA.1"
		t.Run("foreign_cursor_bad_sig", func(t *testing.T) {
			r, err := c.DoRaw(
				context.Background(), http.MethodGet,
				foreignTarget, c.Host, badSigHeaders(), nil,
			)
			if err != nil {
				t.Fatalf("GET mail foreign cursor bad sig: %v", err)
			}
			r.AssertError(t, http.StatusUnauthorized, "auth_failed")
		})

		t.Run("foreign_cursor_valid_sig", func(t *testing.T) {
			r, err := c.DoSigned(
				context.Background(), http.MethodGet,
				foreignTarget, acct, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET mail foreign cursor valid sig: %v", err)
			}
			r.AssertError(t, http.StatusBadRequest, "bad_request")
		})
	})
}

func testInstanceRegistrationPolicies(t *testing.T, env *instanceEnv) {
	// SPEC.md §9.5.3, §12.2: open registration, idempotent retry, taken
	// address, reserved local, invalid address, PoW-before-signature, bad endorsement.
	t.Run("OpenPolicy", func(t *testing.T) {
		c := env.openClient
		acct := mustNewAccount(t, env.open.Host, "")

		// First registration -> 201 {}.
		resp1 := c.Register(t, acct, "")
		resp1.AssertStatus(t, http.StatusCreated)

		// SPEC.md §9.4, §9.5.3: same address with same fingerprint -> 201 again.
		resp2 := c.Register(t, acct, "")
		resp2.AssertStatus(t, http.StatusCreated)

		// SPEC.md §9.5.3: same address with different identity -> 409 address_taken.
		impostor := mustNewAccount(t, env.open.Host, acct.Address.Local())
		respTaken := c.Register(t, impostor, "")
		respTaken.AssertError(t, http.StatusConflict, "address_taken")

		// SPEC.md §12.2: reserved address answers 409 address_taken.
		reserved := mustNewAccount(t, env.open.Host, "admin")
		respRes := c.Register(t, reserved, "")
		respRes.AssertError(t, http.StatusConflict, "address_taken")

		// SPEC.md §9.5.3: the address's host MUST be the instance's host
		// (400 address_invalid).
		badAddrAcct := mustNewAccount(t, "other.example", "")
		respWrongHost := c.Register(t, badAddrAcct, "")
		respWrongHost.AssertError(t, http.StatusBadRequest, "address_invalid")

		// SPEC.md §13.1: PoW checked before signature verification.
		powAcct := mustNewAccount(t, env.open.Host, "")
		idPub := powAcct.Identity.PublicKey()
		recPub := powAcct.Recovery.PublicKey()
		regBody, _ := json.Marshal(map[string]string{
			"identity_key": shyake.EncodeBase64(idPub[:]),
			"recovery_key": shyake.EncodeBase64(recPub[:]),
			"endorsement":  shyake.EncodeBase64(powAcct.Endorsement.Marshal()),
		})
		badSigHeaders := map[string]string{
			"Shyake-Address":   powAcct.Address.String(),
			"Shyake-Key":       shyake.KeyIdentity.String(),
			"Shyake-Time":      strconv.FormatUint(NowUnix(), 10),
			"Shyake-Signature": zeroSignature,
			"Shyake-Pow":       zeroPow,
		}
		respPow, err := c.DoRaw(
			context.Background(), http.MethodPost, "accounts",
			c.Host, badSigHeaders, regBody,
		)
		if err != nil {
			t.Fatalf("POST accounts bad pow+sig: %v", err)
		}
		respPow.AssertError(t, http.StatusForbidden, "pow_invalid")

		// SPEC.md §9.5.3: endorsement signed by wrong key -> 400 malformed_object.
		wrongEndAcct := mustNewAccount(t, env.open.Host, "")
		otherSigner := mustNewAccount(t, env.open.Host, "")
		now := NowUnix()
		badEnd, err := shyake.SignEndorsement(
			otherSigner.Identity, wrongEndAcct.KEM.PublicKey(), now-60, now+3600,
		)
		if err != nil {
			t.Fatalf("SignEndorsement: %v", err)
		}
		wrongEndAcct.Endorsement = badEnd
		respBadEnd := c.Register(t, wrongEndAcct, "")
		respBadEnd.AssertError(t, http.StatusBadRequest, "malformed_object")
	})

	// SPEC.md §9.5.3: registration checks run in order: step 1 (body rules,
	// 400 bad_request), step 2 (Shyake-Address present, canonical, local host,
	// 400 address_invalid), step 3 (PoW, 403 pow_invalid).
	t.Run("RegistrationCheckOrder", func(t *testing.T) {
		c := env.openClient
		acct := mustNewAccount(t, env.open.Host, "")
		idPub := acct.Identity.PublicKey()
		recPub := acct.Recovery.PublicKey()
		validBody, _ := json.Marshal(map[string]string{
			"identity_key": shyake.EncodeBase64(idPub[:]),
			"recovery_key": shyake.EncodeBase64(recPub[:]),
			"endorsement":  shyake.EncodeBase64(acct.Endorsement.Marshal()),
		})
		baseHeaders := func(addr string) map[string]string {
			h := map[string]string{
				"Shyake-Key":       shyake.KeyIdentity.String(),
				"Shyake-Time":      strconv.FormatUint(NowUnix(), 10),
				"Shyake-Signature": zeroSignature,
				"Shyake-Pow":       zeroPow,
			}
			if addr != "" {
				h["Shyake-Address"] = addr
			}
			return h
		}

		// Step 2: missing Shyake-Address -> 400 address_invalid.
		t.Run("missing_address", func(t *testing.T) {
			resp, err := c.DoRaw(
				context.Background(), http.MethodPost,
				"accounts", c.Host, baseHeaders(""), validBody,
			)
			if err != nil {
				t.Fatalf("POST accounts missing address: %v", err)
			}
			resp.AssertError(t, http.StatusBadRequest, "address_invalid")
		})

		// Step 1 before step 2: invalid base64url identity_key AND non-canonical
		// address -> 400 bad_request.
		t.Run("bad_base64_before_address", func(t *testing.T) {
			badB64Body, _ := json.Marshal(map[string]string{
				"identity_key": "not!valid!base64",
				"recovery_key": shyake.EncodeBase64(recPub[:]),
				"endorsement":  shyake.EncodeBase64(acct.Endorsement.Marshal()),
			})
			resp, err := c.DoRaw(
				context.Background(), http.MethodPost,
				"accounts", c.Host, baseHeaders("Bad@other.example"), badB64Body,
			)
			if err != nil {
				t.Fatalf("POST accounts bad base64 + bad addr: %v", err)
			}
			resp.AssertError(t, http.StatusBadRequest, "bad_request")
		})

		// Step 1: identity_key with valid base64url but wrong length -> 400 bad_request.
		t.Run("wrong_identity_key_length", func(t *testing.T) {
			shortKeyBody, _ := json.Marshal(map[string]string{
				"identity_key": shyake.EncodeBase64([]byte{1, 2, 3}),
				"recovery_key": shyake.EncodeBase64(recPub[:]),
				"endorsement":  shyake.EncodeBase64(acct.Endorsement.Marshal()),
			})
			resp, err := c.DoRaw(
				context.Background(), http.MethodPost,
				"accounts", c.Host,
				baseHeaders(acct.Address.String()), shortKeyBody,
			)
			if err != nil {
				t.Fatalf("POST accounts short identity_key: %v", err)
			}
			resp.AssertError(t, http.StatusBadRequest, "bad_request")
		})

		// Step 2 before step 3: non-canonical address AND invalid PoW ->
		// 400 address_invalid.
		t.Run("bad_address_before_pow", func(t *testing.T) {
			resp, err := c.DoRaw(
				context.Background(), http.MethodPost,
				"accounts", c.Host,
				baseHeaders("NotCanonical@"+env.open.Host), validBody,
			)
			if err != nil {
				t.Fatalf("POST accounts bad addr + bad pow: %v", err)
			}
			resp.AssertError(t, http.StatusBadRequest, "address_invalid")
		})
	})

	// SPEC.md §9.5.3, §12.2: invite policy requires a valid invite code;
	// idempotent retry for the same account does not re-check a spent code.
	t.Run("InvitePolicy", func(t *testing.T) {
		c := env.inviteClient

		aMissing := mustNewAccount(t, env.invite.Host, "")
		c.Register(t, aMissing, "").AssertError(t, http.StatusForbidden, "invite_required")

		aUnknown := mustNewAccount(t, env.invite.Host, "")
		c.Register(t, aUnknown, "no-such-code").
			AssertError(t, http.StatusForbidden, "invite_invalid")

		aExpired := mustNewAccount(t, env.invite.Host, "")
		c.Register(t, aExpired, "expired-code").
			AssertError(t, http.StatusForbidden, "invite_invalid")

		aOnce := mustNewAccount(t, env.invite.Host, "")
		c.Register(t, aOnce, "once-code").AssertStatus(t, http.StatusCreated)

		// SPEC.md §9.5.3: same address + same fingerprint succeeds without
		// consuming or re-checking the now-spent 1-use invite code.
		c.Register(t, aOnce, "once-code").AssertStatus(t, http.StatusCreated)

		// Different account with the spent 1-use code -> 403 invite_invalid.
		aSecond := mustNewAccount(t, env.invite.Host, "")
		c.Register(t, aSecond, "once-code").
			AssertError(t, http.StatusForbidden, "invite_invalid")
	})

	// SPEC.md §12.2: closed registration answers 403 registration_closed.
	t.Run("ClosedPolicy", func(t *testing.T) {
		c := env.closedClient
		acct := mustNewAccount(t, env.closed.Host, "")
		c.Register(t, acct, "").AssertError(t, http.StatusForbidden, "registration_closed")
	})
}

func testInstanceAccountsLifecycle(t *testing.T, env *instanceEnv) {
	c := env.openClient

	// SPEC.md §9.5.2: GET accounts/<address> for local account, unknown
	// account, and non-canonical address.
	t.Run("GetAccount", func(t *testing.T) {
		acct := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, acct, "")

		resp, err := c.DoRaw(
			context.Background(), http.MethodGet,
			"accounts/"+acct.Address.String(), c.Host, nil, nil,
		)
		if err != nil {
			t.Fatalf("GET account: %v", err)
		}
		resp.AssertStatus(t, http.StatusOK)
		idResp, err := shyake.ParseIdentity(resp.Body, acct.Address)
		if err != nil {
			t.Fatalf("ParseIdentity: %v; body: %s", err, string(resp.Body))
		}

		if idResp.Address != acct.Address {
			t.Fatalf("address = %q, want %q", idResp.Address, acct.Address)
		}
		if idResp.IdentityKey != acct.Identity.PublicKey() {
			t.Fatal("identity_key mismatch")
		}
		if idResp.RecoveryKey != acct.Recovery.PublicKey() {
			t.Fatal("recovery_key mismatch")
		}
		if !bytes.Equal(idResp.Endorsement.Marshal(), acct.Endorsement.Marshal()) {
			t.Fatal("endorsement mismatch")
		}
		if len(idResp.Replacements) != 0 {
			t.Fatalf("replacements = %d, want 0", len(idResp.Replacements))
		}
		if idResp.Instance.Host != env.open.Host {
			t.Fatalf(
				"embedded instance.host = %q, want %q",
				idResp.Instance.Host, env.open.Host,
			)
		}

		// Unknown local address -> 404 account_not_found.
		respMissing, err := c.DoRaw(
			context.Background(), http.MethodGet,
			"accounts/nobody_here@"+env.open.Host, c.Host, nil, nil,
		)
		if err != nil {
			t.Fatalf("GET unknown account: %v", err)
		}
		respMissing.AssertError(t, http.StatusNotFound, "account_not_found")

		// SPEC.md §9.2: non-canonical address path segment -> 400 address_invalid.
		respBadAddr, err := c.DoRaw(
			context.Background(), http.MethodGet,
			"accounts/NotCanonical@"+env.open.Host, c.Host, nil, nil,
		)
		if err != nil {
			t.Fatalf("GET non-canonical account: %v", err)
		}
		respBadAddr.AssertError(t, http.StatusBadRequest, "address_invalid")

		// SPEC.md §4.1.1, §9.2: invalid IPv4 host in path address segment
		// MUST answer 400 address_invalid even on a validly signed request.
		t.Run("InvalidIPv4Host", func(t *testing.T) {
			for _, tc := range invalidIPv4Hosts {
				t.Run(tc.name, func(t *testing.T) {
					target := "accounts/salmon@" + tc.host
					r, err := c.DoSigned(
						context.Background(), http.MethodGet,
						target, acct, shyake.KeyIdentity, 0, "", nil,
					)
					if err != nil {
						t.Fatalf("GET %s: %v", target, err)
					}
					r.AssertError(t, http.StatusBadRequest, "address_invalid")
				})
			}
		})
	})

	// SPEC.md §7.2, §9.4, §9.5.4: endorsement rotation only replaces when
	// not_before is greater; equal/smaller is a no-op; invalid/expired rejected.
	t.Run("EndorsementRotation", func(t *testing.T) {
		acct := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, acct, "")
		target := "accounts/" + acct.Address.String() + "/endorsement"
		now := NowUnix()

		putEnd := func(raw []byte) *Resp {
			body, _ := json.Marshal(map[string]string{
				"endorsement": shyake.EncodeBase64(raw),
			})
			resp, err := c.DoSigned(
				context.Background(), http.MethodPut, target,
				acct, shyake.KeyIdentity, 0, "", body,
			)
			if err != nil {
				t.Fatalf("PUT endorsement: %v", err)
			}
			return resp
		}

		// Newer not_before replaces stored endorsement.
		kem2, _ := shyake.NewKEMKey()
		end2, err := shyake.SignEndorsement(
			acct.Identity, kem2.PublicKey(), now, now+30*24*3600,
		)
		if err != nil {
			t.Fatalf("SignEndorsement: %v", err)
		}
		putEnd(end2.Marshal()).AssertStatus(t, http.StatusOK)

		// Idempotency (§9.4): repeating the same upload answers 200 and keeps end2.
		putEnd(end2.Marshal()).AssertStatus(t, http.StatusOK)

		// Smaller not_before answers 200 and does NOT overwrite end2 (§7.2).
		kemOlder, _ := shyake.NewKEMKey()
		endOlder, err := shyake.SignEndorsement(
			acct.Identity, kemOlder.PublicKey(), now-30, now+30*24*3600,
		)
		if err != nil {
			t.Fatalf("SignEndorsement older: %v", err)
		}
		putEnd(endOlder.Marshal()).AssertStatus(t, http.StatusOK)

		respGet, err := c.DoRaw(
			context.Background(), http.MethodGet,
			"accounts/"+acct.Address.String(), c.Host, nil, nil,
		)
		if err != nil {
			t.Fatalf("GET account after rotation: %v", err)
		}
		respGet.AssertStatus(t, http.StatusOK)
		idResp, err := shyake.ParseIdentity(respGet.Body, acct.Address)
		if err != nil {
			t.Fatalf(
				"ParseIdentity after rotation: %v; body: %s",
				err, string(respGet.Body),
			)
		}
		if !bytes.Equal(idResp.Endorsement.Marshal(), end2.Marshal()) {
			t.Fatal("stored endorsement was overwritten by older not_before")
		}

		// SPEC.md §9.5.4: not_after in the past -> 401 time_out_of_window.
		rawExpired, err := CraftEndorsement(
			acct.Identity, kem2.PublicKey(), now-1000, now-305,
		)
		if err != nil {
			t.Fatalf("CraftEndorsement expired: %v", err)
		}
		putEnd(rawExpired).AssertError(t, http.StatusUnauthorized, "time_out_of_window")

		// SPEC.md §9.5.4: not_before > now + 300 -> 401 time_out_of_window.
		rawFuture, err := CraftEndorsement(
			acct.Identity, kem2.PublicKey(), now+305, now+3600,
		)
		if err != nil {
			t.Fatalf("CraftEndorsement future: %v", err)
		}
		putEnd(rawFuture).AssertError(t, http.StatusUnauthorized, "time_out_of_window")

		// SPEC.md §7.2, §9.5.4: validity > max_validity -> 400 malformed_object.
		rawTooLong, err := CraftEndorsement(
			acct.Identity, kem2.PublicKey(), now, now+shyake.MaxValidity+1,
		)
		if err != nil {
			t.Fatalf("CraftEndorsement too long: %v", err)
		}
		putEnd(rawTooLong).AssertError(t, http.StatusBadRequest, "malformed_object")

		// SPEC.md §9.5.4: endorsement signed by another key -> 400 malformed_object.
		other := mustNewAccount(t, env.open.Host, "")
		rawWrongSig, err := CraftEndorsement(
			other.Identity, kem2.PublicKey(), now, now+3600,
		)
		if err != nil {
			t.Fatalf("CraftEndorsement wrong sig: %v", err)
		}
		putEnd(rawWrongSig).AssertError(t, http.StatusBadRequest, "malformed_object")

		// SPEC.md §7.2, §9.5.4: uploaded endorsement not_after within 300s in
		// the past is accepted (200) and replaces an older not_before; more
		// than 300s in the past answers 401 time_out_of_window.
		t.Run("NotAfterClockSkew", func(t *testing.T) {
			skewAcct := mustNewAccount(t, env.open.Host, "")
			initEnd, err := shyake.SignEndorsement(
				skewAcct.Identity, skewAcct.KEM.PublicKey(), now-1000, now+3600,
			)
			if err != nil {
				t.Fatalf("SignEndorsement init: %v", err)
			}
			skewAcct.Endorsement = initEnd
			c.MustRegister(t, skewAcct, "")

			skewTarget := "accounts/" + skewAcct.Address.String() + "/endorsement"
			putSkew := func(raw []byte) *Resp {
				body, _ := json.Marshal(map[string]string{
					"endorsement": shyake.EncodeBase64(raw),
				})
				r, err := c.DoSigned(
					context.Background(), http.MethodPut, skewTarget,
					skewAcct, shyake.KeyIdentity, 0, "", body,
				)
				if err != nil {
					t.Fatalf("PUT skew endorsement: %v", err)
				}
				return r
			}

			kemIn, err := shyake.NewKEMKey()
			if err != nil {
				t.Fatalf("NewKEMKey: %v", err)
			}
			endInSkew, err := shyake.SignEndorsement(
				skewAcct.Identity, kemIn.PublicKey(), now-500, now-200,
			)
			if err != nil {
				t.Fatalf("SignEndorsement within skew: %v", err)
			}
			putSkew(endInSkew.Marshal()).AssertStatus(t, http.StatusOK)

			respCheck, err := c.DoRaw(
				context.Background(), http.MethodGet,
				"accounts/"+skewAcct.Address.String(), c.Host, nil, nil,
			)
			if err != nil {
				t.Fatalf("GET skew account: %v", err)
			}
			respCheck.AssertStatus(t, http.StatusOK)
			gotID, err := shyake.ParseIdentity(respCheck.Body, skewAcct.Address)
			if err != nil {
				t.Fatalf("ParseIdentity skew: %v", err)
			}
			if !bytes.Equal(gotID.Endorsement.Marshal(), endInSkew.Marshal()) {
				t.Fatal("not_after 200s ago did not replace stored endorsement")
			}

			kemOut, err := shyake.NewKEMKey()
			if err != nil {
				t.Fatalf("NewKEMKey: %v", err)
			}
			endPastSkew, err := shyake.SignEndorsement(
				skewAcct.Identity, kemOut.PublicKey(), now-450, now-400,
			)
			if err != nil {
				t.Fatalf("SignEndorsement past skew: %v", err)
			}
			putSkew(endPastSkew.Marshal()).
				AssertError(t, http.StatusUnauthorized, "time_out_of_window")
		})
	})

	// SPEC.md §7.5, §8.4, §9.4, §9.5.5: identity replacement, idempotent
	// repeat (401 auth_failed), invalid statement/endorsement, and 65th cap.
	t.Run("IdentityReplacement", func(t *testing.T) {
		acct := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, acct, "")
		target := "accounts/" + acct.Address.String() + "/replacement"
		now := NowUnix()

		newID, _ := shyake.NewSigningKey()
		newRec, _ := shyake.NewSigningKey()
		newKEM, _ := shyake.NewKEMKey()
		newEnd, err := shyake.SignEndorsement(
			newID, newKEM.PublicKey(), now-60, now+30*24*3600,
		)
		if err != nil {
			t.Fatalf("SignEndorsement: %v", err)
		}

		// Wrong old_fingerprint -> 400 malformed_object.
		var badFP shyake.Fingerprint
		badFP[0] = 0xff
		badStmt, err := shyake.SignReplacement(
			acct.Recovery, acct.Address, badFP,
			newID.PublicKey(), newRec.PublicKey(), now,
		)
		if err != nil {
			t.Fatalf("SignReplacement bad fp: %v", err)
		}
		badStmtRaw, _ := badStmt.Marshal()
		badBody, _ := json.Marshal(map[string]string{
			"statement":   shyake.EncodeBase64(badStmtRaw),
			"endorsement": shyake.EncodeBase64(newEnd.Marshal()),
		})
		respBadFP, err := c.DoSigned(
			context.Background(), http.MethodPost, target,
			acct, shyake.KeyRecovery, 0, "", badBody,
		)
		if err != nil {
			t.Fatalf("POST replacement bad fp: %v", err)
		}
		respBadFP.AssertError(t, http.StatusBadRequest, "malformed_object")

		// Endorsement signed by old identity instead of new_identity_key ->
		// 400 malformed_object.
		goodStmt, err := shyake.SignReplacement(
			acct.Recovery, acct.Address, acct.Fingerprint(),
			newID.PublicKey(), newRec.PublicKey(), now,
		)
		if err != nil {
			t.Fatalf("SignReplacement good: %v", err)
		}
		goodStmtRaw, _ := goodStmt.Marshal()
		wrongEndBody, _ := json.Marshal(map[string]string{
			"statement":   shyake.EncodeBase64(goodStmtRaw),
			"endorsement": shyake.EncodeBase64(acct.Endorsement.Marshal()),
		})
		respWrongEnd, err := c.DoSigned(
			context.Background(), http.MethodPost, target,
			acct, shyake.KeyRecovery, 0, "", wrongEndBody,
		)
		if err != nil {
			t.Fatalf("POST replacement wrong end: %v", err)
		}
		respWrongEnd.AssertError(t, http.StatusBadRequest, "malformed_object")

		// SPEC.md §9.5.5: new endorsement with expired times -> 401 time_out_of_window.
		expiredEndRaw, err := CraftEndorsement(newID, newKEM.PublicKey(), now-1000, now-305)
		if err != nil {
			t.Fatalf("CraftEndorsement expired: %v", err)
		}
		expiredEndBody, _ := json.Marshal(map[string]string{
			"statement":   shyake.EncodeBase64(goodStmtRaw),
			"endorsement": shyake.EncodeBase64(expiredEndRaw),
		})
		respExpiredEnd, err := c.DoSigned(
			context.Background(), http.MethodPost, target,
			acct, shyake.KeyRecovery, 0, "", expiredEndBody,
		)
		if err != nil {
			t.Fatalf("POST replacement expired end: %v", err)
		}
		respExpiredEnd.AssertError(t, http.StatusUnauthorized, "time_out_of_window")

		// SPEC.md §9.5.5: new_identity_key MUST NOT be the current identity key
		// (400 malformed_object).
		reuseCurStmt, err := shyake.SignReplacement(
			acct.Recovery, acct.Address, acct.Fingerprint(),
			acct.Identity.PublicKey(), newRec.PublicKey(), now,
		)
		if err != nil {
			t.Fatalf("SignReplacement reuse current key: %v", err)
		}
		reuseCurRaw, _ := reuseCurStmt.Marshal()
		reuseCurEnd, err := shyake.SignEndorsement(
			acct.Identity, newKEM.PublicKey(), now-60, now+30*24*3600,
		)
		if err != nil {
			t.Fatalf("SignEndorsement reuse current key: %v", err)
		}
		reuseCurBody, _ := json.Marshal(map[string]string{
			"statement":   shyake.EncodeBase64(reuseCurRaw),
			"endorsement": shyake.EncodeBase64(reuseCurEnd.Marshal()),
		})
		respReuseCur, err := c.DoSigned(
			context.Background(), http.MethodPost, target,
			acct, shyake.KeyRecovery, 0, "", reuseCurBody,
		)
		if err != nil {
			t.Fatalf("POST replacement reuse current key: %v", err)
		}
		respReuseCur.AssertError(t, http.StatusBadRequest, "malformed_object")

		// Valid replacement -> 200 {}.
		origID := acct.Identity
		goodBody, _ := json.Marshal(map[string]string{
			"statement":   shyake.EncodeBase64(goodStmtRaw),
			"endorsement": shyake.EncodeBase64(newEnd.Marshal()),
		})
		respOK, err := c.DoSigned(
			context.Background(), http.MethodPost, target,
			acct, shyake.KeyRecovery, 0, "", goodBody,
		)
		if err != nil {
			t.Fatalf("POST replacement valid: %v", err)
		}
		respOK.AssertStatus(t, http.StatusOK)

		// SPEC.md §9.4: repeating the same replacement is signed by a recovery
		// key that is no longer current -> 401 auth_failed.
		respRepeat, err := c.DoSigned(
			context.Background(), http.MethodPost, target,
			acct, shyake.KeyRecovery, 0, "", goodBody,
		)
		if err != nil {
			t.Fatalf("POST replacement repeat: %v", err)
		}
		respRepeat.AssertError(t, http.StatusUnauthorized, "auth_failed")

		// Published identity reflects new keys and 1 replacement statement.
		respGet, err := c.DoRaw(
			context.Background(), http.MethodGet,
			"accounts/"+acct.Address.String(), c.Host, nil, nil,
		)
		if err != nil {
			t.Fatalf("GET account after replacement: %v", err)
		}
		respGet.AssertStatus(t, http.StatusOK)
		idResp, err := shyake.ParseIdentity(respGet.Body, acct.Address)
		if err != nil {
			t.Fatalf(
				"ParseIdentity after replacement: %v; body: %s",
				err, string(respGet.Body),
			)
		}
		if idResp.IdentityKey != newID.PublicKey() {
			t.Fatal("published identity_key did not update")
		}
		if idResp.RecoveryKey != newRec.PublicKey() {
			t.Fatal("published recovery_key did not update")
		}
		if len(idResp.Replacements) != 1 {
			t.Fatalf(
				"unexpected replacements list: len=%d, want 1",
				len(idResp.Replacements),
			)
		}
		gotStmtRaw, err := idResp.Replacements[0].Marshal()
		if err != nil || !bytes.Equal(gotStmtRaw, goodStmtRaw) {
			t.Fatal("published replacement statement mismatch")
		}

		// SPEC.md §9.5.5: new_identity_key MUST NOT be a key that an earlier
		// statement of the account replaced (400 malformed_object).
		acct.Identity = newID
		acct.Recovery = newRec
		acct.KEM = newKEM
		acct.Endorsement = newEnd

		reuseOldRec, _ := shyake.NewSigningKey()
		reuseOldKEM, _ := shyake.NewKEMKey()
		reuseOldEnd, err := shyake.SignEndorsement(
			origID, reuseOldKEM.PublicKey(), now-60, now+30*24*3600,
		)
		if err != nil {
			t.Fatalf("SignEndorsement reuse old key: %v", err)
		}
		reuseOldStmt, err := shyake.SignReplacement(
			acct.Recovery, acct.Address, acct.Fingerprint(),
			origID.PublicKey(), reuseOldRec.PublicKey(), now+1,
		)
		if err != nil {
			t.Fatalf("SignReplacement reuse old key: %v", err)
		}
		reuseOldRaw, _ := reuseOldStmt.Marshal()
		reuseOldBody, _ := json.Marshal(map[string]string{
			"statement":   shyake.EncodeBase64(reuseOldRaw),
			"endorsement": shyake.EncodeBase64(reuseOldEnd.Marshal()),
		})
		respReuseOld, err := c.DoSigned(
			context.Background(), http.MethodPost, target,
			acct, shyake.KeyRecovery, 0, "", reuseOldBody,
		)
		if err != nil {
			t.Fatalf("POST replacement reuse old key: %v", err)
		}
		respReuseOld.AssertError(t, http.StatusBadRequest, "malformed_object")

		// SPEC.md §8.4, §9.5.5: 64 replacements succeed; 65th answers 400 bad_request.
		for i := 2; i <= shyake.MaxStatements+1; i++ {
			nextID, _ := shyake.NewSigningKey()
			nextRec, _ := shyake.NewSigningKey()
			nextKEM, _ := shyake.NewKEMKey()
			nextEnd, err := shyake.SignEndorsement(
				nextID, nextKEM.PublicKey(), now-60, now+30*24*3600,
			)
			if err != nil {
				t.Fatalf("SignEndorsement #%d: %v", i, err)
			}
			stmt, err := shyake.SignReplacement(
				acct.Recovery, acct.Address, acct.Fingerprint(),
				nextID.PublicKey(), nextRec.PublicKey(), now+uint64(i),
			)
			if err != nil {
				t.Fatalf("SignReplacement #%d: %v", i, err)
			}
			stmtRaw, _ := stmt.Marshal()
			body, _ := json.Marshal(map[string]string{
				"statement":   shyake.EncodeBase64(stmtRaw),
				"endorsement": shyake.EncodeBase64(nextEnd.Marshal()),
			})
			resp, err := c.DoSigned(
				context.Background(), http.MethodPost, target,
				acct, shyake.KeyRecovery, 0, "", body,
			)
			if err != nil {
				t.Fatalf("POST replacement #%d: %v", i, err)
			}
			if i <= shyake.MaxStatements {
				resp.AssertStatus(t, http.StatusOK)
				acct.Identity = nextID
				acct.Recovery = nextRec
				acct.KEM = nextKEM
				acct.Endorsement = nextEnd
			} else {
				resp.AssertError(t, http.StatusBadRequest, "bad_request")
			}
		}
	})

	// SPEC.md §7.6, §9.4, §9.5.6: destroying an account deletes keys and
	// mailbox entries, returns 410 account_destroyed on lookup, keeps address
	// reserved (409 address_taken), and repeated DELETE answers 410 account_destroyed.
	t.Run("AccountDestruction", func(t *testing.T) {
		acct := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, acct, "")
		c.MustSubmitMail(t, acct, acct, "before destroy", "body")

		respDel, err := c.DoSigned(
			context.Background(), http.MethodDelete,
			"accounts/"+acct.Address.String(), acct, shyake.KeyRecovery, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("DELETE account: %v", err)
		}
		respDel.AssertStatus(t, http.StatusOK)

		// GET accounts/<addr> -> 410 account_destroyed.
		respGet, err := c.DoRaw(
			context.Background(), http.MethodGet,
			"accounts/"+acct.Address.String(), c.Host, nil, nil,
		)
		if err != nil {
			t.Fatalf("GET destroyed account: %v", err)
		}
		respGet.AssertError(t, http.StatusGone, "account_destroyed")

		// SPEC.md §7.6: re-registering a destroyed address -> 409 address_taken.
		rereg := mustNewAccount(t, env.open.Host, acct.Address.Local())
		c.Register(t, rereg, "").AssertError(t, http.StatusConflict, "address_taken")

		// SPEC.md §9.4, §9.2, §9.3 check 2: repeated destruction finds the
		// account destroyed (410 account_destroyed).
		respDel2, err := c.DoSigned(
			context.Background(), http.MethodDelete,
			"accounts/"+acct.Address.String(), acct, shyake.KeyRecovery, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("DELETE account repeat: %v", err)
		}
		respDel2.AssertError(t, http.StatusGone, "account_destroyed")

		// SPEC.md §9.2, §9.3 check 2: any signed request for a destroyed
		// account answers 410 account_destroyed.
		respBlocks, err := c.DoSigned(
			context.Background(), http.MethodGet,
			"blocks", acct, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET blocks for destroyed account: %v", err)
		}
		respBlocks.AssertError(t, http.StatusGone, "account_destroyed")
	})
}
