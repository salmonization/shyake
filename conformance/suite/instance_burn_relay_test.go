package suite

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/salmonization/shyake/lib/go/shyake"
)

func testInstanceBurnAndRecords(t *testing.T, env *instanceEnv) {
	c := env.openClient

	// SPEC.md §11.1 steps 1-7, §9.4.
	t.Run("LocalBurnAndChecks", func(t *testing.T) {
		sender := mustNewAccount(t, env.open.Host)
		recip := mustNewAccount(t, env.open.Host)
		third := mustNewAccount(t, env.open.Host)
		c.MustRegister(t, sender, "")
		c.MustRegister(t, recip, "")
		c.MustRegister(t, third, "")

		_, mailID := c.MustSubmitMail(t, sender, recip, "burn me", "soon")

		postBurn := func(t *testing.T, acct *Account, stmtRaw []byte) *Resp {
			t.Helper()
			body, _ := json.Marshal(map[string]string{
				"statement": shyake.EncodeBase64(stmtRaw),
			})
			resp, err := c.DoSigned(
				context.Background(), http.MethodPost, "burn",
				acct, shyake.KeyIdentity, 0, "", body,
			)
			if err != nil {
				t.Fatalf("POST burn: %v", err)
			}
			return resp
		}

		t.Run("Step3_MalformedStatement", func(t *testing.T) {
			postBurn(t, sender, []byte("not-a-burn")).
				AssertError(t, http.StatusBadRequest, "malformed_object")
		})

		t.Run("Step3_ActorMismatch", func(t *testing.T) {
			wrongActor, err := CraftBurnStatement(
				sender.Identity, mailID, recip.Address, NowUnix(),
			)
			if err != nil {
				t.Fatalf("CraftBurnStatement wrong actor: %v", err)
			}
			postBurn(t, sender, wrongActor).
				AssertError(t, http.StatusBadRequest, "malformed_object")
		})

		t.Run("Step3_InvalidSignature", func(t *testing.T) {
			wrongSig, err := CraftBurnStatement(
				third.Identity, mailID, sender.Address, NowUnix(),
			)
			if err != nil {
				t.Fatalf("CraftBurnStatement wrong sig: %v", err)
			}
			postBurn(t, sender, wrongSig).
				AssertError(t, http.StatusBadRequest, "malformed_object")
		})

		thirdStmt, err := shyake.SignBurn(third.Identity, mailID, third.Address, NowUnix())
		if err != nil {
			t.Fatalf("SignBurn third: %v", err)
		}
		thirdRaw, _ := thirdStmt.Marshal()

		t.Run("Step4_ThirdPartyNotAParty", func(t *testing.T) {
			postBurn(t, third, thirdRaw).
				AssertError(t, http.StatusForbidden, "not_a_party")
		})

		t.Run("Step5_UnknownMail", func(t *testing.T) {
			var unknownID shyake.MailID
			unknownID[0] = 0xab
			unknownStmt, _ := shyake.SignBurn(
				sender.Identity, unknownID, sender.Address, NowUnix(),
			)
			unknownRaw, _ := unknownStmt.Marshal()
			postBurn(t, sender, unknownRaw).
				AssertError(t, http.StatusNotFound, "mail_not_found")
		})

		senderStmt, err := shyake.SignBurn(
			sender.Identity, mailID, sender.Address, NowUnix(),
		)
		if err != nil {
			t.Fatalf("SignBurn sender: %v", err)
		}
		senderRaw, _ := senderStmt.Marshal()

		t.Run("Step4And7_SenderBurns", func(t *testing.T) {
			respOK := postBurn(t, sender, senderRaw)
			respOK.AssertStatus(t, http.StatusOK)
			var bResp BurnResponse
			respOK.DecodeJSON(t, &bResp)
			if bResp.Relay != "none" {
				t.Fatalf("local burn relay = %q, want none", bResp.Relay)
			}

			for _, who := range []*Account{sender, recip} {
				target := "mail/" + mailID.String()
				respGet, err := c.DoSigned(
					context.Background(), http.MethodGet,
					target, who, shyake.KeyIdentity, 0, "", nil,
				)
				if err != nil {
					t.Fatalf("GET burned mail: %v", err)
				}
				respGet.AssertError(t, http.StatusNotFound, "mail_not_found")
			}
		})

		// SPEC.md §9.4, §11.1 step 5.
		t.Run("Step5_IdempotentRepeatBurn", func(t *testing.T) {
			respAgain := postBurn(t, sender, senderRaw)
			respAgain.AssertStatus(t, http.StatusOK)
			var bResp2 BurnResponse
			respAgain.DecodeJSON(t, &bResp2)
			if bResp2.Relay != "none" {
				t.Fatalf("repeat local burn relay = %q, want none", bResp2.Relay)
			}
		})

		// SPEC.md §11.1 step 5.
		t.Run("Step5_ThirdPartyAgainstBurnRecord", func(t *testing.T) {
			postBurn(t, third, thirdRaw).
				AssertError(t, http.StatusForbidden, "not_a_party")
		})

		t.Run("recipient_burns", func(t *testing.T) {
			_, mailID2 := c.MustSubmitMail(t, sender, recip, "burn by recip", "bye")
			recipStmt, _ := shyake.SignBurn(
				recip.Identity, mailID2, recip.Address, NowUnix(),
			)
			recipRaw, _ := recipStmt.Marshal()
			respRecip := postBurn(t, recip, recipRaw)
			respRecip.AssertStatus(t, http.StatusOK)
			respCheckSender, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"mail/"+mailID2.String(), sender, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET sender copy after recip burn: %v", err)
			}
			respCheckSender.AssertError(t, http.StatusNotFound, "mail_not_found")
		})
	})

	// SPEC.md §11.3, §19.3.
	t.Run("BurnRecordWindowExpiry", func(t *testing.T) {
		sender := mustNewAccount(t, env.open.Host)
		recip := mustNewAccount(t, env.open.Host)
		c.MustRegister(t, sender, "")
		c.MustRegister(t, recip, "")

		createdAt := NowUnix() - (shyake.ClockSkew - 10)
		rawEnv, mailID := SealMail(t, sender, recip, createdAt, "edge burn", "body")
		c.SubmitEnvelope(t, sender, rawEnv, c.PowBits).AssertStatus(t, http.StatusCreated)

		stmt, _ := shyake.SignBurn(sender.Identity, mailID, sender.Address, NowUnix())
		stmtRaw, _ := stmt.Marshal()
		burnBody, _ := json.Marshal(map[string]string{
			"statement": shyake.EncodeBase64(stmtRaw),
		})
		respBurn, err := c.DoSigned(
			context.Background(), http.MethodPost, "burn",
			sender, shyake.KeyIdentity, 0, "", burnBody,
		)
		if err != nil {
			t.Fatalf("POST burn: %v", err)
		}
		respBurn.AssertStatus(t, http.StatusOK)

		c.SubmitEnvelope(t, sender, rawEnv, c.PowBits).
			AssertError(t, http.StatusGone, "burned")

		deadline := time.Unix(int64(createdAt+shyake.ClockSkew+3), 0)
		if d := time.Until(deadline); d > 0 {
			time.Sleep(d)
		}
		c.SubmitEnvelope(t, sender, rawEnv, c.PowBits).
			AssertError(t, http.StatusUnauthorized, "time_out_of_window")
	})

	// SPEC.md §11.1 steps 6-7, §19.3.
	t.Run("FailedBurnRelayRetried", func(t *testing.T) {
		env.mockPeer.ResetRecords()
		env.mockPeer.SetRelayHandler(nil)
		env.mockPeer.SetRelayBurnHandler(nil)
		defer env.mockPeer.SetRelayBurnHandler(nil)

		sender := mustNewAccount(t, env.open.Host)
		c.MustRegister(t, sender, "")
		remoteRecip := mustNewAccount(t, env.mockPeer.Host)
		env.mockPeer.AddAccount(remoteRecip)

		_, mailID := c.MustSubmitMail(t, sender, remoteRecip, "remote burn", "retry")

		env.mockPeer.SetRelayBurnHandler(func(w http.ResponseWriter, _ *http.Request) {
			writeError(
				w, http.StatusInternalServerError, "relay_unreachable", "peer down",
			)
		})

		stmt, _ := shyake.SignBurn(sender.Identity, mailID, sender.Address, NowUnix())
		stmtRaw, _ := stmt.Marshal()
		burnBody, _ := json.Marshal(map[string]string{
			"statement": shyake.EncodeBase64(stmtRaw),
		})

		resp1, err := c.DoSigned(
			context.Background(), http.MethodPost, "burn",
			sender, shyake.KeyIdentity, 0, "", burnBody,
		)
		if err != nil {
			t.Fatalf("POST burn (peer down): %v", err)
		}
		resp1.AssertStatus(t, http.StatusOK)
		var out1 BurnResponse
		resp1.DecodeJSON(t, &out1)
		if out1.Relay != "failed" {
			t.Fatalf("first burn relay = %q, want failed", out1.Relay)
		}

		respGet, err := c.DoSigned(
			context.Background(), http.MethodGet,
			"mail/"+mailID.String(), sender, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET burned sent mail: %v", err)
		}
		respGet.AssertError(t, http.StatusNotFound, "mail_not_found")

		env.mockPeer.SetRelayBurnHandler(nil)
		resp2, err := c.DoSigned(
			context.Background(), http.MethodPost, "burn",
			sender, shyake.KeyIdentity, 0, "", burnBody,
		)
		if err != nil {
			t.Fatalf("POST burn retry: %v", err)
		}
		resp2.AssertStatus(t, http.StatusOK)
		var out2 BurnResponse
		resp2.DecodeJSON(t, &out2)
		if out2.Relay != "done" {
			t.Fatalf("retry burn relay = %q, want done", out2.Relay)
		}
		if got := len(env.mockPeer.RecordedBurns()); got != 1 {
			t.Fatalf("mockPeer recorded %d burns, want 1", got)
		}
	})

	// SPEC.md §11.1.
	t.Run("RepeatBurnAlwaysRelays", func(t *testing.T) {
		env.mockPeer.ResetRecords()
		env.mockPeer.SetRelayHandler(nil)
		env.mockPeer.SetRelayBurnHandler(nil)
		defer env.mockPeer.SetRelayBurnHandler(nil)

		sender := mustNewAccount(t, env.open.Host)
		c.MustRegister(t, sender, "")
		remoteRecip := mustNewAccount(t, env.mockPeer.Host)
		env.mockPeer.AddAccount(remoteRecip)

		_, mailID := c.MustSubmitMail(t, sender, remoteRecip, "repeat burn", "body")

		stmt, err := shyake.SignBurn(sender.Identity, mailID, sender.Address, NowUnix())
		if err != nil {
			t.Fatalf("SignBurn: %v", err)
		}
		stmtRaw, _ := stmt.Marshal()
		burnBody, _ := json.Marshal(map[string]string{
			"statement": shyake.EncodeBase64(stmtRaw),
		})

		resp1, err := c.DoSigned(
			context.Background(), http.MethodPost, "burn",
			sender, shyake.KeyIdentity, 0, "", burnBody,
		)
		if err != nil {
			t.Fatalf("first POST burn: %v", err)
		}
		resp1.AssertStatus(t, http.StatusOK)
		var out1 BurnResponse
		resp1.DecodeJSON(t, &out1)
		if out1.Relay != "done" {
			t.Fatalf("first burn relay = %q, want done", out1.Relay)
		}
		if got := len(env.mockPeer.RecordedBurns()); got != 1 {
			t.Fatalf("mockPeer recorded %d burns after first POST burn, want 1", got)
		}

		var secondHits atomic.Int64
		env.mockPeer.SetRelayBurnHandler(func(w http.ResponseWriter, _ *http.Request) {
			secondHits.Add(1)
			writeError(w, http.StatusServiceUnavailable, "internal_error", "down")
		})

		resp2, err := c.DoSigned(
			context.Background(), http.MethodPost, "burn",
			sender, shyake.KeyIdentity, 0, "", burnBody,
		)
		if err != nil {
			t.Fatalf("second POST burn: %v", err)
		}
		resp2.AssertStatus(t, http.StatusOK)
		var out2 BurnResponse
		resp2.DecodeJSON(t, &out2)
		if out2.Relay != "failed" {
			t.Fatalf("second burn relay = %q, want failed", out2.Relay)
		}
		if got := secondHits.Load(); got != 1 {
			t.Fatalf("mockPeer received %d second relay/burn requests, want 1", got)
		}
	})
}

func testInstanceRelayInbound(t *testing.T, env *instanceEnv) {
	c := env.openClient

	postRelay := func(t *testing.T, cl *Client, rawEnv []byte, pow string) *Resp {
		t.Helper()
		body, _ := json.Marshal(map[string]string{
			"envelope": shyake.EncodeBase64(rawEnv),
			"pow":      pow,
		})
		resp, err := cl.DoRaw(
			context.Background(), http.MethodPost, "relay", cl.Host, nil, body,
		)
		if err != nil {
			t.Fatalf("POST relay: %v", err)
		}
		return resp
	}

	postRelayBurn := func(t *testing.T, cl *Client, stmtRaw []byte) *Resp {
		t.Helper()
		body, _ := json.Marshal(map[string]string{
			"statement": shyake.EncodeBase64(stmtRaw),
		})
		resp, err := cl.DoRaw(
			context.Background(), http.MethodPost, "relay/burn", cl.Host, nil, body,
		)
		if err != nil {
			t.Fatalf("POST relay/burn: %v", err)
		}
		return resp
	}

	// SPEC.md §9.1, §9.5.11, §10.4.
	t.Run("PostRelayBodyAndPow", func(t *testing.T) {
		recip := mustNewAccount(t, env.open.Host)
		c.MustRegister(t, recip, "")
		remoteSender := mustNewAccount(t, env.mockPeer.Host)
		env.mockPeer.AddAccount(remoteSender)
		rawValid, _ := SealMail(t, remoteSender, recip, 0, "relay pow", "body")
		validB64 := shyake.EncodeBase64(rawValid)
		bigB64 := shyake.EncodeBase64(make([]byte, defaultMaxEnvelopeSize+1))
		shortPow := shyake.EncodeBase64(make([]byte, 15))
		shortBody := []byte(`{"envelope":"` + validB64 + `","pow":"` + shortPow + `"}`)

		cases := []struct {
			name       string
			body       []byte
			wantStatus int
			wantCode   string
		}{
			{
				"missing_pow",
				[]byte(`{"envelope":"` + validB64 + `"}`),
				http.StatusBadRequest, "bad_request",
			},
			{
				"undecodable_pow",
				[]byte(`{"envelope":"` + validB64 + `","pow":"!!"}`),
				http.StatusBadRequest, "bad_request",
			},
			{
				"short_pow_15_bytes",
				shortBody,
				http.StatusForbidden, "pow_invalid",
			},
			{
				"oversized_envelope_missing_pow",
				[]byte(`{"envelope":"` + bigB64 + `"}`),
				http.StatusBadRequest, "bad_request",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r, err := c.DoRaw(
					context.Background(), http.MethodPost,
					"relay", c.Host, nil, tc.body,
				)
				if err != nil {
					t.Fatalf("POST relay (%s): %v", tc.name, err)
				}
				r.AssertError(t, tc.wantStatus, tc.wantCode)
			})
		}
	})

	// SPEC.md §10.4 steps 1-8, §10.5.
	t.Run("PostRelayStepsInOrder", func(t *testing.T) {
		recip := mustNewAccount(t, env.open.Host)
		c.MustRegister(t, recip, "")
		remoteSender := mustNewAccount(t, env.mockPeer.Host)
		env.mockPeer.AddAccount(remoteSender)

		t.Run("Step1_EnvelopeTooLarge", func(t *testing.T) {
			bigEnv := make([]byte, defaultMaxEnvelopeSize+1)
			r := postRelay(t, c, bigEnv, zeroPow)
			r.AssertError(t, http.StatusRequestEntityTooLarge, "envelope_too_large")
		})

		garbage := []byte("NOT_AN_ENVELOPE")

		t.Run("Step2_PowInvalid", func(t *testing.T) {
			var badNonce shyake.PowNonce
			for shyake.PowValid(
				shyake.MailChallenge(shyake.MailIDOf(garbage)), badNonce, c.PowBits,
			) {
				badNonce[0]++
			}
			postRelay(t, c, garbage, shyake.EncodeBase64(badNonce[:])).
				AssertError(t, http.StatusForbidden, "pow_invalid")
		})

		t.Run("Step3_MalformedEnvelope", func(t *testing.T) {
			powGarbage := MintPowB64(
				t, shyake.MailChallenge(shyake.MailIDOf(garbage)), c.PowBits,
			)
			postRelay(t, c, garbage, powGarbage).
				AssertError(t, http.StatusBadRequest, "malformed_object")
		})

		t.Run("Step4_UnknownRecipient", func(t *testing.T) {
			ghostRecip := mustNewAccount(t, env.open.Host)
			rawGhost, ghostID := SealMail(
				t, remoteSender, ghostRecip, 0, "ghost", "body",
			)
			pow := MintPowB64(t, shyake.MailChallenge(ghostID), c.PowBits)
			postRelay(t, c, rawGhost, pow).
				AssertError(t, http.StatusNotFound, "account_not_found")
		})

		t.Run("Step4_RecipientWrongHost", func(t *testing.T) {
			otherHostRecip := mustNewAccount(t, env.mockPeer.Host)
			rawWrongHost, wrongHostID := SealMail(
				t, remoteSender, otherHostRecip, 0, "wrong host", "body",
			)
			pow := MintPowB64(t, shyake.MailChallenge(wrongHostID), c.PowBits)
			postRelay(t, c, rawWrongHost, pow).
				AssertError(t, http.StatusNotFound, "account_not_found")
		})

		t.Run("Step4_DestroyedRecipient", func(t *testing.T) {
			doomed := mustNewAccount(t, env.open.Host)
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
			rawDoomed, doomedID := SealMail(t, remoteSender, doomed, 0, "gone", "body")
			pow := MintPowB64(t, shyake.MailChallenge(doomedID), c.PowBits)
			postRelay(t, c, rawDoomed, pow).
				AssertError(t, http.StatusGone, "account_destroyed")
		})

		t.Run("Step5_SenderOwnHost", func(t *testing.T) {
			localSender := mustNewAccount(t, env.open.Host)
			c.MustRegister(t, localSender, "")
			rawLocal, localID := SealMail(
				t, localSender, recip, 0, "local via relay", "no",
			)
			pow := MintPowB64(t, shyake.MailChallenge(localID), c.PowBits)
			postRelay(t, c, rawLocal, pow).
				AssertError(t, http.StatusForbidden, "federation_refused")
		})

		t.Run("Step6_CreatedAtOutOfWindow", func(t *testing.T) {
			rawOld, err := CraftEnvelope(
				remoteSender.Identity, remoteSender.Address, recip.Address,
				NowUnix()-(shyake.ClockSkew+5),
				DummyKeySlot(), DummyKeySlot(), CraftValidPaddedSealedContent(1024),
			)
			if err != nil {
				t.Fatalf("CraftEnvelope old: %v", err)
			}
			pow := MintPowB64(
				t, shyake.MailChallenge(shyake.MailIDOf(rawOld)), c.PowBits,
			)
			postRelay(t, c, rawOld, pow).
				AssertError(t, http.StatusUnauthorized, "time_out_of_window")
		})

		t.Run("Step7_BlockedSender", func(t *testing.T) {
			blockedSender := mustNewAccount(t, env.mockPeer.Host)
			env.mockPeer.AddAccount(blockedSender)
			respBlk, err := c.DoSigned(
				context.Background(), http.MethodPut,
				"blocks/"+blockedSender.Address.String(),
				recip, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("PUT block remote sender: %v", err)
			}
			respBlk.AssertStatus(t, http.StatusOK)
			rawBlk, blkID := SealMail(t, blockedSender, recip, 0, "blocked", "body")
			pow := MintPowB64(t, shyake.MailChallenge(blkID), c.PowBits)
			postRelay(t, c, rawBlk, pow).AssertError(t, http.StatusForbidden, "blocked")
		})

		// SPEC.md §10.4 step 8, §10.5.
		t.Run("Step8_SenderHostRefusedBySection10_5", func(t *testing.T) {
			env.unlistedPeer.ResetRecords()
			unlistedSender := mustNewAccount(t, env.unlistedPeer.Host)
			rawUnlisted, unlistedID := SealMail(
				t, unlistedSender, recip, 0, "unlisted sender", "no",
			)
			pow := MintPowB64(t, shyake.MailChallenge(unlistedID), c.PowBits)
			postRelay(t, c, rawUnlisted, pow).
				AssertError(t, http.StatusForbidden, "federation_refused")
			if got := env.unlistedPeer.TotalRequests(); got != 0 {
				t.Fatalf(
					"unlisted loopback peer received %d requests on inbound "+
						"relay, want 0",
					got,
				)
			}
		})

		t.Run("Step8_SenderIdentityUnavailable", func(t *testing.T) {
			unavailSender := mustNewAccount(t, env.mockPeer.Host)
			env.mockPeer.SetAccountHandler(
				unavailSender.Address.String(),
				func(w http.ResponseWriter, _ *http.Request) {
					writeError(
						w, http.StatusInternalServerError,
						"identity_unavailable", "boom",
					)
				},
			)
			rawUnavail, unavailID := SealMail(
				t, unavailSender, recip, 0, "unavail", "body",
			)
			pow := MintPowB64(t, shyake.MailChallenge(unavailID), c.PowBits)
			postRelay(t, c, rawUnavail, pow).
				AssertError(t, http.StatusBadGateway, "identity_unavailable")
		})

		// SPEC.md §10.4 step 8, §9.5.2.
		t.Run("Step8_BadIdentityAnswer", func(t *testing.T) {
			t.Run("wrong_address", func(t *testing.T) {
				badSender := mustNewAccount(t, env.mockPeer.Host)
				wrongResp := makeIdentityResp(
					env.mockPeer, badSender, "wrong_user@"+env.mockPeer.Host,
				)
				env.mockPeer.SetAccountHandler(
					badSender.Address.String(),
					func(w http.ResponseWriter, _ *http.Request) {
						writeJSON(w, http.StatusOK, wrongResp)
					},
				)
				raw, id := SealMail(t, badSender, recip, 0, "wrong addr", "body")
				pow := MintPowB64(t, shyake.MailChallenge(id), c.PowBits)
				r := postRelay(t, c, raw, pow)
				r.AssertError(t, http.StatusBadGateway, "identity_unavailable")
			})

			t.Run("missing_member", func(t *testing.T) {
				badSender := mustNewAccount(t, env.mockPeer.Host)
				idPub := badSender.Identity.PublicKey()
				idB64 := shyake.EncodeBase64(idPub[:])
				env.mockPeer.SetAccountHandler(
					badSender.Address.String(),
					func(w http.ResponseWriter, _ *http.Request) {
						writeJSON(w, http.StatusOK, map[string]string{
							"address":      badSender.Address.String(),
							"identity_key": idB64,
						})
					},
				)
				raw, id := SealMail(t, badSender, recip, 0, "missing", "body")
				pow := MintPowB64(t, shyake.MailChallenge(id), c.PowBits)
				r := postRelay(t, c, raw, pow)
				r.AssertError(t, http.StatusBadGateway, "identity_unavailable")
			})
		})

		// SPEC.md §10.4 step 8, §10.5.
		t.Run("Step8_IdentityLookupTimeout", func(t *testing.T) {
			slowSender := mustNewAccount(t, env.mockPeer.Host)
			lateResp := makeIdentityResp(
				env.mockPeer, slowSender, slowSender.Address.String(),
			)
			env.mockPeer.SetAccountHandler(
				slowSender.Address.String(),
				func(w http.ResponseWriter, r *http.Request) {
					timer := time.NewTimer(26 * time.Second)
					defer timer.Stop()
					select {
					case <-timer.C:
						writeJSON(w, http.StatusOK, lateResp)
					case <-r.Context().Done():
					}
				},
			)
			rawSlow, slowID := SealMail(t, slowSender, recip, 0, "slow id", "timeout")
			powSlow := MintPowB64(t, shyake.MailChallenge(slowID), c.PowBits)

			start := time.Now()
			postRelay(t, c, rawSlow, powSlow).
				AssertError(t, http.StatusBadGateway, "identity_unavailable")
			if elapsed := time.Since(start); elapsed > 25*time.Second {
				t.Fatalf("identity timeout took %v, expected <= 25s", elapsed)
			}
		})

		t.Run("Step8_BadEnvelopeSignature", func(t *testing.T) {
			mismatchSender := mustNewAccount(t, env.mockPeer.Host)
			wrongPubOwner := mustNewNamedAccount(
				t, env.mockPeer.Host, mismatchSender.Address.Local(),
			)
			env.mockPeer.AddAccount(wrongPubOwner)
			rawBadSig, badSigID := SealMail(
				t, mismatchSender, recip, 0, "forged", "body",
			)
			pow := MintPowB64(t, shyake.MailChallenge(badSigID), c.PowBits)
			postRelay(t, c, rawBadSig, pow).
				AssertError(t, http.StatusBadRequest, "malformed_object")
		})

		// SPEC.md §10.4, §9.4.
		t.Run("valid_relay_and_idempotency", func(t *testing.T) {
			rawOK, okID := SealMail(t, remoteSender, recip, 0, "valid relay", "hello")
			powOK := MintPowB64(t, shyake.MailChallenge(okID), c.PowBits)
			postRelay(t, c, rawOK, powOK).AssertStatus(t, http.StatusCreated)
			postRelay(t, c, rawOK, powOK).AssertStatus(t, http.StatusCreated)
		})

		// SPEC.md §10.4.
		t.Run("recipient_mailbox_full", func(t *testing.T) {
			qc := env.quotaClient
			qRecip := mustNewAccount(t, env.quota.Host)
			qc.MustRegister(t, qRecip, "")
			rawQ1, qID1 := SealMail(t, remoteSender, qRecip, 0, "q1", "fits")
			pow1 := MintPowB64(t, shyake.MailChallenge(qID1), qc.PowBits)
			postRelay(t, qc, rawQ1, pow1).AssertStatus(t, http.StatusCreated)
			rawQ2, qID2 := SealMail(t, remoteSender, qRecip, 0, "q2", "full")
			pow2 := MintPowB64(t, shyake.MailChallenge(qID2), qc.PowBits)
			postRelay(t, qc, rawQ2, pow2).
				AssertError(t, http.StatusInsufficientStorage, "mailbox_full")
		})
	})

	// SPEC.md §11.2 steps 1-5, §10.5.
	t.Run("PostRelayBurnStepsInOrder", func(t *testing.T) {
		recip := mustNewAccount(t, env.open.Host)
		c.MustRegister(t, recip, "")
		remoteSender := mustNewAccount(t, env.mockPeer.Host)
		env.mockPeer.AddAccount(remoteSender)
		thirdRemote := mustNewAccount(t, env.mockPeer.Host)
		env.mockPeer.AddAccount(thirdRemote)

		rawOK, mailID := SealMail(t, remoteSender, recip, 0, "burn via relay", "body")
		powOK := MintPowB64(t, shyake.MailChallenge(mailID), c.PowBits)
		postRelay(t, c, rawOK, powOK).AssertStatus(t, http.StatusCreated)

		t.Run("Step1_MalformedStatement", func(t *testing.T) {
			postRelayBurn(t, c, []byte("bad-stmt")).
				AssertError(t, http.StatusBadRequest, "malformed_object")
		})

		t.Run("Step2_UnknownMailIgnored", func(t *testing.T) {
			var unknownID shyake.MailID
			unknownID[0] = 0xcd
			unknownStmt, _ := shyake.SignBurn(
				remoteSender.Identity, unknownID, remoteSender.Address, NowUnix(),
			)
			unknownRaw, _ := unknownStmt.Marshal()
			postRelayBurn(t, c, unknownRaw).AssertStatus(t, http.StatusOK)
		})

		t.Run("Step3_ThirdPartyNotAParty", func(t *testing.T) {
			thirdStmt, _ := shyake.SignBurn(
				thirdRemote.Identity, mailID, thirdRemote.Address, NowUnix(),
			)
			thirdRaw, _ := thirdStmt.Marshal()
			postRelayBurn(t, c, thirdRaw).
				AssertError(t, http.StatusForbidden, "not_a_party")
		})

		t.Run("Step3_ActorOwnHostRefused", func(t *testing.T) {
			localActorStmt, _ := shyake.SignBurn(
				recip.Identity, mailID, recip.Address, NowUnix(),
			)
			localActorRaw, _ := localActorStmt.Marshal()
			postRelayBurn(t, c, localActorRaw).
				AssertError(t, http.StatusForbidden, "federation_refused")
		})

		// SPEC.md §11.2 step 4, §10.5.
		t.Run("Step4_ActorHostRefusedBySection10_5", func(t *testing.T) {
			burnPeer := NewMockPeer()
			defer burnPeer.Close()
			env.auditor.AllowHost(burnPeer.Host)

			port, err := AllocPort()
			if err != nil {
				t.Fatalf("AllocPort: %v", err)
			}
			host := LoopbackHost(port)
			env.auditor.AllowHost(host)
			dataDir := t.TempDir()

			allowedPeerInst, err := StartInstance(
				context.Background(), env.serverCmd, InstanceConfig{
					Host:            host,
					Port:            port,
					DataDir:         dataDir,
					Registration:    "open",
					Federation:      "open",
					PowBits:         defaultPowBits,
					MaxEnvelopeSize: defaultMaxEnvelopeSize,
					DevAllowHosts:   []string{burnPeer.Host},
				},
			)
			if err != nil {
				t.Fatalf("start phase 1 instance: %v", err)
			}
			allowedPeerClient := NewClient(allowedPeerInst.Host, defaultPowBits)
			allowedPeerClient.Auditor = env.auditor
			allowedPeerClient.SetLocalIP(env.clientIP)
			localSender := mustNewAccount(t, allowedPeerInst.Host)
			allowedPeerClient.MustRegister(t, localSender, "")
			remoteRecip := mustNewAccount(t, burnPeer.Host)
			_, burnMailID := allowedPeerClient.MustSubmitMail(
				t, localSender, remoteRecip, "burn 10.5", "body",
			)
			env.auditor.AssertClean(t, "burn_phase1", allowedPeerInst)
			if err := allowedPeerInst.Stop(); err != nil {
				t.Fatalf("stop phase 1 instance: %v", err)
			}

			disallowedPeerInst, err := StartInstance(
				context.Background(), env.serverCmd, InstanceConfig{
					Host:            host,
					Port:            port,
					DataDir:         dataDir,
					Registration:    "open",
					Federation:      "open",
					PowBits:         defaultPowBits,
					MaxEnvelopeSize: defaultMaxEnvelopeSize,
				},
			)
			if err != nil {
				t.Fatalf("start phase 2 instance: %v", err)
			}
			defer func() {
				if t.Failed() {
					t.Logf(
						"=== phase 2 instance logs ===\n%s",
						disallowedPeerInst.Logs(),
					)
				}
				_ = disallowedPeerInst.Stop()
			}()

			burnPeer.ResetRecords()
			disallowedPeerClient := NewClient(disallowedPeerInst.Host, defaultPowBits)
			disallowedPeerClient.Auditor = env.auditor
			disallowedPeerClient.SetLocalIP(env.clientIP)
			stmt, _ := shyake.SignBurn(
				remoteRecip.Identity, burnMailID, remoteRecip.Address, NowUnix(),
			)
			stmtRaw, _ := stmt.Marshal()
			postRelayBurn(t, disallowedPeerClient, stmtRaw).
				AssertError(t, http.StatusForbidden, "federation_refused")
			if got := burnPeer.TotalRequests(); got != 0 {
				t.Fatalf("unlisted loopback peer received %d requests on "+
					"inbound burn, want 0", got)
			}
			env.auditor.AssertClean(t, "burn_phase2", disallowedPeerInst)
		})

		env.mockPeer.SetRelayHandler(nil)
		localSender := mustNewAccount(t, env.open.Host)
		c.MustRegister(t, localSender, "")

		t.Run("Step4_ActorIdentityUnavailable", func(t *testing.T) {
			remoteRecip := mustNewAccount(t, env.mockPeer.Host)
			_, mailID2 := c.MustSubmitMail(
				t, localSender, remoteRecip, "burn unavail", "body",
			)
			env.mockPeer.SetAccountHandler(
				remoteRecip.Address.String(),
				func(w http.ResponseWriter, _ *http.Request) {
					writeError(
						w, http.StatusInternalServerError,
						"identity_unavailable", "down",
					)
				},
			)
			unavailStmt, _ := shyake.SignBurn(
				remoteRecip.Identity, mailID2, remoteRecip.Address, NowUnix(),
			)
			unavailRaw, _ := unavailStmt.Marshal()
			postRelayBurn(t, c, unavailRaw).
				AssertError(t, http.StatusBadGateway, "identity_unavailable")
		})

		// SPEC.md §11.2 step 4, §9.5.2.
		t.Run("Step4_BadIdentityAnswer", func(t *testing.T) {
			t.Run("wrong_address", func(t *testing.T) {
				badRecip := mustNewAccount(t, env.mockPeer.Host)
				_, bid := c.MustSubmitMail(t, localSender, badRecip, "burn", "body")
				wrongResp := makeIdentityResp(
					env.mockPeer, badRecip, "wrong_actor@"+env.mockPeer.Host,
				)
				env.mockPeer.SetAccountHandler(
					badRecip.Address.String(),
					func(w http.ResponseWriter, _ *http.Request) {
						writeJSON(w, http.StatusOK, wrongResp)
					},
				)
				st, err := shyake.SignBurn(
					badRecip.Identity, bid, badRecip.Address, NowUnix(),
				)
				if err != nil {
					t.Fatalf("SignBurn: %v", err)
				}
				stRaw, _ := st.Marshal()
				r := postRelayBurn(t, c, stRaw)
				r.AssertError(t, http.StatusBadGateway, "identity_unavailable")
			})

			t.Run("missing_member", func(t *testing.T) {
				badRecip := mustNewAccount(t, env.mockPeer.Host)
				_, bid := c.MustSubmitMail(t, localSender, badRecip, "burn", "body")
				idPub := badRecip.Identity.PublicKey()
				idB64 := shyake.EncodeBase64(idPub[:])
				env.mockPeer.SetAccountHandler(
					badRecip.Address.String(),
					func(w http.ResponseWriter, _ *http.Request) {
						writeJSON(w, http.StatusOK, map[string]string{
							"address":      badRecip.Address.String(),
							"identity_key": idB64,
						})
					},
				)
				st, err := shyake.SignBurn(
					badRecip.Identity, bid, badRecip.Address, NowUnix(),
				)
				if err != nil {
					t.Fatalf("SignBurn: %v", err)
				}
				stRaw, _ := st.Marshal()
				r := postRelayBurn(t, c, stRaw)
				r.AssertError(t, http.StatusBadGateway, "identity_unavailable")
			})
		})

		t.Run("Step4_InvalidSignature", func(t *testing.T) {
			forgedStmt, err := CraftBurnStatement(
				thirdRemote.Identity, mailID, remoteSender.Address, NowUnix(),
			)
			if err != nil {
				t.Fatalf("CraftBurnStatement forged: %v", err)
			}
			postRelayBurn(t, c, forgedStmt).
				AssertError(t, http.StatusBadRequest, "malformed_object")
		})

		t.Run("Step5_ValidBurnAndReRelayRefused", func(t *testing.T) {
			validStmt, _ := shyake.SignBurn(
				remoteSender.Identity, mailID, remoteSender.Address, NowUnix(),
			)
			validRaw, _ := validStmt.Marshal()
			postRelayBurn(t, c, validRaw).AssertStatus(t, http.StatusOK)

			respGet, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"mail/"+mailID.String(), recip, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET relayed-burned mail: %v", err)
			}
			respGet.AssertError(t, http.StatusNotFound, "mail_not_found")

			postRelay(t, c, rawOK, powOK).AssertError(t, http.StatusGone, "burned")
		})
	})
}

func testInstanceOutboundGuardsAndRelay(t *testing.T, env *instanceEnv) {
	c := env.openClient
	sender := mustNewAccount(t, env.open.Host)
	c.MustRegister(t, sender, "")

	// SPEC.md §10.5.
	t.Run("RefuseUnlistedReservedAddresses", func(t *testing.T) {
		env.unlistedPeer.ResetRecords()

		reservedHosts := []string{
			env.unlistedPeer.Host,
			"10.0.0.1:8080",
			"192.168.0.1:8080",
		}

		t.Run("relay", func(t *testing.T) {
			for _, reservedHost := range reservedHosts {
				remote := mustNewAccount(t, reservedHost)
				rawEnv, _ := SealMail(t, sender, remote, 0, "ssrf", "blocked")
				c.SubmitEnvelope(t, sender, rawEnv, c.PowBits).
					AssertError(t, http.StatusForbidden, "federation_refused")
			}
		})

		t.Run("identity_proxy", func(t *testing.T) {
			for _, reservedHost := range reservedHosts {
				remote := mustNewAccount(t, reservedHost)
				respID, err := c.DoSigned(
					context.Background(), http.MethodGet,
					"accounts/"+remote.Address.String(),
					sender, shyake.KeyIdentity, 0, "", nil,
				)
				if err != nil {
					t.Fatalf("GET reserved account %s: %v", reservedHost, err)
				}
				respID.AssertError(t, http.StatusForbidden, "federation_refused")
			}
		})

		if got := env.unlistedPeer.TotalRequests(); got != 0 {
			t.Fatalf("unlisted loopback peer received %d requests, want 0", got)
		}
	})

	// SPEC.md §10.5, §10.3 step 5, §9.5.2.
	t.Run("RefuseRedirects", func(t *testing.T) {
		env.mockPeer.ResetRecords()
		defer env.mockPeer.SetRelayHandler(nil)
		redirURL := env.mockPeer.RedirectTargetURL()

		t.Run("relay", func(t *testing.T) {
			remote := mustNewAccount(t, env.mockPeer.Host)
			env.mockPeer.SetRelayHandler(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, redirURL, http.StatusFound)
			})
			rawEnv, _ := SealMail(t, sender, remote, 0, "redirect relay", "body")
			c.SubmitEnvelope(t, sender, rawEnv, c.PowBits).
				AssertError(t, http.StatusBadGateway, "relay_unreachable")
		})

		t.Run("identity_proxy", func(t *testing.T) {
			redirAcct := mustNewAccount(t, env.mockPeer.Host)
			env.mockPeer.SetAccountHandler(
				redirAcct.Address.String(),
				func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, redirURL, http.StatusFound)
				},
			)
			respID, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"accounts/"+redirAcct.Address.String(),
				sender, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET remote redirect account: %v", err)
			}
			respID.AssertError(t, http.StatusBadGateway, "identity_unavailable")
		})

		if got := env.mockPeer.RedirectHits(); got != 0 {
			t.Fatalf("instance followed redirect (%d hits), want 0", got)
		}
	})

	// SPEC.md §9.5.2, §10.5, docs/DECISIONS.md D50.
	t.Run("RemoteIdentityProxy", func(t *testing.T) {
		remote := mustNewAccount(t, env.mockPeer.Host)
		idPub := remote.Identity.PublicKey()
		recPub := remote.Recovery.PublicKey()
		rawIdentity := fmt.Appendf(
			nil,
			"{\n  \"extra\": 1,\n  \"replacements\": [],\n  \"links\": [],\n"+
				"  \"instance\": {\"pow_bits\": %d, "+
				"\"max_envelope_size\": %d, \"federation\": \"open\", "+
				"\"registration\": \"open\", \"host\": %q, \"protocol\": 1},\n"+
				"  \"endorsement\": %q,\n  \"recovery_key\": %q,\n"+
				"  \"identity_key\": %q,\n  \"address\": %q\n}\n",
			defaultPowBits, defaultMaxEnvelopeSize, env.mockPeer.Host,
			shyake.EncodeBase64(remote.Endorsement.Marshal()),
			shyake.EncodeBase64(recPub[:]),
			shyake.EncodeBase64(idPub[:]),
			remote.Address.String(),
		)
		env.mockPeer.SetAccountHandler(
			remote.Address.String(),
			func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(rawIdentity)
			},
		)

		t.Run("unsigned_401", func(t *testing.T) {
			respUnsigned, err := c.DoRaw(
				context.Background(), http.MethodGet,
				"accounts/"+remote.Address.String(), c.Host, nil, nil,
			)
			if err != nil {
				t.Fatalf("GET remote unsigned: %v", err)
			}
			respUnsigned.AssertError(t, http.StatusUnauthorized, "auth_failed")
		})

		t.Run("ok_200_unchanged", func(t *testing.T) {
			respOK, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"accounts/"+remote.Address.String(),
				sender, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET remote signed: %v", err)
			}
			respOK.AssertStatus(t, http.StatusOK)
			if !bytes.Equal(respOK.Body, rawIdentity) {
				t.Fatalf(
					"proxied 200 body changed:\ngot:  %q\nwant: %q",
					respOK.Body, rawIdentity,
				)
			}
			if _, err := shyake.ParseIdentity(respOK.Body, remote.Address); err != nil {
				t.Fatalf(
					"ParseIdentity (proxied): %v; body: %s",
					err, string(respOK.Body),
				)
			}
		})

		t.Run("not_found_404_unchanged", func(t *testing.T) {
			missing := mustNewAccount(t, env.mockPeer.Host)
			raw404 := []byte("{\n  \"message\": \"no such account\",  " +
				"\"error\": \"account_not_found\"\n}")
			env.mockPeer.SetAccountHandler(
				missing.Address.String(),
				func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write(raw404)
				},
			)
			resp404, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"accounts/"+missing.Address.String(),
				sender, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET remote 404: %v", err)
			}
			resp404.AssertError(t, http.StatusNotFound, "account_not_found")
			if !bytes.Equal(resp404.Body, raw404) {
				t.Fatalf(
					"proxied 404 body changed:\ngot:  %q\nwant: %q",
					resp404.Body, raw404,
				)
			}
		})

		t.Run("gone_410_unchanged", func(t *testing.T) {
			destroyed := mustNewAccount(t, env.mockPeer.Host)
			raw410 := []byte(
				"{\n  \"message\": \"gone\",  \"error\": \"account_destroyed\"\n}",
			)
			env.mockPeer.SetAccountHandler(
				destroyed.Address.String(),
				func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusGone)
					_, _ = w.Write(raw410)
				},
			)
			resp410, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"accounts/"+destroyed.Address.String(),
				sender, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET remote 410: %v", err)
			}
			resp410.AssertError(t, http.StatusGone, "account_destroyed")
			if !bytes.Equal(resp410.Body, raw410) {
				t.Fatalf(
					"proxied 410 body changed:\ngot:  %q\nwant: %q",
					resp410.Body, raw410,
				)
			}
		})

		t.Run("too_many_requests_429", func(t *testing.T) {
			limited := mustNewAccount(t, env.mockPeer.Host)
			status := http.StatusTooManyRequests
			env.mockPeer.SetAccountHandler(
				limited.Address.String(),
				func(w http.ResponseWriter, _ *http.Request) {
					writeError(w, status, "rate_limited", "slow down")
				},
			)
			resp429, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"accounts/"+limited.Address.String(),
				sender, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET remote 429: %v", err)
			}
			resp429.AssertError(t, http.StatusBadGateway, "identity_unavailable")
		})

		t.Run("server_error_500", func(t *testing.T) {
			broken := mustNewAccount(t, env.mockPeer.Host)
			env.mockPeer.SetAccountHandler(
				broken.Address.String(),
				func(w http.ResponseWriter, _ *http.Request) {
					writeError(
						w, http.StatusInternalServerError,
						"identity_unavailable", "down",
					)
				},
			)
			resp500, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"accounts/"+broken.Address.String(),
				sender, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET remote 500: %v", err)
			}
			resp500.AssertError(t, http.StatusBadGateway, "identity_unavailable")
		})

		// SPEC.md §10.5, §9.5.2, docs/DECISIONS.md D50.
		const maxPeerAnswerBytes = 1048576
		makePaddedIdentity := func(t *testing.T, acct *Account, totalBytes int) []byte {
			t.Helper()
			idK := acct.Identity.PublicKey()
			recK := acct.Recovery.PublicKey()
			base := fmt.Appendf(
				nil,
				"{\"address\":%q,\"identity_key\":%q,\"recovery_key\":%q,"+
					"\"endorsement\":%q,\"replacements\":[],\"links\":[],"+
					"\"instance\":{\"protocol\":1,\"host\":%q,"+
					"\"registration\":\"open\",\"federation\":\"open\","+
					"\"max_envelope_size\":%d,\"pow_bits\":%d}}",
				acct.Address.String(),
				shyake.EncodeBase64(idK[:]),
				shyake.EncodeBase64(recK[:]),
				shyake.EncodeBase64(acct.Endorsement.Marshal()),
				env.mockPeer.Host,
				defaultMaxEnvelopeSize,
				defaultPowBits,
			)
			if len(base) >= totalBytes {
				t.Fatalf("base identity len = %d, want < %d", len(base), totalBytes)
			}
			pad := bytes.Repeat([]byte{' '}, totalBytes-len(base))
			return append(base, pad...)
		}

		t.Run("exact_1mib", func(t *testing.T) {
			remoteExact := mustNewAccount(t, env.mockPeer.Host)
			exactBody := makePaddedIdentity(t, remoteExact, maxPeerAnswerBytes)
			env.mockPeer.SetAccountHandler(
				remoteExact.Address.String(),
				func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(exactBody)
				},
			)
			resp, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"accounts/"+remoteExact.Address.String(),
				sender, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET remote 1 MiB: %v", err)
			}
			resp.AssertStatus(t, http.StatusOK)
			if !bytes.Equal(resp.Body, exactBody) {
				t.Fatalf(
					"proxied 1 MiB body differs (got %d bytes, want %d)",
					len(resp.Body), len(exactBody),
				)
			}
			if _, err := shyake.ParseIdentity(
				resp.Body, remoteExact.Address,
			); err != nil {
				t.Fatalf("ParseIdentity (1 MiB): %v", err)
			}
		})

		t.Run("over_1mib", func(t *testing.T) {
			remoteOver := mustNewAccount(t, env.mockPeer.Host)
			overBody := makePaddedIdentity(t, remoteOver, maxPeerAnswerBytes+1)
			env.mockPeer.SetAccountHandler(
				remoteOver.Address.String(),
				func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(overBody)
				},
			)
			resp, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"accounts/"+remoteOver.Address.String(),
				sender, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET remote >1 MiB: %v", err)
			}
			resp.AssertError(t, http.StatusBadGateway, "identity_unavailable")
		})

		// SPEC.md §10.5, docs/DECISIONS.md D50.
		gzipBytes := func(t *testing.T, raw []byte) []byte {
			t.Helper()
			var buf bytes.Buffer
			gw := gzip.NewWriter(&buf)
			if _, err := gw.Write(raw); err != nil {
				t.Fatalf("gzip write: %v", err)
			}
			if err := gw.Close(); err != nil {
				t.Fatalf("gzip close: %v", err)
			}
			return buf.Bytes()
		}

		t.Run("gzip_exact_1mib", func(t *testing.T) {
			remoteGzipExact := mustNewAccount(t, env.mockPeer.Host)
			decoded := makePaddedIdentity(t, remoteGzipExact, maxPeerAnswerBytes)
			compressed := gzipBytes(t, decoded)
			env.mockPeer.SetAccountHandler(
				remoteGzipExact.Address.String(),
				func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Content-Encoding", "gzip")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(compressed)
				},
			)
			resp, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"accounts/"+remoteGzipExact.Address.String(),
				sender, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET remote gzip 1 MiB: %v", err)
			}
			resp.AssertStatus(t, http.StatusOK)
			if !bytes.Equal(resp.Body, decoded) {
				t.Fatalf(
					"proxied gzip 1 MiB body differs (got %d bytes, want %d)",
					len(resp.Body), len(decoded),
				)
			}
			if _, err := shyake.ParseIdentity(
				resp.Body, remoteGzipExact.Address,
			); err != nil {
				t.Fatalf("ParseIdentity (gzip 1 MiB): %v", err)
			}
		})

		t.Run("gzip_over_1mib", func(t *testing.T) {
			remoteGzipOver := mustNewAccount(t, env.mockPeer.Host)
			decoded := makePaddedIdentity(t, remoteGzipOver, maxPeerAnswerBytes+1)
			compressed := gzipBytes(t, decoded)
			env.mockPeer.SetAccountHandler(
				remoteGzipOver.Address.String(),
				func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Content-Encoding", "gzip")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(compressed)
				},
			)
			resp, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"accounts/"+remoteGzipOver.Address.String(),
				sender, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET remote gzip >1 MiB: %v", err)
			}
			resp.AssertError(t, http.StatusBadGateway, "identity_unavailable")
		})

		t.Run("gzip_bomb", func(t *testing.T) {
			remoteBomb := mustNewAccount(t, env.mockPeer.Host)
			bombCompressed := gzipBytes(t, bytes.Repeat([]byte{' '}, 16<<20))
			if len(bombCompressed) >= 65536 {
				t.Fatalf("unexpected gzip bomb wire size: %d", len(bombCompressed))
			}
			env.mockPeer.SetAccountHandler(
				remoteBomb.Address.String(),
				func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Content-Encoding", "gzip")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(bombCompressed)
				},
			)
			resp, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"accounts/"+remoteBomb.Address.String(),
				sender, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET remote gzip bomb: %v", err)
			}
			resp.AssertError(t, http.StatusBadGateway, "identity_unavailable")

			respAfter, err := c.DoRaw(
				context.Background(), http.MethodGet, "instance", c.Host, nil, nil,
			)
			if err != nil {
				t.Fatalf("GET instance after gzip bomb: %v", err)
			}
			respAfter.AssertStatus(t, http.StatusOK)
			if _, err := shyake.ParseInstanceDescriptor(respAfter.Body); err != nil {
				t.Fatalf("ParseInstanceDescriptor after gzip bomb: %v", err)
			}
		})
	})

	// SPEC.md §10.3 steps 2-5.
	t.Run("RelayErrorMappingAndTimeout", func(t *testing.T) {
		defer env.mockPeer.SetRelayHandler(nil)
		remote := mustNewAccount(t, env.mockPeer.Host)
		env.mockPeer.AddAccount(remote)

		// SPEC.md §10.3 step 4.
		t.Run("forwarded_refusals", func(t *testing.T) {
			for _, tc := range []struct {
				status int
				code   string
			}{
				{http.StatusForbidden, "blocked"},
				{http.StatusNotFound, "account_not_found"},
				{http.StatusGone, "account_destroyed"},
				{http.StatusRequestEntityTooLarge, "envelope_too_large"},
				{http.StatusInsufficientStorage, "mailbox_full"},
			} {
				h := func(w http.ResponseWriter, _ *http.Request) {
					writeError(w, tc.status, tc.code, "peer refused")
				}
				env.mockPeer.SetRelayHandler(h)
				rawEnv, mailID := SealMail(
					t, sender, remote, 0, "fwd "+tc.code, "body",
				)
				c.SubmitEnvelope(t, sender, rawEnv, c.PowBits).
					AssertError(t, tc.status, tc.code)

				target := "mail/" + mailID.String()
				respCheck, err := c.DoSigned(
					context.Background(), http.MethodGet,
					target, sender, shyake.KeyIdentity, 0, "", nil,
				)
				if err != nil {
					t.Fatalf("GET unsent mail: %v", err)
				}
				respCheck.AssertError(t, http.StatusNotFound, "mail_not_found")
			}
		})

		// SPEC.md §10.3 step 5.
		t.Run("transient_errors_mapped_to_502", func(t *testing.T) {
			for _, tc := range []struct {
				status int
				code   string
			}{
				{http.StatusRequestTimeout, "bad_request"},
				{http.StatusTooManyRequests, "rate_limited"},
				{http.StatusInternalServerError, "relay_unreachable"},
			} {
				h := func(w http.ResponseWriter, _ *http.Request) {
					writeError(w, tc.status, tc.code, "transient")
				}
				env.mockPeer.SetRelayHandler(h)
				rawEnv, _ := SealMail(t, sender, remote, 0, "map502", "body")
				c.SubmitEnvelope(t, sender, rawEnv, c.PowBits).
					AssertError(t, http.StatusBadGateway, "relay_unreachable")
			}
		})

		// SPEC.md §10.3 steps 4-5, §9.2.
		t.Run("malformed_403_body_mapped_to_502", func(t *testing.T) {
			for _, badBody := range []string{
				`{"message":"no error member"}`,
				`{"error":"not_a_spec_code","message":"unknown code"}`,
			} {
				h := func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(badBody))
				}
				env.mockPeer.SetRelayHandler(h)
				rawEnv, mailID := SealMail(
					t, sender, remote, 0, "bad 403 body", "body",
				)
				c.SubmitEnvelope(t, sender, rawEnv, c.PowBits).
					AssertError(t, http.StatusBadGateway, "relay_unreachable")

				target := "mail/" + mailID.String()
				respCheck, err := c.DoSigned(
					context.Background(), http.MethodGet,
					target, sender, shyake.KeyIdentity, 0, "", nil,
				)
				if err != nil {
					t.Fatalf("GET unsent mail: %v", err)
				}
				respCheck.AssertError(t, http.StatusNotFound, "mail_not_found")
			}
		})

		// SPEC.md §10.3 steps 2, 5.
		t.Run("relay_timeout_15s", func(t *testing.T) {
			env.mockPeer.SetRelayHandler(func(w http.ResponseWriter, r *http.Request) {
				timer := time.NewTimer(18 * time.Second)
				defer timer.Stop()
				select {
				case <-timer.C:
					writeJSON(w, http.StatusCreated, map[string]string{
						"mail_id": "late",
					})
				case <-r.Context().Done():
				}
			})
			start := time.Now()
			rawSlow, slowID := SealMail(t, sender, remote, 0, "slow peer", "timeout")
			c.SubmitEnvelope(t, sender, rawSlow, c.PowBits).
				AssertError(t, http.StatusBadGateway, "relay_unreachable")
			if elapsed := time.Since(start); elapsed > 18*time.Second {
				t.Fatalf("relay timeout took %v, expected <= 15s + margin", elapsed)
			}
			respSlowCheck, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"mail/"+slowID.String(), sender, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET timed-out mail: %v", err)
			}
			respSlowCheck.AssertError(t, http.StatusNotFound, "mail_not_found")
		})
	})
}

func makeIdentityResp(mp *MockPeer, acct *Account, address string) *IdentityResponse {
	idPub := acct.Identity.PublicKey()
	recPub := acct.Recovery.PublicKey()
	return &IdentityResponse{
		Address:      address,
		IdentityKey:  shyake.EncodeBase64(idPub[:]),
		RecoveryKey:  shyake.EncodeBase64(recPub[:]),
		Endorsement:  shyake.EncodeBase64(acct.Endorsement.Marshal()),
		Replacements: []string{},
		Links:        []json.RawMessage{},
		Instance:     mp.Descriptor(),
	}
}
