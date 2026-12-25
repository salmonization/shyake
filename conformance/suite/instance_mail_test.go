package suite

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/salmonization/shyake/lib/go/shyake"
)

var cursorRe = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)

func testInstanceSubmissionOrder(t *testing.T, env *instanceEnv) {
	c := env.openClient
	sender := mustNewAccount(t, env.open.Host)
	recip := mustNewAccount(t, env.open.Host)
	c.MustRegister(t, sender, "")
	c.MustRegister(t, recip, "")

	// SPEC.md §10.1 step 1.
	t.Run("Step1_EnvelopeTooLarge", func(t *testing.T) {
		bigEnv := make([]byte, defaultMaxEnvelopeSize+1)
		body, _ := json.Marshal(map[string]string{
			"envelope": shyake.EncodeBase64(bigEnv),
		})
		headers := map[string]string{
			"Shyake-Address":   sender.Address.String(),
			"Shyake-Key":       shyake.KeyIdentity.String(),
			"Shyake-Time":      strconv.FormatUint(NowUnix(), 10),
			"Shyake-Signature": zeroSignature,
			"Shyake-Pow":       zeroPow,
		}
		resp, err := c.DoRaw(
			context.Background(), http.MethodPost, "mail", c.Host, headers, body,
		)
		if err != nil {
			t.Fatalf("POST mail step 1: %v", err)
		}
		resp.AssertError(t, http.StatusRequestEntityTooLarge, "envelope_too_large")
	})

	// SPEC.md §10.1 step 2.
	t.Run("Step2_PowInvalid", func(t *testing.T) {
		rawEnv, _ := SealMail(t, sender, recip, 0, "pow", "body")
		body, _ := json.Marshal(map[string]string{
			"envelope": shyake.EncodeBase64(rawEnv),
		})
		mailID := shyake.MailIDOf(rawEnv)
		var badNonce shyake.PowNonce
		for shyake.PowValid(shyake.MailChallenge(mailID), badNonce, c.PowBits) {
			badNonce[0]++
		}
		headers := map[string]string{
			"Shyake-Address":   sender.Address.String(),
			"Shyake-Key":       shyake.KeyIdentity.String(),
			"Shyake-Time":      strconv.FormatUint(NowUnix(), 10),
			"Shyake-Signature": zeroSignature,
			"Shyake-Pow":       shyake.EncodeBase64(badNonce[:]),
		}
		resp, err := c.DoRaw(
			context.Background(), http.MethodPost, "mail", c.Host, headers, body,
		)
		if err != nil {
			t.Fatalf("POST mail step 2: %v", err)
		}
		resp.AssertError(t, http.StatusForbidden, "pow_invalid")
	})

	// SPEC.md §10.1 step 3.
	t.Run("Step3_RequestAuthBeforeDecode", func(t *testing.T) {
		garbage := []byte("NOT_A_VALID_SHYAKE_ENVELOPE")
		pow := MintPowB64(t, shyake.MailChallenge(shyake.MailIDOf(garbage)), c.PowBits)
		body, _ := json.Marshal(map[string]string{
			"envelope": shyake.EncodeBase64(garbage),
		})
		headers := map[string]string{
			"Shyake-Address":   sender.Address.String(),
			"Shyake-Key":       shyake.KeyIdentity.String(),
			"Shyake-Time":      strconv.FormatUint(NowUnix(), 10),
			"Shyake-Signature": zeroSignature,
			"Shyake-Pow":       pow,
		}
		resp, err := c.DoRaw(
			context.Background(), http.MethodPost, "mail", c.Host, headers, body,
		)
		if err != nil {
			t.Fatalf("POST mail step 3: %v", err)
		}
		resp.AssertError(t, http.StatusUnauthorized, "auth_failed")
	})

	// SPEC.md §10.1 step 4, §6.5, §4.1.1, §6.2.
	t.Run("Step4_MalformedEnvelope", func(t *testing.T) {
		t.Run("bad_magic", func(t *testing.T) {
			garbage := []byte("BADM_not_an_envelope")
			c.SubmitEnvelope(t, sender, garbage, c.PowBits).
				AssertError(t, http.StatusBadRequest, "malformed_object")
		})

		t.Run("bad_padme_length", func(t *testing.T) {
			badPadSealed := make([]byte, 1025+poly1305TagSize)
			badPadEnv, err := CraftEnvelope(
				sender.Identity, sender.Address, recip.Address, NowUnix(),
				DummyKeySlot(), DummyKeySlot(), badPadSealed,
			)
			if err != nil {
				t.Fatalf("CraftEnvelope bad pad: %v", err)
			}
			c.SubmitEnvelope(t, sender, badPadEnv, c.PowBits).
				AssertError(t, http.StatusBadRequest, "malformed_object")
		})

		t.Run("invalid_ipv4_recipient", func(t *testing.T) {
			for _, tc := range invalidIPv4Hosts {
				t.Run(tc.name, func(t *testing.T) {
					rawEnv, err := CraftEnvelopeRawRecipient(
						sender.Identity, sender.Address, "salmon@"+tc.host,
						NowUnix(), DummyKeySlot(), DummyKeySlot(),
						CraftValidPaddedSealedContent(1024),
					)
					if err != nil {
						t.Fatalf("CraftEnvelopeRawRecipient: %v", err)
					}
					r := c.SubmitEnvelope(t, sender, rawEnv, c.PowBits)
					r.AssertError(t, http.StatusBadRequest, "malformed_object")
				})
			}
		})
	})

	// SPEC.md §10.1 step 5.
	t.Run("Step5_SenderMismatch", func(t *testing.T) {
		other := mustNewAccount(t, env.open.Host)
		c.MustRegister(t, other, "")
		rawEnv, err := CraftEnvelope(
			sender.Identity, other.Address, recip.Address, NowUnix(),
			DummyKeySlot(), DummyKeySlot(), CraftValidPaddedSealedContent(1024),
		)
		if err != nil {
			t.Fatalf("CraftEnvelope sender mismatch: %v", err)
		}
		c.SubmitEnvelope(t, sender, rawEnv, c.PowBits).
			AssertError(t, http.StatusBadRequest, "malformed_object")
	})

	// SPEC.md §10.1 step 6, §13.2.
	t.Run("Step6_CreatedAtWindow", func(t *testing.T) {
		t.Run("too_old", func(t *testing.T) {
			tooOld, err := CraftEnvelope(
				sender.Identity, sender.Address, recip.Address,
				NowUnix()-(shyake.ClockSkew+5),
				DummyKeySlot(), DummyKeySlot(), CraftValidPaddedSealedContent(1024),
			)
			if err != nil {
				t.Fatalf("CraftEnvelope too old: %v", err)
			}
			c.SubmitEnvelope(t, sender, tooOld, c.PowBits).
				AssertError(t, http.StatusUnauthorized, "time_out_of_window")
		})

		t.Run("too_new", func(t *testing.T) {
			tooNew, err := CraftEnvelope(
				sender.Identity, sender.Address, recip.Address,
				NowUnix()+(shyake.ClockSkew+5),
				DummyKeySlot(), DummyKeySlot(), CraftValidPaddedSealedContent(1024),
			)
			if err != nil {
				t.Fatalf("CraftEnvelope too new: %v", err)
			}
			c.SubmitEnvelope(t, sender, tooNew, c.PowBits).
				AssertError(t, http.StatusUnauthorized, "time_out_of_window")
		})

		t.Run("edge_past", func(t *testing.T) {
			edgePast, _ := SealMail(
				t, sender, recip, NowUnix()-(shyake.ClockSkew-5), "edge past", "ok",
			)
			c.SubmitEnvelope(t, sender, edgePast, c.PowBits).
				AssertStatus(t, http.StatusCreated)
		})

		t.Run("edge_future", func(t *testing.T) {
			futureAt := NowUnix() + (shyake.ClockSkew - 5)
			edgeFuture, _ := SealMail(t, sender, recip, futureAt, "edge future", "ok")
			c.SubmitEnvelope(t, sender, edgeFuture, c.PowBits).
				AssertStatus(t, http.StatusCreated)
		})
	})

	// SPEC.md §10.1 step 7.
	t.Run("Step7_BadEnvelopeSignature", func(t *testing.T) {
		other := mustNewAccount(t, env.open.Host)
		badSigEnv, err := CraftEnvelope(
			other.Identity, sender.Address, recip.Address, NowUnix(),
			DummyKeySlot(), DummyKeySlot(), CraftValidPaddedSealedContent(1024),
		)
		if err != nil {
			t.Fatalf("CraftEnvelope bad sig: %v", err)
		}
		c.SubmitEnvelope(t, sender, badSigEnv, c.PowBits).
			AssertError(t, http.StatusBadRequest, "malformed_object")
	})

	// SPEC.md §10.1 step 8, §11.3.
	t.Run("Step8_BurnedMailRefused", func(t *testing.T) {
		rawEnv, mailID := c.MustSubmitMail(t, sender, recip, "to burn", "body")
		stmt, err := shyake.SignBurn(sender.Identity, mailID, sender.Address, NowUnix())
		if err != nil {
			t.Fatalf("SignBurn: %v", err)
		}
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
	})
}

func testInstanceLocalDeliveryAndMailbox(t *testing.T, env *instanceEnv) {
	c := env.openClient

	// SPEC.md §10.2, §9.4, §9.5.7, §9.5.8, §9.5.9, §4.1.8.
	t.Run("LocalDeliveryAndIdempotency", func(t *testing.T) {
		sender := mustNewAccount(t, env.open.Host)
		recip := mustNewAccount(t, env.open.Host)
		bystander := mustNewAccount(t, env.open.Host)
		c.MustRegister(t, sender, "")
		c.MustRegister(t, recip, "")
		c.MustRegister(t, bystander, "")

		var rawEnv []byte
		var mailID shyake.MailID

		// SPEC.md §9.4, §9.5.7, §10.1.
		t.Run("submit_and_idempotent_repeat", func(t *testing.T) {
			rawEnv, mailID = c.MustSubmitMail(t, sender, recip, "hello", "world")

			respDup := c.SubmitEnvelope(t, sender, rawEnv, c.PowBits)
			respDup.AssertStatus(t, http.StatusOK)
			var dupOut struct {
				MailID string `json:"mail_id"`
			}
			respDup.DecodeJSON(t, &dupOut)
			if dupOut.MailID != mailID.String() {
				t.Fatalf(
					"duplicate mail_id = %q, want %q",
					dupOut.MailID, mailID.String(),
				)
			}
		})

		// SPEC.md §9.5.8.
		t.Run("recipient_inbox_entry_and_cursor", func(t *testing.T) {
			respList, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"mail?folder=inbox", recip, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET mail inbox: %v", err)
			}
			respList.AssertStatus(t, http.StatusOK)
			var list MailboxListResponse
			respList.DecodeJSON(t, &list)
			if len(list.Entries) != 1 {
				t.Fatalf("inbox entries = %d, want 1", len(list.Entries))
			}
			e := list.Entries[0]
			if e.MailID != mailID.String() || e.Sender != sender.Address.String() ||
				e.Recipient != recip.Address.String() || e.Size != len(rawEnv) {
				t.Fatalf("unexpected inbox entry: %+v", e)
			}
			if !cursorRe.MatchString(list.Cursor) {
				t.Fatalf("cursor %q does not match SPEC.md §9.5.8", list.Cursor)
			}
		})

		// SPEC.md §9.5.9.
		t.Run("fetch_envelope_byte_identical", func(t *testing.T) {
			respGet, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"mail/"+mailID.String(), recip, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET mail/<id>: %v", err)
			}
			respGet.AssertStatus(t, http.StatusOK)
			var got MailGetResponse
			respGet.DecodeJSON(t, &got)
			gotBytes, err := shyake.DecodeBase64(got.Envelope)
			if err != nil {
				t.Fatalf("DecodeBase64 envelope: %v", err)
			}
			if !bytes.Equal(gotBytes, rawEnv) {
				t.Fatal("stored envelope bytes differ from submitted envelope")
			}
			if !slices.Equal(got.Folders, []string{"inbox"}) {
				t.Fatalf("recipient folders = %v, want [inbox]", got.Folders)
			}
		})

		t.Run("bystander_cannot_fetch", func(t *testing.T) {
			respOther, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"mail/"+mailID.String(), bystander, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET mail/<id> bystander: %v", err)
			}
			respOther.AssertError(t, http.StatusNotFound, "mail_not_found")
		})

		t.Run("invalid_mail_id_format", func(t *testing.T) {
			respBadID, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"mail/not-a-hex-id", recip, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET mail/bad-id: %v", err)
			}
			respBadID.AssertError(t, http.StatusBadRequest, "bad_request")
		})

		// SPEC.md §4.1.8, §10.2 step 4.
		t.Run("self_mail_shared_received_at", func(t *testing.T) {
			_, selfID := c.MustSubmitMail(t, sender, sender, "note to self", "remember")
			respSelf, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"mail/"+selfID.String(), sender, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET self mail: %v", err)
			}
			respSelf.AssertStatus(t, http.StatusOK)
			var selfGot MailGetResponse
			respSelf.DecodeJSON(t, &selfGot)
			slices.Sort(selfGot.Folders)
			if !slices.Equal(selfGot.Folders, []string{"inbox", "sent"}) {
				t.Fatalf(
					"self mail folders = %v, want [inbox sent]",
					selfGot.Folders,
				)
			}

			selfIDStr := selfID.String()
			selfInboxList := fetchMailboxList(t, c, sender, "inbox")
			selfSentList := fetchMailboxList(t, c, sender, "sent")
			selfInbox, okInbox := findMailboxEntry(selfInboxList.Entries, selfIDStr)
			selfSent, okSent := findMailboxEntry(selfSentList.Entries, selfIDStr)
			if !okInbox || !okSent {
				t.Fatalf(
					"self mail %s missing (inbox=%v, sent=%v)",
					selfID, okInbox, okSent,
				)
			}
			if selfInbox.ReceivedAt != selfSent.ReceivedAt {
				t.Fatalf(
					"self mail %s received_at differs between inbox (%d) and "+
						"sent (%d)",
					selfID, selfInbox.ReceivedAt, selfSent.ReceivedAt,
				)
			}
			if selfGot.ReceivedAt != selfInbox.ReceivedAt {
				t.Fatalf(
					"GET mail/%s received_at = %d, want %d",
					selfID, selfGot.ReceivedAt, selfInbox.ReceivedAt,
				)
			}
		})
	})

	// SPEC.md §10.2 steps 1-3.
	t.Run("LocalDeliveryRefusals", func(t *testing.T) {
		sender := mustNewAccount(t, env.open.Host)
		c.MustRegister(t, sender, "")

		t.Run("Step1_UnknownRecipient", func(t *testing.T) {
			ghost := mustNewAccount(t, env.open.Host)
			rawGhost, _ := SealMail(t, sender, ghost, 0, "hi", "ghost")
			c.SubmitEnvelope(t, sender, rawGhost, c.PowBits).
				AssertError(t, http.StatusNotFound, "account_not_found")
		})

		t.Run("Step1_DestroyedRecipient", func(t *testing.T) {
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
			rawDoomed, _ := SealMail(t, sender, doomed, 0, "hi", "gone")
			c.SubmitEnvelope(t, sender, rawDoomed, c.PowBits).
				AssertError(t, http.StatusGone, "account_destroyed")
		})

		t.Run("Step2_BlockedAddress", func(t *testing.T) {
			recip := mustNewAccount(t, env.open.Host)
			c.MustRegister(t, recip, "")
			respBlk, err := c.DoSigned(
				context.Background(), http.MethodPut,
				"blocks/"+sender.Address.String(),
				recip, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("PUT block address: %v", err)
			}
			respBlk.AssertStatus(t, http.StatusOK)
			rawBlocked, _ := SealMail(t, sender, recip, 0, "blocked", "addr")
			c.SubmitEnvelope(t, sender, rawBlocked, c.PowBits).
				AssertError(t, http.StatusForbidden, "blocked")
		})

		t.Run("Step2_BlockedHost", func(t *testing.T) {
			recipHost := mustNewAccount(t, env.open.Host)
			c.MustRegister(t, recipHost, "")
			respBlkHost, err := c.DoSigned(
				context.Background(), http.MethodPut,
				"blocks/"+env.open.Host, recipHost, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("PUT block host: %v", err)
			}
			respBlkHost.AssertStatus(t, http.StatusOK)
			rawBlockedHost, _ := SealMail(t, sender, recipHost, 0, "blocked", "host")
			c.SubmitEnvelope(t, sender, rawBlockedHost, c.PowBits).
				AssertError(t, http.StatusForbidden, "blocked")
		})

		t.Run("Step3_RecipientMailboxFull", func(t *testing.T) {
			qc := env.quotaClient
			qSender1 := mustNewAccount(t, env.quota.Host)
			qSender2 := mustNewAccount(t, env.quota.Host)
			qRecip := mustNewAccount(t, env.quota.Host)
			qc.MustRegister(t, qSender1, "")
			qc.MustRegister(t, qSender2, "")
			qc.MustRegister(t, qRecip, "")

			qc.MustSubmitMail(t, qSender1, qRecip, "first", "fits in 16384")
			rawSecond, _ := SealMail(t, qSender2, qRecip, 0, "second", "exceeds 16384")
			qc.SubmitEnvelope(t, qSender2, rawSecond, qc.PowBits).
				AssertError(t, http.StatusInsufficientStorage, "mailbox_full")
		})
	})

	// SPEC.md §9.5.8.
	t.Run("MailboxPaginationAndLongPoll", func(t *testing.T) {
		sender := mustNewAccount(t, env.open.Host)
		recip := mustNewAccount(t, env.open.Host)
		c.MustRegister(t, sender, "")
		c.MustRegister(t, recip, "")

		t.Run("invalid_query_params", func(t *testing.T) {
			for _, badTarget := range []string{
				"mail",
				"mail?folder=drafts",
				"mail?folder=inbox&limit=0",
				"mail?folder=inbox&limit=501",
				"mail?folder=inbox&wait=31",
			} {
				resp, err := c.DoSigned(
					context.Background(), http.MethodGet,
					badTarget, recip, shyake.KeyIdentity, 0, "", nil,
				)
				if err != nil {
					t.Fatalf("GET %s: %v", badTarget, err)
				}
				resp.AssertError(t, http.StatusBadRequest, "bad_request")
			}
		})

		t.Run("boundary_query_params", func(t *testing.T) {
			for _, okTarget := range []string{
				"mail?folder=inbox&limit=1",
				"mail?folder=inbox&limit=500",
				"mail?folder=inbox&wait=0",
			} {
				resp, err := c.DoSigned(
					context.Background(), http.MethodGet,
					okTarget, recip, shyake.KeyIdentity, 0, "", nil,
				)
				if err != nil {
					t.Fatalf("GET %s: %v", okTarget, err)
				}
				resp.AssertStatus(t, http.StatusOK)
			}
		})

		t.Run("empty_inbox_cursor", func(t *testing.T) {
			respEmpty, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"mail?folder=inbox", recip, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET empty inbox: %v", err)
			}
			respEmpty.AssertStatus(t, http.StatusOK)
			var emptyList MailboxListResponse
			respEmpty.DecodeJSON(t, &emptyList)
			if len(emptyList.Entries) != 0 || !cursorRe.MatchString(emptyList.Cursor) {
				t.Fatalf("unexpected empty list: %+v", emptyList)
			}
		})

		var p2 MailboxListResponse
		t.Run("paginate_and_cursor_stable_after_burn", func(t *testing.T) {
			_, id1 := c.MustSubmitMail(t, sender, recip, "m1", "1")
			_, id2 := c.MustSubmitMail(t, sender, recip, "m2", "2")
			_, id3 := c.MustSubmitMail(t, sender, recip, "m3", "3")

			respP1, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"mail?folder=inbox&limit=2", recip, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET page 1: %v", err)
			}
			respP1.AssertStatus(t, http.StatusOK)
			var p1 MailboxListResponse
			respP1.DecodeJSON(t, &p1)
			if len(p1.Entries) != 2 ||
				p1.Entries[0].MailID != id1.String() ||
				p1.Entries[1].MailID != id2.String() {
				t.Fatalf("page 1 entries mismatch: %+v", p1.Entries)
			}

			stmt2, err := shyake.SignBurn(recip.Identity, id2, recip.Address, NowUnix())
			if err != nil {
				t.Fatalf("SignBurn id2: %v", err)
			}
			stmt2Raw, _ := stmt2.Marshal()
			burn2Body, _ := json.Marshal(map[string]string{
				"statement": shyake.EncodeBase64(stmt2Raw),
			})
			respB2, err := c.DoSigned(
				context.Background(), http.MethodPost, "burn",
				recip, shyake.KeyIdentity, 0, "", burn2Body,
			)
			if err != nil {
				t.Fatalf("POST burn id2: %v", err)
			}
			respB2.AssertStatus(t, http.StatusOK)

			respP2, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"mail?folder=inbox&after="+p1.Cursor,
				recip, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET page 2: %v", err)
			}
			respP2.AssertStatus(t, http.StatusOK)
			respP2.DecodeJSON(t, &p2)
			if len(p2.Entries) != 1 || p2.Entries[0].MailID != id3.String() {
				t.Fatalf("page 2 entries mismatch: %+v", p2.Entries)
			}
		})

		t.Run("empty_page_preserves_cursor", func(t *testing.T) {
			respP3, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"mail?folder=inbox&after="+p2.Cursor,
				recip, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET page 3: %v", err)
			}
			respP3.AssertStatus(t, http.StatusOK)
			var p3 MailboxListResponse
			respP3.DecodeJSON(t, &p3)
			if len(p3.Entries) != 0 || p3.Cursor != p2.Cursor {
				t.Fatalf("empty page cursor = %q, want %q", p3.Cursor, p2.Cursor)
			}
		})

		t.Run("long_poll_wait_empty", func(t *testing.T) {
			startWait := time.Now()
			respWaitEmpty, err := c.DoSigned(
				context.Background(), http.MethodGet,
				"mail?folder=inbox&after="+p2.Cursor+"&wait=2",
				recip, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET long-poll empty: %v", err)
			}
			respWaitEmpty.AssertStatus(t, http.StatusOK)
			if elapsed := time.Since(startWait); elapsed < 1500*time.Millisecond {
				t.Fatalf("wait=2 returned too early (%v) with no new mail", elapsed)
			}
		})

		t.Run("long_poll_wakeup_on_delivery", func(t *testing.T) {
			waitDone := make(chan *Resp, 1)
			go func() {
				r, err := c.DoSigned(
					context.Background(), http.MethodGet,
					"mail?folder=inbox&after="+p2.Cursor+"&wait=5",
					recip, shyake.KeyIdentity, 0, "", nil,
				)
				if err != nil {
					return
				}
				waitDone <- r
			}()
			time.Sleep(300 * time.Millisecond)
			_, id4 := c.MustSubmitMail(t, sender, recip, "m4", "wakeup")
			select {
			case r := <-waitDone:
				r.AssertStatus(t, http.StatusOK)
				var woke MailboxListResponse
				r.DecodeJSON(t, &woke)
				if len(woke.Entries) != 1 ||
					woke.Entries[0].MailID != id4.String() {
					t.Fatalf(
						"long-poll wakeup entries = %+v, want [%s]",
						woke.Entries, id4,
					)
				}
			case <-time.After(6 * time.Second):
				t.Fatal("long-poll did not return after mail arrived")
			}
		})
	})
}

func testInstanceBlocks(t *testing.T, env *instanceEnv) {
	c := env.openClient
	acct := mustNewAccount(t, env.open.Host)
	c.MustRegister(t, acct, "")

	// SPEC.md §9.5.10, §9.4.
	getBlocks := func(t *testing.T) []string {
		t.Helper()
		resp, err := c.DoSigned(
			context.Background(), http.MethodGet, "blocks",
			acct, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET blocks: %v", err)
		}
		resp.AssertStatus(t, http.StatusOK)
		var out BlocksResponse
		resp.DecodeJSON(t, &out)
		return out.Blocks
	}

	addrTarget := "flat_white@eee.coffee"
	hostTarget := "eee.coffee"

	t.Run("initially_empty", func(t *testing.T) {
		if got := getBlocks(t); len(got) != 0 {
			t.Fatalf("initial blocks = %v, want empty", got)
		}
	})

	t.Run("put_and_idempotent_repeat", func(t *testing.T) {
		for _, target := range []string{addrTarget, addrTarget, hostTarget, hostTarget} {
			resp, err := c.DoSigned(
				context.Background(), http.MethodPut, "blocks/"+target,
				acct, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("PUT blocks/%s: %v", target, err)
			}
			resp.AssertStatus(t, http.StatusOK)
		}

		got := getBlocks(t)
		slices.Sort(got)
		want := []string{hostTarget, addrTarget}
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("blocks = %v, want %v", got, want)
		}
	})

	t.Run("delete_and_idempotent_repeat", func(t *testing.T) {
		for range 2 {
			resp, err := c.DoSigned(
				context.Background(), http.MethodDelete,
				"blocks/"+addrTarget, acct, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("DELETE blocks/%s: %v", addrTarget, err)
			}
			resp.AssertStatus(t, http.StatusOK)
		}
		if got := getBlocks(t); !slices.Equal(got, []string{hostTarget}) {
			t.Fatalf("blocks after delete = %v, want [%s]", got, hostTarget)
		}
	})

	t.Run("non_canonical_target", func(t *testing.T) {
		respBad, err := c.DoSigned(
			context.Background(), http.MethodPut,
			"blocks/NotCanonical@eee.coffee", acct, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("PUT bad block target: %v", err)
		}
		respBad.AssertError(t, http.StatusBadRequest, "address_invalid")
	})

	// SPEC.md §4.1.1, §9.5.10.
	t.Run("invalid_ipv4_host", func(t *testing.T) {
		for _, tc := range invalidIPv4Hosts {
			t.Run(tc.name+"/host", func(t *testing.T) {
				respIP, err := c.DoSigned(
					context.Background(), http.MethodPut,
					"blocks/"+tc.host, acct, shyake.KeyIdentity, 0, "", nil,
				)
				if err != nil {
					t.Fatalf("PUT blocks/%s: %v", tc.host, err)
				}
				respIP.AssertError(t, http.StatusBadRequest, "address_invalid")
			})
			t.Run(tc.name+"/address", func(t *testing.T) {
				target := "blocks/salmon@" + tc.host
				respIP, err := c.DoSigned(
					context.Background(), http.MethodPut,
					target, acct, shyake.KeyIdentity, 0, "", nil,
				)
				if err != nil {
					t.Fatalf("PUT %s: %v", target, err)
				}
				respIP.AssertError(t, http.StatusBadRequest, "address_invalid")
			})
		}
	})
}
