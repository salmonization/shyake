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
	sender := mustNewAccount(t, env.open.Host, "")
	recip := mustNewAccount(t, env.open.Host, "")
	c.MustRegister(t, sender, "")
	c.MustRegister(t, recip, "")

	// SPEC.md §10.1 step 1: envelope larger than max_envelope_size -> 413
	// envelope_too_large, checked before PoW (step 2) and request auth (step 3).
	t.Run("Step1_EnvelopeTooLarge", func(t *testing.T) {
		bigEnv := make([]byte, defaultMaxEnvelopeSize+1)
		body, _ := json.Marshal(map[string]string{
			"envelope": shyake.EncodeBase64(bigEnv),
		})
		// Deliberately invalid PoW and invalid signature to prove step 1 runs first.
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

	// SPEC.md §10.1 step 2: PoW fails -> 403 pow_invalid, checked before
	// request signature (step 3) and envelope decoding (step 4).
	t.Run("Step2_PowInvalid", func(t *testing.T) {
		rawEnv, _ := SealMail(t, sender, recip, 0, "pow", "body")
		body, _ := json.Marshal(map[string]string{
			"envelope": shyake.EncodeBase64(rawEnv),
		})
		// Find a nonce that definitely fails pow_bits=16.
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

	// SPEC.md §10.1 step 3: request signature checked before envelope decoding
	// (step 4). Malformed envelope with valid size & valid PoW but bad auth -> 401 auth_failed.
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

	// SPEC.md §10.1 step 4: envelope fails strict decoding or Padmé length rule
	// -> 400 malformed_object.
	t.Run("Step4_MalformedEnvelope", func(t *testing.T) {
		// Bad magic.
		garbage := []byte("BADM_not_an_envelope")
		c.SubmitEnvelope(t, sender, garbage, c.PowBits).
			AssertError(t, http.StatusBadRequest, "malformed_object")

		// Validly signed envelope whose sealed_content length violates Padmé (§6.5).
		badPadSealed := make([]byte, 1025+16)
		badPadEnv, err := CraftEnvelope(
			sender.Identity, sender.Address, recip.Address, NowUnix(),
			DummyKeySlot(), DummyKeySlot(), badPadSealed,
		)
		if err != nil {
			t.Fatalf("CraftEnvelope bad pad: %v", err)
		}
		c.SubmitEnvelope(t, sender, badPadEnv, c.PowBits).
			AssertError(t, http.StatusBadRequest, "malformed_object")

		// SPEC.md §4.1.1, §6.2, §10.1 step 4: an envelope whose recipient host
		// is an invalid IPv4 address MUST be rejected with 400 malformed_object.
		t.Run("InvalidIPv4Recipient", func(t *testing.T) {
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

	// SPEC.md §10.1 step 5: envelope sender != authenticated account -> 400 malformed_object.
	t.Run("Step5_SenderMismatch", func(t *testing.T) {
		other := mustNewAccount(t, env.open.Host, "")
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

	// SPEC.md §10.1 step 6, §13.2: created_at outside ±300s -> 401 time_out_of_window;
	// inside ±300s edges -> 201 Created.
	t.Run("Step6_CreatedAtWindow", func(t *testing.T) {
		now := NowUnix()

		tooOld, err := CraftEnvelope(
			sender.Identity, sender.Address, recip.Address, now-305,
			DummyKeySlot(), DummyKeySlot(), CraftValidPaddedSealedContent(1024),
		)
		if err != nil {
			t.Fatalf("CraftEnvelope too old: %v", err)
		}
		c.SubmitEnvelope(t, sender, tooOld, c.PowBits).
			AssertError(t, http.StatusUnauthorized, "time_out_of_window")

		tooNew, err := CraftEnvelope(
			sender.Identity, sender.Address, recip.Address, now+305,
			DummyKeySlot(), DummyKeySlot(), CraftValidPaddedSealedContent(1024),
		)
		if err != nil {
			t.Fatalf("CraftEnvelope too new: %v", err)
		}
		c.SubmitEnvelope(t, sender, tooNew, c.PowBits).
			AssertError(t, http.StatusUnauthorized, "time_out_of_window")

		edgePast, _ := SealMail(t, sender, recip, now-295, "edge past", "ok")
		c.SubmitEnvelope(t, sender, edgePast, c.PowBits).AssertStatus(t, http.StatusCreated)

		edgeFuture, _ := SealMail(t, sender, recip, now+295, "edge future", "ok")
		c.SubmitEnvelope(t, sender, edgeFuture, c.PowBits).
			AssertStatus(t, http.StatusCreated)
	})

	// SPEC.md §10.1 step 7: envelope signature invalid for account's identity
	// key -> 400 malformed_object.
	t.Run("Step7_BadEnvelopeSignature", func(t *testing.T) {
		other := mustNewAccount(t, env.open.Host, "")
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

	// SPEC.md §10.1 step 8, §11.3: burned Mail ID cannot be stored again -> 410 burned.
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

	// SPEC.md §10.2, §9.4, §9.5.7, §9.5.8, §9.5.9: local delivery stores sent
	// and inbox byte-for-byte, idempotent repeat answers 200 without duplicating,
	// self-mail appears in both folders, and another account cannot fetch it.
	t.Run("LocalDeliveryAndIdempotency", func(t *testing.T) {
		sender := mustNewAccount(t, env.open.Host, "")
		recip := mustNewAccount(t, env.open.Host, "")
		bystander := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, sender, "")
		c.MustRegister(t, recip, "")
		c.MustRegister(t, bystander, "")

		rawEnv, mailID := c.MustSubmitMail(t, sender, recip, "hello", "world")

		// SPEC.md §9.4, §9.5.7, §10.1: submitting the same envelope again
		// answers 200 with the same mail_id and stores it once.
		respDup := c.SubmitEnvelope(t, sender, rawEnv, c.PowBits)
		respDup.AssertStatus(t, http.StatusOK)
		var dupOut struct {
			MailID string `json:"mail_id"`
		}
		respDup.DecodeJSON(t, &dupOut)
		if dupOut.MailID != mailID.String() {
			t.Fatalf("duplicate mail_id = %q, want %q", dupOut.MailID, mailID.String())
		}

		// Check recipient inbox list has exactly 1 entry with expected metadata.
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

		// Check GET mail/<mail_id> returns exact envelope bytes and folders.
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

		// Bystander cannot fetch the mail -> 404 mail_not_found.
		respOther, err := c.DoSigned(
			context.Background(), http.MethodGet,
			"mail/"+mailID.String(), bystander, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET mail/<id> bystander: %v", err)
		}
		respOther.AssertError(t, http.StatusNotFound, "mail_not_found")

		// Invalid mail_id format (short/non-hex) -> 400 bad_request.
		respBadID, err := c.DoSigned(
			context.Background(), http.MethodGet,
			"mail/not-a-hex-id", recip, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET mail/bad-id: %v", err)
		}
		respBadID.AssertError(t, http.StatusBadRequest, "bad_request")

		// SPEC.md §4.1.8, §10.2 step 4: mail to oneself appears in both inbox and sent.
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
			t.Fatalf("self mail folders = %v, want [inbox sent]", selfGot.Folders)
		}

		// SPEC.md §4.1.8: the two entries of a mail to oneself have the same
		// received_at, matching GET mail/<mail_id>.
		selfInboxList := fetchMailboxList(t, c, sender, "inbox")
		selfSentList := fetchMailboxList(t, c, sender, "sent")
		selfInbox, okInbox := findMailboxEntry(selfInboxList.Entries, selfID.String())
		selfSent, okSent := findMailboxEntry(selfSentList.Entries, selfID.String())
		if !okInbox || !okSent {
			t.Fatalf(
				"self mail %s missing from mailbox lists (inbox=%v, sent=%v)",
				selfID, okInbox, okSent,
			)
		}
		if selfInbox.ReceivedAt != selfSent.ReceivedAt {
			t.Fatalf(
				"self mail %s received_at differs between inbox (%d) and sent (%d)",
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

	// SPEC.md §10.2 steps 1–3: missing recipient -> 404, destroyed recipient ->
	// 410, blocked sender -> 403, mailbox full -> 507.
	t.Run("LocalDeliveryRefusals", func(t *testing.T) {
		sender := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, sender, "")

		// Step 1: non-existent recipient -> 404 account_not_found.
		ghost := mustNewAccount(t, env.open.Host, "")
		rawGhost, _ := SealMail(t, sender, ghost, 0, "hi", "ghost")
		c.SubmitEnvelope(t, sender, rawGhost, c.PowBits).
			AssertError(t, http.StatusNotFound, "account_not_found")

		// Step 1: destroyed recipient -> 410 account_destroyed.
		doomed := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, doomed, "")
		respDel, err := c.DoSigned(
			context.Background(), http.MethodDelete,
			"accounts/"+doomed.Address.String(), doomed, shyake.KeyRecovery, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("DELETE doomed: %v", err)
		}
		respDel.AssertStatus(t, http.StatusOK)
		rawDoomed, _ := SealMail(t, sender, doomed, 0, "hi", "gone")
		c.SubmitEnvelope(t, sender, rawDoomed, c.PowBits).
			AssertError(t, http.StatusGone, "account_destroyed")

		// Step 2: recipient blocks sender address -> 403 blocked.
		recip := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, recip, "")
		respBlk, err := c.DoSigned(
			context.Background(), http.MethodPut,
			"blocks/"+sender.Address.String(), recip, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("PUT block address: %v", err)
		}
		respBlk.AssertStatus(t, http.StatusOK)
		rawBlocked, _ := SealMail(t, sender, recip, 0, "blocked", "addr")
		c.SubmitEnvelope(t, sender, rawBlocked, c.PowBits).
			AssertError(t, http.StatusForbidden, "blocked")

		// Step 2: recipient blocks sender's host -> 403 blocked.
		recipHost := mustNewAccount(t, env.open.Host, "")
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

		// Step 3: recipient mailbox full -> 507 mailbox_full (using quotaInst
		// with max_mailbox_bytes=16384 and two distinct senders so only the
		// recipient's mailbox overflows).
		qc := env.quotaClient
		qSender1 := mustNewAccount(t, env.quota.Host, "")
		qSender2 := mustNewAccount(t, env.quota.Host, "")
		qRecip := mustNewAccount(t, env.quota.Host, "")
		qc.MustRegister(t, qSender1, "")
		qc.MustRegister(t, qSender2, "")
		qc.MustRegister(t, qRecip, "")

		qc.MustSubmitMail(t, qSender1, qRecip, "first", "fits in 16384")
		rawSecond, _ := SealMail(t, qSender2, qRecip, 0, "second", "exceeds 16384")
		qc.SubmitEnvelope(t, qSender2, rawSecond, qc.PowBits).
			AssertError(t, http.StatusInsufficientStorage, "mailbox_full")
	})

	// SPEC.md §9.5.8: pagination, cursor stability after burn, long-polling
	// (wait), and invalid query parameter checks.
	t.Run("MailboxPaginationAndLongPoll", func(t *testing.T) {
		sender := mustNewAccount(t, env.open.Host, "")
		recip := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, sender, "")
		c.MustRegister(t, recip, "")

		// SPEC.md §9.5.8: limit is 1 to 500, wait is 0 to 30; out-of-range
		// values answer 400 bad_request.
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

		// SPEC.md §9.5.8: boundary values limit=1, limit=500, and wait=0 are accepted.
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

		// Empty inbox still returns a non-empty valid cursor.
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

		// Send 3 mails; paginate with limit=2, then after=<cursor>.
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

		// Burn id2, then verify p1.Cursor still works and lists id3 (§9.5.8).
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
			"mail?folder=inbox&after="+p1.Cursor, recip, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET page 2: %v", err)
		}
		respP2.AssertStatus(t, http.StatusOK)
		var p2 MailboxListResponse
		respP2.DecodeJSON(t, &p2)
		if len(p2.Entries) != 1 || p2.Entries[0].MailID != id3.String() {
			t.Fatalf("page 2 entries mismatch: %+v", p2.Entries)
		}

		// Empty page after p2.Cursor returns cursor == p2.Cursor (§9.5.8).
		respP3, err := c.DoSigned(
			context.Background(), http.MethodGet,
			"mail?folder=inbox&after="+p2.Cursor, recip, shyake.KeyIdentity, 0, "", nil,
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

		// Long-poll wait=2 with no new mail returns empty after ~2s.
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

		// Long-poll wait=5 wakes up when a new mail arrives concurrently.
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
			if len(woke.Entries) != 1 || woke.Entries[0].MailID != id4.String() {
				t.Fatalf(
					"long-poll wakeup entries = %+v, want [%s]",
					woke.Entries, id4,
				)
			}
		case <-time.After(6 * time.Second):
			t.Fatal("long-poll did not return after mail arrived")
		}
	})
}

func testInstanceBlocks(t *testing.T, env *instanceEnv) {
	c := env.openClient
	acct := mustNewAccount(t, env.open.Host, "")
	c.MustRegister(t, acct, "")

	// SPEC.md §9.5.10, §9.4: GET/PUT/DELETE blocks for address and host,
	// idempotency on repeated PUT/DELETE, and 400 address_invalid for bad target.
	getBlocks := func() []string {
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

	if got := getBlocks(); len(got) != 0 {
		t.Fatalf("initial blocks = %v, want empty", got)
	}

	addrTarget := "flat_white@eee.coffee"
	hostTarget := "eee.coffee"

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

	got := getBlocks()
	slices.Sort(got)
	want := []string{hostTarget, addrTarget}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("blocks = %v, want %v", got, want)
	}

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
	if got := getBlocks(); !slices.Equal(got, []string{hostTarget}) {
		t.Fatalf("blocks after delete = %v, want [%s]", got, hostTarget)
	}

	// Non-canonical target -> 400 address_invalid.
	respBad, err := c.DoSigned(
		context.Background(), http.MethodPut,
		"blocks/NotCanonical@eee.coffee", acct, shyake.KeyIdentity, 0, "", nil,
	)
	if err != nil {
		t.Fatalf("PUT bad block target: %v", err)
	}
	respBad.AssertError(t, http.StatusBadRequest, "address_invalid")

	// SPEC.md §4.1.1, §9.5.10: invalid IPv4 host, whether bare or in an
	// address, MUST answer 400 address_invalid.
	t.Run("InvalidIPv4Host", func(t *testing.T) {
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
