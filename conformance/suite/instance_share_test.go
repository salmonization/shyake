package suite

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

const (
	shareBaseAddrLen    = 24
	shareSmallPaddedLen = 1024
	shareHostPaddedLen  = 1216
	shareAddrPaddedLen  = 1600
	shareSenderPercent  = 10
	shareHostPercent    = 19
)

var shareAcctSeq atomic.Uint64

// SPEC.md §6.5.
func envelopeWireSize(senderLen, recipLen, paddedPlaintextLen int) int {
	return 4 + 1 + 1 + senderLen + 1 + recipLen + 8 +
		2*shyake.KeySlotSize + 4 + paddedPlaintextLen + poly1305TagSize +
		shyake.DSASignatureSize
}

// SPEC.md §12.4, docs/DECISIONS.md D52.
func shareMaxMailboxBytes() int {
	return 10*envelopeWireSize(shareBaseAddrLen, shareBaseAddrLen, shareAddrPaddedLen) + 8
}

// SPEC.md §12.4, docs/DECISIONS.md D52.
func shareAddressLimitBytes() int {
	return (shareMaxMailboxBytes() * shareSenderPercent) / 100
}

// SPEC.md §12.4, docs/DECISIONS.md D52.
func shareHostLimitBytes() int {
	return (shareMaxMailboxBytes() * shareHostPercent) / 100
}

func shareHostSecondSenderLen() int {
	first := envelopeWireSize(shareBaseAddrLen, shareBaseAddrLen, shareSmallPaddedLen)
	baseSecond := envelopeWireSize(shareBaseAddrLen, shareBaseAddrLen, shareHostPaddedLen)
	return shareBaseAddrLen + (shareHostLimitBytes() - first - baseSecond)
}

func mustNewAccountOfLen(t *testing.T, host string, targetAddrLen int) *Account {
	t.Helper()
	localLen := targetAddrLen - 1 - len(host)
	if localLen < 4 || localLen > 32 {
		t.Fatalf(
			"cannot build local part for host %q (%d bytes) to reach address length %d",
			host, len(host), targetAddrLen,
		)
	}
	n := shareAcctSeq.Add(1)
	prefix := fmt.Sprintf("sh%d", n)
	if len(prefix) > localLen {
		t.Fatalf("prefix %q exceeds target local length %d", prefix, localLen)
	}
	local := prefix + strings.Repeat("a", localLen-len(prefix))
	acct := mustNewNamedAccount(t, host, local)
	if gotLen := len(acct.Address.String()); gotLen != targetAddrLen {
		t.Fatalf("address %q length = %d, want %d", acct.Address, gotLen, targetAddrLen)
	}
	return acct
}

func craftExactEnvelope(
	t *testing.T,
	sender, recip *Account,
	paddedLen uint64,
	wantSize int,
) ([]byte, shyake.MailID) {
	t.Helper()
	sealed := CraftValidPaddedSealedContent(paddedLen)
	raw, err := CraftEnvelope(
		sender.Identity, sender.Address, recip.Address, NowUnix(),
		DummyKeySlot(), DummyKeySlot(), sealed,
	)
	if err != nil {
		t.Fatalf("CraftEnvelope: %v", err)
	}
	if wantSize > 0 && len(raw) != wantSize {
		t.Fatalf("envelope size = %d, want %d", len(raw), wantSize)
	}
	return raw, shyake.MailIDOf(raw)
}

// SPEC.md §10.2, §10.4, §12.4, docs/DECISIONS.md D52.
func testInstanceInboxShares(t *testing.T, env *instanceEnv) {
	c := env.shareClient
	peer1 := env.mockPeer
	peer2 := env.mockPeer2

	eSmall := envelopeWireSize(shareBaseAddrLen, shareBaseAddrLen, shareSmallPaddedLen)
	addrLimit := shareAddressLimitBytes()
	hostLimit := shareHostLimitBytes()
	hostSecondLen := shareHostSecondSenderLen()
	eHostSecond := envelopeWireSize(hostSecondLen, shareBaseAddrLen, shareHostPaddedLen)

	postRelay := func(t *testing.T, envRaw []byte, powB64 string) *Resp {
		t.Helper()
		body, _ := json.Marshal(map[string]string{
			"envelope": shyake.EncodeBase64(envRaw),
			"pow":      powB64,
		})
		resp, err := c.DoRaw(
			context.Background(), http.MethodPost, "relay", c.Host, nil, body,
		)
		if err != nil {
			t.Fatalf("POST relay: %v", err)
		}
		return resp
	}

	relayEnvelope := func(t *testing.T, envRaw []byte) (*Resp, string) {
		t.Helper()
		id := shyake.MailIDOf(envRaw)
		pow := MintPowB64(t, shyake.MailChallenge(id), c.PowBits)
		return postRelay(t, envRaw, pow), pow
	}

	burnMail := func(t *testing.T, actor *Account, mailID shyake.MailID) {
		t.Helper()
		stmt, err := shyake.SignBurn(actor.Identity, mailID, actor.Address, NowUnix())
		if err != nil {
			t.Fatalf("SignBurn: %v", err)
		}
		raw, err := stmt.Marshal()
		if err != nil {
			t.Fatalf("Marshal burn: %v", err)
		}
		body, _ := json.Marshal(map[string]string{
			"statement": shyake.EncodeBase64(raw),
		})
		resp, err := c.DoSigned(
			context.Background(), http.MethodPost, "burn",
			actor, shyake.KeyIdentity, 0, "", body,
		)
		if err != nil {
			t.Fatalf("POST burn: %v", err)
		}
		resp.AssertStatus(t, http.StatusOK)
	}

	// SPEC.md §10.4, §12.4, docs/DECISIONS.md D52.
	t.Run("remote_address_share_507_and_same_host_other_sender_accepted", func(t *testing.T) {
		recip := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
		c.MustRegister(t, recip, "")

		remoteA := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
		remoteB := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
		peer1.AddAccount(remoteA)
		peer1.AddAccount(remoteB)

		raw1, id1 := craftExactEnvelope(t, remoteA, recip, shareSmallPaddedLen, eSmall)
		r1, _ := relayEnvelope(t, raw1)
		r1.AssertStatus(t, http.StatusCreated)

		raw2, _ := craftExactEnvelope(t, remoteA, recip, shareSmallPaddedLen, eSmall)
		r2, _ := relayEnvelope(t, raw2)
		r2.AssertError(t, http.StatusInsufficientStorage, "mailbox_full")

		gotInbox := fetchMailboxList(t, c, recip, "inbox").Entries
		if len(gotInbox) != 1 || gotInbox[0].MailID != id1.String() {
			t.Fatalf("inbox after 507 = %+v, want only %s", gotInbox, id1)
		}

		raw3, _ := craftExactEnvelope(t, remoteB, recip, shareSmallPaddedLen, eSmall)
		r3, _ := relayEnvelope(t, raw3)
		r3.AssertStatus(t, http.StatusCreated)
	})

	// SPEC.md §10.4, §12.4, docs/DECISIONS.md D52.
	t.Run("remote_host_share_507_and_other_host_sender_accepted", func(t *testing.T) {
		recip := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
		c.MustRegister(t, recip, "")

		remoteA := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
		remoteB := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
		remoteC := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
		remoteD := mustNewAccountOfLen(t, peer2.Host, shareBaseAddrLen)
		peer1.AddAccount(remoteA)
		peer1.AddAccount(remoteB)
		peer1.AddAccount(remoteC)
		peer2.AddAccount(remoteD)

		raw1, _ := craftExactEnvelope(t, remoteA, recip, shareSmallPaddedLen, eSmall)
		r1, _ := relayEnvelope(t, raw1)
		r1.AssertStatus(t, http.StatusCreated)

		raw2, _ := craftExactEnvelope(t, remoteB, recip, shareSmallPaddedLen, eSmall)
		r2, _ := relayEnvelope(t, raw2)
		r2.AssertStatus(t, http.StatusCreated)

		raw3, _ := craftExactEnvelope(t, remoteC, recip, shareSmallPaddedLen, eSmall)
		r3, _ := relayEnvelope(t, raw3)
		r3.AssertError(t, http.StatusInsufficientStorage, "mailbox_full")

		raw4, _ := craftExactEnvelope(t, remoteD, recip, shareSmallPaddedLen, eSmall)
		r4, _ := relayEnvelope(t, raw4)
		r4.AssertStatus(t, http.StatusCreated)
	})

	// SPEC.md §10.4, §12.4, docs/DECISIONS.md D52.
	t.Run("exact_address_share_boundary", func(t *testing.T) {
		t.Run("equal_to_share_accepted", func(t *testing.T) {
			recip := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
			c.MustRegister(t, recip, "")

			exactSender := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
			peer1.AddAccount(exactSender)

			raw, _ := craftExactEnvelope(
				t, exactSender, recip, shareAddrPaddedLen, addrLimit,
			)
			r, _ := relayEnvelope(t, raw)
			r.AssertStatus(t, http.StatusCreated)
		})

		t.Run("one_byte_over_share_507", func(t *testing.T) {
			recip := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
			c.MustRegister(t, recip, "")

			overSender := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen+1)
			peer1.AddAccount(overSender)

			raw, _ := craftExactEnvelope(
				t, overSender, recip, shareAddrPaddedLen, addrLimit+1,
			)
			r, _ := relayEnvelope(t, raw)
			r.AssertError(t, http.StatusInsufficientStorage, "mailbox_full")
		})
	})

	// SPEC.md §10.4, §12.4, docs/DECISIONS.md D52.
	t.Run("exact_host_share_boundary", func(t *testing.T) {
		t.Run("equal_to_share_accepted", func(t *testing.T) {
			recip := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
			c.MustRegister(t, recip, "")

			s1 := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
			s2 := mustNewAccountOfLen(t, peer1.Host, hostSecondLen)
			peer1.AddAccount(s1)
			peer1.AddAccount(s2)

			raw1, _ := craftExactEnvelope(t, s1, recip, shareSmallPaddedLen, eSmall)
			r1, _ := relayEnvelope(t, raw1)
			r1.AssertStatus(t, http.StatusCreated)

			raw2, _ := craftExactEnvelope(t, s2, recip, shareHostPaddedLen, eHostSecond)
			if len(raw1)+len(raw2) != hostLimit {
				t.Fatalf("host sum = %d, want %d", len(raw1)+len(raw2), hostLimit)
			}
			r2, _ := relayEnvelope(t, raw2)
			r2.AssertStatus(t, http.StatusCreated)
		})

		t.Run("one_byte_over_share_507", func(t *testing.T) {
			recip := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
			c.MustRegister(t, recip, "")

			s1 := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
			s2Over := mustNewAccountOfLen(t, peer1.Host, hostSecondLen+1)
			peer1.AddAccount(s1)
			peer1.AddAccount(s2Over)

			raw1, _ := craftExactEnvelope(t, s1, recip, shareSmallPaddedLen, eSmall)
			r1, _ := relayEnvelope(t, raw1)
			r1.AssertStatus(t, http.StatusCreated)

			raw2, _ := craftExactEnvelope(
				t, s2Over, recip, shareHostPaddedLen, eHostSecond+1,
			)
			if len(raw1)+len(raw2) != hostLimit+1 {
				t.Fatalf("host sum = %d, want %d", len(raw1)+len(raw2), hostLimit+1)
			}
			r2, _ := relayEnvelope(t, raw2)
			r2.AssertError(t, http.StatusInsufficientStorage, "mailbox_full")
		})
	})

	// SPEC.md §10.2 step 3, §12.4, docs/DECISIONS.md D52.
	t.Run("local_sender_address_share_enforced_and_host_share_exempt", func(t *testing.T) {
		recip := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
		local1 := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
		local2 := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
		local3 := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
		c.MustRegister(t, recip, "")
		c.MustRegister(t, local1, "")
		c.MustRegister(t, local2, "")
		c.MustRegister(t, local3, "")

		raw1, id1 := craftExactEnvelope(t, local1, recip, shareSmallPaddedLen, eSmall)
		c.SubmitEnvelope(t, local1, raw1, c.PowBits).AssertStatus(t, http.StatusCreated)

		raw1Second, _ := craftExactEnvelope(t, local1, recip, shareSmallPaddedLen, eSmall)
		c.SubmitEnvelope(t, local1, raw1Second, c.PowBits).
			AssertError(t, http.StatusInsufficientStorage, "mailbox_full")

		gotSent := fetchMailboxList(t, c, local1, "sent").Entries
		if len(gotSent) != 1 || gotSent[0].MailID != id1.String() {
			t.Fatalf("local1 sent after 507 = %+v, want only %s", gotSent, id1)
		}

		raw2, _ := craftExactEnvelope(t, local2, recip, shareSmallPaddedLen, eSmall)
		c.SubmitEnvelope(t, local2, raw2, c.PowBits).AssertStatus(t, http.StatusCreated)

		raw3, _ := craftExactEnvelope(t, local3, recip, shareSmallPaddedLen, eSmall)
		c.SubmitEnvelope(t, local3, raw3, c.PowBits).AssertStatus(t, http.StatusCreated)

		gotInbox := fetchMailboxList(t, c, recip, "inbox").Entries
		if len(gotInbox) != 3 {
			t.Fatalf("recip inbox count = %d, want 3", len(gotInbox))
		}
	})

	// SPEC.md §10.2 step 3, §12.4, docs/DECISIONS.md D52.
	t.Run("self_mail_exempt_from_address_and_host_shares", func(t *testing.T) {
		acct := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
		c.MustRegister(t, acct, "")

		for i := range 3 {
			raw, _ := craftExactEnvelope(t, acct, acct, shareSmallPaddedLen, eSmall)
			resp := c.SubmitEnvelope(t, acct, raw, c.PowBits)
			if resp.Status != http.StatusCreated {
				t.Fatalf(
					"self-mail %d: status = %d body = %s",
					i+1, resp.Status, resp.Body,
				)
			}
		}

		gotInbox := fetchMailboxList(t, c, acct, "inbox").Entries
		gotSent := fetchMailboxList(t, c, acct, "sent").Entries
		if len(gotInbox) != 3 || len(gotSent) != 3 {
			t.Fatalf(
				"self-mail counts: inbox=%d sent=%d, want 3/3",
				len(gotInbox), len(gotSent),
			)
		}
	})

	// SPEC.md §10.4, §11.1, §12.4, docs/DECISIONS.md D52.
	t.Run("burn_frees_share", func(t *testing.T) {
		t.Run("address_share", func(t *testing.T) {
			recip := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
			c.MustRegister(t, recip, "")

			remoteA := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
			peer1.AddAccount(remoteA)

			raw1, id1 := craftExactEnvelope(
				t, remoteA, recip, shareSmallPaddedLen, eSmall,
			)
			r1, _ := relayEnvelope(t, raw1)
			r1.AssertStatus(t, http.StatusCreated)

			raw2, _ := craftExactEnvelope(
				t, remoteA, recip, shareSmallPaddedLen, eSmall,
			)
			r2, pow2 := relayEnvelope(t, raw2)
			r2.AssertError(t, http.StatusInsufficientStorage, "mailbox_full")

			burnMail(t, recip, id1)

			postRelay(t, raw2, pow2).AssertStatus(t, http.StatusCreated)
		})

		t.Run("host_share", func(t *testing.T) {
			recip := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
			c.MustRegister(t, recip, "")

			remoteA := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
			remoteB := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
			remoteC := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
			peer1.AddAccount(remoteA)
			peer1.AddAccount(remoteB)
			peer1.AddAccount(remoteC)

			raw1, id1 := craftExactEnvelope(
				t, remoteA, recip, shareSmallPaddedLen, eSmall,
			)
			r1, _ := relayEnvelope(t, raw1)
			r1.AssertStatus(t, http.StatusCreated)

			raw2, _ := craftExactEnvelope(
				t, remoteB, recip, shareSmallPaddedLen, eSmall,
			)
			r2, _ := relayEnvelope(t, raw2)
			r2.AssertStatus(t, http.StatusCreated)

			raw3, _ := craftExactEnvelope(
				t, remoteC, recip, shareSmallPaddedLen, eSmall,
			)
			r3, pow3 := relayEnvelope(t, raw3)
			r3.AssertError(t, http.StatusInsufficientStorage, "mailbox_full")

			burnMail(t, recip, id1)

			postRelay(t, raw3, pow3).AssertStatus(t, http.StatusCreated)
		})
	})

	// SPEC.md §9.4, §10.1, §10.2, §10.4, §12.4, docs/DECISIONS.md D52.
	t.Run("idempotent_delivery_when_share_full", func(t *testing.T) {
		t.Run("relay_address_share_full", func(t *testing.T) {
			recip := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
			c.MustRegister(t, recip, "")

			remoteA := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
			peer1.AddAccount(remoteA)

			raw1, id1 := craftExactEnvelope(
				t, remoteA, recip, shareAddrPaddedLen, addrLimit,
			)
			r1, pow1 := relayEnvelope(t, raw1)
			r1.AssertStatus(t, http.StatusCreated)

			raw2, _ := craftExactEnvelope(
				t, remoteA, recip, shareSmallPaddedLen, eSmall,
			)
			r2, _ := relayEnvelope(t, raw2)
			r2.AssertError(t, http.StatusInsufficientStorage, "mailbox_full")

			retry := postRelay(t, raw1, pow1)
			retry.AssertStatus(t, http.StatusCreated)
			var body struct {
				MailID string `json:"mail_id"`
			}
			retry.DecodeJSON(t, &body)
			if body.MailID != id1.String() {
				t.Fatalf("retry mail_id = %q, want %q", body.MailID, id1)
			}
		})

		t.Run("relay_host_share_full", func(t *testing.T) {
			recip := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
			c.MustRegister(t, recip, "")

			s1 := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
			s2 := mustNewAccountOfLen(t, peer1.Host, hostSecondLen)
			s3 := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
			peer1.AddAccount(s1)
			peer1.AddAccount(s2)
			peer1.AddAccount(s3)

			raw1, id1 := craftExactEnvelope(t, s1, recip, shareSmallPaddedLen, eSmall)
			r1, pow1 := relayEnvelope(t, raw1)
			r1.AssertStatus(t, http.StatusCreated)

			raw2, _ := craftExactEnvelope(t, s2, recip, shareHostPaddedLen, eHostSecond)
			r2, _ := relayEnvelope(t, raw2)
			r2.AssertStatus(t, http.StatusCreated)

			raw3, _ := craftExactEnvelope(t, s3, recip, shareSmallPaddedLen, eSmall)
			r3, _ := relayEnvelope(t, raw3)
			r3.AssertError(t, http.StatusInsufficientStorage, "mailbox_full")

			retry := postRelay(t, raw1, pow1)
			retry.AssertStatus(t, http.StatusCreated)
			var body struct {
				MailID string `json:"mail_id"`
			}
			retry.DecodeJSON(t, &body)
			if body.MailID != id1.String() {
				t.Fatalf("retry mail_id = %q, want %q", body.MailID, id1)
			}
		})

		t.Run("local_address_share_full", func(t *testing.T) {
			recip := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
			localA := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
			c.MustRegister(t, recip, "")
			c.MustRegister(t, localA, "")

			raw1, id1 := craftExactEnvelope(
				t, localA, recip, shareAddrPaddedLen, addrLimit,
			)
			r1 := c.SubmitEnvelope(t, localA, raw1, c.PowBits)
			r1.AssertStatus(t, http.StatusCreated)

			raw2, _ := craftExactEnvelope(t, localA, recip, shareSmallPaddedLen, eSmall)
			c.SubmitEnvelope(t, localA, raw2, c.PowBits).
				AssertError(t, http.StatusInsufficientStorage, "mailbox_full")

			retry := c.SubmitEnvelope(t, localA, raw1, c.PowBits)
			retry.AssertStatus(t, http.StatusOK)
			var body struct {
				MailID string `json:"mail_id"`
			}
			retry.DecodeJSON(t, &body)
			if body.MailID != id1.String() {
				t.Fatalf("retry mail_id = %q, want %q", body.MailID, id1)
			}
		})
	})

	// SPEC.md §4.1.1, §10.4, §12.4, docs/DECISIONS.md D52.
	t.Run("same_ip_different_port_counts_as_distinct_host", func(t *testing.T) {
		recip := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
		c.MustRegister(t, recip, "")

		sameLocal := fmt.Sprintf("port%04d", shareAcctSeq.Add(1))
		senderPort1 := mustNewNamedAccount(t, peer1.Host, sameLocal)
		senderPort2 := mustNewNamedAccount(t, peer2.Host, sameLocal)
		otherPort1 := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
		thirdPort1 := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
		peer1.AddAccount(senderPort1)
		peer1.AddAccount(otherPort1)
		peer1.AddAccount(thirdPort1)
		peer2.AddAccount(senderPort2)

		raw1, _ := craftExactEnvelope(t, senderPort1, recip, shareSmallPaddedLen, 0)
		r1, _ := relayEnvelope(t, raw1)
		r1.AssertStatus(t, http.StatusCreated)

		raw2, _ := craftExactEnvelope(t, otherPort1, recip, shareSmallPaddedLen, eSmall)
		r2, _ := relayEnvelope(t, raw2)
		r2.AssertStatus(t, http.StatusCreated)

		raw3, _ := craftExactEnvelope(t, thirdPort1, recip, shareSmallPaddedLen, eSmall)
		r3, _ := relayEnvelope(t, raw3)
		r3.AssertError(t, http.StatusInsufficientStorage, "mailbox_full")

		raw4, _ := craftExactEnvelope(t, senderPort2, recip, shareSmallPaddedLen, 0)
		r4, _ := relayEnvelope(t, raw4)
		r4.AssertStatus(t, http.StatusCreated)
	})

	// SPEC.md §12.4, docs/DECISIONS.md D52.
	t.Run("sent_folder_not_counted_toward_inbox_share", func(t *testing.T) {
		recip := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
		other1 := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
		other2 := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
		c.MustRegister(t, recip, "")
		c.MustRegister(t, other1, "")
		c.MustRegister(t, other2, "")

		for _, dst := range []*Account{other1, other2} {
			raw, _ := craftExactEnvelope(t, recip, dst, shareSmallPaddedLen, eSmall)
			resp := c.SubmitEnvelope(t, recip, raw, c.PowBits)
			resp.AssertStatus(t, http.StatusCreated)
		}

		s1 := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
		s2 := mustNewAccountOfLen(t, peer1.Host, hostSecondLen)
		peer1.AddAccount(s1)
		peer1.AddAccount(s2)

		raw1, _ := craftExactEnvelope(t, s1, recip, shareSmallPaddedLen, eSmall)
		r1, _ := relayEnvelope(t, raw1)
		r1.AssertStatus(t, http.StatusCreated)

		raw2, _ := craftExactEnvelope(t, s2, recip, shareHostPaddedLen, eHostSecond)
		r2, _ := relayEnvelope(t, raw2)
		r2.AssertStatus(t, http.StatusCreated)
	})

	// SPEC.md §10.4 step 8, §12.4, docs/DECISIONS.md D52.
	t.Run("relay_step8_bad_signature_before_share_check", func(t *testing.T) {
		recip := mustNewAccountOfLen(t, env.share.Host, shareBaseAddrLen)
		c.MustRegister(t, recip, "")

		remoteA := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
		impostor := mustNewAccountOfLen(t, peer1.Host, shareBaseAddrLen)
		peer1.AddAccount(remoteA)

		raw1, _ := craftExactEnvelope(t, remoteA, recip, shareAddrPaddedLen, addrLimit)
		r1, _ := relayEnvelope(t, raw1)
		r1.AssertStatus(t, http.StatusCreated)

		sealed := CraftValidPaddedSealedContent(shareSmallPaddedLen)
		forged, err := CraftEnvelope(
			impostor.Identity, remoteA.Address, recip.Address, NowUnix(),
			DummyKeySlot(), DummyKeySlot(), sealed,
		)
		if err != nil {
			t.Fatalf("CraftEnvelope forged: %v", err)
		}
		rForged, _ := relayEnvelope(t, forged)
		rForged.AssertError(t, http.StatusBadRequest, "malformed_object")
	})
}
