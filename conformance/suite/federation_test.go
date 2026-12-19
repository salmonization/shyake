package suite

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/salmonization/shyake/lib/go/shyake"
)

// TestFederation runs the Federation Conformance profile of SPEC.md §19.4
// between SHYAKE_SUITE_SERVER (instance A) and SHYAKE_SUITE_PEER (instance B,
// defaulting to SHYAKE_SUITE_SERVER when unset).
func TestFederation(t *testing.T) {
	cmdA := os.Getenv(EnvServer)
	if cmdA == "" {
		t.Skipf("%s is not set; skipping black-box federation conformance tests", EnvServer)
	}
	cmdB := os.Getenv(EnvPeer)
	if cmdB == "" {
		cmdB = cmdA
	}

	slowPeer := NewMockPeer()
	t.Cleanup(slowPeer.Close)
	slowPeer.SetRelayHandler(func(w http.ResponseWriter, r *http.Request) {
		timer := time.NewTimer(18 * time.Second)
		defer timer.Stop()
		select {
		case <-timer.C:
			writeJSON(w, http.StatusCreated, map[string]string{"mail_id": "late"})
		case <-r.Context().Done():
		}
	})

	alloc := func() (int, string) {
		p, err := AllocPort()
		if err != nil {
			t.Fatalf("AllocPort: %v", err)
		}
		return p, LoopbackHost(p)
	}

	portA, hostA := alloc()
	portB, hostB := alloc()
	portAllow, hostAllow := alloc()
	portC, hostC := alloc()
	portOff, hostOff := alloc()

	start := func(name, cmd string, cfg InstanceConfig) *Instance {
		inst, err := StartInstance(context.Background(), cmd, cfg)
		if err != nil {
			t.Fatalf("start %s: %v", name, err)
		}
		t.Cleanup(func() {
			if t.Failed() {
				t.Logf("=== %s (%s) logs ===\n%s", name, inst.Host, inst.Logs())
			}
			if err := inst.Stop(); err != nil {
				t.Errorf("stop %s: %v", name, err)
			}
		})
		return inst
	}

	allOpenPeers := []string{hostA, hostB, hostAllow, hostC, hostOff, slowPeer.Host}

	instA := start("A_open", cmdA, InstanceConfig{
		Host:            hostA,
		Port:            portA,
		Registration:    "open",
		Federation:      "open",
		PowBits:         defaultPowBits,
		MaxEnvelopeSize: defaultMaxEnvelopeSize,
		DevAllowHosts:   allOpenPeers,
	})
	instB := start("B_open", cmdB, InstanceConfig{
		Host:            hostB,
		Port:            portB,
		Registration:    "open",
		Federation:      "open",
		PowBits:         defaultPowBits,
		MaxEnvelopeSize: defaultMaxEnvelopeSize,
		DevAllowHosts:   allOpenPeers,
	})
	instAllow := start("A_allowlist", cmdA, InstanceConfig{
		Host:                hostAllow,
		Port:                portAllow,
		Registration:        "open",
		Federation:          "allowlist",
		FederationAllowlist: []string{hostB},
		PowBits:             defaultPowBits,
		MaxEnvelopeSize:     defaultMaxEnvelopeSize,
		DevAllowHosts:       []string{hostB, hostC},
	})
	instC := start("C_open", cmdB, InstanceConfig{
		Host:            hostC,
		Port:            portC,
		Registration:    "open",
		Federation:      "open",
		PowBits:         defaultPowBits,
		MaxEnvelopeSize: defaultMaxEnvelopeSize,
		DevAllowHosts:   []string{hostAllow, hostOff},
	})
	instOff := start("A_off", cmdA, InstanceConfig{
		Host:            hostOff,
		Port:            portOff,
		Registration:    "open",
		Federation:      "off",
		PowBits:         defaultPowBits,
		MaxEnvelopeSize: defaultMaxEnvelopeSize,
		DevAllowHosts:   []string{hostB, hostC},
	})

	auditor := NewLogAuditor()
	clientIP := ""
	if ProbeClientLoopbackIP() {
		clientIP = clientLoopbackIP
		auditor.SetClientIP(clientIP)
	} else {
		t.Logf(
			"%s is not bindable on this host; unported client IP log check skipped",
			clientLoopbackIP,
		)
	}
	for _, h := range allOpenPeers {
		auditor.AllowHost(h)
	}
	newAuditedClient := func(host string) *Client {
		cl := NewClient(host, defaultPowBits)
		cl.Auditor = auditor
		cl.SetLocalIP(clientIP)
		return cl
	}

	cA := newAuditedClient(instA.Host)
	cB := newAuditedClient(instB.Host)
	cAllow := newAuditedClient(instAllow.Host)
	cC := newAuditedClient(instC.Host)
	cOff := newAuditedClient(instOff.Host)

	// SPEC.md §19.4, §10.3, §10.4: relay in both directions A->B and B->A,
	// byte-for-byte envelope preservation, end-to-end decryption, and idempotency.
	t.Run("RelayBothDirections", func(t *testing.T) {
		alice := mustNewAccount(t, instA.Host, "")
		bob := mustNewAccount(t, instB.Host, "")
		cA.MustRegister(t, alice, "")
		cB.MustRegister(t, bob, "")

		checkRelay := func(
			fromClient, toClient *Client,
			sender, recip *Account,
			subj, bodyText string,
		) {
			t.Helper()
			rawEnv, mailID := fromClient.MustSubmitMail(
				t, sender, recip, subj, bodyText,
			)

			// Idempotent repeat answers 200 with the same mail_id (§9.4, §10.1).
			dup := fromClient.SubmitEnvelope(t, sender, rawEnv, fromClient.PowBits)
			dup.AssertStatus(t, http.StatusOK)

			// Recipient fetches envelope from its instance and decrypts it.
			respGet, err := toClient.DoSigned(
				context.Background(), http.MethodGet,
				"mail/"+mailID.String(), recip, shyake.KeyIdentity, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("GET relayed mail: %v", err)
			}
			respGet.AssertStatus(t, http.StatusOK)
			var got MailGetResponse
			respGet.DecodeJSON(t, &got)
			gotBytes, err := shyake.DecodeBase64(got.Envelope)
			if err != nil {
				t.Fatalf("DecodeBase64 relayed envelope: %v", err)
			}
			if !bytes.Equal(gotBytes, rawEnv) {
				t.Fatal("relayed envelope bytes differ from submitted envelope")
			}

			parsed, err := shyake.ParseEnvelope(gotBytes)
			if err != nil {
				t.Fatalf("ParseEnvelope: %v", err)
			}
			verified, err := parsed.Verify(sender.Identity.PublicKey())
			if err != nil {
				t.Fatalf("Envelope.Verify: %v", err)
			}
			content, err := verified.Open(shyake.RoleRecipient, recip.KEM)
			if err != nil {
				t.Fatalf("VerifiedEnvelope.Open: %v", err)
			}
			if content.Subject != subj || content.Body != bodyText {
				t.Fatalf(
					"decrypted content = (%q, %q), want (%q, %q)",
					content.Subject, content.Body, subj, bodyText,
				)
			}
		}

		checkRelay(cA, cB, alice, bob, "from A to B", "hello bob")
		checkRelay(cB, cA, bob, alice, "from B to A", "hello alice")
	})

	// SPEC.md §19.4, §10.3 step 4–5: refusals forwarded with their status and
	// error codes; 15s timeouts reported as 502 relay_unreachable.
	t.Run("RefusalsForwardedAndTimeouts", func(t *testing.T) {
		alice := mustNewAccount(t, instA.Host, "")
		bob := mustNewAccount(t, instB.Host, "")
		cA.MustRegister(t, alice, "")
		cB.MustRegister(t, bob, "")

		// Unknown recipient on B -> 404 account_not_found.
		ghostB := mustNewAccount(t, instB.Host, "")
		rawGhost, ghostID := SealMail(t, alice, ghostB, 0, "ghost", "b")
		cA.SubmitEnvelope(t, alice, rawGhost, cA.PowBits).
			AssertError(t, http.StatusNotFound, "account_not_found")
		respUnsent, err := cA.DoSigned(
			context.Background(), http.MethodGet,
			"mail/"+ghostID.String(), alice, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET unsent mail: %v", err)
		}
		respUnsent.AssertError(t, http.StatusNotFound, "mail_not_found")

		// Destroyed recipient on B -> 410 account_destroyed.
		doomedB := mustNewAccount(t, instB.Host, "")
		cB.MustRegister(t, doomedB, "")
		respDel, err := cB.DoSigned(
			context.Background(), http.MethodDelete,
			"accounts/"+doomedB.Address.String(),
			doomedB, shyake.KeyRecovery, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("DELETE doomedB: %v", err)
		}
		respDel.AssertStatus(t, http.StatusOK)
		rawDoomed, _ := SealMail(t, alice, doomedB, 0, "doomed", "b")
		cA.SubmitEnvelope(t, alice, rawDoomed, cA.PowBits).
			AssertError(t, http.StatusGone, "account_destroyed")

		// Recipient on B blocks alice's address -> 403 blocked.
		respBlk, err := cB.DoSigned(
			context.Background(), http.MethodPut,
			"blocks/"+alice.Address.String(), bob, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("PUT block on B: %v", err)
		}
		respBlk.AssertStatus(t, http.StatusOK)
		rawBlk, _ := SealMail(t, alice, bob, 0, "blocked", "addr")
		cA.SubmitEnvelope(t, alice, rawBlk, cA.PowBits).
			AssertError(t, http.StatusForbidden, "blocked")

		// Recipient on A blocks B's host -> 403 blocked.
		respBlkHost, err := cA.DoSigned(
			context.Background(), http.MethodPut,
			"blocks/"+instB.Host, alice, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("PUT block host on A: %v", err)
		}
		respBlkHost.AssertStatus(t, http.StatusOK)
		rawBlkHost, _ := SealMail(t, bob, alice, 0, "blocked", "host")
		cB.SubmitEnvelope(t, bob, rawBlkHost, cB.PowBits).
			AssertError(t, http.StatusForbidden, "blocked")

		// Timeouts from both A and B to slowPeer -> 502 relay_unreachable.
		slowRecip := mustNewAccount(t, slowPeer.Host, "")
		rawSlowA, _ := SealMail(t, alice, slowRecip, 0, "timeout A", "wait")
		cA.SubmitEnvelope(t, alice, rawSlowA, cA.PowBits).
			AssertError(t, http.StatusBadGateway, "relay_unreachable")

		rawSlowB, _ := SealMail(t, bob, slowRecip, 0, "timeout B", "wait")
		cB.SubmitEnvelope(t, bob, rawSlowB, cB.PowBits).
			AssertError(t, http.StatusBadGateway, "relay_unreachable")
	})

	// SPEC.md §19.4, §11.1, §11.2: burn relayed both ways (sender burns and
	// recipient burns), and relayed burn for an unknown mail is ignored (200 {}).
	t.Run("BurnRelayedBothDirectionsAndUnknownIgnored", func(t *testing.T) {
		alice := mustNewAccount(t, instA.Host, "")
		bob := mustNewAccount(t, instB.Host, "")
		cA.MustRegister(t, alice, "")
		cB.MustRegister(t, bob, "")

		burn := func(cl *Client, actor *Account, mailID shyake.MailID) {
			t.Helper()
			stmt, err := shyake.SignBurn(
				actor.Identity, mailID, actor.Address, NowUnix(),
			)
			if err != nil {
				t.Fatalf("SignBurn: %v", err)
			}
			stmtRaw, _ := stmt.Marshal()
			body, _ := json.Marshal(map[string]string{
				"statement": shyake.EncodeBase64(stmtRaw),
			})
			resp, err := cl.DoSigned(
				context.Background(), http.MethodPost, "burn",
				actor, shyake.KeyIdentity, 0, "", body,
			)
			if err != nil {
				t.Fatalf("POST burn: %v", err)
			}
			resp.AssertStatus(t, http.StatusOK)
			var out BurnResponse
			resp.DecodeJSON(t, &out)
			if out.Relay != "done" {
				t.Fatalf("burn relay = %q, want done", out.Relay)
			}
		}

		// Case 1: A sends to B, sender (A) burns -> removed on A and B.
		raw1, id1 := cA.MustSubmitMail(t, alice, bob, "burn by sender", "1")
		burn(cA, alice, id1)
		respA1, _ := cA.DoSigned(
			context.Background(), http.MethodGet,
			"mail/"+id1.String(), alice, shyake.KeyIdentity, 0, "", nil,
		)
		respA1.AssertError(t, http.StatusNotFound, "mail_not_found")
		respB1, _ := cB.DoSigned(
			context.Background(), http.MethodGet,
			"mail/"+id1.String(), bob, shyake.KeyIdentity, 0, "", nil,
		)
		respB1.AssertError(t, http.StatusNotFound, "mail_not_found")
		cA.SubmitEnvelope(t, alice, raw1, cA.PowBits).
			AssertError(t, http.StatusGone, "burned")

		// Case 2: A sends to B, recipient (B) burns -> removed on B and A.
		_, id2 := cA.MustSubmitMail(t, alice, bob, "burn by recip", "2")
		burn(cB, bob, id2)
		respA2, _ := cA.DoSigned(
			context.Background(), http.MethodGet,
			"mail/"+id2.String(), alice, shyake.KeyIdentity, 0, "", nil,
		)
		respA2.AssertError(t, http.StatusNotFound, "mail_not_found")
		respB2, _ := cB.DoSigned(
			context.Background(), http.MethodGet,
			"mail/"+id2.String(), bob, shyake.KeyIdentity, 0, "", nil,
		)
		respB2.AssertError(t, http.StatusNotFound, "mail_not_found")

		// Case 3: Relayed burn for an unknown mail ignored (200 {}) on both A and B.
		var unknownID shyake.MailID
		unknownID[0] = 0x99
		stmtFromA, _ := shyake.SignBurn(alice.Identity, unknownID, alice.Address, NowUnix())
		rawFromA, _ := stmtFromA.Marshal()
		bodyFromA, _ := json.Marshal(map[string]string{
			"statement": shyake.EncodeBase64(rawFromA),
		})
		respIgnB, err := cB.DoRaw(
			context.Background(), http.MethodPost,
			"relay/burn", cB.Host, nil, bodyFromA,
		)
		if err != nil {
			t.Fatalf("POST relay/burn unknown on B: %v", err)
		}
		respIgnB.AssertStatus(t, http.StatusOK)

		stmtFromB, _ := shyake.SignBurn(bob.Identity, unknownID, bob.Address, NowUnix())
		rawFromB, _ := stmtFromB.Marshal()
		bodyFromB, _ := json.Marshal(map[string]string{
			"statement": shyake.EncodeBase64(rawFromB),
		})
		respIgnA, err := cA.DoRaw(
			context.Background(), http.MethodPost,
			"relay/burn", cA.Host, nil, bodyFromB,
		)
		if err != nil {
			t.Fatalf("POST relay/burn unknown on A: %v", err)
		}
		respIgnA.AssertStatus(t, http.StatusOK)
	})

	// SPEC.md §19.4, §9.5.2: identity lookups through the proxy return the
	// remote instance's answer unchanged, including replacements.
	t.Run("IdentityLookupProxyUnchanged", func(t *testing.T) {
		alice := mustNewAccount(t, instA.Host, "")
		bob := mustNewAccount(t, instB.Host, "")
		cA.MustRegister(t, alice, "")
		cB.MustRegister(t, bob, "")

		// Perform an identity replacement on Bob so replacements is non-empty.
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
		stmt, err := shyake.SignReplacement(
			bob.Recovery, bob.Address, bob.Fingerprint(),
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
		respRep, err := cB.DoSigned(
			context.Background(), http.MethodPost,
			"accounts/"+bob.Address.String()+"/replacement",
			bob, shyake.KeyRecovery, 0, "", repBody,
		)
		if err != nil {
			t.Fatalf("POST replacement on B: %v", err)
		}
		respRep.AssertStatus(t, http.StatusOK)

		// Compare direct GET from B with proxied GET through A.
		respDirect, err := cB.DoRaw(
			context.Background(), http.MethodGet,
			"accounts/"+bob.Address.String(), cB.Host, nil, nil,
		)
		if err != nil {
			t.Fatalf("GET bob direct: %v", err)
		}
		respDirect.AssertStatus(t, http.StatusOK)
		directID, err := shyake.ParseIdentity(respDirect.Body, bob.Address)
		if err != nil {
			t.Fatalf(
				"ParseIdentity (direct): %v; body: %s",
				err, string(respDirect.Body),
			)
		}

		respProxy, err := cA.DoSigned(
			context.Background(), http.MethodGet,
			"accounts/"+bob.Address.String(), alice, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET bob via A proxy: %v", err)
		}
		respProxy.AssertStatus(t, http.StatusOK)
		if !bytes.Equal(respProxy.Body, respDirect.Body) {
			t.Fatalf(
				"proxied identity body differs from direct:\n"+
					"proxy:  %q\ndirect: %q",
				respProxy.Body, respDirect.Body,
			)
		}
		proxyID, err := shyake.ParseIdentity(respProxy.Body, bob.Address)
		if err != nil {
			t.Fatalf(
				"ParseIdentity (proxied): %v; body: %s",
				err, string(respProxy.Body),
			)
		}
		if proxyID.Address != directID.Address ||
			proxyID.IdentityKey != directID.IdentityKey ||
			proxyID.RecoveryKey != directID.RecoveryKey ||
			!bytes.Equal(
				proxyID.Endorsement.Marshal(),
				directID.Endorsement.Marshal(),
			) ||
			len(proxyID.Replacements) != len(directID.Replacements) ||
			*proxyID.Instance != *directID.Instance {
			t.Fatalf(
				"proxied identity differs from direct:\nproxy:  %+v\ndirect: %+v",
				proxyID, directID,
			)
		}
		for i := range directID.Replacements {
			pRaw, pErr := proxyID.Replacements[i].Marshal()
			dRaw, dErr := directID.Replacements[i].Marshal()
			if pErr != nil || dErr != nil || !bytes.Equal(pRaw, dRaw) {
				t.Fatalf("proxied replacement[%d] differs from direct", i)
			}
		}
	})

	// SPEC.md §9.5.2, §9.5.12: proxied GET accounts/<address> returns the
	// remote account's links unchanged.
	t.Run("IdentityLookupProxyLinks", func(t *testing.T) {
		alice := mustNewAccount(t, instA.Host, "")
		bob := mustNewAccount(t, instB.Host, "")
		cA.MustRegister(t, alice, "")
		cB.MustRegister(t, bob, "")

		bobLinks := []shyake.Link{
			mustBuildLink(t, bob.Address, bob.Identity, bob.Recovery, 20, 128, 95),
			mustBuildLink(
				t, bob.Address, bob.Identity, bob.Recovery,
				32, shyake.MaxOpenPGPSignatureLen, 96,
			),
		}
		putLinks(t, cB, bob, bobLinks).AssertStatus(t, http.StatusOK)

		respDirect, err := cB.DoRaw(
			context.Background(), http.MethodGet,
			"accounts/"+bob.Address.String(), cB.Host, nil, nil,
		)
		if err != nil {
			t.Fatalf("GET bob direct: %v", err)
		}
		respDirect.AssertStatus(t, http.StatusOK)
		directID, err := shyake.ParseIdentity(respDirect.Body, bob.Address)
		if err != nil {
			t.Fatalf("ParseIdentity (direct): %v", err)
		}
		assertLinksEqual(t, directID.Links, bobLinks)

		respProxy, err := cA.DoSigned(
			context.Background(), http.MethodGet,
			"accounts/"+bob.Address.String(),
			alice, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET bob via A proxy: %v", err)
		}
		respProxy.AssertStatus(t, http.StatusOK)
		if !bytes.Equal(respProxy.Body, respDirect.Body) {
			t.Fatalf(
				"proxied identity with links differs from direct:\n"+
					"proxy:  %q\ndirect: %q",
				respProxy.Body, respDirect.Body,
			)
		}
		proxyID, err := shyake.ParseIdentity(respProxy.Body, bob.Address)
		if err != nil {
			t.Fatalf("ParseIdentity (proxied): %v", err)
		}
		assertLinksEqual(t, proxyID.Links, bobLinks)
	})

	// SPEC.md §19.4, §12.3: federation policy allowlist and off, both directions.
	t.Run("FederationPoliciesAllowlistAndOff", func(t *testing.T) {
		aAllow := mustNewAccount(t, instAllow.Host, "")
		bOpen := mustNewAccount(t, instB.Host, "")
		cOpen := mustNewAccount(t, instC.Host, "")
		aOff := mustNewAccount(t, instOff.Host, "")
		cAllow.MustRegister(t, aAllow, "")
		cB.MustRegister(t, bOpen, "")
		cC.MustRegister(t, cOpen, "")
		cOff.MustRegister(t, aOff, "")

		// Allowlist: A_allow <-> B_open succeeds in both directions.
		cAllow.MustSubmitMail(t, aAllow, bOpen, "allow out", "ok")
		cB.MustSubmitMail(t, bOpen, aAllow, "allow in", "ok")
		respLookOK, err := cAllow.DoSigned(
			context.Background(), http.MethodGet,
			"accounts/"+bOpen.Address.String(), aAllow, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET allowed identity: %v", err)
		}
		respLookOK.AssertStatus(t, http.StatusOK)
		if _, err := shyake.ParseIdentity(respLookOK.Body, bOpen.Address); err != nil {
			t.Fatalf(
				"ParseIdentity (allowlist): %v; body: %s",
				err, string(respLookOK.Body),
			)
		}

		// Allowlist: A_allow <-> C_open refused in both directions
		// (403 federation_refused).
		rawOutRefused, _ := SealMail(t, aAllow, cOpen, 0, "allow out denied", "no")
		cAllow.SubmitEnvelope(t, aAllow, rawOutRefused, cAllow.PowBits).
			AssertError(t, http.StatusForbidden, "federation_refused")

		rawInRefused, _ := SealMail(t, cOpen, aAllow, 0, "allow in denied", "no")
		cC.SubmitEnvelope(t, cOpen, rawInRefused, cC.PowBits).
			AssertError(t, http.StatusForbidden, "federation_refused")

		respLookDenied, err := cAllow.DoSigned(
			context.Background(), http.MethodGet,
			"accounts/"+cOpen.Address.String(), aAllow, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET disallowed identity: %v", err)
		}
		respLookDenied.AssertError(t, http.StatusForbidden, "federation_refused")

		// Off: local delivery on A_off works, but federation out/in/lookup refused.
		cOff.MustSubmitMail(t, aOff, aOff, "local on off", "ok")

		rawOffOut, _ := SealMail(t, aOff, bOpen, 0, "off out", "no")
		cOff.SubmitEnvelope(t, aOff, rawOffOut, cOff.PowBits).
			AssertError(t, http.StatusForbidden, "federation_refused")

		rawOffIn, _ := SealMail(t, cOpen, aOff, 0, "off in", "no")
		cC.SubmitEnvelope(t, cOpen, rawOffIn, cC.PowBits).
			AssertError(t, http.StatusForbidden, "federation_refused")

		respOffLook, err := cOff.DoSigned(
			context.Background(), http.MethodGet,
			"accounts/"+bOpen.Address.String(), aOff, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET remote identity on off instance: %v", err)
		}
		respOffLook.AssertError(t, http.StatusForbidden, "federation_refused")
	})

	// SPEC.md §9.6, §19.4: mail relayed from a peer instance notifies the
	// recipient's open notification channel with {"folder":"inbox"}.
	t.Run("RelayNotification", func(t *testing.T) {
		descA := fetchDescriptor(t, cA)
		descB := fetchDescriptor(t, cB)
		if !descA.Notify && !descB.Notify {
			t.Skip("neither instance advertises notify: true (SPEC.md §9.6)")
		}

		alice := mustNewAccount(t, instA.Host, "")
		bob := mustNewAccount(t, instB.Host, "")
		cA.MustRegister(t, alice, "")
		cB.MustRegister(t, bob, "")

		if descB.Notify {
			t.Run("A_to_B", func(t *testing.T) {
				chB := loginNotifyChannel(t, cB, bob, nil)
				cA.MustSubmitMail(t, alice, bob, "fed notify A->B", "hello")
				if got := readNotifyFolder(t, chB, 5*time.Second); got != "inbox" {
					t.Fatalf("B notification folder = %q, want inbox", got)
				}
			})
		}
		if descA.Notify {
			t.Run("B_to_A", func(t *testing.T) {
				chA := loginNotifyChannel(t, cA, alice, nil)
				cB.MustSubmitMail(t, bob, alice, "fed notify B->A", "hello")
				if got := readNotifyFolder(t, chA, 5*time.Second); got != "inbox" {
					t.Fatalf("A notification folder = %q, want inbox", got)
				}
			})
		}
	})

	// SPEC.md §13.4, §19.3: scan every instance's logs before stopping them.
	t.Run("LogAudit", func(t *testing.T) {
		auditor.AssertClean(t, "A_open", instA)
		auditor.AssertClean(t, "B_open", instB)
		auditor.AssertClean(t, "A_allowlist", instAllow)
		auditor.AssertClean(t, "C_open", instC)
		auditor.AssertClean(t, "A_off", instOff)
	})
}
