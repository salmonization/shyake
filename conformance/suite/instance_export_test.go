package suite

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

type exportSnapshot struct {
	acctA        *Account
	acctB        *Account
	destroyed    *Account
	remoteOK     *Account
	remoteFail   *Account
	idA          *shyake.Identity
	idB          *shyake.Identity
	inboxA       []MailboxEntry
	sentA        []MailboxEntry
	inboxB       []MailboxEntry
	sentB        []MailboxEntry
	envelopes    map[string][]byte
	blocksA      []string
	oldCursorA   string
	burnedEnvs   [][]byte
	largeMailID  shyake.MailID
	largeEnvRaw  []byte
	selfMailID   shyake.MailID
	exportBytes  []byte
	parsedExport *InstanceExport
}

func testInstanceDataExport(t *testing.T, env *instanceEnv) {
	// SPEC.md §16.3, §19.3: populate an instance, export, import into a new
	// empty data_dir on the same host, verify API state and re-export, then
	// test all 8 import rejection rules, non-empty data_dir, and smaller limits.
	port, err := AllocPort()
	if err != nil {
		t.Fatalf("AllocPort: %v", err)
	}
	host := LoopbackHost(port)

	peerOK := NewMockPeer()
	defer peerOK.Close()
	peerFail := NewMockPeer()
	defer peerFail.Close()

	snap, supported := populateAndExport(
		t, env.serverCmd, host, port, env.clientIP, peerOK, peerFail,
	)
	if !supported {
		t.Skip("server does not offer §16.3 instance data export (exit code 3)")
	}

	t.Run("RoundTrip", func(t *testing.T) {
		importAndVerify(
			t, env.serverCmd, host, port, env.clientIP,
			peerOK, snap, defaultMaxEnvelopeSize, 0,
		)
	})

	t.Run("ImportIgnoresSmallerLimits", func(t *testing.T) {
		// SPEC.md §16.3: import stores every envelope and entry even above the
		// destination instance's max_envelope_size or mailbox quota.
		importAndVerify(
			t, env.serverCmd, host, port, env.clientIP,
			peerOK, snap, defaultMaxEnvelopeSize, 1024,
		)
	})

	t.Run("RejectNonEmptyDataDir", func(t *testing.T) {
		testRejectNonEmptyDataDir(t, env.serverCmd, host, port, env.clientIP, snap)
	})

	t.Run("RejectionChecks", func(t *testing.T) {
		testExportRejectionChecks(t, env.serverCmd, host, port, env.clientIP, snap)
	})

	// SPEC.md §16.3 check 1: times inside endorsements and statements are not
	// bounded by 2^53 - 1, so an endorsement with not_before and not_after
	// above 2^53 - 1 MUST import cleanly.
	t.Run("EndorsementTimesAbove2_53", func(t *testing.T) {
		e, err := ParseInstanceExport(snap.exportBytes, host)
		if err != nil {
			t.Fatalf("ParseInstanceExport: %v", err)
		}
		nb := uint64(1) << 53
		na := nb + 3600
		endHigh, err := shyake.SignEndorsement(
			snap.acctA.Identity, snap.acctA.KEM.PublicKey(), nb, na,
		)
		if err != nil {
			t.Fatalf("SignEndorsement >2^53: %v", err)
		}
		replaced := false
		for i := range e.Accounts {
			if e.Accounts[i].Address == snap.acctA.Address {
				e.Accounts[i].Endorsement = endHigh.Marshal()
				replaced = true
				break
			}
		}
		if !replaced {
			t.Fatalf("account %s not found in export", snap.acctA.Address)
		}
		raw, err := e.Marshal()
		if err != nil {
			t.Fatalf("Marshal export: %v", err)
		}
		inPath := filepath.Join(t.TempDir(), "high-end.shyi")
		if err := os.WriteFile(inPath, raw, 0o600); err != nil {
			t.Fatalf("write import file: %v", err)
		}
		cfg := InstanceConfig{
			Host:            host,
			Port:            port,
			DataDir:         t.TempDir(),
			Registration:    "open",
			Federation:      "open",
			PowBits:         defaultPowBits,
			MaxEnvelopeSize: defaultMaxEnvelopeSize,
			DevAllowHosts:   []string{peerOK.Host},
		}
		code, out, actErr := RunAction(
			context.Background(), env.serverCmd, "import", inPath, cfg,
		)
		if actErr != nil || code != 0 {
			t.Fatalf("import failed: code=%d err=%v\noutput:\n%s", code, actErr, out)
		}
		inst, err := StartInstance(context.Background(), env.serverCmd, cfg)
		if err != nil {
			t.Fatalf("start imported instance: %v", err)
		}
		defer func() { _ = inst.Stop() }()

		cl := NewClient(inst.Host, defaultPowBits)
		cl.SetLocalIP(env.clientIP)
		got := fetchIdentity(t, cl, snap.acctA.Address)
		if !bytes.Equal(got.Endorsement.Marshal(), endHigh.Marshal()) {
			t.Fatal("imported endorsement above 2^53 does not match")
		}
	})

	peerCmd := os.Getenv(EnvPeer)
	if peerCmd != "" && peerCmd != env.serverCmd {
		t.Run("CrossImplementation", func(t *testing.T) {
			t.Run("ServerToPeer", func(t *testing.T) {
				crossPort, err := AllocPort()
				if err != nil {
					t.Fatalf("AllocPort: %v", err)
				}
				crossHost := LoopbackHost(crossPort)
				crossSnap, ok := populateAndExport(
					t, env.serverCmd, crossHost, crossPort,
					env.clientIP, peerOK, peerFail,
				)
				if !ok {
					t.Skip("SHYAKE_SUITE_SERVER does not offer §16.3 export")
				}
				if !importAndVerifyOrSkip(
					t, peerCmd, crossHost, crossPort, env.clientIP,
					peerOK, crossSnap, defaultMaxEnvelopeSize, 0,
				) {
					t.Skip("SHYAKE_SUITE_PEER does not offer §16.3 export")
				}
			})
			t.Run("PeerToServer", func(t *testing.T) {
				crossPort, err := AllocPort()
				if err != nil {
					t.Fatalf("AllocPort: %v", err)
				}
				crossHost := LoopbackHost(crossPort)
				crossSnap, ok := populateAndExport(
					t, peerCmd, crossHost, crossPort,
					env.clientIP, peerOK, peerFail,
				)
				if !ok {
					t.Skip("SHYAKE_SUITE_PEER does not offer §16.3 export")
				}
				importAndVerify(
					t, env.serverCmd, crossHost, crossPort, env.clientIP,
					peerOK, crossSnap, defaultMaxEnvelopeSize, 0,
				)
			})
		})
	}
}

func populateAndExport(
	t *testing.T,
	cmd, host string,
	port int,
	clientIP string,
	peerOK, peerFail *MockPeer,
) (*exportSnapshot, bool) {
	t.Helper()
	peerOK.ResetRecords()
	peerOK.SetRelayHandler(nil)
	peerOK.SetRelayBurnHandler(nil)
	peerFail.ResetRecords()
	peerFail.SetRelayHandler(nil)
	peerFail.SetRelayBurnHandler(nil)

	dataDir := t.TempDir()
	cfg := InstanceConfig{
		Host:            host,
		Port:            port,
		DataDir:         dataDir,
		Registration:    "open",
		Federation:      "open",
		PowBits:         defaultPowBits,
		MaxEnvelopeSize: 131072,
		DevAllowHosts:   []string{peerOK.Host, peerFail.Host},
	}

	inst, err := StartInstance(context.Background(), cmd, cfg)
	if err != nil {
		t.Fatalf("start source instance: %v", err)
	}
	stopped := false
	defer func() {
		if !stopped {
			_ = inst.Stop()
		}
	}()

	cl := NewClient(inst.Host, defaultPowBits)
	cl.SetLocalIP(clientIP)

	acctA := mustNewAccount(t, host, "")
	acctB := mustNewAccount(t, host, "")
	destroyed := mustNewAccount(t, host, "")
	remoteOK := mustNewAccount(t, peerOK.Host, "")
	remoteFail := mustNewAccount(t, peerFail.Host, "")
	peerOK.AddAccount(remoteOK)
	peerFail.AddAccount(remoteFail)

	cl.MustRegister(t, acctA, "")
	cl.MustRegister(t, acctB, "")
	cl.MustRegister(t, destroyed, "")

	// Identity replacement on acctA so statements and replaced_keys are populated.
	origID, origRec := acctA.Identity, acctA.Recovery
	now := NowUnix()
	newID, _ := shyake.NewSigningKey()
	newRec, _ := shyake.NewSigningKey()
	newKEM, _ := shyake.NewKEMKey()
	newEnd, err := shyake.SignEndorsement(newID, newKEM.PublicKey(), now-60, now+30*24*3600)
	if err != nil {
		t.Fatalf("SignEndorsement: %v", err)
	}
	repStmt, err := shyake.SignReplacement(
		acctA.Recovery, acctA.Address, acctA.Fingerprint(),
		newID.PublicKey(), newRec.PublicKey(), now,
	)
	if err != nil {
		t.Fatalf("SignReplacement: %v", err)
	}
	repRaw, _ := repStmt.Marshal()
	repBody, _ := json.Marshal(map[string]string{
		"statement":   shyake.EncodeBase64(repRaw),
		"endorsement": shyake.EncodeBase64(newEnd.Marshal()),
	})
	respRep, err := cl.DoSigned(
		context.Background(), http.MethodPost,
		"accounts/"+acctA.Address.String()+"/replacement",
		acctA, shyake.KeyRecovery, 0, "", repBody,
	)
	if err != nil {
		t.Fatalf("POST replacement: %v", err)
	}
	respRep.AssertStatus(t, http.StatusOK)
	acctA.Identity = newID
	acctA.Recovery = newRec
	acctA.KEM = newKEM
	acctA.Endorsement = newEnd

	// SPEC.md §9.5.12, §16.3: attach 4 links (each with an 8192-byte
	// openpgp_signature, mixing old and current identities) in an unsorted
	// order across text, fingerprint, and identity_key so GET, export, and
	// import must preserve the request and export order.
	acctALinks := []shyake.Link{
		mustBuildLink(
			t, acctA.Address, acctA.Identity, acctA.Recovery,
			32, shyake.MaxOpenPGPSignatureLen, 0xf0,
		),
		mustBuildLink(
			t, acctA.Address, acctA.Identity, acctA.Recovery,
			20, shyake.MaxOpenPGPSignatureLen, 0x20,
		),
		mustBuildLink(
			t, acctA.Address, origID, origRec,
			20, shyake.MaxOpenPGPSignatureLen, 0xd0,
		),
		mustBuildLink(
			t, acctA.Address, acctA.Identity, acctA.Recovery,
			32, shyake.MaxOpenPGPSignatureLen, 0x60,
		),
	}
	putLinks(t, cl, acctA, acctALinks).AssertStatus(t, http.StatusOK)

	// SPEC.md §9.5.12: store a link on the account to be destroyed, then
	// destroy it and check that the link never appears in the export.
	destroyedLink := mustBuildLink(
		t, destroyed.Address, destroyed.Identity, destroyed.Recovery, 20, 128, 85,
	)
	putLinks(t, cl, destroyed, []shyake.Link{destroyedLink}).AssertStatus(t, http.StatusOK)

	// Destroy one account.
	respDel, err := cl.DoSigned(
		context.Background(), http.MethodDelete,
		"accounts/"+destroyed.Address.String(),
		destroyed, shyake.KeyRecovery, 0, "", nil,
	)
	if err != nil {
		t.Fatalf("DELETE destroyed: %v", err)
	}
	respDel.AssertStatus(t, http.StatusOK)

	// Store local mails (including one > 65536 bytes for smaller-limit import
	// test) and a remote mail to peerOK.
	envelopes := make(map[string][]byte)
	raw1, id1 := cl.MustSubmitMail(t, acctB, acctA, "local 1", "hello one")
	envelopes[id1.String()] = raw1

	largeBody := strings.Repeat("L", 64000)
	rawLarge, idLarge := cl.MustSubmitMail(t, acctB, acctA, "local large", largeBody)
	if len(rawLarge) <= defaultMaxEnvelopeSize {
		t.Fatalf(
			"expected large envelope > %d bytes, got %d",
			defaultMaxEnvelopeSize, len(rawLarge),
		)
	}
	envelopes[idLarge.String()] = rawLarge

	rawRemote, idRemote := cl.MustSubmitMail(t, acctA, remoteOK, "remote mail", "to mock peer")
	envelopes[idRemote.String()] = rawRemote

	rawSelf, idSelf := cl.MustSubmitMail(t, acctA, acctA, "note to self", "self mail body")
	envelopes[idSelf.String()] = rawSelf

	// Blocks: one by address, one by host.
	for _, target := range []string{remoteOK.Address.String(), "eee.coffee"} {
		respBlk, err := cl.DoSigned(
			context.Background(), http.MethodPut,
			"blocks/"+target, acctA, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("PUT block %s: %v", target, err)
		}
		respBlk.AssertStatus(t, http.StatusOK)
	}

	// Three burn records covering relay=0 (local), relay=2 (done), relay=1 (failed).
	postBurn := func(actor *Account, mailID shyake.MailID, wantRelay string) {
		stmt, err := shyake.SignBurn(actor.Identity, mailID, actor.Address, NowUnix())
		if err != nil {
			t.Fatalf("SignBurn: %v", err)
		}
		stmtRaw, _ := stmt.Marshal()
		stmtB64 := shyake.EncodeBase64(stmtRaw)
		body, _ := json.Marshal(map[string]string{"statement": stmtB64})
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
		if out.Relay != wantRelay {
			t.Fatalf("burn relay = %q, want %q", out.Relay, wantRelay)
		}
	}

	rawBurn0, idBurn0 := cl.MustSubmitMail(t, acctB, acctA, "burn local", "0")
	postBurn(acctA, idBurn0, "none")

	rawBurn2, idBurn2 := cl.MustSubmitMail(t, acctA, remoteOK, "burn done", "2")
	postBurn(acctA, idBurn2, "done")

	rawBurn1, idBurn1 := cl.MustSubmitMail(t, acctA, remoteFail, "burn failed", "1")
	peerFail.SetRelayBurnHandler(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusForbidden, "federation_refused", "refused")
	})
	postBurn(acctA, idBurn1, "failed")

	// Capture pre-export API snapshot.
	idA := fetchIdentity(t, cl, acctA.Address)
	idB := fetchIdentity(t, cl, acctB.Address)
	inboxAList := fetchMailboxList(t, cl, acctA, "inbox")
	sentAList := fetchMailboxList(t, cl, acctA, "sent")
	inboxBList := fetchMailboxList(t, cl, acctB, "inbox")
	sentBList := fetchMailboxList(t, cl, acctB, "sent")
	blocksA := fetchBlocks(t, cl, acctA)

	if err := inst.Stop(); err != nil {
		t.Fatalf("stop source instance: %v", err)
	}
	stopped = true

	exportPath := filepath.Join(t.TempDir(), "export1.shyi")
	code, out, actErr := RunAction(context.Background(), cmd, "export", exportPath, cfg)
	if code == ExitUnsupported {
		return nil, false
	}
	if actErr != nil || code != 0 {
		t.Fatalf("export failed: code=%d err=%v\noutput:\n%s", code, actErr, out)
	}
	rawExport, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatalf("read export file: %v", err)
	}
	parsed, err := ParseInstanceExport(rawExport, host)
	if err != nil {
		t.Fatalf("ParseInstanceExport: %v", err)
	}

	if bytes.Contains(rawExport, destroyedLink.Text) ||
		bytes.Contains(rawExport, destroyedLink.Signature) {
		t.Fatal("export contains link bytes of destroyed account")
	}
	foundAcctALinks := false
	for _, a := range parsed.Accounts {
		if a.Address == acctA.Address {
			assertLinksEqual(t, a.Links, acctALinks)
			foundAcctALinks = true
		}
	}
	if !foundAcctALinks {
		t.Fatalf("export missing account %s", acctA.Address)
	}

	// Verify the export contains all expected kinds and all three burn relay states.
	seenRelays := make(map[uint8]bool)
	for _, br := range parsed.Burns {
		seenRelays[br.Relay] = true
	}
	wantRelays := []uint8{
		ExportBurnRelayNone,
		ExportBurnRelayFailed,
		ExportBurnRelayDone,
	}
	for _, wantR := range wantRelays {
		if !seenRelays[wantR] {
			t.Fatalf(
				"export missing burn record with relay=%d; burns=%+v",
				wantR, parsed.Burns,
			)
		}
	}

	return &exportSnapshot{
		acctA:        acctA,
		acctB:        acctB,
		destroyed:    destroyed,
		remoteOK:     remoteOK,
		remoteFail:   remoteFail,
		idA:          idA,
		idB:          idB,
		inboxA:       inboxAList.Entries,
		sentA:        sentAList.Entries,
		inboxB:       inboxBList.Entries,
		sentB:        sentBList.Entries,
		envelopes:    envelopes,
		blocksA:      blocksA,
		oldCursorA:   inboxAList.Cursor,
		burnedEnvs:   [][]byte{rawBurn0, rawBurn2, rawBurn1},
		largeMailID:  idLarge,
		largeEnvRaw:  rawLarge,
		selfMailID:   idSelf,
		exportBytes:  rawExport,
		parsedExport: parsed,
	}, true
}

func importAndVerify(
	t *testing.T,
	cmd, host string,
	port int,
	clientIP string,
	peerOK *MockPeer,
	snap *exportSnapshot,
	maxEnvSize, maxMailboxBytes int,
) {
	t.Helper()
	if !importAndVerifyOrSkip(
		t, cmd, host, port, clientIP, peerOK, snap, maxEnvSize, maxMailboxBytes,
	) {
		t.Fatalf("unexpected ExitUnsupported during import")
	}
}

func importAndVerifyOrSkip(
	t *testing.T,
	cmd, host string,
	port int,
	clientIP string,
	peerOK *MockPeer,
	snap *exportSnapshot,
	maxEnvSize, maxMailboxBytes int,
) bool {
	t.Helper()
	workDir := t.TempDir()
	inPath := filepath.Join(workDir, "in.shyi")
	if err := os.WriteFile(inPath, snap.exportBytes, 0o600); err != nil {
		t.Fatalf("write import file: %v", err)
	}
	dataDir := t.TempDir()
	cfg := InstanceConfig{
		Host:            host,
		Port:            port,
		DataDir:         dataDir,
		Registration:    "open",
		Federation:      "open",
		PowBits:         defaultPowBits,
		MaxEnvelopeSize: maxEnvSize,
		DevAllowHosts:   []string{peerOK.Host},
		MaxMailboxBytes: maxMailboxBytes,
	}

	code, out, actErr := RunAction(context.Background(), cmd, "import", inPath, cfg)
	if code == ExitUnsupported {
		return false
	}
	if actErr != nil || code != 0 {
		t.Fatalf("import failed: code=%d err=%v\noutput:\n%s", code, actErr, out)
	}

	inst, err := StartInstance(context.Background(), cmd, cfg)
	if err != nil {
		t.Fatalf("start imported instance: %v", err)
	}
	stopped := false
	defer func() {
		if !stopped {
			_ = inst.Stop()
		}
	}()

	cl := NewClient(inst.Host, defaultPowBits)
	cl.SetLocalIP(clientIP)

	// Compare identities.
	assertIdentityEqual(t, fetchIdentity(t, cl, snap.acctA.Address), snap.idA)
	assertIdentityEqual(t, fetchIdentity(t, cl, snap.acctB.Address), snap.idB)

	// Compare mailbox lists (Mail ID, received_at, folder, order).
	gotInboxA := fetchMailboxList(t, cl, snap.acctA, "inbox").Entries
	gotSentA := fetchMailboxList(t, cl, snap.acctA, "sent").Entries
	gotInboxB := fetchMailboxList(t, cl, snap.acctB, "inbox").Entries
	gotSentB := fetchMailboxList(t, cl, snap.acctB, "sent").Entries
	assertEntriesEqual(t, "acctA inbox", gotInboxA, snap.inboxA)
	assertEntriesEqual(t, "acctA sent", gotSentA, snap.sentA)
	assertEntriesEqual(t, "acctB inbox", gotInboxB, snap.inboxB)
	assertEntriesEqual(t, "acctB sent", gotSentB, snap.sentB)

	// SPEC.md §16.3 check 5: mail to oneself appears in both folders with the
	// same received_at, matching GET mail/<mail_id>.
	selfInbox, okInbox := findMailboxEntry(gotInboxA, snap.selfMailID.String())
	selfSent, okSent := findMailboxEntry(gotSentA, snap.selfMailID.String())
	if !okInbox || !okSent {
		t.Fatalf(
			"self-mail %s missing after import (inbox=%v, sent=%v)",
			snap.selfMailID, okInbox, okSent,
		)
	}
	if selfInbox.ReceivedAt != selfSent.ReceivedAt {
		t.Fatalf(
			"self-mail %s received_at differs between inbox (%d) and sent (%d)",
			snap.selfMailID, selfInbox.ReceivedAt, selfSent.ReceivedAt,
		)
	}
	selfReceivedAt := selfInbox.ReceivedAt

	// Compare fetched envelopes byte-for-byte.
	for idStr, wantRaw := range snap.envelopes {
		owner := snap.acctA
		resp, err := cl.DoSigned(
			context.Background(), http.MethodGet, "mail/"+idStr,
			owner, shyake.KeyIdentity, 0, "", nil,
		)
		if err != nil {
			t.Fatalf("GET mail/%s: %v", idStr, err)
		}
		resp.AssertStatus(t, http.StatusOK)
		var got MailGetResponse
		resp.DecodeJSON(t, &got)
		gotRaw, err := shyake.DecodeBase64(got.Envelope)
		if err != nil {
			t.Fatalf("DecodeBase64 envelope %s: %v", idStr, err)
		}
		if !bytes.Equal(gotRaw, wantRaw) {
			t.Fatalf("envelope %s bytes differ after import", idStr)
		}
		if idStr == snap.selfMailID.String() {
			gotFolders := slices.Clone(got.Folders)
			slices.Sort(gotFolders)
			if !slices.Equal(gotFolders, []string{"inbox", "sent"}) {
				t.Fatalf(
					"self-mail %s folders = %v, want [inbox sent]",
					idStr, gotFolders,
				)
			}
			if got.ReceivedAt != selfReceivedAt {
				t.Fatalf(
					"GET mail/%s received_at = %d, want %d",
					idStr, got.ReceivedAt, selfReceivedAt,
				)
			}
		}
	}

	// Compare blocks.
	gotBlocks := fetchBlocks(t, cl, snap.acctA)
	slices.Sort(gotBlocks)
	wantBlocks := slices.Clone(snap.blocksA)
	slices.Sort(wantBlocks)
	if !slices.Equal(gotBlocks, wantBlocks) {
		t.Fatalf("blocks = %v, want %v", gotBlocks, wantBlocks)
	}

	// Burned mails still answer 410 burned.
	for i, rawEnv := range snap.burnedEnvs {
		sender := snap.acctA
		if i == 0 {
			sender = snap.acctB
		}
		respBurn := cl.SubmitEnvelope(t, sender, rawEnv, cl.PowBits)
		respBurn.AssertError(t, http.StatusGone, "burned")
	}

	// Destroyed address answers 410 account_destroyed and cannot be re-registered.
	respDest, err := cl.DoRaw(
		context.Background(), http.MethodGet,
		"accounts/"+snap.destroyed.Address.String(), cl.Host, nil, nil,
	)
	if err != nil {
		t.Fatalf("GET destroyed account after import: %v", err)
	}
	respDest.AssertError(t, http.StatusGone, "account_destroyed")
	rereg := mustNewAccount(t, host, snap.destroyed.Address.Local())
	cl.Register(t, rereg, "").AssertError(t, http.StatusConflict, "address_taken")

	// Pre-import cursor is invalid (SPEC.md §16.3, §9.5.8 -> 400 bad_request).
	respCur, err := cl.DoSigned(
		context.Background(), http.MethodGet,
		"mail?folder=inbox&after="+snap.oldCursorA,
		snap.acctA, shyake.KeyIdentity, 0, "", nil,
	)
	if err != nil {
		t.Fatalf("GET mail with pre-import cursor: %v", err)
	}
	respCur.AssertError(t, http.StatusBadRequest, "bad_request")

	// Stop and re-export; compare with first export ignoring exported_at.
	if err := inst.Stop(); err != nil {
		t.Fatalf("stop imported instance: %v", err)
	}
	stopped = true

	reExportPath := filepath.Join(workDir, "export2.shyi")
	code2, out2, err2 := RunAction(context.Background(), cmd, "export", reExportPath, cfg)
	if err2 != nil || code2 != 0 {
		t.Fatalf("re-export failed: code=%d err=%v\noutput:\n%s", code2, err2, out2)
	}
	reRaw, err := os.ReadFile(reExportPath)
	if err != nil {
		t.Fatalf("read re-export: %v", err)
	}
	reParsed, err := ParseInstanceExport(reRaw, host)
	if err != nil {
		t.Fatalf("ParseInstanceExport (re-export): %v", err)
	}
	if err := CompareInstanceExports(snap.parsedExport, reParsed); err != nil {
		t.Fatalf("re-export differs from original export: %v", err)
	}
	var reInboxAt, reSentAt uint64
	var sawReInbox, sawReSent bool
	for _, ent := range reParsed.Entries {
		if ent.Address != snap.acctA.Address || ent.MailID != snap.selfMailID {
			continue
		}
		if ent.Folder == ExportFolderInbox {
			reInboxAt, sawReInbox = ent.ReceivedAt, true
		}
		if ent.Folder == ExportFolderSent {
			reSentAt, sawReSent = ent.ReceivedAt, true
		}
	}
	if !sawReInbox || !sawReSent || reInboxAt != reSentAt || reInboxAt != selfReceivedAt {
		t.Fatalf(
			"re-export self-mail received_at: inbox=(%v,%d) sent=(%v,%d) want %d",
			sawReInbox, reInboxAt, sawReSent, reSentAt, selfReceivedAt,
		)
	}
	return true
}

func testRejectNonEmptyDataDir(
	t *testing.T,
	cmd, host string,
	port int,
	clientIP string,
	snap *exportSnapshot,
) {
	t.Helper()
	dataDir := t.TempDir()
	cfg := InstanceConfig{
		Host:            host,
		Port:            port,
		DataDir:         dataDir,
		Registration:    "open",
		Federation:      "open",
		PowBits:         defaultPowBits,
		MaxEnvelopeSize: defaultMaxEnvelopeSize,
	}

	inst1, err := StartInstance(context.Background(), cmd, cfg)
	if err != nil {
		t.Fatalf("start non-empty instance: %v", err)
	}
	cl1 := NewClient(inst1.Host, defaultPowBits)
	cl1.SetLocalIP(clientIP)
	existing := mustNewAccount(t, host, "")
	cl1.MustRegister(t, existing, "")
	if err := inst1.Stop(); err != nil {
		t.Fatalf("stop non-empty instance: %v", err)
	}

	inPath := filepath.Join(t.TempDir(), "in.shyi")
	if err := os.WriteFile(inPath, snap.exportBytes, 0o600); err != nil {
		t.Fatalf("write export: %v", err)
	}
	code, out, _ := RunAction(context.Background(), cmd, "import", inPath, cfg)
	if code == 0 || code == ExitUnsupported {
		t.Fatalf(
			"import into non-empty data_dir: code=%d, want non-zero (not 3)\nout:\n%s",
			code, out,
		)
	}

	inst2, err := StartInstance(context.Background(), cmd, cfg)
	if err != nil {
		t.Fatalf("restart non-empty instance: %v", err)
	}
	defer func() { _ = inst2.Stop() }()

	cl2 := NewClient(inst2.Host, defaultPowBits)
	cl2.SetLocalIP(clientIP)
	fetchIdentity(t, cl2, existing.Address)

	respMissing, err := cl2.DoRaw(
		context.Background(), http.MethodGet,
		"accounts/"+snap.acctA.Address.String(), cl2.Host, nil, nil,
	)
	if err != nil {
		t.Fatalf("GET snap.acctA: %v", err)
	}
	respMissing.AssertError(t, http.StatusNotFound, "account_not_found")
}

func testExportRejectionChecks(
	t *testing.T,
	cmd, host string,
	port int,
	clientIP string,
	snap *exportSnapshot,
) {
	t.Helper()
	cloneBase := func(t *testing.T) *InstanceExport {
		t.Helper()
		p, err := ParseInstanceExport(snap.exportBytes, host)
		if err != nil {
			t.Fatalf("re-parse valid export: %v", err)
		}
		return p
	}
	mustMarshal := func(t *testing.T, e *InstanceExport) []byte {
		t.Helper()
		raw, err := e.Marshal()
		if err != nil {
			t.Fatalf("Marshal mutated export: %v", err)
		}
		return raw
	}
	assertRejected := func(t *testing.T, raw []byte) {
		t.Helper()
		inPath := filepath.Join(t.TempDir(), "bad.shyi")
		if err := os.WriteFile(inPath, raw, 0o600); err != nil {
			t.Fatalf("write bad export: %v", err)
		}
		dataDir := t.TempDir()
		cfg := InstanceConfig{
			Host:            host,
			Port:            port,
			DataDir:         dataDir,
			Registration:    "open",
			Federation:      "open",
			PowBits:         defaultPowBits,
			MaxEnvelopeSize: 131072,
		}
		code, out, _ := RunAction(context.Background(), cmd, "import", inPath, cfg)
		if code == 0 || code == ExitUnsupported {
			t.Fatalf("expected import rejection, got code=%d\noutput:\n%s", code, out)
		}
		// SPEC.md §16.3: after a failed import, the instance MUST stay empty.
		inst, err := StartInstance(context.Background(), cmd, cfg)
		if err != nil {
			t.Fatalf("start instance after rejected import: %v", err)
		}
		defer func() { _ = inst.Stop() }()
		cl := NewClient(inst.Host, defaultPowBits)
		cl.SetLocalIP(clientIP)
		for _, addr := range []shyake.Address{
			snap.acctA.Address,
			snap.acctB.Address,
			snap.destroyed.Address,
		} {
			resp, err := cl.DoRaw(
				context.Background(), http.MethodGet,
				"accounts/"+addr.String(), cl.Host, nil, nil,
			)
			if err != nil {
				t.Fatalf("GET accounts/%s after failed import: %v", addr, err)
			}
			resp.AssertError(t, http.StatusNotFound, "account_not_found")
		}
	}

	// Check 1: wrong header host.
	t.Run("Check1_WrongHeaderHost", func(t *testing.T) {
		e := cloneBase(t)
		e.Host = "other.example"
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 1: account address has wrong host.
	t.Run("Check1_AccountWrongHost", func(t *testing.T) {
		e := cloneBase(t)
		foreign := mustNewAccount(t, "other.example", "")
		e.Accounts = append(e.Accounts, ExportAccount{
			Address:     foreign.Address,
			IdentityKey: foreign.Identity.PublicKey(),
			RecoveryKey: foreign.Recovery.PublicKey(),
			Endorsement: foreign.Endorsement.Marshal(),
		})
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 1: malformed binary object inside envelope record.
	t.Run("Check1_MalformedEnvelope", func(t *testing.T) {
		e := cloneBase(t)
		e.Envelopes[0].Raw = []byte("not-a-valid-envelope")
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 1: envelope created_at is 2^53 (above 2^53 - 1, SPEC.md §16.3).
	t.Run("Check1_EnvelopeCreatedAtTooLarge", func(t *testing.T) {
		e := cloneBase(t)
		rawEnv, err := CraftEnvelope(
			snap.acctA.Identity, snap.acctA.Address, snap.acctB.Address,
			uint64(1)<<53, DummyKeySlot(), DummyKeySlot(),
			CraftValidPaddedSealedContent(1024),
		)
		if err != nil {
			t.Fatalf("CraftEnvelope created_at=2^53: %v", err)
		}
		mailID := shyake.MailIDOf(rawEnv)
		now := NowUnix()
		e.Envelopes = append(e.Envelopes, ExportEnvelope{
			MailID: mailID,
			Raw:    rawEnv,
		})
		e.Entries = append(
			e.Entries,
			ExportEntry{
				Address:    snap.acctA.Address,
				Folder:     ExportFolderSent,
				MailID:     mailID,
				ReceivedAt: now,
			},
			ExportEntry{
				Address:    snap.acctB.Address,
				Folder:     ExportFolderInbox,
				MailID:     mailID,
				ReceivedAt: now,
			},
		)
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 2: duplicate address in kind 1.
	t.Run("Check2_DuplicateAccount", func(t *testing.T) {
		e := cloneBase(t)
		e.Accounts = append(e.Accounts, e.Accounts[0])
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 2: address appears in both kind 1 and kind 2.
	t.Run("Check2_AccountAndDestroyedOverlap", func(t *testing.T) {
		e := cloneBase(t)
		e.Destroyed = append(e.Destroyed, e.Accounts[0].Address)
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 3: account endorsement signed by wrong key.
	t.Run("Check3_BadEndorsementSig", func(t *testing.T) {
		e := cloneBase(t)
		other := mustNewAccount(t, host, "")
		e.Accounts[0].Endorsement = other.Endorsement.Marshal()
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 3: account endorsement validity exceeds 90 days (SPEC.md §6.4, §16.3).
	t.Run("Check3_EndorsementValidityTooLong", func(t *testing.T) {
		e := cloneBase(t)
		now := NowUnix()
		rawTooLong, err := CraftEndorsement(
			snap.acctA.Identity, snap.acctA.KEM.PublicKey(),
			now, now+shyake.MaxValidity+1,
		)
		if err != nil {
			t.Fatalf("CraftEndorsement too long: %v", err)
		}
		replaced := false
		for i := range e.Accounts {
			if e.Accounts[i].Address == snap.acctA.Address {
				e.Accounts[i].Endorsement = rawTooLong
				replaced = true
				break
			}
		}
		if !replaced {
			t.Fatalf("account %s not found in export", snap.acctA.Address)
		}
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 3: replaced_keys length does not match statements length.
	t.Run("Check3_ReplacedKeysMismatch", func(t *testing.T) {
		e := cloneBase(t)
		for i := range e.Accounts {
			if len(e.Accounts[i].Statements) > 0 {
				e.Accounts[i].ReplacedKeys = nil
				break
			}
		}
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 3: identity_key repeated in replaced_keys.
	t.Run("Check3_RepeatedIdentityKey", func(t *testing.T) {
		e := cloneBase(t)
		for i := range e.Accounts {
			if len(e.Accounts[i].ReplacedKeys) > 0 {
				e.Accounts[i].ReplacedKeys[0] = e.Accounts[i].IdentityKey
				break
			}
		}
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 3: link fingerprint does not belong to the account
	// (SPEC.md §16.3 check 3, §9.5.12).
	t.Run("Check3_LinkBadFingerprint", func(t *testing.T) {
		e := cloneBase(t)
		badLink := mustBuildLink(
			t, snap.acctA.Address, snap.acctB.Identity, snap.acctB.Recovery,
			20, 64, 91,
		)
		replaced := false
		for i := range e.Accounts {
			if e.Accounts[i].Address == snap.acctA.Address {
				e.Accounts[i].Links = []shyake.Link{badLink}
				replaced = true
				break
			}
		}
		if !replaced {
			t.Fatalf("account %s not found in export", snap.acctA.Address)
		}
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 3: link text fingerprint does not match the link's keys
	// (SPEC.md §16.3 check 3, §8.7 check 2).
	t.Run("Check3_LinkKeysFingerprintMismatch", func(t *testing.T) {
		e := cloneBase(t)
		replaced := false
		for i := range e.Accounts {
			if e.Accounts[i].Address == snap.acctA.Address &&
				len(e.Accounts[i].Links) > 0 {
				e.Accounts[i].Links[0].RecoveryKey = snap.acctB.Recovery.PublicKey()
				replaced = true
				break
			}
		}
		if !replaced {
			t.Fatalf("account %s links not found in export", snap.acctA.Address)
		}
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 3: account has more than 4 links (SPEC.md §16.3 check 3).
	t.Run("Check3_TooManyLinks", func(t *testing.T) {
		e := cloneBase(t)
		extra := mustBuildLink(
			t, snap.acctA.Address, snap.acctA.Identity, snap.acctA.Recovery,
			20, 64, 92,
		)
		replaced := false
		for i := range e.Accounts {
			if e.Accounts[i].Address == snap.acctA.Address {
				e.Accounts[i].Links = append(e.Accounts[i].Links, extra)
				replaced = true
				break
			}
		}
		if !replaced {
			t.Fatalf("account %s not found in export", snap.acctA.Address)
		}
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 4: duplicate envelope with same Mail ID.
	t.Run("Check4_DuplicateEnvelope", func(t *testing.T) {
		e := cloneBase(t)
		e.Envelopes = append(e.Envelopes, e.Envelopes[0])
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 4: orphan envelope with no entry referencing it.
	t.Run("Check4_OrphanEnvelope", func(t *testing.T) {
		e := cloneBase(t)
		orphanRaw, orphanID := SealMail(t, snap.acctB, snap.acctA, 0, "orphan", "none")
		e.Envelopes = append(e.Envelopes, ExportEnvelope{MailID: orphanID, Raw: orphanRaw})
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 5: entry names an account not in the export.
	t.Run("Check5_EntryUnknownAccount", func(t *testing.T) {
		e := cloneBase(t)
		ghost := mustNewAccount(t, host, "")
		e.Entries = append(e.Entries, ExportEntry{
			Address:    ghost.Address,
			Folder:     ExportFolderInbox,
			MailID:     e.Envelopes[0].MailID,
			ReceivedAt: NowUnix(),
		})
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 5: entry names an envelope not in kind 3.
	t.Run("Check5_EntryUnknownEnvelope", func(t *testing.T) {
		e := cloneBase(t)
		var missingID shyake.MailID
		missingID[0] = 0xee
		e.Entries = append(e.Entries, ExportEntry{
			Address:    snap.acctA.Address,
			Folder:     ExportFolderInbox,
			MailID:     missingID,
			ReceivedAt: NowUnix(),
		})
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 5: inbox entry where account is sender rather than recipient.
	t.Run("Check5_EntryWrongFolderParty", func(t *testing.T) {
		e := cloneBase(t)
		e.Entries = append(e.Entries, ExportEntry{
			Address:    snap.acctB.Address,
			Folder:     ExportFolderInbox,
			MailID:     snap.largeMailID,
			ReceivedAt: NowUnix(),
		})
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 5: duplicate entry.
	t.Run("Check5_DuplicateEntry", func(t *testing.T) {
		e := cloneBase(t)
		e.Entries = append(e.Entries, e.Entries[0])
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 5: mail to oneself with different received_at in inbox and sent
	// (SPEC.md §16.3 check 5).
	t.Run("Check5_SelfMailDifferentReceivedAt", func(t *testing.T) {
		e := cloneBase(t)
		mutated := false
		for i := range e.Entries {
			if e.Entries[i].Address == snap.acctA.Address &&
				e.Entries[i].MailID == snap.selfMailID &&
				e.Entries[i].Folder == ExportFolderSent {
				e.Entries[i].ReceivedAt++
				mutated = true
				break
			}
		}
		if !mutated {
			t.Fatalf("self-mail %s sent entry not found in export", snap.selfMailID)
		}
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 6: block names an unknown account.
	t.Run("Check6_BlockUnknownAccount", func(t *testing.T) {
		e := cloneBase(t)
		ghost := mustNewAccount(t, host, "")
		e.Blocks = append(e.Blocks, ExportBlock{
			Address: ghost.Address,
			Target:  "eee.coffee",
		})
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 6: duplicate block.
	t.Run("Check6_DuplicateBlock", func(t *testing.T) {
		e := cloneBase(t)
		e.Blocks = append(e.Blocks, e.Blocks[0])
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 7: duplicate burn record.
	t.Run("Check7_DuplicateBurnRecord", func(t *testing.T) {
		e := cloneBase(t)
		e.Burns = append(e.Burns, e.Burns[0])
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 7: burn record Mail ID collides with stored envelope.
	t.Run("Check7_BurnConflictsWithEnvelope", func(t *testing.T) {
		e := cloneBase(t)
		e.Burns = append(e.Burns, ExportBurn{
			MailID:    snap.largeMailID,
			Sender:    snap.acctB.Address,
			Recipient: snap.acctA.Address,
			CreatedAt: NowUnix(),
			BurnedAt:  NowUnix(),
			Relay:     ExportBurnRelayNone,
		})
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 7: burn record with neither sender nor recipient on this host.
	t.Run("Check7_BurnWrongHost", func(t *testing.T) {
		e := cloneBase(t)
		var id shyake.MailID
		id[0] = 0x7c
		f1 := mustNewAccount(t, "other1.example", "")
		f2 := mustNewAccount(t, "other2.example", "")
		e.Burns = append(e.Burns, ExportBurn{
			MailID:    id,
			Sender:    f1.Address,
			Recipient: f2.Address,
			CreatedAt: NowUnix(),
			BurnedAt:  NowUnix(),
			Relay:     ExportBurnRelayNone,
		})
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 7: burn statement actor is neither sender nor recipient.
	t.Run("Check7_BurnStatementWrongActor", func(t *testing.T) {
		e := cloneBase(t)
		for i := range e.Burns {
			if e.Burns[i].HasStatement {
				third := mustNewAccount(t, host, "")
				badStmt, err := shyake.SignBurn(
					third.Identity, e.Burns[i].MailID, third.Address, NowUnix(),
				)
				if err != nil {
					t.Fatalf("SignBurn: %v", err)
				}
				rawStmt, _ := badStmt.Marshal()
				e.Burns[i].Statement = rawStmt
				break
			}
		}
		assertRejected(t, mustMarshal(t, e))
	})

	// Check 8: wrong end record count.
	t.Run("Check8_WrongEndRecordCount", func(t *testing.T) {
		e := cloneBase(t)
		recs, err := e.RawRecords()
		if err != nil {
			t.Fatalf("RawRecords: %v", err)
		}
		badCount := uint64(len(recs) + 1)
		raw, err := MarshalRawExport(
			e.Host, e.ExportedAt, recs, &EndRecordOverride{Records: &badCount},
		)
		if err != nil {
			t.Fatalf("MarshalRawExport: %v", err)
		}
		assertRejected(t, raw)
	})

	// Check 8: wrong end record hash.
	t.Run("Check8_WrongEndHash", func(t *testing.T) {
		e := cloneBase(t)
		recs, err := e.RawRecords()
		if err != nil {
			t.Fatalf("RawRecords: %v", err)
		}
		badHash := e.EndHash
		badHash[0] ^= 0xff
		raw, err := MarshalRawExport(
			e.Host, e.ExportedAt, recs, &EndRecordOverride{Hash: &badHash},
		)
		if err != nil {
			t.Fatalf("MarshalRawExport: %v", err)
		}
		assertRejected(t, raw)
	})

	// Check 8 / framing: trailing byte after end record.
	t.Run("Check8_TrailingBytesAfterEnd", func(t *testing.T) {
		raw := append(bytes.Clone(snap.exportBytes), 0x00)
		assertRejected(t, raw)
	})
}

func fetchIdentity(t *testing.T, cl *Client, addr shyake.Address) *shyake.Identity {
	t.Helper()
	resp, err := cl.DoRaw(
		context.Background(), http.MethodGet,
		"accounts/"+addr.String(), cl.Host, nil, nil,
	)
	if err != nil {
		t.Fatalf("GET accounts/%s: %v", addr, err)
	}
	resp.AssertStatus(t, http.StatusOK)
	id, err := shyake.ParseIdentity(resp.Body, addr)
	if err != nil {
		t.Fatalf("ParseIdentity(%s): %v", addr, err)
	}
	return id
}

func fetchMailboxList(t *testing.T, cl *Client, acct *Account, folder string) MailboxListResponse {
	t.Helper()
	resp, err := cl.DoSigned(
		context.Background(), http.MethodGet,
		"mail?folder="+folder, acct, shyake.KeyIdentity, 0, "", nil,
	)
	if err != nil {
		t.Fatalf("GET mail?folder=%s: %v", folder, err)
	}
	resp.AssertStatus(t, http.StatusOK)
	var out MailboxListResponse
	resp.DecodeJSON(t, &out)
	return out
}

func fetchBlocks(t *testing.T, cl *Client, acct *Account) []string {
	t.Helper()
	resp, err := cl.DoSigned(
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

func assertIdentityEqual(t *testing.T, got, want *shyake.Identity) {
	t.Helper()
	if got.Address != want.Address ||
		got.IdentityKey != want.IdentityKey ||
		got.RecoveryKey != want.RecoveryKey ||
		!bytes.Equal(got.Endorsement.Marshal(), want.Endorsement.Marshal()) ||
		len(got.Replacements) != len(want.Replacements) {
		t.Fatalf("identity mismatch for %s:\ngot:  %+v\nwant: %+v", want.Address, got, want)
	}
	for i := range want.Replacements {
		gRaw, gErr := got.Replacements[i].Marshal()
		wRaw, wErr := want.Replacements[i].Marshal()
		if gErr != nil || wErr != nil || !bytes.Equal(gRaw, wRaw) {
			t.Fatalf("replacement[%d] mismatch for %s", i, want.Address)
		}
	}
	assertLinksEqual(t, got.Links, want.Links)
}

func assertEntriesEqual(t *testing.T, label string, got, want []MailboxEntry) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: count = %d, want %d", label, len(got), len(want))
	}
	for i := range want {
		if got[i].MailID != want[i].MailID ||
			got[i].Sender != want[i].Sender ||
			got[i].Recipient != want[i].Recipient ||
			got[i].CreatedAt != want[i].CreatedAt ||
			got[i].ReceivedAt != want[i].ReceivedAt ||
			got[i].Size != want[i].Size {
			t.Fatalf("%s[%d] = %+v, want %+v", label, i, got[i], want[i])
		}
	}
}

func findMailboxEntry(entries []MailboxEntry, mailID string) (MailboxEntry, bool) {
	for _, e := range entries {
		if e.MailID == mailID {
			return e, true
		}
	}
	return MailboxEntry{}, false
}
