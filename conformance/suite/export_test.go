package suite

import (
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

func buildSampleExport(t *testing.T, host string) *InstanceExport {
	t.Helper()
	now := NowUnix()

	acct1 := mustNewNamedAccount(t, host, "salmon")
	acct2 := mustNewNamedAccount(t, host, "flat_white")
	destroyed := mustNewNamedAccount(t, host, "destroyed_user")
	remote := mustNewNamedAccount(t, "127.0.0.1:19999", "espresso")

	origID := acct1.Identity.PublicKey()
	newID, _ := shyake.NewSigningKey()
	newRec, _ := shyake.NewSigningKey()
	newKEM, _ := shyake.NewKEMKey()
	newEnd, err := shyake.SignEndorsement(newID, newKEM.PublicKey(), now-60, now+30*24*3600)
	if err != nil {
		t.Fatalf("SignEndorsement: %v", err)
	}
	repStmt, err := shyake.SignReplacement(
		acct1.Recovery, acct1.Address, acct1.Fingerprint(),
		newID.PublicKey(), newRec.PublicKey(), now,
	)
	if err != nil {
		t.Fatalf("SignReplacement: %v", err)
	}
	repRaw, _ := repStmt.Marshal()

	rawEnv1, id1 := SealMail(t, acct2, acct1, now, "first", "one")
	rawEnv2, id2 := SealMail(t, acct2, acct1, now+1, "second", "two")

	var burnIDLocal, burnIDRemote shyake.MailID
	burnIDLocal[0] = 0x11
	burnIDRemote[0] = 0x22
	burnStmt, err := shyake.SignBurn(acct2.Identity, burnIDRemote, acct2.Address, now)
	if err != nil {
		t.Fatalf("SignBurn: %v", err)
	}
	burnRaw, _ := burnStmt.Marshal()

	oldPGP := make([]byte, 20)
	oldPGP[0] = 0x1a
	newPGP := make([]byte, 32)
	newPGP[0] = 0x2b
	bigSig := make([]byte, shyake.MaxOpenPGPSignatureLen)
	for i := range bigSig {
		bigSig[i] = byte((i*31 + 7) & 0xff)
	}
	linkOld, err := BuildLink(
		acct1.Address, acct1.Identity, acct1.Recovery, oldPGP, []byte{0x89, 0x01, 0x02},
	)
	if err != nil {
		t.Fatalf("BuildLink old: %v", err)
	}
	linkNew, err := BuildLink(acct1.Address, newID, newRec, newPGP, bigSig)
	if err != nil {
		t.Fatalf("BuildLink new: %v", err)
	}

	return &InstanceExport{
		Host:       host,
		ExportedAt: now,
		Accounts: []ExportAccount{
			{
				Address:      acct1.Address,
				IdentityKey:  newID.PublicKey(),
				RecoveryKey:  newRec.PublicKey(),
				Endorsement:  newEnd.Marshal(),
				Statements:   [][]byte{repRaw},
				ReplacedKeys: []shyake.DSAPublicKey{origID},
				Links:        []shyake.Link{linkOld, linkNew},
			},
			{
				Address:     acct2.Address,
				IdentityKey: acct2.Identity.PublicKey(),
				RecoveryKey: acct2.Recovery.PublicKey(),
				Endorsement: acct2.Endorsement.Marshal(),
			},
		},
		Destroyed: []shyake.Address{destroyed.Address},
		Envelopes: []ExportEnvelope{
			{MailID: id1, Raw: rawEnv1},
			{MailID: id2, Raw: rawEnv2},
		},
		Entries: []ExportEntry{
			{
				Address:    acct1.Address,
				Folder:     ExportFolderInbox,
				MailID:     id1,
				ReceivedAt: now,
			},
			{
				Address:    acct1.Address,
				Folder:     ExportFolderInbox,
				MailID:     id2,
				ReceivedAt: now + 1,
			},
			{
				Address:    acct2.Address,
				Folder:     ExportFolderSent,
				MailID:     id1,
				ReceivedAt: now,
			},
			{
				Address:    acct2.Address,
				Folder:     ExportFolderSent,
				MailID:     id2,
				ReceivedAt: now + 1,
			},
		},
		Blocks: []ExportBlock{
			{Address: acct1.Address, Target: remote.Address.String()},
			{Address: acct1.Address, Target: "eee.coffee"},
		},
		Burns: []ExportBurn{
			{
				MailID:    burnIDLocal,
				Sender:    acct2.Address,
				Recipient: acct1.Address,
				CreatedAt: now,
				BurnedAt:  now,
				Relay:     ExportBurnRelayNone,
			},
			{
				MailID:       burnIDRemote,
				Sender:       acct2.Address,
				Recipient:    remote.Address,
				CreatedAt:    now,
				BurnedAt:     now,
				Relay:        ExportBurnRelayDone,
				HasStatement: true,
				Statement:    burnRaw,
			},
		},
	}
}

func TestExportCodecRoundTripAndRejections(t *testing.T) {
	host := "127.0.0.1:18421"
	sample := buildSampleExport(t, host)

	raw, err := sample.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	recs, err := sample.RawRecords()
	if err != nil {
		t.Fatalf("RawRecords: %v", err)
	}

	t.Run("round_trip_and_exported_at_ignored", func(t *testing.T) {
		parsed, err := ParseInstanceExport(raw, host)
		if err != nil {
			t.Fatalf("ParseInstanceExport: %v", err)
		}
		if err := CompareInstanceExportsIgnoringExportedAt(sample, parsed); err != nil {
			t.Fatalf("CompareInstanceExportsIgnoringExportedAt: %v", err)
		}

		parsed.ExportedAt += 100
		if err := CompareInstanceExportsIgnoringExportedAt(sample, parsed); err != nil {
			t.Fatalf("different exported_at: %v", err)
		}
	})

	t.Run("wrong_host", func(t *testing.T) {
		if _, err := ParseInstanceExport(raw, "127.0.0.1:19999"); err == nil {
			t.Fatal("expected wrong host to fail")
		}
	})

	t.Run("bad_magic", func(t *testing.T) {
		badMagic := append([]byte(nil), raw...)
		badMagic[0] = 'X'
		if _, err := ParseInstanceExport(badMagic, host); err == nil {
			t.Fatal("expected bad magic to fail")
		}
	})

	t.Run("trailing_bytes", func(t *testing.T) {
		trailing := append(append([]byte(nil), raw...), 0x00)
		if _, err := ParseInstanceExport(trailing, host); err == nil {
			t.Fatal("expected trailing bytes to fail")
		}
	})

	t.Run("decreasing_kind_order", func(t *testing.T) {
		swapped := append([]RawExportRecord(nil), recs...)
		swapped[0], swapped[len(swapped)-1] = swapped[len(swapped)-1], swapped[0]
		badOrderRaw, err := MarshalRawExport(host, sample.ExportedAt, swapped, nil)
		if err != nil {
			t.Fatalf("MarshalRawExport swapped: %v", err)
		}
		if _, err := ParseInstanceExport(badOrderRaw, host); err == nil {
			t.Fatal("expected decreasing kind order to fail")
		}
	})

	t.Run("trailing_bytes_in_record_body", func(t *testing.T) {
		dirtyBody := append([]RawExportRecord(nil), recs...)
		dirtyBody[0].Body = append(append([]byte(nil), dirtyBody[0].Body...), 0x00)
		dirtyRaw, err := MarshalRawExport(host, sample.ExportedAt, dirtyBody, nil)
		if err != nil {
			t.Fatalf("MarshalRawExport dirty body: %v", err)
		}
		if _, err := ParseInstanceExport(dirtyRaw, host); err == nil {
			t.Fatal("expected trailing bytes in record body to fail")
		}
	})

	t.Run("descending_received_at_in_folder", func(t *testing.T) {
		badEntries := buildSampleExport(t, host)
		badEntries.Entries[0], badEntries.Entries[1] =
			badEntries.Entries[1], badEntries.Entries[0]
		badEntriesRaw, err := badEntries.Marshal()
		if err != nil {
			t.Fatalf("Marshal bad entries: %v", err)
		}
		if _, err := ParseInstanceExport(badEntriesRaw, host); err == nil {
			t.Fatal("expected descending received_at in same folder to fail")
		}
	})

	t.Run("wrong_end_record_count", func(t *testing.T) {
		wrongCount := uint64(len(recs) + 1)
		badCountRaw, err := MarshalRawExport(
			host, sample.ExportedAt, recs, &EndRecordOverride{Records: &wrongCount},
		)
		if err != nil {
			t.Fatalf("MarshalRawExport wrong count: %v", err)
		}
		if _, err := ParseInstanceExport(badCountRaw, host); err == nil {
			t.Fatal("expected wrong end record count to fail")
		}
	})

	t.Run("wrong_end_hash", func(t *testing.T) {
		var wrongHash [32]byte
		wrongHash[0] = 0xff
		badHashRaw, err := MarshalRawExport(
			host, sample.ExportedAt, recs, &EndRecordOverride{Hash: &wrongHash},
		)
		if err != nil {
			t.Fatalf("MarshalRawExport wrong hash: %v", err)
		}
		if _, err := ParseInstanceExport(badHashRaw, host); err == nil {
			t.Fatal("expected wrong end hash to fail")
		}
	})
}
