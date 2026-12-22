package suite

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

type linksBodyVector struct {
	Name    string          `json:"name"`
	Body    *string         `json:"body"`
	BodyHex string          `json:"body_hex"`
	Answer  string          `json:"answer"`
	Links   json.RawMessage `json:"links"`
}

func (v *linksBodyVector) rawBytes(t *testing.T) []byte {
	t.Helper()
	if v.Body != nil {
		return []byte(*v.Body)
	}
	b, err := hex.DecodeString(v.BodyHex)
	if err != nil {
		t.Fatalf("decode body_hex for vector %q: %v", v.Name, err)
	}
	return b
}

type linksBodyVectorsFile struct {
	Valid   []linksBodyVector `json:"links_request_valid"`
	Invalid []linksBodyVector `json:"links_request_invalid"`
}

func loadLinksBodyVectors(t *testing.T) linksBodyVectorsFile {
	t.Helper()
	path := filepath.Join("..", "vectors", "json_bodies.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var f linksBodyVectorsFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	if len(f.Valid) == 0 || len(f.Invalid) == 0 {
		t.Fatalf(
			"%s: links_request_valid=%d, links_request_invalid=%d",
			path, len(f.Valid), len(f.Invalid),
		)
	}
	return f
}

func testOpenPGPFP(size int, seed byte) []byte {
	fp := make([]byte, size)
	for i := range fp {
		fp[i] = byte((i*17 + int(seed)) & 0xff)
	}
	return fp
}

func testOpenPGPSig(size int, seed byte) []byte {
	sig := make([]byte, size)
	for i := range sig {
		sig[i] = byte((i*31 + int(seed)) & 0xff)
	}
	return sig
}

func mustBuildLink(
	t *testing.T,
	addr shyake.Address,
	idKey, recKey *shyake.SigningKey,
	fpSize, sigSize int,
	seed byte,
) shyake.Link {
	t.Helper()
	l, err := BuildLink(
		addr, idKey, recKey,
		testOpenPGPFP(fpSize, seed), testOpenPGPSig(sigSize, seed),
	)
	if err != nil {
		t.Fatalf("BuildLink: %v", err)
	}
	return l
}

func assertEmptyObject(t *testing.T, resp *Resp) {
	t.Helper()
	var obj map[string]any
	resp.DecodeJSON(t, &obj)
	if len(obj) != 0 {
		t.Fatalf("response body = %s, want {}", string(resp.Body))
	}
}

func assertLinksEqual(t *testing.T, got, want []shyake.Link) {
	t.Helper()
	if err := compareLinks("links", got, want); err != nil {
		t.Fatal(err)
	}
}

func putLinks(t *testing.T, c *Client, acct *Account, links []shyake.Link) *Resp {
	t.Helper()
	body, err := shyake.LinksRequest(links)
	if err != nil {
		t.Fatalf("LinksRequest: %v", err)
	}
	target := "accounts/" + acct.Address.String() + "/links"
	resp, err := c.DoSigned(
		context.Background(), http.MethodPut, target,
		acct, shyake.KeyIdentity, 0, "", body,
	)
	if err != nil {
		t.Fatalf("PUT %s: %v", target, err)
	}
	return resp
}

func testInstanceLinks(t *testing.T, env *instanceEnv) {
	c := env.openClient

	// SPEC.md §9.1, §9.5.12: PUT accounts/<address>/links validates the JSON
	// body and link count before §9.3 request authentication.
	t.Run("RequestBody", func(t *testing.T) {
		vecs := loadLinksBodyVectors(t)
		acct := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, acct, "")
		target := "accounts/" + acct.Address.String() + "/links"

		t.Run("ValidVectors", func(t *testing.T) {
			for _, v := range vecs.Valid {
				t.Run(v.Name, func(t *testing.T) {
					body := v.rawBytes(t)
					nowStr := strconv.FormatUint(NowUnix(), 10)
					badHdrs := map[string]string{
						"Shyake-Address":   acct.Address.String(),
						"Shyake-Key":       shyake.KeyIdentity.String(),
						"Shyake-Time":      nowStr,
						"Shyake-Signature": zeroSignature,
					}
					respAuth, err := c.DoRaw(
						context.Background(), http.MethodPut,
						target, c.Host, badHdrs, body,
					)
					if err != nil {
						t.Fatalf("PUT %s (bad sig): %v", target, err)
					}
					respAuth.AssertError(
						t, http.StatusUnauthorized, "auth_failed",
					)

					respSigned, err := c.DoSigned(
						context.Background(), http.MethodPut, target,
						acct, shyake.KeyIdentity, 0, "", body,
					)
					if err != nil {
						t.Fatalf("PUT %s (signed): %v", target, err)
					}
					var wantLinks []json.RawMessage
					err = json.Unmarshal(v.Links, &wantLinks)
					if err != nil {
						t.Fatalf("unmarshal %q links: %v", v.Name, err)
					}
					if len(wantLinks) == 0 {
						respSigned.AssertStatus(t, http.StatusOK)
						assertEmptyObject(t, respSigned)
					} else {
						respSigned.AssertError(
							t, http.StatusBadRequest,
							"malformed_object",
						)
					}
				})
			}
		})

		t.Run("InvalidVectors", func(t *testing.T) {
			hasFiveBadEntry := false
			for _, v := range vecs.Invalid {
				if v.Name == "links_5_bad_entry" {
					hasFiveBadEntry = true
				}
				t.Run(v.Name, func(t *testing.T) {
					body := v.rawBytes(t)
					resp, err := c.DoSigned(
						context.Background(), http.MethodPut, target,
						acct, shyake.KeyIdentity, 0, "", body,
					)
					if err != nil {
						t.Fatalf("PUT %s: %v", target, err)
					}
					resp.AssertError(t, http.StatusBadRequest, v.Answer)
				})
			}
			// SPEC.md §9.5.12: the instance checks the count before the
			// members of each link, so 5 entries with a bad entry still
			// answer 400 malformed_object.
			if !hasFiveBadEntry {
				t.Run("links_5_bad_entry", func(t *testing.T) {
					l := mustBuildLink(
						t, acct.Address, acct.Identity, acct.Recovery,
						20, 64, 1,
					)
					idB64 := shyake.EncodeBase64(l.IdentityKey[:])
					recB64 := shyake.EncodeBase64(l.RecoveryKey[:])
					sigB64 := shyake.EncodeBase64(l.Signature)
					pgpB64 := shyake.EncodeBase64(l.OpenPGPSignature)
					item := map[string]string{
						"text":              string(l.Text),
						"identity_key":      idB64,
						"recovery_key":      recB64,
						"signature":         sigB64,
						"openpgp_signature": pgpB64,
					}
					list := []any{item, item, item, item, "not-an-object"}
					body, err := json.Marshal(map[string]any{"links": list})
					if err != nil {
						t.Fatalf("marshal links_5_bad_entry: %v", err)
					}
					resp, err := c.DoSigned(
						context.Background(), http.MethodPut, target,
						acct, shyake.KeyIdentity, 0, "", body,
					)
					if err != nil {
						t.Fatalf("PUT %s: %v", target, err)
					}
					resp.AssertError(
						t, http.StatusBadRequest, "malformed_object",
					)
				})
			}
		})

		t.Run("BodyBeforeAuth", func(t *testing.T) {
			var badBody, fiveBody []byte
			for _, v := range vecs.Invalid {
				if v.Name == "missing_links" {
					badBody = v.rawBytes(t)
				}
				if v.Name == "links_5" {
					fiveBody = v.rawBytes(t)
				}
			}
			if badBody == nil {
				badBody = []byte(`{}`)
			}
			t.Run("unsigned_bad_body", func(t *testing.T) {
				resp, err := c.DoRaw(
					context.Background(), http.MethodPut,
					target, c.Host, nil, badBody,
				)
				if err != nil {
					t.Fatalf("PUT %s unsigned: %v", target, err)
				}
				resp.AssertError(t, http.StatusBadRequest, "bad_request")
			})
			if fiveBody != nil {
				t.Run("unsigned_links_5", func(t *testing.T) {
					resp, err := c.DoRaw(
						context.Background(), http.MethodPut,
						target, c.Host, nil, fiveBody,
					)
					if err != nil {
						t.Fatalf("PUT %s unsigned 5 links: %v", target, err)
					}
					resp.AssertError(
						t, http.StatusBadRequest, "malformed_object",
					)
				})
			}
			t.Run("non_canonical_path_before_body", func(t *testing.T) {
				badTarget := "accounts/" +
					strings.ToUpper(acct.Address.Local()) +
					"@" + acct.Address.Host() + "/links"
				resp, err := c.DoRaw(
					context.Background(), http.MethodPut,
					badTarget, c.Host, nil, []byte(`{}`),
				)
				if err != nil {
					t.Fatalf("PUT %s: %v", badTarget, err)
				}
				resp.AssertError(t, http.StatusBadRequest, "address_invalid")
			})
		})
	})

	// SPEC.md §9.1: PUT accounts/<address>/links accepts up to 131072 bytes
	// and SHOULD reject larger bodies with 413 envelope_too_large or 400
	// bad_request.
	t.Run("BodySizeLimit", func(t *testing.T) {
		const maxLinksBody = 131072
		acct := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, acct, "")
		target := "accounts/" + acct.Address.String() + "/links"

		link := mustBuildLink(
			t, acct.Address, acct.Identity, acct.Recovery, 20, 64, 11,
		)
		baseBody, err := shyake.LinksRequest([]shyake.Link{link})
		if err != nil {
			t.Fatalf("LinksRequest: %v", err)
		}
		if len(baseBody) >= maxLinksBody {
			t.Fatalf("base links body len = %d, want < %d", len(baseBody), maxLinksBody)
		}

		t.Run("exact_131072", func(t *testing.T) {
			pad := bytes.Repeat([]byte{' '}, maxLinksBody-len(baseBody))
			body := append(bytes.Clone(baseBody), pad...)
			resp, err := c.DoSigned(
				context.Background(), http.MethodPut, target,
				acct, shyake.KeyIdentity, 0, "", body,
			)
			if err != nil {
				t.Fatalf("PUT 131072 bytes: %v", err)
			}
			resp.AssertStatus(t, http.StatusOK)
			assertEmptyObject(t, resp)

			got := fetchIdentity(t, c, acct.Address)
			assertLinksEqual(t, got.Links, []shyake.Link{link})
		})

		t.Run("over_131072", func(t *testing.T) {
			pad := bytes.Repeat([]byte{' '}, maxLinksBody+1-len(baseBody))
			body := append(bytes.Clone(baseBody), pad...)
			resp, err := c.DoSigned(
				context.Background(), http.MethodPut, target,
				acct, shyake.KeyIdentity, 0, "", body,
			)
			if err != nil {
				t.Fatalf("PUT 131073 bytes: %v", err)
			}
			switch resp.Status {
			case http.StatusRequestEntityTooLarge:
				resp.AssertError(
					t, http.StatusRequestEntityTooLarge, "envelope_too_large",
				)
			case http.StatusBadRequest:
				resp.AssertError(t, http.StatusBadRequest, "bad_request")
			default:
				t.Fatalf(
					"status = %d, want 413 envelope_too_large or "+
						"400 bad_request; body: %s",
					resp.Status, string(resp.Body),
				)
			}
		})
	})

	// SPEC.md §8.7, §9.4, §9.5.2, §9.5.12: store 1 link, 4 max-size links,
	// replace (not append), and clear with an empty list.
	t.Run("StorageAndReplace", func(t *testing.T) {
		acct := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, acct, "")

		t.Run("one_link", func(t *testing.T) {
			l1 := mustBuildLink(
				t, acct.Address, acct.Identity, acct.Recovery, 20, 128, 21,
			)
			resp := putLinks(t, c, acct, []shyake.Link{l1})
			resp.AssertStatus(t, http.StatusOK)
			assertEmptyObject(t, resp)

			resp2 := putLinks(t, c, acct, []shyake.Link{l1})
			resp2.AssertStatus(t, http.StatusOK)
			assertEmptyObject(t, resp2)

			got := fetchIdentity(t, c, acct.Address)
			assertLinksEqual(t, got.Links, []shyake.Link{l1})
			_, err := shyake.CheckLink(acct.Address, &got.Links[0], got)
			if err != nil {
				t.Fatalf("CheckLink: %v", err)
			}
		})

		t.Run("four_links_max_openpgp", func(t *testing.T) {
			links := []shyake.Link{
				mustBuildLink(
					t, acct.Address, acct.Identity, acct.Recovery,
					20, shyake.MaxOpenPGPSignatureLen, 0xd0,
				),
				mustBuildLink(
					t, acct.Address, acct.Identity, acct.Recovery,
					32, shyake.MaxOpenPGPSignatureLen, 0x20,
				),
				mustBuildLink(
					t, acct.Address, acct.Identity, acct.Recovery,
					20, shyake.MaxOpenPGPSignatureLen, 0xf0,
				),
				mustBuildLink(
					t, acct.Address, acct.Identity, acct.Recovery,
					32, shyake.MaxOpenPGPSignatureLen, 0x10,
				),
			}
			resp := putLinks(t, c, acct, links)
			resp.AssertStatus(t, http.StatusOK)
			assertEmptyObject(t, resp)

			got := fetchIdentity(t, c, acct.Address)
			assertLinksEqual(t, got.Links, links)
		})

		// SPEC.md §9.5.12: the instance keeps links in the order of the
		// request, even when unsorted by text, fingerprint, or signature size.
		t.Run("order_preserved", func(t *testing.T) {
			links := []shyake.Link{
				mustBuildLink(
					t, acct.Address, acct.Identity, acct.Recovery,
					32, 300, 0xe0,
				),
				mustBuildLink(
					t, acct.Address, acct.Identity, acct.Recovery,
					20, 100, 0x30,
				),
				mustBuildLink(
					t, acct.Address, acct.Identity, acct.Recovery,
					32, 400, 0xf5,
				),
				mustBuildLink(
					t, acct.Address, acct.Identity, acct.Recovery,
					20, 200, 0x15,
				),
			}
			if bytes.Compare(links[0].Text, links[1].Text) <= 0 ||
				bytes.Compare(links[1].Text, links[2].Text) >= 0 ||
				bytes.Compare(links[2].Text, links[3].Text) <= 0 {
				t.Fatal("test links are unexpectedly monotonic by text")
			}
			resp := putLinks(t, c, acct, links)
			resp.AssertStatus(t, http.StatusOK)
			assertEmptyObject(t, resp)

			got := fetchIdentity(t, c, acct.Address)
			assertLinksEqual(t, got.Links, links)
		})

		t.Run("replace_not_append", func(t *testing.T) {
			repl := mustBuildLink(
				t, acct.Address, acct.Identity, acct.Recovery, 32, 96, 41,
			)
			resp := putLinks(t, c, acct, []shyake.Link{repl})
			resp.AssertStatus(t, http.StatusOK)
			assertEmptyObject(t, resp)

			got := fetchIdentity(t, c, acct.Address)
			assertLinksEqual(t, got.Links, []shyake.Link{repl})
		})

		t.Run("empty_list_clears", func(t *testing.T) {
			resp := putLinks(t, c, acct, nil)
			resp.AssertStatus(t, http.StatusOK)
			assertEmptyObject(t, resp)

			resp2 := putLinks(t, c, acct, nil)
			resp2.AssertStatus(t, http.StatusOK)
			assertEmptyObject(t, resp2)

			got := fetchIdentity(t, c, acct.Address)
			if len(got.Links) != 0 {
				t.Fatalf("len(links) = %d, want 0", len(got.Links))
			}
		})
	})

	// SPEC.md §8.7, §9.3, §9.5.12: per-link validation errors answer 400
	// malformed_object; requests signed by another account answer 401
	// auth_failed.
	t.Run("ValidationErrors", func(t *testing.T) {
		acct := mustNewAccount(t, env.open.Host, "")
		other := mustNewAccount(t, env.open.Host, "")
		c.MustRegister(t, acct, "")
		c.MustRegister(t, other, "")
		target := "accounts/" + acct.Address.String() + "/links"

		sentinel := mustBuildLink(
			t, acct.Address, acct.Identity, acct.Recovery, 20, 64, 50,
		)
		putLinks(t, c, acct, []shyake.Link{sentinel}).AssertStatus(t, http.StatusOK)

		sendRaw := func(t *testing.T, l shyake.Link) {
			t.Helper()
			body, err := MarshalRawLinksRequest([]shyake.Link{l})
			if err != nil {
				t.Fatalf("MarshalRawLinksRequest: %v", err)
			}
			resp, err := c.DoSigned(
				context.Background(), http.MethodPut, target,
				acct, shyake.KeyIdentity, 0, "", body,
			)
			if err != nil {
				t.Fatalf("PUT %s: %v", target, err)
			}
			resp.AssertError(t, http.StatusBadRequest, "malformed_object")
		}

		t.Run("address_other_account", func(t *testing.T) {
			l := mustBuildLink(
				t, other.Address, acct.Identity, acct.Recovery, 20, 64, 51,
			)
			sendRaw(t, l)
		})

		t.Run("fingerprint_mismatch_keys", func(t *testing.T) {
			lt := &shyake.LinkText{
				Address:     acct.Address,
				Fingerprint: other.Fingerprint(),
				OpenPGP:     testOpenPGPFP(20, 52),
			}
			text, err := lt.Marshal()
			if err != nil {
				t.Fatalf("LinkText.Marshal: %v", err)
			}
			sig, err := shyake.SignLink(acct.Identity, text)
			if err != nil {
				t.Fatalf("SignLink: %v", err)
			}
			sendRaw(t, shyake.Link{
				Text:             text,
				IdentityKey:      acct.Identity.PublicKey(),
				RecoveryKey:      acct.Recovery.PublicKey(),
				Signature:        bytes.Clone(sig[:]),
				OpenPGPSignature: testOpenPGPSig(64, 52),
			})
		})

		t.Run("fingerprint_not_account", func(t *testing.T) {
			l := mustBuildLink(
				t, acct.Address, other.Identity, other.Recovery, 20, 64, 53,
			)
			sendRaw(t, l)
		})

		t.Run("bad_mldsa_signature", func(t *testing.T) {
			l := mustBuildLink(
				t, acct.Address, acct.Identity, acct.Recovery, 20, 64, 54,
			)
			l.Signature[0] ^= 0xff
			sendRaw(t, l)
		})

		t.Run("wrong_mldsa_context", func(t *testing.T) {
			l := mustBuildLink(
				t, acct.Address, acct.Identity, acct.Recovery, 20, 64, 55,
			)
			wrongSig, err := SignRaw(acct.Identity, CtxRequest, l.Text)
			if err != nil {
				t.Fatalf("SignRaw: %v", err)
			}
			l.Signature = bytes.Clone(wrongSig[:])
			sendRaw(t, l)
		})

		t.Run("old_title", func(t *testing.T) {
			l := mustBuildLink(
				t, acct.Address, acct.Identity, acct.Recovery, 20, 64, 56,
			)
			oldText := bytes.Replace(
				l.Text,
				[]byte("SHYAKE IDENTITY LINK"),
				[]byte("Shyake identity link"),
				1,
			)
			sig, err := SignRaw(acct.Identity, CtxLink, oldText)
			if err != nil {
				t.Fatalf("SignRaw old title: %v", err)
			}
			l.Text = oldText
			l.Signature = bytes.Clone(sig[:])
			sendRaw(t, l)
		})

		t.Run("openpgp_signature_empty", func(t *testing.T) {
			l := mustBuildLink(
				t, acct.Address, acct.Identity, acct.Recovery, 20, 64, 57,
			)
			l.OpenPGPSignature = nil
			sendRaw(t, l)
		})

		t.Run("openpgp_signature_8193", func(t *testing.T) {
			l := mustBuildLink(
				t, acct.Address, acct.Identity, acct.Recovery,
				20, shyake.MaxOpenPGPSignatureLen+1, 58,
			)
			sendRaw(t, l)
		})

		t.Run("signed_by_other_account", func(t *testing.T) {
			l := mustBuildLink(
				t, acct.Address, acct.Identity, acct.Recovery, 20, 64, 59,
			)
			body, err := shyake.LinksRequest([]shyake.Link{l})
			if err != nil {
				t.Fatalf("LinksRequest: %v", err)
			}
			resp, err := c.DoSigned(
				context.Background(), http.MethodPut, target,
				other, shyake.KeyIdentity, 0, "", body,
			)
			if err != nil {
				t.Fatalf("PUT %s by other: %v", target, err)
			}
			resp.AssertError(t, http.StatusUnauthorized, "auth_failed")
		})

		// SPEC.md §9.3 check 2, §9.5.12: another account cannot clear an
		// account's links with an empty list.
		t.Run("empty_list_signed_by_other_account", func(t *testing.T) {
			body, err := shyake.LinksRequest(nil)
			if err != nil {
				t.Fatalf("LinksRequest(nil): %v", err)
			}
			resp, err := c.DoSigned(
				context.Background(), http.MethodPut, target,
				other, shyake.KeyIdentity, 0, "", body,
			)
			if err != nil {
				t.Fatalf("PUT %s empty by other: %v", target, err)
			}
			resp.AssertError(t, http.StatusUnauthorized, "auth_failed")

			got := fetchIdentity(t, c, acct.Address)
			assertLinksEqual(t, got.Links, []shyake.Link{sentinel})
		})

		got := fetchIdentity(t, c, acct.Address)
		assertLinksEqual(t, got.Links, []shyake.Link{sentinel})
	})

	// SPEC.md §8.7, §9.5.5, §9.5.6, §9.5.12: links survive identity
	// replacement, new links for both old and current fingerprints are
	// accepted, and destruction removes every link.
	t.Run("IdentityReplacementAndDestruction", func(t *testing.T) {
		t.Run("kept_across_replacement_and_old_and_new_accepted", func(t *testing.T) {
			acct := mustNewAccount(t, env.open.Host, "")
			c.MustRegister(t, acct, "")
			origID, origRec := acct.Identity, acct.Recovery

			linkBefore := mustBuildLink(
				t, acct.Address, origID, origRec, 20, 100, 61,
			)
			putLinks(t, c, acct, []shyake.Link{linkBefore}).
				AssertStatus(t, http.StatusOK)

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
			repStmt, err := shyake.SignReplacement(
				acct.Recovery, acct.Address, acct.Fingerprint(),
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
			respRep, err := c.DoSigned(
				context.Background(), http.MethodPost,
				"accounts/"+acct.Address.String()+"/replacement",
				acct, shyake.KeyRecovery, 0, "", repBody,
			)
			if err != nil {
				t.Fatalf("POST replacement: %v", err)
			}
			respRep.AssertStatus(t, http.StatusOK)
			acct.Identity = newID
			acct.Recovery = newRec
			acct.KEM = newKEM
			acct.Endorsement = newEnd

			afterRep := fetchIdentity(t, c, acct.Address)
			assertLinksEqual(t, afterRep.Links, []shyake.Link{linkBefore})
			if _, err := shyake.CheckLink(
				acct.Address, &afterRep.Links[0], afterRep,
			); err != nil {
				t.Fatalf("CheckLink after replacement: %v", err)
			}

			linkOld := mustBuildLink(
				t, acct.Address, origID, origRec, 32, 120, 62,
			)
			linkNew := mustBuildLink(
				t, acct.Address, newID, newRec, 20, 140, 63,
			)
			both := []shyake.Link{linkOld, linkNew}
			respPut := putLinks(t, c, acct, both)
			respPut.AssertStatus(t, http.StatusOK)
			assertEmptyObject(t, respPut)

			afterPut := fetchIdentity(t, c, acct.Address)
			assertLinksEqual(t, afterPut.Links, both)
			for i := range afterPut.Links {
				if _, err := shyake.CheckLink(
					acct.Address, &afterPut.Links[i], afterPut,
				); err != nil {
					t.Fatalf("CheckLink[%d]: %v", i, err)
				}
			}
		})

		t.Run("deleted_on_destruction", func(t *testing.T) {
			doomed := mustNewAccount(t, env.open.Host, "")
			c.MustRegister(t, doomed, "")

			l := mustBuildLink(
				t, doomed.Address, doomed.Identity, doomed.Recovery,
				20, 128, 71,
			)
			putLinks(t, c, doomed, []shyake.Link{l}).
				AssertStatus(t, http.StatusOK)
			got := fetchIdentity(t, c, doomed.Address)
			assertLinksEqual(t, got.Links, []shyake.Link{l})

			respDel, err := c.DoSigned(
				context.Background(), http.MethodDelete,
				"accounts/"+doomed.Address.String(),
				doomed, shyake.KeyRecovery, 0, "", nil,
			)
			if err != nil {
				t.Fatalf("DELETE account: %v", err)
			}
			respDel.AssertStatus(t, http.StatusOK)

			respGet, err := c.DoRaw(
				context.Background(), http.MethodGet,
				"accounts/"+doomed.Address.String(), c.Host, nil, nil,
			)
			if err != nil {
				t.Fatalf("GET destroyed account: %v", err)
			}
			respGet.AssertError(t, http.StatusGone, "account_destroyed")
			if bytes.Contains(respGet.Body, l.Text) {
				t.Fatal("destroyed account GET response contains link text")
			}

			putLinks(t, c, doomed, nil).
				AssertError(t, http.StatusGone, "account_destroyed")
		})
	})
}

func TestLinksBodyVectorsLoad(t *testing.T) {
	vecs := loadLinksBodyVectors(t)
	for _, v := range vecs.Valid {
		if len(v.rawBytes(t)) == 0 {
			t.Fatalf("valid vector %q has empty body", v.Name)
		}
	}
	for _, v := range vecs.Invalid {
		if len(v.rawBytes(t)) == 0 {
			t.Fatalf("invalid vector %q has empty body", v.Name)
		}
		if v.Answer != "bad_request" && v.Answer != "malformed_object" {
			t.Fatalf("invalid vector %q has unexpected answer %q", v.Name, v.Answer)
		}
	}
}

func TestBuildLinkMatchesLib(t *testing.T) {
	acct := mustNewAccount(t, "127.0.0.1:18080", "salmon")
	l := mustBuildLink(t, acct.Address, acct.Identity, acct.Recovery, 20, 128, 1)
	if err := shyake.CheckLinkToStore(
		acct.Address, &l, acct.Fingerprint(), nil,
	); err != nil {
		t.Fatalf("CheckLinkToStore: %v", err)
	}
	reqBody, err := shyake.LinksRequest([]shyake.Link{l})
	if err != nil {
		t.Fatalf("LinksRequest: %v", err)
	}
	parsed, err := shyake.ParseLinksRequest(reqBody)
	if err != nil {
		t.Fatalf("ParseLinksRequest: %v", err)
	}
	assertLinksEqual(t, parsed, []shyake.Link{l})
}
