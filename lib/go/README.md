# libshyake-go

The Go implementation of the Shyake object layer: SPEC.md Sections 5, 6, and 14, and the
derived values of Sections 8.5, 9.3, 13.1, and Appendix A. It is pure: bytes in, bytes or a
verified object out. It does no I/O and never logs.

Module: `github.com/salmonization/shyake/lib/go`. Package: `shyake`.

## Build and Test

Go 1.26 or later. No cgo.

```bash
cd lib/go
go vet ./...
golangci-lint run ./...
go test ./...
```

golangci-lint must be built with Go 1.26 or later (v2.15.0 or later), or it refuses the module.

`go test` runs the conformance vectors in `../../conformance/vectors`, checks that the vector
files are what the generator makes, and runs the unit tests.

Fuzz one decoder (each decoder has a fuzz test in `shyake/fuzz_test.go`):

```bash
go test ./shyake -run '^$' -fuzz '^FuzzParseEnvelope$' -fuzztime 60s
```

Rewrite the conformance vectors, only after a SPEC.md change:

```bash
go test ./shyake -run TestVectorsUpToDate -update
```

## Dependencies

- `github.com/cloudflare/circl`: ML-KEM-1024 and ML-DSA-87. It supports the three features
  SPEC.md needs: ML-DSA context strings (`mldsa87.SignTo`, `mldsa87.Verify`), key generation from
  a 32-byte seed (`mldsa87.NewKeyFromSeed`), and encapsulation with given randomness
  (`mlkem1024.PublicKey.EncapsulateTo`).
- `golang.org/x/crypto`: ChaCha20-Poly1305, scrypt, SHAKE256.
- `golang.org/x/text`: Unicode normalization of export passphrases.
- The standard library: SHA-256, HKDF-SHA-256 (`crypto/hkdf`), the CSPRNG.

## What It Provides

| SPEC.md | API |
|---|---|
| §4.1.1 | `Address`, `ParseAddress`, `CanonicalizeAddress`, `ParseHost`, `CanonicalizeHost` |
| §5.4, §5.5, §6.5, §8.2 | `Header`, `Envelope`, `SealEnvelope`, `ParseEnvelope`, `Envelope.Verify`, `VerifiedEnvelope` with `OpenSlot`, `OpenContent`, `Open` |
| §5.7 | `MailID`, `KeyID`, `Fingerprint`, `MailIDOf`, `KeyIDOf`, `FingerprintOf` |
| §5.8 | `SigningKeyFromSeed` |
| §6.2 | `EncodeBase64`, `DecodeBase64`, `EncodeHex`, `DecodeHex`, `ParseMailID`, ... |
| §6.4, §8.3 | `Endorsement`, `SignEndorsement`, `ParseEndorsement`, `Endorsement.Verify`, `VerifiedEndorsement` with `ValidAt` |
| §6.6 | `Content`, `ParseContent`, `Padme`, `PaddedLen`, `ValidPaddedLen` |
| §6.7 | `BurnStatement`, `SignBurn`, `ParseBurnStatement` |
| §6.8 | `ReplacementStatement`, `SignReplacement`, `ParseReplacementStatement` |
| §6.9 | `EncodePhrase`, `ParsePhrase`, `ParsePhraseAbbreviated` |
| §8.5, §8.6 | `Fingerprint.Display`, `VerificationURI`, `ParseVerificationURI` |
| §9.1, §9.3 | `ValidTarget`, `Request.SigningBytes`, `SignRequest`, `VerifyRequest` |
| §13.1 | `PowHash`, `PowValid`, `MintPow`, `RegistrationChallenge`, `MailChallenge`, `ParsePowNonce` |
| §14 | `ExportPayload`, `SealExport`, `OpenExport`, `ParseExportPayload`, `Check` |
| Appendix A | `Randomart`, `RandomartFramed` |

Keys: `SigningKey` (ML-DSA-87: `NewSigningKey`, `SigningKeyFromSeed`, `ParseSigningKey`) and
`KEMKey` (ML-KEM-1024: `NewKEMKey`, `ParseKEMKey`).

Errors are values. Every strict decoding failure matches `ErrMalformed` and is a
`*MalformedError` whose `Reason` is one of the names in `conformance/README.md`. Other failures
are `ErrSignature`, `ErrValidity`, `ErrExpired`, `ErrSlot`, `ErrDecrypt`, `ErrKeyMismatch`,
`ErrChain`, and `ErrInvalid`.

## Design Notes

- **Parse, don't validate.** `Address` has no exported field. Only the parsers make one, so a
  value of that type is canonical. Keys, IDs, and signatures are fixed-size arrays, so their
  lengths are checked once, at the edge.
- **One encoding.** Every decoder accepts only the encoding that its encoder writes. The fuzz tests
  check this: whatever a decoder accepts, the encoder writes back byte for byte.
- **Randomness.** Every exported function that needs randomness takes it from the operating
  system's CSPRNG and fails when that fails. ML-DSA signing is hedged.
- **Deterministic paths are test-only.** Each randomized operation has an unexported core that
  takes its random values as arguments (`sealEnvelope`, `sealSlot`, `sealExport`). Signing goes
  through an unexported `signer` interface, which `*SigningKey` implements with hedged signing.
  The deterministic signer that the conformance vectors need is defined in a `_test.go` file, so
  it is not part of any build except the tests.
- **Verification is a type.** `Envelope.Verify` returns a `*VerifiedEnvelope`, and only that type
  opens a slot or decrypts content. `Endorsement.Verify` returns a `*VerifiedEndorsement`, and
  `SealEnvelope` accepts encryption keys only in that form, valid at the envelope's `created_at`.
  A `VerifiedEndorsement` records the identity key that signed it (`IdentityKey`). `SealEnvelope`
  refuses an own endorsement that the sender did not sign. The recipient's side is the caller's
  check: compare `IdentityKey` with the identity key of the contact (§8.3).
  Both verified types hold their own copy, so a change to the decoded object afterwards does not
  reach them. No exported function opens an unverified envelope or encrypts to a bare public key.
- **What the library does not do.** It does not read clocks, fetch identities, or decide trust.
  `ValidAt` takes the time as an argument. The caller runs the steps of Section 8.2 in order:
  `ParseEnvelope`, `MailID`, the address check, `Verify`, then `Open` on the result.
- **Secrets.** `Wipe` methods overwrite secret keys, and internal buffers of keys and plaintext
  are cleared after use. Go can copy memory behind the program's back, and circl keeps part of an
  ML-KEM key behind pointers that this package cannot reach, so this is best effort.
- **Export import.** `OpenExport` decrypts and decodes (step 1 of §14.3), with the ordering rules
  of §14.2. `ExportPayload.Check` runs steps 2 to 4. For step 2 it recomputes the ML-DSA public key
  from the secret key, checks the `tr` hash inside it, requires both secret keys to be in their
  canonical FIPS encoding, and round-trips an encapsulation for each ML-KEM key. Step 3 verifies
  the current key's endorsement only. Step 4 checks the statement chain as §8.4 does, except the
  first signature. Step 5 needs the network and belongs to the caller.
