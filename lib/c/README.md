# libshyake

The C implementation of the Shyake object layer, for every C client. The public API is
[include/shyake.h](include/shyake.h). It holds the objects of an identity: addresses, text forms,
Key Endorsements, Burn Statements, Identity Replacement Statements, fingerprints, and recovery
phrases ([SPEC.md](../../SPEC.md) §4.1.1, §5.7, §5.8, §6.2 to §6.9, §8.5, §8.6, Appendix A). Mail,
exports, and requests come next.

The library does no I/O and never prints. It does not set `errno` to report an error.

## Public API

- **Handles.** The library allocates every object, and the header shows only opaque types. The free
  function of a type wipes the object first. Objects do not change, so threads may share them.
- **Errors.** A function that can fail returns an `enum shyake_status`. Each broken rule has its own
  status, and `shyake_reason` gives its reason code from
  [conformance/README.md](../../conformance/README.md). The status is the whole record of an error:
  nothing is kept in the thread or in the handle, so it cannot be out of date.
- **Statuses without a reason.** `shyake_reason` gives `NULL` for a wrong argument, no random bytes,
  no memory, and an internal error. These are below 100, and a status with a reason is 100 or more.
- **Parsed once.** Only a decoder, or the function that signs, makes an object, so an object always
  follows the rules of its section. Decoding computes the key ID and the new fingerprint, and the
  accessors cannot fail. Verifying a Key Endorsement gives another type,
  `struct shyake_verified_endorsement`.
- **Keys.** An identity secret and a recovery secret are two types, so the wrong key cannot sign. No
  function returns secret key bytes. The recovery phrase leaves the library because the user has to
  see it (§7.1).
- **Memory.** Handles come from `malloc`. There is no hook for another allocator.

### Starting

`shyake_init` starts libsodium, for which it takes one random byte. Every function that needs
libsodium starts it too, so most programs never have to call `shyake_init`. A program calls it:

- Before it enters a sandbox without `getrandom`, such as a seccomp filter. After it has succeeded,
  decoding, verifying, and fingerprints need no random bytes. Without it they give
  `SHYAKE_ERR_RANDOM` there, also when the program called `sodium_init` itself. Making keys and
  signing always need random bytes.
- To learn early that the system has no random bytes. After a failure it can be called again.

It is safe from many threads at once. Once the library has started, the check is one atomic load,
without a lock.

The start is the only state that changes: a flag and a mutex in `src/lock.c`, and what libsodium
keeps itself.

## Dependencies

- A C11 compiler, a POSIX.1-2008 system, and `make`. Linux, Android, macOS, and the BSDs have a
  random source. Windows has none yet. CI builds and tests on Linux and macOS. Nobody has built it
  on a BSD: `src/random.c` follows the manual pages and headers there.
- libsodium 1.0.18 or later, found with `pkg-config`. ChaCha20-Poly1305, SHA-256, HMAC-SHA-256,
  scrypt, constant-time comparison, and zeroization come from it, and only functions that 1.0.18
  has. HKDF-SHA-256 is built on its HMAC.
- mlkem-native and mldsa-native of the PQ Code Package, vendored in `third_party/`. ML-KEM-1024 and
  ML-DSA-87 come from them, with the portable C backend.

[docs/DECISIONS.md](../../docs/DECISIONS.md) D51 says why. On Debian and Ubuntu:

```bash
sudo apt-get install -y libsodium-dev pkg-config
```

The fuzz and format targets also need `clang` with its sanitizer runtime (`libclang-rt-18-dev` on
Ubuntu 24.04) and `clang-format`.

## Example

This program reads a Key Endorsement from a file and prints what it says, or why it does not decode.
`make test-shared` builds it from this page and runs it.

```c
#include <inttypes.h>
#include <stdio.h>

#include <shyake.h>

int main(int argc, char **argv)
{
	struct shyake_endorsement *endorsement;
	enum shyake_status	   status;
	const char		  *reason;
	uint8_t			   bytes[8192];
	char			   id[SHYAKE_HEX_SIZE(SHYAKE_KEM_KEY_ID_LEN)];
	size_t			   len;
	FILE			  *f = argc == 2 ? fopen(argv[1], "rb") : NULL;

	if (!f)
		return 2;
	len = fread(bytes, 1, sizeof(bytes), f);
	fclose(f);

	status = shyake_init();
	if (!status)
		status = shyake_endorsement_decode(&endorsement, bytes, len);
	if (status) {
		reason = shyake_reason(status);
		printf("%s\n", reason ? reason : "not checked");
		return 1;
	}
	status = shyake_hex_encode(id, sizeof(id),
				   shyake_endorsement_kem_key_id(endorsement),
				   SHYAKE_KEM_KEY_ID_LEN);
	if (!status)
		printf("%s until %" PRIu64 "\n", id,
		       shyake_endorsement_not_after(endorsement));
	shyake_endorsement_free(endorsement);
	return status ? 1 : 0;
}
```

The endorsement is not trusted yet. `shyake_endorsement_verify` checks the signature and the period,
and gives a `struct shyake_verified_endorsement`.

## Build and Test

```bash
make                # the static and the shared library, in build/default
make test           # all tests but the slow one
make test-shared    # the example of this page, with the shared library
make test-slow      # scrypt with N = 1048576, 1 GiB of memory
make test-asan      # the tests under AddressSanitizer and UndefinedBehaviorSanitizer
make test-tsan      # the start of the library under ThreadSanitizer
make fuzz           # each fuzz target for FUZZ_TIME seconds, 60 by default
make check-symbols  # both libraries define the listed functions and no others
make check-platform # pthread, libsodium, and system headers stay in their three files
make check-vendor   # third_party/ is the upstream release, byte for byte (needs the network)
make check-format   # clang-format, on our own code only
make format
make clean
```

`CC`, `CFLAGS`, `LDFLAGS`, and `WERROR=-Werror` work as usual. `B` names the build directory, so
two compilers can build side by side:

```bash
make B=build/clang CC=clang WERROR=-Werror test
```

`make -j4 fuzz` runs four fuzz targets at the same time. The seeds of the public API come from the
vectors. The corpus stays in `build/fuzz/corpus`, and an input that fails goes to `build/fuzz`.

## Shared Library and Versions

The shared library exports the functions of `include/shyake.h`, which `test/exports.txt` lists. The
tests link the static library, except `make test-shared`.

`SHYAKE_VERSION` in the header is the only place that holds the version, `MAJOR.MINOR.PATCH`:

- `MAJOR` grows when a program built with an older version may stop working: a function goes away,
  or a function, a type, a status, or a constant changes its meaning or its value.
- `MINOR` grows when functions, types, or statuses are added.
- `PATCH` grows for every other release.
- `MAJOR` is 0 until the first release, 1.0.0. Until then every change may break a program, and no
  distribution should package the library.

| | Linux and the BSDs | macOS |
|---|---|---|
| File | `libshyake.so.MAJOR.MINOR.PATCH` | `libshyake.MAJOR.MINOR.PATCH.dylib` |
| Name in programs | soname `libshyake.so.MAJOR` | install name `@rpath/libshyake.MAJOR.dylib` |
| Oldest version that will do | not recorded | compatibility version `MAJOR.MINOR.0` |

`shared.sh` builds and checks these names. macOS refuses to start a program that needs a newer
`MINOR` than the installed one. An application bundle sets its own `@rpath`, and a package manager
changes the install name to a full path.

## Internal Layers

[src/crypto.h](src/crypto.h) holds the algorithms of §3.5 behind one interface, and the object layer
is built on it. Its functions return an `enum shy_err` ([src/error.h](src/error.h)). After
`SHY_ERR_ARGUMENT` the outputs are as they were, because the lengths may be wrong. After any other
error they are zero. Each function wipes them itself and does not rely on mlkem-native,
mldsa-native, or libsodium for it. The AEAD works in place, so there a failure also wipes the input.
This layer checks lengths and values that change what an algorithm does. The public API checks for
`NULL`.

Three files hold everything that depends on the platform, and a port replaces them:

| File | What it holds |
|---|---|
| `src/random.c` | The random bytes of the operating system |
| `src/lock.c` | The lock for the start, with pthread and C11 atomics |
| `src/sodium.c` | Every call to libsodium |

## Randomness

`shy_random` asks the operating system for every random byte: `getrandom` on Linux and Android,
and `getentropy` on macOS and the BSDs. When that fails, the operation returns `SHY_ERR_RANDOM`. No
weaker source takes over, and nothing aborts. libsodium 1.0.18 aborts in `sodium_init` when the
system has no random bytes, so the library asks for one byte before it calls `sodium_init`.

## Deterministic Functions

SPEC.md §19.1 keeps deterministic key generation, encapsulation, and signing out of production
code. The library has none, in any build. `src/mlkem.c` and `src/mldsa.c` include the vendored
sources with every upstream function `static`, so no other file can call the upstream ones.

The vectors run the production functions. A test program links `test/fake_random.o`, which defines
`shy_random` with bytes that the test chose, before `libshyake.a`. The linker then leaves
`src/random.c` out. `test/deterministic.c` wraps this for the vectors.

This depends on how a linker takes members from a static archive, so the tests link the static
library. The shared library binds `shy_random` inside itself, and link-time optimization may inline
it. `test/fake_alloc.o` replaces `src/alloc.c` in the same way, to make an allocation fail.

`shy_mldsa_keypair_from_seed` is a production function: the recovery key needs it (§5.8).

## Stack

ML-DSA-87 needs a large stack. With gcc 13 at `-O2` on x86-64, a thread that signs uses about
119 KiB, one that generates, checks, or verifies about 85 KiB, and one that uses ML-KEM about
38 KiB. A client that calls the library from a thread gives it at least 256 KiB. The default of
musl, 128 KiB, is too close.

## Vendored Code

| Directory | Upstream | Tag | Commit |
|---|---|---|---|
| `third_party/mlkem-native` | `github.com/pq-code-package/mlkem-native` | v2.1.0 | `4d69d6b0358e678e3a694ea1bb8404a41770f68e` |
| `third_party/mldsa-native` | `github.com/pq-code-package/mldsa-native` | v2.1.0 | `c9999d77599a9f0f0281ad745ad59a83f177b22c` |

Each holds `LICENSE` and the source directory (`mlkem/` or `mldsa/`) unmodified, without the
assembly: `src/native`, `src/fips202/native`, and `*_asm.S`. Our settings are in
`src/mlkem_config.h` and `src/mldsa_config.h`: the random bytes come from `shy_random`, and
`shy_wipe` does the zeroization.

To update:

1. Read the upstream release notes and the changes to `mlkem_native_config.h`,
   `mldsa_native_config.h`, and the two public headers.
2. Change `TAG` and the two commits in `third_party/vendor.sh`, and the table above.
3. Run the script, then every test:

   ```bash
   third_party/vendor.sh update
   ```

4. Check that `pk_from_sk` still checks the ranges of `s1` and `s2`, `t0`, and `tr`, and that
   `check_pk` still reads only the coefficients. `src/mldsa.c` and `src/mlkem.c` rely on both, and
   `test/test_keys.c` tests both.
5. Commit the vendored files on their own.

## Word List

`src/words.c` is `bip-0039/english.txt` of `bitcoin/bips`, as a table. `test/test_api.c` writes the
table as that file again and compares its SHA-256 with the one in
[conformance/README.md](../../conformance/README.md).

## Test Data

- `../../conformance/vectors/`: `primitives.json`, `keys.json`, `address.json`, `text_form.json`,
  `endorsement.json`, `burn.json`, `replacement.json`, `fingerprint.json`, `recovery_phrase.json`,
  and `randomart.json`.
- `test/data/mldsa_range.json`: ML-DSA-87 keys that only a range check of `s1` or `s2` refuses, made
  by `test/data/mldsa_range.py` with dilithium-py.
- The examples of FIPS 180-4, RFC 4231, RFC 5869, RFC 7914, and RFC 8439, in the test sources.
