# libshyake

The C implementation of the Shyake object layer, for every C client. It holds the cryptographic
layer of [SPEC.md](../../SPEC.md) §3.5 behind [src/crypto.h](src/crypto.h), and the public C API
in [include/shyake.h](include/shyake.h) with opaque handles for addresses, hosts, text forms, keys,
fingerprints, verification URIs, randomart, recovery phrases, Key Endorsements, Burn Statements,
and Identity Replacement Statements.

The library does no I/O and never prints. Every fallible public function returns a `shyake_err`
code and never uses `errno` to report an error. Conformance failure codes map to the exact strings
of [conformance/README.md](../../conformance/README.md) via `shyake_err_reason`. Every handle is
allocated by the library and released by its `*_free` function, which wipes any secret material
first and does nothing on `NULL`.

## Public API Example

```c
#include <stdint.h>
#include <stdio.h>

#include "shyake.h"

int inspect_endorsement(const uint8_t *bytes, size_t len,
			const shyake_dsa_public_key *identity_pk, uint64_t now)
{
	shyake_endorsement	    *end = NULL;
	shyake_verified_endorsement *ve = NULL;
	shyake_err		     err;

	err = shyake_init();
	if (err != SHYAKE_OK)
		return 1;

	err = shyake_endorsement_decode(&end, bytes, len);
	if (err != SHYAKE_OK) {
		const char *reason = shyake_err_reason(err);
		fprintf(stderr, "decode failed: %s\n",
			reason ? reason : "error");
		return 1;
	}

	err = shyake_endorsement_verify(&ve, end, identity_pk);
	shyake_endorsement_free(end);
	if (err != SHYAKE_OK) {
		const char *reason = shyake_err_reason(err);
		fprintf(stderr, "verify failed: %s\n",
			reason ? reason : "error");
		return 1;
	}

	if (!shyake_verified_endorsement_valid_at(ve, now)) {
		shyake_verified_endorsement_free(ve);
		return 1;
	}

	shyake_verified_endorsement_free(ve);
	return 0;
}
```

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

## Platform Isolation

Platform-specific code stays in three files so a port to a system without pthreads or libsodium
(such as Plan 9 / 9front for `9shyake`) replaces only those files:

- `src/random.c`: OS CSPRNG (`SYS_getrandom` on Linux/Android, `getentropy` on macOS/BSD).
- `src/lock.c`: one-time initialization synchronization (`<pthread.h>` and `<stdatomic.h>`).
- `src/sodium.c`: all calls to libsodium (`<sodium.h>`).

`make check-isolation` checks that no other file in `src/` references `pthread`, `sodium.h`,
`SYS_getrandom`, or `getentropy`.

## Build and Test

```bash
make                 # build/default/libshyake.a and shared library
make shared          # shared library only
make test            # all tests but the slow one (linked against libshyake.a)
make test-slow       # scrypt with N = 1048576, 1 GiB of memory
make test-asan       # the tests under AddressSanitizer and UndefinedBehaviorSanitizer
make test-tsan       # concurrent initialization under ThreadSanitizer
make fuzz            # each fuzz target for FUZZ_TIME seconds, 60 by default
make check-symbols   # static archive defines test/symbols.txt and no others
make check-shared    # shared library SONAME/install_name, public_symbols.txt, smoke link
make check-isolation # platform dependencies stay in random.c, lock.c, and sodium.c
make check-vendor    # third_party/ is the upstream release, byte for byte (needs the network)
make check-format    # clang-format, on our own code only
make format
make clean
```

`CC`, `CFLAGS`, `LDFLAGS`, and `WERROR=-Werror` work as usual. `B` names the build directory, so
two compilers can build side by side:

```bash
make B=build/clang CC=clang WERROR=-Werror all test check-symbols check-shared
```

`make -j4 fuzz` runs the fuzz targets in parallel. The corpus stays in `build/fuzz/corpus`, seeded
from `conformance/vectors/`, and a failing input goes to `build/fuzz`.

## Shared Library and Versioning

All object files are compiled with `-fPIC -fvisibility=hidden`. Only declarations marked
`SHYAKE_API` in [include/shyake.h](include/shyake.h) are exported from the shared library.

Versions follow `MAJOR.MINOR.PATCH` (currently `0.1.0`):

- `MAJOR` is the ABI version. It stays `0` until `1.0.0`, then bumps only on breaking ABI changes
  (removing a symbol, changing a signature, or renumbering an enum value).
- `MINOR` bumps when new public symbols or backwards-compatible features are added.
- `PATCH` bumps for bug fixes that add no new symbols.

On ELF platforms (Linux, BSD), the build produces `libshyake.so.0.1.0` with SONAME
`libshyake.so.0`, plus symlinks `libshyake.so.0` and `libshyake.so`. On macOS, it produces
`libshyake.0.1.0.dylib` with `install_name` `@rpath/libshyake.0.dylib`, `compatibility_version`
`0.1.0` (Apple `ld` rejects `0.0.0`, so pre-1.0 tracks `MAJOR.MINOR.0` and `1.0.0` onward tracks
`MAJOR.0.0`), and `current_version` `0.1.0`, plus symlinks `libshyake.0.dylib` and
`libshyake.dylib`.

## Initialization and Randomness

`shy_random` asks the operating system for every random byte: `getrandom` on Linux and Android,
and `getentropy` on macOS and the BSDs. When that fails, the operation returns `SHY_ERR_RANDOM`
(`SHYAKE_ERR_RANDOM`). No weaker source takes over, and nothing aborts.

libsodium 1.0.18 aborts in `sodium_init` when the system has no random bytes, so the library asks
for one byte and wipes it before calling `sodium_init`. Initialization is synchronized in
`src/lock.c` with a C11 atomic acquire/release fast path over a mutex slow path: after the first
successful initialization, calls to SHA-256, HMAC, HKDF, AEAD, and scrypt take no lock.

Call `shyake_init()` explicitly before entering a sandbox that denies `getrandom` (such as a
seccomp filter). Once `shyake_init()` returns `SHYAKE_OK`, all deterministic operations keep
working inside the sandbox while operations that need fresh randomness fail cleanly with
`SHYAKE_ERR_RANDOM`. Symmetric functions still initialize lazily on first use when `shyake_init()`
was not called earlier, so un-sandboxed callers do not break.

## Deterministic Functions

SPEC.md §19.1 keeps deterministic key generation, encapsulation, and signing out of production
code. The library has none, in any build. `src/mlkem.c` and `src/mldsa.c` include the vendored
sources with every upstream function `static`, so no other file can call the upstream ones.

The vectors run the production functions. Test programs link `test/fake_random.o`, which defines
`shy_random` with bytes that the test chose, before `libshyake.a`. The linker then leaves
`src/random.c` out. Tests continue to link against the static archive `libshyake.a`, because a
shared library binds `shy_random` internally.

`shy_mldsa_keypair_from_seed` and `shyake_recovery_key_from_seed` are production functions: the
recovery key needs seeded ML-DSA-87 derivation (§5.8).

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

## Test Data

- `../../conformance/vectors/`: `primitives.json`, `keys.json`, `address.json`, `text_form.json`,
  `endorsement.json`, `burn.json`, `replacement.json`, `fingerprint.json`, `recovery_phrase.json`,
  and `randomart.json`.
- `test/data/mldsa_range.json`: ML-DSA-87 keys that only a range check of `s1` or `s2` refuses, made
  by `test/data/mldsa_range.py` with dilithium-py.
- The examples of FIPS 180-4, RFC 4231, RFC 5869, RFC 7914, and RFC 8439, in the test sources.
