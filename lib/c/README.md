# libshyake

The C implementation of the Shyake object layer, for every C client. This round holds only the
cryptographic layer: the algorithms of [SPEC.md](../../SPEC.md) §3.5 behind one internal interface,
[src/crypto.h](src/crypto.h). The objects of §6 and §14 and the public header come next.

The library does no I/O and never prints. Every function that can fail returns an `enum shy_err`
([src/error.h](src/error.h)), and none sets `errno` to report an error.

After `SHY_ERR_ARGUMENT` the outputs are as they were, because the lengths may be wrong. After any
other error they are zero. Each function wipes them itself and does not rely on mlkem-native,
mldsa-native, or libsodium for it. The AEAD works in place, so there a failure also wipes the input.

The layer checks lengths and values that change what an algorithm does. It does not check for `NULL`
where a buffer is required: that belongs to the public API, where a caller's arguments come in.

## Dependencies

- A C11 compiler, a POSIX.1-2008 system, and `make`. Linux, Android, macOS, and the BSDs have a
  random source. Windows has none yet. CI builds and tests on Linux and
  macOS. Nobody has built it on a BSD: `src/random.c` follows the manual pages and headers there.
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

## Build and Test

```bash
make                # build/default/libshyake.a
make test           # all tests but the slow one
make test-slow      # scrypt with N = 1048576, 1 GiB of memory
make test-asan      # the tests under AddressSanitizer and UndefinedBehaviorSanitizer
make test-tsan      # the first use of libsodium under ThreadSanitizer
make fuzz           # each fuzz target for FUZZ_TIME seconds, 60 by default
make check-symbols  # the library defines the functions of test/symbols.txt and no others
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

`make -j4 fuzz` runs the four fuzz targets at the same time. The corpus stays in
`build/fuzz/corpus`, and an input that fails goes to `build/fuzz`.

## Randomness

`shy_random` asks the operating system for every random byte: `getrandom` on Linux and Android,
and `getentropy` on macOS and the BSDs. When that fails, the operation returns `SHY_ERR_RANDOM`. No
weaker source takes over, and nothing aborts. libsodium 1.0.18 aborts in `sodium_init` when the
system has no random bytes, so the library asks for one byte before it calls `sodium_init`. The
first function that needs libsodium starts it.

So the first use of any symmetric function needs a random byte, SHA-256 included, also when the
program called `sodium_init` itself. A program that enters a sandbox without `getrandom`, such as a
seccomp filter, calls one of these functions before that. Otherwise it gets `SHY_ERR_RANDOM`.

## Deterministic Functions

SPEC.md §19.1 keeps deterministic key generation, encapsulation, and signing out of production
code. The library has none, in any build. `src/mlkem.c` and `src/mldsa.c` include the vendored
sources with every upstream function `static`, so no other file can call the upstream ones.

The vectors run the production functions. A test program links `test/fake_random.o`, which defines
`shy_random` with bytes that the test chose, before `libshyake.a`. The linker then leaves
`src/random.c` out. `test/deterministic.c` wraps this for the vectors.

This depends on how a linker takes members from a static archive. A shared library binds
`shy_random` inside itself, and link-time optimization may inline it. A build that adds either one
keeps a plain static archive for the tests, or replaces the random source in another way.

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

## Test Data

- `../../conformance/vectors/primitives.json` and `keys.json`.
- `test/data/mldsa_range.json`: ML-DSA-87 keys that only a range check of `s1` or `s2` refuses, made
  by `test/data/mldsa_range.py` with dilithium-py.
- The examples of FIPS 180-4, RFC 4231, RFC 5869, RFC 7914, and RFC 8439, in the test sources.
