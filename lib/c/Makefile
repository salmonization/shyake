.POSIX:

CC = cc
CLANG = clang
AR = ar
NM = nm
CLANG_FORMAT = clang-format
PKG_CONFIG = pkg-config
CFLAGS = -O2 -g
LDFLAGS =
WERROR =

# Shared library version: MAJOR.MINOR.PATCH.
# Pre-1.0: SONAME/install_name uses MAJOR (0); macOS compatibility_version
# tracks MAJOR.MINOR.0 (0.1.0) because Apple ld rejects 0.0.0.
API_MAJOR = 0
API_MINOR = 1
API_PATCH = 0
API_VER = $(API_MAJOR).$(API_MINOR).$(API_PATCH)
MACOS_COMPAT = $(API_MAJOR).$(API_MINOR).0

# Where a build goes. The sanitizer and fuzz targets use their own.
B = build/default
FUZZ_TIME = 60
VECTORS = ../../conformance/vectors

WARNINGS = -Wall -Wextra -Wshadow -Wconversion -Wsign-conversion \
	-Wpointer-arith -Wstrict-prototypes -Wmissing-prototypes $(WERROR)
# An assignment has the exit status of its command, so a pkg-config that fails
# stops the build.
SODIUM_CFLAGS = cflags=`$(PKG_CONFIG) --cflags libsodium`
SODIUM_LIBS = libs=`$(PKG_CONFIG) --libs libsodium`
SHY_CFLAGS = -std=c11 -pedantic $(WARNINGS) -fPIC -fvisibility=hidden \
	-pthread -Iinclude -Isrc $$cflags
COMPILE = $(SODIUM_CFLAGS) && $(CC) $(SHY_CFLAGS) $(CFLAGS) -c -o $@
TEST_COMPILE = $(COMPILE) -Itest
LINK = $(SODIUM_LIBS) && $(CC) $(CFLAGS) $(LDFLAGS) -pthread -o $@
FUZZ_LINK = $(SODIUM_CFLAGS) && $(LINK) $(SHY_CFLAGS) -Itest

SAN = -fsanitize=address,undefined -fno-sanitize-recover=all \
	-fno-omit-frame-pointer

LIB = $(B)/libshyake.a
SHLIB_STAMP = $(B)/shlib.stamp
LIB_OBJS = $(B)/address.o $(B)/api.o $(B)/endorsement.o $(B)/fingerprint.o \
	$(B)/keys.o $(B)/lock.o $(B)/mldsa.o $(B)/mlkem.o $(B)/phrase.o \
	$(B)/random.o $(B)/sodium.o $(B)/statements.o $(B)/textform.o \
	$(B)/wire.o
PUB_HDR = include/shyake.h
HDRS = $(PUB_HDR) src/crypto.h src/error.h src/internal.h src/lock.h \
	src/random.h src/types.h
TEST_HDRS = $(HDRS) test/check.h test/deterministic.h test/fake_random.h \
	test/hex.h test/json.h
TESTS = $(B)/test_init_once $(B)/test_keys $(B)/test_no_random \
	$(B)/test_random_failure $(B)/test_random_source $(B)/test_symmetric \
	$(B)/test_threads $(B)/test_vectors $(B)/test_objects
FUZZ_FLAGS = -max_total_time=$(FUZZ_TIME) -max_len=16384 -len_control=0 \
	-print_final_stats=1 -artifact_prefix=$(B)/

.PHONY: all shared test test-slow test-asan test-tsan fuzz fuzz-run \
	check-symbols check-shared check-isolation check-vendor check-format \
	format clean

all: $(LIB) $(SHLIB_STAMP)

shared: $(SHLIB_STAMP)

$(LIB): $(LIB_OBJS)
	rm -f $@
	$(AR) rc $@ $(LIB_OBJS)

$(SHLIB_STAMP): $(LIB_OBJS)
	$(SODIUM_LIBS) && os=`uname -s` && \
	if [ "$$os" = "Darwin" ]; then \
		real="$(B)/libshyake.$(API_VER).dylib"; \
		soname="libshyake.$(API_MAJOR).dylib"; \
		$(CC) $(CFLAGS) $(LDFLAGS) -pthread -dynamiclib \
			-install_name "@rpath/$$soname" \
			-compatibility_version $(MACOS_COMPAT) \
			-current_version $(API_VER) \
			-o "$$real" $(LIB_OBJS) $$libs && \
		ln -sf "libshyake.$(API_VER).dylib" "$(B)/$$soname" && \
		ln -sf "$$soname" "$(B)/libshyake.dylib"; \
	else \
		real="$(B)/libshyake.so.$(API_VER)"; \
		soname="libshyake.so.$(API_MAJOR)"; \
		$(CC) $(CFLAGS) $(LDFLAGS) -pthread -shared \
			-Wl,-soname,"$$soname" \
			-o "$$real" $(LIB_OBJS) $$libs && \
		ln -sf "libshyake.so.$(API_VER)" "$(B)/$$soname" && \
		ln -sf "$$soname" "$(B)/libshyake.so"; \
	fi
	touch $@

$(B)/stamp:
	mkdir -p $(B)
	touch $@

$(B)/address.o: src/address.c $(HDRS) $(B)/stamp
	$(COMPILE) src/address.c
$(B)/api.o: src/api.c $(HDRS) $(B)/stamp
	$(COMPILE) src/api.c
$(B)/endorsement.o: src/endorsement.c $(HDRS) $(B)/stamp
	$(COMPILE) src/endorsement.c
$(B)/fingerprint.o: src/fingerprint.c $(HDRS) $(B)/stamp
	$(COMPILE) src/fingerprint.c
$(B)/keys.o: src/keys.c $(HDRS) $(B)/stamp
	$(COMPILE) src/keys.c
$(B)/lock.o: src/lock.c src/lock.h src/error.h $(B)/stamp
	$(COMPILE) src/lock.c
$(B)/mldsa.o: src/mldsa.c src/mldsa_config.h $(HDRS) $(B)/stamp \
		third_party/mldsa-native/mldsa/mldsa_native.c
	$(COMPILE) src/mldsa.c
$(B)/mlkem.o: src/mlkem.c src/mlkem_config.h $(HDRS) $(B)/stamp \
		third_party/mlkem-native/mlkem/mlkem_native.c
	$(COMPILE) src/mlkem.c
$(B)/phrase.o: src/phrase.c src/bip39_words.h $(HDRS) $(B)/stamp
	$(COMPILE) src/phrase.c
$(B)/random.o: src/random.c $(HDRS) $(B)/stamp
	$(COMPILE) src/random.c
$(B)/sodium.o: src/sodium.c $(HDRS) $(B)/stamp
	$(COMPILE) src/sodium.c
$(B)/statements.o: src/statements.c $(HDRS) $(B)/stamp
	$(COMPILE) src/statements.c
$(B)/textform.o: src/textform.c $(HDRS) $(B)/stamp
	$(COMPILE) src/textform.c
$(B)/wire.o: src/wire.c $(HDRS) $(B)/stamp
	$(COMPILE) src/wire.c

$(B)/check.o: test/check.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/check.c
$(B)/deterministic.o: test/deterministic.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/deterministic.c
$(B)/fake_random.o: test/fake_random.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/fake_random.c
$(B)/hex.o: test/hex.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/hex.c
$(B)/json.o: test/json.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/json.c
$(B)/test_init_once.o: test/test_init_once.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_init_once.c
$(B)/test_keys.o: test/test_keys.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_keys.c
$(B)/test_no_random.o: test/test_no_random.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_no_random.c
$(B)/test_objects.o: test/test_objects.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_objects.c
$(B)/test_random_failure.o: test/test_random_failure.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_random_failure.c
$(B)/test_random_source.o: test/test_random_source.c src/random.c \
		$(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_random_source.c
$(B)/test_scrypt_slow.o: test/test_scrypt_slow.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_scrypt_slow.c
$(B)/test_symmetric.o: test/test_symmetric.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_symmetric.c
$(B)/test_threads.o: test/test_threads.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_threads.c
$(B)/test_vectors.o: test/test_vectors.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_vectors.c

# fake_random.o comes before the library, so random.o stays out of the program.
INIT_ONCE = $(B)/test_init_once.o $(B)/check.o $(B)/fake_random.o $(LIB)
$(B)/test_init_once: $(INIT_ONCE)
	$(LINK) $(INIT_ONCE) $$libs
KEYS = $(B)/test_keys.o $(B)/check.o $(B)/json.o $(LIB)
$(B)/test_keys: $(KEYS)
	$(LINK) $(KEYS) $$libs
NO_RANDOM = $(B)/test_no_random.o $(B)/check.o $(LIB)
$(B)/test_no_random: $(NO_RANDOM)
	$(LINK) $(NO_RANDOM) $$libs
OBJECTS = $(B)/test_objects.o $(B)/check.o $(B)/fake_random.o $(B)/hex.o \
	$(B)/json.o $(LIB)
$(B)/test_objects: $(OBJECTS)
	$(LINK) $(OBJECTS) $$libs
RANDOM_FAILURE = $(B)/test_random_failure.o $(B)/check.o $(B)/fake_random.o \
	$(B)/json.o $(LIB)
$(B)/test_random_failure: $(RANDOM_FAILURE)
	$(LINK) $(RANDOM_FAILURE) $$libs
RANDOM_SOURCE = $(B)/test_random_source.o $(B)/check.o $(B)/fake_random.o \
	$(LIB)
$(B)/test_random_source: $(RANDOM_SOURCE)
	$(LINK) $(RANDOM_SOURCE) $$libs
SCRYPT_SLOW = $(B)/test_scrypt_slow.o $(B)/check.o $(B)/hex.o $(LIB)
$(B)/test_scrypt_slow: $(SCRYPT_SLOW)
	$(LINK) $(SCRYPT_SLOW) $$libs
SYMMETRIC = $(B)/test_symmetric.o $(B)/check.o $(B)/hex.o $(LIB)
$(B)/test_symmetric: $(SYMMETRIC)
	$(LINK) $(SYMMETRIC) $$libs
THREADS = $(B)/test_threads.o $(B)/check.o $(LIB)
$(B)/test_threads: $(THREADS)
	$(LINK) $(THREADS) $$libs
VECTOR_OBJS = $(B)/test_vectors.o $(B)/check.o $(B)/deterministic.o \
	$(B)/fake_random.o $(B)/json.o $(LIB)
$(B)/test_vectors: $(VECTOR_OBJS)
	$(LINK) $(VECTOR_OBJS) $$libs

test: $(TESTS)
	$(B)/test_random_source
	$(B)/test_no_random
	$(B)/test_random_failure $(VECTORS)
	$(B)/test_init_once
	$(B)/test_threads
	$(B)/test_symmetric
	$(B)/test_vectors $(VECTORS)
	$(B)/test_keys $(VECTORS) test/data
	$(B)/test_objects $(VECTORS) ../../conformance/README.md

# 1 GiB of memory.
test-slow: $(B)/test_scrypt_slow
	$(B)/test_scrypt_slow

test-asan:
	$(MAKE) B=build/asan CFLAGS='-O1 -g $(SAN)' test

test-tsan:
	$(MAKE) B=build/tsan CFLAGS='-O1 -g -fsanitize=thread' \
		build/tsan/test_init_once build/tsan/test_threads
	build/tsan/test_init_once
	build/tsan/test_threads

$(B)/fuzz_mldsa_key: fuzz/fuzz_mldsa_key.c fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_mldsa_key.c $(LIB) $$libs
$(B)/fuzz_mldsa_verify: fuzz/fuzz_mldsa_verify.c fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_mldsa_verify.c $(LIB) $$libs
DECAPS = $(B)/deterministic.o $(B)/fake_random.o $(LIB)
$(B)/fuzz_mlkem_decaps: fuzz/fuzz_mlkem_decaps.c fuzz/fuzz.h $(DECAPS)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_mlkem_decaps.c $(DECAPS) $$libs
$(B)/fuzz_mlkem_key: fuzz/fuzz_mlkem_key.c fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_mlkem_key.c $(LIB) $$libs
$(B)/fuzz_address: fuzz/fuzz_address.c fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_address.c $(LIB) $$libs
$(B)/fuzz_textform: fuzz/fuzz_textform.c fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_textform.c $(LIB) $$libs
$(B)/fuzz_endorsement: fuzz/fuzz_endorsement.c fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_endorsement.c $(LIB) $$libs
$(B)/fuzz_burn: fuzz/fuzz_burn.c fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_burn.c $(LIB) $$libs
$(B)/fuzz_replacement: fuzz/fuzz_replacement.c fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_replacement.c $(LIB) $$libs
$(B)/fuzz_phrase: fuzz/fuzz_phrase.c fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_phrase.c $(LIB) $$libs
$(B)/fuzz_uri: fuzz/fuzz_uri.c fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_uri.c $(LIB) $$libs
$(B)/seeds: fuzz/seeds.c fuzz/fuzz.h $(B)/json.o $(LIB)
	$(FUZZ_LINK) fuzz/seeds.c $(B)/json.o $(LIB) $$libs

$(B)/corpus/stamp: $(B)/seeds
	mkdir -p $(B)/corpus/mldsa_key $(B)/corpus/mldsa_verify \
		$(B)/corpus/mlkem_decaps $(B)/corpus/mlkem_key \
		$(B)/corpus/address $(B)/corpus/textform \
		$(B)/corpus/endorsement $(B)/corpus/burn \
		$(B)/corpus/replacement $(B)/corpus/phrase \
		$(B)/corpus/uri
	$(B)/seeds $(B)/corpus $(VECTORS)
	touch $@
$(B)/run-mldsa_key: $(B)/fuzz_mldsa_key $(B)/corpus/stamp
	$(B)/fuzz_mldsa_key $(FUZZ_FLAGS) $(B)/corpus/mldsa_key
$(B)/run-mldsa_verify: $(B)/fuzz_mldsa_verify $(B)/corpus/stamp
	$(B)/fuzz_mldsa_verify $(FUZZ_FLAGS) $(B)/corpus/mldsa_verify
$(B)/run-mlkem_decaps: $(B)/fuzz_mlkem_decaps $(B)/corpus/stamp
	$(B)/fuzz_mlkem_decaps $(FUZZ_FLAGS) $(B)/corpus/mlkem_decaps
$(B)/run-mlkem_key: $(B)/fuzz_mlkem_key $(B)/corpus/stamp
	$(B)/fuzz_mlkem_key $(FUZZ_FLAGS) $(B)/corpus/mlkem_key
$(B)/run-address: $(B)/fuzz_address $(B)/corpus/stamp
	$(B)/fuzz_address $(FUZZ_FLAGS) $(B)/corpus/address
$(B)/run-textform: $(B)/fuzz_textform $(B)/corpus/stamp
	$(B)/fuzz_textform $(FUZZ_FLAGS) $(B)/corpus/textform
$(B)/run-endorsement: $(B)/fuzz_endorsement $(B)/corpus/stamp
	$(B)/fuzz_endorsement $(FUZZ_FLAGS) $(B)/corpus/endorsement
$(B)/run-burn: $(B)/fuzz_burn $(B)/corpus/stamp
	$(B)/fuzz_burn $(FUZZ_FLAGS) $(B)/corpus/burn
$(B)/run-replacement: $(B)/fuzz_replacement $(B)/corpus/stamp
	$(B)/fuzz_replacement $(FUZZ_FLAGS) $(B)/corpus/replacement
$(B)/run-phrase: $(B)/fuzz_phrase $(B)/corpus/stamp
	$(B)/fuzz_phrase $(FUZZ_FLAGS) $(B)/corpus/phrase
$(B)/run-uri: $(B)/fuzz_uri $(B)/corpus/stamp
	$(B)/fuzz_uri $(FUZZ_FLAGS) $(B)/corpus/uri
fuzz-run: $(B)/run-mldsa_key $(B)/run-mldsa_verify $(B)/run-mlkem_decaps \
	$(B)/run-mlkem_key $(B)/run-address $(B)/run-textform \
	$(B)/run-endorsement $(B)/run-burn $(B)/run-replacement \
	$(B)/run-phrase $(B)/run-uri

fuzz:
	$(MAKE) B=build/fuzz CC='$(CLANG)' FUZZ=-fsanitize=fuzzer \
		CFLAGS='-O1 -g -fsanitize=fuzzer-no-link $(SAN)' fuzz-run

# Static archive defines exactly the internal and public symbols of symbols.txt,
# excluding deterministic functions (SPEC.md §19.1) and un-namespaced internals.
check-symbols: $(LIB)
	$(NM) -P -g $(LIB) | sed -n 's/^_\{0,1\}\([^ ]*\) [A-TV-Z] .*/\1/p' | \
		LC_ALL=C sort | diff test/symbols.txt -

# Shared library exports only public shyake_* functions and carries the right
# SONAME (ELF) or install_name + compatibility/current versions (macOS).
check-shared: $(SHLIB_STAMP) test/test_shared.c $(PUB_HDR)
	os=`uname -s` && \
	if [ "$$os" = "Darwin" ]; then \
		real="$(B)/libshyake.$(API_VER).dylib"; \
		soname="@rpath/libshyake.$(API_MAJOR).dylib"; \
		otool -D "$$real" | tail -n +2 | grep -qx "$$soname" || \
			{ echo "bad install_name"; otool -D "$$real"; exit 1; }; \
		otool -L "$$real" | grep -F "$$soname" | \
			grep -q "compatibility version $(MACOS_COMPAT), current version $(API_VER)" || \
			{ echo "bad dylib versions"; otool -L "$$real"; exit 1; }; \
		$(NM) -P -g "$$real" | \
			sed -n 's/^_\{0,1\}\([^ ]*\) [A-TV-Z] .*/\1/p' | \
			LC_ALL=C sort | diff test/public_symbols.txt - && \
		$(CC) -std=c11 -pedantic $(WARNINGS) $(CFLAGS) -Iinclude \
			test/test_shared.c -L$(B) -lshyake \
			-Wl,-rpath,"$$PWD/$(B)" -o $(B)/test_shared && \
		$(B)/test_shared; \
	else \
		real="$(B)/libshyake.so.$(API_VER)"; \
		soname="libshyake.so.$(API_MAJOR)"; \
		readelf -d "$$real" | grep -q "SONAME.*\[$$soname\]" || \
			{ echo "bad SONAME"; readelf -d "$$real"; exit 1; }; \
		$(NM) -P -g -D "$$real" | \
			sed -n 's/^\([^ ]*\) [A-TV-Z] .*/\1/p' | \
			grep -vE '^(__bss_start|_edata|_end|_fini|_init)$$' | \
			LC_ALL=C sort | diff test/public_symbols.txt - && \
		$(CC) -std=c11 -pedantic $(WARNINGS) $(CFLAGS) -Iinclude \
			test/test_shared.c -L$(B) -lshyake \
			-Wl,-rpath,"$$PWD/$(B)" -o $(B)/test_shared && \
		$(B)/test_shared; \
	fi

# Platform-specific code stays in its own single source file (Requirement 8).
check-isolation:
	@files=`grep -l 'pthread' src/*.[ch]`; \
	[ "$$files" = "src/lock.c" ] || { echo "pthread outside src/lock.c: $$files"; exit 1; }
	@files=`grep -l 'sodium\.h' src/*.[ch]`; \
	[ "$$files" = "src/sodium.c" ] || { echo "sodium.h outside src/sodium.c: $$files"; exit 1; }
	@files=`grep -lE 'SYS_getrandom|getentropy' src/*.[ch]`; \
	[ "$$files" = "src/random.c" ] || { echo "OS RNG outside src/random.c: $$files"; exit 1; }

check-vendor:
	third_party/vendor.sh check

format:
	$(CLANG_FORMAT) -i include/*.h src/*.[ch] test/*.[ch] fuzz/*.[ch]

check-format:
	$(CLANG_FORMAT) --dry-run -Werror include/*.h src/*.[ch] test/*.[ch] fuzz/*.[ch]

clean:
	rm -rf build
