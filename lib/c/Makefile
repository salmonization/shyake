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
	-pthread -Isrc $$cflags
COMPILE = $(SODIUM_CFLAGS) && $(CC) $(SHY_CFLAGS) $(CFLAGS) -c -o $@
TEST_COMPILE = $(COMPILE) -Itest
LINK = $(SODIUM_LIBS) && $(CC) $(CFLAGS) $(LDFLAGS) -pthread -o $@
FUZZ_LINK = $(SODIUM_CFLAGS) && $(LINK) $(SHY_CFLAGS) -Itest

SAN = -fsanitize=address,undefined -fno-sanitize-recover=all \
	-fno-omit-frame-pointer

LIB = $(B)/libshyake.a
LIB_OBJS = $(B)/mldsa.o $(B)/mlkem.o $(B)/random.o $(B)/sodium.o
HDRS = src/crypto.h src/error.h src/random.h src/types.h
TEST_HDRS = $(HDRS) test/check.h test/deterministic.h test/fake_random.h \
	test/hex.h test/json.h
TESTS = $(B)/test_keys $(B)/test_no_random $(B)/test_random_failure \
	$(B)/test_random_source $(B)/test_symmetric $(B)/test_threads \
	$(B)/test_vectors
FUZZ_FLAGS = -max_total_time=$(FUZZ_TIME) -max_len=8192 -len_control=0 \
	-print_final_stats=1 -artifact_prefix=$(B)/

.PHONY: all test test-slow test-asan test-tsan fuzz fuzz-run check-symbols \
	check-vendor check-format format clean

all: $(LIB)

$(LIB): $(LIB_OBJS)
	rm -f $@
	$(AR) rc $@ $(LIB_OBJS)

$(B)/stamp:
	mkdir -p $(B)
	touch $@

$(B)/mldsa.o: src/mldsa.c src/mldsa_config.h $(HDRS) $(B)/stamp \
		third_party/mldsa-native/mldsa/mldsa_native.c
	$(COMPILE) src/mldsa.c
$(B)/mlkem.o: src/mlkem.c src/mlkem_config.h $(HDRS) $(B)/stamp \
		third_party/mlkem-native/mlkem/mlkem_native.c
	$(COMPILE) src/mlkem.c
$(B)/random.o: src/random.c $(HDRS) $(B)/stamp
	$(COMPILE) src/random.c
$(B)/sodium.o: src/sodium.c $(HDRS) $(B)/stamp
	$(COMPILE) src/sodium.c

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
$(B)/test_keys.o: test/test_keys.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_keys.c
$(B)/test_no_random.o: test/test_no_random.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_no_random.c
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
KEYS = $(B)/test_keys.o $(B)/check.o $(B)/json.o $(LIB)
$(B)/test_keys: $(KEYS)
	$(LINK) $(KEYS) $$libs
NO_RANDOM = $(B)/test_no_random.o $(B)/check.o $(LIB)
$(B)/test_no_random: $(NO_RANDOM)
	$(LINK) $(NO_RANDOM) $$libs
RANDOM_FAILURE = $(B)/test_random_failure.o $(B)/check.o $(B)/fake_random.o \
	$(B)/json.o $(LIB)
$(B)/test_random_failure: $(RANDOM_FAILURE)
	$(LINK) $(RANDOM_FAILURE) $$libs
RANDOM_SOURCE = $(B)/test_random_source.o $(B)/check.o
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
	$(B)/test_threads
	$(B)/test_symmetric
	$(B)/test_vectors $(VECTORS)
	$(B)/test_keys $(VECTORS) test/data

# 1 GiB of memory.
test-slow: $(B)/test_scrypt_slow
	$(B)/test_scrypt_slow

test-asan:
	$(MAKE) B=build/asan CFLAGS='-O1 -g $(SAN)' test

test-tsan:
	$(MAKE) B=build/tsan CFLAGS='-O1 -g -fsanitize=thread' \
		build/tsan/test_threads
	build/tsan/test_threads

$(B)/fuzz_mldsa_key: fuzz/fuzz_mldsa_key.c fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_mldsa_key.c $(LIB) $$libs
$(B)/fuzz_mldsa_verify: fuzz/fuzz_mldsa_verify.c fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_mldsa_verify.c $(LIB) \
		$$libs
DECAPS = $(B)/deterministic.o $(B)/fake_random.o $(LIB)
$(B)/fuzz_mlkem_decaps: fuzz/fuzz_mlkem_decaps.c fuzz/fuzz.h $(DECAPS)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_mlkem_decaps.c $(DECAPS) \
		$$libs
$(B)/fuzz_mlkem_key: fuzz/fuzz_mlkem_key.c fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_mlkem_key.c $(LIB) $$libs
$(B)/seeds: fuzz/seeds.c fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) fuzz/seeds.c $(LIB) $$libs

$(B)/corpus/stamp: $(B)/seeds
	mkdir -p $(B)/corpus/mldsa_key $(B)/corpus/mldsa_verify \
		$(B)/corpus/mlkem_decaps $(B)/corpus/mlkem_key
	$(B)/seeds $(B)/corpus
	touch $@
$(B)/run-mldsa_key: $(B)/fuzz_mldsa_key $(B)/corpus/stamp
	$(B)/fuzz_mldsa_key $(FUZZ_FLAGS) $(B)/corpus/mldsa_key
$(B)/run-mldsa_verify: $(B)/fuzz_mldsa_verify $(B)/corpus/stamp
	$(B)/fuzz_mldsa_verify $(FUZZ_FLAGS) $(B)/corpus/mldsa_verify
$(B)/run-mlkem_decaps: $(B)/fuzz_mlkem_decaps $(B)/corpus/stamp
	$(B)/fuzz_mlkem_decaps $(FUZZ_FLAGS) $(B)/corpus/mlkem_decaps
$(B)/run-mlkem_key: $(B)/fuzz_mlkem_key $(B)/corpus/stamp
	$(B)/fuzz_mlkem_key $(FUZZ_FLAGS) $(B)/corpus/mlkem_key
fuzz-run: $(B)/run-mldsa_key $(B)/run-mldsa_verify $(B)/run-mlkem_decaps \
	$(B)/run-mlkem_key

fuzz:
	$(MAKE) B=build/fuzz CC='$(CLANG)' FUZZ=-fsanitize=fuzzer \
		CFLAGS='-O1 -g -fsanitize=fuzzer-no-link $(SAN)' fuzz-run

# The library defines exactly the functions of crypto.h and random.h, so none
# of the deterministic ones that SPEC.md §19.1 keeps out of production.
check-symbols: $(LIB)
	$(NM) -P -g $(LIB) | sed -n 's/^_\{0,1\}\([^ ]*\) [A-TV-Z] .*/\1/p' | \
		LC_ALL=C sort | diff test/symbols.txt -

check-vendor:
	third_party/vendor.sh check

format:
	$(CLANG_FORMAT) -i src/*.[ch] test/*.[ch] fuzz/*.[ch]

check-format:
	$(CLANG_FORMAT) --dry-run -Werror src/*.[ch] test/*.[ch] fuzz/*.[ch]

clean:
	rm -rf build
