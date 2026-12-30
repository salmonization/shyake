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
LIB_OBJS = $(B)/address.o $(B)/alloc.o $(B)/attachment.o $(B)/burn.o \
	$(B)/contact.o $(B)/content.o $(B)/endorsement.o $(B)/envelope.o \
	$(B)/fingerprint.o $(B)/key.o $(B)/lock.o $(B)/mail.o $(B)/mldsa.o \
	$(B)/mlkem.o $(B)/padme.o $(B)/phrase.o $(B)/random.o \
	$(B)/replacement.o $(B)/reply.o $(B)/slot.o $(B)/sodium.o \
	$(B)/status.o $(B)/text.o $(B)/wire.o $(B)/words.o
HDRS = include/shyake.h src/address.h src/alloc.h src/attachment.h \
	src/content.h src/crypto.h src/envelope.h src/error.h \
	src/fingerprint.h src/key.h src/lock.h src/padme.h src/phrase.h \
	src/random.h src/slot.h src/status.h src/text.h src/types.h \
	src/wire.h src/words.h
TEST_HDRS = $(HDRS) test/check.h test/deterministic.h test/fake_alloc.h \
	test/fake_random.h test/hex.h test/json.h test/named.h \
	test/user.h
TESTS = $(B)/test_alloc $(B)/test_api $(B)/test_keys $(B)/test_lock \
	$(B)/test_mail $(B)/test_mail_api $(B)/test_memory \
	$(B)/test_no_random $(B)/test_objects $(B)/test_random_failure \
	$(B)/test_random_source $(B)/test_symmetric $(B)/test_threads \
	$(B)/test_vectors $(B)/test_wipe
FUZZ_FLAGS = -max_total_time=$(FUZZ_TIME) -max_len=12288 -len_control=0 \
	-print_final_stats=1 -artifact_prefix=$(B)/

.PHONY: all shared test test-review-r3 test-shared test-slow test-asan \
	test-tsan fuzz fuzz-run check-symbols check-platform check-vendor \
	check-format format clean

all: $(LIB) shared

$(LIB): $(LIB_OBJS)
	rm -f $@
	$(AR) rc $@ $(LIB_OBJS)

shared: $(B)/shared
$(B)/shared: $(LIB_OBJS) shared.sh
	$(SODIUM_LIBS) && CC='$(CC)' ./shared.sh build $(B) $(CFLAGS) \
		$(LDFLAGS) -pthread $(LIB_OBJS) $$libs
	touch $@

$(B)/stamp:
	mkdir -p $(B)
	touch $@

$(B)/mldsa.o: src/mldsa.c src/mldsa_config.h $(HDRS) $(B)/stamp \
		third_party/mldsa-native/mldsa/mldsa_native.c
	$(COMPILE) src/mldsa.c
$(B)/mlkem.o: src/mlkem.c src/mlkem_config.h $(HDRS) $(B)/stamp \
		third_party/mlkem-native/mlkem/mlkem_native.c
	$(COMPILE) src/mlkem.c
$(B)/address.o: src/address.c $(HDRS) $(B)/stamp
	$(COMPILE) src/address.c
$(B)/alloc.o: src/alloc.c $(HDRS) $(B)/stamp
	$(COMPILE) src/alloc.c
$(B)/attachment.o: src/attachment.c $(HDRS) $(B)/stamp
	$(COMPILE) src/attachment.c
$(B)/burn.o: src/burn.c $(HDRS) $(B)/stamp
	$(COMPILE) src/burn.c
$(B)/contact.o: src/contact.c $(HDRS) $(B)/stamp
	$(COMPILE) src/contact.c
$(B)/content.o: src/content.c $(HDRS) $(B)/stamp
	$(COMPILE) src/content.c
$(B)/endorsement.o: src/endorsement.c $(HDRS) $(B)/stamp
	$(COMPILE) src/endorsement.c
$(B)/envelope.o: src/envelope.c $(HDRS) $(B)/stamp
	$(COMPILE) src/envelope.c
$(B)/fingerprint.o: src/fingerprint.c $(HDRS) $(B)/stamp
	$(COMPILE) src/fingerprint.c
$(B)/key.o: src/key.c $(HDRS) $(B)/stamp
	$(COMPILE) src/key.c
$(B)/lock.o: src/lock.c $(HDRS) $(B)/stamp
	$(COMPILE) src/lock.c
$(B)/mail.o: src/mail.c $(HDRS) $(B)/stamp
	$(COMPILE) src/mail.c
$(B)/padme.o: src/padme.c $(HDRS) $(B)/stamp
	$(COMPILE) src/padme.c
$(B)/phrase.o: src/phrase.c $(HDRS) $(B)/stamp
	$(COMPILE) src/phrase.c
$(B)/replacement.o: src/replacement.c $(HDRS) $(B)/stamp
	$(COMPILE) src/replacement.c
$(B)/reply.o: src/reply.c $(HDRS) $(B)/stamp
	$(COMPILE) src/reply.c
$(B)/slot.o: src/slot.c $(HDRS) $(B)/stamp
	$(COMPILE) src/slot.c
$(B)/status.o: src/status.c $(HDRS) $(B)/stamp
	$(COMPILE) src/status.c
$(B)/text.o: src/text.c $(HDRS) $(B)/stamp
	$(COMPILE) src/text.c
$(B)/wire.o: src/wire.c $(HDRS) $(B)/stamp
	$(COMPILE) src/wire.c
$(B)/words.o: src/words.c $(HDRS) $(B)/stamp
	$(COMPILE) src/words.c
$(B)/random.o: src/random.c $(HDRS) $(B)/stamp
	$(COMPILE) src/random.c
$(B)/sodium.o: src/sodium.c $(HDRS) $(B)/stamp
	$(COMPILE) src/sodium.c

$(B)/check.o: test/check.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/check.c
$(B)/deterministic.o: test/deterministic.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/deterministic.c
$(B)/fake_alloc.o: test/fake_alloc.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/fake_alloc.c
$(B)/fake_random.o: test/fake_random.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/fake_random.c
$(B)/hex.o: test/hex.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/hex.c
$(B)/json.o: test/json.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/json.c
$(B)/named.o: test/named.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/named.c
$(B)/user.o: test/user.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/user.c
$(B)/test_alloc.o: test/test_alloc.c src/alloc.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_alloc.c
$(B)/test_api.o: test/test_api.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_api.c
$(B)/test_keys.o: test/test_keys.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_keys.c
$(B)/test_lock.o: test/test_lock.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_lock.c
$(B)/test_mail.o: test/test_mail.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_mail.c
$(B)/test_mail_api.o: test/test_mail_api.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_mail_api.c
$(B)/test_memory.o: test/test_memory.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_memory.c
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
$(B)/test_wipe.o: test/test_wipe.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_wipe.c

$(B)/vector: test/vector.c $(B)/json.o
	$(FUZZ_LINK) test/vector.c $(B)/json.o

# fake_random.o and fake_alloc.o come before the library, so random.o and
# alloc.o stay out of the program.
ALLOC = $(B)/test_alloc.o $(B)/check.o $(LIB)
$(B)/test_alloc: $(ALLOC)
	$(LINK) $(ALLOC) $$libs
API = $(B)/test_api.o $(B)/check.o $(B)/hex.o $(LIB)
$(B)/test_api: $(API)
	$(LINK) $(API) $$libs
KEYS = $(B)/test_keys.o $(B)/check.o $(B)/json.o $(LIB)
$(B)/test_keys: $(KEYS)
	$(LINK) $(KEYS) $$libs
LOCK = $(B)/test_lock.o $(B)/check.o $(LIB)
$(B)/test_lock: $(LOCK)
	$(LINK) $(LOCK) $$libs
MAIL = $(B)/test_mail.o $(B)/check.o $(B)/fake_random.o $(B)/json.o \
	$(B)/named.o $(LIB)
$(B)/test_mail: $(MAIL)
	$(LINK) $(MAIL) $$libs
MAIL_API = $(B)/test_mail_api.o $(B)/check.o $(B)/user.o $(LIB)
$(B)/test_mail_api: $(MAIL_API)
	$(LINK) $(MAIL_API) $$libs
MEMORY = $(B)/test_memory.o $(B)/check.o $(B)/fake_alloc.o \
	$(B)/fake_random.o $(B)/user.o $(LIB)
$(B)/test_memory: $(MEMORY)
	$(LINK) $(MEMORY) $$libs
NO_RANDOM = $(B)/test_no_random.o $(B)/check.o $(B)/user.o $(LIB)
$(B)/test_no_random: $(NO_RANDOM)
	$(LINK) $(NO_RANDOM) $$libs
OBJECTS = $(B)/test_objects.o $(B)/check.o $(B)/fake_random.o $(B)/json.o \
	$(B)/named.o $(LIB)
$(B)/test_objects: $(OBJECTS)
	$(LINK) $(OBJECTS) $$libs
RANDOM_FAILURE = $(B)/test_random_failure.o $(B)/check.o $(B)/fake_random.o \
	$(B)/json.o $(LIB)
$(B)/test_random_failure: $(RANDOM_FAILURE)
	$(LINK) $(RANDOM_FAILURE) $$libs
RANDOM_SOURCE = $(B)/test_random_source.o $(B)/check.o $(LIB)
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
WIPE = $(B)/test_wipe.o $(B)/check.o $(B)/fake_random.o $(B)/user.o $(LIB)
$(B)/test_wipe: $(WIPE)
	$(LINK) $(WIPE) $$libs

test: $(TESTS)
	$(B)/test_alloc
	$(B)/test_lock
	$(B)/test_api ../../conformance/README.md ../../SPEC.md
	$(B)/test_memory
	$(B)/test_objects $(VECTORS)
	$(B)/test_mail $(VECTORS)
	$(B)/test_mail_api
	LD_BIND_NOW=1 $(B)/test_wipe
	$(B)/test_random_source
	$(B)/test_no_random
	$(B)/test_random_failure $(VECTORS)
	$(B)/test_threads
	$(B)/test_symmetric
	$(B)/test_vectors $(VECTORS)
	$(B)/test_keys $(VECTORS) test/data

$(B)/test_review_r3.o: test/test_review_r3.c $(TEST_HDRS) $(B)/stamp
	$(TEST_COMPILE) test/test_review_r3.c
REVIEW_R3 = $(B)/test_review_r3.o $(B)/check.o $(B)/fake_alloc.o \
	$(B)/fake_random.o $(B)/user.o $(LIB)
$(B)/test_review_r3: $(REVIEW_R3)
	$(LINK) $(REVIEW_R3) $$libs
test-review-r3: $(B)/test_review_r3
	$(B)/test_review_r3

$(B)/examples: README.md include/shyake.h $(B)/shared
	awk '/^```$$/ { inside = 0 } inside { print >file } \
		/^```c$$/ { inside = 1; n++; file = "$(B)/example-" n ".c" }' README.md
	for name in example-1 example-2; do \
		$(CC) -std=c11 -pedantic $(WARNINGS) -Iinclude $(CFLAGS) \
			$(LDFLAGS) -o $(B)/$$name $(B)/$$name.c -L$(B) \
			-lshyake -Wl,-rpath,"$$(cd $(B) && pwd)" || exit 1; \
	done
	touch $@
test-shared: $(B)/examples $(B)/vector
	mkdir -p $(B)/endorsements
	$(B)/vector $(VECTORS) endorsement.json hex encoded $(B)/endorsements
	dir=$$(cd $(B) && pwd) && cd / && \
	test "$$("$$dir/example-1" "$$dir/endorsements/valid-salmon_kem_1")" = \
		"e6e7cc921fc64c3b until 1768015200" && \
	test "$$("$$dir/example-1" "$$dir/endorsements/invalid_decode-bad_magic")" = \
		bad_magic && \
	test "$$("$$dir/example-2")" = \
		"salmon@eee.coffee: Want a flat white at 3?"

# 1 GiB of memory.
test-slow: $(B)/test_scrypt_slow
	$(B)/test_scrypt_slow

test-asan:
	$(MAKE) B=build/asan CFLAGS='-O1 -g $(SAN)' test

test-tsan:
	$(MAKE) B=build/tsan CFLAGS='-O1 -g -fsanitize=thread' \
		build/tsan/test_lock build/tsan/test_threads
	build/tsan/test_lock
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
$(B)/fuzz_parts: fuzz/fuzz_parts.c fuzz/object.h fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_parts.c $(LIB) $$libs
$(B)/fuzz_address: fuzz/fuzz_address.c fuzz/object.h fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_address.c $(LIB) $$libs
$(B)/fuzz_burn: fuzz/fuzz_burn.c fuzz/object.h fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_burn.c $(LIB) $$libs
$(B)/fuzz_content: fuzz/fuzz_content.c fuzz/object.h fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_content.c $(LIB) $$libs
$(B)/fuzz_endorsement: fuzz/fuzz_endorsement.c fuzz/object.h fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_endorsement.c $(LIB) $$libs
$(B)/fuzz_envelope: fuzz/fuzz_envelope.c fuzz/object.h fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_envelope.c $(LIB) $$libs
$(B)/fuzz_phrase: fuzz/fuzz_phrase.c fuzz/object.h fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_phrase.c $(LIB) $$libs
$(B)/fuzz_replacement: fuzz/fuzz_replacement.c fuzz/object.h fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_replacement.c $(LIB) $$libs
$(B)/fuzz_text: fuzz/fuzz_text.c fuzz/object.h fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_text.c $(LIB) $$libs
$(B)/fuzz_uri: fuzz/fuzz_uri.c fuzz/object.h fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) $(FUZZ) fuzz/fuzz_uri.c $(LIB) $$libs
$(B)/seeds: fuzz/seeds.c fuzz/fuzz.h $(LIB)
	$(FUZZ_LINK) fuzz/seeds.c $(LIB) $$libs

$(B)/corpus/stamp: $(B)/seeds $(B)/vector
	mkdir -p $(B)/corpus/mldsa_key $(B)/corpus/mldsa_verify \
		$(B)/corpus/mlkem_decaps $(B)/corpus/mlkem_key
	mkdir -p $(B)/corpus/address $(B)/corpus/burn $(B)/corpus/content \
		$(B)/corpus/endorsement $(B)/corpus/envelope \
		$(B)/corpus/parts $(B)/corpus/phrase \
		$(B)/corpus/replacement $(B)/corpus/text $(B)/corpus/uri
	$(B)/seeds $(B)/corpus
	$(B)/vector $(VECTORS) address.json text input \
		$(B)/corpus/address
	$(B)/vector $(VECTORS) burn.json hex encoded \
		$(B)/corpus/burn
	$(B)/vector $(VECTORS) endorsement.json hex encoded \
		$(B)/corpus/endorsement
	$(B)/vector $(VECTORS) sealed_content.json hex encoded \
		$(B)/corpus/content
	$(B)/vector $(VECTORS) envelope.json hex encoded \
		$(B)/corpus/envelope
	$(B)/vector $(VECTORS) envelope.json hex envelope \
		$(B)/corpus/envelope
	$(B)/vector $(VECTORS) recovery_phrase.json text phrase \
		$(B)/corpus/phrase
	$(B)/vector $(VECTORS) replacement.json hex encoded \
		$(B)/corpus/replacement
	$(B)/vector $(VECTORS) text_form.json text text \
		$(B)/corpus/text
	$(B)/vector $(VECTORS) fingerprint.json text uri \
		$(B)/corpus/uri
	$(B)/vector $(VECTORS) fingerprint.json text verification_uri \
		$(B)/corpus/uri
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
$(B)/run-burn: $(B)/fuzz_burn $(B)/corpus/stamp
	$(B)/fuzz_burn $(FUZZ_FLAGS) $(B)/corpus/burn
$(B)/run-content: $(B)/fuzz_content $(B)/corpus/stamp
	$(B)/fuzz_content $(FUZZ_FLAGS) $(B)/corpus/content
$(B)/run-envelope: $(B)/fuzz_envelope $(B)/corpus/stamp
	$(B)/fuzz_envelope $(FUZZ_FLAGS) $(B)/corpus/envelope
$(B)/run-parts: $(B)/fuzz_parts $(B)/corpus/stamp
	$(B)/fuzz_parts $(FUZZ_FLAGS) $(B)/corpus/parts
$(B)/run-endorsement: $(B)/fuzz_endorsement $(B)/corpus/stamp
	$(B)/fuzz_endorsement $(FUZZ_FLAGS) $(B)/corpus/endorsement
$(B)/run-phrase: $(B)/fuzz_phrase $(B)/corpus/stamp
	$(B)/fuzz_phrase $(FUZZ_FLAGS) $(B)/corpus/phrase
$(B)/run-replacement: $(B)/fuzz_replacement $(B)/corpus/stamp
	$(B)/fuzz_replacement $(FUZZ_FLAGS) $(B)/corpus/replacement
$(B)/run-text: $(B)/fuzz_text $(B)/corpus/stamp
	$(B)/fuzz_text $(FUZZ_FLAGS) $(B)/corpus/text
$(B)/run-uri: $(B)/fuzz_uri $(B)/corpus/stamp
	$(B)/fuzz_uri $(FUZZ_FLAGS) $(B)/corpus/uri
fuzz-run: $(B)/run-mldsa_key $(B)/run-mldsa_verify $(B)/run-mlkem_decaps \
	$(B)/run-mlkem_key $(B)/run-address $(B)/run-burn \
	$(B)/run-content $(B)/run-endorsement $(B)/run-envelope \
	$(B)/run-parts $(B)/run-phrase $(B)/run-replacement $(B)/run-text \
	$(B)/run-uri

fuzz:
	$(MAKE) B=build/fuzz CC='$(CLANG)' FUZZ=-fsanitize=fuzzer \
		CFLAGS='-O1 -g -fsanitize=fuzzer-no-link $(SAN)' fuzz-run

# SPEC.md §19.1: no deterministic function is in the static library.
check-symbols: $(LIB) $(B)/shared
	sed -n 's/^.*[ *]\(shyake_[a-z0-9_]*\)(.*$$/\1/p; s/^\(shyake_[a-z0-9_]*\)(.*$$/\1/p' \
		include/shyake.h | LC_ALL=C sort | diff test/exports.txt -
	$(NM) -P -g $(LIB) | sed -n 's/^_\{0,1\}\([^ ]*\) [A-TV-Z] .*/\1/p' | \
		LC_ALL=C sort >$(B)/symbols
	LC_ALL=C sort test/symbols.txt test/exports.txt | diff - $(B)/symbols
	NM='$(NM)' ./shared.sh check $(B) test/exports.txt

PLATFORM = check() { \
		found=`grep -lE "$$2" include/*.h src/*.[ch]`; \
		echo "$$1:" $$found; test "$$found" = "$$1"; \
	} && check
check-platform:
	$(PLATFORM) src/lock.c 'pthread|[Aa]tomic'
	$(PLATFORM) src/sodium.c 'sodium(\.h|/|_)'
	$(PLATFORM) src/random.c \
		'unistd\.h|["<]sys/|syscall|getrandom|getentropy|arc4random'

check-vendor:
	third_party/vendor.sh check

format:
	$(CLANG_FORMAT) -i include/*.h src/*.[ch] test/*.[ch] fuzz/*.[ch]

check-format:
	$(CLANG_FORMAT) --dry-run -Werror include/*.h src/*.[ch] test/*.[ch] fuzz/*.[ch]

clean:
	rm -rf build
