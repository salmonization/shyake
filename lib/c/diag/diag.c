#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE
#include <pthread.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include "crypto.h"
#define SIZE (1024 * 1024)
static u8 *stack, *aad;
static u8 key[32], nonce[12], pt[32], ct[4096], out[4096], big[2048], bigct[2064];
static usize clear;
volatile u8 *volatile watched;
static void aead_seal(void) { if (shy_aead_seal(ct, key, nonce, aad, 40, pt, 32)) abort(); }
static void aead_open(void) { if (shy_aead_open(out, key, nonce, aad, 40, ct, 48)) abort(); }
static void aead_seal_2k(void) { if (shy_aead_seal(bigct, key, nonce, aad, 40, big, 2048)) abort(); }
static void sod_encrypt(void) { crypto_aead_chacha20poly1305_ietf_encrypt(ct, NULL, pt, 32, aad, 40, NULL, nonce, key); }
static void sod_decrypt(void) { if (crypto_aead_chacha20poly1305_ietf_decrypt(out, NULL, NULL, ct, 48, aad, 40, nonce, key)) abort(); }
static void sod_stream(void) { crypto_stream_chacha20_ietf(out, 64, nonce, key); }
static void sod_xor(void) { crypto_stream_chacha20_ietf_xor_ic(out, pt, 32, nonce, 1, key); }
static void sod_poly(void) { crypto_onetimeauth_poly1305(out, big, 100, key); }
static void sod_hmac(void) { crypto_auth_hmacsha256(out, big, 100, key); }
static void sod_sha(void) { crypto_hash_sha256(out, key, 32); }
static void hkdf_ikm(void) { if (shy_hkdf(out, 32, NULL, 0, key, 32, big, 100)) abort(); }
static void copy_only(void) { memcpy(out, key, 32); }
static const struct { const char *name; void (*run)(void); } ops[] = {
	{"control: memcpy", copy_only}, {"shy_aead_seal", aead_seal}, {"shy_aead_open", aead_open},
	{"shy_aead_seal 2 KiB", aead_seal_2k}, {"libsodium aead encrypt", sod_encrypt}, {"libsodium aead decrypt", sod_decrypt},
	{"libsodium stream_chacha20_ietf", sod_stream}, {"libsodium stream_chacha20_ietf_xor_ic", sod_xor},
	{"libsodium poly1305", sod_poly}, {"libsodium hmacsha256", sod_hmac}, {"libsodium sha256 of it", sod_sha}, {"shy_hkdf", hkdf_ikm},
};
__attribute__((noinline)) void ready(void) { __asm__ volatile("" ::: "memory"); }
static void *start(void *arg)
{
	int op = *(int *)arg;
	u8 pad[16384];
	sodium_memzero(pad, sizeof(pad));
	ops[op].run();
	if (clear) sodium_stackzero(clear);
	return NULL;
}
static void run(int op)
{
	pthread_attr_t attr; pthread_t t;
	memset(stack, 0, SIZE);
	pthread_attr_init(&attr);
	if (pthread_attr_setstack(&attr, stack, SIZE) || pthread_create(&t, &attr, start, &op)) abort();
	pthread_join(t, NULL);
}
static usize scan(const u8 *s, int print)
{
	usize i, at, found = 0;
	for (at = 0; at + 4 <= SIZE; at++)
		for (i = 0; i < 32; i += 4)
			if (stack[at] == s[i] && !memcmp(stack + at, s + i, 4)) {
				if (print) printf("    key bytes %2zu..%2zu at top-%zu\n", i, i + 3, (usize)SIZE - at);
				found++;
			}
	return found;
}
int main(int argc, char **argv)
{
	usize i; int op, round, n = sizeof(ops) / sizeof(ops[0]);
	stack = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	aad = big;
	for (i = 0; i < 32; i++) key[i] = (u8)(0x91 + 37 * i + i * i);
	if (argc == 4) { /* watch <op> <offset from top> */
		watched = stack + SIZE - atoi(argv[3]); op = atoi(argv[2]);
		if (sodium_init() < 0) abort();
		sod_encrypt();
		ready(); run(op); printf("found %zu\n", scan(key, 0)); return 0;
	}
	printf("libsodium %s, header %s\n", sodium_version_string(), SODIUM_VERSION_STRING);
	for (op = 0; op < n; op++)
		for (round = 1; round <= 2; round++) {
			if (op == 4 || op == 1) { }
			run(op);
			printf("%2d %-40s call %d: %zu words of the key left\n", op, ops[op].name, round, scan(key, 0));
			if (round == 2) scan(key, 1);
		}
	for (op = 1; op <= 3; op++)
		for (clear = 64; clear <= 8192; clear += 64) {
			run(op);
			if (!scan(key, 0)) { printf("%s: sodium_stackzero(%zu) is enough\n", ops[op].name, clear); break; }
		}
	for (clear = 0; clear <= 4096; clear += 1024) {
		struct timespec a, b; int r;
		clock_gettime(CLOCK_MONOTONIC, &a);
		for (r = 0; r < 200000; r++) { sod_encrypt(); if (clear) sodium_stackzero(clear); }
		clock_gettime(CLOCK_MONOTONIC, &b);
		printf("encrypt 32 bytes + stackzero(%zu): %.0f ns\n", clear, ((b.tv_sec - a.tv_sec) * 1e9 + (b.tv_nsec - a.tv_nsec)) / 200000);
	}
	return 0;
}
