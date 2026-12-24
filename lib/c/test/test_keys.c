#include <stdio.h>
#include <string.h>

#include "check.h"
#include "crypto.h"
#include "json.h"

/* FIPS 204: sk = rho || K || tr || s1 || s2 || t0. */
#define DSA_TR 64
#define DSA_S1 128
#define DSA_S2 (DSA_S1 + 7 * 96)
#define DSA_T0 (DSA_S2 + 8 * 96)

/* FIPS 203: dk = dk_PKE || ek || H(ek) || z. */
#define KEM_EK 1536
#define KEM_H  (KEM_EK + SHY_MLKEM_PK_LEN)

static const struct json *named(const struct json *file, const char *list,
				const char *name)
{
	const struct json *v = json_get(file, list)->first;

	while (v && strcmp(json_text(v, "name"), name) != 0)
		v = v->next;
	CHECK(v != NULL);
	return v;
}

/*
 * Adds q to the first coefficient of a ByteEncode12 polynomial that leaves
 * room for it, so that only the encoding changes.
 */
static void add_q(u8 *poly)
{
	usize i;
	u32   c;

	for (i = 0; i < 384; i += 3) {
		c = poly[i] | (poly[i + 1] & 0xfu) << 8;
		if (c + 3329 < 4096) {
			c += 3329;
			poly[i] = (u8)c;
			poly[i + 1] = (u8)((poly[i + 1] & 0xf0) | c >> 8);
			return;
		}
	}
	CHECK(false && "a coefficient below 767");
}

static void mldsa_secret_keys(const struct json *keys, const char *data)
{
	const struct json *v = named(keys, "ml_dsa_87", "salmon_identity");
	const struct json *w = named(keys, "ml_dsa_87", "salmon_recovery");
	struct json	  *range = json_load(data, "mldsa_range.json");
	u8		   pk[SHY_MLDSA_PK_LEN], other[SHY_MLDSA_PK_LEN];
	u8		   sk[SHY_MLDSA_SK_LEN], bad[SHY_MLDSA_SK_LEN];
	usize		   i;

	json_bytes(v, "public_key", pk, sizeof(pk));
	json_bytes(v, "secret_key", sk, sizeof(sk));
	json_bytes(w, "public_key", other, sizeof(other));

	check_case("ml-dsa pair");
	CHECK_OK(shy_mldsa_check_pair(sk, pk));
	CHECK_ERR(shy_mldsa_check_pair(sk, other), SHY_ERR_KEY_PAIR);
	for (i = 0; i < sizeof(pk); i += sizeof(pk) - 1) {
		memcpy(other, pk, sizeof(pk));
		other[i] ^= 1;
		CHECK_ERR(shy_mldsa_check_pair(sk, other), SHY_ERR_KEY_PAIR);
	}

	check_case("ml-dsa s1 out of range");
	memcpy(bad, sk, sizeof(sk));
	bad[DSA_S1] |= 7;
	CHECK_ERR(shy_mldsa_check_pair(bad, pk), SHY_ERR_KEY);

	check_case("ml-dsa s2 out of range");
	memcpy(bad, sk, sizeof(sk));
	bad[DSA_S2] |= 7;
	CHECK_ERR(shy_mldsa_check_pair(bad, pk), SHY_ERR_KEY);

	check_case("ml-dsa tr");
	memcpy(bad, sk, sizeof(sk));
	bad[DSA_TR] ^= 1;
	CHECK_ERR(shy_mldsa_check_pair(bad, pk), SHY_ERR_KEY);

	check_case("ml-dsa t0");
	memcpy(bad, sk, sizeof(sk));
	bad[DSA_T0] ^= 1;
	CHECK_ERR(shy_mldsa_check_pair(bad, pk), SHY_ERR_KEY);
	memcpy(bad, sk, sizeof(sk));
	bad[SHY_MLDSA_SK_LEN - 1] ^= 0x80;
	CHECK_ERR(shy_mldsa_check_pair(bad, pk), SHY_ERR_KEY);

	for (v = json_get(range, "ml_dsa_87")->first; v; v = v->next) {
		check_case(json_text(v, "name"));
		json_bytes(v, "public_key", other, sizeof(other));
		json_bytes(v, "secret_key", bad, sizeof(bad));
		CHECK_ERR(shy_mldsa_check_pair(bad, other), SHY_ERR_KEY);
	}
	json_free(range);
}

static void mlkem_secret_keys(const struct json *keys)
{
	/* SHA3-256 of salmon_kem_1's ek after add_q, from Python's hashlib. */
	static const u8 hash[32] = {
		0x0c, 0x63, 0x21, 0x56, 0x47, 0xb5, 0xcd, 0xcd,
		0x5b, 0xa4, 0x59, 0x29, 0x75, 0xeb, 0xb6, 0x6e,
		0x63, 0x24, 0x55, 0xfa, 0xf9, 0x1e, 0xfc, 0xd3,
		0xf3, 0xa3, 0x66, 0x7c, 0x07, 0x0b, 0xae, 0xbc,
	};
	static const u8	   zero[SHY_MLKEM_SS_LEN];
	const struct json *v = named(keys, "ml_kem_1024", "salmon_kem_1");
	const struct json *w = named(keys, "ml_kem_1024", "salmon_kem_2");
	u8		   pk[SHY_MLKEM_PK_LEN], pk2[SHY_MLKEM_PK_LEN];
	u8 sk[SHY_MLKEM_SK_LEN], sk2[SHY_MLKEM_SK_LEN], bad[SHY_MLKEM_SK_LEN];
	u8 ct[SHY_MLKEM_CT_LEN], ss[SHY_MLKEM_SS_LEN], ss2[SHY_MLKEM_SS_LEN];
	usize i;

	json_bytes(v, "public_key", pk, sizeof(pk));
	json_bytes(v, "secret_key", sk, sizeof(sk));
	json_bytes(w, "public_key", pk2, sizeof(pk2));
	json_bytes(w, "secret_key", sk2, sizeof(sk2));

	check_case("ml-kem pair");
	CHECK_OK(shy_mlkem_check_pair(sk, pk));
	CHECK_ERR(shy_mlkem_check_pair(sk, pk2), SHY_ERR_KEY_PAIR);

	check_case("ml-kem dk_PKE of another key");
	memcpy(bad, sk, sizeof(sk));
	memcpy(bad, sk2, KEM_EK);
	CHECK_OK(shy_mlkem_check_sk(bad));
	CHECK_ERR(shy_mlkem_check_pair(bad, pk), SHY_ERR_KEY_PAIR);

	for (i = 0; i < 4; i++) {
		check_case("ml-kem dk_PKE coefficient of q or more");
		memcpy(bad, sk, sizeof(sk));
		add_q(bad + 384 * i);
		CHECK_ERR(shy_mlkem_check_sk(bad), SHY_ERR_KEY);
		CHECK_ERR(shy_mlkem_check_pair(bad, pk), SHY_ERR_KEY);
	}
	CHECK_OK(shy_mlkem_encaps(ct, ss, pk));
	CHECK_OK(shy_mlkem_decaps(ss2, ct, bad));
	CHECK_MEM(ss, ss2, sizeof(ss));

	check_case("ml-kem ek coefficient of q or more");
	memcpy(bad, sk, sizeof(sk));
	add_q(bad + KEM_EK);
	memcpy(bad + KEM_H, hash, sizeof(hash));
	CHECK_ERR(shy_mlkem_check_pk(bad + KEM_EK), SHY_ERR_KEY);
	CHECK_ERR(shy_mlkem_check_sk(bad), SHY_ERR_KEY);
	CHECK_ERR(shy_mlkem_check_pair(bad, bad + KEM_EK), SHY_ERR_KEY);
	CHECK_ERR(shy_mlkem_encaps(ct, ss, bad + KEM_EK), SHY_ERR_KEY);
	/* Decaps has only the hash check, so hash above is right. */
	CHECK_OK(shy_mlkem_decaps(ss2, ct, bad));

	check_case("ml-kem hash");
	memcpy(bad, sk, sizeof(sk));
	bad[KEM_H] ^= 1;
	CHECK_ERR(shy_mlkem_check_sk(bad), SHY_ERR_KEY);
	CHECK_ERR(shy_mlkem_check_pair(bad, pk), SHY_ERR_KEY);
	memset(ss2, 0xff, sizeof(ss2));
	CHECK_ERR(shy_mlkem_decaps(ss2, ct, bad), SHY_ERR_KEY);
	CHECK_MEM(ss2, zero, sizeof(ss2));
}

static void mlkem_round_trip(void)
{
	u8 pk[SHY_MLKEM_PK_LEN], pk2[SHY_MLKEM_PK_LEN];
	u8 sk[SHY_MLKEM_SK_LEN], sk2[SHY_MLKEM_SK_LEN];
	u8 ct[SHY_MLKEM_CT_LEN], ct2[SHY_MLKEM_CT_LEN];
	u8 ss[SHY_MLKEM_SS_LEN], ss2[SHY_MLKEM_SS_LEN];

	check_case("ml-kem round trip");
	CHECK_OK(shy_mlkem_keypair(pk, sk));
	CHECK_OK(shy_mlkem_keypair(pk2, sk2));
	CHECK(!shy_equal(pk, pk2, sizeof(pk)));
	CHECK_OK(shy_mlkem_check_pair(sk, pk));
	CHECK_OK(shy_mlkem_encaps(ct, ss, pk));
	CHECK_OK(shy_mlkem_encaps(ct2, ss2, pk));
	CHECK(!shy_equal(ct, ct2, sizeof(ct)));
	CHECK(!shy_equal(ss, ss2, sizeof(ss)));
	CHECK_OK(shy_mlkem_decaps(ss2, ct, sk));
	CHECK_MEM(ss, ss2, sizeof(ss));
	CHECK_OK(shy_mlkem_decaps(ss2, ct, sk2));
	CHECK(!shy_equal(ss, ss2, sizeof(ss)));
	ct[0] ^= 1;
	CHECK_OK(shy_mlkem_decaps(ss2, ct, sk));
	CHECK(!shy_equal(ss, ss2, sizeof(ss)));
}

static void mldsa_round_trip(void)
{
	static const u8 msg[] = "flat_white@eee.coffee";
	static const u8 ctx[] = "shyake/v1/test";
	static const u8 long_ctx[SHY_MLDSA_CTX_MAX + 1];
	const usize	msg_len = sizeof(msg) - 1, ctx_len = sizeof(ctx) - 1;
	u8 pk[SHY_MLDSA_PK_LEN], pk2[SHY_MLDSA_PK_LEN], sk[SHY_MLDSA_SK_LEN];
	u8 sk2[SHY_MLDSA_SK_LEN], sig[SHY_MLDSA_SIG_LEN];
	u8 sig2[SHY_MLDSA_SIG_LEN], bad_msg[sizeof(msg)];

	check_case("ml-dsa round trip");
	CHECK_OK(shy_mldsa_keypair(pk, sk));
	CHECK_OK(shy_mldsa_keypair(pk2, sk2));
	CHECK(!shy_equal(pk, pk2, sizeof(pk)));
	CHECK_OK(shy_mldsa_check_pair(sk, pk));
	CHECK_OK(shy_mldsa_sign(sig, sk, ctx, ctx_len, msg, msg_len));
	CHECK_OK(shy_mldsa_verify(sig, pk, ctx, ctx_len, msg, msg_len));

	check_case("ml-dsa hedged");
	CHECK_OK(shy_mldsa_sign(sig2, sk, ctx, ctx_len, msg, msg_len));
	CHECK_OK(shy_mldsa_verify(sig2, pk, ctx, ctx_len, msg, msg_len));
	CHECK(!shy_equal(sig, sig2, sizeof(sig)));

	check_case("ml-dsa context");
	CHECK_ERR(shy_mldsa_verify(sig, pk, ctx, ctx_len - 1, msg, msg_len),
		  SHY_ERR_SIGNATURE);
	CHECK_ERR(shy_mldsa_verify(sig, pk, msg, ctx_len, msg, msg_len),
		  SHY_ERR_SIGNATURE);
	memcpy(sig2, sig, sizeof(sig));
	CHECK_ERR(shy_mldsa_sign(sig2, sk, long_ctx, sizeof(long_ctx), msg,
				 msg_len),
		  SHY_ERR_ARGUMENT);
	CHECK_MEM(sig2, sig, sizeof(sig));
	CHECK_ERR(shy_mldsa_verify(sig, pk, long_ctx, sizeof(long_ctx), msg,
				   msg_len),
		  SHY_ERR_ARGUMENT);
	CHECK_OK(shy_mldsa_sign(sig2, sk, long_ctx, SHY_MLDSA_CTX_MAX, msg,
				msg_len));
	CHECK_OK(shy_mldsa_verify(sig2, pk, long_ctx, SHY_MLDSA_CTX_MAX, msg,
				  msg_len));

	check_case("ml-dsa empty context");
	memcpy(sig2, sig, sizeof(sig));
	CHECK_ERR(shy_mldsa_sign(sig2, sk, ctx, 0, msg, msg_len),
		  SHY_ERR_ARGUMENT);
	CHECK_ERR(shy_mldsa_sign(sig2, sk, NULL, 0, msg, msg_len),
		  SHY_ERR_ARGUMENT);
	CHECK_MEM(sig2, sig, sizeof(sig));
	CHECK_ERR(shy_mldsa_verify(sig, pk, ctx, 0, msg, msg_len),
		  SHY_ERR_ARGUMENT);
	CHECK_ERR(shy_mldsa_verify(sig, pk, NULL, 0, msg, msg_len),
		  SHY_ERR_ARGUMENT);
	CHECK_OK(shy_mldsa_sign(sig2, sk, ctx, 1, msg, msg_len));
	CHECK_OK(shy_mldsa_verify(sig2, pk, ctx, 1, msg, msg_len));

	check_case("ml-dsa empty message");
	CHECK_OK(shy_mldsa_sign(sig2, sk, ctx, ctx_len, NULL, 0));
	CHECK_OK(shy_mldsa_verify(sig2, pk, ctx, ctx_len, NULL, 0));

	check_case("ml-dsa changed input");
	memcpy(bad_msg, msg, sizeof(msg));
	bad_msg[0] ^= 1;
	CHECK_ERR(shy_mldsa_verify(sig, pk, ctx, ctx_len, bad_msg, msg_len),
		  SHY_ERR_SIGNATURE);
	CHECK_ERR(shy_mldsa_verify(sig, pk2, ctx, ctx_len, msg, msg_len),
		  SHY_ERR_SIGNATURE);
	sig[SHY_MLDSA_SIG_LEN - 1] ^= 1;
	CHECK_ERR(shy_mldsa_verify(sig, pk, ctx, ctx_len, msg, msg_len),
		  SHY_ERR_SIGNATURE);
}

int main(int argc, char **argv)
{
	struct json *keys;

	if (argc != 3) {
		fprintf(stderr, "usage: %s <vector directory> <data>\n",
			argv[0]);
		return 2;
	}
	keys = json_load(argv[1], "keys.json");
	mldsa_secret_keys(keys, argv[2]);
	mlkem_secret_keys(keys);
	json_free(keys);
	mlkem_round_trip();
	mldsa_round_trip();
	return check_done("test_keys");
}
