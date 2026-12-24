#include <stdio.h>
#include <stdlib.h>

#include "check.h"
#include "crypto.h"
#include "deterministic.h"
#include "fake_random.h"
#include "json.h"

static void mlkem_keygen(const struct json *v)
{
	u8 seed[64], pk[SHY_MLKEM_PK_LEN], sk[SHY_MLKEM_SK_LEN];
	u8 want_pk[SHY_MLKEM_PK_LEN], want_sk[SHY_MLKEM_SK_LEN];

	json_bytes(v, "d", seed, 32);
	json_bytes(v, "z", seed + 32, 32);
	json_bytes(v, "ek", want_pk, sizeof(want_pk));
	json_bytes(v, "dk", want_sk, sizeof(want_sk));
	CHECK_OK(det_mlkem_keypair(pk, sk, seed));
	CHECK_MEM(pk, want_pk, sizeof(pk));
	CHECK_MEM(sk, want_sk, sizeof(sk));
}

static void mlkem_encaps(const struct json *v)
{
	u8 pk[SHY_MLKEM_PK_LEN], m[32];
	u8 ct[SHY_MLKEM_CT_LEN], want_ct[SHY_MLKEM_CT_LEN];
	u8 ss[SHY_MLKEM_SS_LEN], want_ss[SHY_MLKEM_SS_LEN];

	json_bytes(v, "ek", pk, sizeof(pk));
	json_bytes(v, "m", m, sizeof(m));
	json_bytes(v, "c", want_ct, sizeof(want_ct));
	json_bytes(v, "k", want_ss, sizeof(want_ss));
	CHECK_OK(det_mlkem_encaps(ct, ss, pk, m));
	CHECK_MEM(ct, want_ct, sizeof(ct));
	CHECK_MEM(ss, want_ss, sizeof(ss));
}

static enum shy_err key_check_result(const struct json *v)
{
	return json_get(v, "valid")->type == JSON_TRUE ? SHY_OK : SHY_ERR_KEY;
}

static void mlkem_check_sk(const struct json *v)
{
	u8 sk[SHY_MLKEM_SK_LEN];

	json_bytes(v, "dk", sk, sizeof(sk));
	CHECK_ERR(shy_mlkem_check_sk(sk), key_check_result(v));
}

static void mlkem_check_pk(const struct json *v)
{
	u8 pk[SHY_MLKEM_PK_LEN];

	json_bytes(v, "ek", pk, sizeof(pk));
	CHECK_ERR(shy_mlkem_check_pk(pk), key_check_result(v));
}

static void mldsa_keygen(const struct json *v)
{
	u8 seed[SHY_MLDSA_SEED_LEN], pk[SHY_MLDSA_PK_LEN], sk[SHY_MLDSA_SK_LEN];
	u8 want_pk[SHY_MLDSA_PK_LEN], want_sk[SHY_MLDSA_SK_LEN];

	json_bytes(v, "seed", seed, sizeof(seed));
	json_bytes(v, "pk", want_pk, sizeof(want_pk));
	json_bytes(v, "sk", want_sk, sizeof(want_sk));
	CHECK_OK(shy_mldsa_keypair_from_seed(pk, sk, seed));
	CHECK_MEM(pk, want_pk, sizeof(pk));
	CHECK_MEM(sk, want_sk, sizeof(sk));
	CHECK_OK(shy_mldsa_check_pair(sk, pk));
}

static void mldsa_sign(const struct json *v)
{
	u8    pk[SHY_MLDSA_PK_LEN], sk[SHY_MLDSA_SK_LEN];
	u8    sig[SHY_MLDSA_SIG_LEN], want_sig[SHY_MLDSA_SIG_LEN];
	usize msg_len, ctx_len;
	u8   *msg = json_hex(v, "message", &msg_len);
	u8   *ctx = json_hex(v, "context", &ctx_len);

	json_bytes(v, "pk", pk, sizeof(pk));
	json_bytes(v, "sk", sk, sizeof(sk));
	json_bytes(v, "signature", want_sig, sizeof(want_sig));
	CHECK(ctx_len > 0);
	CHECK_OK(det_mldsa_sign(sig, sk, ctx, ctx_len, msg, msg_len));
	CHECK_MEM(sig, want_sig, sizeof(sig));
	CHECK_OK(shy_mldsa_verify(sig, pk, ctx, ctx_len, msg, msg_len));
	free(msg);
	free(ctx);
}

static void mldsa_named_key(const struct json *v)
{
	u8 seed[SHY_MLDSA_SEED_LEN], pk[SHY_MLDSA_PK_LEN], sk[SHY_MLDSA_SK_LEN];
	u8 want_pk[SHY_MLDSA_PK_LEN], want_sk[SHY_MLDSA_SK_LEN];

	json_bytes(v, "seed", seed, sizeof(seed));
	json_bytes(v, "public_key", want_pk, sizeof(want_pk));
	json_bytes(v, "secret_key", want_sk, sizeof(want_sk));
	CHECK_OK(shy_mldsa_keypair_from_seed(pk, sk, seed));
	CHECK_MEM(pk, want_pk, sizeof(pk));
	CHECK_MEM(sk, want_sk, sizeof(sk));
	CHECK_OK(shy_mldsa_check_pair(want_sk, want_pk));
}

static void mlkem_named_key(const struct json *v)
{
	static const u8 m[32] = { 1 };
	u8		seed[64], pk[SHY_MLKEM_PK_LEN], sk[SHY_MLKEM_SK_LEN];
	u8		want_pk[SHY_MLKEM_PK_LEN], want_sk[SHY_MLKEM_SK_LEN];
	u8		ct[SHY_MLKEM_CT_LEN], sent[SHY_MLKEM_SS_LEN];
	u8		received[SHY_MLKEM_SS_LEN];

	json_bytes(v, "seed", seed, sizeof(seed));
	json_bytes(v, "public_key", want_pk, sizeof(want_pk));
	json_bytes(v, "secret_key", want_sk, sizeof(want_sk));
	CHECK_OK(det_mlkem_keypair(pk, sk, seed));
	CHECK_MEM(pk, want_pk, sizeof(pk));
	CHECK_MEM(sk, want_sk, sizeof(sk));
	fake_random_set(m, sizeof(m));
	CHECK_OK(shy_mlkem_check_pair(want_sk, want_pk));
	CHECK(fake_random_used());

	CHECK_OK(det_mlkem_encaps(ct, sent, pk, m));
	CHECK_OK(shy_mlkem_decaps(received, ct, sk));
	CHECK_MEM(sent, received, sizeof(sent));
}

static void each(const struct json *file, const char *list,
		 void (*run)(const struct json *))
{
	const struct json *v = json_get(file, list)->first;
	int		   n = 0;

	check_case(list);
	CHECK(v != NULL);
	for (; v; v = v->next, n++) {
		check_case(json_text(v, "name"));
		run(v);
	}
	printf("%s: %d vectors\n", list, n);
}

int main(int argc, char **argv)
{
	struct json *file;

	if (argc != 2) {
		fprintf(stderr, "usage: %s <vector directory>\n", argv[0]);
		return 2;
	}
	file = json_load(argv[1], "primitives.json");
	each(file, "ml_kem_keygen", mlkem_keygen);
	each(file, "ml_kem_encaps", mlkem_encaps);
	each(file, "ml_kem_decaps_key_check", mlkem_check_sk);
	each(file, "ml_kem_encaps_key_check", mlkem_check_pk);
	each(file, "ml_dsa_keygen", mldsa_keygen);
	each(file, "ml_dsa_sign", mldsa_sign);
	json_free(file);

	file = json_load(argv[1], "keys.json");
	each(file, "ml_dsa_87", mldsa_named_key);
	each(file, "ml_kem_1024", mlkem_named_key);
	json_free(file);
	return check_done("test_vectors");
}
