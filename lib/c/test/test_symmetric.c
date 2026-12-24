#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "crypto.h"
#include "hex.h"

/* The longest padded plaintext of an envelope (SPEC.md §12.4). */
#define PLAINTEXT_MAX 770048

#if SIZE_MAX > UINT32_MAX
/* P_MAX of RFC 8439, Section 2.8. */
#define TEXT_MAX 274877906880
#endif

#define LEN(array) (sizeof(array) / sizeof((array)[0]))

static const u8 *bytes(const char *s)
{
	return (const u8 *)s;
}

static void sha256(void)
{
	static const struct {
		const char *msg;
		const char *hash;
	} cases[] = {
		{ "", "e3b0c44298fc1c149afbf4c8996fb924"
		      "27ae41e4649b934ca495991b7852b855" },
		{ "abc", "ba7816bf8f01cfea414140de5dae2223"
			 "b00361a396177a9cb410ff61f20015ad" },
		{ "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
		  "248d6a61d20638b8e5c026930c3e6039"
		  "a33ce45964ff2167f6ecedd419db06c1" },
	};
	const usize million = 1000000;
	u8	    want[SHY_SHA256_LEN], got[SHY_SHA256_LEN];
	u8	   *a = malloc(million);
	usize	    i;

	check_case("sha-256, FIPS 180-4 examples");
	for (i = 0; i < LEN(cases); i++) {
		hex(want, sizeof(want), cases[i].hash);
		CHECK_OK(shy_sha256(got, bytes(cases[i].msg),
				    strlen(cases[i].msg)));
		CHECK_MEM(got, want, sizeof(got));
	}
	hex(want, sizeof(want),
	    "cdc76e5c9914fb9281a1c7e284d73e67"
	    "f1809a48a497200e046d39ccc7112cd0");
	CHECK(a != NULL);
	if (a) {
		memset(a, 'a', million);
		CHECK_OK(shy_sha256(got, a, million));
		CHECK_MEM(got, want, sizeof(got));
	}
	free(a);

	hex(want, sizeof(want), cases[0].hash);
	CHECK_OK(shy_sha256(got, NULL, 0));
	CHECK_MEM(got, want, sizeof(got));
}

static void hmac(void)
{
	static const char long_msg[] =
		"Test Using Larger Than Block-Size Key - Hash Key First";
	u8 key[131], want[SHY_SHA256_LEN], got[SHY_SHA256_LEN];

	check_case("hmac-sha-256, RFC 4231");
	memset(key, 0x0b, 20);
	hex(want, sizeof(want),
	    "b0344c61d8db38535ca8afceaf0bf12b"
	    "881dc200c9833da726e9376c2e32cff7");
	CHECK_OK(shy_hmac_sha256(got, key, 20, bytes("Hi There"), 8));
	CHECK_MEM(got, want, sizeof(got));

	hex(want, sizeof(want),
	    "5bdcc146bf60754e6a042426089575c7"
	    "5a003f089d2739839dec58b964ec3843");
	CHECK_OK(shy_hmac_sha256(got, bytes("Jefe"), 4,
				 bytes("what do ya want for nothing?"), 28));
	CHECK_MEM(got, want, sizeof(got));

	memset(key, 0xaa, sizeof(key));
	hex(want, sizeof(want),
	    "60e431591ee0b67f0d8a26aacbf5b77f"
	    "8e0bc6213728c5140546040f0ee37f54");
	CHECK_OK(shy_hmac_sha256(got, key, sizeof(key), bytes(long_msg),
				 strlen(long_msg)));
	CHECK_MEM(got, want, sizeof(got));
}

static void hkdf(void)
{
	static const struct {
		const char *name;
		const char *ikm;
		const char *salt;
		const char *info;
		const char *prk;
		const char *okm;
	} cases[] = {
		{ "hkdf, RFC 5869 A.1",
		  "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
		  "000102030405060708090a0b0c", "f0f1f2f3f4f5f6f7f8f9",
		  "077709362c2e32df0ddc3f0dc47bba63"
		  "90b6c73bb50f9c3122ec844ad7c2b3e5",
		  "3cb25f25faacd57a90434f64d0362f2a"
		  "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
		  "34007208d5b887185865" },
		{ "hkdf, RFC 5869 A.2",
		  "000102030405060708090a0b0c0d0e0f"
		  "101112131415161718191a1b1c1d1e1f"
		  "202122232425262728292a2b2c2d2e2f"
		  "303132333435363738393a3b3c3d3e3f"
		  "404142434445464748494a4b4c4d4e4f",
		  "606162636465666768696a6b6c6d6e6f"
		  "707172737475767778797a7b7c7d7e7f"
		  "808182838485868788898a8b8c8d8e8f"
		  "909192939495969798999a9b9c9d9e9f"
		  "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
		  "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
		  "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
		  "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
		  "e0e1e2e3e4e5e6e7e8e9eaebecedeeef"
		  "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
		  "06a6b88c5853361a06104c9ceb35b45c"
		  "ef760014904671014a193f40c15fc244",
		  "b11e398dc80327a1c8e7f78c596a4934"
		  "4f012eda2d4efad8a050cc4c19afa97c"
		  "59045a99cac7827271cb41c65e590e09"
		  "da3275600c2f09b8367793a9aca3db71"
		  "cc30c58179ec3e87c14c01d5c1f3434f"
		  "1d87" },
		{ "hkdf, RFC 5869 A.3",
		  "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "", "",
		  "19ef24a32c717b167f33a91d6f648bdf"
		  "96596776afdb6377ac434c1c293ccb04",
		  "8da4e775a563c18f715f802a063c5a31"
		  "b8a11f5c5ee1879ec3454e5f3c738d2d"
		  "9d201395faa4b61a96c8" },
	};
	u8    ikm[80], salt[80], info[80], want[82], got[82];
	u8    prk[SHY_SHA256_LEN], longest[SHY_HKDF_MAX + 1];
	u8    block[SHY_SHA256_LEN + 1], *t;
	usize ikm_len, salt_len, info_len, len, i;

	for (i = 0; i < LEN(cases); i++) {
		check_case(cases[i].name);
		ikm_len = hex(ikm, sizeof(ikm), cases[i].ikm);
		salt_len = hex(salt, sizeof(salt), cases[i].salt);
		info_len = hex(info, sizeof(info), cases[i].info);
		hex(want, sizeof(want), cases[i].prk);
		CHECK_OK(shy_hkdf_extract(prk, salt, salt_len, ikm, ikm_len));
		CHECK_MEM(prk, want, sizeof(prk));
		len = hex(want, sizeof(want), cases[i].okm);
		CHECK_OK(shy_hkdf_expand(got, len, prk, info, info_len));
		CHECK_MEM(got, want, len);
		memset(got, 0, sizeof(got));
		CHECK_OK(shy_hkdf(got, len, salt, salt_len, ikm, ikm_len, info,
				  info_len));
		CHECK_MEM(got, want, len);
	}
	CHECK_OK(shy_hkdf(got, len, NULL, 0, ikm, ikm_len, NULL, 0));
	CHECK_MEM(got, want, len);

	check_case("hkdf length");
	CHECK_OK(shy_hkdf_expand(longest, SHY_HKDF_MAX, prk, NULL, 0));
	CHECK_MEM(longest, want, len);
	/* RFC 5869, Section 2.3: T(i) = HMAC(PRK, T(i-1) | info | i). */
	for (i = 2; i <= 255; i++) {
		t = longest + (i - 1) * SHY_SHA256_LEN;
		memcpy(block, t - SHY_SHA256_LEN, SHY_SHA256_LEN);
		block[SHY_SHA256_LEN] = (u8)i;
		CHECK_OK(shy_hmac_sha256(got, prk, sizeof(prk), block,
					 sizeof(block)));
		CHECK_MEM(t, got, SHY_SHA256_LEN);
	}
	CHECK_OK(shy_hkdf_expand(NULL, 0, prk, NULL, 0));
	CHECK_OK(shy_hkdf(NULL, 0, NULL, 0, prk, sizeof(prk), NULL, 0));
	CHECK_ERR(shy_hkdf_expand(longest, SHY_HKDF_MAX + 1, prk, NULL, 0),
		  SHY_ERR_ARGUMENT);
	CHECK_ERR(shy_hkdf(longest, SHY_HKDF_MAX + 1, NULL, 0, prk, sizeof(prk),
			   NULL, 0),
		  SHY_ERR_ARGUMENT);
	CHECK_MEM(longest, want, len);
}

static void scrypt(void)
{
	static const struct {
		const char *pass;
		const char *salt;
		u64	    n;
		u32	    r;
		u32	    p;
		const char *out;
	} cases[] = {
		{ "", "", 16, 1, 1,
		  "77d6576238657b203b19ca42c18a0497"
		  "f16b4844e3074ae8dfdffa3fede21442"
		  "fcd0069ded0948f8326a753a0fc81f17"
		  "e8d3e0fb2e0d3628cf35e20c38d18906" },
		{ "password", "NaCl", 1024, 8, 16,
		  "fdbabe1c9d3472007856e7190d01e9fe"
		  "7c6ad7cbc8237830e77376634b373162"
		  "2eaf30d92e22a3886ff109279d9830da"
		  "c727afb94a83ee6d8360cbdfa2cc0640" },
		{ "pleaseletmein", "SodiumChloride", 16384, 8, 1,
		  "7023bdcb3afd7348461c06cd81fd38eb"
		  "fda8fbba904f8e3ea9b543f6545da1f2"
		  "d5432955613f0fcf62d49705242a9af9"
		  "e61e85dc0d651e40dfcf017b45575887" },
	};
	static const struct {
		u64 n;
		u32 r;
		u32 p;
	} bad[] = {
		{ 0, 8, 1 },
		{ 1, 8, 1 },
		{ 3, 8, 1 },
		{ 16384, 0, 1 },
		{ 16384, 8, 0 },
		{ 65536, 1, 1 },
		{ 16, 1 << 15, 1 << 15 },
		{ (u64)1 << 32, 8, 1 },
	};
	u8    want[64], got[64], zero[64] = { 0 };
	usize i;

	check_case("scrypt, RFC 7914 section 12");
	for (i = 0; i < LEN(cases); i++) {
		hex(want, sizeof(want), cases[i].out);
		CHECK_OK(shy_scrypt(got, sizeof(got), bytes(cases[i].pass),
				    strlen(cases[i].pass), bytes(cases[i].salt),
				    strlen(cases[i].salt), cases[i].n,
				    cases[i].r, cases[i].p));
		CHECK_MEM(got, want, sizeof(got));
	}

	hex(want, sizeof(want), cases[0].out);
	CHECK_OK(shy_scrypt(got, sizeof(got), NULL, 0, NULL, 0, 16, 1, 1));
	CHECK_MEM(got, want, sizeof(got));

	check_case("scrypt parameters");
	for (i = 0; i < LEN(bad); i++)
		CHECK_ERR(shy_scrypt(got, sizeof(got), NULL, 0, NULL, 0,
				     bad[i].n, bad[i].r, bad[i].p),
			  SHY_ERR_ARGUMENT);
	CHECK_ERR(shy_scrypt(got, 0, NULL, 0, NULL, 0, 16, 1, 1),
		  SHY_ERR_ARGUMENT);
#if SIZE_MAX > UINT32_MAX
	CHECK_ERR(shy_scrypt(got, (usize)UINT32_MAX * 32 + 1, NULL, 0, NULL, 0,
			     16, 1, 1),
		  SHY_ERR_ARGUMENT);
#endif
	CHECK_MEM(got, want, sizeof(got));

	check_case("scrypt without memory");
	CHECK_ERR(shy_scrypt(got, sizeof(got), NULL, 0, NULL, 0, (u64)1 << 31,
			     1 << 29, 1),
		  SHY_ERR_MEMORY);
	CHECK_MEM(got, zero, sizeof(got));
}

static void aead(void)
{
	static const char text[] =
		"Ladies and Gentlemen of the class of '99: If I could offer "
		"you only one tip for the future, sunscreen would be it.";
	const usize len = sizeof(text) - 1;
	const usize ct_len = len + SHY_AEAD_TAG_LEN;
	u8	    key[SHY_AEAD_KEY_LEN], nonce[SHY_AEAD_NONCE_LEN], aad[12];
	u8	    want[sizeof(text) + SHY_AEAD_TAG_LEN], ct[sizeof(want)];
	u8	    pt[sizeof(text)], zero[sizeof(text)] = { 0 };
	usize	    i;

	check_case("aead, RFC 8439 section 2.8.2");
	hex(key, sizeof(key),
	    "808182838485868788898a8b8c8d8e8f"
	    "909192939495969798999a9b9c9d9e9f");
	hex(nonce, sizeof(nonce), "070000004041424344454647");
	hex(aad, sizeof(aad), "50515253c0c1c2c3c4c5c6c7");
	CHECK(hex(want, sizeof(want),
		  "d31a8d34648e60db7b86afbc53ef7ec2"
		  "a4aded51296e08fea9e2b5a736ee62d6"
		  "3dbea45e8ca9671282fafb69da92728b"
		  "1a71de0a9e060b2905d6a5b67ecd3b36"
		  "92ddbd7f2d778b8c9803aee328091b58"
		  "fab324e4fad675945585808b4831d7bc"
		  "3ff4def08e4b7a9de576d26586cec64b"
		  "6116"
		  "1ae10b594f09e26a7e902ecbd0600691") == ct_len);
	CHECK_OK(shy_aead_seal(ct, key, nonce, aad, sizeof(aad), bytes(text),
			       len));
	CHECK_MEM(ct, want, ct_len);
	CHECK_OK(shy_aead_open(pt, key, nonce, aad, sizeof(aad), ct, ct_len));
	CHECK_MEM(pt, text, len);

	check_case("aead, one byte changed");
	for (i = 0; i < ct_len; i++) {
		ct[i] ^= 1;
		memset(pt, 0xff, sizeof(pt));
		CHECK_ERR(shy_aead_open(pt, key, nonce, aad, sizeof(aad), ct,
					ct_len),
			  SHY_ERR_DECRYPT);
		CHECK_MEM(pt, zero, len);
		ct[i] ^= 1;
	}
	aad[0] ^= 1;
	CHECK_ERR(shy_aead_open(pt, key, nonce, aad, sizeof(aad), ct, ct_len),
		  SHY_ERR_DECRYPT);
	aad[0] ^= 1;
	key[0] ^= 1;
	CHECK_ERR(shy_aead_open(pt, key, nonce, aad, sizeof(aad), ct, ct_len),
		  SHY_ERR_DECRYPT);
	key[0] ^= 1;
	nonce[0] ^= 1;
	CHECK_ERR(shy_aead_open(pt, key, nonce, aad, sizeof(aad), ct, ct_len),
		  SHY_ERR_DECRYPT);
	nonce[0] ^= 1;

	check_case("aead in place, one byte changed");
	ct[0] ^= 1;
	CHECK_ERR(shy_aead_open(ct, key, nonce, aad, sizeof(aad), ct, ct_len),
		  SHY_ERR_DECRYPT);
	CHECK_MEM(ct, zero, len);

	check_case("aead lengths");
	for (i = 0; i < SHY_AEAD_TAG_LEN; i++)
		CHECK_ERR(shy_aead_open(pt, key, nonce, NULL, 0, ct, i),
			  SHY_ERR_DECRYPT);
	CHECK_OK(shy_aead_seal(ct, key, nonce, NULL, 0, NULL, 0));
	CHECK_OK(
		shy_aead_open(NULL, key, nonce, NULL, 0, ct, SHY_AEAD_TAG_LEN));
	ct[0] ^= 1;
	CHECK_ERR(shy_aead_open(NULL, key, nonce, NULL, 0, ct,
				SHY_AEAD_TAG_LEN),
		  SHY_ERR_DECRYPT);
#if SIZE_MAX > UINT32_MAX
	CHECK_ERR(shy_aead_seal(ct, key, nonce, NULL, 0, pt, TEXT_MAX + 1),
		  SHY_ERR_ARGUMENT);
	CHECK_ERR(shy_aead_open(pt, key, nonce, NULL, 0, ct,
				TEXT_MAX + 1 + SHY_AEAD_TAG_LEN),
		  SHY_ERR_ARGUMENT);
#endif
	CHECK_ERR(shy_aead_seal(ct, key, nonce, NULL, 0, pt, SIZE_MAX),
		  SHY_ERR_ARGUMENT);
	CHECK_ERR(shy_aead_open(pt, key, nonce, NULL, 0, ct, SIZE_MAX),
		  SHY_ERR_ARGUMENT);
}

static void aead_largest(void)
{
	static const u8 key[SHY_AEAD_KEY_LEN], nonce[SHY_AEAD_NONCE_LEN];
	const usize	ct_len = PLAINTEXT_MAX + SHY_AEAD_TAG_LEN;
	u8	       *buf = malloc(ct_len);
	u8	       *pt = malloc(PLAINTEXT_MAX);
	usize		i;

	check_case("aead in place, largest envelope");
	CHECK(buf && pt);
	if (buf && pt) {
		for (i = 0; i < PLAINTEXT_MAX; i++)
			pt[i] = (u8)(i * 31);
		memcpy(buf, pt, PLAINTEXT_MAX);
		CHECK_OK(shy_aead_seal(buf, key, nonce, NULL, 0, buf,
				       PLAINTEXT_MAX));
		CHECK(memcmp(buf, pt, PLAINTEXT_MAX) != 0);
		CHECK_OK(shy_aead_open(buf, key, nonce, NULL, 0, buf, ct_len));
		CHECK_MEM(buf, pt, PLAINTEXT_MAX);
	}
	free(buf);
	free(pt);
}

static void memory(void)
{
	u8 a[33] = { 1, 2, 3 }, b[33] = { 1, 2, 3 }, zero[33] = { 0 };

	check_case("equal and wipe");
	CHECK(shy_equal(a, b, sizeof(a)));
	b[32] = 1;
	CHECK(!shy_equal(a, b, sizeof(a)));
	CHECK(shy_equal(a, b, 32));
	CHECK(shy_equal(NULL, NULL, 0));
	shy_wipe(NULL, 0);
	shy_wipe(a, sizeof(a));
	CHECK_MEM(a, zero, sizeof(a));
}

int main(void)
{
	sha256();
	hmac();
	hkdf();
	scrypt();
	aead();
	aead_largest();
	memory();
	return check_done("test_symmetric");
}
