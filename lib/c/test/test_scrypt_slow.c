#include "check.h"
#include "crypto.h"
#include "hex.h"

int main(void)
{
	static const u8 pass[] = "pleaseletmein", salt[] = "SodiumChloride";
	u8		want[64], got[64];

	check_case("scrypt, RFC 7914 section 12, N = 1048576");
	hex(want, sizeof(want),
	    "2101cb9b6a511aaeaddbbe09cf70f881"
	    "ec568d574a2ffd4dabe5ee9820adaa47"
	    "8e56fd8f4ba5d09ffa1c6d927c40f4c3"
	    "37304049e8a952fbcbf45c6fa77a41a4");
	CHECK_OK(shy_scrypt(got, sizeof(got), pass, sizeof(pass) - 1, salt,
			    sizeof(salt) - 1, 1048576, 8, 1));
	CHECK_MEM(got, want, sizeof(got));
	return check_done("test_scrypt_slow");
}
