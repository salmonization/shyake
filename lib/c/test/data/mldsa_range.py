"""Makes mldsa_range.json: ML-DSA-87 keys that only a range check refuses.

Each key is salmon_identity of conformance/vectors/keys.json with one
coefficient of s1 or s2 outside [-2, 2], and t, t0, t1, and tr recomputed to
match it. Needs dilithium-py 1.5.1.

Usage: python3 mldsa_range.py ../../../../conformance/vectors/keys.json
"""

import json
import sys

from dilithium_py.ml_dsa import ML_DSA_87 as dsa

S1, S2, T0 = 128, 128 + 7 * 96, 128 + 15 * 96


def polys(data, count):
    out = []
    for i in range(count):
        bits = int.from_bytes(data[96 * i : 96 * (i + 1)], "little")
        out.append(dsa.R([2 - (bits >> 3 * j & 7) for j in range(256)]))
    return dsa.M.vector(out)


def complete(sk):
    rho = sk[:32]
    s1, s2 = polys(sk[S1:S2], 7), polys(sk[S2:T0], 8)
    a = dsa._expand_matrix_from_seed(rho)
    t1, t0 = ((a @ s1.to_ntt()).from_ntt() + s2).power_2_round(13)
    pk = rho + t1.bit_pack_t1()
    return pk, sk[:64] + dsa._h(pk, 64) + sk[S1:T0] + t0.bit_pack_t0()


with open(sys.argv[1]) as f:
    base = json.load(f)["ml_dsa_87"][0]
sk = bytes.fromhex(base["secret_key"])
assert complete(sk) == (bytes.fromhex(base["public_key"]), sk)

keys = []
for name, offset, field in (
    ("s1_first_is_minus_3", S1, 5),
    ("s1_first_is_minus_5", S1, 7),
    ("s2_first_is_minus_3", S2, 5),
):
    bad = bytearray(sk)
    bad[offset] = bad[offset] & ~7 | field
    pk, bad = complete(bytes(bad))
    keys.append({"name": name, "public_key": pk.hex(), "secret_key": bad.hex()})
with open("mldsa_range.json", "w") as f:
    json.dump({"ml_dsa_87": keys}, f, indent=1)
    f.write("\n")
