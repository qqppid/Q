"""Pure-python replica of Sage's set_random_seed(S) -> ZZ.random_element(1<<128)
via GMP Mersenne Twister (gmp-6.x randmts.c)."""

Nn = 624
Mm = 397
MATRIX_A = 0x9908b0df
MASK_1 = 0x9D2C5680
MASK_2 = 0xEFC60000
UP = 0x80000000
LOW = 0x7fffffff

Q = (1 << 19937) - 20023      # powering modulus (prime?)
MOD = (1 << 19937) - 20027    # seed reduction modulus
E = 1074888996
WARM_UP = 2000

def gmp_recalc(mt):
    # __gmp_mt_recalc_buffer : standard MT twist
    for kk in range(Nn - Mm):
        y = (mt[kk] & UP) | (mt[kk + 1] & LOW)
        mt[kk] = mt[kk + Mm] ^ (y >> 1) ^ (MATRIX_A if (y & 1) else 0)
    for kk in range(Nn - Mm, Nn - 1):
        y = (mt[kk] & UP) | (mt[kk + 1] & LOW)
        mt[kk] = mt[kk - (Nn - Mm)] ^ (y >> 1) ^ (MATRIX_A if (y & 1) else 0)
    y = (mt[Nn - 1] & UP) | (mt[0] & LOW)
    mt[Nn - 1] = mt[Mm - 1] ^ (y >> 1) ^ (MATRIX_A if (y & 1) else 0)

def temper(y):
    y ^= (y >> 11)
    y ^= (y << 7) & MASK_1
    y ^= (y << 15) & MASK_2
    y ^= (y >> 18)
    return y & 0xffffffff

def state_from_seed2(seed2):
    mt = [0] * Nn
    mt[0] = 0x80000000 if (seed2 >> 19936) & 1 else 0
    low = seed2 & ((1 << 19936) - 1)
    for i in range(623):
        mt[1 + i] = (low >> (32 * i)) & 0xffffffff
    return mt

START = WARM_UP % Nn + 1   # 129 (empirically; urandomm consumes one extra word first)

def gmp_out128_from_seed2(seed2):
    mt = state_from_seed2(seed2)
    for _ in range(WARM_UP // Nn):   # 3 twists
        gmp_recalc(mt)
    ts = [temper(mt[START + i]) for i in range(4)]
    return ts[0] | (ts[1] << 32) | (ts[2] << 64) | (ts[3] << 96)

def gmp_out128(S):
    seed1 = (S % MOD) + 2
    seed2 = pow(seed1, E, Q)
    return gmp_out128_from_seed2(seed2)

if __name__ == "__main__":
    tests = {
        12345: 0x82c634827cf68056308616d0bd82b718,
        1: 0x9790e46f061972675da0d7d2c6edf0ce,
    }
    for S, want in tests.items():
        got = gmp_out128(S)
        print("S=%d out=%s want=%s %s" % (S, hex(got), hex(want), "OK" if got == want else "MISMATCH"))
    # primality / gcd checks
    import math
    print("gcd(E, Q-1) =", math.gcd(E, Q - 1))
