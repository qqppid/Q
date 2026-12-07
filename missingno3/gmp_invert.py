"""GMP seed inversion - linear part.
Given target 128-bit output P, find S0 (GMP post-seed state, S0[0] low31=0) with
twist^3(S0)[129..132] tempering to P. Reconstruct seed2. (Powering inversion separate.)"""
import random
from gmp_forward import gmp_recalc, temper, Nn, Mm, MATRIX_A, UP, LOW, START, Q, MOD, E, WARM_UP
from mt import untemper

# variable layout: var0 = S0[0] bit31 ; var(1+(w-1)*32+b) for w in 1..623, b in 0..31
NVG = 1 + 623*32           # 19937
CONSTG = 1 << NVG
VARMASKG = CONSTG - 1

def seed0_forms():
    mt = []
    # word 0: only bit31 is a variable (var 0); bits 0..30 constant 0
    w0 = [0]*32
    w0[31] = 1 << 0        # var index 0
    mt.append(w0)
    for w in range(1, 624):
        mt.append([1 << (1 + (w-1)*32 + b) for b in range(32)])
    return mt

def twist_forms(mt):
    # replicate gmp_recalc (standard MT twist) on forms, bitwise
    def mk(cur, nxt, mref):
        new = [0]*32
        for b in range(31):          # b=0..30 : y>>1 bit b = y[b+1]
            src = nxt[b+1] if (b+1) <= 30 else cur[31]
            new[b] = mref[b] ^ src
        new[31] = mref[31]
        low1 = nxt[0]
        if low1:
            for b in range(32):
                if (MATRIX_A >> b) & 1:
                    new[b] ^= low1
        return new
    out = [None]*Nn
    # Must honor in-place semantics of gmp_recalc: it overwrites mt[kk] using mt[kk+1]/mt[kk+M] current.
    # gmp_recalc reads mt[kk+1] (not yet overwritten for kk<N-1) and mt[kk+M] (may be overwritten if kk+M<kk i.e. wrapped).
    # Simulate exactly:
    m = [list(w) for w in mt]
    for kk in range(Nn - Mm):
        m[kk] = mk(m[kk], m[kk+1], m[kk+Mm])
    for kk in range(Nn - Mm, Nn - 1):
        m[kk] = mk(m[kk], m[kk+1], m[kk-(Nn-Mm)])
    m[Nn-1] = mk(m[Nn-1], m[0], m[Mm-1])
    return m

def build_S3_forms():
    mt = seed0_forms()
    for _ in range(WARM_UP // Nn):   # 3
        mt = twist_forms(mt)
    return mt   # forms for S3

def solve_S0(P, S3_forms=None, randomize_free=True, rng=None):
    if S3_forms is None:
        S3_forms = build_S3_forms()
    u = [untemper((P >> (32*i)) & 0xffffffff) for i in range(4)]
    # equations: bit b of S3[START+i] == (u[i]>>b)&1
    pivots = {}   # hb -> (vmask, rhs)
    order = []
    for i in range(4):
        wf = S3_forms[START + i]
        for b in range(32):
            f = wf[b]
            vmask = f & VARMASKG
            rhs = ((f >> NVG) & 1) ^ ((u[i] >> b) & 1)
            v, r = vmask, rhs
            while v:
                hb = v.bit_length()-1
                pr = pivots.get(hb)
                if pr is None:
                    pivots[hb] = (v, r); order.append(hb); break
                v ^= pr[0]; r ^= pr[1]
            else:
                if r:
                    raise RuntimeError("inconsistent GMP linear system")
    # assign free vars
    x = [0]*NVG
    if randomize_free:
        rng = rng or random
        pivset = set(pivots)
        for bit in range(NVG):
            if bit not in pivset:
                x[bit] = rng.getrandbits(1)
    # back-substitute pivots (ascending ensures lower bits known)
    for hb in sorted(pivots):
        vmask, rhs = pivots[hb]
        acc = rhs
        low = vmask ^ (1 << hb)
        while low:
            j = low.bit_length()-1
            acc ^= x[j]
            low ^= (1 << j)
        x[hb] = acc
    # reconstruct S0 and seed2
    S0 = [0]*624
    S0[0] = (x[0] << 31)
    for w in range(1, 624):
        word = 0
        for b in range(32):
            if x[1 + (w-1)*32 + b]:
                word |= (1 << b)
        S0[w] = word
    seed2 = (S0[0] >> 31) << 19936
    for w in range(1, 624):
        seed2 |= (S0[w] << (32*(w-1)))
    return S0, seed2

def state_forward_check(S0, P):
    mt = list(S0)
    for _ in range(WARM_UP // Nn):
        gmp_recalc(mt)
    ts = [temper(mt[START+i]) for i in range(4)]
    got = ts[0] | ts[1]<<32 | ts[2]<<64 | ts[3]<<96
    return got == P

if __name__ == "__main__":
    import json
    P = json.load(open("oracleA.json"))["P"]
    S3f = build_S3_forms()
    print("built twist^3 forms")
    S0, seed2 = solve_S0(P, S3f, randomize_free=False)
    print("linear solve done; verifying state produces P:", state_forward_check(S0, P))
    # test with randomized free vars too
    ok = True
    for t in range(3):
        S0b, seed2b = solve_S0(P, S3f, randomize_free=True)
        ok = ok and state_forward_check(S0b, P) and (seed2b != seed2)
    print("randomized-free solutions also valid & distinct:", ok)
