# Attack logic for 3-round ARIA. Uses only PUBLIC info (sbox, diffusion) + oracle queries.
import sys
sys.path.insert(0, '.')
from cipher import ARIA, xor

SBOX = ARIA.sbox
INV = tuple(tuple(_inv(t) for _ in [0])[0] for t in SBOX) if False else None
# build inverse sboxes
def _invtab(t):
    r=[0]*256
    for i,v in enumerate(t): r[v]=i
    return tuple(r)
ISBOX = tuple(_invtab(t) for t in SBOX)

# public diffusion (same as cipher)
_dummy = ARIA(b'\x00'*16, 3)
def D(x): return _dummy._diffusion(x)

def sub_even(b):  # substitution round_n even: pos i -> sbox[i%4]
    return bytes(SBOX[i%4][b[i]] for i in range(16))
def sub_odd(b):   # round_n odd: pos i -> sbox[(i+2)%4]
    return bytes(SBOX[(i+2)%4][b[i]] for i in range(16))
def inv_sub_even(b):
    return bytes(ISBOX[i%4][b[i]] for i in range(16))

def recover_ek3(oracle3):
    """oracle3(pt_bytes)->ct_bytes for 3-round ARIA. Integral attack.
       Returns ek3 (16 bytes)."""
    # use several active-byte lambda-sets to disambiguate candidates per position
    cands = [set(range(256)) for _ in range(16)]
    for active in range(16):
        base = bytearray(16)  # constant part (zeros)
        cts = []
        for t in range(256):
            p = bytearray(base); p[active] = t
            cts.append(oracle3(bytes(p)))
        for i in range(16):
            good = set()
            col = [c[i] for c in cts]
            for g in range(256):
                x = 0
                for cv in col:
                    x ^= ISBOX[i%4][cv ^ g]
                if x == 0:
                    good.add(g)
            cands[i] &= good
        if all(len(c)==1 for c in cands):
            break
    assert all(len(c)==1 for c in cands), [len(c) for c in cands]
    return bytes(next(iter(c)) for c in cands)

def peel_keys(oracle1, oracle2, ek3):
    """Given 1-round and 2-round oracles (same key), recover ek0,ek1,ek2."""
    # --- ek0, ek1 from 1-round: E1(p) = sub_even(p^ek0) ^ ek1 ---
    # per byte: use pairs to solve ek0_i via differential, then ek1_i.
    import os
    P = [bytes(os.urandom(16)) for _ in range(6)]
    C = [oracle1(p) for p in P]
    ek0 = bytearray(16); ek1 = bytearray(16)
    for i in range(16):
        tbl = SBOX[i%4]
        found = None
        for g0 in range(256):  # guess ek0_i
            # ek1_i candidate from first pair; verify across all
            e1 = C[0][i] ^ tbl[P[0][i]^g0]
            ok = all(C[k][i] ^ tbl[P[k][i]^g0] == e1 for k in range(len(P)))
            if ok:
                found=(g0,e1); break
        assert found, i
        ek0[i], ek1[i] = found
    ek0=bytes(ek0); ek1=bytes(ek1)
    # --- ek2 from 2-round: E2(p)=sub_odd(D(sub_even(p^ek0))^ek1) ^ ek2 ---
    p = b'\x00'*16
    c = oracle2(p)
    inner = xor(D(sub_even(xor(p, ek0))), ek1)
    ek2 = xor(c, sub_odd(inner))
    return ek0, ek1, ek2

def dec3(ct, ek0, ek1, ek2, ek3):
    c1 = xor(inv_sub_even(xor(ct, ek3)), ek2)   # sub2 is even
    c0 = xor(_invsub_odd(D(c1)), ek1)
    p  = xor(inv_sub_even(D(c0)), ek0)
    return p

def _invsub_odd(b):
    return bytes(ISBOX[(i+2)%4][b[i]] for i in range(16))
