"""Fast GF(2) solver using numpy uint64 bit-packing. Equations: (mask over NV vars, rhs)."""
import numpy as np
from symmt import NV, CONST

VARMASK = CONST - 1
W = (NV + 63) // 64          # 312 uint64 words to hold NV bits

def pack(mask):
    return np.frombuffer(int(mask).to_bytes(W * 8, "little"), dtype="<u8").copy()

def leadbit(arr, hint=None):
    nz = np.nonzero(arr)[0]
    if nz.size == 0:
        return -1
    hw = int(nz[-1])
    return hw * 64 + int(arr[hw]).bit_length() - 1

def solve_fast(equations, stop_rank=NV):
    """equations: iterable of (mask:int, rhs:int). Returns (x list[NV] or None, rank)."""
    piv_arr = {}      # hb -> uint64 array
    piv_rhs = {}      # hb -> rhs bit
    rank = 0
    for mask, rhs in equations:
        if mask == 0:
            if rhs:
                raise RuntimeError("inconsistent system")
            continue
        a = pack(mask)
        r = rhs & 1
        hb = leadbit(a)
        while hb >= 0:
            pa = piv_arr.get(hb)
            if pa is None:
                piv_arr[hb] = a; piv_rhs[hb] = r
                rank += 1
                break
            a ^= pa; r ^= piv_rhs[hb]
            hb = leadbit(a)
        else:
            if r:
                raise RuntimeError("inconsistent system")
        if rank >= stop_rank:
            break
    if rank < NV:
        return None, rank
    # back-substitution ascending
    x = [0] * NV
    for hb in sorted(piv_arr):
        a = piv_arr[hb]; acc = piv_rhs[hb]
        # xor x[j] for all set bits j < hb in a (excluding hb)
        aa = a.copy()
        aa[hb // 64] ^= np.uint64(1 << (hb % 64))   # clear leading
        nz = np.nonzero(aa)[0]
        for hw in nz:
            word = int(aa[hw])
            base = hw * 64
            while word:
                j = (word & -word).bit_length() - 1
                acc ^= x[base + j]
                word &= word - 1
        x[hb] = acc
    return x, NV

def state_from_x(x):
    rec = [0x80000000]
    for w in range(1, 624):
        word = 0
        for b in range(32):
            if x[(w - 1) * 32 + b]:
                word |= (1 << b)
        rec.append(word)
    return rec
