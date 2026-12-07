"""Downstream recovery test using TRUE alignment (abs indices from oracle).
Recover seed state via GF(2) linear solve, compare to ground truth."""
import time, sys
from gen_stream import build
from symmt import SymMT, temper_forms, NV, CONST

VARMASK = CONST - 1

def solve(equations):
    """equations: list of (vmask, rhs). Triangular elim + ascending back-sub.
    Returns dict of all NV variable bit-values once full rank reached, else None."""
    pivots = {}   # hb -> (vmask, rhs)
    for vmask, rhs in equations:
        v, r = vmask, rhs
        while v:
            hb = v.bit_length() - 1
            pr = pivots.get(hb)
            if pr is None:
                pivots[hb] = (v, r)
                break
            v ^= pr[0]; r ^= pr[1]
        else:
            if r:
                raise RuntimeError("inconsistent system")
        if len(pivots) == NV:
            break
    if len(pivots) < NV:
        return None, len(pivots)
    # ascending back-substitution
    x = [0] * NV
    for hb in sorted(pivots):
        vmask, rhs = pivots[hb]
        acc = rhs
        low = vmask ^ (1 << hb)   # remove leading bit
        while low:
            j = low.bit_length() - 1
            acc ^= x[j]
            low ^= (1 << j)
        x[hb] = acc
    return x, NV


def main():
    t0 = time.time()
    g = build()
    print("built oracle stream in %.1fs" % (time.time() - t0))
    ke = g["known_even"]   # (abs, untempered value)
    ko = g["known_odd"]    # (abs, top11 of tempered)
    seed_state = g["seed_state"]

    NCO = 1200
    ke = ke[:NCO]; ko = ko[:NCO]
    needed = [a for a, _ in ke] + [a for a, _ in ko]
    t1 = time.time()
    sym = SymMT()
    forms = sym.forms_for_abs(needed)
    print("symbolic forward (%d blocks) in %.1fs" % (max(needed)//624 + 1, time.time() - t1))

    # build equations
    eqs = []
    for a, val in ke:
        raw = forms[a]
        for b in range(32):
            f = raw[b]
            rhs = ((f >> NV) & 1) ^ ((val >> b) & 1)
            eqs.append((f & VARMASK, rhs))
    for a, val in ko:
        tf = temper_forms(forms[a])
        for b in range(21, 32):
            f = tf[b]
            rhs = ((f >> NV) & 1) ^ ((val >> (b - 21)) & 1)
            eqs.append((f & VARMASK, rhs))
    print("equations:", len(eqs))

    t2 = time.time()
    x, rank = solve(eqs)
    print("solve in %.1fs rank=%d" % (time.time() - t2, rank))
    if x is None:
        print("NOT full rank"); sys.exit(1)

    # reconstruct seed words 1..623
    rec = [0x80000000]
    for w in range(1, 624):
        word = 0
        for b in range(32):
            if x[(w - 1) * 32 + b]:
                word |= (1 << b)
        rec.append(word)

    truth = seed_state[:624]
    print("seed_state[0] truth =", hex(truth[0]))
    ok = (rec == truth)
    print("SEED STATE RECOVERED EXACTLY:", ok)
    if not ok:
        for i in range(624):
            if rec[i] != truth[i]:
                print(" mismatch word", i, "rec", hex(rec[i]), "truth", hex(truth[i]))
                break

if __name__ == "__main__":
    main()
