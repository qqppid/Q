#!/usr/bin/env python3
"""Solver for the truncated multiplicative LCG challenge (chal.py / values / enc).

    x_{t+1} = a * x_t  mod 2^1024        (a, x_0 secret, a odd)
    output  = x_t >> 512                  (top half only)

Each output is written with probability 1/2, until 10000 are written; the AES
key is sha256 of the *very next* output after the last written one.

Idea
----
1. Find a run of k written values that are consecutive in time.  The chance a
   given window of k=10 samples has no skipped step is 2^-9, so ~20 such runs
   exist among 10000 samples; we just test every window.

2. Test a window with a Stern-style lattice.  For any lambda in Z^d with
   P(a) = sum lambda_j a^j = 0 (mod 2^1024), every length-d sub-window i of a
   consecutive run satisfies sum lambda_j x_{i+j} = 0 (mod 2^1024).  Writing
   x = 2^512*y + u (u < 2^512 unknown) this forces
        sum lambda_j u_{i+j} = -2^512 * eps_i,   eps_i = sum lambda_j y_{i+j} (mod 2^512, centred)
   so eps_i is tiny for all N sub-windows at once.  The relation lattice has
   rank d and determinant 2^1024, i.e. vectors of ~1024/d bits, while a random
   window only gives ~512N/(d+N) bits.  With d=5, N=6 that is ~205 vs ~279 bits,
   so LLL hands us d true relations exactly when the window is consecutive.

3. The d relations applied to the first sub-window are d linear equations
   over Z in u_0..u_{d-1} (matrix det = +-2^1024, non-singular): solve them,
   rebuild the full states, get a = x_1 / x_0 (mod 2^(1024-v), v = 2-adic
   valuation of the states) and check it against every output of the run.

4. Step the recovered state forward one multiplication at a time, matching
   each written value to recover the hidden gaps, up to the last one; one more
   step gives the key.

usage: python3 solve_lcg.py path/to/values path/to/enc
needs: fpylll, pycryptodome
"""
import sys
from fractions import Fraction
from hashlib import sha256

from fpylll import IntegerMatrix, LLL

BITS, TRUNC = 1024, 512
MOD, HMOD = 1 << BITS, 1 << TRUNC
D, NWIN = 5, 6            # relation length, number of sub-windows
K = D + NWIN - 1          # samples per candidate run


def centred(v, m):
    v %= m
    return v - m if v >= m // 2 else v


def relations(ys):
    """Short lambda (length D) with lambda . ys[i:i+D] small mod 2^512 for all i."""
    rows = []
    for j in range(D):
        rows.append([int(j == c) for c in range(D)] + [ys[i + j] for i in range(NWIN)])
    for i in range(NWIN):
        rows.append([0] * D + [HMOD * int(i == c) for c in range(NWIN)])
    B = IntegerMatrix.from_matrix(rows)
    LLL.reduction(B)
    out = []
    for r in range(B.nrows):
        lam = [B[r, c] for c in range(D)]
        if any(lam) and all(abs(centred(sum(l * y for l, y in zip(lam, ys[i:i + D])), HMOD))
                            < 1 << 300 for i in range(NWIN)):
            out.append(lam)
    return out


def solve_rational(A, b):
    """Exact Gauss-Jordan over Q for a square system; None if singular."""
    n = len(A)
    M = [[Fraction(x) for x in row] + [Fraction(v)] for row, v in zip(A, b)]
    for c in range(n):
        p = next((r for r in range(c, n) if M[r][c]), None)
        if p is None:
            return None
        M[c], M[p] = M[p], M[c]
        inv = 1 / M[c][c]
        M[c] = [x * inv for x in M[c]]
        for r in range(n):
            if r != c and M[r][c]:
                f = M[r][c]
                M[r] = [x - f * y for x, y in zip(M[r], M[c])]
    return [M[r][n] for r in range(n)]


def try_window(ys):
    """Return (state of ys[0], multiplier) if ys is a consecutive run, else None."""
    lams = relations(ys)
    if len(lams) < D:
        return None
    lams = lams[:D]
    rhs = [-HMOD * centred(sum(l * y for l, y in zip(lam, ys[:D])), HMOD) for lam in lams]
    u = solve_rational(lams, rhs)
    if u is None or any(v.denominator != 1 or not 0 <= v < HMOD for v in u):
        return None
    xs = [(y << TRUNC) + int(v) for y, v in zip(ys, u)]
    v2 = (xs[0] & -xs[0]).bit_length() - 1
    if v2 >= TRUNC:
        return None
    m = 1 << (BITS - v2)
    a = (xs[1] >> v2) * pow(xs[0] >> v2, -1, m) % m
    x = xs[0]
    for y in ys[1:]:
        x = a * x % MOD
        if x >> TRUNC != y:
            return None
    return xs[0], a


def main():
    values_path, enc_path = sys.argv[1], sys.argv[2]
    ys = [int(line) for line in open(values_path) if line.strip()]
    blob = open(enc_path, "rb").read()
    assert all(0 <= y < HMOD for y in ys), "value out of range"

    for start in range(len(ys) - K + 1):
        res = try_window(ys[start:start + K])
        if res:
            break
    else:
        sys.exit("no consecutive run found")
    x, a = res
    print(f"consecutive run at sample {start}")
    print(f"a = {a:#x}")

    # walk forward, re-synchronising on every written value
    gaps = []
    for y in ys[start + 1:]:
        for g in range(1, 200):
            x = a * x % MOD
            if x >> TRUNC == y:
                gaps.append(g)
                break
        else:
            sys.exit("lost sync while walking forward")
    print(f"matched {len(gaps) + 1} samples through the last one; "
          f"{sum(gaps)} steps, max gap {max(gaps)}")

    key_out = (a * x % MOD) >> TRUNC
    key = sha256(key_out.to_bytes(TRUNC // 8, "big")).digest()

    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad
    pt = AES.new(key, AES.MODE_CBC, iv=blob[:16]).decrypt(blob[16:])
    print(unpad(pt, 16).decode())


if __name__ == "__main__":
    main()
