#!/usr/bin/env python3
"""Solver for the Nim `prob` checker (67x67 linear system mod 256).

What the binary does (not stripped, Nim 2 / ARC):
  * NimMainModule reads one line; it must be exactly 67 chars.
  * OfRfGzzrMC computes ret[i] = sum_j (A[i][j] * x[j] mod 256) mod 256,
    where A is the const seq[seq[int]] TM_79 at 0x1c8e0 (67 rows of 67).
  * ret is compared to B (TM_84 payload at 0xf500, data at 0xf508);
    on match it prints "Flag: " + input.

A is singular mod 2, so plain Gaussian elimination with odd pivots fails.
We compute a Smith normal form U*A*V = diag(2^d_i) over Z/256, so
A x = b  <=>  2^d_i * y_i = (U b)_i  with  x = V y.  Every solution is
y_i = (Ub)_i / 2^d_i + t * 2^(8 - d_i),  t < 2^d_i.  Here exactly one d_i
is 1, so there are only two solutions; the printable one is the flag.

The data lives in .data.rel.ro behind R_X86_64_RELATIVE relocations, so the
ELF is parsed directly and the relocation addends are used as pointer values.

usage: python3 solve.py path/to/prob
"""
import itertools
import struct
import sys

N, K = 67, 8
MOD = 1 << K
MATRIX_VA = 0x1c8e0   # seq payload: {cap, (len, ptr) * 67}
TARGET_VA = 0xf508    # B data: 67 int64


class Elf:
    def __init__(self, path):
        self.data = d = open(path, "rb").read()
        shoff, = struct.unpack_from("<Q", d, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x3a)
        secs = [struct.unpack_from("<IIQQQQ", d, shoff + i * shentsize)
                for i in range(shnum)]
        stroff = secs[shstrndx][4]
        name = lambda n: d[stroff + n: d.index(b"\0", stroff + n)].decode()
        self.secs = {name(s[0]): s for s in secs}
        self.rel = {}
        _, _, _, _, off, size = self.secs[".rela.dyn"]
        for i in range(0, size, 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", d, off + i)
            if r_info & 0xffffffff == 8:          # R_X86_64_RELATIVE
                self.rel[r_off] = r_add

    def _off(self, va):
        for _, typ, _, addr, off, size in self.secs.values():
            if typ != 8 and addr and addr <= va < addr + size:  # skip NOBITS
                return off + va - addr
        raise ValueError("unmapped address %#x" % va)

    def q(self, va):
        if va in self.rel:
            return self.rel[va]
        return struct.unpack_from("<q", self.data, self._off(va))[0]


def load(path):
    elf = Elf(path)
    rows = elf.q(MATRIX_VA) & ((1 << 62) - 1)    # strip the literal flag
    assert rows == N, rows
    A = []
    for i in range(N):
        ln, ptr = elf.q(MATRIX_VA + 8 + 16 * i), elf.q(MATRIX_VA + 16 + 16 * i)
        assert ln == N
        A.append([elf.q(ptr + 8 + 8 * j) % MOD for j in range(N)])
    b = [elf.q(TARGET_VA + 8 * i) % MOD for i in range(N)]
    return A, b


def v2(a):
    a %= MOD
    return K if a == 0 else (a & -a).bit_length() - 1


def smith(A):
    """U, valuations d, V with U*A*V = diag(2^d) mod 2^K."""
    n = len(A)
    T = [r[:] for r in A]
    U = [[int(i == j) for j in range(n)] for i in range(n)]
    V = [[int(i == j) for j in range(n)] for i in range(n)]
    D = [K] * n
    for k in range(n):
        v, pi, pj = min((v2(T[i][j]), i, j) for i in range(k, n) for j in range(k, n))
        if v == K:
            break
        T[k], T[pi] = T[pi], T[k]
        U[k], U[pi] = U[pi], U[k]
        for M_ in (T, V):
            for r in M_:
                r[k], r[pj] = r[pj], r[k]
        inv = pow(T[k][k] >> v, -1, MOD)
        T[k] = [x * inv % MOD for x in T[k]]
        U[k] = [x * inv % MOD for x in U[k]]
        for i in range(n):
            if i != k and T[i][k]:
                f = T[i][k] >> v
                T[i] = [(x - f * y) % MOD for x, y in zip(T[i], T[k])]
                U[i] = [(x - f * y) % MOD for x, y in zip(U[i], U[k])]
        for j in range(n):
            if j != k and T[k][j]:
                f = T[k][j] >> v
                for M_ in (T, V):
                    for r in M_:
                        r[j] = (r[j] - f * r[k]) % MOD
        D[k] = v
    return U, D, V


def solutions(A, b):
    n = len(A)
    U, D, V = smith(A)
    Ub = [sum(U[i][t] * b[t] for t in range(n)) % MOD for i in range(n)]
    if any(Ub[i] % (1 << D[i]) for i in range(n) if D[i] < K) or \
       any(Ub[i] for i in range(n) if D[i] == K):
        return
    free = sum(D)
    if free > 20:
        raise ValueError("%d free bits: too many to enumerate" % free)
    choices = [[(Ub[i] >> D[i]) + t * (MOD >> D[i]) for t in range(1 << D[i])]
               for i in range(n)]
    for y in itertools.product(*choices):
        x = [sum(V[i][j] * y[j] for j in range(n)) % MOD for i in range(n)]
        assert all(sum(a * v for a, v in zip(r, x)) % MOD == bi
                   for r, bi in zip(A, b))
        yield bytes(x)


def main(argv):
    if len(argv) != 2:
        sys.exit(__doc__)
    A, b = load(argv[1])
    for x in solutions(A, b):
        if all(0x20 <= c < 0x7f for c in x):
            print(x.decode())


if __name__ == "__main__":
    main(sys.argv)
