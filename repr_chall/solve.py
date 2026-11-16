#!/usr/bin/env python3
# rePr solver.  usage: solve.py <p>            -> prints m
#               solve.py <host> <port>      -> talks to the server (plain socket)
import sys, random, string
from fpylll import IntegerMatrix, LLL, BKZ, CVP
from Crypto.Util.number import bytes_to_long

SEP = "soon_haari_loser"

class Kernel:
    """BKZ-reduced basis of {x : sum x_j*weights[k][j] == 0 (mod p) for all k} (k = 1 or 2),
       scaled by 2 so that half-integer centres stay integral."""
    def __init__(self, weights, p):
        n, k = len(weights[0]), len(weights)
        if k == 1:
            inv = [[pow(weights[0][0], -1, p)]]
        else:
            (a, b), (c, d) = weights[0][:2], weights[1][:2]
            di = pow(a * d - b * c, -1, p)
            inv = [[d * di % p, -b * di % p], [-c * di % p, a * di % p]]
        self.red = lambda col: [sum(inv[r][e] * col[e] for e in range(k)) % p for r in range(k)]
        M = IntegerMatrix(n, n)
        for r in range(k):
            M[r, r] = 2 * p
        for j in range(k, n):
            c = self.red([weights[e][j] for e in range(k)])
            for r in range(k):
                M[j, r] = -2 * c[r]
            M[j, j] = 2
        LLL.reduction(M)
        BKZ.reduction(M, BKZ.Param(block_size=20, flags=BKZ.AUTO_ABORT))
        self.M, self.n, self.k = M, n, k

    def solve(self, targets, center2, bound):
        """x with sum x_j*w[k][j] == targets[k] and |2*x_j - center2| <= bound, or None (Babai)."""
        x0 = self.red(targets) + [0] * (self.n - self.k)
        tgt = [center2 - 2 * c for c in x0]
        v = CVP.babai(self.M, tgt)
        y = [vi - ti for vi, ti in zip(v, tgt)]          # = 2*x - center2
        if all(abs(c) <= bound for c in y):
            return [(c + center2) // 2 for c in y]

def solve(p, L=150, J=140, R=12):
    # 1) n = pre + body : decimal string with int(n) == bytes_to_long(n) (mod p)
    #    sum d_e*(10^e - 256^e) == sum 0x30*256^e ; pre = random digits to re-roll Babai
    w = [pow(10, e, p) - pow(256, e, p) for e in range(L + R)][::-1]
    ker = Kernel([w[R:]], p)
    while True:
        pre = [random.randrange(10) for _ in range(R)]
        t = sum(0x30 * pow(256, e, p) for e in range(L + R)) - sum(d * c for d, c in zip(pre, w))
        d = ker.solve([t], 9, 9)
        if d:
            break
    n = "".join(map(str, pre + d))
    A = int(n) % p
    assert A == bytes_to_long(n.encode()) % p

    # 2) eval(m) : m = "<v>#" + F1 + "é" + F2 + SEP*22 + n,  2222*v == A
    v = A * pow(2222, -1, p) % p
    tail = SEP * 22 + n
    # 3) filler F1,F2 (a..z) so that repr(m) and repr(m.encode()) both hit A.
    #    'é' is 2 bytes in repr(m) but 8 bytes ("\\xc3\\xa9") in repr(m.encode()), so F1 gets
    #    different weights in the two values while F2 gets the same -> two independent equations.
    h1, h2, end = J // 2, J - J // 2, len(tail) + 1
    wB = [pow(256, end + h2 + 2 + h1 - 1 - j, p) for j in range(h1)] + [pow(256, end + h2 - 1 - j, p) for j in range(h2)]
    wD = [pow(256, end + h2 + 8 + h1 - 1 - j, p) for j in range(h1)] + wB[h1:]
    perm = [0, h1] + [j for j in range(J) if j not in (0, h1)]   # pivot columns: one from F1, one from F2
    ker = Kernel([[wB[j] for j in perm], [wD[j] for j in perm]], p)
    while True:
        head = f"{v}#" + "".join(random.choice(string.ascii_lowercase) for _ in range(R))
        rB = ("'" + head + "\0" * h1 + "\xe9" + "\0" * h2 + tail + "'").encode()
        rD = ("b'" + head + "\0" * h1 + "\\xc3\\xa9" + "\0" * h2 + tail + "'").encode()
        f = ker.solve([A - bytes_to_long(rB), A - bytes_to_long(rD)], 219, 25)
        if f:
            break
    f = "".join(chr(f[perm.index(j)]) for j in range(J))
    m = head + f[:h1] + "\xe9" + f[h1:] + tail

    # exact check from the challenge
    nn = m.split(SEP)[22]
    assert int(nn) % p == bytes_to_long(repr(m).encode()) % p == bytes_to_long(nn.encode()) % p \
        == bytes_to_long(repr(m.encode()).encode()) % p == 2222 * eval(m) % p
    return m

if __name__ == "__main__":
    if len(sys.argv) == 2:
        print(solve(int(sys.argv[1])))
    else:
        import socket, re
        io = socket.create_connection((sys.argv[1], int(sys.argv[2])))
        buf = b""
        while b"m = " not in buf:
            buf += io.recv(4096)
        p = int(re.search(rb"p = (\d+)", buf).group(1))
        io.sendall(solve(p).encode() + b"\n")
        io.settimeout(10)
        try:
            while (d := io.recv(4096)):
                sys.stdout.write(d.decode(errors="replace"))
        except OSError:
            pass
        print()
