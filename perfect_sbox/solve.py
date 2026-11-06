#!/usr/bin/env python3
# usage: solve.py HOST PORT     |   solve.py local /path/to/deploy
import sys, socket, subprocess, re, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cipher import AES

class IO:
    def __init__(self, args):
        if args[0] == 'local':
            self.p = subprocess.Popen(['python3', 'prob.py'], cwd=args[1],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            self.r, self.w = self.p.stdout, self.p.stdin
        else:
            s = socket.create_connection((args[0], int(args[1])))
            f = s.makefile('rwb')
            self.r = self.w = f
        self.buf = b''
    def recvuntil(self, t):
        while t not in self.buf:
            c = self.r.read1(4096) if hasattr(self.r, 'read1') else self.r.read(1)
            if not c: raise EOFError(self.buf)
            self.buf += c
        i = self.buf.index(t) + len(t)
        out, self.buf = self.buf[:i], self.buf[i:]
        return out
    def sendline(self, d):
        self.w.write(d + b'\n'); self.w.flush()

io = IO(sys.argv[1:])
table = io.recvuntil(b'(hex)> \n').decode()
cells = re.findall(r'0x[0-9a-f]{2}|____', table)
assert len(cells) == 256
S = [-1 if c == '____' else int(c, 16) for c in cells]
blanks = [i for i in range(256) if S[i] == -1]

# SBox is linear over GF(2): S(x) = M x. Recover column images M e_j.
col = []
for j in range(8):
    for i in range(256):
        k = i ^ (1 << j)
        if S[i] != -1 and S[k] != -1:
            col.append(S[i] ^ S[k]); break
def lin(x):
    y = 0
    for j in range(8):
        if x >> j & 1: y ^= col[j]
    return y
assert all(S[i] == lin(i) for i in range(256) if S[i] != -1)
fill = [lin(b) for b in blanks]
io.sendline(' '.join('%02x' % v for v in fill).encode())
full = [lin(i) for i in range(256)]

# With a linear SBox, AES_k(p) = A p ^ AES_k(0), A independent of key.
aes0 = AES(bytes(16), full)
z0 = int.from_bytes(aes0.encrypt(bytes(16)), 'big')
cols = [int.from_bytes(aes0.encrypt((1 << k).to_bytes(16, 'big')), 'big') ^ z0 for k in range(128)]

# Gaussian elimination: rows of augmented system A p = d
def solver():
    # row r (output bit r): coefficients over input bits
    rows = []
    for r in range(128):
        v = 0
        for k in range(128):
            if cols[k] >> r & 1: v |= 1 << k
        rows.append(v)
    # reduce, tracking combination of output bits
    piv = {}
    for r in range(128):
        v, comb = rows[r], 1 << r
        for pb, (pv, pc) in piv.items():
            if v >> pb & 1: v ^= pv; comb ^= pc
        assert v
        pb = v.bit_length() - 1
        for q, (qv, qc) in list(piv.items()):
            if qv >> pb & 1: piv[q] = (qv ^ v, qc ^ comb)
        piv[pb] = (v, comb)
    def solve(d):
        p = 0
        for pb, (pv, pc) in piv.items():
            assert pv == 1 << pb
            if bin(pc & d).count('1') & 1: p |= 1 << pb
        return p
    return solve
solve = solver()

io.recvuntil(b'> ')
io.sendline(b'1'); io.recvuntil(b'message> '); io.sendline(b'00' * 16)
c0 = int(io.recvuntil(b'\n').split(b'enc> ')[1].strip(), 16)
io.recvuntil(b'> ')
io.sendline(b'2')
ct = bytes.fromhex(io.recvuntil(b'\n').split(b'flag> ')[1].strip().decode())
flag = b''
for i in range(0, len(ct), 16):
    d = int.from_bytes(ct[i:i+16], 'big') ^ c0
    flag += solve(d).to_bytes(16, 'big')
print(flag)
