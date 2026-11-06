#!/usr/bin/env python3
"""Solver for the "XOR disaster" reversing challenge.

Every xorN() in disaster.py is built only from
    v = v ^ (v >> k)
    v = (v ^ (v << k)) & ((1 << 256) - 1)
    v = v ^ C
followed by `return (v >> s) & 0xFF`, so each function is an affine map
GF(2)^256 -> GF(2)^8.  32 functions x 8 bits = 256 equations in 256 unknowns.

For each output bit we walk the ops *backwards*, carrying a 256-bit row mask r
(output bit = parity(r & v) ^ const):
    v' = v ^ (v >> k)           ->  r = r ^ (r << k)   (masked)
    v' = (v ^ (v << k)) & MASK  ->  r = r ^ (r >> k)
    v' = v ^ C                  ->  const ^= parity(r & C)
then solve the 256x256 system with Gaussian elimination.  The file is parsed,
never executed; any unexpected line aborts.

usage: python3 solve.py path/to/disaster.py path/to/main.py
"""
import re
import sys

N = 256
MASK = (1 << N) - 1

RE_DEF = re.compile(r"def xor(\d+)\(v\):$")
RE_R = re.compile(r"v = v \^ \(v >> (\d+)\)$")
RE_L = re.compile(r"v = v \^ \(v << (\d+)\)$")
RE_AND = re.compile(r"v &= BITMASK$")
RE_C = re.compile(r"v \^= (\d+)$")
RE_RET = re.compile(r"return \(v >> (\d+)\) & 0xFF$")


def parse(path):
    funcs, cur, pending_l = {}, None, False
    with open(path) as f:
        for ln, raw in enumerate(f, 1):
            s = raw.strip()
            if not s:
                continue
            if s == "BITMASK = (1 << 256) - 1":
                continue
            if m := RE_DEF.match(s):
                cur = funcs.setdefault(int(m[1]), {"ops": [], "shift": None})
                continue
            if cur is None:
                raise ValueError(f"line {ln}: statement outside function: {s!r}")
            if pending_l:
                if not RE_AND.match(s):
                    raise ValueError(f"line {ln}: left shift not followed by mask")
                pending_l = False
                continue
            if m := RE_R.match(s):
                cur["ops"].append(("R", int(m[1])))
            elif m := RE_L.match(s):
                cur["ops"].append(("L", int(m[1])))
                pending_l = True
            elif m := RE_C.match(s):
                cur["ops"].append(("C", int(m[1])))
            elif m := RE_RET.match(s):
                cur["shift"] = int(m[1])
                cur = None
            else:
                raise ValueError(f"line {ln}: unexpected statement: {s!r}")
    return funcs


def output_rows(fn):
    """Rows (mask, const) for the 8 output bits, LSB first."""
    rows = []
    for b in range(8):
        r, c = 1 << (fn["shift"] + b), 0
        for op, x in reversed(fn["ops"]):
            if op == "R":
                r = (r ^ (r << x)) & MASK
            elif op == "L":
                r ^= r >> x
            else:
                c ^= (r & x).bit_count() & 1
        rows.append((r, c))
    return rows


def forward(fn, v):
    for op, x in fn["ops"]:
        if op == "R":
            v ^= v >> x
        elif op == "L":
            v = (v ^ (v << x)) & MASK
        else:
            v ^= x
    return (v >> fn["shift"]) & 0xFF


def solve_gf2(eqs):
    """eqs: list of (mask, rhs). Returns (solution, rank)."""
    pivots = {}  # pivot bit -> (mask, rhs)
    for m, r in eqs:
        for p, (pm, pr) in pivots.items():
            if m >> p & 1:
                m ^= pm
                r ^= pr
        if m == 0:
            if r:
                raise ValueError("inconsistent system")
            continue
        p = m.bit_length() - 1
        for q, (qm, qr) in list(pivots.items()):
            if qm >> p & 1:
                pivots[q] = (qm ^ m, qr ^ r)
        pivots[p] = (m, r)
    v = 0
    for p, (m, r) in pivots.items():  # fully reduced: free vars = 0
        if r:
            v |= 1 << p
    return v, len(pivots)


def main():
    disaster, mainpy = sys.argv[1], sys.argv[2]
    funcs = parse(disaster)
    targets = {int(a): int(b) for a, b in
               re.findall(r"assert xor(\d+)\(v\) == (\d+)", open(mainpy).read())}
    assert sorted(funcs) == sorted(targets) == list(range(32)), "function set mismatch"

    eqs = []
    for i in range(32):
        for b, (m, c) in enumerate(output_rows(funcs[i])):
            eqs.append((m, ((targets[i] >> b) & 1) ^ c))
    v, rank = solve_gf2(eqs)
    print(f"rank = {rank}/{N}")
    for i in range(32):
        assert forward(funcs[i], v) == targets[i], f"xor{i} mismatch"
    print(f"DH{{{v:064x}}}")


if __name__ == "__main__":
    main()
