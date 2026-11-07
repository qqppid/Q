#!/usr/bin/env python3
"""Solver for the 64-byte input checker `chal` (dispatch-tree byte ops).

What the binary does (stripped, offsets are file vaddrs):
  * main (0x704f) reads 64 bytes into buf, then runs 10000 ops from the
    table at 0xb020 (24-byte entries {u64 key, u64 offA, u64 offB}):
        dispatch(key, &buf[offA], &buf[offB])
    and finally memcmp(buf, target@0x459a0, 64).  Match -> "DH{<input>}".
  * dispatch (0x1209) is a 4-ary tree of 125 identical functions: each picks
    child[key & 3], shifts key >>= 2 and recurses until it hits one of four
    leaves, which ignore the key and update (p, q) = (buf[offA], buf[offB]):
        0x6f4c add : (p, q) -> (p + q, p)
        0x6f8f xor : (p, q) -> (p ^ q, p)
        0x6fd0 sub : (p, q) -> (p - q, p)
        0x7017 swap: (p, q) -> (q, p)
    No op has offA == offB, so every step is a bijection; undo them in
    reverse starting from the target:
        p = Q;  q = P - Q | P ^ Q | Q - P | P   (add | xor | sub | swap)

The tree is read from `objdump -d` output; every inner node is checked to
have the same shape before its four call targets are trusted.

usage: python3 solve.py path/to/chal
"""
import re
import struct
import subprocess
import sys

ROOT = 0x1209
LEAF = {0x6f4c: "add", 0x6f8f: "xor", 0x6fd0: "sub", 0x7017: "swap"}
OPS_VADDR, N_OPS = 0xb020, 10000
TARGET_VADDR = 0x459a0
CMP_PATTERN = ["test   rax,rax", "cmp    rax,0x1", "cmp    rax,0x2"]


def read_functions(binary):
    asm = subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn",
                          binary], check=True, capture_output=True, text=True).stdout
    funcs, cur = {}, None
    for line in asm.splitlines():
        m = re.match(r"\s+([0-9a-f]+):\t(.*)", line)
        if not m:
            continue
        addr, ins = int(m.group(1), 16), m.group(2).strip()
        if ins.startswith("endbr64"):
            cur = addr
            funcs[cur] = []
        if cur is not None:
            funcs[cur].append(ins)
    return funcs


def build_tree(funcs):
    """child[node] = [target for key&3 == 0, 1, 2, 3]."""
    child, shape = {}, None
    todo = [ROOT]
    while todo:
        f = todo.pop()
        if f in child or f in LEAF:
            continue
        body = funcs[f]
        norm = [re.sub(r"[0-9a-f]+ <[^>]*>", "X", i) for i in body]
        shape = shape or norm
        cmps = [i for i in body if i in CMP_PATTERN]
        calls = [int(i.split()[1], 16) for i in body if i.startswith("call")]
        if norm != shape or cmps != CMP_PATTERN or len(calls) != 4:
            raise ValueError("unexpected dispatch node at %#x" % f)
        child[f] = calls
        todo.extend(calls)
    return child


def resolve(child, key):
    node = ROOT
    for _ in range(64):
        if node in LEAF:
            return LEAF[node]
        node = child[node][key & 3]
        key >>= 2
    raise ValueError("dispatch did not reach a leaf")


def load_program(binary):
    data = open(binary, "rb").read()
    # .data is loaded at vaddr 0xb000 from file offset 0xa000
    rd = lambda va, n: data[va - 0x1000: va - 0x1000 + n]
    child = build_tree(read_functions(binary))
    ops = []
    for i in range(N_OPS):
        key, a, b = struct.unpack("<QQQ", rd(OPS_VADDR + 24 * i, 24))
        if not (a < 64 and b < 64 and a != b):
            raise ValueError("op %d has offsets %d, %d" % (i, a, b))
        ops.append((resolve(child, key), a, b))
    return ops, rd(TARGET_VADDR, 64)


def forward(ops, buf):
    buf = bytearray(buf)
    for op, a, b in ops:
        p, q = buf[a], buf[b]
        buf[a], buf[b] = {"add": ((p + q) & 0xFF, p), "xor": (p ^ q, p),
                          "sub": ((p - q) & 0xFF, p), "swap": (q, p)}[op]
    return bytes(buf)


def backward(ops, buf):
    buf = bytearray(buf)
    for op, a, b in reversed(ops):
        P, Q = buf[a], buf[b]
        buf[a] = Q
        buf[b] = {"add": (P - Q) & 0xFF, "xor": P ^ Q,
                  "sub": (Q - P) & 0xFF, "swap": P}[op]
    return bytes(buf)


def main(argv):
    if len(argv) != 2:
        sys.exit(__doc__)
    ops, target = load_program(argv[1])
    x = backward(ops, target)
    assert forward(ops, x) == target
    print("input:", x.decode())
    print("flag : DH{%s}" % x.decode())


if __name__ == "__main__":
    main(sys.argv)
