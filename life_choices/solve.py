#!/usr/bin/env python3
"""Solver for the "Life is a series of choices" reversing challenge.

What the binary does (stripped C++, offsets are file-relative):
  * A static initializer (0x14d0) builds a global std::vector<Node> at
    0x3f1b0, where Node = { int value; std::vector<int> children; }.
  * main (0x1340) calls dfs(0) (0x3c350) and prints  "DH{" << count << "}".
  * dfs(i):  if nodes[i].value == 50: ++count (uint64 at 0x3f1a0); return
             for c in nodes[i].children:
                 if nodes[c].value <= nodes[i].value: exit(1)
                 dfs(c)

So the answer is the number of root-to-"50" paths in a layered DAG
(1326 nodes, level v holds v+1 nodes, ~21.7k edges).  That number is
~4.7e51, so brute-force DFS never finishes; memoised DP does it instantly.
The binary's counter is a uint64, so the value it would print is the
count mod 2**64.

usage:
    python3 solve.py path/to/main          # dump the graph via gdb, then count
    python3 solve.py --graph graph.txt     # count from a saved dump
    python3 solve.py path/to/main --save graph.txt
Dump format: one line per node: "<value> <child> <child> ...".
"""
import os
import subprocess
import sys
import tempfile
from functools import lru_cache

TARGET = 50
BREAK_OFF = 0x1375   # in main, just before the call to dfs(0)
NODES_OFF = 0x3f1b0  # std::vector<Node> {begin, end, cap}

GDB_PY = r'''
import gdb, struct
m = gdb.execute("info proc mappings", to_string=True)
base = None
for line in m.splitlines():
    f = line.split()
    if f and f[-1] == BIN:
        base = int(f[0], 16)
        break
gdb.execute("break *%d" % (base + BREAK_OFF))
gdb.execute("continue")
inf = gdb.selected_inferior()
rd = lambda a, n: bytes(inf.read_memory(a, n))
beg, end = struct.unpack("<QQ", rd(base + NODES_OFF, 16))
with open(OUT, "w") as f:
    for i in range((end - beg) // 32):
        rec = rd(beg + 32 * i, 32)
        val = struct.unpack("<i", rec[:4])[0]
        cb, ce = struct.unpack("<QQ", rec[8:24])
        k = (ce - cb) // 4
        ch = struct.unpack("<%di" % k, rd(cb, 4 * k)) if k else ()
        f.write(" ".join(map(str, (val,) + tuple(ch))) + "\n")
gdb.execute("kill")
'''


def dump_graph(binary, out):
    """Run the binary under gdb up to main and dump the node vector."""
    binary = os.path.realpath(binary)
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as s:
        s.write("BIN=%r\nOUT=%r\nBREAK_OFF=%d\nNODES_OFF=%d\n"
                % (binary, out, BREAK_OFF, NODES_OFF) + GDB_PY)
    try:
        subprocess.run(["gdb", "-q", "-batch", "-ex", "set pagination off",
                        "-ex", "starti", "-x", s.name, binary],
                       check=True, stdout=subprocess.DEVNULL, timeout=120)
    finally:
        os.unlink(s.name)


def load(path):
    nodes = []
    with open(path) as f:
        for line in f:
            p = list(map(int, line.split()))
            nodes.append((p[0], tuple(p[1:])))
    return nodes


def count_paths(nodes, target=TARGET):
    sys.setrecursionlimit(max(10000, 4 * len(nodes)))

    @lru_cache(maxsize=None)
    def ways(i):
        value, children = nodes[i]
        if value == target:
            return 1
        total = 0
        for c in children:
            if nodes[c][0] <= value:   # the binary would exit(1) here
                raise ValueError("edge %d->%d is not increasing" % (i, c))
            total += ways(c)
        return total

    return ways(0)


def main(argv):
    args = argv[1:]
    graph = save = binary = None
    while args:
        a = args.pop(0)
        if a == "--graph":
            graph = args.pop(0)
        elif a == "--save":
            save = args.pop(0)
        else:
            binary = a
    if graph is None:
        if binary is None:
            sys.exit(__doc__)
        graph = save or tempfile.mktemp(suffix=".txt")
        dump_graph(binary, graph)
    nodes = load(graph)
    total = count_paths(nodes)
    print("nodes          :", len(nodes))
    print("exact paths    :", total, "(%d bits)" % total.bit_length())
    print("binary prints  : DH{%d}" % (total % (1 << 64)))


if __name__ == "__main__":
    main(sys.argv)
