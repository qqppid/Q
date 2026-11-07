#!/usr/bin/env python3
"""Solver for the "forest" emoji-BST encoder.

What the binary does:
  * r = rand() & 0xff   (srand(time(0)), so r is unknown)
  * every input byte must be in
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ{}.,: "
  * for each byte c it inserts key = (signed char)(c ^ r) into a plain BST
    and prints the walk:
        U+1F333 (deciduous tree)  key < node -> go left
        U+1F332 (evergreen)       key > node -> go right
        U+1F384 (christmas tree)  key == node -> duplicate, stop
        U+1F334 (palm tree)       inserted as a new leaf

Decoding: replaying the walks rebuilds the tree shape and tells which node
each character landed on.  The in-order position of a node is the rank of its
key.  The output has 68 distinct nodes, which is exactly the size of the
charset, so for a given r the k-th smallest (c ^ r) is the k-th node.  Try
all 256 r and re-encode each candidate to confirm it reproduces the output.
Since every charset byte is present, every r yields *some* consistent
decoding; the real one is the readable text containing the flag (r = 48 and
r = 48 ^ 0x80 order the keys identically and give the same plaintext).

usage: python3 solve.py path/to/output [--all]
"""
import sys

CHARSET = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ{}.,: "
EMOJI = {"\U0001F333": "L", "\U0001F332": "R", "\U0001F384": "D", "\U0001F334": "I"}


def sx(b):
    return b - 256 if b >= 128 else b


def parse(text):
    """Return (set of node paths, per-character node path)."""
    nodes, seq, cur = set(), [], ""
    for ch in text.strip():
        t = EMOJI[ch]
        if t in "LR":
            cur += t
            continue
        if t == "I":
            if cur in nodes or (cur and cur[:-1] not in nodes):
                raise ValueError("inconsistent insert at %r" % cur)
            nodes.add(cur)
        elif cur not in nodes:
            raise ValueError("duplicate hit on a missing node %r" % cur)
        seq.append(cur)
        cur = ""
    if cur:
        raise ValueError("trailing walk without terminator")
    return nodes, seq


def encode(data, r):
    tree, out = {}, []
    for c in data:
        k, p = sx(c ^ r), ""
        while p in tree:
            if k < tree[p]:
                out.append("L"); p += "L"
            elif k > tree[p]:
                out.append("R"); p += "R"
            else:
                out.append("D"); break
        else:
            tree[p] = k
            out.append("I")
    inv = {v: k for k, v in EMOJI.items()}
    return "".join(inv[t] for t in out)


def decode(text):
    nodes, seq = parse(text)
    if len(nodes) != len(CHARSET):
        raise ValueError("%d distinct nodes; rank->char needs all %d charset "
                         "chars present" % (len(nodes), len(CHARSET)))
    # in-order: everything under L, then the node, then everything under R
    inorder = sorted(nodes, key=lambda p: [(-1 if c == "L" else 1) for c in p] + [0])
    rank = {p: i for i, p in enumerate(inorder)}
    results = {}
    for r in range(256):
        srt = sorted(CHARSET, key=lambda c: sx(c ^ r))
        msg = bytes(srt[rank[p]] for p in seq)
        if encode(msg, r) == text.strip():
            results.setdefault(msg, []).append(r)
    return results


def main(argv):
    show_all = "--all" in argv
    args = [a for a in argv[1:] if a != "--all"]
    if len(args) != 1:
        sys.exit(__doc__)
    text = open(args[0], encoding="utf-8").read()
    for msg, rs in decode(text).items():
        if show_all or b"DH{" in msg:
            print("r in %s:" % rs, msg.decode())


if __name__ == "__main__":
    main(sys.argv)
