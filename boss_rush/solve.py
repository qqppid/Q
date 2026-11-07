#!/usr/bin/env python3
"""Solver for the "Boss-Rush" game (main).

The game (stripped C++) has 8 regular bosses (hp 50, atk 5) that must be
beaten in order, then a FinalBoss "Big Slime" (hp 50, atk 1).  The player
has hp 50, atk 10 and 1 potion, and hp carries across fights, so grinding
all 8 bosses (~200 dmg) is impossible.  When the FinalBoss dies while the
"defeated" counter is 8, the program reads the `flag` file and prints it.

Shortcut: the "Enter password to resume" menu (option 2) reads a 5x5 grid of
'O'/'X' and uses it to mark bosses defeated without fighting:
  * row 2 must hold exactly one 'O'; its column is `pivot`, and the player's
    potion count is set to `pivot`.
  * rows 0,4,3,1 (in that iteration order) pack a 20-bit mask: bit (r*5+col)
    is set iff that cell is 'O'  (r = iteration 0..3).
  * the mask is rotated right by `pivot`.
  * for each of 8 edges (a,b) the bits must differ; bit[b]==1 (bit[a]==0)
    marks boss i defeated, and bit[a]==1 is allowed but marks nothing.
    Equal bits -> "No cheating!".
To defeat all 8 bosses every edge needs mask[a]=0 and mask[b]=1.

The FinalBoss's "shadow word" alternates each turn: on turns 1,3,5,... it
sets the player's hp to 1; on turns 2,4,6,... it deals 1 damage.  So after
each shadow word the next turn must be a potion (heal to 50) or the -1 kills
from hp 1.  Attacking on odd turns and potioning on even turns kills the
50-hp boss in 5 attacks and needs 4 potions -> choose pivot = 4.

Winning input: "2", the 5 grid rows, then moves 1 2 1 2 1 2 1 2 1.

usage:
    python3 solve.py                 # print the winning input
    python3 solve.py HOST PORT       # connect, play, print the flag
"""
import socket
import sys
import time

EDGES = [(15, 11), (5, 3), (6, 4), (17, 18), (7, 1), (0, 14), (10, 19), (9, 13)]
ROW_ORDER = [0, 4, 3, 1]   # preset P[0..3]: mask iteration r -> grid row
PIVOT = 4                  # column of the 'O' in row 2 == potion count
MOVES = [1, 2, 1, 2, 1, 2, 1, 2, 1]   # attack / potion, kills Big Slime


def make_grid(pivot=PIVOT):
    """Return the 5 grid rows that mark all 8 bosses defeated."""
    want = 0
    for _, b in EDGES:
        want |= 1 << b                       # mask (post-rotation) bits
    for a, _ in EDGES:
        assert not (want >> a) & 1, "edge conflict"
    # post = rotr(pre, pivot)  =>  pre = rotl(post, pivot)  (20-bit)
    pre = ((want << pivot) | (want >> (20 - pivot))) & 0xFFFFF
    grid = [["X"] * 5 for _ in range(5)]
    for r in range(4):
        for col in range(5):
            if (pre >> (r * 5 + col)) & 1:
                grid[ROW_ORDER[r]][col] = "O"
    grid[2] = ["X"] * 5
    grid[2][pivot] = "O"
    return ["".join(row) for row in grid]


def winning_input():
    lines = ["2"] + make_grid() + [str(m) for m in MOVES]
    return "\n".join(lines) + "\n"


def play(host, port):
    data = winning_input().encode()
    s = socket.create_connection((host, int(port)), timeout=10)
    s.sendall(data)
    time.sleep(0.5)
    s.shutdown(socket.SHUT_WR)
    out = b""
    s.settimeout(5)
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            out += chunk
    except socket.timeout:
        pass
    s.close()
    text = out.decode(errors="replace")
    print(text)
    for line in text.splitlines():
        if "DH{" in line or "flag" in line.lower():
            print(">>", line.strip())


def main(argv):
    if len(argv) == 1:
        sys.stdout.write(winning_input())
    elif len(argv) == 3:
        play(argv[1], argv[2])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
