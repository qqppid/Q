#!/usr/bin/env python3
"""Solver for "THE SILENT MODULUS" (NVR CTF 2026).

The challenge prints p and q directly, so there is nothing to factor:
    phi = (p-1)(q-1),  d = e^-1 mod phi,  m = c^d mod n.
p, q are both 384-bit primes and gcd(e, p-1) = gcd(e, q-1) = 1, so d exists.

usage:
    python3 solve_rsa.py output.txt     # paste of the challenge's printout
    python3 solve_rsa.py <c>            # just c; p, q, e default to Source.py
"""
import re
import sys

P = 19701003265204712158945436440732228561962192435544062513025512007379894697739843162657697719635737700687382775058103
Q = 19701003265204712158945436440732228561962192435544062513025512007379894697739843162657697719635737700687382775958181
E = 12289


def parse(text):
    vals = {k: int(v) for k, v in re.findall(r"^\s*([pqenc])\s*=\s*(\d+)\s*$", text, re.M)}
    if "c" not in vals:
        raise SystemExit("no 'c = ...' line found")
    return vals.get("p", P), vals.get("q", Q), vals.get("e", E), vals["c"]


def decrypt(p, q, e, c):
    n = p * q
    d = pow(e, -1, (p - 1) * (q - 1))
    m = pow(c, d, n)
    return m.to_bytes((m.bit_length() + 7) // 8, "big")


def main():
    arg = sys.argv[1]
    if arg.isdigit():
        p, q, e, c = P, Q, E, int(arg)
    else:
        with open(arg) as f:
            p, q, e, c = parse(f.read())
    print(decrypt(p, q, e, c).decode(errors="replace"))


if __name__ == "__main__":
    main()
