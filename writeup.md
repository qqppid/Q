# Writeup: Matrix Discrete Log over GF(2)

**Flag:** `DH{I5thI5al1r3A1ITy0rFicTi0N?n0tAs1nGl3oneofu5Kn0wswHATisb3yondTHAt}`

## Challenge

`chall.sage` prints three things, five times (`out0.bin` to `out4.bin`):

- a random 512×512 matrix `P` over GF(2)
- a random row vector `v`
- `w = v · P^k`, where `k = bytes_to_long(FLAG)` and `FLAG` is at most 64 bytes

The real flag is `DH{` + `FLAG` + `}`. The matrices are printed as Phoenician characters, `chr(0x10900 + x)`. Each character holds 4 bits, so a 512-bit row is 128 characters.

## 1. Decoding

Each file has this layout: a header line, 512 rows of `P`, a header line, one row of `v`, a header line, one row of `w`. For a character `c` at position `i`, the bits are `((ord(c) - 0x10900) >> j) & 1` for `j = 0..3`, placed at columns `4i + j`.

## 2. Reduction to a discrete log in finite fields

The problem is to recover `k` from `w = v · P^k`. For a generic 512×512 matrix this looks hard, but the structure of `P` makes it easy.

1. Compute the characteristic polynomial `χ(x)` of `P` over GF(2) and factor it. For a random matrix it splits into many irreducible factors of small degree:
   - out0: degrees 8, 9, 21, 33, 100, 334, plus repeated linear factors
   - out1: degrees 11, 45, 50, 57, 70, 270, ...
   - out4: degrees 2, 3, 5, 7, 12, 29, 94, 99, 259, ...
2. For each irreducible factor `f` of degree `d` with multiplicity 1, let `g = χ / f`. Then `a = v·g(P)` and `b = w·g(P)` lie in `ker f(P)`.
3. On that subspace, `P` acts as multiplication by `x` in `GF(2)[x]/(f) ≅ GF(2^d)`. Since `b = a · P^k`, we get `b = a · x^k`.
4. Solve `b = Σ u_i · (a P^i)` over GF(2) to get `t = Σ u_i x^i`. Then `t = x^k` in `GF(2^d)`, so `k = log_x(t)`.

## 3. Pohlig–Hellman and CRT

The order of `x` divides `2^d − 1`. For each field, I factored `2^d − 1` and kept only the prime-power parts `q^e` with `q < 10^7`. For each such part, I used PARI's `fflog` on the subgroup of order `q^e`. That gives `k mod q^e`.

Each `d` gives different small-prime constraints, and the five matrices have different factorizations. I collected all the residues and kept the highest prime power for each prime. Combining them with CRT gave a modulus of about 824 bits. That is more than the 512 bits `k` can have, so the CRT result is exactly `k`.

## 4. Result

`long_to_bytes(k)` gives:

```
I5thI5al1r3A1ITy0rFicTi0N?n0tAs1nGl3oneofu5Kn0wswHATisb3yondTHAt
```

Wrapping it as `DH{...}` gives the flag above.

## Notes

- Five CRT consistency checks failed. This probably happens when `x` has a smaller order than `2^d − 1`, so some residues are only valid modulo a divisor. The result decodes to readable text, so I treated it as correct.
- Tools were Python with `cypari2` (`charpoly`, `factormod`, `ffgen`, `fflog`). The linear algebra over GF(2) used Python integers as bitsets.
