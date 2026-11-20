# McNie — message recovery (20 stages)

## The challenge
`./main` generates a fresh McNie keypair, encrypts a random 71‑byte plaintext
`pt`, and prints `pk`, `ct` (and `sha256(pt)`). We must return `pt` for **20**
consecutive stages within a 150 s global timeout. This is the *raw* (non‑CCA2)
McNie primitive: `encrypt_one_block`.

Parameters: GF(2¹⁹) (`poly = x¹⁹+x⁵+x²+x+1`), `blk=10`, so
`n=40, k=20, l=30, nk=20`, LRPC basis rank `d=3`, **error rank `r=4`**.

## The bug: `c2` has no error
`encrypt_one_block` outputs `c = (c1 | c2)` with

```
c1 = m·G0 + e        (len 40, G0 = [ I₃₀ | A ],  e has GF(2)-rank r = 4)
c2 = m·F             (len 20, F = [ I₂₀ ; D0|D1 ] circulant,  NO error added)
```

`c2 = m·F` is an exact, noise‑free linear system. Because the top `20×20`
block of `F` is the identity, it pins `m₀…m₁₉` as a linear function of
`m₂₀…m₂₉`. So the whole message is determined by just **10 free GF(2¹⁹)
symbols**, and plugging back into `c1` makes every error coordinate `eᵢ` an
affine function of those 10 unknowns. The only thing left to use is
`rank(e) = 4` — a *rank syndrome decoding* instance, and this parameter set is
very weak.

## The attack: scalar‑trick support attack
Reparametrise with the free unknowns being the error coordinates themselves,
`v_a = e_{20+a}` (`a=0..9`); then `eᵢ(v) = E0ᵢ ⊕ Σ_a v_a · Gₐᵢ` and the support
`E = span(v₀…v₉)` has dimension 4.

Guess a random subspace `F ⊂ GF(2¹⁹)` of dimension `r'=13` (so `F⊥` has 6
linear forms `ψ`). If some scalar `μ` satisfies `μ·E ⊆ F`, then
`μ·eᵢ(v) ∈ F` for all `i`. Writing `wₐ = μ·vₐ`, the map `μ·eᵢ(v)` is **linear**
in the unknowns `(μ, w₀…w₉)` (19 + 190 = 209 bits):

```
ψ( μ·E0ᵢ ) ⊕ Σ_a ψ( wₐ·Gₐᵢ ) = 0      for every form ψ∈F⊥ and coord i
```

That is a homogeneous `6·40 = 240 × 209` system over GF(2). A random `F` is
"good" (admits such a `μ`) with probability ≈ 2⁻⁵; for a good `F` the null
space contains the true `(μ, μv)`, so we recover `v = w·μ⁻¹`, rebuild `e`, and
accept when `rank(e) ≤ 4`. Then `m` (hence `pt`) follows from `c1` and `c2`.

Measured: ≈ **30 trials** on average (max seen 174), **< 50 ms per stage**.
`solver.c` implements this; `exploit.py` drives the 20‑stage protocol and
verifies each answer against the given `sha256` (retrying with fresh randomness
if ever needed).

## Usage
```bash
# remote
python3 exploit.py HOST PORT
# local self-test against ./run/chal.py (needs ./main + ./flag beside chal.py)
python3 exploit.py --local
# solver alone:  prints the 71-byte pt (uppercase hex)
./solver <pk_hex> <ct_hex>
```
`exploit.py` auto-compiles `solver.c` if `solver` is missing or stale.

Verified end-to-end: all 20 stages cleared locally, flag printed.
