# PHANTOM ABI — notes

Dreamhack, type **Pwnable / Crypto**. Flag format `SH{...}`.
Attachments: `capture.json` (3200 secp256k1 ECDSA signatures + public key),
`legacy_worker.c` (a "legacy worker" ABI table of uint64 mixers).

## Offline analysis

- **All 3199/3200 captured signatures are genuine** — they verify against the
  published public key with `h = sha256(message)`. Only frame `F2110` has a
  bogus `sha256` field (its signature verifies against the *recomputed* hash,
  not the stored one).
- No nonce reuse; `r`/`s` are full 256-bit.

### The lattice route is a decoy
Every biased-nonce / HNP variant fails to recover the private key:

| hypothesis | result |
|---|---|
| `k < 2^B` (top bits zero), B = 64..192 | ✗ |
| known-offset MSB (share top bits of hash / r) | ✗ |
| LSB-zero nonces | ✗ |
| fixed unknown high constant (difference HNP), top 64..232 bits | ✗ |

`legacy_worker.c :: nonce_recover` uses salt
`0x484e502d4445434f == b"HNP-DECO"` → **"HNP-DECOY"**. The function constants
spell words throughout (`ROOT-KEY`, `SNAPSHOT`, `ROLLBACK`, `SIGNATUR`,
`WALLET`, `SYSCALL`, ...). The crypto/lattice path is a deliberate rabbit hole.

### Real primitive: ECDSA verification bypass
Prompt flavor: *"솔린이가 서명을 무책임하게 추가했어요. 우회 괴롭힘 멈춰주세요"*
("Solin added signatures irresponsibly. Stop the bypass harassment.")
`우회` = **bypass**.

ECDSA is **malleable**: for any valid `(r, s)`, the pair `(r, n - s)` is an
equally valid signature of the *same* message (verified locally against a
captured record). If the server blacklists the captured signatures, the
malleable twin passes both the blacklist and the signature check.

## Status / next step
The live instance was **not reachable** while this was written (every port on
`host3.dreamhack.games` returned `Connection refused` — instance not started).

`exploit.py` is protocol-agnostic: it dumps the banner, finds a message to
sign, and replays a captured signature + its malleable twin (and a few
degenerate bypass pairs) in many wire formats, scanning for `SH{...}`.

Run the **`phantom-abi`** GitHub Actions workflow (manual dispatch) with the
live host/port once the Dreamhack instance is up. Read the dumped banner to
confirm the exact handshake, then the payload can be tightened.
