# Relocation Turing-machine PNG checker

**Flag:** `DH{f7c7c9f997bfb}`

## Layout of the challenge

- `main` reads a 6963-byte file, splits it into 995 chunks of 7 bytes, and
  encodes each chunk as 8 base-255 digits (+1, so the string has no NUL bytes).
  It runs embedded ELF #i (memfd + `fexecve`) with that string as `argv[1]`.
  It prints `Correct!` only if all 995 exit 0.
- `main`'s own `.rela.tivity` table is a chain of `R_X86_64_PC32` relocations
  against symbol 0. Each one writes the base-independent constant
  `addend - offset`. Groups of three rewrite a fourth entry, which then
  overwrites one blob's `DT_RELASZ`. A blob cut straight out of the file keeps
  the wrong size and crashes when run.
- Each blob's `.text` holds an XTEA compare. Decrypting all 995 targets gives a
  valid PNG reading `DH{FAKE_FLAG}`. `main` rejects it: 990 of the 995 blobs
  fail. The real check is the `.rela.p` table, which ld.so executes at load
  time.

## Approach (`solve.py`, `snap.c`)

1. Replay `main`'s PC32 patches on the file image and unpack the patched blobs.
2. `snap` runs a blob under ptrace with ASLR off and stops it at its entry
   point, i.e. right after ld.so has run the table. It hashes the
   self-modifying table segment, then lets the blob run on to get its exit
   status.
3. Oracle: for every digit position, exactly one value moves the machine into
   a different final state, independent of the other positions. So:
   - try `[v]*8` for all 255 values;
   - attribute the few values that change the state to their positions;
   - confirm with a run that exits 0.

   That is about 320 runs per chunk instead of 2040.
4. Decode, join, and trim to 6963 bytes. The result is an 800x120 grayscale PNG
   (IHDR, IDAT, a `tEXt` "pad" chunk, IEND) with valid CRCs. The original
   `main` prints `Correct!` for it.

```
python3 solve.py path/to/main WORKDIR      # ~13 min on 4 cores, resumable
```

Requires x86-64 Linux with glibc 2.39 (the Ubuntu 24.04 loader the challenge
targets) and gcc.
