"""Discover the even-offset linear det relations empirically from a sample stream,
as GF(2) relation vectors (cx, cy) with parity(cx.x) ^ parity(cy.(s[d+p]^s[d+q])) = 0.
Families: m in {2,4,8,16}, p=396m, q=623m, guess-dim g=m."""

def gf2_nullspace_rows(rows, ncol):
    """Basis of {c in GF(2)^ncol : c.r = 0 for all rows r}. Bit i of a vector = column i."""
    # RREF of the matrix whose ROWS are 'rows'.
    reduced = []                       # each: (pivot_col, rowvec), pivot bit cleared elsewhere
    for r in rows:
        cur = r
        for (pc, rv) in reduced:
            if (cur >> pc) & 1:
                cur ^= rv
        if cur:
            pc = cur.bit_length() - 1
            # clear this pivot from existing reduced rows
            for i in range(len(reduced)):
                if (reduced[i][1] >> pc) & 1:
                    reduced[i] = (reduced[i][0], reduced[i][1] ^ cur)
            reduced.append((pc, cur))
    pivcols = {pc for (pc, _) in reduced}
    prow = {pc: rv for (pc, rv) in reduced}
    free = [c for c in range(ncol) if c not in pivcols]
    nulls = []
    for f in free:
        v = 1 << f
        # for each pivot row with pivot pc: the equation says x_pc = sum of free vars in that row.
        # row rv has bit pc plus bits in free/other cols; orthogonality parity(v & rv)=0 => set v's pc bit.
        for pc, rv in prow.items():
            # parity of rv over the currently-set free bits of v (excluding pivot cols)
            if (bin(rv & v).count("1")) & 1:
                v |= (1 << pc)
        nulls.append(v)
    return nulls

def discover(stream, m, nsamp=600):
    p = 396 * m; q = 623 * m
    L = len(stream)
    rows = []
    d = 0; cnt = 0
    while d + q < L and cnt < nsamp:
        x = stream[d]; y = stream[d+p] ^ stream[d+q]
        rows.append((x << 32) | y)
        d += 2; cnt += 1
    nulls = gf2_nullspace_rows(rows, 64)
    rels = []
    for c in nulls:
        cx = (c >> 32) & 0xffffffff
        cy = c & 0xffffffff
        if cy:                      # keep only relations that constrain y
            rels.append((cx, cy))
    return p, q, rels

def verify(stream, m, rels, p, q, step=211):
    L = len(stream)
    bad = 0; tot = 0
    d = (L // 3) & ~1          # held-out region, even
    while d + q < L:
        x = stream[d]; y = stream[d+p] ^ stream[d+q]
        for (cx, cy) in rels:
            if ((bin(cx & x).count("1") ^ bin(cy & y).count("1")) & 1):
                bad += 1; break
        tot += 1
        d += 2 * step
    return bad, tot

if __name__ == "__main__":
    from gen_stream import build
    g = build(); s = g["stream_raw"]
    for m in [2, 4, 8, 16]:
        p, q, rels = discover(s, m)
        bad, tot = verify(s, m, rels, p, q)
        print("m=%2d p=%5d q=%5d  #rels=%2d (g=%d)  held-out bad %d/%d"
              % (m, p, q, len(rels), 32-len(rels), bad, tot))
