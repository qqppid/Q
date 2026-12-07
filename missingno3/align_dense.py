"""Dense alignment using det2/4/8/16 relation families (reduced-key hashing) +
cluster-consensus DSU. Relation vectors are MT structural constants (seed-independent)."""
from gen_stream import build
from relations import discover
import collections, time

# family spec: m -> (p, q, win_b, win_c)
FAM = {
    2:  (792,  1246, (140, 188),  (237, 289)),
    4:  (1584, 2492, (294, 350),  (489, 545)),
    8:  (3168, 4984, (618, 682),  (994, 1064)),
    16: (6336, 9968, (1274, 1346), (2024, 2081)),
}

def parity_key(v, masks):
    k = 0
    for i, mk in enumerate(masks):
        if bin(v & mk).count("1") & 1:
            k |= (1 << i)
    return k

class WDSU:
    def __init__(self, n):
        self.p = list(range(n)); self.pot = [0]*n; self.rank = [0]*n
    def find(self, x):
        if self.p[x] == x: return x, 0
        root, pr = self.find(self.p[x])
        self.pot[x] += pr; self.p[x] = root
        return root, self.pot[x]
    def union(self, a, b, delta):
        ra, pa = self.find(a); rb, pb = self.find(b)
        if ra == rb:
            return (pb - pa) == delta
        if self.rank[ra] < self.rank[rb]:
            self.p[ra] = rb; self.pot[ra] = -(delta + pa - pb)
        else:
            self.p[rb] = ra; self.pot[rb] = (delta + pa - pb)
            if self.rank[ra] == self.rank[rb]: self.rank[ra] += 1
        return True

def build_relations(stream):
    rel = {}
    for m in FAM:
        p, q, rels = discover(stream, m)
        rel[m] = rels
    return rel

def collect_edges(vals, rel, verbose=False):
    L = len(vals)
    edges = []       # (u, v, delta, trust)
    for m, (p, q, wb, wc) in FAM.items():
        if m not in rel:
            continue
        rels = rel[m]
        cx = [c[0] for c in rels]; cy = [c[1] for c in rels]
        trust = (m <= 4)
        # precompute ky per value and index
        val2ky = collections.defaultdict(list)
        kyv = [0]*L; kxv = [0]*L
        for i, v in enumerate(vals):
            ky = parity_key(v, cy); kx = parity_key(v, cx)
            kyv[i] = ky; kxv[i] = kx
            val2ky[ky].append(i)
        t0 = time.time(); nt = 0
        for a in range(L):
            kxa = kxv[a]
            lob, hib = a + wb[0], min(a + wb[1], L-1)
            loc, hic = a + wc[0], min(a + wc[1], L-1)
            if lob > L-1: break
            for b in range(lob, hib+1):
                req = kxa ^ kyv[b]
                for ci in val2ky.get(req, ()):
                    if loc <= ci <= hic:
                        edges.append((a, b, p, trust))
                        edges.append((a, ci, q, trust))
                        nt += 1
        if verbose: print('  det%-2d edges(triples)=%d (%.1fs)' % (m, nt, time.time()-t0))
    return edges

def align(vals, rel, verbose=False):
    L = len(vals)
    edges = collect_edges(vals, rel, verbose=verbose)
    dsu = WDSU(L)
    for (u, v, d, t) in edges:
        if t: dsu.union(u, v, d)
    sweep = 0
    while True:
        sweep += 1
        votes = collections.defaultdict(collections.Counter); rep = {}
        for (u, v, d, t) in edges:
            ru, pu = dsu.find(u); rv, pv = dsu.find(v)
            if ru == rv: continue
            if ru < rv: rd = d - pv + pu; key = (ru, rv)
            else:       rd = -(d - pv + pu); key = (rv, ru)
            votes[key][rd] += 1; rep[(key, rd)] = (u, v, d)
        merges = 0
        for key, ctr in votes.items():
            rd, cnt = ctr.most_common(1)[0]
            if cnt >= 2:
                u, v, d = rep[(key, rd)]
                if dsu.union(u, v, d): merges += 1
        if verbose: print('  sweep %d merges=%d' % (sweep, merges))
        if merges == 0: break
    return dsu, edges

if __name__ == "__main__":
    g = build(); ke = g["known_even"]; trueK = [a for a, v in ke]
    vals = [v for a, v in ke]; L = len(vals)
    s = g["stream_raw"]
    rel = build_relations(s)
    print("relations:", {m: len(rel[m]) for m in rel})
    t = time.time()
    dsu, edges = align(vals, rel, verbose=True)
    print("edges total(dir):", len(edges), "align %.1fs" % (time.time()-t))
    comp = collections.defaultdict(list)
    for x in range(L):
        r, _ = dsu.find(x); comp[r].append(x)
    sizes = sorted((len(v) for v in comp.values()), reverse=True)
    print("top sizes:", sizes[:8])
    big = max(comp.values(), key=len)
    root = dsu.find(big[0])[0]; Kroot = trueK[root]
    bad = sum(1 for x in big if dsu.pot[x] != (trueK[x] - Kroot))
    print("biggest", len(big), "range", min(big), "..", max(big), "bad", bad)
