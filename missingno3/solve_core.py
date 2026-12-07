"""Pure-python core of the MissingNo.3 solver.
Input: field prime p, and per-coeff (generation order) the accepted getrandbits value
       split as even value = untemper(coeff & 0xffffffff), odd value = coeff >> 32.
Output: the 128-bit python-random seed P (pyseed) that generated the matrix, or None.
(The Sage wrapper parses the matrix and does the final GMP seed inversion from P.)"""
import time
from mt import MT, temper, untemper
from relations import discover
from align_final import align as align_core
from symmt import SymMT, temper_forms, NV, CONST
from solver_down import solve as gf2_solve
from solver_np import state_from_x
from init_recover import recover_key

VARMASK = CONST - 1

# --- reference stream for structural relation discovery (seed-independent) ---
_REL_CACHE = None
def get_relations(streamlen=80000):
    global _REL_CACHE
    if _REL_CACHE is not None:
        return _REL_CACHE
    # generate a concrete untempered stream from a real python-MT seeding
    import random as _r
    _r.seed(0xC0FFEE)
    st = list(_r.getstate()[1])          # 625 (624 state words + index)
    mt = MT.from_python_getstate(st)     # relations are structural, any real stream works
    raw = []
    for _ in range(streamlen):
        if mt.index >= 624:
            mt.twist()
        raw.append(mt.mt[mt.index]); mt.index += 1
    rel = {}
    for m in (2, 4, 8, 16):
        p_, q_, rels = discover(raw, m)
        rel[m] = rels
    _REL_CACHE = rel
    return rel

def consensus_extend(dsu, core, vals, rel):
    """Extend the clean det2/4/8 2EC core with det16 (and all-family) edges, admitting
    a node only when its votes are UNANIMOUS and either >=2 agree or a trusted (det2/4)
    edge places it. Keeps the set internally consistent (0 bad on oracle) while reaching
    earlier list-indices -> lower kmin, denser low-abs. Returns {node: relative_pot}."""
    import collections
    from align_dense import collect_edges
    from align_final import famof
    edges = collect_edges(vals, rel, verbose=False)
    nb = collections.defaultdict(list)
    for (u, v, d, t) in edges:
        f = famof(d)
        nb[u].append((v, d, f)); nb[v].append((u, -d, f))
    pot = {x: dsu.pot[x] for x in core}
    changed = True
    while changed:
        changed = False
        for m in list(nb.keys()):
            if m in pot:
                continue
            votes = collections.Counter(); trusted = {}
            for (k, delta, f) in nb[m]:
                if k in pot:
                    cv = pot[k] - delta
                    votes[cv] += 1
                    if f in (2, 4):
                        trusted[cv] = trusted.get(cv, 0) + 1
            if not votes or len(votes) > 1:
                continue
            val, cnt = votes.most_common(1)[0]
            if cnt >= 2 or trusted.get(val, 0) >= 1:
                pot[m] = val; changed = True
    return pot


def coeff_to_even_odd(coeff):
    """coeff in [0,p): even value = untemper(low32), odd value = top-11 tempered."""
    w0t = coeff & 0xffffffff
    return untemper(w0t), (coeff >> 32)

def build_eqs(items, forms):
    for ae, ve, ao, vo in items:
        raw = forms[ae]
        for b in range(32):
            f = raw[b]
            yield (f & VARMASK, ((f >> NV) & 1) ^ ((ve >> b) & 1))
        tf = temper_forms(forms[ao])
        for b in range(21, 32):
            f = tf[b]
            yield (f & VARMASK, ((f >> NV) & 1) ^ ((vo >> (b - 21)) & 1))

def c_candidates(kmin):
    """Candidate absolute abs of the earliest (min list-index) block node.
    abs = 4*kmin + 2 + 2R (+ row-boundary extra). Ordered by likelihood of R."""
    base = 4 * kmin + 2
    nrow = kmin // 294                      # completed observed-rows before this coeff
    bextra = nrow * 72                      # 3 unobserved entries*6 coeffs*4 (min) per row
    expR = 0.2896 * (kmin + 1) + nrow * 0.2896 * 18
    cand = []
    for dR in range(0, 60):
        for sgn in ((0,) if dR == 0 else (1, -1)):
            R = int(round(expR)) + sgn * dR
            if R < 0:
                continue
            C = base + bextra + 2 * R
            if C not in cand:
                cand.append(C)
    return cand

def _solve_one(args):
    """Worker: try a single anchor C. Returns (C, P) or (C, None)."""
    block, pot, even_vals, odd_vals, C = args
    minp = min(pot.values())
    items = sorted((pot[x] - minp + C, even_vals[x], pot[x] - minp + C + 1, odd_vals[x])
                   for x in block)
    needed = sorted(set([i[0] for i in items] + [i[2] for i in items]))
    sym = SymMT()
    forms = sym.forms_for_abs(needed)
    try:
        x, rank = gf2_solve(list(build_eqs(items, forms)))
    except RuntimeError:
        return (C, None)
    if x is None:
        return (C, None)
    state = state_from_x(x)
    for Lk in (4, 3, 2, 1):
        key = recover_key(state, Lk)
        if key:
            return (C, sum(w << (32 * i) for i, w in enumerate(key)))
    return (C, None)

def recover_pyseed_parallel(p, even_vals, odd_vals, nproc=4, time_budget=260.0,
                            verbose=True, c_list=None, max_cand=32, ncap=1900):
    import multiprocessing as mp
    t0 = time.time()
    rel = get_relations()
    dsu, comp, edges, adj, bset = align_core(even_vals, rel, use_fams=(2, 4, 8))
    block = comp[0]                               # clean 2EC core (proven 0-bad)
    block = sorted(block)[:ncap]                  # earliest list-indices -> tight low-abs span
    pot = {x: dsu.pot[x] for x in block}
    # Speed: if the core is dense enough, keep only low-abs nodes (forms stay sparse,
    # full rank still reached). Sparse cores fall through to the full span.
    minp = min(pot.values())
    capped = [x for x in block if pot[x] - minp < 35000]
    if len(capped) >= 1300:
        block = capped
        pot = {x: pot[x] for x in block}
    kmin = min(block)
    if verbose:
        print("[core] block=%d kmin=%d maxabs=%d (align %.1fs)"
              % (len(block), kmin, max(pot.values()) - minp, time.time()-t0))
    cand = c_list if c_list is not None else c_candidates(kmin)[:max_cand]
    with mp.Pool(nproc) as pool:
        for i in range(0, len(cand), nproc):
            if time.time() - t0 > time_budget:
                if verbose: print("[core] budget exhausted");
                return None
            batch = cand[i:i+nproc]
            args = [(block, pot, even_vals, odd_vals, C) for C in batch]
            for (C, P) in pool.imap_unordered(_solve_one, args):
                if P is not None:
                    if verbose:
                        print("  C=%d -> pyseed FOUND (%.1fs)" % (C, time.time()-t0))
                    pool.terminate()
                    return P
            if verbose:
                print("  batch %s: no hit (%.1fs)" % (batch, time.time()-t0))
    return None

def recover_pyseed(p, even_vals, odd_vals, time_budget=260.0, verbose=True,
                   c_list=None):
    t0 = time.time()
    rel = get_relations()
    dsu, comp, edges, adj, bset = align_core(even_vals, rel, use_fams=(2, 4, 8))
    block = comp[0]
    pot = {x: dsu.pot[x] for x in block}
    minp = min(pot.values())
    kmin = min(block)
    if verbose:
        print("[core] block=%d kmin=%d (align %.1fs)" % (len(block), kmin, time.time()-t0))
    cand = c_list if c_list is not None else c_candidates(kmin)
    for ci, C in enumerate(cand):
        if time.time() - t0 > time_budget:
            if verbose: print("[core] time budget exhausted")
            return None
        items = sorted((pot[x] - minp + C, even_vals[x], pot[x] - minp + C + 1, odd_vals[x])
                       for x in block)
        needed = sorted(set([i[0] for i in items] + [i[2] for i in items]))
        sym = SymMT()                    # fresh: forms_for_abs is stateful
        forms = sym.forms_for_abs(needed)
        try:
            x, rank = gf2_solve(list(build_eqs(items, forms)))
        except RuntimeError:
            if verbose: print("  C=%d inconsistent" % C)
            continue
        if x is None:
            if verbose: print("  C=%d rank<NV (%d)" % (C, rank))
            continue
        state = state_from_x(x)
        key = None
        for Lk in (4, 3, 2, 1):
            key = recover_key(state, Lk)
            if key:
                break
        if key:
            P = sum(w << (32 * i) for i, w in enumerate(key))
            if verbose:
                print("  C=%d -> pyseed FOUND (%.1fs total)" % (C, time.time()-t0))
            return P
        if verbose:
            print("  C=%d full-rank but no valid pyseed" % C)
    return None
