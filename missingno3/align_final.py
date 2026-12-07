"""Robust alignment: single-vote DSU over det2/4/8/16, then extract the largest
2-edge-connected block of the residual-0 graph (the bad FP bridges are graph cut-edges),
yielding a large internally-consistent set of known-evens with exact relative abs."""
from align_dense import build_relations, collect_edges, WDSU
import collections, sys

def famof(d):
    return 2 if d in (792, 1246) else 4 if d in (1584, 2492) else 8 if d in (3168, 4984) else 16

def align(vals, rel, use_fams=(2, 4, 8, 16), verbose=False):
    L = len(vals)
    edges = collect_edges(vals, rel, verbose=verbose)
    edges = [e for e in edges if famof(e[2]) in use_fams]
    dsu = WDSU(L)
    for (u, v, d, t) in edges:
        dsu.union(u, v, d)
    # residual-0 undirected graph (over ALL collected edges)
    adj = collections.defaultdict(list)
    eset = set()
    for (u, v, d, t) in edges:
        ru, pu = dsu.find(u); rv, pv = dsu.find(v)
        if ru != rv:
            continue
        if pv - pu == d:                      # residual 0
            if (u, v) in eset or (v, u) in eset:
                continue
            eset.add((u, v))
            adj[u].append(v); adj[v].append(u)
    # find bridges (iterative Tarjan)
    bridges = find_bridges(adj, L)
    bset = set()
    for (a, b) in bridges:
        bset.add((a, b)); bset.add((b, a))
    # components after removing bridges
    comp = two_edge_components(adj, bset, L)
    comp.sort(key=len, reverse=True)
    return dsu, comp, edges, adj, bset

def find_bridges(adj, n):
    disc = [-1]*n; low = [0]*n; bridges = []
    timer = [0]
    for s in range(n):
        if disc[s] != -1 or s not in adj:
            continue
        # iterative DFS
        stack = [(s, -1, iter(adj[s]))]
        disc[s] = low[s] = timer[0]; timer[0] += 1
        while stack:
            u, parent, it = stack[-1]
            advanced = False
            for w in it:
                if disc[w] == -1:
                    disc[w] = low[w] = timer[0]; timer[0] += 1
                    stack.append((w, u, iter(adj[w])))
                    advanced = True
                    break
                elif w != parent:
                    if disc[w] < low[u]:
                        low[u] = disc[w]
                        stack[-1] = (u, parent, it)
            if not advanced:
                stack.pop()
                if stack:
                    pu = stack[-1][0]
                    if low[u] < low[pu]:
                        low[pu] = low[u]
                        stack[-1] = (stack[-1][0], stack[-1][1], stack[-1][2])
                    if low[u] > disc[pu]:
                        bridges.append((pu, u))
    return bridges

def two_edge_components(adj, bset, n):
    seen = [False]*n; comps = []
    for s in range(n):
        if seen[s] or s not in adj:
            continue
        stack = [s]; seen[s] = True; cur = []
        while stack:
            u = stack.pop(); cur.append(u)
            for w in adj[u]:
                if not seen[w] and (u, w) not in bset:
                    seen[w] = True; stack.append(w)
        comps.append(cur)
    return comps

if __name__ == "__main__":
    from gen_stream import build
    sys.setrecursionlimit(100000)
    g = build(); ke = g["known_even"]; trueK = [a for a, v in ke]
    vals = [v for a, v in ke]; L = len(vals)
    rel = build_relations(g["stream_raw"])
    for fams in [(2, 4, 8), (2, 4, 8, 16)]:
        dsu, comp, edges, adj, bset = align(vals, rel, use_fams=fams)
        big = comp[0]
        root = big[0]; off = trueK[root] - dsu.pot[root]
        bad = sum(1 for x in big if dsu.pot[x] + off != trueK[x])
        print("fams", fams, "-> 2EC comp sizes", [len(c) for c in comp[:5]],
              "biggest", len(big), "TRUE-bad", bad)
