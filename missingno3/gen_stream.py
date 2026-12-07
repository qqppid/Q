"""From the oracle seed-state, produce the full absolute untempered output stream
and the attacker-visible known data with GROUND TRUTH absolute indices."""
import json
from mt import MT, temper, untemper

def build(oracle_path="oracleA.json"):
    d = json.load(open(oracle_path))
    p = d["p"]
    nrows, ncols = d["nrows"], d["ncols"]
    state = d["py_state_after_seed"]

    mt = MT.from_python_getstate(state)
    stream_raw = []     # untempered state words in absolute output order
    stream_tmp = []

    def out():
        if mt.index >= 624:
            mt.twist()
        raw = mt.mt[mt.index]
        mt.index += 1
        t = temper(raw)
        stream_raw.append(raw)
        stream_tmp.append(t)
        return t

    known_even = []   # (absidx, full32 untempered value) accepted w0
    known_odd = []    # (absidx, top11)  accepted w1 (top 11 bits of untempered)
    coeff_records = []  # per observed coeff: dict

    def rand_random():
        out(); out()

    def getrandbits43():
        i0 = len(stream_tmp); w0t = out()
        i1 = len(stream_tmp); w1t = out()
        w0 = untemper(w0t)            # full 32 bits
        w1full = untemper(w1t)
        val = (w0t) | ((w1t >> 21) << 32)  # NOTE: temper output? NO -- see below
        return i0, w0, i1, w1full

    # IMPORTANT: getrandbits uses the TEMPERED outputs (that's what random produces).
    # The coefficient value = tempered_w0 | (tempered_w1>>21 <<32).
    # But the "state word" we recover from a 32-bit exposed output is the UNTEMPERED word.
    # For known_even we store untempered(=stream_raw) value. The attacker computes it as
    # untemper(tempered_w0). Let's store untempered.

    FULL = 52
    for i in range(FULL):
        for j in range(FULL):
            observed = (j < ncols)
            for c in range(6):
                rand_random()
                # getrandbits with rejection
                while True:
                    i0 = len(stream_tmp); w0t = out()
                    i1 = len(stream_tmp); w1t = out()
                    cand = (w0t) | ((w1t >> 21) << 32)
                    if cand < p:
                        break
                # accepted
                if observed:
                    known_even.append((i0, untemper(w0t)))  # untempered state word (attacker untempers)
                    known_odd.append((i1, w1t >> 21))        # top 11 bits of TEMPERED output
                    coeff_records.append({"row":i,"col":j,"c":c,"i0":i0,"i1":i1,"cand":cand})

    # sanity: untemper(stream_tmp) == stream_raw
    assert all(untemper(stream_tmp[k])==stream_raw[k] for k in range(0,len(stream_tmp),137))
    return {
        "p":p, "nrows":nrows, "ncols":ncols,
        "stream_raw":stream_raw, "stream_tmp":stream_tmp,
        "known_even":known_even, "known_odd":known_odd,
        "coeff_records":coeff_records,
        "seed_state":state,
    }

if __name__ == "__main__":
    g = build()
    print("stream length:", len(g["stream_raw"]))
    print("known_even:", len(g["known_even"]), "known_odd:", len(g["known_odd"]))
    ke = g["known_even"]
    # check all known_even indices are EVEN, known_odd are ODD
    print("all known_even idx even?", all(i%2==0 for i,_ in ke))
    print("all known_odd idx odd?", all(i%2==1 for i,_ in g["known_odd"]))
    # verify stored even value == stream_raw at that index
    print("even values consistent?", all(g["stream_raw"][i]==v for i,v in ke[:500]))
    # verify odd top11 == stream_tmp>>21 (tempered)
    print("odd top11 consistent?", all((g["stream_tmp"][i]>>21)==v for i,v in g["known_odd"][:500]))
    # gaps between consecutive known_even absolute indices
    import collections
    gaps = collections.Counter(ke[t+1][0]-ke[t][0] for t in range(len(ke)-1))
    print("even-abs gaps (most common):", gaps.most_common(8))
