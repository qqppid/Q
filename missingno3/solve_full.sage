import sys, time, json, math, random as _r
def pr(*a):
    print(*a); sys.stdout.flush()
pari.allocatemem(1 << 32)
from solve_core import recover_pyseed, recover_pyseed_parallel, coeff_to_even_odd
from gmp_invert import build_S3_forms, solve_S0
from gmp_forward import Q, E

F = GF(0xdead1337cec2a21ad8d01f0ddabce77f57568d649495236d18df76b5037444b1)
p = int(F.characteristic())

def parse_hex(hexs):
    A = loads(bytes.fromhex(hexs))
    even = []; odd = []
    for i in range(A.nrows()):
        for j in range(A.ncols()):
            v = [int(x) for x in A[i, j].polynomial().list()]
            v += [0] * (6 - len(v))
            for c in v:
                e, o = coeff_to_even_odd(int(c))
                even.append(e); odd.append(o)
    return A, even, odd

def gmp_invert(P, S3f, tries=200):
    g = math.gcd(E, Q - 1)
    Qi = Integer(Q); K = GF(Qi, proof=False); expo = (Qi - 1) // g
    rng = _r.Random(int(0x1234))
    for t in range(tries):
        S0, seed2 = solve_S0(P, S3f, randomize_free=True, rng=rng)
        a = K(Integer(seed2))
        if a == 0 or a ** expo != 1:
            continue
        try:
            r = a.nth_root(E)
        except Exception:
            continue
        seed1 = int(r)
        if not (2 <= seed1 <= (1 << 19937) - 20025):
            continue
        return int(seed1) - 2
    return None

def solve_from_hex(hexs, time_budget=250.0, parallel=True, nproc=None):
    import os
    if nproc is None:
        nproc = max(1, int(os.environ.get("SOLVE_NPROC", os.cpu_count() or 2)))
    t0 = time.time()
    A, even, odd = parse_hex(hexs)
    pr("[full] parsed matrix %dx%d, coeffs=%d nproc=%d (%.1fs)"
       % (A.nrows(), A.ncols(), len(even), nproc, time.time() - t0))
    budget = time_budget - (time.time() - t0) - 40
    if parallel:
        P = recover_pyseed_parallel(p, even, odd, nproc=nproc, time_budget=budget)
    else:
        P = recover_pyseed(p, even, odd, time_budget=budget)
    if P is None:
        pr("[full] pyseed NOT recovered"); return None, A
    pr("[full] pyseed recovered (%.1fs); GMP inversion..." % (time.time() - t0))
    S3f = build_S3_forms()
    S = gmp_invert(P, S3f)
    pr("[full] Sage seed S %s (%.1fs total)" % ("FOUND" if S is not None else "NONE", time.time() - t0))
    return S, A

def _one_connection(host, port, time_budget):
    import socket
    s = socket.create_connection((host, int(port)), timeout=30)
    s.settimeout(30)
    buf = b""
    while b"seed:" not in buf:
        try:
            chunk = s.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
    # first line = dumps(A).hex()
    line = buf.split(b"\n", 1)[0].strip()
    hexs = line.decode()
    pr("[remote] received hex len=%d" % len(hexs))
    if not hexs:
        pr("[remote] empty hex"); s.close(); return None, False
    S, A = solve_from_hex(hexs, time_budget=time_budget)
    if S is None:
        pr("[remote] FAIL to solve this connection"); s.close(); return None, False
    pr("[remote] sending seed %d" % S)
    s.sendall((str(S) + "\n").encode())
    s.settimeout(30)
    out = b""
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            out += chunk
    except socket.timeout:
        pass
    resp = out.decode(errors="replace")
    pr("[remote] server response:\n" + resp)
    s.close()
    # success if the response looks like a flag (not 'wrong')
    got = ("wrong" not in resp.lower()) and ("{" in resp)
    return (resp if got else None), got

def run_remote(host, port, time_budget=285.0, max_attempts=12):
    """Auto-reconnect: each connection is a fresh seed + fresh 300s on the server.
    Per-connection success varies with alignment density/kmin, so retry until a
    favorable connection solves within budget (or attempts exhausted)."""
    for attempt in range(1, max_attempts + 1):
        pr("\n========== attempt %d/%d ==========" % (attempt, max_attempts))
        try:
            resp, got = _one_connection(host, port, time_budget)
        except Exception as e:
            pr("[remote] connection error: %r" % e); resp, got = None, False
        if got:
            pr("\n*** FLAG OBTAINED on attempt %d ***\n%s" % (attempt, resp))
            open("/work/FLAG.txt", "w").write(resp)
            return resp
    pr("[remote] exhausted %d attempts without a flag" % max_attempts)
    return None

if __name__ == "__main__":
    if sys.argv[1] == "--remote":
        ma = int(sys.argv[4]) if len(sys.argv) > 4 else 12
        run_remote(sys.argv[2], sys.argv[3], max_attempts=ma)
    else:
        hexs = open(sys.argv[1]).read().strip()
        S, A = solve_from_hex(hexs)
        if S is None:
            pr("RESULT: FAIL"); sys.exit(1)
        set_random_seed(int(S))
        A2 = random_matrix(F, 52)[:, :-3]
        pr("RESULT seed=%d  regenerated==A ? %s" % (S, A2 == A))
        json.dump({"S": str(S)}, open("/work/solved_S.json", "w"))
