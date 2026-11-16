# run the original p.py locally and feed it the solver's answer
import subprocess, sys
from solve import solve
for enc in ("utf-8", None):
    env = {"PYTHONIOENCODING": enc} if enc else {"LANG": "C", "PATH": "/usr/bin:/usr/local/bin"}
    io = subprocess.Popen([sys.executable, "-u", "p.py"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
    p = int(io.stdout.readline().split(b"=")[1])
    out, _ = io.communicate(solve(p).encode() + b"\n")
    print(enc, out.decode())
