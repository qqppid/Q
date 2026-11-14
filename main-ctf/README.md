# main-ctf solver

`model.py` is a Python model of the check in the `main` challenge binary.
`solve_sat.py` encodes that model as a SAT problem and searches for the
32-hex-character argument that makes the binary print "Correct".

The workflow `.github/workflows/main-ctf.yml` splits the search into 16 slices
(4 input bits fixed per job) and runs them in parallel. If a slice finds the
answer it prints `FLAG DH{...}` in its log and in the job summary.

Confirm a result with `./main <32 hex chars>`.
