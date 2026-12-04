# Live testing — official runs

Folder for official live engagement test runs, with screenshots + backend evidence.

## Runs

- `run-01-vulnbank-ENG-mx6pa12j-29/` — **RUN 1 (FAILED — frontend crash)** — 2026-12-02 23:31–23:39 local — target `https://www.vulnbank.org/` — got to phase 5/18 (~22% phases, 4/18 complete) before TUI fatal `TextNodeRenderable` crash. See `RUN-01-REPORT.md` inside.
this was a manual run and it crashed

## Tool-layer tests

- `TOOL-TEST-2026-12-04.md` — manual exercise of every recon/scan tool against
  `example.com`. Found and fixed 7 defects (stdin hang, masked stderr, ignored
  `ARGUS_ALLOW_UNSCOPED`, broken cloud-enum, false whatweb unavailability,
  wrong python interpreter, wrong native cwd). Includes a full before/after
  result matrix.
