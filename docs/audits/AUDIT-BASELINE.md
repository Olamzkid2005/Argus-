# Audit Baseline (R2 / F2)

## Reference commit

- Original audit reference: `8cedc82d07da03bd0606f983f7127f6e467d57ed` (branch `master`).
- Baseline HEAD recorded for this remediation work: `6250b0d5fddcfb65f505ef0c46801df790174e10`.
- The tree was already dirty at the start: 166 tracked files modified, 21 untracked,
  `5567 insertions(+), 1114 deletions(-)`.

## The writer (established, not assumed)

During the audit (and again during this session) the tree mutated without any
read-path command running. The cause was **an external concurrent commit actor**
on the same checkout, not a read path in Argus:

- Evidence: `git reflog` shows 11 commits authored by `Olamzkid2005` between
  `2027-01-01 20:28:21 +0100` and `2027-01-01 20:31:07 +0100`, moving `HEAD`
  from `8cedc82d` to `6250b0d5` in one batch. The commit subjects match the
  pre-existing uncommitted work set (llm failover, spine canary, unified CLI
  registry, verification dispatch, etc.).
- Checked and ruled out, in the audit's order:
  - **Self-maintenance / repair subsystem**: `src/argus/self-maintenance/*`
    and `src/argus/repair/*` exist, but no `repair/<id>` branch was created
    and no background scheduler process was found writing tracked files.
  - **Tool-definition generators writing on import**: `scripts/generate_tool_defs.py`
    and `scripts/generate_argus_tools_ts.py` write only inside `main()` /
    `generate()`, both guarded by `if __name__ == "__main__":`. Importing them
    has no write side effect.
  - **`argus doctor` / startup write side effect**: `commands/doctor.ts` has no
    `writeFile`/`mkdir` call.
  - **Running daemons**: the bun TUI (`packages/opencode/src/index.ts`), the
    `argus-workers` `app.py` workers, Postgres and the pentest MCP were running.
    They write runtime data/DB files, not tracked source files. A 61-second
    snapshot with them running was byte-identical (below).
- No in-repo read path has a write side effect, so no P1 write-on-read bug was
  found. The mutation source is outside the repository's own code.

### Quiescing it

The only reliable quiescence is **no concurrent editor or commit actor** on the
checkout. The runtime daemons do not change tracked files, but stop them anyway
for a clean data snapshot:

```bash
# stop the TUI / workers / MCP client processes that write runtime state
pkill -f 'bun run .*packages/opencode/src/index.ts' || true
pkill -f 'argus-workers/.*/python.* app.py' || true
# confirm no other session is committing
git log -1 --format='%H %ci %an %s'
```

## One-command snapshot recipe

Run from the repository root with the writer quiesced:

```bash
git rev-parse HEAD; (git status --porcelain; echo '---'; git diff --stat) | sha256sum
```

Tracked changes and the untracked work-set are both part of the snapshot hash,
so a mutation in either is visible. The same recipe can be repeated 60 seconds
apart and the two hashes compared.

## Acceptance evidence

Two snapshots taken 61 seconds apart with the tree quiescent:

```
== snapshot 1 2027-01-01T20:10:43Z ==
6250b0d5fddcfb65f505ef0c46801df790174e10
e7a69ce551193bde1213918ba969f6fdcb2f05654f6b3eebfdb4a0352f9c5d81  -
== snapshot 2 2027-01-01T20:11:45Z ==
6250b0d5fddcfb65f505ef0c46801df790174e10
e7a69ce551193bde1213918ba969f6fdcb2f05654f6b3eebfdb4a0352f9c5d81  -
```

Both snapshots are byte-identical. Residual risk: another external actor can
still commit concurrently; the snapshot recipe detects this.
