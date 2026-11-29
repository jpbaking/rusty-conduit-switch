# phase-0002 — Help-output and workspace consistency check

- Status: done
- Owner: planner
- Depends on: phase-0001
- Goal: prove the adoption is invisible to users and the workspace is consistent.
- Done when: `## Verify` exits 0 and the workspace check passed after all four consumers adopted `v0.8.0`.
- Pattern to follow: none

## Context
Planner checks after the executor's phase; they compare against outputs captured from `main` before any change (`/tmp/rce-v080-consumer-patches/help-before/`) and run the workspace's `scripts/check-workspace.py`, which requires every consumer to pin the same engine tag and the GUI docs to name it.

## Scope
- In: none (checks only)
- Out: all files

## Sub-tasks
1. [done] Build and capture the help output: `cargo build --locked`, then into `/tmp/rce-v080-adopt-help/` write `rusty-conduit-switch--help.txt` (`env -i PATH=/usr/bin:/bin COLUMNS=100 target/debug/rusty-conduit-switch --help`), `rusty-conduit-switch-h.txt` (`-h`), and one `rusty-conduit-switch-<sub>--help.txt` per subcommand. — done when: the files exist.
2. [done] Compare with the outputs saved from `main` before the engine change. — done when: `for f in /tmp/rce-v080-adopt-help/rusty-conduit-switch*; do cmp "$f" "/tmp/rce-v080-consumer-patches/help-before/$(basename "$f")" || exit 1; done` exits 0.
3. [done] After all four consumer goals have finished phase-0001, run the workspace check from the workspace root. — done when: `python3 scripts/check-workspace.py` (in `/Users/j.baking/Workspace/rusty-conduit-series`) exits 0, or the reason it cannot pass yet is recorded here.

## Verify
```sh
for f in /tmp/rce-v080-adopt-help/rusty-conduit-switch*; do cmp "$f" "/tmp/rce-v080-consumer-patches/help-before/$(basename "$f")" || exit 1; done
```

## Escalate when
- Any help output differs → stop, set Status: needs-human — reason: the diff.

## Log
- planner: sub-tasks 1-2 done; sub-task 3 waits until all four consumer goals finish phase-0001
- planner: workspace check passed after all four consumers adopted v0.8.0; phase done

## Evidence
- cargo build --locked; --help, -h, validate/test-route/import-airswitch --help captured to /tmp/rce-v080-adopt-help/ → cmp with help-before: identical (5 files)
- python3 scripts/check-workspace.py (workspace root) → OK engine pin v0.8.0 (4 consumers, 5 doc lines); OK site diagrams; OK markdown links
