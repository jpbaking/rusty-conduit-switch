# phase-0002 — Document the shared workflows in DOX.md

- Status: done
- Owner: executor
- Depends on: phase-0001
- Goal: Add the note that CI and release are shared and pinned to one engine SHA in all three CLIs to `DOX.md`, exactly as the planner pre-verified it.
- Done when: `git diff --exit-code cd6d8d0f3b9835e140e86244fb88a256488c4ef8 -- DOX.md .github` exits 0.
- Pattern to follow: none (the patch is the whole change)

## Context
- Apply only the `DOX.md` part of `/tmp/f12-patches/switch-f12.patch` (phase-0001 applied the workflow part). It adds one bullet (the last bullet of the section) starting `CI and release are shared:` just above `## User Preferences`.
- `cd6d8d0f3b9835e140e86244fb88a256488c4ef8` is the planner's scratch commit; it is in this repository's object database (the scratch worktree shares it), so `git diff <that sha>` works here.
- Project root: `/Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-switch`. Your shell may start in the parent folder `rusty-conduit-series`, which has its own completed ledger that you must ignore. Start EVERY shell command with `cd /Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-switch && `.
- Never amend a commit. Append new lines at the END of each `## Log`.

## Scope
- In: `DOX.md`
- Out: `.github/` (done in phase-0001), `src/`, `tests/`, `docs/`, and every other file

## Sub-tasks
1. [done] Run `git apply --include=DOX.md /tmp/f12-patches/switch-f12.patch` — done when: it exits 0 and `git status --porcelain` lists exactly ` M DOX.md` (plus `.goal-ledger/` files).
2. [done] Run `git diff --exit-code cd6d8d0f3b9835e140e86244fb88a256488c4ef8 -- DOX.md .github` — done when: it exits 0 with no output.

## Verify
```sh
git diff --exit-code cd6d8d0f3b9835e140e86244fb88a256488c4ef8 -- DOX.md .github
grep -c "CI and release are shared:" DOX.md | grep -qx 1
```

## Escalate when
- `git apply` fails or reports a conflict → stop, set Status: needs-human — reason: the exact `git apply` output. Do not edit the files by hand.
- The diff against the scratch commit is not empty → stop, set Status: needs-human — reason: the diff output.

## Log
- (append-only, one line per event)
- 2026-11-30: applied switch-f12.patch (DOX.md part only) to DOX.md; git apply exited 0; git status --porcelain lists M DOX.md and M .goal-ledger/phase-0002.md.
- 2026-11-30: ran git diff --exit-code cd6d8d0f3b9835e140e86244fb88a256488c4ef8 -- DOX.md .github; exited 0 with no output.
- 2026-11-30: ## Verify all passed: git diff vs scratch commit cd6d8d0f exit 0; grep -c "CI and release are shared:" DOX.md | grep -qx 1 exit 0.

## Evidence
- (append-only: command → observed result)
- git apply --include=DOX.md /tmp/f12-patches/switch-f12.patch → exit 0; git status --porcelain → " M .goal-ledger/phase-0002.md\n M DOX.md".
- git diff --exit-code cd6d8d0f3b9835e140e86244fb88a256488c4ef8 -- DOX.md .github → exit 0, no output.
- ## Verify: git diff --exit-code cd6d8d0f3b9835e140e86244fb88a256488c4ef8 -- DOX.md .github → exit 0, no output.
- ## Verify: grep -c "CI and release are shared:" DOX.md | grep -qx 1 → exit 0, no output.
