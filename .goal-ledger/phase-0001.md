# phase-0001 — Cache compiled dependencies in a BuildKit cache mount; document the glibc floor

- Status: done
- Owner: executor
- Depends on: none
- Goal: Make the Dockerfile builder compile dependencies into a BuildKit cache mount and copy them into the layer, add the glibc 2.35 requirement to the Linux line of `docs/USER-GUIDE-BASIC.md`, and note both in `DOX.md`, exactly as the planner pre-verified them.
- Done when: `git diff --exit-code 7bb3657523e6d7c5a9e70c719a5335883ec157d5 -- Dockerfile docs DOX.md src tests .github` exits 0.
- Pattern to follow: none (the patch is the whole change)

## Context
- Roadmap follow-up F-10 (preventive). Locally, the cache mount `rusty-conduit-switch-deps` keeps compiled dependencies between `docker build` runs, so a `Cargo.lock` change such as an engine bump recompiles only what changed (measured: 8.8 s instead of 14.7 s for the dependency step). The copy into the layer keeps CI's GitHub Actions layer cache working, because CI starts every build with an empty mount. The planner built the image with this Dockerfile, with a warm and an empty mount, and ran the binary.
- The guide line describes the next release: the engine's shared release workflow now builds Linux binaries on Ubuntu 22.04 with a glibc 2.35 floor (engine `c9d353d`; phase-0002 bumps the pin).
- The planner saved the change as `/tmp/f10/patches/rusty-conduit-switch-p1.patch`. Apply it; do not edit the files by hand. Building the Docker image is not part of this phase.
- `7bb3657523e6d7c5a9e70c719a5335883ec157d5` is the planner's scratch commit; it is in this repository's object database (the scratch worktree shares it), so `git diff <that sha>` works here.
- Project root: `/Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-switch`. Your shell may start in the parent folder `rusty-conduit-series`, which has its own completed ledger that you must ignore. Start EVERY shell command with `cd /Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-switch && `.
- Never amend a commit. Append new lines at the END of each `## Log`.

## Scope
- In: `Dockerfile`, `docs/USER-GUIDE-BASIC.md`, `DOX.md`
- Out: `.github/` (phase-0002), `src/`, `tests/`, `Cargo.toml`, `Cargo.lock`, every other file under `docs/`

## Sub-tasks
1. [done] Run `git apply /tmp/f10/patches/rusty-conduit-switch-p1.patch` — done when: it exits 0 and `git status --porcelain` lists exactly ` M DOX.md`, ` M Dockerfile`, and ` M docs/USER-GUIDE-BASIC.md` (plus `.goal-ledger/` files).
2. [done] Run `git diff --exit-code 7bb3657523e6d7c5a9e70c719a5335883ec157d5 -- Dockerfile docs DOX.md src tests .github` — done when: it exits 0 with no output.
3. [done] Run `grep -c "id=rusty-conduit-switch-deps,target=/cache/target" Dockerfile` — done when: it prints `1`.

## Verify
```sh
git diff --exit-code 7bb3657523e6d7c5a9e70c719a5335883ec157d5 -- Dockerfile docs DOX.md src tests .github
grep -q "glibc 2.35 or newer" docs/USER-GUIDE-BASIC.md
```

## Escalate when
- `git apply` fails or reports a conflict → stop, set Status: needs-human — reason: the exact `git apply` output. Do not edit the files by hand.
- The diff against the scratch commit is not empty → stop, set Status: needs-human — reason: the diff output.

## Log
- (append-only, one line per event)
- 2026-11-30: executor began phase-0001; Status: ongoing; about to apply /tmp/f10/patches/rusty-conduit-switch-p1.patch.
- 2026-11-30: phase-0001 complete; all sub-tasks done; diff against scratch commit 7bb3657523e6d7c5a9e70c719a5335883ec157d5 is empty; Status: done.

## Evidence
- (append-only: command → observed result)
- `git apply /tmp/f10/patches/rusty-conduit-switch-p1.patch` → exit 0, no output.
- `git status --porcelain` → ` M DOX.md`, ` M Dockerfile`, ` M docs/USER-GUIDE-BASIC.md`.
- `git diff --exit-code 7bb3657523e6d7c5a9e70c719a5335883ec157d5 -- Dockerfile docs DOX.md src tests .github` → exit 0, no output.
- `grep -c "id=rusty-conduit-switch-deps,target=/cache/target" Dockerfile` → `1`.
- `grep -q "glibc 2.35 or newer" docs/USER-GUIDE-BASIC.md` → exit 0.
