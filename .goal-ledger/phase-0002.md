# phase-0002 — Pin the shared workflows to the engine commit with the glibc floor

- Status: done
- Owner: executor
- Depends on: phase-0001
- Goal: In `.github/workflows/ci.yml` and `.github/workflows/release.yml`, move the engine workflow pin from `171df61482fae07c44cd83da7b77e85bc69aaa8b` to `c9d353d964ba2fca0ff8b756add866b810e18574`, exactly as the planner pre-verified it.
- Done when: `git diff --exit-code 020d6a47d25f634bf55dfa0c8527fbfe429bdad4 -- .github/workflows/ci.yml .github/workflows/release.yml Dockerfile docs DOX.md src tests` exits 0.
- Pattern to follow: none (the patch is the whole change)

## Context
- `c9d353d964ba2fca0ff8b756add866b810e18574` is the engine commit whose `cli-release.yml` builds Linux binaries on Ubuntu 22.04 with the glibc floor. All three CLIs must pin the same commit; the workspace's `scripts/check-workspace.py` checks this. The engine commit is not pushed yet; that is the user's step.
- The planner saved the change as `/tmp/f10/patches/rusty-conduit-switch-p2.patch` (two one-line changes). Apply it; do not edit the YAML by hand.
- `020d6a47d25f634bf55dfa0c8527fbfe429bdad4` is the planner's scratch commit; it is in this repository's object database (the scratch worktree shares it), so `git diff <that sha>` works here.
- Project root: `/Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-switch`. Your shell may start in the parent folder `rusty-conduit-series`, which has its own completed ledger that you must ignore. Start EVERY shell command with `cd /Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-switch && `.
- Never amend a commit. Append new lines at the END of each `## Log`.

## Scope
- In: `.github/workflows/ci.yml`, `.github/workflows/release.yml`
- Out: `Dockerfile`, `docs/`, `DOX.md` (phase-0001), `src/`, `tests/`, and every other file

## Sub-tasks
1. [done] Run `git apply /tmp/f10/patches/rusty-conduit-switch-p2.patch` — done when: it exits 0 and `git status --porcelain` lists exactly ` M .github/workflows/ci.yml` and ` M .github/workflows/release.yml` (plus `.goal-ledger/` files).
2. [done] Run `git diff --exit-code 020d6a47d25f634bf55dfa0c8527fbfe429bdad4 -- .github/workflows/ci.yml .github/workflows/release.yml Dockerfile docs DOX.md src tests` — done when: it exits 0 with no output.
3. [done] Run `grep -c "@c9d353d964ba2fca0ff8b756add866b810e18574" .github/workflows/ci.yml .github/workflows/release.yml` — done when: it prints `.github/workflows/ci.yml:1` and `.github/workflows/release.yml:1`.
4. [done] Run the actionlint command from `## Verify` — done when: it exits 0 with no output.

## Verify
```sh
docker run --rm -v "$PWD:/repo" --workdir /repo rhysd/actionlint:1.7.7 .github/workflows/*.yml
git diff --exit-code 020d6a47d25f634bf55dfa0c8527fbfe429bdad4 -- .github/workflows/ci.yml .github/workflows/release.yml Dockerfile docs DOX.md src tests
! grep -q "171df61482fae07c44cd83da7b77e85bc69aaa8b" .github/workflows/ci.yml .github/workflows/release.yml
```

## Escalate when
- `git apply` fails or reports a conflict → stop, set Status: needs-human — reason: the exact `git apply` output. Do not edit the files by hand.
- actionlint reports anything → stop, set Status: needs-human — reason: the full actionlint output.
- The diff against the scratch commit is not empty → stop, set Status: needs-human — reason: the diff output.

## Log
- (append-only, one line per event)
- 2026-11-30: executor began phase-0002; Status: ongoing; about to apply /tmp/f10/patches/rusty-conduit-switch-p2.patch.
- 2026-11-30: phase-0002 complete; all sub-tasks done; diff against scratch commit 020d6a47d25f634bf55dfa0c8527fbfe429bdad4 is empty; actionlint clean; old pin 171df61482fae07c44cd83da7b77e85bc69aaa8b not found; Status: done.

## Evidence
- (append-only: command → observed result)
- `git apply /tmp/f10/patches/rusty-conduit-switch-p2.patch` → exit 0, no output.
- `git status --porcelain` → ` M .github/workflows/ci.yml`, ` M .github/workflows/release.yml`.
- `git diff --exit-code 020d6a47d25f634bf55dfa0c8527fbfe429bdad4 -- .github/workflows/ci.yml .github/workflows/release.yml Dockerfile docs DOX.md src tests` → exit 0, no output.
- `grep -c "@c9d353d964ba2fca0ff8b756add866b810e18574" .github/workflows/ci.yml .github/workflows/release.yml` → `.github/workflows/ci.yml:1` and `.github/workflows/release.yml:1`.
- `docker run --rm -v "$PWD:/repo" --workdir /repo rhysd/actionlint:1.7.7 .github/workflows/*.yml` → exit 0, no output.
- `! grep -q "171df61482fae07c44cd83da7b77e85bc69aaa8b" .github/workflows/ci.yml .github/workflows/release.yml` → exit 0 (old pin not found).
