# phase-0001 — Call the engine's shared CI and release workflows

- Status: done
- Owner: executor
- Depends on: none
- Goal: Replace `.github/workflows/ci.yml` and `.github/workflows/release.yml` with thin callers of `cli-ci.yml` and `cli-release.yml` in `rusty-conduit-engine` at commit `171df61482fae07c44cd83da7b77e85bc69aaa8b`, exactly as the planner pre-verified them.
- Done when: `git diff --exit-code cd6d8d0f3b9835e140e86244fb88a256488c4ef8 -- .github/workflows/ci.yml .github/workflows/release.yml` exits 0.
- Pattern to follow: none (the patch is the whole change)

## Context
- Roadmap follow-up F-12: the three CLIs had byte-identical CI and release workflows (differing only in the binary name), now hosted once in the engine. The release caller passes `binary: rusty-conduit-switch` and grants `contents: write` and `packages: write`.
- The planner wrote and linted both files in a scratch worktree and saved them, with the `DOX.md` note for phase-0002, as `/tmp/f12-patches/switch-f12.patch`. Apply only the two workflow paths with `--include`; do not write workflow YAML by hand.
- The engine commit is not pushed yet, so GitHub cannot run these callers until the user pushes the engine. That is expected and not your concern.
- `cd6d8d0f3b9835e140e86244fb88a256488c4ef8` is the planner's scratch commit; it is in this repository's object database (the scratch worktree shares it), so `git diff <that sha>` works here.
- Project root: `/Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-switch`. Your shell may start in the parent folder `rusty-conduit-series`, which has its own completed ledger that you must ignore. Start EVERY shell command with `cd /Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-switch && `.
- Never amend a commit. Append new lines at the END of each `## Log`.

## Scope
- In: `.github/workflows/ci.yml`, `.github/workflows/release.yml`
- Out: `DOX.md` (phase-0002), `src/`, `tests/`, `docs/`, `Dockerfile`, `Cargo.toml`, `Cargo.lock`, and every other file

## Sub-tasks
1. [done] Run `git apply --include=.github/workflows/ci.yml --include=.github/workflows/release.yml /tmp/f12-patches/switch-f12.patch` — done when: it exits 0 and `git status --porcelain -- .github` lists exactly ` M .github/workflows/ci.yml` and ` M .github/workflows/release.yml`.
2. [done] Run `git diff --exit-code cd6d8d0f3b9835e140e86244fb88a256488c4ef8 -- .github/workflows/ci.yml .github/workflows/release.yml` — done when: it exits 0 with no output.
3. [done] Run `grep -c "rusty-conduit-engine/.github/workflows/cli-.*.yml@171df61482fae07c44cd83da7b77e85bc69aaa8b" .github/workflows/ci.yml .github/workflows/release.yml` — done when: it prints `.github/workflows/ci.yml:1` and `.github/workflows/release.yml:1`.
4. [done] Run the actionlint command from `## Verify` — done when: it exits 0 with no output.

## Verify
```sh
docker run --rm -v "$PWD:/repo" --workdir /repo rhysd/actionlint:1.7.7 .github/workflows/*.yml
git diff --exit-code cd6d8d0f3b9835e140e86244fb88a256488c4ef8 -- .github/workflows/ci.yml .github/workflows/release.yml
git diff --quiet HEAD -- DOX.md
```

## Escalate when
- `git apply` fails or reports a conflict → stop, set Status: needs-human — reason: the exact `git apply` output. Do not edit the files by hand.
- actionlint reports anything → stop, set Status: needs-human — reason: the full actionlint output. Do not edit the YAML.
- The diff against the scratch commit is not empty → stop, set Status: needs-human — reason: the diff output.

## Log
- (append-only, one line per event)
- 2026-11-30: applied switch-f12.patch to .github/workflows/ci.yml and .github/workflows/release.yml; git apply exited 0; git status --porcelain -- .github lists exactly M .github/workflows/ci.yml and M .github/workflows/release.yml.
- 2026-11-30: ran git diff --exit-code cd6d8d0f3b9835e140e86244fb88a256488c4ef8 -- .github/workflows/ci.yml .github/workflows/release.yml; exited 0 with no output.
- 2026-11-30: ran grep -c "rusty-conduit-engine/.github/workflows/cli-.*.yml@171df61482fae07c44cd83da7b77e85bc69aaa8b" .github/workflows/ci.yml .github/workflows/release.yml; printed ".github/workflows/ci.yml:1" and ".github/workflows/release.yml:1".
- 2026-11-30: ran docker run --rm -v "$PWD:/repo" --workdir /repo rhysd/actionlint:1.7.7 .github/workflows/*.yml; exited 0 with no output.
- 2026-11-30: ## Verify all passed: actionlint exit 0; diff vs scratch commit cd6d8d0f exit 0; DOX.md unchanged vs HEAD.

## Evidence
- (append-only: command → observed result)
- git apply --include=.github/workflows/ci.yml --include=.github/workflows/release.yml /tmp/f12-patches/switch-f12.patch → exit 0; git status --porcelain -- .github → " M .github/workflows/ci.yml\n M .github/workflows/release.yml".
- git diff --exit-code cd6d8d0f3b9835e140e86244fb88a256488c4ef8 -- .github/workflows/ci.yml .github/workflows/release.yml → exit 0, no output.
- grep -c "rusty-conduit-engine/.github/workflows/cli-.*.yml@171df61482fae07c44cd83da7b77e85bc69aaa8b" .github/workflows/ci.yml .github/workflows/release.yml → ".github/workflows/ci.yml:1\n.github/workflows/release.yml:1", exit 0.
- docker run --rm -v "$PWD:/repo" --workdir /repo rhysd/actionlint:1.7.7 .github/workflows/*.yml → exit 0, no output.
- ## Verify: docker run --rm -v "$PWD:/repo" --workdir /repo rhysd/actionlint:1.7.7 .github/workflows/*.yml → exit 0, no output.
- ## Verify: git diff --exit-code cd6d8d0f3b9835e140e86244fb88a256488c4ef8 -- .github/workflows/ci.yml .github/workflows/release.yml → exit 0, no output.
- ## Verify: git diff --quiet HEAD -- DOX.md → exit 0, no output.
