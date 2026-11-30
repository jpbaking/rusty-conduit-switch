# GOAL — Call the shared CI and release workflows from the engine (F-12)

## Goal
- Goal ID: 20261130-shared-cli-workflows
- Outcome: `rusty-conduit-switch`'s CI and release workflows are thin callers of the engine's `cli-ci.yml` and `cli-release.yml` at commit `171df61482fae07c44cd83da7b77e85bc69aaa8b`, documented in `DOX.md`.
- Done when: `.github/workflows/ci.yml`, `.github/workflows/release.yml`, and `DOX.md` are byte-identical to the planner's scratch commit `cd6d8d0f3b9835e140e86244fb88a256488c4ef8`, and the Full verification command exits 0.
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0002

## Execution
- Execution mode: delegated
- Planner tier: Claude Fable 5 (plans, pre-verifies every phase in the scratch worktree `/tmp/rusty-conduit-switch-f12`, reviews, accepts)
- Executor tier: opencode with `remote-lm/nvidia-nemotron-3.5-bolt-74b-a9b-24gb` (Nemotron, opencode's default model) in a herdr pane
- Full verification: cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked && python3 scripts/check-pure-rust-crypto.py && docker run --rm -v "$PWD:/repo" --workdir /repo rhysd/actionlint:1.7.7 .github/workflows/*.yml && git diff --exit-code cd6d8d0f3b9835e140e86244fb88a256488c4ef8 -- .github DOX.md src tests docs

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261130-shared-cli-workflows
- Baseline commit: c0bbe2950bf8af28173817dd6a093acc7414fdfd
- Starting upstream at start: origin/main@c0bbe2950bf8af28173817dd6a093acc7414fdfd
- Work upstream at start: none

## Phases
- [done] phase-0001 — Call the engine's shared CI and release workflows
- [done] phase-0002 — Document the shared workflows in DOX.md

## Handoff
- Current position: completed
- Next role: planner
- Next action: none
- Last verified evidence: Gate D Full verification exit 0, 2026-11-30
- Blockers: none

## Review
- Reviewed by: planner (Claude Fable 5), 2026-11-30
- Verification result: Full verification exit 0: cargo fmt --check, clippy -D warnings, 141 tests passed, PURE_RUST_CRYPTO_OK, actionlint clean, .github/DOX.md/src/tests/docs identical to cd6d8d0
- Diff reviewed: c0bbe29..HEAD, read in full; 3 non-ledger paths (.github/workflows/ci.yml, .github/workflows/release.yml, DOX.md), all inside a phase's Scope; every commit carries the Goal-ID; no merges or foreign commits
- Findings: none. The callers only run on GitHub once the engine commit 171df61 is pushed

## Log
- created ledger with 2 phases. Roadmap follow-up F-12 (workspace `docs/OPTIMIZATION.md`), caller side. The user chose the engine as host and full-SHA pins (2026-11-30); the engine templates are merged locally as `171df61482fae07c44cd83da7b77e85bc69aaa8b` (goal `20261130-cli-workflow-templates`), not pushed yet, so these callers only run on GitHub after the user pushes the engine first
- 2026-11-30: user approved the plan, the goal branch, execution, and a local squash merge into main after a clean Gate D, with no push (Gates A–C)
- delegated phase-0001 to opencode (Nemotron) in herdr, with prepared commit message files
- 2026-11-30: phase-0001 complete — applied switch-f12.patch to .github/workflows/ci.yml and .github/workflows/release.yml; all sub-tasks and ## Verify passed.
- planner reviewed phase-0001: workflows identical to cd6d8d0, DOX.md untouched, validator clean
- delegated phase-0002 to the same opencode (Nemotron) session
- 2026-11-30: phase-0002 complete — applied switch-f12.patch (DOX.md part) to DOX.md; all sub-tasks and ## Verify passed.
- closed phase-0002 (executor); validator clean after each phase
- planner ran Gate D: passed
- 2026-11-30: accepted under the user's up-front approval; squash-merged into main as one commit, goal branch deleted, nothing pushed
