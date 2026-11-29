# GOAL — Adopt rusty-conduit-engine v0.8.0

## Goal
- Goal ID: 20261129-adopt-engine-v0-8-0
- Outcome: rusty-conduit-switch builds on rusty-conduit-engine `v0.8.0` (tag), adopting the shared CLI flags (`shared_cli_flags!`; the hidden deprecated aliases stay in switch), default-then-assign construction of the now `#[non_exhaustive]` engine option structs, and the one-argument `EngineHandlers::with_mitm`, with no user-visible change.
- Done when: the Full verification command exits 0; `Cargo.toml` pins `tag = "v0.8.0"` and no file names `v0.7.0` as the engine tag; the three CLIs' `--help` outputs stay byte-identical to the saved `main` outputs; every phase `## Verify` passes.
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0002

## Execution
- Execution mode: delegated
- Planner tier: Claude Code (Fable 5)
- Executor tier: opencode Ornith apex (`remote-lm/ornith-1.5-35b-a3b-apex-mtp`) via the herdr-subagent skill
- Full verification: cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked && python3 scripts/check-pure-rust-crypto.py

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261129-adopt-engine-v0-8-0
- Baseline commit: 1d00f7f521f10980cf04fa7b5bec2837d78024f3
- Starting upstream at start: origin/main@1d00f7f521f10980cf04fa7b5bec2837d78024f3
- Work upstream at start: none

## Phases
- [done] phase-0001 — Adopt engine v0.8.0
- [done] phase-0002 — Help-output and workspace consistency check

## Handoff
- Current position: completed
- Next role: planner
- Next action: none
- Last verified evidence: Gate D Full verification exit 0 (141 tests passed); workspace check OK
- Blockers: none

## Review
- Reviewed by: planner, Claude Code (Fable 5), 2026-11-29
- Verification result: pass — Full verification exit 0 (141 tests passed, 0 failed); help outputs byte-identical to main (CLIs) / About view names v0.8.0 (GUI); scripts/check-workspace.py OK
- Diff reviewed: baseline..HEAD read in full: the saved consumer patch exactly (git apply -R --check), engine pin(s), engine-only Cargo.lock entry, the doc edits named in phase-0001 (GUI: plus the rebuilt src-tauri/ui/dist); all within phase-0001 Scope: In
- Findings: none open (plan defects found and fixed during execution: the Verify grep matched the ledger itself; a lock-edge re-resolution in rusty-conduit-switch was restored)

## Log
- created ledger with 2 phases from the engine goal's consumer patch (/tmp/rce-v080-consumer-patches/rusty-conduit-switch.patch); plan approved by the user 2026-11-29 ("start the consumer goals: yes please" after the engine v0.8.0 release)
- planner fixed the phase-0001 Verify grep to exclude .goal-ledger (found by the rusty-conduit goal); execution started; phase-0001 delegated to opencode Ornith (herdr sub-adopt)
- phase-0001 executor: sub-tasks 1-2 done (patch applied, Cargo.toml tag v0.7.0->v0.8.0); sub-task 3 blocked — cargo update -p rusty-conduit-engine also changed winapi-util v0.1.11 windows-sys pin 0.61.2->0.48.0 (a package other than the engine); set needs-human, Cargo.lock kept (not reverted)
- planner answered the phase-0001 escalation (winapi-util lock edge restored), finished sub-tasks 4-5, closed phase-0001; phase-0002 begun, help outputs identical
- Gate D passed (planner); goal awaiting user acceptance
- 2026-11-29 user accepted the result and chose a squash merge into main and a push; ledger completed
