# GOAL — Optimization roadmap Phase 3b for rusty-conduit-switch

## Goal
- Goal ID: 20261129-optimization-phase3b
- Outcome: rusty-conduit-switch builds against the current untagged engine (`rev` pin with `cli-support` and `import`), drops its copies of the open-file limit, startup preflight, shutdown signal, version string, `.bak` importer, and `[mitm]` / `[logging]` file-section merge in favor of the engine's, compiles its routing rules once per startup, subcommand, and reload (P-11), and keeps traffic counters across reloads only for rules and profiles that still exist (B-07) — with CLI behavior and output unchanged except the recorded differences.
- Done when: the Full verification command exits 0; `src/fdlimit.rs`, `src/preflight.rs`, and `src/import/` no longer exist; `src/import.rs` defines only `run_import`; `Cargo.toml` pins the engine by `rev = "c2f1f8bee08b3ee70ff144d10c3119d59c7b418b"` and no longer lists `rlimit`, `regex`, or `serde_json`; the non-test code of `src/lib.rs` and `src/reload.rs` calls no `Router::from_input` / `RoutingState::from_input`; every phase `## Verify` passes.
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0005

## Execution
- Execution mode: delegated
- Planner tier: Claude Code (Fable 5)
- Executor tier: claude --model ornith --effort high via the herdr-subagent skill (user choice 2026-11-29 for phase-0003 onward; phases 1-2 ran on opencode remote-lm/ornith-1.5-35b-a3b-apex-mtp)
- Full verification: cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked && python3 scripts/check-pure-rust-crypto.py

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261129-optimization-phase3b
- Baseline commit: 60eb3284e597d880fd41662a4db16e281bf41207
- Starting upstream at start: origin/main@60eb3284e597d880fd41662a4db16e281bf41207
- Work upstream at start: none

## Phases
- [done] phase-0001 — Pin the engine by rev with the cli-support and import features
- [done] phase-0002 — Use the engine's fdlimit, preflight, shutdown_signal, and app_version!
- [done] phase-0003 — Use the engine's .bak importer, keeping run_import
- [done] phase-0004 — Use the engine's shared [mitm] and [logging] file sections
- [done] phase-0005 — Compile the routing rules once (P-11) and prune reload counters (B-07)

## Handoff
- Current position: completed
- Next role: planner
- Next action: none
- Last verified evidence: Gate D Full verification exit 0 (141 passed)
- Blockers: none

## Review
- Reviewed by: planner, Claude Code, 2026-11-29
- Verification result: pass — Full verification exits 0 (fmt; clippy -D warnings; 141 tests passed: 164 at the pin, minus 8 fdlimit/preflight and 17 importer unit tests now in the engine, plus the new config redaction and reload counter tests; PURE_RUST_CRYPTO_OK)
- Diff reviewed: 60eb328..HEAD: each phase diff read as it landed plus a final pass; 13 non-ledger paths, all within phase Scope: In; 16 Goal-ID commits, no merges; goal Done-when holds (fdlimit.rs, preflight.rs, src/import/ gone; src/import.rs defines only run_import; rev pin; no rlimit / regex / serde_json; no from_input outside tests)
- Findings: phase-0005 dropped `compile the rules once,` from the hot-reload DOX line and reworded sub-task 7's heading — both fixed by the planner (sub-task 8). Executors: opencode Ornith ran phases 1-2 (one correct escalation on a benign Cargo.lock re-resolution, accepted), claude --model ornith --effort high ran phases 3 and 5 cleanly; phase 4 planner. Behavior differences: `Debug` of `FileMitmConfig` redacts the CA passphrase (engine M-18); importer B-08 fixes (engine M-17); reload drops counters of removed rules and profiles (B-07, engine M-20). Library API: load_config returns (Config, Router); run / log_startup / all_notices / preflight_checks take the router; Config::validate_with replaced by compile_with

## Log
- phase-0002 done (executor opencode Ornith, 2026-11-29): deleted switch's `src/fdlimit.rs` + `src/preflight.rs`, re-exported engine `cli_support::{fdlimit, preflight, shutdown_signal}` from `src/lib.rs`, dropped local `shutdown_signal`, `app_version()` now calls `rusty_conduit_engine::app_version!()`, removed `rlimit` from Cargo.toml/lock; DOX.md Feature Map credits engine cli_support; Verify exit 0, 156 tests pass (down 8), no out-of-scope changes
- phase-0001 needs-human (executor opencode Ornith, 2026-11-29): engine pinned by rev with `default-features = false` + `["cli-support", "import"]`; Cargo.lock updated (engine + libc/rlimit edges + winapi-util windows-sys 0.48.0→0.61.2 transitive re-resolution); DOX.md engine-split sentence updated; all Verify commands exit 0, no src/tests/docs changes — blocked on planner decision re: winapi-util change per Escalate when
- created ledger with 5 phases; replaces the completed ledger 20261128-optimization-phase1 (kept in Git history)
- source plan: rusty-conduit-series/docs/OPTIMIZATION.md roadmap Phase 3b for rusty-conduit-switch (M-01 consumer side, M-02 importer, B-07, P-11); template: rusty-conduit-ssh's completed ledger 20261128-optimization-phase3b
- user decisions: no engine tag until every optimization is done, so pin `rev = "c2f1f8bee08b3ee70ff144d10c3119d59c7b418b"` (engine main with M-21 `RoutingInput::compile` / `RoutingState::from_router`); the last executor the user named is opencode Ornith (2026-11-29)
- planner evidence (scratch worktree, all executor phases applied together): the engine importer passes every switch import test unchanged (B-08 / M-17 changes no existing expectation); fdlimit / preflight / shutdown_signal are byte-identical to the engine's apart from `use` paths; `regex` and `serde_json` are used only by the importer; `base64` only by tests; 148 tests before the fdlimit / preflight unit tests leave, 140 after (8 moved to the engine)
- planner decisions: features `["cli-support", "import"]` with `default-features = false` (`import` enables `routing`); no `test-support` (switch has no unit-test fixture module); `src/import/mod.rs` becomes `src/import.rs` re-exporting `rusty_conduit_engine::import::*` plus `run_import`, and the `src/import/DOX.md` child doc is retired (no longer a boundary); P-11 API: `Config::compile` / `compile_with` return the `Router` (`validate` = `compile().map(|_| ())`, `validate_with` removed), `load_config` returns `(Config, Router)`, `run`, `log_startup`, `all_notices`, `preflight_checks` take the router; file sections stay planner-owned (error order differs from ssh: switch reports `mitm.cert_ttl` first and `logging.*` after `watch_debounce`)
- user approved the goal and said go (Gates A-C) on 2026-11-29, including the library signature changes, the src/import.rs move, and opencode Ornith as executor; Gate B: branch goal/20261129-optimization-phase3b from main at baseline 60eb3284e597d880fd41662a4db16e281bf41207
- delegated phase-0001 to opencode (ornith-1.5-35b) via herdr-subagent
- planner accepted the winapi-util lock re-resolution and phase-0001; delegated phase-0002 to the same opencode session
- planner accepted phase-0002; user asked to pause after this round (2026-11-29); opencode session closed
- user said continue and switched the executor to claude --model ornith --effort high (2026-11-29); delegated phase-0003 via herdr-subagent
- phase-0003 done (executor claude ornith, 2026-11-29): moved src/import/mod.rs→src/import.rs, deleted src/import/airswitch.rs + src/import/DOX.md, replaced module header with `pub use rusty_conduit_engine::import::*` + kept only run_import, dropped toml_string_escapes/rendering_is_deterministic unit tests (3 import tests remain), removed regex/serde_json/base64 from deps and base64 under [dev-dependencies], updated DOX.md Feature Map + Child Index and USER-GUIDE-ADVANCED.md; Verify exit 0, 139 tests pass (down 17), no out-of-scope changes
- planner accepted phase-0003 (claude ornith); began phase-0004 (planner-owned)
- phase-0004 done (planner): engine file sections, former error and notice order kept; delegated phase-0005 to the same claude ornith session
- phase-0005 done (executor claude ornith, 2026-11-29): config.rs `validate`→`compile().map(|_| ())`, added `compile`/`compile_with` returning `Router`, `input.validate()`→`input.compile()`; reload.rs `prepare` compiles via `compile_with`+`from_router`, `reload_once` carries counters with `with_counters_from` (drops removed rules/profiles); lib.rs `load_config`/`load_subcommand_config` return `(Config, Router)`, `all_notices`/`log_startup`/`run`/`preflight_checks` take `router`, `cmd_test_route`/`cmd_validate`/`main_entry` use it, `Router::from_input` gone from non-test code; new test `reload_drops_counters_of_removed_rules_and_profiles`; DOX.md Feature Map updated; Verify exit 0, 141 tests pass (up 1), no out-of-scope changes
- planner accepted phase-0005 and closed the claude session; Gate D passed after the DOX fix-up — awaiting acceptance
- user accepted 2026-11-29 and asked to push; squash-merged into main (goal branch never pushed)
