# phase-0002 — Use the engine's fdlimit, preflight, shutdown_signal, and app_version!

- Status: done
- Owner: executor
- Depends on: phase-0001
- Goal: Delete rusty-conduit-switch's copies of code the engine's `cli-support` now provides, keeping the crate's public names as re-exports so callers and tests are unchanged.
- Done when: every command in `## Verify` exits 0.
- Pattern to follow: `../rusty-conduit-ssh/src/lib.rs` (its `pub use rusty_conduit_engine::cli_support::...` line) and `app_version` in `../rusty-conduit-ssh/src/config.rs` — rusty-conduit-ssh made exactly this change

## Context
The engine's `cli_support::{fdlimit, preflight, shutdown_signal}` are byte-identical to this crate's copies (only `use` paths differ; the planner diffed them). `app_version!` must expand in this crate, so `config::app_version()` keeps its signature and calls it. `rlimit` was used only by `src/fdlimit.rs`; keep `libc` (used by `src/main.rs`). The 8 unit tests inside `src/fdlimit.rs` and `src/preflight.rs` leave with the files (the engine runs them), so the test count drops by 8.

## Scope
- In: `src/lib.rs`, `src/config.rs` (the `app_version` body only), `src/fdlimit.rs` (delete), `src/preflight.rs` (delete), `Cargo.toml` (remove the `rlimit` line only), `Cargo.lock`, `DOX.md` (the Open-file limit and `validate` subcommand Feature Map lines only)
- Out: `tests/`, `src/main.rs`, `src/reload.rs`, `src/import/`, every other part of `src/config.rs`, `.github/`, `docs/`

## Sub-tasks
1. [done] Run `git rm src/fdlimit.rs src/preflight.rs`. In `src/lib.rs` delete the two lines `pub mod fdlimit;` and `pub mod preflight;`, then insert one blank line and the line `pub use rusty_conduit_engine::cli_support::{fdlimit, preflight, shutdown_signal};` directly below `pub mod reload;` — done when: `test ! -e src/fdlimit.rs && test ! -e src/preflight.rs` exits 0 (the build fails until sub-task 2; that is expected).
2. [done] In `src/lib.rs`, delete the whole function `pub async fn shutdown_signal(logger: &Logger)`: from its first doc-comment line `/// Resolve when the process receives \`Ctrl+C\` (all platforms) or \`SIGTERM\` (Unix).` through the function's closing `}` (about 36 lines), plus one of the blank lines around it. Remove any `use` that becomes unused (clippy names it) — done when: `grep -c 'fn shutdown_signal' src/lib.rs` prints `0` and `cargo clippy --all-targets --locked -- -D warnings` passes.
3. [done] In `src/config.rs`, replace the body of `pub fn app_version() -> &'static str` (the four-line `match option_env!("CONDUIT_RELEASE_VERSION") { ... }`) with the single line `rusty_conduit_engine::app_version!()`, keeping the doc comment and signature — done when: `cargo test --locked app_version` passes.
4. [done] In `Cargo.toml`, delete the line `rlimit = "0.12"` (keep `libc = "0.2"` under `[target.'cfg(unix)'.dependencies]`), then run `cargo build` once without `--locked` — done when: `cargo build --locked` succeeds and `grep -c '^rlimit' Cargo.toml` prints `0`.
5. [done] In `DOX.md` Feature Map: on the **Open-file limit** line replace ``Start: `src/fdlimit.rs`. Files: `src/lib.rs` (`run`), `Cargo.toml` (`rlimit`).`` with ``Start: `src/lib.rs` (`run`, via the engine's `cli_support::fdlimit`).``; on the **`validate` subcommand** line replace ``Files: `src/config.rs`, `src/preflight.rs`.`` with ``Files: `src/config.rs`, the engine's `cli_support::preflight`.`` — done when: `grep -c 'src/fdlimit.rs\|src/preflight.rs' DOX.md` prints `0`.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
python3 scripts/check-pure-rust-crypto.py
test ! -e src/fdlimit.rs && test ! -e src/preflight.rs
test "$(grep -c 'fn shutdown_signal' src/lib.rs)" = 0
test "$(grep -c '^rlimit' Cargo.toml)" = 0
git diff --exit-code HEAD -- tests src/main.rs src/reload.rs src/import .github docs
```

## Escalate when
- Something outside the deleted code calls a name the engine does not export → stop, set Status: needs-human — reason: name it and its call site.
- A test other than the 8 that leave with the deleted files fails → stop, set Status: needs-human — reason: name the test and paste the failure.
- Removing `rlimit` breaks the build → stop, set Status: needs-human — reason: paste the error.

## Log
- sub-task 1: `git rm src/fdlimit.rs src/preflight.rs`; removed `pub mod fdlimit;`/`pub mod preflight;` from src/lib.rs and added `pub use rusty_conduit_engine::cli_support::{fdlimit, preflight, shutdown_signal};` below `pub mod reload;`
- sub-task 2: deleted the local `pub async fn shutdown_signal` (its body now comes from the engine re-export); call site src/lib.rs:184 resolves to the engine fn
- sub-task 3: `src/config.rs` `app_version()` body replaced with `rusty_conduit_engine::app_version!()` (doc comment + signature kept)
- sub-task 4: removed `rlimit = "0.12"` from Cargo.toml (kept `libc = "0.2"`); `cargo build` (no --locked) and `cargo build --locked` both succeed
- sub-task 5: DOX.md Feature Map updated — Open-file limit and `validate` subcommand lines now credit the engine's `cli_support::fdlimit`/`preflight`
- planner accepted phase-0002: diff matches the sub-tasks exactly; Verify re-run (156 passed, clippy clean, PURE_RUST_CRYPTO_OK, no out-of-scope diff)

## Evidence
- sub-task 1: `test ! -e src/fdlimit.rs && test ! -e src/preflight.rs` → 0 (exit 0); `cargo build` → E0255 `shutdown_signal` defined multiple times (expected); `grep -c 'fn shutdown_signal' src/lib.rs` → 0 after sub-task 2
- sub-task 2: `cargo clippy --all-targets --locked -- -D warnings` → clean (exit 0)
- sub-task 3: `cargo test --locked app_version` → exit 0 (the real app_version test lives in the engine crate)
- sub-task 4: `grep -c '^rlimit' Cargo.toml` → 0; `cargo build --locked` → Finished dev profile (exit 0)
- sub-task 5: `grep -c 'src/fdlimit.rs\|src/preflight.rs' DOX.md` → 0
