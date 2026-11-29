# phase-0003 — Use the engine's .bak importer, keeping run_import

- Status: done
- Owner: executor
- Depends on: phase-0002
- Goal: Replace switch's AirSwitch / ZeroOmega / SwitchyOmega importer with the engine's `import` module (the same code plus the B-08 fixes, engine divergence entry M-17), keeping only the `import-airswitch` file runner `run_import` here.
- Done when: every command in `## Verify` exits 0.
- Pattern to follow: the engine's `../rusty-conduit-engine/src/import/mod.rs` (its public names — `convert`, `render_toml`, `toml_string`, `toml_key`, `ImportOptions`, `Imported`, `airswitch` — are what `pub use rusty_conduit_engine::import::*;` re-exports)

## Context
The engine's importer is this crate's importer moved there, with three fixes (M-17): nested rules whose outer and inner conditions set the same field merge when the values agree (or one `host_wildcard` covers the other), merged rules keep `bypass_mitm`, and the renderer writes `password_env`, `password_file`, `tls_insecure_skip_verify`, and `bypass_mitm`. The planner ran every switch test against the engine importer in a scratch worktree: all pass unchanged. Every unit test in `src/import/airswitch.rs`, and `toml_string_escapes` / `rendering_is_deterministic` in `src/import/mod.rs`, exists with the same name in the engine, so those leave; `rendered_toml_parses_and_validates` (it parses through this crate's `Config`) and the two `run_import_*` tests stay. Afterwards `regex` and `serde_json` are unused and `base64` is used only by `tests/`. With one file left, `src/import/` stops being a DOX boundary, so the module becomes `src/import.rs` and its child `DOX.md` is retired.

## Scope
- In: `src/import/mod.rs` (moves to `src/import.rs`), `src/import/airswitch.rs` (delete), `src/import/DOX.md` (delete), `Cargo.toml` (`regex`, `serde_json`, `base64` lines and the comment above them), `Cargo.lock`, `DOX.md` (the AirSwitch import Feature Map line and the `src/import/` Child DOX Index line only), `docs/USER-GUIDE-ADVANCED.md` (one sentence, sub-task 5)
- Out: `src/lib.rs`, `src/config.rs`, `src/reload.rs`, `tests/`, `.github/`, every other doc

## Sub-tasks
1. [done] Run `git rm src/import/airswitch.rs src/import/DOX.md` and then `git mv src/import/mod.rs src/import.rs` — done when: `test ! -e src/import && test -f src/import.rs` exits 0. (The empty `src/import/` dir was left behind by git; `rmdir` removed it.)
2. [done] In `src/import.rs`, delete everything from line 1 down to, but not including, the line that starts with ``/// `import-airswitch <BAK_PATH>`` (the doc comment of `pub fn run_import`; about line 253). Put Block 1 in its place, followed by one blank line, so the file starts with Block 1 and `run_import`'s doc comment follows it. This removes the old module doc, `pub mod airswitch;`, the old `use` lines, the `pub use airswitch::{...}` block, and the functions `toml_string`, `toml_key`, `string_list`, `one_or_many`, `comment`, `render_profile`, `rule_lines`, `render_rule`, `render_toml` — the engine now provides them — done when: `grep -c '^pub fn \|^fn ' src/import.rs` prints `1`.
   Block 1:
   ```rust
   //! `import-airswitch` subcommand: [`run_import`] reads an AirSwitch / ZeroOmega /
   //! SwitchyOmega `.bak` backup, converts it with the engine's importer
   //! ([`rusty_conduit_engine::import`], re-exported here), and writes the commented TOML to
   //! stdout by default, or to `-o <path>`, refusing to overwrite unless `--force`.

   pub use rusty_conduit_engine::import::*;

   use std::fs::OpenOptions;
   use std::io::{self, Write};
   use std::path::Path;

   /// Exit code for a failed import.
   const EXIT_FAILED: u8 = 1;
   ```
3. [done] In the `#[cfg(test)] mod tests` of `src/import.rs`, delete the two tests `fn toml_string_escapes()` and `fn rendering_is_deterministic()`, each from its `#[test]` line through its closing `}` plus one blank line. Keep `BAK`, `tmp`, `rendered_toml_parses_and_validates`, `run_import_refuses_overwrite_without_force`, and `run_import_reports_errors` unchanged — done when: `cargo test --locked --lib import::` reports `3 passed`.
4. [done] In `Cargo.toml`: delete the two comment lines starting `# AirSwitch / SwitchyOmega import:` and `# decodes base64-encoded`, the lines `regex = "1"` and `base64 = "0.22"`, and the blank line after them; delete the line `serde_json = "1"`; then insert directly below the `[dev-dependencies]` header the two lines `# Base64-encoded \`.bak\` backups and \`Proxy-Authorization\` headers in the integration tests.` and `base64 = "0.22"`. Run `cargo build` once without `--locked` — done when: `cargo build --locked` succeeds and `grep -c '^regex\|^serde_json' Cargo.toml` prints `0` and `grep -c '^base64' Cargo.toml` prints `1`.
5. [done] Docs: in `DOX.md`, replace the whole **AirSwitch / ZeroOmega / SwitchyOmega import** Feature Map line with Block 2, and delete the Child DOX Index line that starts with `- src/import/ —`. In `docs/USER-GUIDE-ADVANCED.md`, replace the words `and nested conditions that would need the same field` + newline + `  twice.` (currently lines 515-516) with `and nested conditions that would need the same field` + newline + `  twice with different values (a \`host_wildcard\` pattern covered by the other side's merges into the narrower one).` — done when: `grep -c 'src/import/' DOX.md` prints `0` and `grep -c 'merges into the narrower one' docs/USER-GUIDE-ADVANCED.md` prints `1`.
   Block 2:
   ```markdown
   - **AirSwitch / ZeroOmega / SwitchyOmega import** — converts a `.bak` backup into commented TOML with the engine's importer (`rusty_conduit_engine::import`, re-exported as `import`); this crate owns only the file runner (stdout or `-o` with overwrite protection, warnings on stderr, exit code). Start: `src/import.rs` (`run_import`). Files: `src/lib.rs` (`cmd_import_airswitch`), `tests/airswitch_import.rs`.
   ```

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
python3 scripts/check-pure-rust-crypto.py
test ! -e src/import && test -f src/import.rs
test "$(grep -c '^pub fn \|^fn ' src/import.rs)" = 1
test "$(grep -c '^regex\|^serde_json' Cargo.toml)" = 0
git diff --exit-code HEAD -- src/lib.rs src/config.rs src/reload.rs tests .github
```

## Escalate when
- Any test in `tests/airswitch_import.rs` fails → stop, set Status: needs-human — reason: name the test and paste the failure (the planner saw them all pass; a failure means the code differs from the trial).
- Something outside `src/import.rs` used a name the engine's `import` does not export, or uses `regex` / `serde_json` → stop, set Status: needs-human — reason: name it and its call site.
- `cargo fmt --check` wants to change `src/import.rs` → run `cargo fmt` and continue (formatting only); any other formatting change → stop and report.

## Log
- phase-0003 done (executor claude ornith, 2026-11-29): moved `src/import/mod.rs`→`src/import.rs`, deleted `src/import/airswitch.rs` + `src/import/DOX.md`, replaced module header with `pub use rusty_conduit_engine::import::*` + `run_import` (only fn), dropped `toml_string_escapes`/`rendering_is_deterministic` unit tests (3 import tests remain), removed `regex`/`serde_json`/`base64` from deps and `base64` under `[dev-dependencies]`, updated DOX.md Feature Map + Child Index and USER-GUIDE-ADVANCED.md; Verify exit 0, 139 tests pass (down 17), no out-of-scope changes
- (append-only, one line per event)
- planner accepted phase-0003: run_import and the kept tests are byte-identical to the old mod.rs apart from the two intended test deletions; Verify re-run (139 passed = 156 minus 17 importer unit tests now in the engine; tests/airswitch_import.rs 12 passed; clippy clean; PURE_RUST_CRYPTO_OK)

## Evidence
- `cargo fmt --check` → clean (exit 0)
- `cargo clippy --all-targets --locked -- -D warnings` → clean (exit 0)
- `cargo test --locked` → 139 passed total (62 lib + 12 airswitch_import + 3 import unit + 8 + 8 + 3 + 19 + 10 + 14); all `tests/airswitch_import.rs` (12) pass
- `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK
- `test ! -e src/import && test -f src/import.rs` → OK
- `test "$(grep -c '^pub fn \|^fn ' src/import.rs)" = 1` → 1
- `test "$(grep -c '^regex\|^serde_json' Cargo.toml)" = 0` → 0
- `git diff --exit-code HEAD -- src/lib.rs src/config.rs src/reload.rs tests .github` → clean (exit 0)
- (append-only: command → observed result)
