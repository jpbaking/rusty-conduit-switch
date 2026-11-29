# phase-0004 — Use the engine's shared [mitm] and [logging] file sections

- Status: done
- Owner: planner
- Depends on: phase-0003
- Goal: Replace `FileMitmConfig`, `FileLoggingConfig`, and their merge in `src/config.rs` with the engine's `cli_support::file` types and `merge_mitm` / `merge_logging`, keeping every precedence rule, error message, error order, and notice order.
- Done when: every command in `## Verify` exits 0; existing config tests pass unchanged; a new test covers `Debug` redaction of the file passphrase.
- Pattern to follow: rusty-conduit-ssh's phase-0004 of its Phase 3b goal (`../rusty-conduit-ssh/src/config.rs` `Config::merge`)

## Context
M-01 / M-18. The engine's sections differ from switch's only by `Debug` redaction of `ca_passphrase`: switch already accepts the deprecated `mitm.cert_cache_max` key with the same precedence and notice text. Unlike ssh, switch reports file errors in the order `mitm.cert_ttl`, the keepalive keys, `connect_timeout`, `watch_debounce`, `logging.level`, `logging.format`, so `merge_mitm` runs where `file_ttl` is parsed today and `merge_logging` where `file_level` / `file_format` are. Switch already collects notices in `deprecations` (CLI aliases, `[tcp_keepalive]`, `[filter]`, then `mitm.cert_cache_max`); append `MitmSettings::notices` at the `cert_cache_max` position to keep that order. `FileValueError` maps onto switch's existing file-value error with the same message. Check that switch's defaults (`Config::default()` TTL, cache size, log level and format) equal the engine's `DEFAULT_MITM_CERT_TTL`, `DEFAULT_MITM_CERT_CACHE_MAX`, `INFO`, and `text`. Keepalive, `[filter]` / `allow` / `block`, `[profiles]`, and `[routing]` stay in this crate.

## Scope
- In: `src/config.rs`
- Out: `src/lib.rs`, `src/reload.rs`, `src/import.rs`, `tests/`, `Cargo.toml`, `Cargo.lock`, `.github/`, `docs/`

## Sub-tasks
1. [done] Use the engine's `FileMitmConfig` / `FileLoggingConfig` in `FileConfig` (re-exported from `config` so the public names stay); delete the local structs — done when: `cargo test --locked` passes.
2. [done] Rebuild the MITM and logging parts of `Config::merge` on `merge_mitm` / `merge_logging`, keeping the former error and notice order — done when: every existing config test passes unchanged.
3. [done] Test `file_config_debug_hides_the_ca_passphrase` — done when: `cargo test --locked --lib file_config_debug` reports `1 passed`.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
python3 scripts/check-pure-rust-crypto.py
git diff --exit-code HEAD -- src/lib.rs src/reload.rs src/import.rs tests Cargo.toml Cargo.lock .github docs
```

## Escalate when
- An existing config test's expected message, precedence, or notice order would have to change → stop; that is a behavior change beyond M-18 and needs the user.

## Log
- (append-only, one line per event)
- sub-task 1: local `FileMitmConfig` / `FileLoggingConfig` deleted; `config::{FileMitmConfig, FileLoggingConfig}` re-export the engine's types (139 passed)
- sub-task 2: `Config::merge` calls `merge_mitm` where `mitm.cert_ttl` was parsed (first) and `merge_logging` where `logging.level` / `logging.format` were (after `watch_debounce`); `FileValueError` → `ConfigError::InvalidFileValue` (same message); `mitm.notices` extend `deprecations` where the `cert_cache_max` notice was pushed (after `[filter]`); host lists / insecure / TTL / cache logic replaced by the engine's identical rules; `file_parsed` removed (no longer used); defaults already equal the engine's (1 h, 10 240, INFO, text)
- sub-task 3: test `file_config_debug_hides_the_ca_passphrase`
- phase-0004 verified and closed (planner)

## Evidence
- (append-only: command → observed result)
- every pre-existing test passed unchanged after sub-task 2 (`cargo test --locked` → 139 passed)
- `cargo test --locked --lib file_config_debug` → 1 passed
- fmt clean; clippy exit 0; `cargo test --locked` → 140 passed; PURE_RUST_CRYPTO_OK; out-of-scope diff → exit 0
