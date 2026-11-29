# phase-0001 — Adopt engine v0.8.0

- Status: done
- Owner: executor
- Depends on: none
- Goal: build on rusty-conduit-engine `v0.8.0` by applying the already-verified port, pinning the tag, refreshing `Cargo.lock`, and updating the docs that name the engine tag.
- Done when: every sub-task check passes and `## Verify` exits 0.
- Pattern to follow: `/tmp/rce-v080-consumer-patches/rusty-conduit-switch.patch` (the exact port; apply it, do not rewrite it).

## Context
The engine planner ported this repository in a scratch worktree against the `v0.8.0` engine and saved the diff as `/tmp/rce-v080-consumer-patches/rusty-conduit-switch.patch`; with it this repository's gate passed (engine goal 20261129-engine-v0-8-0, phase-0006). `v0.8.0` is tagged and pushed on GitHub, so `cargo update` can fetch it. Do not change any code beyond the patch: if something does not compile or a test fails, escalate.

## Scope
- In: the files the patch touches, `Cargo.toml` (the engine `tag` values only), `Cargo.lock`, `DOX.md`
- Out: every other file; never edit tests to make them pass; never run `cargo fmt` in rusty-conduit-gui

## Sub-tasks
1. [done] Apply the port: `git apply /tmp/rce-v080-consumer-patches/rusty-conduit-switch.patch`. — done when: the command exits 0 and `git status --short` lists the patch's files as modified.
2. [done] In `Cargo.toml`, change every `tag = "v0.7.0"` on a `rusty-conduit-engine` line to `tag = "v0.8.0"` (1 line). — done when: `grep -c 'tag = "v0.8.0"' Cargo.toml` prints 1 and `grep -c 'v0.7.0' Cargo.toml` prints 0.
3. [done] Refresh the lock: `cargo update -p rusty-conduit-engine`. — done when: `grep -A2 'name = "rusty-conduit-engine"' Cargo.lock | grep -q 'version = "0.8.0"'` exits 0 and `git diff Cargo.lock` changes only the `rusty-conduit-engine` package entry (escalate if any other package changes).
4. [done] In `DOX.md`, replace the exact text «(tag `v0.7.0`,» with «(tag `v0.8.0`,» (the old text occurs exactly once; copy the new text between the «» marks exactly). — done when: `grep -cF 'v0.8.0' DOX.md` prints at least 1 and the old text no longer occurs.
5. [done] In `DOX.md`, replace the exact text «clap CLI with env fallbacks, TOML» with «clap CLI with env fallbacks (the family-wide flags come from the engine's `shared_cli_flags!`, flattened into `CliArgs`), TOML» (the old text occurs exactly once; copy the new text between the «» marks exactly). — done when: `grep -cF 'shared_cli_flags!' DOX.md` prints at least 1 and the old text no longer occurs.
6. [done] Run every command in `## Verify`. — done when: all exit 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
python3 scripts/check-pure-rust-crypto.py
! git grep -n 'tag = "v0.7.0"' -- ':!.goal-ledger'
test "$(grep -c 'tag = "v0.8.0"' Cargo.toml)" -eq 1
```

## Escalate when
- `git apply` fails, or the build or a test fails after applying the patch → stop, set Status: needs-human — reason: the command and its full error output.
- `cargo update -p rusty-conduit-engine` changes packages other than the engine → stop, set Status: needs-human — reason: the `git diff Cargo.lock` summary.
- A doc text to replace is not found exactly once → stop, set Status: needs-human — reason: the file and text.

## Log
- sub-task 1 done: applied /tmp/rce-v080-consumer-patches/rusty-conduit-switch.patch (git apply exit 0); git status --short lists src/config.rs, src/import.rs, src/lib.rs, tests/mitm_proxy.rs, tests/upstream_proxies.rs as modified
- sub-task 2 done: Cargo.toml rusty-conduit-engine tag v0.7.0 -> v0.8.0 (line 18); grep -c 'tag = "v0.8.0"' = 1, grep -c 'v0.7.0' = 0
- sub-task 3 BLOCKED: cargo update -p rusty-conduit-engine removed v0.7.0 (#e7a3ad18) / added v0.8.0 (#702643df), exit 0; git diff Cargo.lock changed the engine entry AND winapi-util v0.1.11's windows-sys pin 0.61.2 -> 0.48.0 (a package other than the engine). Per sub-task 3 done-when and Escalate when, stopping and escalating. Partial work kept (Cargo.lock NOT reverted).
- planner answer 2026-11-29: the escalation was correct. `cargo update -p rusty-conduit-engine` also re-pointed winapi-util's windows-sys edge from 0.61.2 to 0.48.0; both versions were already in the lock, so no package was added or removed. Planner restored the original edge (0.61.2), confirmed every --locked command accepts the lock, applied sub-tasks 4-5 (DOX edits), re-ran Verify, and closed the phase

## Evidence
- `git apply /tmp/rce-v080-consumer-patches/rusty-conduit-switch.patch` → exit 0; `git status --short` → M src/config.rs, M src/import.rs, M src/lib.rs, M tests/mitm_proxy.rs, M tests/upstream_proxies.rs
- `grep -c 'tag = "v0.8.0"' Cargo.toml` → 1 ; `grep -c 'v0.7.0' Cargo.toml` → 0 (Cargo.toml:18)
- `cargo update -p rusty-conduit-engine` → Removing v0.7.0 / Adding v0.8.0, exit 0
- `grep -A2 'name = "rusty-conduit-engine"' Cargo.lock | grep -q 'version = "0.8.0"'` → VERSION_OK
- `git diff Cargo.lock` (full: 3 insertions/3 deletions) → (a) `[[package]] name = "rusty-conduit-engine"` version 0.7.0->0.8.0 + source tag v0.7.0->v0.8.0; (b) `[[package]] name = "winapi-util"` dependencies `"windows-sys 0.61.2"`->`"windows-sys 0.48.0"`. Baseline HEAD:Cargo.lock had winapi-util -> windows-sys 0.61.2; current has 0.48.0. Engine v0.8.0 has no windows-sys dep.
- planner: Cargo.lock diff vs 788f36b = engine entry only; cargo fmt --check; cargo clippy --all-targets --locked -- -D warnings → clean; cargo test --locked → 141 passed, 0 failed; PURE_RUST_CRYPTO_OK; ! git grep 'tag = "v0.7.0"' -- ':!.goal-ledger' → no match; 1 v0.8.0 pin; source = saved patch exactly (git apply -R --check)
