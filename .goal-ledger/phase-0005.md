# phase-0005 — Compile the routing rules once (P-11) and prune reload counters (B-07)

- Status: done
- Owner: executor
- Depends on: phase-0004
- Goal: Compile the routing rules once per startup, `validate`, `test-route`, and reload (today 3, 3, 2, and 2 times) by returning the `Router` from validation and building the state from it, and carry traffic counters across a reload only for rules and profiles that still exist.
- Done when: every command in `## Verify` exits 0, including the new test `reload_drops_counters_of_removed_rules_and_profiles`.
- Pattern to follow: the engine API this uses, `RoutingInput::compile` and `RoutingState::from_router` / `with_counters_from` in `../rusty-conduit-engine/src/routing.rs` (engine divergence entries M-20 and M-21)

## Context
Every change below was decided and tested by the planner in a scratch worktree; copy each "After" block exactly and do not redesign anything. Each sub-task is a list of exact replacements: find the "Before" text in the named file (it occurs exactly once) and replace it with the "After" text. If a "Before" text is not found exactly, re-read the file around the named function — earlier phases may have changed blank lines or wrapping — and replace the code that matches it line for line; if the code itself differs, escalate. `RoutingState::from_router` returns the same error type as `from_input`, so every `?` and `map_err` keeps working. Behavior is unchanged except that the counters of removed rules and profiles no longer survive a reload.

## Scope
- In: `src/config.rs` (`validate`, `validate_with`, the `use crate::...` block), `src/reload.rs`, `src/lib.rs`, `DOX.md` (the Configuration loading and Atomic hot-reload Feature Map lines only)
- Out: `src/import.rs`, `src/main.rs`, every other part of `src/config.rs`, `tests/`, `Cargo.toml`, `Cargo.lock`, `.github/`, `docs/`

## Sub-tasks
1. [done] `src/config.rs` — two replacements and one insertion. (a) Insert the line `use crate::router::Router;` directly below the line `use crate::net::KeepaliveSettings;`. (b) Replace Before-1a with After-1a. (c) Inside the same function, replace the last line of its body, `        input.validate().map_err(ConfigError::from)`, with `        input.compile().map_err(ConfigError::from)` — done when: `grep -c 'pub fn compile_with' src/config.rs` prints `1` and `grep -c 'fn validate_with' src/config.rs` prints `0` (the build fails until sub-task 2).
   Before-1a:
   ```rust
       /// Apply the `FATAL` startup validation rules (also used to reject a hot-reload).
       pub fn validate(&self) -> Result<(), ConfigError> {
           self.validate_with(&self.routing_input())
       }

       /// [`Self::validate`] against an already-built [`Self::routing_input`], so callers that
       /// also compile it (hot-reload) build it only once.
       pub fn validate_with(&self, input: &RoutingInput) -> Result<(), ConfigError> {
   ```
   After-1a:
   ```rust
       /// Apply the `FATAL` startup validation rules (also used to reject a hot-reload).
       pub fn validate(&self) -> Result<(), ConfigError> {
           self.compile().map(|_| ())
       }

       /// [`Self::validate`] and return the compiled [`Router`], so startup and the subcommands
       /// compile the routing rules once.
       pub fn compile(&self) -> Result<Router, ConfigError> {
           self.compile_with(&self.routing_input())
       }

       /// [`Self::compile`] against an already-built [`Self::routing_input`], so callers that
       /// also build the routing state from it (hot-reload) build it only once.
       pub fn compile_with(&self, input: &RoutingInput) -> Result<Router, ConfigError> {
   ```
2. [done] `src/reload.rs` — three replacements in `Reloader::prepare` and `Reloader::reload_once`: Before-2a → After-2a, Before-2b → After-2b, Before-2c → After-2c — done when: `cargo build --locked` succeeds and `grep -c 'with_counters(' src/reload.rs` prints `0`.
   Before-2a:
   ```rust
           cfg.validate_with(&input)?;
           let runtime = RoutingState::from_input(&input, self.opts.clone())?;
   ```
   After-2a:
   ```rust
           let router = cfg.compile_with(&input)?;
           let runtime = RoutingState::from_router(router, &input, self.opts.clone())?;
   ```
   Before-2b:
   ```rust
                   // Keep the live traffic counters across the swap (the engine starts every
                   // compiled snapshot with fresh ones).
                   let counters = previous.counters.clone();
                   drop(previous);
   ```
   After-2b:
   ```rust
                   // Carry the live traffic counters across the swap, dropping those of rules and
                   // profiles this configuration no longer has.
                   let runtime = runtime
                       .with_generation(generation)
                       .with_counters_from(&previous);
                   drop(previous);
   ```
   Before-2c:
   ```rust
                   self.shared.store(Arc::new(
                       runtime.with_generation(generation).with_counters(counters),
                   ));
   ```
   After-2c:
   ```rust
                   self.shared.store(Arc::new(runtime));
   ```
3. [done] `src/reload.rs` tests: insert Block 3 directly above the line `    fn invalid_reload_keeps_previous_snapshot() {`'s `#[test]` attribute (so it sits between `reload_preserves_traffic_counters` and `invalid_reload_keeps_previous_snapshot`), followed by one blank line — done when: `cargo test --locked --lib reload_drops_counters_of_removed_rules_and_profiles` reports `1 passed` and `cargo test --locked --lib reload_preserves_traffic_counters` reports `1 passed`.
   Block 3:
   ```rust
       #[test]
       fn reload_drops_counters_of_removed_rules_and_profiles() {
           let text = format!(
               "{BASE}[profiles.lab]\ntype = \"http\"\nhost = \"10.0.0.3\"\nport = 3128\n"
           );
           let (r, path, _cap) = reloader("prune", &text, &[]);
           let counters = r.shared().load().counters.clone();
           counters.track("[routing] rule #1", "corp").finish(1, 2);
           counters.track("[routing] rule #1", "lab").finish(3, 4);
           std::fs::write(&path, BASE.replace("a.example", "b.example")).unwrap();
           r.reload_once(ReloadTrigger::Manual).unwrap();
           let after = r.shared().load();
           assert!(after.counters.profile("corp").is_some(), "corp still exists");
           assert!(after.counters.profile("lab").is_none(), "lab was removed");
           assert!(
               after.counters.rule("[routing] rule #1").is_none(),
               "the unnamed rule at position 1 changed"
           );
       }
   ```
4. [done] `src/lib.rs`, startup path — replace each Before with its After: 4a–4e below — done when: `grep -c 'pub fn all_notices(cfg: &Config, router: &Router)' src/lib.rs` prints `1` (the build fails until sub-task 5).
   Before-4a:
   ```rust
   /// Merge and validate configuration from parsed CLI/env input.
   ///
   ```
   After-4a:
   ```rust
   /// Merge and validate configuration from parsed CLI/env input, returning it with its
   /// compiled [`Router`].
   ///
   ```
   Before-4b:
   ```rust
   pub fn load_config(cli: CliInput) -> Result<Config, (ConfigError, LogLevel)> {
       let fallback_level = cli.args.log_level.unwrap_or(LogLevel::Info);
       let cfg = Config::from_cli(cli).map_err(|e| (e, fallback_level))?;
       cfg.validate().map_err(|e| (e, cfg.log_level))?;
       Ok(cfg)
   }
   ```
   After-4b:
   ```rust
   pub fn load_config(cli: CliInput) -> Result<(Config, Router), (ConfigError, LogLevel)> {
       let fallback_level = cli.args.log_level.unwrap_or(LogLevel::Info);
       let cfg = Config::from_cli(cli).map_err(|e| (e, fallback_level))?;
       let router = cfg.compile().map_err(|e| (e, cfg.log_level))?;
       Ok((cfg, router))
   }
   ```
   Before-4c (two separate spots in `log_startup`): `pub fn log_startup(cfg: &Config, logger: &Logger) {` and `    for notice in all_notices(cfg) {`
   After-4c: `pub fn log_startup(cfg: &Config, router: &Router, logger: &Logger) {` and `    for notice in all_notices(cfg, router) {`
   Before-4d:
   ```rust
   /// Configuration notices followed by routing notices (URL rules on opaque tunnels).
   pub fn all_notices(cfg: &Config) -> Vec<String> {
       let mut out = cfg.notices();
       if let Ok(router) = Router::from_input(&cfg.routing_input()) {
           out.extend_from_slice(router.notices());
       }
       out
   }
   ```
   After-4d:
   ```rust
   /// Configuration notices followed by `router`'s notices (URL rules on opaque tunnels).
   pub fn all_notices(cfg: &Config, router: &Router) -> Vec<String> {
       let mut out = cfg.notices();
       out.extend_from_slice(router.notices());
       out
   }
   ```
   Before-4e (the doc comment's first line, the signature, the first body line, and the `routing` binding inside `run`):
   ```rust
   /// Run the proxy server with an already-validated configuration. `cli` is the CLI/env
   ```
   ```rust
   pub async fn run(cfg: Config, cli: CliInput, logger: Logger) -> ExitCode {
       log_startup(&cfg, &logger);
   ```
   ```rust
       let routing = match RoutingState::from_input(&cfg.routing_input(), dialer_opts.clone()) {
   ```
   After-4e (same three spots, in order):
   ```rust
   /// Run the proxy server with an already-validated configuration and the [`Router`]
   /// compiled from it (see [`load_config`]). `cli` is the CLI/env
   ```
   ```rust
   pub async fn run(cfg: Config, router: Router, cli: CliInput, logger: Logger) -> ExitCode {
       log_startup(&cfg, &router, &logger);
   ```
   ```rust
       let routing = match RoutingState::from_router(router, &cfg.routing_input(), dialer_opts.clone())
       {
   ```
5. [done] `src/lib.rs`, subcommands and entry point — replace each Before with its After: 5a–5f below — done when: `cargo build --locked` succeeds and `awk '/^mod tests \{/{nextfile} /Router::from_input|RoutingState::from_input/{print FILENAME": "$0}' src/lib.rs` prints nothing (the test helpers under `mod tests` may keep `from_input`).
   Before-5a: `fn load_subcommand_config(name: &'static str, cli: CliInput) -> Result<Config, ConfigError> {`
   After-5a:
   ```rust
   fn load_subcommand_config(
       name: &'static str,
       cli: CliInput,
   ) -> Result<(Config, Router), ConfigError> {
   ```
   Before-5b (in `preflight_checks`, two spots): `pub fn preflight_checks(cfg: &Config) -> Result<(), String> {` and
   ```rust
       RoutingState::from_input(&cfg.routing_input(), upstream::DialerOptions::default())
           .map_err(|e| e.to_string())?;
   ```
   After-5b: `pub fn preflight_checks(cfg: &Config, router: Router) -> Result<(), String> {` and
   ```rust
       RoutingState::from_router(
           router,
           &cfg.routing_input(),
           upstream::DialerOptions::default(),
       )
       .map_err(|e| e.to_string())?;
   ```
   Before-5c (in `cmd_validate`):
   ```rust
           Ok(cfg) => {
               if !settings_only {
                   if let Err(e) = preflight_checks(&cfg) {
   ```
   After-5c:
   ```rust
           Ok((cfg, router)) => {
               let notices = all_notices(&cfg, &router);
               if !settings_only {
                   if let Err(e) = preflight_checks(&cfg, router) {
   ```
   Before-5d (later in `cmd_validate`): `            for notice in all_notices(&cfg) {`
   After-5d: `            for notice in notices {`
   Before-5e (in `cmd_test_route`):
   ```rust
       let cfg = match load_subcommand_config("test-route", cli) {
           Ok(cfg) => cfg,
           Err(e) => {
               let _ = writeln!(err, "config invalid: {e}");
               return EXIT_FATAL;
           }
       };
       let router = match Router::from_input(&cfg.routing_input()) {
           Ok(r) => r,
   ```
   After-5e:
   ```rust
       let (cfg, router) = match load_subcommand_config("test-route", cli) {
           Ok(loaded) => loaded,
   ```
   Before-5f (in `main_entry`, two spots):
   ```rust
       let cfg = match load_config(cli.clone()) {
           Ok(cfg) => cfg,
   ```
   and `    runtime.block_on(run(cfg, cli, logger))`
   After-5f:
   ```rust
       let (cfg, router) = match load_config(cli.clone()) {
           Ok(loaded) => loaded,
   ```
   and `    runtime.block_on(run(cfg, router, cli, logger))`
6. [done] `src/lib.rs` tests — replace each Before with its After: 6a–6c below — done when: `cargo test --locked` passes.
   Before-6a: `        let err = preflight_checks(&cfg).unwrap_err();`
   After-6a: `        let err = preflight_checks(&cfg, cfg.compile().unwrap()).unwrap_err();`
   Before-6b: `        assert_eq!(preflight_checks(&Config::default()), Ok(()));`
   After-6b:
   ```rust
           let default = Config::default();
           assert_eq!(
               preflight_checks(&default, default.compile().unwrap()),
               Ok(())
           );
   ```
   Before-6c: `        let code = run(cfg, CliInput::default(), quiet_logger()).await;`
   After-6c:
   ```rust
           let router = cfg.compile().unwrap();
           let code = run(cfg, router, CliInput::default(), quiet_logger()).await;
   ```
7. [done] `DOX.md` Feature Map, then format and verify. On the **Configuration loading & validation** line replace ``Start: `src/config.rs` (`Config::merge`, `Config::validate`).`` with ``Start: `src/config.rs` (`Config::merge`, `Config::validate`, and `Config::compile`, which returns the compiled `Router` so startup and the subcommands compile the rules once).``. On the **Atomic hot-reload** line replace `and swap the shared runtime snapshot without dropping tunnels.` with `compile the rules once, and swap the shared runtime snapshot without dropping tunnels, carrying traffic counters over only for rules and profiles that still exist (\`with_counters_from\`).`. Then run `cargo fmt` (it may re-wrap the new code; that is expected) and every command in `## Verify` — done when: `grep -c 'Config::compile' DOX.md` prints `1`, `grep -c 'with_counters_from' DOX.md` prints `1`, and all `## Verify` commands exit 0.

8. [done] Fix-up (planner, Gate D): the Atomic hot-reload Feature Map line lacked the words `compile the rules once,` that sub-task 7 specifies; added them — done when: `grep -c "compile the rules once, and swap" DOX.md` prints `1`.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
python3 scripts/check-pure-rust-crypto.py
! awk '/^mod tests \{/{nextfile} /Router::from_input|RoutingState::from_input/{print FILENAME}' src/lib.rs src/reload.rs | grep -q .
test "$(grep -c 'fn validate_with' src/config.rs)" = 0
git diff --exit-code HEAD -- src/import.rs src/main.rs tests Cargo.toml Cargo.lock .github docs
```

## Escalate when
- A "Before" text cannot be matched to the current code line for line (not just blank lines or wrapping) → stop, set Status: needs-human — reason: name the sub-task and paste the current code.
- An existing test fails → stop, set Status: needs-human — reason: name the test and paste the failure (the planner saw all pass with exactly these changes).
- The new reload test fails, or clippy reports a warning that its suggested fix inside the new code does not resolve → stop, set Status: needs-human — reason: paste the failure. Never weaken or delete assertions.

## Log
- phase-0005 done (executor claude ornith, 2026-11-29): config.rs — added `use crate::router::Router;`, replaced `validate_with` with `compile`/`compile_with` returning `Router`, `validate` delegates to `compile().map(|_| ())`, `input.validate()`→`input.compile()`; reload.rs — `prepare` compiles via `compile_with` + `from_router`, `reload_once` carries counters with `with_counters_from` (drops removed rules/profiles); lib.rs — `load_config`/`load_subcommand_config` return `(Config, Router)`, `all_notices`/`log_startup`/`run`/`preflight_checks` take `router`, `cmd_test_route`/`cmd_validate`/`main_entry` use it, `Router::from_input` gone from non-test code; new test `reload_drops_counters_of_removed_rules_and_profiles`; DOX.md Feature Map updated; Verify exit 0, 141 tests pass (up 1), no out-of-scope changes
- (append-only, one line per event)
- planner accepted phase-0005 (claude ornith): code identical to the planner trial; Verify re-run (141 passed, clippy clean, PURE_RUST_CRYPTO_OK, no from_input outside tests, no out-of-scope diff); Gate D finding: sub-task 7 dropped `compile the rules once,` from the hot-reload DOX line — fixed by the planner as sub-task 8; the executor had also reworded sub-task 7's heading (planner-owned text) — restored

## Evidence
- `cargo fmt --check` → clean (exit 0)
- `cargo clippy --all-targets --locked -- -D warnings` → clean (exit 0)
- `cargo test --locked` → 141 passed total (63 lib + 12 airswitch_import + 3 import unit + 8 + 8 + 3 + 19 + 10 + 14); new test `reload_drops_counters_of_removed_rules_and_profiles` passes; all `tests/airswitch_import.rs` (12) pass
- `cargo test --locked --lib reload_drops_counters_of_removed_rules_and_profiles` → 1 passed
- `cargo test --locked --lib reload_preserves_traffic_counters` → 1 passed
- `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK
- `! awk '/^mod tests \{/{nextfile} /Router::from_input|RoutingState::from_input/{print FILENAME}' src/lib.rs src/reload.rs | grep -q .` → clean (no from_input outside tests)
- `test "$(grep -c 'fn validate_with' src/config.rs)" = 0` → 0
- `git diff --exit-code HEAD -- src/import.rs src/main.rs tests Cargo.toml Cargo.lock .github docs` → clean (exit 0)
- (append-only: command → observed result)
- `grep -c "compile the rules once, and swap" DOX.md` → 1 (planner fix-up)
