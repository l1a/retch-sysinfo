# retch-sysinfo — Agent Guidelines

## Part 1 — Core Workflow & Safety Rules

- **Read first:** Read `~/AGENTS.md` (if present), this file (`AGENTS.md`), `NOTES.md`, and `WIP.md` in full before modifying code or running commands.
- **Branch workflow:** Always switch to `{feature,fix,chore,docs}/<name>` BEFORE modifying files.
- **Authorization gates:** Never run `git commit`, `git push`, `gh pr create`, or merge without explicit authorization.
- **Commit summaries:** Imperative mood, `<= 50` chars.
- **No machine hostnames:** Never include personal hostnames in public commits, PR titles/descriptions, comments, docs, or `README.md`.
- **AI attribution:** Bare `Assisted-By: <model name>` only (never `Co-Authored-By:`).
- **PR watch & merge gate:** Always open PRs via `just open-pr` and merge via `just merge-pr` (never bare `gh pr create`). Inspect `statusCheckRollup` until non-empty and all checks reach terminal states, and inspect all 4 review/scanner channels (`reviewThreads`, `latestReviews`, `comments`, CodeQL alerts).
- **Line endings & bytes:** LF everywhere (`.gitattributes` pins `* text=auto eol=lf`). Run `just text-check` and `just wip-check`. Never use `git clean -fdx` without excluding `target`, `WIP.md`, and `.claude`.
- **License:** GPL-3.0-or-later.

## Part 2 — `retch-sysinfo` Architecture, Gates & Releasing

- **Role:** Standalone cross-platform hardware, system information, and live telemetry library powering [`l1a/retch`](https://github.com/l1a/retch) and [`l1a/tach`](https://github.com/l1a/tach). No `clap` dependency and no distro packaging.
- **Features:** `default = ["packages", "live"]`. `packages` gates optional bundled `rusqlite` RPM SQLite counting so live-telemetry consumers can build pure Rust via `default-features = false, features = ["live"]`. Keep all 3 combinations (`--all-features`, `--no-default-features --features live`, `--no-default-features`) clean under `clippy` and `cargo test`.
- **`LiveCollector: !Send` invariant:** `LiveCollector`'s internal `DlGuard` holds a raw NVML library handle and is `!Send`; document and preserve single-thread affinity for consumers.
- **Purity & FFI safety:** Split every probe into a pure parsing/formatting helper (unit-tested with captured real fixtures) + thin OS I/O wrapper. Document `pub` items with `///` (crate carries `#![warn(missing_docs)]`) and every `unsafe` block with `// SAFETY:`. Guard FFI structs with `size_of` + `offset_of!` assertions.
- **README / docs.rs single source:** `src/lib.rs` embeds `README.md` via `#![doc = include_str!("../README.md")]`. Keep `README.md` doctests passing (`cargo test --locked --all-features` runs them; `--all-targets` skips doctests).
- **Quality gate:** `just check` (`fmt-check`, `lint`, `doc-check`, `scripts-check`, `text-check`, `wip-check`) and `just test` must pass with zero warnings.
- **Releasing:** Tag from clean `main` (`git tag -a vX.Y.Z -F <msg-file> --cleanup=verbatim && git push origin vX.Y.Z`), then run `just publish` (`HEAD == v<VERSION>`, clean tree, `PUBLISH_CONFIRM=y` in non-interactive PTYs).
- **State tracking:** Keep `NOTES.md` (`## Current State (vX.Y.Z)`) accurate on version bumps, and keep gitignored `WIP.md` LF-only.

## Part 3 — Sandbox Exceptions (`BypassSandbox: true`)

Per `~/AGENTS.md` §3, pass `BypassSandbox: true` on the **first** invocation for:
- All `gh` / `ghpub` commands and all `git` write or remote commands.
- `just` shebang & network/publish recipes (`just pr`, `open-pr`, `merge-pr`, `prune-branches`, `audit`, `publish-check`, `publish`).
- Cargo network ops (`cargo update`, `cargo fetch`, `cargo publish`, `cargo audit`, and first build unpacking crates into `~/.cargo/registry/src/`).
