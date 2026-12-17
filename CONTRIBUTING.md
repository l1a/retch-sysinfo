# Contributing to retch-sysinfo

First off, thank you for considering contributing to `retch-sysinfo`!

## How Can I Contribute?

### Reporting Bugs

- **Check for existing issues:** Search the issue tracker first to see if the problem has already been reported.
- **Provide reproduction steps:** Clear steps help us reproduce and fix the bug faster.
- **Include environment details:** OS, architecture, `rustc --version`, `retch-sysinfo` version, enabled features, and relevant output or fixture data.

### Suggesting Enhancements

- **Open a GitHub issue** describing your idea, why it is useful, and any platform edge cases.

### Submitting Pull Requests

1. **Fork the repository** and create your branch from `main` using `{feature,fix,chore,docs}/<branch-name>`.
2. **Follow project style:** We use `rustfmt` and `clippy`. Avoid `unsafe` unless required for OS FFI/syscalls, and document every `unsafe` block with `// SAFETY:`.
3. **Keep parsers pure:** Split detectors into a pure parsing/formatting helper unit-tested with captured real fixtures plus a thin OS I/O wrapper.
4. **Run the quality gate:** `just check` and `just test` must both pass with zero warnings across default, `--no-default-features --features live`, and `--no-default-features` builds.
5. **Document public items:** Add `///` doc comments for `pub` items and guard FFI structs with `size_of` / `offset_of!` assertions.
6. **Bump the version** in `Cargo.toml` (patch for fixes/docs/tests, minor for API additions or breaking `0.x` changes) and update `NOTES.md`.
7. **Write clear commit messages:** Imperative mood, subject line under 50 characters.

## Development Setup

### Prerequisites

- [Rust](https://www.rust-lang.org/tools/install) (stable)
- [just](https://github.com/casey/just) (command runner)

### Build and Check

```bash
git clone https://github.com/l1a/retch-sysinfo.git
cd retch-sysinfo
just install-hooks
just check
just test
```

## Licensing

By contributing to `retch-sysinfo`, you agree that your contributions will be licensed under the project's **GPL-3.0-or-later** license.
