# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 l1a

# Justfile for retch-sysinfo
# Run with: just <recipe>

PY := `command -v python3 || command -v python || echo PYTHON-NOT-FOUND`

set positional-arguments := true

# List available recipes
default:
    @just --list

# Build the library (debug mode, all features)
build:
    cargo build --all-features

# Run unit tests and doctests across the feature matrix
test:
    cargo test --locked --all-features
    cargo test --locked --no-default-features --features live
    cargo test --locked --no-default-features

# Clean build artifacts
clean:
    cargo clean

# Format code
fmt:
    cargo fmt

# Check code formatting without modifying files
fmt-check:
    cargo fmt -- --check

# Run clippy lints across the feature matrix
lint:
    cargo clippy --locked --all-targets --all-features -- -D warnings
    cargo clippy --locked --no-default-features --features live --all-targets -- -D warnings
    cargo clippy --locked --no-default-features --all-targets -- -D warnings

# Alias for `lint` (cross-repo standard name)
clippy: lint

# Build rustdoc documentation
doc:
    cargo doc --no-deps --all-features

# Verify rustdoc builds cleanly with no warnings or broken links
doc-check:
    RUSTDOCFLAGS="-D warnings -W rustdoc::broken-intra-doc-links -W rustdoc::private-intra-doc-links -W rustdoc::invalid-html-tags -W rustdoc::bare-urls" cargo doc --locked --no-deps --all-features

# Run offline self-tests for project scripts and gate conformance
scripts-check:
    @"{{PY}}" scripts/gate_conformance.py --self-test
    @"{{PY}}" scripts/gate_conformance.py "{{justfile()}}"
    @"{{PY}}" scripts/ci_gate.py --self-test
    @"{{PY}}" scripts/claude_review_report.py --self-test
    @"{{PY}}" scripts/cursor_quota.py --self-test

# Refuse control characters and CRLF line endings in tracked text files
text-check:
    @"{{PY}}" scripts/text_check.py --self-test
    @"{{PY}}" scripts/text_check.py

# Refuse CRLF in WIP.md and verify scripts/reset_wip.py
wip-check:
    @"{{PY}}" scripts/reset_wip.py --self-test
    @"{{PY}}" scripts/reset_wip.py --check-endings

# Run all offline quality gates as done in CI
check: fmt-check lint doc-check scripts-check text-check wip-check
    @echo "All checks passed."

# Run security audit (requires cargo-audit)
audit:
    @command -v cargo-audit >/dev/null || cargo install cargo-audit
    cargo audit

# Install tracked git hooks into .git/hooks (pre-push -> just check)
install-hooks:
    @"{{PY}}" scripts/install_hooks.py

# One-time repo setup: install git hooks
setup: install-hooks
    @echo "Repo setup complete."

# Full development setup
dev: setup fmt lint test build
    @echo "Development build complete."

# Pre-PR gate: run all automated checks and print manual checklist before opening a PR
pr:
    #!/usr/bin/env bash
    set -euo pipefail
    BOLD='\033[1m'; GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; NC='\033[0m'
    pass() { echo -e "${GREEN}[ok]${NC} $1"; }
    fail() { echo -e "${RED}[FAIL]${NC} $1"; exit 1; }
    info() { echo -e "${YELLOW}[..]${NC} $1"; }

    echo -e "\n${BOLD}=== Pre-PR Gate ===${NC}\n"

    # 1. Must be on a feature branch
    BRANCH=$(git rev-parse --abbrev-ref HEAD)
    [ "$BRANCH" = "main" ] && fail "On main — create a feature branch first"
    pass "Feature branch: $BRANCH"

    # 2. Everything committed so the gate checks what will be pushed
    if ! git diff --quiet || ! git diff --cached --quiet; then
        git status --short
        fail "Uncommitted changes: commit them first so the gate checks what gets pushed"
    fi
    pass "Working tree is clean"

    # 3. Version must be bumped past the last tag (when a tag exists)
    CARGO_VER=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
    LAST_TAG=$(git describe --tags --abbrev=0 2>/dev/null || echo "none")
    [ "$LAST_TAG" = "v$CARGO_VER" ] && fail "Version not bumped — Cargo.toml is still $CARGO_VER (matches last tag)"
    pass "Version check: $CARGO_VER (last tag: $LAST_TAG)"

    # 4. NOTES.md Current State header must match
    grep -qE "^## Current State \(v${CARGO_VER}\)" NOTES.md \
        || fail "NOTES.md 'Current State' header not updated to v$CARGO_VER"
    pass "NOTES.md Current State header: v$CARGO_VER"

    # 5. cargo check --locked verifies Cargo.lock agrees
    info "Running cargo check --locked..."
    cargo check --locked --all-features -q
    LOCK_DIRTY=$(git diff --name-only Cargo.lock)
    [ -n "$LOCK_DIRTY" ] && fail "Cargo.lock was updated but not committed — stage and commit it first"
    pass "Cargo.lock is current and committed"

    # 6. Offline quality gate
    info "Running just check..."
    just check
    pass "just check passed"

    # 7. Unit tests and doctests across feature combinations
    info "Running cargo test --locked..."
    cargo test --locked --all-features -q
    cargo test --locked --no-default-features --features live -q
    pass "All tests passed"

    # 8. Advisory security audit
    if command -v cargo-audit >/dev/null 2>&1; then
        info "Running cargo audit..."
        if cargo audit; then
            pass "cargo audit: no advisories"
        else
            info "cargo audit reported advisories (above) — advisory only, not blocking"
        fi
    else
        info "cargo-audit is not installed — skipping advisory audit (cargo install cargo-audit)"
    fi

    echo -e "\n${BOLD}Automated checks passed.${NC}\n"
    echo -e "${BOLD}Manual checklist — confirm each before proceeding:${NC}"
    echo "  [ ] README.md updated for any public API, feature, or platform support changes"
    echo "  [ ] NOTES.md reflects current API surface, state, and platform lessons"
    echo "  [ ] WIP.md reflects active work (LF-only)"
    echo "  [ ] PR description states what/why, test plan, and ends with Assisted-By: <model name>"
    echo ""
    if [ -n "${PR_CONFIRM:-}" ]; then
        CONFIRM="$PR_CONFIRM"
        echo "All manual items confirmed? [y/N] $CONFIRM   (answered by PR_CONFIRM)"
    elif [ -t 0 ]; then
        echo -n "All manual items confirmed? [y/N] "
        read -r CONFIRM
    else
        echo -n "All manual items confirmed? [y/N] "
        read -r -t 10 CONFIRM || CONFIRM=""
        echo "$CONFIRM"
        [ -n "$CONFIRM" ] || fail "No terminal to confirm the checklist on. Re-run with PR_CONFIRM=y once each item above is checked."
    fi
    [ "$CONFIRM" = "y" ] || [ "$CONFIRM" = "Y" ] \
        || fail "Aborted. Complete the checklist first."

    echo -e "\n${GREEN}Gate passed. You may now run: just open-pr${NC}\n"

# Run the pre-PR gate, push if no upstream exists, then open a PR against l1a/retch-sysinfo main
open-pr *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    just pr

    if ! git rev-parse --abbrev-ref --symbolic-full-name '@{upstream}' >/dev/null 2>&1; then
        BRANCH="$(git rev-parse --abbrev-ref HEAD)"
        [ "$BRANCH" != HEAD ] || { echo "detached HEAD -- check out a branch first" >&2; exit 1; }
        echo "no upstream for $BRANCH -- pushing it so gh has a remote branch to open from"
        git push -u origin "$BRANCH"
    fi

    ARGS=()
    for a in "$@"; do [ -n "$a" ] && ARGS+=("$a"); done
    if [ ${#ARGS[@]} -eq 0 ] && [ ! -t 0 ]; then
        ARGS=(--fill)
    fi
    gh pr create --repo l1a/retch-sysinfo --base main "${ARGS[@]}"

# Delete local branches whose remote branch was deleted, if they are merged
prune-branches:
    #!/usr/bin/env bash
    set -euo pipefail
    git fetch --prune -q origin
    current=$(git rev-parse --abbrev-ref HEAD)
    gone=$(git for-each-ref --format='%(refname:short) %(upstream:track)' refs/heads | awk '$2=="[gone]"{print $1}')
    if [ -z "$gone" ]; then echo "No local branches with a deleted remote branch."; exit 0; fi
    [ "$current" = "main" ] || echo "Note: you are on $current, not main; a branch is kept unless it is merged into this one."
    for b in $gone; do
        if [ "$b" = "$current" ]; then echo "kept     $b (checked out)"; continue; fi
        if git branch -d "$b" > /dev/null 2>&1; then echo "deleted  $b"; else echo "KEPT     $b (not merged: git branch -D $b to force)"; fi
    done

# Merge the active PR once CI and all review/scanner channels are clean
merge-pr:
    #!/usr/bin/env bash
    set -euo pipefail
    BRANCH=$(git rev-parse --abbrev-ref HEAD)
    if [ "$BRANCH" = "main" ]; then
        echo "Error: You are already on main."
        exit 1
    fi
    PR_NUM=$(gh pr view "$BRANCH" --repo l1a/retch-sysinfo --json number --jq .number) \
        || { echo "Error: no pull request found for branch $BRANCH in l1a/retch-sysinfo."; exit 1; }
    HEAD_SHA=$(git rev-parse HEAD)
    [ "$(gh pr view "$PR_NUM" --repo l1a/retch-sysinfo --json headRefOid --jq .headRefOid)" = "$HEAD_SHA" ] \
        || { echo "Error: the PR head is not your local HEAD. Push first, then wait for CI on that commit."; exit 1; }
    echo "Checking CI on this branch..."
    STATES=$(gh pr view "$PR_NUM" --repo l1a/retch-sysinfo --json statusCheckRollup --jq '[.statusCheckRollup[]? | select((.conclusion // .state // "") != "SKIPPED") | (.conclusion // .state // "")]' 2>/dev/null || echo '[]')

    if [ "$(printf '%s' "$STATES" | tr -d '[:space:]')" = "[]" ]; then
        echo "Error: no checks have reported for this commit at all."
        echo "       That is not the same as passing. Force one with: gh workflow run ci.yml --ref $BRANCH"
        exit 1
    fi

    if echo "$STATES" | grep -qE 'PENDING|QUEUED|IN_PROGRESS|WAITING|REQUESTED|""'; then
        echo "Error: checks are still running. Wait for them, or merge deliberately with gh."
        exit 1
    fi

    if echo "$STATES" | grep -qE 'FAILURE|TIMED_OUT|CANCELLED|ACTION_REQUIRED'; then
        if ! gh pr view "$PR_NUM" --repo l1a/retch-sysinfo --json statusCheckRollup \
            | "{{PY}}" scripts/cursor_quota.py --check-failure-exempt --repo l1a/retch-sysinfo --sha "$HEAD_SHA" --pr "$PR_NUM"; then
            echo "Error: CI is not green on this branch:"
            gh pr view "$PR_NUM" --repo l1a/retch-sysinfo --json statusCheckRollup --jq '.statusCheckRollup[]? | select((.conclusion // .state // "") != "SKIPPED" and (.conclusion // .state // "") != "SUCCESS") | "  \(.conclusion // .state // "UNKNOWN")  \(.name)"'
            echo "Fix it, or merge deliberately with gh if you have a reason."
            exit 1
        fi
    elif ! printf '%s' "$STATES" | tr -d '[:space:]' | grep -qE '^\["(SUCCESS|NEUTRAL)"(,"(SUCCESS|NEUTRAL)")*\]$'; then
        echo "Error: Not all checks concluded SUCCESS or NEUTRAL on this branch:"
        gh pr view "$PR_NUM" --repo l1a/retch-sysinfo --json statusCheckRollup --jq '.statusCheckRollup[]? | select((.conclusion // .state // "") != "SKIPPED" and (.conclusion // .state // "") != "SUCCESS" and (.conclusion // .state // "") != "NEUTRAL") | "  \(.conclusion // .state // "UNKNOWN")  \(.name)"'
        echo "Fix it, or merge deliberately with gh if you have a reason."
        exit 1
    fi
    echo "CI is green."

    REVIEW_ARGS=(--check-reviews --pr "$PR_NUM")
    if [ "${MERGE_ALLOW_COMMENTS:-}" = "1" ]; then
        REVIEW_ARGS+=(--allow-comments)
    fi
    if ! REVIEW_JSON=$(gh api graphql -F owner='l1a' -F name='retch-sysinfo' -F pr="$PR_NUM" \
        -f query='query($owner: String!, $name: String!, $pr: Int!) { repository(owner: $owner, name: $name) { pullRequest(number: $pr) { reviewThreads(first: 100) { pageInfo { hasNextPage } nodes { isResolved path line comments(first: 1) { nodes { author { login } body } } } } latestReviews(first: 100) { pageInfo { hasNextPage } nodes { state author { login } body } } comments(first: 100) { pageInfo { hasNextPage } nodes { author { login } body } } } } }'); then
        echo "Error: Could not query review/scanner feedback for PR #${PR_NUM}." >&2
        exit 1
    fi
    printf '%s' "$REVIEW_JSON" | "{{PY}}" scripts/cursor_quota.py "${REVIEW_ARGS[@]}"

    echo "Merging PR #${PR_NUM} for branch $BRANCH..."
    gh pr merge "$PR_NUM" --repo l1a/retch-sysinfo --squash --delete-branch
    echo "Switching to main and pulling..."
    git checkout main
    git pull
    echo "Deleting local branch $BRANCH..."
    git branch -D "$BRANCH" 2>/dev/null || true
    "{{PY}}" scripts/reset_wip.py

# Dry-run publish check for crates.io (no upload)
publish-check:
    cargo publish --dry-run --locked

# Publish a released tag to crates.io (refuses unless HEAD is v<VERSION>)
publish:
    #!/usr/bin/env bash
    set -euo pipefail
    VER=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
    TAG="v${VER}"

    if [ "${PUBLISH_ANY_REF:-0}" != "1" ]; then
        TAG_SHA=$(git rev-parse -q --verify "refs/tags/${TAG}^{commit}" || true)
        if [ -z "$TAG_SHA" ]; then
            echo "error: Cargo.toml is ${VER} but tag ${TAG} does not exist in this clone. Tag and push ${TAG} first." >&2
            exit 1
        fi
        HEAD_SHA=$(git rev-parse HEAD)
        if [ "$HEAD_SHA" != "$TAG_SHA" ]; then
            echo "error: HEAD (${HEAD_SHA}) is not ${TAG} (${TAG_SHA}). Check out ${TAG} or main at the tag first." >&2
            exit 1
        fi
        echo "==> HEAD is ${TAG} (${HEAD_SHA})"
    else
        echo "==> PUBLISH_ANY_REF=1: skipping the HEAD-is-the-tag check"
    fi

    if ! git diff --quiet || ! git diff --cached --quiet; then
        echo "error: working tree has uncommitted changes. Commit or discard them first." >&2
        exit 1
    fi

    if "{{PY}}" scripts/crates_io_has_version.py retch-sysinfo "$VER" >/dev/null 2>&1; then
        echo "==> retch-sysinfo ${VER} is already published on crates.io — nothing to do"
        exit 0
    fi

    echo "==> Running cargo publish --dry-run --locked..."
    cargo publish --dry-run --locked

    if [ -n "${PUBLISH_CONFIRM:-}" ]; then
        CONFIRM="$PUBLISH_CONFIRM"
        echo "Publish retch-sysinfo ${VER} to crates.io? [y/N] $CONFIRM   (answered by PUBLISH_CONFIRM)"
    elif [ -t 0 ]; then
        echo -n "Publish retch-sysinfo ${VER} to crates.io? [y/N] "
        read -r CONFIRM
    else
        echo -n "Publish retch-sysinfo ${VER} to crates.io? [y/N] "
        read -r -t 10 CONFIRM || CONFIRM=""
        echo "$CONFIRM"
        [ -n "$CONFIRM" ] || { echo "error: no terminal to confirm on; set PUBLISH_CONFIRM=y" >&2; exit 1; }
    fi
    case "$CONFIRM" in
        y|Y|yes|YES|"$VER") ;;
        *) echo "aborted crates.io publish"; exit 1 ;;
    esac
    echo "==> Publishing retch-sysinfo ${VER} to crates.io..."
    cargo publish --locked
    echo "==> Published retch-sysinfo ${VER} to crates.io."
