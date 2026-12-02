default:
    @just --list

# Run the full verification suite (unit, macro, kernel-diff, proptest, cross-builds)
test:
    ./run-tests.sh

# Format all Rust code with rustfmt
fmt:
    cargo fmt --all

# Check formatting without modifying files (CI-friendly)
fmt-check:
    cargo fmt --all -- --check

# Run clippy lints on all targets and features, treating warnings as errors
lint:
    cargo clippy --all-targets --all-features -- -D warnings

# Bump crate version in Cargo.toml and Cargo.lock: just bump-version [0.2.0] (defaults to patch increment)
bump-version version="":
    #!/usr/bin/env bash
    set -euo pipefail
    v="{{version}}"
    if [ -z "$v" ]; then
        cur=$(grep -m1 '^version = ' Cargo.toml | sed 's/version = "\(.*\)"/\1/')
        major=$(echo "$cur" | cut -d. -f1)
        minor=$(echo "$cur" | cut -d. -f2)
        patch=$(echo "$cur" | cut -d. -f3)
        v="$major.$minor.$((patch + 1))"
    fi
    sed -i '0,/^version = ".*"/s//version = "'"$v"'"/' Cargo.toml
    cargo metadata --format-version 1 > /dev/null
    echo "Bumped version to $v"

# Dry-run publish: package the crate and verify it builds as published, without uploading
check:
    cargo package --allow-dirty
    git-cargo-publish --dry-run --allow-dirty

# Publish to crates.io: build, test, validate packaging, then upload
# NOTE: requires a clean git tree (commit first) and `cargo login` credentials
publish: test
    cargo build --release --all-features
    git-cargo-publish --dry-run
    git-cargo-publish
