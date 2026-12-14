#!/usr/bin/env bash
# Checks a commit exactly as it ships: from a clean checkout of it, so nothing uncommitted in
# this one counts. The pre-push hook runs it on every push to main, and CI runs all but Verus
# again. The checkout shares this one's build directory (or CARGO_TARGET_DIR), so it is quick.
set -euo pipefail

revision=$(git rev-parse "${1:-HEAD}")
root=$(git rev-parse --show-toplevel)
# The physical path: macOS's temporary directory is a symlink.
checkout=$(cd "$(mktemp -d)" && pwd -P)/protocol
git worktree add --detach --quiet "$checkout" "$revision"
trap 'git -C "$root" worktree remove --force "$checkout"' EXIT
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
# Verus: on PATH, or else the release vstd is pinned to (=0.0.0-2026-11-22-… is 0.2026.11.22.*),
# where Sauron's verify installs it on this Mac.
if ! command -v cargo-verus > /dev/null; then
  day=$(sed -n 's/^vstd = "=0\.0\.0-\([0-9]*\)-\([0-9]*\)-\([0-9]*\)-.*/\1.\2.\3/p' "$root/Cargo.toml")
  for dir in "$HOME"/.local/verus-0."$day".*; do
    [[ -x $dir/cargo-verus ]] && PATH="$dir:$PATH"
  done
  command -v cargo-verus > /dev/null || { echo "no Verus $day: on PATH or in ~/.local/verus-0.$day.*" >&2; exit 1; }
fi

cd "$checkout"
echo "Verifying ${revision::12}…"
cargo verus verify --manifest-path crates/aza-core/Cargo.toml
cargo fmt --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
