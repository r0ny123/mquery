#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
out=${1:-"$root/dist"}
version=1.25.0
commit=ae2d36586f36726d268d634437ec23c701d941f2

(cd "$root" && sha256sum --check --strict patches.sha256)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git clone --depth 1 --branch "v$version" https://github.com/VirusTotal/yara-x.git "$work/src"
test "$(git -C "$work/src" rev-parse HEAD)" = "$commit"
while read -r _ patch; do
    git -C "$work/src" apply "$root/$patch"
done < "$root/patches.sha256"

# Give the patched binding a distinct Python version. The engine finds what the
# upstream release finds, but for the results that 0010 and 0012 correct.
sed -i "s/^dynamic = .*$/version = \"$version+mquery.9\"/" "$work/src/py/pyproject.toml"
export RUSTUP_TOOLCHAIN=1.97.0
rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal
maturin build --release --locked --compatibility linux \
    --manifest-path "$work/src/py/Cargo.toml" --out "$work/dist"
set -- "$work"/dist/yara_x-"$version"+mquery.9-cp311-abi3-linux_*.whl
test -f "$1"
mkdir -p "$out"
cp "$@" "$out/"
