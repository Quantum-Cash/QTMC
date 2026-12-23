#!/usr/bin/env bash
# Build the download files for Windows and Linux on a Linux computer.
#
#   ./package.sh [output folder]        (default: dist/)
#
# Needs: Rust with the x86_64-pc-windows-gnu target, mingw-w64, zip, python3,
# cargo-zigbuild and zig (so the Linux program also runs on older systems).
set -euo pipefail
cd "$(dirname "$0")"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
out=$(realpath -m "${1:-dist}")
glibc=2.31 # Ubuntu 20.04, Debian 11 and newer
linux=x86_64-unknown-linux-gnu
windows=x86_64-pc-windows-gnu
export SOURCE_DATE_EPOCH=1767225600

# Keep the names of folders on this computer out of the programs.
repo=$(realpath ..)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
export RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$repo=/qtmc"

cargo zigbuild --release --locked --target "$linux.$glibc"
cargo build --release --locked --target "$windows"

rm -rf "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
python3 licenses.py > "$work/THIRD-PARTY-LICENSES.txt"

stage() { # folder, program, name of the program in the download
    mkdir -p "$work/$1"
    install -m 755 "$2" "$work/$1/$3"
    install -m 644 README.txt "$work/$1/README.txt"
    install -m 644 LICENSE "$work/$1/LICENSE.txt"
    install -m 644 "$work/THIRD-PARTY-LICENSES.txt" "$work/$1/"
    find "$work/$1" -exec touch -d "@$SOURCE_DATE_EPOCH" {} +
}
stage "QTMC-Wallet-$version-windows" "target/$windows/release/qtmc-wallet-app.exe" QTMC-Wallet.exe
stage "QTMC-Wallet-$version-linux" "target/$linux/release/qtmc-wallet-app" qtmc-wallet-app
install -m 644 assets/logo.png "$work/QTMC-Wallet-$version-linux/qtmc-wallet.png"

cd "$work"
TZ=UTC zip -qrX "$out/QTMC-Wallet-$version-windows.zip" "QTMC-Wallet-$version-windows"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" \
    -cf - "QTMC-Wallet-$version-linux" | gzip -n9 > "$out/QTMC-Wallet-$version-linux.tar.gz"
cd "$out"
sha256sum QTMC-Wallet-* > SHA256SUMS.txt
cat SHA256SUMS.txt
