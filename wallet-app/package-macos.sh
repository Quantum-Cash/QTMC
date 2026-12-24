#!/usr/bin/env bash
# Build the download file for macOS (one app for Apple chips and Intel). Runs on a Mac.
#
#   ./package-macos.sh [output folder]        (default: dist/)
#
# Needs: Xcode command line tools, python3 and Rust with both apple-darwin targets.
set -euo pipefail
cd "$(dirname "$0")"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
out=${1:-dist}
mkdir -p "$out"
out=$(cd "$out" && pwd)
export MACOSX_DEPLOYMENT_TARGET=11.0

# Keep the names of folders on this computer out of the program.
repo=$(cd .. && pwd)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
export RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$repo=/qtmc"

cargo build --release --locked --bin qtmc-wallet-app \
    --target aarch64-apple-darwin --target x86_64-apple-darwin

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
folder="$work/QTMC-Wallet-$version-macos"
app="$folder/QTMC Wallet.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
lipo -create -output "$app/Contents/MacOS/qtmc-wallet-app" \
    target/aarch64-apple-darwin/release/qtmc-wallet-app \
    target/x86_64-apple-darwin/release/qtmc-wallet-app
chmod 755 "$app/Contents/MacOS/qtmc-wallet-app"
install -m 644 assets/icon.icns "$app/Contents/Resources/icon.icns"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>en</string>
    <key>CFBundleDisplayName</key><string>QTMC Wallet</string>
    <key>CFBundleExecutable</key><string>qtmc-wallet-app</string>
    <key>CFBundleIconFile</key><string>icon</string>
    <key>CFBundleIdentifier</key><string>fyi.qtmc.wallet</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>QTMC Wallet</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>$version</string>
    <key>CFBundleVersion</key><string>$version</string>
    <key>LSApplicationCategoryType</key><string>public.app-category.finance</string>
    <key>LSMinimumSystemVersion</key><string>$MACOSX_DEPLOYMENT_TARGET</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSHumanReadableCopyright</key><string>QuantumCash Developers, Apache-2.0</string>
</dict>
</plist>
PLIST
plutil -lint "$app/Contents/Info.plist"
# Apple chips refuse a program without any signature. This one ("ad hoc") names nobody.
codesign --force --sign - --timestamp=none "$app"
codesign --verify --strict "$app"

install -m 644 README.txt "$folder/README.txt"
install -m 644 LICENSE "$folder/LICENSE.txt"
python3 licenses.py > "$folder/THIRD-PARTY-LICENSES.txt"
find "$folder" -exec touch -t 202601010000 {} +
zip="QTMC-Wallet-$version-macos.zip"
rm -f "$out/$zip"
(cd "$work" && zip -qryX "$out/$zip" "QTMC-Wallet-$version-macos")
cd "$out"
shasum -a 256 "$zip" | tee SHA256SUMS-macos.txt
