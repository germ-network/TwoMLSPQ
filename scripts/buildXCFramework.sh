#!/usr/bin/env bash
#
# Static xcframework build. Packages the Rust staticlib (which also embeds the Swift
# CryptoKit bridge) as static `.framework` bundles: device (arm64 + arm64e), simulator
# (arm64 + x86_64) and macOS (arm64).
#
# Framework packaging (rather than `-library … -headers …`) keeps the clang
# `module.modulemap` INSIDE the framework (`two_mls_pqFFI.framework/Modules/`). A library
# xcframework dumps it into the shared build `include/` dir, where it collides with any
# other xcframework that does the same ("Multiple commands produce …/include/module.modulemap").
#
# Static means the app and each extension that imports TwoMLSPQ link their own copy of the
# Rust code, and that no other Rust staticlib may be linked into the same binary (Rust std's
# symbols, e.g. `_rust_eh_personality`, would collide).
#
# The framework + clang module is named `two_mls_pqFFI` (matches the generated Swift's
# `import two_mls_pqFFI`); the xcframework wrapper is `TwoMLSPQ.xcframework`.
set -euo pipefail

# Repo root (this script lives in scripts/) and the Rust workspace subdir. cargo/rustup run
# from the workspace so its .cargo/config.toml + rust-toolchain.toml + target/ all resolve;
# the binding + xcframework OUTPUTS stay at the repo root where the Swift package consumes them.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKSPACE="$ROOT/rust"

CARGO="$(command -v cargo)"
RUSTUP="$(command -v rustup)"
CRATE="two-mls-pq"
LIB_NAME="libtwo_mls_pq"              # cargo output: <LIB_NAME>.a (+ .dylib, used for bindgen)
MODULE="two_mls_pqFFI"               # framework + clang module name
FRAMEWORK="TwoMLSPQ"                 # xcframework name
BINDINGS_DIR="$ROOT/bindings"
BUILD_DIR="$ROOT/buildIos"
FW_DIR="$BUILD_DIR/frameworks"

# arm64e is a tier-3 target with no prebuilt std, so it alone builds with a pinned nightly
# and -Zbuild-std. Everything else uses rust/rust-toolchain.toml (stable).
NIGHTLY="nightly-2026-12-16"
ARM64E_TARGET="arm64e-apple-ios"

# `cargo rustc --crate-type` drops the manifest's `rlib`: with an rlib among the outputs,
# rustc embeds LLVM bitcode in the staticlib and keeps every upstream object beside the LTO
# result, which made each slice ~50 MB.
BUILD_FLAGS=(--release --package "$CRATE" --no-default-features --features cryptokit
    --crate-type staticlib,cdylib)

# Stable cross-compile targets: iOS sim (arm64), iOS device, iOS sim (x86_64 — Xcode Cloud),
# macOS. Shared by rustup target-add and the per-target bridge purge below.
TARGETS=(aarch64-apple-ios-sim aarch64-apple-ios x86_64-apple-ios aarch64-apple-darwin)

# Swift build-system shim. mls-rs-crypto-cryptokit's build.rs runs a bare `swift build`
# and then links libcryptokit-bridge.a from the legacy SwiftPM layout
# (.build/<unversioned-triple>/<profile>/). Xcode 16.3+/Swift 6.4 changed the default
# engine to "swiftbuild", which instead emits to .build/out/Products/<Config>/ — so the
# link fails with `could not find native static library cryptokit-bridge`. We can't pass
# flags into that nested invocation, so shim `swift build` to force the legacy "native"
# engine, restoring the path build.rs expects. (native is deprecated but still present;
# this is a stopgap until the crate's build.rs learns the new layout.)
SHIM_DIR="$(mktemp -d)"
trap 'rm -rf "$SHIM_DIR"' EXIT
REAL_SWIFT="$(xcrun -f swift)"
cat > "$SHIM_DIR/swift" <<SHIM
#!/usr/bin/env bash
if [ "\${1:-}" = "build" ]; then
    shift
    exec "$REAL_SWIFT" build --build-system native "\$@"
fi
exec "$REAL_SWIFT" "\$@"
SHIM
chmod +x "$SHIM_DIR/swift"
export PATH="$SHIM_DIR:$PATH"

# From here, run inside the Rust workspace so cargo/rustup discover rust/.cargo/config.toml,
# rust/rust-toolchain.toml, and rust/target/. The `target/…` paths below resolve to
# rust/target relative to this cwd, while BINDINGS_DIR/BUILD_DIR stay absolute at the repo
# root, so the generated bindings and xcframework land where the Swift package consumes them.
cd "$WORKSPACE"

"$RUSTUP" target add "${TARGETS[@]}" || true
"$RUSTUP" toolchain install "$NIGHTLY" --profile minimal --component rust-src

# Clean intermediates only. The published artifacts ($FRAMEWORK.xcframework + .zip)
# are NOT removed here: downstream consumes buildIos/TwoMLSPQ.xcframework directly
# (AbstractTwoMLS's LOCAL DEV path), so the old artifact must survive a failed build.
# New output is staged and swapped in atomically at the end.
STAGE_DIR="$BUILD_DIR/.stage"
rm -rf "$FW_DIR" "$STAGE_DIR" || true
mkdir -p "$BUILD_DIR" "$FW_DIR" "$STAGE_DIR"

# Purge stale CryptoKit-bridge builds. A host `cargo test --features cryptokit` (or any
# host build) leaves macOS-target Swift objects in the bridge's SwiftPM cache, and cargo's
# fingerprinting does not notice — a later iOS cross-build then embeds macOS objects into
# mls-rs-crypto-cryptokit's rlib and fails at link with
# "building for 'iOS-simulator', but linking in object file built for 'macOS'".
# Dropping the bridge cache and the crate's build artifacts forces a correct per-target
# rebuild (costs seconds per target).
#
# CAUTION: ~/.cargo/git/checkouts is machine-global shared state. This purge is safe for a
# single serial dev/release build, but it is NOT concurrency-safe: a parallel build in
# another worktree — or a CI job on a shared runner — against the same mls-rs rev can race
# it (one job deletes the bridge cache mid-compile of another). Do not run this script in
# parallel with another cryptokit build on the same machine.
purged=0
for bridge in "$HOME"/.cargo/git/checkouts/mls-rs-*/*/mls-rs-crypto-cryptokit/cryptokit-bridge/.build; do
    [ -d "$bridge" ] || continue
    echo "purge: removing stale bridge cache $bridge"
    rm -rf "$bridge"
    purged=$((purged + 1))
done
if [ "$purged" -eq 0 ]; then
    echo "purge: WARNING — no cryptokit-bridge .build cache matched the glob; the mls-rs" \
         "dependency layout may have changed and this purge is now a no-op" >&2
fi
# `|| true` so a clean failure can't abort the build, but stderr is left visible: a broken
# package spec (e.g. after a crate rename) now surfaces instead of being swallowed.
for triple in "${TARGETS[@]}"; do
    echo "purge: cargo clean mls-rs-crypto-cryptokit ($triple)"
    "$CARGO" clean -p mls-rs-crypto-cryptokit --release --target "$triple" || true
done
echo "purge: cargo clean mls-rs-crypto-cryptokit ($ARM64E_TARGET)"
"$CARGO" "+$NIGHTLY" clean -p mls-rs-crypto-cryptokit --release --target "$ARM64E_TARGET" || true

# Release builds. Each produces both the staticlib (packaged) and the cdylib (bindgen input).
"$CARGO" rustc "${BUILD_FLAGS[@]}" --target=aarch64-apple-ios-sim
IPHONEOS_DEPLOYMENT_TARGET=17.0 "$CARGO" rustc "${BUILD_FLAGS[@]}" --target=aarch64-apple-ios
IPHONEOS_DEPLOYMENT_TARGET=17.0 "$CARGO" "+$NIGHTLY" rustc -Zbuild-std=std,panic_abort \
    "${BUILD_FLAGS[@]}" --target="$ARM64E_TARGET"
"$CARGO" rustc "${BUILD_FLAGS[@]}" --target=x86_64-apple-ios  # Xcode Cloud may run x86_64
MACOSX_DEPLOYMENT_TARGET=15.0   "$CARGO" rustc "${BUILD_FLAGS[@]}" --target=aarch64-apple-darwin

# Generate Swift bindings from the device dylib
"$CARGO" run -p uniffi-bindgen --bin uniffi-bindgen \
    generate --library "target/aarch64-apple-ios/release/${LIB_NAME}.dylib" \
    --language swift \
    --out-dir "$BINDINGS_DIR"

# framework-scoped module map — lives inside each framework's Modules/, never include/.
MODMAP="framework module ${MODULE} {
    header \"${MODULE}.h\"
    export *
}"

# $1 = MinimumOSVersion, $2 = platform (CFBundleSupportedPlatforms)
make_plist() {
cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleDevelopmentRegion</key><string>en</string>
<key>CFBundleExecutable</key><string>${MODULE}</string>
<key>CFBundleIdentifier</key><string>network.germ.${FRAMEWORK}</string>
<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
<key>CFBundleName</key><string>${MODULE}</string>
<key>CFBundlePackageType</key><string>FMWK</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>MinimumOSVersion</key><string>${1}</string>
<key>CFBundleSupportedPlatforms</key><array><string>${2}</string></array>
</dict></plist>
EOF
}

# The profile's `strip = "symbols"` is a link step a staticlib never has, so drop the debug
# info (mostly std's) here. ZERO_AR_DATE keeps the rewritten archive byte-reproducible.
#   $1 triple  ->  prints the stripped archive's path
slim() {
  local out="$FW_DIR/slim/$1/${LIB_NAME}.a"
  mkdir -p "$(dirname "$out")"
  ZERO_AR_DATE=1 xcrun strip -S -o "$out" "target/$1/release/${LIB_NAME}.a"
  printf '%s\n' "$out"
}

# Flat static framework (iOS device / simulator).  $1 lib  $2 dest-parent  $3 minOS  $4 platform
flat_fw() {
  local lib="$1" dir="$2/${MODULE}.framework"
  mkdir -p "$dir/Headers" "$dir/Modules"
  cp "$lib" "$dir/${MODULE}"
  cp "$BINDINGS_DIR/${MODULE}.h" "$dir/Headers/"
  printf '%s\n' "$MODMAP" > "$dir/Modules/module.modulemap"
  make_plist "$3" "$4" > "$dir/Info.plist"
}

# Versioned static framework (macOS).  $1 lib  $2 dest-parent
versioned_fw() {
  local lib="$1" base="$2/${MODULE}.framework" V="$2/${MODULE}.framework/Versions/A"
  mkdir -p "$V/Headers" "$V/Modules" "$V/Resources"
  cp "$lib" "$V/${MODULE}"
  cp "$BINDINGS_DIR/${MODULE}.h" "$V/Headers/"
  printf '%s\n' "$MODMAP" > "$V/Modules/module.modulemap"
  make_plist "15.0" "MacOSX" > "$V/Resources/Info.plist"
  ln -sf A "$base/Versions/Current"
  ln -sf "Versions/Current/${MODULE}" "$base/${MODULE}"
  ln -sf Versions/Current/Headers "$base/Headers"
  ln -sf Versions/Current/Modules "$base/Modules"
  ln -sf Versions/Current/Resources "$base/Resources"
}

# iOS device (lipo arm64 + arm64e)
mkdir -p "$FW_DIR/ios-build"
lipo -create -output "$FW_DIR/ios-build/${LIB_NAME}.a" \
    "$(slim aarch64-apple-ios)" "$(slim "$ARM64E_TARGET")"
flat_fw "$FW_DIR/ios-build/${LIB_NAME}.a" "$FW_DIR/ios" "17.0" "iPhoneOS"

# iOS simulator (lipo arm64 + x86_64 — Xcode Cloud may run x86_64)
mkdir -p "$FW_DIR/sim-build"
lipo -create -output "$FW_DIR/sim-build/${LIB_NAME}.a" \
    "$(slim aarch64-apple-ios-sim)" "$(slim x86_64-apple-ios)"
flat_fw "$FW_DIR/sim-build/${LIB_NAME}.a" "$FW_DIR/sim" "17.0" "iPhoneSimulator"

# macOS
versioned_fw "$(slim aarch64-apple-darwin)" "$FW_DIR/macos"

# Assemble + zip in the staging dir, then swap into place only on success, so a
# failed run never destroys the previously published artifact.
xcodebuild -create-xcframework \
    -framework "$FW_DIR/ios/${MODULE}.framework" \
    -framework "$FW_DIR/sim/${MODULE}.framework" \
    -framework "$FW_DIR/macos/${MODULE}.framework" \
    -output "$STAGE_DIR/$FRAMEWORK.xcframework"

# DETERMINISTIC ARCHIVE (trial — see release-artifacts.yml's "Reuse the published
# binary" step). Identical inputs must produce a byte-identical zip, so the checksum
# becomes the binary's true identity: a release that changed only Swift recomputes the
# checksum it already pins, and the workflow can then reuse the published asset instead
# of republishing an unchanged binary under a new url. Three sources of noise:
#
#   * mtimes      — the zip central directory stores them, and a rebuild's files are
#                   always freshly stamped. Normalized to a fixed epoch (1980-01-01, the
#                   earliest the zip format can represent).
#   * entry order — directory walk order is not guaranteed stable, so enumerate with
#                   `find | sort` and feed the list via `-@` rather than recursing.
#   * extra attrs — `-X` drops uid/gid and Finder metadata.
#
# This makes the ARCHIVE step deterministic. Whether the whole build is depends on the
# compiler output too (the libraries embed absolute source paths for panic locations, which
# are stable within a CI runner but differ from a dev machine). That is fine: the reuse decision compares checksums, so residual
# nondeterminism costs a redundant publish, never a wrong one. -y still preserves the macOS
# versioned framework's symlinks (Versions/Current, etc.) instead of dereferencing them into
# duplicated content.
(
    cd "$STAGE_DIR"
    find "$FRAMEWORK.xcframework" -exec touch -h -t 198001010000 {} +
    find "$FRAMEWORK.xcframework" | sort | zip -qXy "$FRAMEWORK.xcframework.zip" -@
)

rm -rf "$BUILD_DIR/$FRAMEWORK.xcframework" "$BUILD_DIR/$FRAMEWORK.xcframework.zip"
mv "$STAGE_DIR/$FRAMEWORK.xcframework" "$BUILD_DIR/$FRAMEWORK.xcframework"
mv "$STAGE_DIR/$FRAMEWORK.xcframework.zip" "$BUILD_DIR/$FRAMEWORK.xcframework.zip"

# Checksum before cleanup: the release recipe needs this line's output, so it must not be
# gated behind stage teardown. `rm -rf` (not `rmdir`) so a stray file — e.g. a Finder
# .DS_Store — in the stage dir can't fail the run after the artifact is already published.
swift package compute-checksum "$BUILD_DIR/$FRAMEWORK.xcframework.zip"
rm -rf "$STAGE_DIR"
