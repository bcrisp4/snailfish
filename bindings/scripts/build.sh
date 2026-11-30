#!/usr/bin/env bash
# Build the UniFFI bindings. Run it through `make bindings-python` or
# `make bindings-swift`, from the repo root.
#
# python: the generated module and the host cdylib in bindings/python/build/.
# swift:  the generated Swift sources and Snailfish.xcframework (iOS device,
#         iOS simulator, macOS) in bindings/swift/build/.
#
# Each step writes to a staging directory. The script moves the results into
# the package only after every step succeeds, so a failed build leaves the
# last good package in place.
set -euo pipefail

cd "$(dirname "$0")/../.."
CARGO="mise exec -- cargo"
# cargo can put its output outside ./target (CARGO_TARGET_DIR or
# build.target-dir), so ask cargo where it is.
TARGET_DIR=$($CARGO metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
BINDGEN="$TARGET_DIR/debug/uniffi-bindgen"
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

$CARGO build -p snailfish-uniffi-bindgen
host_lib() {
  $CARGO build -p snailfish-bindings --lib
  case "$(uname -s)" in
    Darwin) echo "$TARGET_DIR/debug/libsnailfish.dylib" ;;
    *) echo "$TARGET_DIR/debug/libsnailfish.so" ;;
  esac
}

case "${1:-}" in
  python)
    lib=$(host_lib)
    $BINDGEN generate --library "$lib" --language python --out-dir "$STAGE"
    cp "$lib" "$STAGE/"
    rm -rf bindings/python/build
    mv "$STAGE" bindings/python/build
    trap - EXIT
    ;;
  swift)
    # xcodebuild needs the full Xcode, not the command line tools.
    export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
    lib=$(host_lib)
    gen="$STAGE/generated"
    mkdir -p "$gen/headers"
    $BINDGEN generate --library "$lib" --language swift --out-dir "$gen"
    # SwiftPM finds the module map only at the top of the Headers directory
    # of each XCFramework slice.
    mv "$gen/snailfishFFI.h" "$gen/headers/"
    cp "$gen/snailfishFFI.modulemap" "$gen/headers/module.modulemap"
    # The C code in the static library (bundled SQLite) must target the same
    # OS versions as Package.swift, or the app link warns that the objects
    # are built for a newer OS than the app.
    export IPHONEOS_DEPLOYMENT_TARGET=26.0 MACOSX_DEPLOYMENT_TARGET=14.0
    args=()
    for t in aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin; do
      $CARGO build -p snailfish-bindings --lib --release --target "$t"
      # An app links this static library into its own image, so each global
      # symbol of the library is global in the app. The bundled SQLite then
      # replaces a part of the system SQLite for the other code in the app,
      # and that code crashes. Link the library into one object file in
      # which only the binding symbols stay global.
      case "$t" in
        aarch64-apple-ios) sdk=iphoneos platform="ios $IPHONEOS_DEPLOYMENT_TARGET" ;;
        aarch64-apple-ios-sim) sdk=iphonesimulator platform="ios-simulator $IPHONEOS_DEPLOYMENT_TARGET" ;;
        aarch64-apple-darwin) sdk=macosx platform="macos $MACOSX_DEPLOYMENT_TARGET" ;;
      esac
      mkdir -p "$STAGE/$t"
      # shellcheck disable=SC2086 # $platform holds two arguments.
      xcrun --sdk "$sdk" ld -r -arch arm64 -platform_version $platform "$(xcrun --sdk "$sdk" --show-sdk-version)" \
        -all_load "$TARGET_DIR/$t/release/libsnailfish.a" \
        -exported_symbol '_uniffi_snailfish_*' -exported_symbol '_ffi_snailfish_*' -o "$STAGE/$t/snailfish.o"
      xcrun libtool -static -o "$STAGE/$t/libsnailfish.a" "$STAGE/$t/snailfish.o"
      if nm -gU "$STAGE/$t/libsnailfish.a" | grep -v -e ' _uniffi_snailfish_' -e ' _ffi_snailfish_' | grep -q ' [A-Z] '; then
        echo "FAIL: libsnailfish.a for $t has a global symbol that is not a binding symbol"
        exit 1
      fi
      args+=(-library "$STAGE/$t/libsnailfish.a" -headers "$gen/headers")
    done
    xcodebuild -create-xcframework "${args[@]}" -output "$STAGE/Snailfish.xcframework"
    # Every step succeeded. Replace the package outputs together. SwiftPM
    # test resources must sit inside the package.
    pkg=bindings/swift
    mkdir -p "$pkg/build" "$pkg/Sources/Snailfish"
    rm -rf "$pkg/build/Snailfish.xcframework" "$pkg/Tests/SnailfishTests/vectors"
    mv "$STAGE/Snailfish.xcframework" "$pkg/build/"
    cp "$gen/snailfish.swift" "$pkg/Sources/Snailfish/Snailfish.swift"
    cp -R vectors "$pkg/Tests/SnailfishTests/vectors"
    ;;
  *)
    echo "usage: $0 python|swift" >&2
    exit 2
    ;;
esac
