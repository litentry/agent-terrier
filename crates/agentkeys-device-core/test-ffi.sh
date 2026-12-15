#!/usr/bin/env bash
# Link the standalone Rust static library to the public C smoke test.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
HEADER_DIR="$HERE/include"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT

echo "==> building host staticlib (--features freestanding, panic=abort)"
CARGO_TARGET_DIR="$OUT/target" cargo rustc --locked --manifest-path "$HERE/Cargo.toml" \
    --features freestanding --crate-type staticlib --release -- -Cpanic=abort
LIB="$OUT/target/release/libagentkeys_device_core.a"
[ -f "$LIB" ] || { echo "staticlib not produced at $LIB" >&2; exit 1; }

echo "==> compiling + linking the C smoke harness"
CC="${CC:-cc}"
# Rust staticlibs need the system libs they pull in (pthread/dl/m on Linux);
# macOS resolves them via libSystem automatically.
EXTRA_LIBS=""
case "$(uname -s)" in
    Linux) EXTRA_LIBS="-lpthread -ldl -lm" ;;
esac
"$CC" "$HERE/ctest/ffi_smoke.c" -I "$HEADER_DIR" "$LIB" $EXTRA_LIBS -o "$OUT/ffi_smoke"

echo "==> running"
"$OUT/ffi_smoke"
