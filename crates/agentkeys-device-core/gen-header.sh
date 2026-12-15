#!/usr/bin/env bash
# Regenerate the public C header from the Rust signatures.
# Use cbindgen 0.27.0 and commit the resulting header with any signature changes.
set -euo pipefail
directory="$(cd "$(dirname "$0")" && pwd)"
header="$directory/include/agentkeys_device.h"
if ! command -v cbindgen >/dev/null 2>&1; then
    echo "Install cbindgen with cargo install cbindgen --version 0.27.0 --locked" >&2
    exit 1
fi
generate_header() {
    cbindgen --quiet --config "$directory/cbindgen.toml" --output "$1" "$directory"
}

if [ "$#" -eq 0 ]; then
    mkdir -p "$directory/include"
    generate_header "$header"
elif [ "$#" -eq 1 ] && [ "$1" = "--check" ]; then
    candidate="$(mktemp)"
    trap 'rm -f "$candidate"' EXIT
    generate_header "$candidate"
    diff -u "$header" "$candidate"
else
    echo "Usage: $0 [--check]" >&2
    exit 2
fi
