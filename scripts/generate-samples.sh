#!/bin/bash
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/tests/samples/generated"
mkdir -p "$OUT"
CC="${CC:-clang}"
failures=0
for target in arm64-apple-macos x86_64-apple-macos; do
  for opt in 0 1 2 3; do
    name="demo_${target%%-*}_O${opt}"
    if "$CC" -target "$target" -O"$opt" -g -o "$OUT/$name" "$ROOT/tests/samples/demo.c"; then
      echo "BUILT $OUT/$name"
      if strip -o "$OUT/${name}_stripped" "$OUT/$name"; then echo "BUILT $OUT/${name}_stripped"; else echo "FAILED strip $name (toolchain unsupported)" >&2; failures=$((failures + 1)); fi
    else
      echo "FAILED target=$target optimization=O$opt; check installed Apple SDK and clang target support" >&2
      failures=$((failures + 1))
    fi
  done
done
[ "$failures" -eq 0 ]
