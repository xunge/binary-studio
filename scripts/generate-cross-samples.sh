#!/bin/bash
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/tests/samples/generated"
mkdir -p "$OUT"
CC="${CC:-clang}"
for arch in x86_64 aarch64; do
  "$CC" -target "$arch-unknown-linux-gnu" -ffreestanding -fno-builtin -O1 -g -c "$ROOT/tests/samples/freestanding.c" -o "$OUT/demo_${arch}.elf.o"
  file "$OUT/demo_${arch}.elf.o"
done
LINKER="${LLD_LINK:-lld-link}"
if command -v "$LINKER" >/dev/null 2>&1; then
  "$CC" -target x86_64-pc-windows-msvc -ffreestanding -fno-builtin -fno-stack-protector -O1 -c "$ROOT/tests/samples/freestanding.c" -o "$OUT/demo_windows.obj"
  "$LINKER" /entry:entry /subsystem:console /nodefaultlib "/out:$OUT/demo_x86_64.exe" "$OUT/demo_windows.obj"
  file "$OUT/demo_x86_64.exe"
else
  echo 'UNAVAILABLE: lld-link is missing; PE executable generation was not performed. ELF outputs above are relocatable objects, not linked executables.' >&2
  # Distinct nonzero status records the missing target, rather than claiming PE success.
  exit 2
fi
