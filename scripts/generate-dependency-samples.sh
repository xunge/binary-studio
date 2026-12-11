#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SOURCE="$ROOT/tests/samples/dependencies"
OUT="${1:-$SOURCE/fixtures}"
OBJECTS="$(mktemp -d)"
trap 'rm -rf "$OBJECTS"' EXIT
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
CC="${CC:-clang}"

for arch in x86_64 aarch64; do
    "$CC" --target="$arch-unknown-linux-gnu" -ffreestanding -fPIC -O2 \
        -c "$SOURCE/library.c" -o "$OBJECTS/library-$arch.o"
    "${LD_LLD:-ld.lld}" -shared -soname libstudio.so.1 --version-script="$SOURCE/exports.map" \
        -o "$OUT/library-$arch.elf" "$OBJECTS/library-$arch.o"
done
"$CC" --target=x86_64-unknown-linux-gnu -ffreestanding -fPIC -O2 \
    -c "$SOURCE/consumer.c" -o "$OBJECTS/consumer-elf.o"
"${LD_LLD:-ld.lld}" -pie -e studio_entry -rpath '$ORIGIN/lib' \
    -o "$OUT/consumer.elf" "$OBJECTS/consumer-elf.o" "$OUT/library-x86_64.elf"
"${LD_LLD:-ld.lld}" -pie -e studio_entry --disable-new-dtags -rpath '$ORIGIN/legacy' \
    -o "$OUT/consumer-rpath.elf" "$OBJECTS/consumer-elf.o" "$OUT/library-x86_64.elf"

"$CC" --target=x86_64-pc-windows-msvc -ffreestanding -O2 \
    -c "$SOURCE/library.c" -o "$OBJECTS/library.obj"
"$CC" --target=x86_64-pc-windows-msvc -ffreestanding -O2 \
    -c "$SOURCE/consumer.c" -o "$OBJECTS/consumer.obj"
"${LLD_LINK:-lld-link}" /dll /noentry /nodefaultlib /timestamp:0 "/def:$SOURCE/exports.def" \
    "/out:$OUT/studio.dll" "/implib:$OBJECTS/studio.lib" "$OBJECTS/library.obj"
"${LLD_LINK:-lld-link}" /entry:studio_entry /subsystem:console /nodefaultlib /timestamp:0 \
    "/out:$OUT/consumer.exe" "$OBJECTS/consumer.obj" "$OBJECTS/studio.lib"

"$CC" --target=arm64-apple-macos11 -ffreestanding -O2 \
    -c "$SOURCE/library.c" -o "$OBJECTS/library-macho.o"
"$CC" --target=arm64-apple-macos11 -ffreestanding -O2 \
    -c "$SOURCE/consumer.c" -o "$OBJECTS/consumer-macho.o"
"${LD64_LLD:-ld64.lld}" -arch arm64 -platform_version macos 11.0 11.0 -dylib \
    -install_name '@rpath/libstudio.dylib' -no_uuid \
    -o "$OUT/libstudio.dylib" "$OBJECTS/library-macho.o"
"${LD64_LLD:-ld64.lld}" -arch arm64 -platform_version macos 11.0 11.0 -dylib \
    -install_name '@rpath/consumer.dylib' -rpath '@loader_path' -no_uuid -fixup_chains \
    -o "$OUT/consumer.dylib" "$OBJECTS/consumer-macho.o" "$OUT/libstudio.dylib"

file "$OUT"/*
