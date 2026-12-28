#!/bin/sh
# FFmpeg for Windows under the LGPL only, built with the Microsoft C compiler (MSVC) in an MSYS2
# shell: shared libraries (the DLLs and their import libraries) with FFmpeg's own decoders,
# OpenH264's interface for H.264 (noopenh264, the stand-in without an encoder that the AppImage
# carries too; Cisco's DLL takes its place on the user's request), libopus for Opus, Media
# Foundation, Direct3D 11 video and DirectShow (parts of Windows; FFmpeg's Media Foundation
# encoders need Direct3D 11 to build), and nothing found by chance (`--disable-autodetect`). The
# same release tarball and the same checks as the AppImage's FFmpeg
# (packaging/linux/ffmpeg-lgpl.sh): configure must report neither GPL nor nonfree parts, else
# the build stops. Every DLL carries the C runtime statically (`/MT`), as the program does, so
# none needs the Visual C++ redistributable; the build stops when one names it.
#
# Run from an MSYS2 shell that inherits a Visual Studio developer environment (cl.exe, link.exe
# and the Windows SDK on PATH, INCLUDE and LIB), with make, diffutils, pkgconf and nasm, and
# Meson (packaging/windows/build-requirements.txt).
#
#   sh packaging/windows/ffmpeg-lgpl.sh FFMPEG.tar.xz OPUS.tar.gz NOOPENH264.tar.gz PREFIX SOURCES_DIR
#
# PREFIX receives bin/ (DLLs), lib/ (import libraries), include/ and share/doc/ (the
# licences); SOURCES_DIR the three tarballs and the configuration, for the release (LGPL: the
# corresponding source).
set -eu

ffmpeg=$(realpath "${1:?FFmpeg tarball}")
opus=$(realpath "${2:?libopus tarball}")
noop=$(realpath "${3:?noopenh264 tarball}")
prefix=${4:?install prefix}
out=${5:?sources output directory}
mkdir -p "$prefix" "$out"
prefix=$(realpath "$prefix")
# The Windows form of the prefix (C:/...), for the compiler and CMake.
wprefix=$(cygpath -m "$prefix")
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT

# MSYS2 has its own link.exe (coreutils' `link`): the compiler's directory comes first, so that
# `link` is Microsoft's linker.
cldir=$(dirname "$(command -v cl)")
export PATH="$cldir:$PATH"
command -v link | grep -qi "msvc\|visual studio" || { echo "link.exe is not MSVC's" >&2; exit 1; }

# libopus (BSD-3-Clause) with CMake and MSVC: a shared library and its pkg-config file, with the
# static C runtime (libopus's own switch, which sets it over any given from outside).
opussrc=$w/opus
mkdir -p "$opussrc"
tar -xzf "$opus" -C "$opussrc" --strip-components=1
cmake -S "$opussrc" -B "$w/opus-build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DOPUS_STATIC_RUNTIME=ON \
    -DBUILD_SHARED_LIBS=ON -DOPUS_BUILD_PROGRAMS=OFF -DOPUS_BUILD_TESTING=OFF \
    -DCMAKE_INSTALL_PREFIX="$wprefix" > "$w/opus-cmake.log" ||
    { tail -20 "$w/opus-cmake.log" >&2; exit 1; }
cmake --build "$w/opus-build" > "$w/opus-make.log" 2>&1 || { tail -40 "$w/opus-make.log" >&2; exit 1; }
cmake --install "$w/opus-build" > /dev/null
install -Dm644 "$opussrc/COPYING" "$prefix/share/doc/opus/COPYING"

# noopenh264 (LGPL-2.1-or-later, headers BSD-2-Clause) with Meson and MSVC. noopenh264 marks no
# export for Windows, so Meson's own DLL exports nothing: the DLL is linked here from its static
# library with the module definition file beside this script, which names exactly the functions
# of Cisco's DLL – openh264-8.dll (the name Cisco's DLL is saved under) and its import library.
# CC and CXX are named, so Meson takes MSVC without a compiler cache the runner may have.
def=$(cygpath -m "$(dirname "$(realpath "$0")")/openh264.def")
noopsrc=$w/noopenh264
mkdir -p "$noopsrc"
tar -xzf "$noop" -C "$noopsrc" --strip-components=1
CC=cl CXX=cl meson setup "$w/noop-build" "$noopsrc" --prefix="$wprefix" --libdir=lib \
    --buildtype=release --default-library=static -Db_vscrt=mt --backend=ninja \
    > "$w/noop-meson.log" ||
    { tail -20 "$w/noop-meson.log" >&2; exit 1; }
meson compile -C "$w/noop-build" > "$w/noop-build.log" 2>&1 ||
    { tail -40 "$w/noop-build.log" >&2; exit 1; }
mkdir -p "$prefix/bin" "$prefix/lib/pkgconfig" "$prefix/include/wels"
link -nologo -dll -def:"$def" -out:"$wprefix/bin/openh264-8.dll" \
    -implib:"$wprefix/lib/openh264.lib" "$(cygpath -m "$w/noop-build/libopenh264.a")" \
    > "$w/noop-link.log" 2>&1 || { tail -20 "$w/noop-link.log" >&2; exit 1; }
cp "$noopsrc"/codec/api/wels/*.h "$prefix/include/wels/"
cp "$w/noop-build/openh264.pc" "$prefix/lib/pkgconfig/"
install -Dm644 "$noopsrc/COPYING.LGPL-2.1+" "$prefix/share/doc/noopenh264/COPYING.LGPL-2.1+"
install -Dm644 "$noopsrc/COPYING.LICENSE" "$prefix/share/doc/noopenh264/COPYING.LICENSE"

src=$w/ffmpeg
mkdir -p "$src"
tar -xJf "$ffmpeg" -C "$src" --strip-components=1
flags="--toolchain=msvc --arch=x86_64 --target-os=win64 --prefix=$wprefix --enable-shared
--disable-static --disable-programs --disable-doc --disable-debug --disable-autodetect
--enable-w32threads --enable-libopus --enable-libopenh264 --enable-mediafoundation --enable-d3d11va
--extra-cflags=-MT"
# shellcheck disable=SC2086 # the flags are split on purpose
(cd "$src" && PKG_CONFIG_PATH="$prefix/lib/pkgconfig" ./configure $flags > "$w/configure.log") ||
    { tail -30 "$w/configure.log" >&2; tail -30 "$src/ffbuild/config.log" >&2; exit 1; }
if ! grep -q '^#define CONFIG_GPL 0$' "$src/config.h" ||
    ! grep -q '^#define CONFIG_NONFREE 0$' "$src/config.h" ||
    ! grep -q '^#define CONFIG_LIBOPUS_ENCODER 1$' "$src/config_components.h" ||
    ! grep -q '^#define CONFIG_LIBOPENH264_ENCODER 1$' "$src/config_components.h" ||
    ! grep -q '^#define CONFIG_H264_DECODER 1$' "$src/config_components.h" ||
    ! grep -q '^#define CONFIG_DSHOW_INDEV 1$' "$src/config_components.h"; then
    tail -20 "$w/configure.log" >&2
    echo "FFmpeg is not LGPL with libopus, OpenH264, the H.264 decoder and DirectShow" >&2
    exit 1
fi
make -C "$src" -j "$(nproc)" > "$w/make.log" 2>&1 || { tail -40 "$w/make.log" >&2; exit 1; }
make -C "$src" install > /dev/null
# FFmpeg's MSVC build installs the import libraries beside the DLLs; the linker looks in lib/.
mv "$prefix"/bin/*.lib "$prefix/lib/"
# No DLL may need the Visual C++ runtime or the C runtime as DLLs (only Windows' own libraries).
for dll in "$prefix"/bin/*.dll; do
    deps=$(dumpbin -nologo -dependents "$(cygpath -m "$dll")" | tr -d '\r')
    if echo "$deps" | grep -qiE 'vcruntime|msvcp|ucrtbase|api-ms-win-crt'; then
        echo "$deps" >&2
        echo "$(basename "$dll") needs the C runtime as a DLL" >&2
        exit 1
    fi
done
install -Dm644 "$src/COPYING.LGPLv2.1" "$prefix/share/doc/ffmpeg/COPYING.LGPLv2.1"
install -Dm644 "$src/LICENSE.md" "$prefix/share/doc/ffmpeg/LICENSE.md"

cp "$ffmpeg" "$opus" "$noop" "$out/"
{
    echo "FFmpeg $(basename "$ffmpeg"), LGPL-2.1-or-later, built with MSVC, configured with:"
    echo "$flags" | sed "s|$wprefix|PREFIX|" | tr '\n' ' '
    echo
    grep '^License:' "$w/configure.log" || :
    echo "libopus $(basename "$opus"), BSD-3-Clause, built with CMake and MSVC" \
        "(Release, shared, static C runtime)"
    echo "noopenh264 $(basename "$noop"), LGPL-2.1-or-later (headers BSD-2-Clause), built with Meson and MSVC (release, static), linked as a DLL with the exports of Cisco's"
} > "$out/$(basename "$ffmpeg" .tar.xz)-windows-configuration.txt"
