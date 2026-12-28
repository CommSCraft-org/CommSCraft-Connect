#!/bin/sh
# FFmpeg for Windows under the LGPL only, built with the Microsoft C compiler (MSVC) in an MSYS2
# shell: shared libraries (the DLLs and their import libraries) with FFmpeg's own decoders,
# libopus for Opus, Media Foundation, Direct3D 11 video and DirectShow (parts of Windows; FFmpeg's
# Media Foundation encoders need Direct3D 11 to build), and nothing found
# by chance (`--disable-autodetect`). The same release tarball and the same checks as the
# AppImage's FFmpeg (packaging/linux/ffmpeg-lgpl.sh): configure must report neither GPL nor
# nonfree parts, else the build stops.
#
# Run from an MSYS2 shell that inherits a Visual Studio developer environment (cl.exe, link.exe
# and the Windows SDK on PATH, INCLUDE and LIB), with make, diffutils, pkgconf and nasm.
#
#   sh packaging/windows/ffmpeg-lgpl.sh FFMPEG.tar.xz OPUS.tar.gz PREFIX SOURCES_DIR
#
# PREFIX receives bin/ (DLLs), lib/ (import libraries), include/ and share/doc/ (the
# licences); SOURCES_DIR the two tarballs and the configuration, for the release (LGPL: the
# corresponding source).
set -eu

ffmpeg=$(realpath "${1:?FFmpeg tarball}")
opus=$(realpath "${2:?libopus tarball}")
prefix=${3:?install prefix}
out=${4:?sources output directory}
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

# libopus (BSD-3-Clause) with CMake and MSVC: a shared library and its pkg-config file.
opussrc=$w/opus
mkdir -p "$opussrc"
tar -xzf "$opus" -C "$opussrc" --strip-components=1
cmake -S "$opussrc" -B "$w/opus-build" -G "NMake Makefiles" -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=ON -DOPUS_BUILD_PROGRAMS=OFF -DOPUS_BUILD_TESTING=OFF \
    -DCMAKE_INSTALL_PREFIX="$wprefix" > "$w/opus-cmake.log" ||
    { tail -20 "$w/opus-cmake.log" >&2; exit 1; }
cmake --build "$w/opus-build" > "$w/opus-make.log" 2>&1 || { tail -40 "$w/opus-make.log" >&2; exit 1; }
cmake --install "$w/opus-build" > /dev/null
install -Dm644 "$opussrc/COPYING" "$prefix/share/doc/opus/COPYING"

src=$w/ffmpeg
mkdir -p "$src"
tar -xJf "$ffmpeg" -C "$src" --strip-components=1
flags="--toolchain=msvc --arch=x86_64 --target-os=win64 --prefix=$wprefix --enable-shared
--disable-static --disable-programs --disable-doc --disable-debug --disable-autodetect
--enable-w32threads --enable-libopus --enable-mediafoundation --enable-d3d11va"
# shellcheck disable=SC2086 # the flags are split on purpose
(cd "$src" && PKG_CONFIG_PATH="$prefix/lib/pkgconfig" ./configure $flags > "$w/configure.log") ||
    { tail -30 "$w/configure.log" >&2; tail -30 "$src/ffbuild/config.log" >&2; exit 1; }
if ! grep -q '^#define CONFIG_GPL 0$' "$src/config.h" ||
    ! grep -q '^#define CONFIG_NONFREE 0$' "$src/config.h" ||
    ! grep -q '^#define CONFIG_LIBOPUS_ENCODER 1$' "$src/config_components.h" ||
    ! grep -q '^#define CONFIG_H264_DECODER 1$' "$src/config_components.h" ||
    ! grep -q '^#define CONFIG_DSHOW_INDEV 1$' "$src/config_components.h"; then
    tail -20 "$w/configure.log" >&2
    echo "FFmpeg is not LGPL with libopus, the H.264 decoder and DirectShow" >&2
    exit 1
fi
make -C "$src" -j "$(nproc)" > "$w/make.log" 2>&1 || { tail -40 "$w/make.log" >&2; exit 1; }
make -C "$src" install > /dev/null
# FFmpeg's MSVC build installs the import libraries beside the DLLs; the linker looks in lib/.
mv "$prefix"/bin/*.lib "$prefix/lib/"
install -Dm644 "$src/COPYING.LGPLv2.1" "$prefix/share/doc/ffmpeg/COPYING.LGPLv2.1"
install -Dm644 "$src/LICENSE.md" "$prefix/share/doc/ffmpeg/LICENSE.md"

cp "$ffmpeg" "$opus" "$out/"
{
    echo "FFmpeg $(basename "$ffmpeg"), LGPL-2.1-or-later, built with MSVC, configured with:"
    echo "$flags" | sed "s|$wprefix|PREFIX|" | tr '\n' ' '
    echo
    grep '^License:' "$w/configure.log" || :
    echo "libopus $(basename "$opus"), BSD-3-Clause, built with CMake and MSVC (Release, shared)"
} > "$out/$(basename "$ffmpeg" .tar.xz)-windows-configuration.txt"
