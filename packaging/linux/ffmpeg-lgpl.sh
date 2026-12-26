#!/bin/sh
# Builds the FFmpeg the AppImage carries, from the release tarballs, under the LGPL only:
#   packaging/linux/ffmpeg-lgpl.sh FFMPEG_TARBALL SVT_AV1_TARBALL NOOPENH264_TARBALL SOURCES_OUT
# The tarballs are the checked releases (FFMPEG_*, SVT_AV1_* and NOOPENH264_* in the workflow).
# - SVT-AV1 (BSD-3-Clause-Clear) is built first, because the distribution's is too old to make a
#   requested picture a key frame (receivers ask for one after a loss).
# - noopenh264 (LGPL-2.1-or-later, Cisco's BSD headers): OpenH264's interface without an encoder.
#   FFmpeg is built against it, and the AppImage carries it; Cisco's own binary, which the user
#   downloads from Cisco (its patent licence covers only that binary), takes its place at run
#   time (crates/client/src/openh264.rs).
# - FFmpeg: no GPL or non-free part (no x264, no x265): `--enable-gpl` and `--enable-nonfree`
#   stay off and the configuration is checked for it. The other codecs come from the
#   distribution's libraries under BSD-style licences: dav1d, rav1e, libvpx, Opus;
#   VA-API for the GPU. Nothing is detected on its own (`--disable-autodetect`), so a library
#   present in the build system cannot slip in.
# Installs to /usr/local with the licences; copies the tarballs and FFmpeg's configuration to
# SOURCES_OUT, so that every release carries the source of what it ships (LGPL-2.1 §6).
set -eu
ffmpeg=$(realpath "${1:?FFmpeg tarball}")
svt=$(realpath "${2:?SVT-AV1 tarball}")
noop=$(realpath "${3:?noopenh264 tarball}")
out=${4:?sources output directory}
mkdir -p "$out"
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT

# SVT-AV1: the encoder library only (no applications, no tests).
svtsrc=$w/svt
mkdir -p "$svtsrc"
tar -xzf "$svt" -C "$svtsrc" --strip-components=1
cmake -S "$svtsrc" -B "$w/svt-build" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
    -DBUILD_APPS=OFF -DBUILD_TESTING=OFF -DCMAKE_INSTALL_PREFIX=/usr/local \
    -DCMAKE_INSTALL_LIBDIR=lib > "$w/svt-cmake.log" || { tail -20 "$w/svt-cmake.log" >&2; exit 1; }
cmake --build "$w/svt-build" -j "$(nproc)" > "$w/svt-make.log" 2>&1 ||
    { tail -40 "$w/svt-make.log" >&2; exit 1; }
cmake --install "$w/svt-build" > /dev/null
install -Dm644 "$svtsrc/LICENSE.md" /usr/local/share/doc/svt-av1/LICENSE.md
install -Dm644 "$svtsrc/LICENSE-BSD2.md" /usr/local/share/doc/svt-av1/LICENSE-BSD2.md
install -Dm644 "$svtsrc/PATENTS.md" /usr/local/share/doc/svt-av1/PATENTS.md
ldconfig

# noopenh264: the shared library only.
noopsrc=$w/noopenh264
mkdir -p "$noopsrc"
tar -xzf "$noop" -C "$noopsrc" --strip-components=1
meson setup "$w/noop-build" "$noopsrc" --prefix=/usr/local --libdir=lib --buildtype=release \
    --default-library=shared > "$w/noop-meson.log" || { tail -20 "$w/noop-meson.log" >&2; exit 1; }
meson install -C "$w/noop-build" > "$w/noop-install.log" 2>&1 ||
    { tail -40 "$w/noop-install.log" >&2; exit 1; }
install -Dm644 "$noopsrc/COPYING.LGPL-2.1+" /usr/local/share/doc/noopenh264/COPYING.LGPL-2.1+
install -Dm644 "$noopsrc/COPYING.LICENSE" /usr/local/share/doc/noopenh264/COPYING.LICENSE
ldconfig

# FFmpeg against them.
src=$w/ffmpeg
mkdir -p "$src"
tar -xJf "$ffmpeg" -C "$src" --strip-components=1
flags="--prefix=/usr/local --enable-shared --disable-static --enable-pic --disable-programs
--disable-doc --disable-debug --disable-autodetect --enable-libdav1d --enable-libsvtav1
--enable-librav1e --enable-libvpx --enable-libopus --enable-libopenh264 --enable-vaapi
--enable-libdrm"
# shellcheck disable=SC2086
(cd "$src" && PKG_CONFIG_PATH=/usr/local/lib/pkgconfig ./configure $flags > "$w/configure.log")
if ! grep -q '^#define CONFIG_GPL 0$' "$src/config.h" ||
    ! grep -q '^#define CONFIG_NONFREE 0$' "$src/config.h" ||
    ! grep -q '^#define CONFIG_LIBOPENH264_ENCODER 1$' "$src/config_components.h" ||
    ! grep -q '^#define CONFIG_LIBSVTAV1_ENCODER 1$' "$src/config_components.h"; then
    tail -20 "$w/configure.log" >&2
    echo "FFmpeg is not LGPL with OpenH264 and SVT-AV1" >&2
    exit 1
fi
make -C "$src" -j "$(nproc)" > "$w/make.log" 2>&1 || { tail -40 "$w/make.log" >&2; exit 1; }
make -C "$src" install > /dev/null
install -Dm644 "$src/COPYING.LGPLv2.1" /usr/local/share/doc/ffmpeg/COPYING.LGPLv2.1
install -Dm644 "$src/LICENSE.md" /usr/local/share/doc/ffmpeg/LICENSE.md
ldconfig

cp "$ffmpeg" "$svt" "$noop" "$out/"
{
    echo "FFmpeg $(basename "$ffmpeg"), LGPL-2.1-or-later, configured with:"
    echo "$flags" | tr '\n' ' '
    echo
    grep '^License:' "$w/configure.log" || :
    echo "SVT-AV1 $(basename "$svt"), BSD-3-Clause-Clear, built with CMake (Release, shared, no applications)"
    echo "noopenh264 $(basename "$noop"), LGPL-2.1-or-later (headers BSD-2-Clause), built with Meson (release, shared)"
} > "$out/$(basename "$ffmpeg" .tar.xz)-configuration.txt"
