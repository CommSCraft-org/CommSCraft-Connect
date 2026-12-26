#!/bin/sh
# Builds the AppImage from the staged files, on the Ubuntu 24.04 base it supports from there on
# (glibc 2.39: Ubuntu 24.04 and later, Debian 13, Fedora 40 and later, the rolling releases):
#   packaging/linux/appimage.sh VERSION OUT_DIR APPIMAGETOOL RUNTIME
# APPIMAGETOOL and RUNTIME are the pinned, checksum-verified appimagetool and type2 runtime.
#
# What the AppImage carries and what it takes from the system:
# - carried: the libraries the binaries name that the systems differ in or may lack – FFmpeg
#   (built under the LGPL only by ffmpeg-lgpl.sh, no GPL part, with SVT-AV1 built alongside) and
#   its codec libraries –, found
#   with ldd and copied with their package versions listed in
#   usr/share/doc/commscraft-connect/bundled-libraries.txt;
# - from the system: the C and C++ runtime, everything bound to the system's drivers and
#   services (EGL/GL, DRM, VA-API, VDPAU, Wayland, X11, xkbcommon, ALSA and PipeWire with their
#   plugins, D-Bus, Fontconfig and FreeType with the system's configuration, Kerberos with
#   krb5.conf), so that the AppImage uses the host's drivers, sound server and security
#   updates for them.
# The binaries and the carried libraries find each other by RUNPATH ($ORIGIN), never by
# LD_LIBRARY_PATH, which programs started from the client (the browser for a sign-in, a file
# manager) would inherit. Update information for zsync (AppImageUpdate and the updaters built
# on it) names the latest GitHub release.
# $ORIGIN is for the dynamic loader, not the shell.
# shellcheck disable=SC1091,SC2016
set -eu
version=${1:?version}
out=${2:?output directory}
appimagetool=${3:?appimagetool}
runtime=${4:?runtime}
root=$(cd "$(dirname "$0")/../.." && pwd)
id=io.github.CommSCraft_org.Connect
arch=$(uname -m)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
app="$work/AppDir"
sh "$root/packaging/linux/stage.sh" "$app"
lib="$app/usr/lib"
mkdir -p "$lib" "$out"

# Libraries taken from the system (sonames, as shell patterns). Keep in step with the packages
# appimage-test.sh installs on the test systems.
host() {
    case "$1" in
    linux-vdso.so* | ld-linux*.so* | libc.so* | libm.so* | libdl.so* | libpthread.so* | \
        librt.so* | libresolv.so* | libutil.so* | libgcc_s.so* | libstdc++.so* | \
        libGL*.so* | libEGL.so* | libOpenGL.so* | libgbm.so* | libdrm*.so* | libva*.so* | \
        libvdpau.so* | libOpenCL.so* | libvulkan.so* | libnvidia*.so* | libcuda.so* | \
        libwayland-*.so* | libxkbcommon*.so* | libX*.so* | libxcb*.so* | libxshmfence.so* | \
        libasound.so* | libpipewire-*.so* | libpulse*.so* | libjack.so* | \
        libdbus-1.so* | libsystemd.so* | libudev.so* | libfontconfig.so* | libfreetype.so* | \
        libexpat.so* | libz.so* | libgssapi_krb5.so* | libkrb5*.so* | libk5crypto.so* | \
        libcom_err.so* | libkeyutils.so* | libselinux.so* | libpcre2-8.so*) return 0 ;;
    esac
    return 1
}

# The libraries carried: what the binaries need (DT_NEEDED), and what a carried library needs in
# turn, unless the system provides it; what a system library needs stays the system's. ldd gives
# the path of every soname in the tree.
ldd "$app/usr/bin/commscraft-connect" "$app/usr/bin/commscraft-connect-cli" > "$work/ldd"
grep -q 'not found' "$work/ldd" && { grep 'not found' "$work/ldd" >&2; exit 1; }
awk '$2 == "=>" && $3 ~ /^\// { print $1 " " $3 }' "$work/ldd" | sort -u > "$work/paths"
needed() { readelf -d "$1" | sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p'; }
: > "$work/carried"
queue="$app/usr/bin/commscraft-connect $app/usr/bin/commscraft-connect-cli"
while [ -n "$queue" ]; do
    next=
    for f in $queue; do
        for name in $(needed "$f"); do
            host "$name" && continue
            [ -e "$lib/$name" ] && continue
            case "$name" in
            libx264.so* | libx265.so* | libpostproc.so*)
                echo "a GPL library would be carried: $name" >&2
                exit 1 ;;
            libopenh264.so*)
                # Only the stand-in, never an OpenH264 with an encoder (patent licence).
                case "$(awk -v n="$name" '$1 == n { print $2; exit }' "$work/paths")" in
                /usr/local/*) ;;
                *) echo "an OpenH264 other than the stand-in would be carried" >&2; exit 1 ;;
                esac ;;
            esac
            path=$(awk -v n="$name" '$1 == n { print $2; exit }' "$work/paths")
            [ -n "$path" ] || { echo "no path for $name" >&2; exit 1; }
            cp -L "$path" "$lib/$name"
            chmod 0755 "$lib/$name"
            echo "$name $path" >> "$work/carried"
            next="$next $lib/$name"
        done
    done
    queue=$next
done

# RUNPATH: the binaries look in ../lib, the carried libraries next to themselves.
for b in "$app/usr/bin/commscraft-connect" "$app/usr/bin/commscraft-connect-cli"; do
    patchelf --set-rpath '$ORIGIN/../lib' "$b"
done
for l in "$lib"/*.so*; do
    patchelf --set-rpath '$ORIGIN' "$l"
    strip --strip-unneeded "$l"
done

# Which package and version each carried library came from (for scanners and the release
# notes), and each package's copyright and licence file (the BSD-style licences ask for it).
licences="$app/usr/share/doc/commscraft-connect/licences"
mkdir -p "$licences/ffmpeg" "$licences/svt-av1" "$licences/noopenh264"
cp /usr/local/share/doc/ffmpeg/COPYING.LGPLv2.1 /usr/local/share/doc/ffmpeg/LICENSE.md "$licences/ffmpeg/"
cp /usr/local/share/doc/svt-av1/*.md "$licences/svt-av1/"
cp /usr/local/share/doc/noopenh264/* "$licences/noopenh264/"
{
    echo "Libraries carried in the CommSCraft Connect $version AppImage (built on $(. /etc/os-release && echo "$PRETTY_NAME")):"
    sort "$work/carried" | while read -r name path; do
        case "$path" in
        /usr/local/*/libSvtAv1Enc.so*)
            # Built for the AppImage with FFmpeg (packaging/linux/ffmpeg-lgpl.sh).
            echo "$name svt-av1 ${SVT_AV1_VERSION:?SVT_AV1_VERSION} (built from source, BSD-3-Clause-Clear)"
            continue ;;
        /usr/local/*/libopenh264.so*)
            echo "$name noopenh264 ${NOOPENH264_VERSION:?NOOPENH264_VERSION} (built from source, LGPL-2.1-or-later; no encoder: Cisco's OpenH264 replaces it once the user downloads it)"
            continue ;;
        /usr/local/*)
            echo "$name ffmpeg ${FFMPEG_VERSION:?FFMPEG_VERSION} (built from source, LGPL-2.1-or-later)"
            continue ;;
        esac
        # The package (without its :amd64): by the path ldd gave, else by the real file behind the
        # soname link, each also under the other side of the /lib → /usr/lib merge.
        real=$(readlink -f "$path")
        pkg=
        for p in "$path" "$real" "${path#/usr}" "/usr${path}" "${real#/usr}"; do
            pkg=$(dpkg -S "$p" 2>/dev/null | head -n 1 | cut -d: -f1) || pkg=
            [ -n "$pkg" ] && break
        done
        [ -n "$pkg" ] || { echo "no package for $path" >&2; exit 1; }
        ver=$(dpkg-query -W -f '${Version}' "$pkg")
        [ -f "/usr/share/doc/$pkg/copyright" ] || { echo "no copyright file for $pkg" >&2; exit 1; }
        install -Dm644 "/usr/share/doc/$pkg/copyright" "$licences/$pkg/copyright"
        echo "$name $pkg $ver"
    done
} > "$app/usr/share/doc/commscraft-connect/bundled-libraries.txt"

# Cisco's OpenH264 as the client pins it (crates/client/src/openh264.rs): its name and SHA-256.
pin() { sed -n "s/^    $1: \"\(.*\)\",\$/\1/p" "$root/crates/client/src/openh264.rs" | head -n 1; }
oh_soname=$(pin soname)
oh_sha256=$(pin sha256)
case "$oh_soname:$oh_sha256" in
libopenh264.so.[0-9]*:????????????????????????????????????????????????????????????????) ;;
*) echo "no OpenH264 pin in crates/client/src/openh264.rs" >&2; exit 1 ;;
esac
[ -e "$lib/$oh_soname" ] || { echo "FFmpeg does not link $oh_soname" >&2; exit 1; }

# The entry point: the desktop client, or the command-line client with --cli first. Cisco's
# OpenH264, once downloaded by the user into the private data directory and checked again here
# (regular file, SHA-256, alone in that directory: no other library could slip in ahead of the
# carried ones), comes first in the library path in place of the carried stand-in; nothing else
# is added to it.
cat > "$app/AppRun" <<EOF
#!/bin/sh
here=\$(dirname "\$(readlink -f "\$0")")
case "\${XDG_DATA_HOME:-}" in
/*) data=\$XDG_DATA_HOME ;;
*) data=\$HOME/.local/share ;;
esac
oh=\$data/CommSCraft/openh264
if [ -f "\$oh/$oh_soname" ] && [ ! -L "\$oh/$oh_soname" ] &&
    [ "\$(ls -A "\$oh")" = "$oh_soname" ] &&
    echo "$oh_sha256  \$oh/$oh_soname" | sha256sum -c --status 2>/dev/null; then
    LD_LIBRARY_PATH=\$oh\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}
    export LD_LIBRARY_PATH
fi
EOF
cat >> "$app/AppRun" <<'EOF'
if [ "${1:-}" = --cli ]; then
    shift
    exec "$here/usr/bin/commscraft-connect-cli" "$@"
fi
exec "$here/usr/bin/commscraft-connect" "$@"
EOF
chmod 0755 "$app/AppRun"
cp "$app/usr/share/applications/$id.desktop" "$app/$id.desktop"
cp "$app/usr/share/icons/hicolor/256x256/apps/$id.png" "$app/$id.png"
ln -s "$id.png" "$app/.DirIcon"

file="commscraft-connect-$version-$arch.AppImage"
update="gh-releases-zsync|CommSCraft-org|CommSCraft-Connect|latest|commscraft-connect-*-$arch.AppImage.zsync"
# appimagetool is itself an AppImage; extracted it needs no FUSE (containers have none).
(cd "$out" && ARCH=$arch APPIMAGE_EXTRACT_AND_RUN=1 "$appimagetool" --no-appstream \
    --runtime-file "$runtime" -u "$update" "$app" "$file")
cp "$app/usr/share/doc/commscraft-connect/bundled-libraries.txt" \
    "$out/commscraft-connect-$version-$arch.AppImage.libraries.txt"
