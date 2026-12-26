#!/bin/sh
# Checks the AppImage on a fresh system of another distribution, as root in its container:
#   packaging/linux/appimage-test.sh APPIMAGE
# Installs only what a desktop has anyway and the AppImage takes from the system (EGL, Wayland,
# X11, xkbcommon, ALSA, PipeWire, D-Bus, Fontconfig, FreeType, Kerberos, VA-API), then, without FUSE
# (containers have none): every library of both binaries resolves, both start and answer
# --help, the update information names the GitHub releases, and the AppImage adds nothing to
# LD_LIBRARY_PATH but Cisco's OpenH264: without it the stand-in is used; downloaded from Cisco
# (network) it is in use from the next start; changed by one byte it is not used.
# $ORIGIN is for the dynamic loader, not the shell.
# shellcheck disable=SC1091,SC2016
set -eu
img=$(realpath "${1:?AppImage}")
# The packages below are the system libraries appimage.sh leaves out (its `host` list).
. /etc/os-release
case "$ID" in
debian | ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    apt-get install -y -q --no-install-recommends libegl1 libwayland-client0 libxkbcommon0 \
        libxkbcommon-x11-0 libx11-6 libx11-xcb1 libxcursor1 libxi6 libasound2t64 \
        libpipewire-0.3-0t64 libdbus-1-3 libfontconfig1 libfreetype6 libgssapi-krb5-2 \
        libva2 libva-drm2 binutils ca-certificates ;;
fedora)
    dnf -y install libglvnd-egl libwayland-client libxkbcommon libxkbcommon-x11 libX11 libX11-xcb \
        libXcursor libXi alsa-lib pipewire-libs dbus-libs fontconfig freetype krb5-libs \
        libva binutils findutils ca-certificates ;;
opensuse-tumbleweed)
    zypper --non-interactive install libglvnd libwayland-client0 libxkbcommon0 \
        libxkbcommon-x11-0 libX11-6 libX11-xcb1 libXcursor1 libXi6 libasound2 \
        libpipewire-0_3-0 libdbus-1-3 fontconfig libfreetype6 krb5 libva2 libva-drm2 binutils ca-certificates ;;
arch)
    pacman -Syu --noconfirm --needed libglvnd wayland libxkbcommon libxkbcommon-x11 libx11 \
        libxcursor libxi alsa-lib pipewire dbus fontconfig freetype2 krb5 libva binutils ca-certificates ;;
*) echo "unknown distribution $ID" >&2; exit 2 ;;
esac

fail() { echo "FAIL ($ID): $*" >&2; exit 1; }
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
cd "$w"
chmod +x "$img"
"$img" --appimage-extract >/dev/null || fail "cannot extract"
for b in squashfs-root/usr/bin/commscraft-connect squashfs-root/usr/bin/commscraft-connect-cli \
    squashfs-root/usr/lib/*.so*; do
    out=$(ldd "$b") || fail "ldd $b"
    case "$out" in *"not found"*) fail "$b: $(echo "$out" | grep 'not found')" ;; esac
done
# Both programs start: the command-line client prints its usage; the desktop client, without a
# display in the container, says that it needs a Wayland session (it ran up to that check).
out=$(squashfs-root/AppRun --cli --help 2>&1 || :)
case "$out" in *[Uu]sage*) ;; *) fail "AppRun --cli --help: $out" ;; esac
out=$(env -u WAYLAND_DISPLAY squashfs-root/AppRun --help 2>&1 || :)
case "$out" in *[Uu]sage* | *"needs a Wayland session"*) ;; *) fail "AppRun --help: $out" ;; esac
readelf -d squashfs-root/usr/bin/commscraft-connect | grep -q 'RUNPATH.*\$ORIGIN/\.\./lib' ||
    fail "no RUNPATH in the binary"
if [ "$(grep -c 'LD_LIBRARY_PATH=' squashfs-root/AppRun)" != 1 ] ||
    ! grep -q '^    LD_LIBRARY_PATH=\$oh\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}$' squashfs-root/AppRun; then
    fail "AppRun adds more than Cisco's OpenH264 to LD_LIBRARY_PATH"
fi
# Cisco's OpenH264: the stand-in first, then downloaded and used, then refused once changed.
export HOME="$w/home" XDG_DATA_HOME=
mkdir -p "$HOME"
oh() { squashfs-root/AppRun --cli openh264 "$@" 2>&1; }
case "$(oh status)" in *"not downloaded"*) ;; *) fail "openh264 before the download: $(oh status)" ;; esac
oh install > "$w/install.log" || fail "openh264 install: $(cat "$w/install.log")"
grep -q 'provided by Cisco Systems' "$w/install.log" || fail "no Cisco notice"
case "$(oh status)" in *"in use"*) ;; *) fail "openh264 after the download: $(oh status)" ;; esac
f=$(echo "$HOME"/.local/share/CommSCraft/openh264/libopenh264.so.*)
printf '\000' | dd of="$f" bs=1 seek=4096 conv=notrunc 2>/dev/null
case "$(oh status)" in *"not downloaded"*) ;; *) fail "a changed OpenH264 is used: $(oh status)" ;; esac
"$img" --appimage-updateinformation 2>/dev/null |
    grep -q '^gh-releases-zsync|CommSCraft-org|CommSCraft-Connect|latest|' ||
    fail "no update information"
echo "AppImage test passed on $PRETTY_NAME"
