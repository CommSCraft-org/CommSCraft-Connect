#!/bin/sh
# Builds the native package of the distribution this runs on, from the staged files:
#   packaging/linux/package.sh deb|rpm|arch VERSION OUT_DIR
# VERSION is the workspace version (e.g. 0.91.1-beta). Each format takes the library
# dependencies from the binaries with the distribution's own tool (dpkg-shlibdeps, rpmbuild's
# automatic requires, pacman's file owners); the libraries winit opens with dlopen (Wayland,
# xkbcommon, X11, EGL) are added by hand because no ELF entry names them.
set -eu
format=${1:?deb, rpm or arch}
version=${2:?version}
out=${3:?output directory}
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
# shellcheck disable=SC1091
. /etc/os-release
# debian13, ubuntu24.04, fedora45; rolling releases by name only (arch, opensuse-tumbleweed).
case "$ID" in
arch | opensuse-tumbleweed) distro=$ID ;;
*) distro="${ID}${VERSION_ID:+$VERSION_ID}" ;;
esac
core=${version%%-*}
pre=${version#"$core"}
pre=${pre#-}
arch=$(uname -m)
summary="Open-source client for on-premises Skype for Business Server"
stage="$work/stage"
sh "$root/packaging/linux/stage.sh" "$stage"

case "$format" in
deb)
    # Debian versions: 0.91.1~beta sorts before 0.91.1.
    debver="$core${pre:+~$pre}-1"
    mkdir -p "$work/debian" "$stage/DEBIAN"
    printf 'Source: commscraft-connect\n\nPackage: commscraft-connect\nArchitecture: any\n' > "$work/debian/control"
    (cd "$work" && dpkg-shlibdeps -O "stage/usr/bin/commscraft-connect" "stage/usr/bin/commscraft-connect-cli") \
        | sed -n 's/^shlibs:Depends=//p' > "$work/deps"
    deps="$(cat "$work/deps"), libwayland-client0, libxkbcommon0, libxkbcommon-x11-0, libx11-6, libx11-xcb1, libxcursor1, libxi6, libegl1"
    size=$(du -sk "$stage/usr" | cut -f1)
    cat > "$stage/DEBIAN/control" <<EOF
Package: commscraft-connect
Version: $debver
Architecture: $(dpkg --print-architecture)
Maintainer: CommSCraft Connect maintainers <noreply@github.com>
Installed-Size: $size
Depends: $deps
Replaces: commscraft
Breaks: commscraft
Provides: commscraft
Recommends: hunspell-de-de | hunspell-de-de-frami, hunspell-en-us, xdg-desktop-portal, pipewire
Section: net
Priority: optional
Homepage: https://github.com/CommSCraft-org/CommSCraft-Connect
Description: $summary
 Chat, presence, audio and video calls, meetings and screen sharing with an
 on-premises Skype for Business Server, from Microsoft's open specifications.
 Includes commscraft-connect-cli, the command-line client.
EOF
    install -Dm644 "$root/LICENSE-MIT" "$stage/usr/share/doc/commscraft-connect/copyright"
    dpkg-deb --root-owner-group --build "$stage" "$out/commscraft-connect-$version-$distro-$arch.deb"
    ;;
rpm)
    # RPM: Version 0.91.1, Release 0.1.beta – sorts before the final 0.91.1-1.
    rel=${pre:+0.1.$pre}
    rel=${rel:-1}
    case "$ID" in
    opensuse*) dicts="myspell-de_DE myspell-en_US" ;;
    *) dicts="hunspell-de hunspell-en-US" ;;
    esac
    mkdir -p "$work/rpm/SPECS"
    sed -e "s|@VERSION@|$core|" -e "s|@RELEASE@|$rel|" -e "s|@SUMMARY@|$summary|" \
        -e "s|@DICTS@|$dicts|" -e "s|@STAGE@|$stage|" \
        "$root/packaging/linux/commscraft-connect.spec.in" > "$work/rpm/SPECS/commscraft-connect.spec"
    rpmbuild --define "_topdir $work/rpm" -bb "$work/rpm/SPECS/commscraft-connect.spec"
    find "$work/rpm/RPMS" -name '*.rpm' -exec cp {} "$out/commscraft-connect-$version-$distro-$arch.rpm" \;
    ;;
arch)
    # Arch: 0.91.1beta sorts before 0.91.1 (vercmp); makepkg runs as an ordinary user.
    pkgver="$core$pre"
    deps=$(for b in commscraft-connect commscraft-connect-cli; do
        for lib in $(objdump -p "$stage/usr/bin/$b" | awk '/NEEDED/ {print $2}'); do
            p=$(ldconfig -p | awk -v l="$lib" '$1 == l {print $NF; exit}')
            [ -n "$p" ] && pacman -Qqo "$p"
        done
    done | sort -u | tr '\n' ' ')
    deps="$deps wayland libxkbcommon libxkbcommon-x11 libx11 libxcursor libxi libglvnd"
    mkdir -p "$work/pkg"
    sed -e "s|@PKGVER@|$pkgver|" -e "s|@SUMMARY@|$summary|" -e "s|@DEPENDS@|$deps|" \
        -e "s|@STAGE@|$stage|" "$root/packaging/linux/PKGBUILD.in" > "$work/pkg/PKGBUILD"
    chmod -R a+rwX "$work"
    su builder -c "cd '$work/pkg' && PKGEXT=.pkg.tar.zst makepkg --nodeps --noconfirm"
    find "$work/pkg" -name '*.pkg.tar.zst' -exec cp {} "$out/commscraft-connect-$version-$distro-$arch.pkg.tar.zst" \;
    ;;
*)
    echo "unknown format $format" >&2
    exit 1
    ;;
esac
ls -l "$out"
