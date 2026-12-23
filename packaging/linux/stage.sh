#!/bin/sh
# Stages the files of a native Linux package below a directory (as below /usr):
#   packaging/linux/stage.sh STAGE_DIR
# The release binaries must be built already (target/release/commscraft-connect and commscraft-connect-cli).
# Spell checking uses the distribution's Hunspell dictionaries; nothing else is needed at run
# time beyond the libraries the binaries name (the package tools find those) and the windowing
# libraries winit loads with dlopen (the package scripts list them).
set -eu
stage=${1:?stage directory}
root=$(cd "$(dirname "$0")/../.." && pwd)
id=io.github.CommSCraft_org.Connect

install -Dm755 "$root/target/release/commscraft-connect" "$stage/usr/bin/commscraft-connect"
install -Dm755 "$root/target/release/commscraft-connect-cli" "$stage/usr/bin/commscraft-connect-cli"
# Symbols and debug data stay out of the packages.
strip --strip-unneeded "$stage/usr/bin/commscraft-connect" "$stage/usr/bin/commscraft-connect-cli"
install -Dm644 "$root/packaging/flatpak/$id.desktop" "$stage/usr/share/applications/$id.desktop"
install -Dm644 "$root/packaging/flatpak/$id.metainfo.xml" "$stage/usr/share/metainfo/$id.metainfo.xml"
for s in 16 32 64 128 256 512; do
    install -Dm644 "$root/assets/branding/CommSCraft-icon-$s.png" \
        "$stage/usr/share/icons/hicolor/${s}x${s}/apps/$id.png"
done
install -Dm644 "$root/LICENSE-MIT" "$stage/usr/share/licenses/commscraft-connect/LICENSE-MIT"
install -Dm644 "$root/LICENSE-APACHE" "$stage/usr/share/licenses/commscraft-connect/LICENSE-APACHE"
install -Dm644 "$root/ATTRIBUTION.md" "$stage/usr/share/doc/commscraft-connect/ATTRIBUTION.md"
install -Dm644 "$root/README.md" "$stage/usr/share/doc/commscraft-connect/README.md"
