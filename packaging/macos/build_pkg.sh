#!/usr/bin/env sh
# Build a per-user macOS arm64 .pkg installer (user-domain only, no admin prompt).
# Usage:
#   packaging/macos/build_pkg.sh <version> <stage_dir> <output_pkg> [installer_signing_identity]

set -eu

if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
    printf 'usage: %s <version> <stage_dir> <output_pkg> [signing_identity]\n' "$0" >&2
    exit 2
fi

VERSION="$1"
STAGE_DIR="$2"
OUTPUT_PKG="$3"
SIGN_ID="${4:-}"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT INT TERM

SCRIPTS_DIR="$WORK_DIR/scripts"
mkdir -p "$SCRIPTS_DIR/payload"
cp -R "$STAGE_DIR/bin" "$SCRIPTS_DIR/payload/bin"
compatible_previews=${COMPATIBLE_PREVIEW_VERSIONS:-}
case "$compatible_previews" in *[!0-9rc.,-]*) exit 2 ;; esac
if [ -n "$compatible_previews" ]; then
    preview='(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-rc\.[1-9][0-9]*'
    printf '%s\n' "$compatible_previews" | grep -Eq "^$preview(,$preview)*$" || exit 2
fi
sed "s/@COMPATIBLE_PREVIEW_VERSIONS@/$compatible_previews/" packaging/scripts/uninstall.sh > "$SCRIPTS_DIR/payload/uninstall.sh"
chmod 0755 "$SCRIPTS_DIR/payload/uninstall.sh"

case "$VERSION" in
    ''|*[!0-9A-Za-z.-]*) printf 'invalid package version\n' >&2; exit 2 ;;
esac

cat > "$SCRIPTS_DIR/postinstall" <<EOF
#!/bin/zsh -f
set -eu
SCRIPT_DIR="\${0:A:h}"
exec "\$SCRIPT_DIR/payload/uninstall.sh" --install-staged "\$SCRIPT_DIR/payload" "$VERSION" pkg
EOF
chmod 0755 "$SCRIPTS_DIR/postinstall"

COMPONENT_PKG="$WORK_DIR/dissect3d-component.pkg"
pkgbuild \
    --nopayload \
    --scripts "$SCRIPTS_DIR" \
    --identifier "com.dissect3d.core" \
    --version "$VERSION" \
    "$COMPONENT_PKG"

DIST_XML="$WORK_DIR/distribution.xml"
cat > "$DIST_XML" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>Dissect3D ${VERSION}</title>
    <domains enable_anywhere="false" enable_currentUserHome="true" enable_localSystem="false"/>
    <options customize="never" require-scripts="false" hostArchitectures="arm64"/>
    <choices-outline>
        <line choice="default">
            <line choice="com.dissect3d.core"/>
        </line>
    </choices-outline>
    <choice id="default"/>
    <choice id="com.dissect3d.core" visible="false">
        <pkg-ref id="com.dissect3d.core"/>
    </choice>
    <pkg-ref id="com.dissect3d.core" version="${VERSION}">dissect3d-component.pkg</pkg-ref>
</installer-gui-script>
EOF

mkdir -p "$(dirname "$OUTPUT_PKG")"
if [ -n "$SIGN_ID" ]; then
    productbuild \
        --distribution "$DIST_XML" \
        --package-path "$WORK_DIR" \
        --sign "$SIGN_ID" \
        "$OUTPUT_PKG"
else
    productbuild \
        --distribution "$DIST_XML" \
        --package-path "$WORK_DIR" \
        "$OUTPUT_PKG"
fi
