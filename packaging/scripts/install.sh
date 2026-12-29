#!/bin/sh
# Dissect3D per-user installer for macOS arm64 and Linux x86-64.
# DISSECT3D_VERSION selects an exact published version. Use
# DISSECT3D_UPGRADE_FROM to confirm a compatible preview-to-stable transition.
set -eu
umask 077

MANIFEST_URL="https://dissect3d.com/releases/stable/release-manifest.json"
APPROVED_PREFIX="https://github.com/Dissect3D/dissect3D/releases/"
EXPECTED_MACOS_TEAM="@MACOS_SIGNER_TEAM_ID@"

fail() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

require_cmd curl
case "$(uname -s):$(uname -m)" in
    Darwin:arm64)
        target=macos-arm64
        kind=installer
        extension=pkg
        require_cmd plutil
        ;;
    Linux:x86_64)
        target=linux-x86_64
        kind=archive
        extension=tar.gz
        require_cmd jq
        require_cmd tar
        require_cmd flock
        ;;
    *) fail "unsupported host platform" ;;
esac

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
manifest="$work/release-manifest.json"
requested_version=${DISSECT3D_VERSION:-}
channel=stable
stable_pattern='(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
case "$requested_version" in
    *[!0-9rc.-]*) fail "invalid requested version" ;;
    '') ;;
    *-rc.*)
        printf '%s\n' "$requested_version" | grep -Eq "^${stable_pattern}-rc\.[1-9][0-9]*$" ||
            fail "invalid requested preview version"
        channel=preview
        ;;
    *)
        printf '%s\n' "$requested_version" | grep -Eq "^${stable_pattern}$" ||
            fail "invalid requested stable version"
        ;;
esac
if [ -n "$requested_version" ]; then
    curl --disable --proto '=https' --proto-redir '=https' -fsSL --max-redirs 3 --max-time 15 \
        "${APPROVED_PREFIX}download/v$requested_version/release-manifest.json" -o "$manifest"
else
    curl --proto '=https' -fsS --max-time 15 "$MANIFEST_URL" -o "$manifest"
fi

manifest_field() {
    if [ "$target" = macos-arm64 ]; then
        plutil -extract "$1" raw -expect string -o - "$manifest"
    else
        jq -er --arg field "$1" 'getpath($field | split(".")) | strings' "$manifest"
    fi
}

[ "$(manifest_field manifest_version)" = 1.0 ] &&
    [ "$(manifest_field channel)" = "$channel" ] || fail "unsupported or invalid release manifest"
version=$(manifest_field version) || fail "release manifest has no version"
if [ "$channel" = stable ]; then
    case "$version" in *[!0-9.]*) fail "release manifest has no valid stable version" ;; esac
    printf '%s\n' "$version" | grep -Eq "^${stable_pattern}$" ||
        fail "release manifest has no valid stable version"
fi
[ -z "$requested_version" ] || [ "$requested_version" = "$version" ] ||
    fail "requested version does not match published $channel manifest $version"

filename="dissect3d-$version-$target.$extension"
artifact_url=$(manifest_field "artifacts.$target.$kind.url") ||
    fail "no published $kind for $target"
expected_sha=$(manifest_field "artifacts.$target.$kind.sha256") ||
    fail "no published digest for $target"
[ "$artifact_url" = "${APPROVED_PREFIX}download/v$version/$filename" ] ||
    fail "release manifest has an unexpected artifact origin or filename"
printf '%s\n' "$expected_sha" | grep -Eq '^[0-9a-f]{64}$' ||
    fail "release manifest has an invalid SHA-256 digest"

artifact="$work/$filename"
printf 'Downloading Dissect3D %s (%s)...\n' "$version" "$target"
curl --proto '=https' --proto-redir '=https' -fsSL --max-redirs 3 --max-time 180 "$artifact_url" -o "$artifact"
if [ "$target" = macos-arm64 ]; then
    checksum=$(shasum -a 256 < "$artifact")
else
    checksum=$(sha256sum < "$artifact")
fi
[ "${checksum%% *}" = "$expected_sha" ] || fail "artifact SHA-256 does not match the release manifest"

if [ "$target" = macos-arm64 ]; then
    printf '%s\n' "$EXPECTED_MACOS_TEAM" | grep -Eq '^[A-Z0-9]{10}$' ||
        fail "Dissect3D publisher verification is unavailable in this installer script"
    LC_ALL=C /usr/sbin/pkgutil --check-signature "$artifact" > "$work/pkg-signature" ||
        fail "macOS package signature verification failed"
    grep -Eq "^[[:space:]]*1\. Developer ID Installer: .* \($EXPECTED_MACOS_TEAM\)[[:space:]]*$" \
        "$work/pkg-signature" || fail "macOS package has an unexpected signer"
    LC_ALL=C /usr/sbin/spctl --assess --type install --verbose=4 "$artifact" > "$work/gatekeeper" 2>&1 ||
        fail "macOS Gatekeeper rejected the package"
    grep -qx 'source=Notarized Developer ID' "$work/gatekeeper" ||
        fail "macOS package notarization could not be verified"
    /usr/sbin/installer -pkg "$artifact" -target CurrentUserHomeDirectory
    exit 0
fi

# GNU tar reports archive member types before extraction. The release format
# uses only portable ASCII names and regular files/directories. Reject aliases,
# hidden control characters, links and path traversal before writing entries.
LC_ALL=C tar --absolute-names --numeric-owner --quoting-style=escape --list --verbose --gzip \
    --file "$artifact" > "$work/archive-members" || fail "could not read the Linux archive"
awk '
    NF != 6 || $1 !~ /^[-d]/ || $6 !~ /^[A-Za-z0-9._\/-]+$/ { exit 1 }
    {
        name = $6
        sub(/\/$/, "", name)
        if (name ~ /^\// || name ~ /(^|\/)\.{1,2}(\/|$)/ || name ~ /\/\// || seen[name]++) exit 1
        if (name !~ /^bin(\/|$)/ && name != "uninstall.sh") exit 1
        if ((name == "bin" && $1 !~ /^d/) || (name == "uninstall.sh" && $1 !~ /^-/)) exit 1
    }
    END {
        if (!seen["bin"] || !seen["uninstall.sh"]) exit 1
    }
' "$work/archive-members" || fail "Linux archive contains unsafe or unexpected entries"
mkdir "$work/stage"
tar --extract --gzip --no-same-owner --no-same-permissions --file "$artifact" \
    --directory "$work/stage"
sh "$work/stage/uninstall.sh" --install-staged "$(cd "$work/stage" && pwd -P)" "$version" install_script
