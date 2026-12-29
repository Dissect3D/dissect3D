#!/bin/sh
# Run with the locked development binaries and a directory containing a catalog pin.
set -eu
umask 077
[ "$#" -eq 2 ] || { echo 'usage: linux-smoke.sh BIN_DIR CATALOG_DIR' >&2; exit 2; }
repo=$(cd "$(dirname "$0")/../.." && pwd -P)
version=$("$1/dissect3d-engine" --version)
version=${version#dissect3d-engine }
work=$(mktemp -d)
export HOME="$work/home" XDG_DATA_HOME="$work/data" DISSECT3D_ADD_TO_PATH=1
export DISSECT3D_CONFIG_FILE="$work/client.json" DISSECT3D_NO_UPDATE_CHECK=1
mkdir "$HOME"
root="$XDG_DATA_HOME/dissect3d"
cli="$root/bin/dissect3d"
started=no
cleanup() {
    if [ "$started" = yes ]; then
        "$cli" --json engine stop || { echo "Stop failed. Retaining $work" >&2; return 1; }
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
python3 -B "$repo/packaging/release.py" stage "$1" "$2" "$work/stage/bin" linux-x86_64 "$version"
cp "$repo/packaging/scripts/uninstall.sh" "$work/stage/uninstall.sh"
chmod 755 "$work/stage/uninstall.sh"
install_stage() {
    sh "$work/stage/uninstall.sh" --install-staged "$work/stage" "$version" install_script
}
install_stage
"$cli" config set connection.data_root "$work/store"
"$cli" config set connection.engine_binary "$root/bin/dissect3d-engine"
"$cli" --json engine start
started=yes
"$cli" --json auth setup
"$cli" --json models list
if install_stage || sh "$root/uninstall.sh"; then
    echo 'Maintenance succeeded with a live engine' >&2
    exit 1
fi
"$cli" --json engine stop
started=no
rm -- "$cli"
install_stage
cmp "$cli" "$1/dissect3d"
mkdir "$root/engine"
echo 'retain' > "$root/engine/user-data"
sh "$root/uninstall.sh"
test -f "$root/.maintenance.lock"
test ! -e "$root/.maintenance.pending"
test ! -e "$root/install.json"
test ! -e "$cli"
test ! -L "$HOME/.local/bin/dissect3d"
test "$(cat "$root/engine/user-data")" = retain
echo 'Linux installed engine lifecycle passed'
