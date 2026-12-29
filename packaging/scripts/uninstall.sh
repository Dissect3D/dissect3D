#!/bin/sh
# Installer-owned lifecycle entry point for macOS and Linux.
set -eu
umask 077
compatible_previews='@COMPATIBLE_PREVIEW_VERSIONS@'

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

case "${1:-}" in
    --install-staged)
        [ "$#" -eq 4 ] || die "invalid staged install request"
        staged=$2
        version=$3
        source=$4
        operation=install
        ;;
    --reclaim)
        [ "$#" -eq 3 ] && [ "$3" = --yes ] ||
            die "usage: $0 --reclaim ABSOLUTE_DATA_ROOT --yes (export results first; access needs renewal)"
        operation=uninstall
        removal=default
        data_root=$2
        ;;
    --purge)
        [ "$#" -eq 3 ] && [ "$3" = --confirm-full ] ||
            die "usage: $0 --purge ABSOLUTE_DATA_ROOT --confirm-full (export results first; managed results are removed)"
        operation=uninstall
        removal=full
        data_root=$2
        ;;
    --purge-data|--yes|--purge-managed)
        die "choose --reclaim ABSOLUTE_DATA_ROOT --yes, --purge ABSOLUTE_DATA_ROOT --confirm-full, or no arguments for binaries-only removal"
        ;;
    '')
        [ "$#" -eq 0 ] || die "usage: $0"
        operation=uninstall
        removal=binaries
        ;;
    *)
        die "usage: $0"
        ;;
esac
removal=${removal:-binaries}

os=$(uname -s)
case "$os" in
    Darwin)
        root="$HOME/Library/Application Support/Dissect3D"
        if [ -z "${ZSH_VERSION:-}" ]; then
            exec /bin/zsh -f "$0" "$@"
        fi
        emulate sh
        set -eu
        ;;
    Linux)
        case "${XDG_DATA_HOME:-}" in
            /*) root="${XDG_DATA_HOME%/}/dissect3d" ;;
            *) root="$HOME/.local/share/dissect3d" ;;
        esac
        ;;
    *) die "unsupported OS: $os" ;;
esac

check_directories() {
    directory_to_check=$1
    case "$directory_to_check" in
        /*) ;;
        *) die "directory path must be absolute: $directory_to_check" ;;
    esac
    case "$directory_to_check/" in
        *'/../'*|*'/./'*|*'//'*) die "noncanonical directory path: $directory_to_check" ;;
    esac
    while [ -n "$directory_to_check" ]; do
        [ ! -L "$directory_to_check" ] || die "linked directory: $directory_to_check"
        if [ -e "$directory_to_check" ]; then
            [ -d "$directory_to_check" ] || die "directory expected: $directory_to_check"
        fi
        directory_to_check=${directory_to_check%/*}
    done
}

digest() {
    if [ "$os" = Darwin ]; then
        checksum=$(shasum -a 256 < "$1") || die "cannot hash: $1"
    else
        checksum=$(sha256sum < "$1") || die "cannot hash: $1"
    fi
    printf '%s\n' "${checksum%% *}"
}

file_stat() {
    if [ "$os" = Darwin ]; then
        stat -f "$1" "$2"
    else
        stat -c "$1" "$2"
    fi
}

check_file() {
    [ -f "$1" ] && [ ! -L "$1" ] || die "regular file expected: $1"
    if [ "$os" = Darwin ]; then
        identity=$(file_stat '%u:%l' "$1")
    else
        identity=$(file_stat '%u:%h' "$1")
    fi
    if [ "$identity" != "$uid:1" ]; then
        [ "${2:-live}" = stage ] && [ "$identity" = 0:1 ] ||
            die "unexpected file owner or link count: $1"
    fi
}

check_directory_owner() {
    [ ! -L "$1" ] && [ -d "$1" ] || die "directory expected: $1"
    owner=$(file_stat '%u' "$1")
    if [ "$owner" != "$uid" ]; then
        [ "${2:-live}" = stage ] && [ "$owner" = 0 ] ||
            die "directory must belong to the current user: $1"
    fi
    if [ "$os" = Darwin ]; then
        mode=$(file_stat '%Lp' "$1")
    else
        mode=$(file_stat '%a' "$1")
    fi
    case "$mode" in
        *[2367][0-7]|*[2367]) die "directory must not be writable by other users: $1" ;;
        [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) ;;
        *) die "cannot read directory permissions: $1" ;;
    esac
}

uid=$(id -u)
[ "$uid" -ne 0 ] || die "run as the user who owns the installation"
check_directories "$root"
if [ "$operation" = uninstall ] && [ ! -e "$root" ]; then
    [ "$removal" = binaries ] || die "no recognized installation for managed data removal"
    printf 'No installation found at %s.\n' "$root"
    exit 0
fi
mkdir -p "$root"
check_directories "$root"
check_directory_owner "$root"

lock="$root/.maintenance.lock"
pending="$root/.maintenance.pending"
receipt="$root/install.json"
inventory="$root/.payload.inventory"
work=$(mktemp -d "$root/.maintenance-work.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM

acquire_deployment_lock() {
    if [ ! -e "$lock" ] && [ ! -L "$lock" ]; then
        (set -C; : > "$lock") 2>/dev/null || :
    fi
    check_file "$lock"
    if [ "$os" = Darwin ]; then
        [ "$(file_stat '%Lp' "$lock")" = 600 ] || die "unexpected lock permissions"
        zmodload zsh/system || die "macOS deployment locking is unavailable"
        # Live mutations stay in the process that owns the fcntl lock.
        zmodload -F zsh/files b:ln b:mkdir b:mv b:rm b:rmdir ||
            die "macOS deployment file operations are unavailable"
        zsystem flock -t 0.1 -f lockfd "$lock" ||
            die "deployment is busy. Finish active jobs, run 'dissect3d engine stop', and retry."
    else
        [ "$(file_stat '%a' "$lock")" = 600 ] || die "unexpected lock permissions"
        command -v flock >/dev/null 2>&1 || die "flock is required for deployment maintenance"
        exec 9<>"$lock"
        flock -n -x 9 ||
            die "deployment is busy. Finish active jobs, run 'dissect3d engine stop', and retry."
    fi
    check_directories "$root"
    check_directory_owner "$root"
    check_file "$lock"
}

read_if_present() {
    if [ -e "$1" ] || [ -L "$1" ]; then
        check_file "$1"
        cat "$1"
    fi
}

atomic_metadata() {
    destination=$1
    if [ -e "$destination" ] || [ -L "$destination" ]; then
        check_file "$destination"
    fi
    cat > "$work/metadata"
    if [ "$os" = Linux ]; then
        sync "$work/metadata"
    fi
    mv -f -- "$work/metadata" "$destination"
    if [ "$os" = Linux ]; then
        sync -f "$root"
    else
        sync
    fi
}

take_inventory() {
    from=$1
    out=$2
    inventory_scope=${3:-live}
    (
        cd "$from"
        check_directory_owner . "$inventory_scope"
        if [ -e bin ] || [ -L bin ]; then
            find bin -print > "$work/paths" || die "cannot inspect deployment inventory"
        else
            : > "$work/paths"
        fi
        if [ -e uninstall.sh ] || [ -L uninstall.sh ]; then
            printf '%s\n' uninstall.sh >> "$work/paths"
        fi
        while IFS= read -r entry; do
            case "$entry" in
                *[!a-zA-Z0-9._/-]*|*'/../'*|*'/./'*) die "invalid deployment entry: $entry" ;;
                bin|bin/*|uninstall.sh) ;;
                *) die "invalid deployment entry: $entry" ;;
            esac
            [ ! -L "$entry" ] || die "linked deployment entry: $entry"
            if [ -d "$entry" ]; then
                check_directory_owner "$entry" "$inventory_scope"
            else
                check_file "$entry" "$inventory_scope"
                printf '%s %s\n' "$(digest "$entry")" "$entry"
            fi
        done < "$work/paths" > "$work/unsorted"
        LC_ALL=C sort "$work/unsorted" > "$out"
    )
}

validate_inventory() {
    LC_ALL=C awk '
        NF != 2 || length($1) != 64 || $1 ~ /[^0-9a-f]/ || $0 != $1 " " $2 { exit 1 }
        $2 != "uninstall.sh" && $2 !~ /^bin\/[A-Za-z0-9._\/-]+$/ { exit 1 }
        $2 ~ /(^|\/)(\.|\.\.)(\/|$)/ || $2 ~ /\/\// || $2 ~ /\/$/ || seen[$2]++ { exit 1 }
    ' "$1" || die "unrecognized payload inventory"
}

verify_package() {
    package_bin=$1
    package_version=$2
    "$package_bin/dissect3d-engine" --verify-packaged-deployment ||
        die "packaged deployment verification failed"
    [ "$("$package_bin/dissect3d-engine" --version)" = "dissect3d-engine $package_version" ] &&
        [ "$("$package_bin/dissect3d" --version)" = "dissect3d $package_version" ] &&
        [ "$("$package_bin/dissect3d-worker-guardian" --version)" = "dissect3d-worker-guardian $package_version" ] &&
        [ "$("$package_bin/dissect3d-maintenance" --version)" = "dissect3d-maintenance $package_version" ] ||
        die "packaged binaries do not match version $package_version"
}

assert_live_owned() {
    while IFS= read -r entry; do
        if ! grep -Fqx -- "$entry" "$work/previous" &&
           ! grep -Fqx -- "$entry" "$work/retry"; then
            relative=${entry#* }
            if [ "${1:-}" = full ] || [ "${1:-}" = repair ]; then
                if awk -v path="$relative" '$2 == path { found = 1 } END { exit !found }' "$work/previous" &&
                   { [ "$1" = full ] || awk -v path="$relative" '$2 == path { found = 1 } END { exit !found }' "$work/candidate"; }; then
                    continue
                fi
            fi
            die "unrecognized deployment file: $relative"
        fi
    done < "$work/live"
}

remove_owned() {
    entry=$1
    file="$root/${entry#* }"
    check_file "$file"
    [ "$(digest "$file")" = "${entry%% *}" ] || die "deployment file changed: $file"
    rm -- "$file"
}

can_upgrade() {
    case "$1:$2" in
        *-rc.*:*-rc.*) ;;
        *-rc.*:*)
            [ "${1%-rc.*}" = "$2" ] && [ "${DISSECT3D_UPGRADE_FROM:-}" = "$1" ] || return 1
            case ",$compatible_previews," in
                *",$1,"*) ;;
                *) return 1 ;;
            esac
            ;;
    esac
    printf '%s\n%s\n' "$1" "$2" | LC_ALL=C awk '
        function compare(a, b) {
            if (length(a) != length(b)) return length(a) > length(b) ? 1 : -1
            if ("x" a == "x" b) return 0
            return "x" a > "x" b ? 1 : -1
        }
        !/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$/ { exit 1 }
        {
            split($0, parts, "-")
            split(parts[1], version, ".")
            rc = substr(parts[2], 4)
        }
        NR == 1 {
            for (i = 1; i <= 3; i++) old[i] = version[i]
            old_rc = rc
            next
        }
        {
            if (old_rc == "" && rc != "") exit 1
            for (i = 1; i <= 3; i++) {
                order = compare(version[i], old[i])
                if (order) exit (order < 0)
            }
            exit !(old_rc != "" && (rc == "" || compare(rc, old_rc) > 0))
        }
    '
}

finish_uninstall() {
    completed=${1#uninstall-complete|}
    printf '%s\n' "$1" | grep -Eq '^uninstall-complete\|(binaries\|-|(default|full)\|[0-9]+:[0-9]+)\|[0-9a-f]{64}\|([0-9a-f]{64}|-)$' ||
        die "unrecognized completed removal marker"
    case "$completed" in
        "${removal}|${data_identity:--}|"*) ;;
        default\|*|full\|*)
            [ "$operation" = install ] && [ ! -s "$work/live" ] &&
                [ ! -e "$inventory" ] && [ ! -L "$inventory" ] ||
                die "another removal scope is pending. Retry the original removal."
            ;;
        *) die "another removal scope is pending. Retry the original removal." ;;
    esac
    helper_hash=${completed##*|}
    completed=${completed%|*}
    inventory_hash=${completed##*|}
    [ ! -e "$receipt" ] && [ ! -L "$receipt" ] || die "installation receipt appeared during removal"
    if [ -e "$inventory" ] || [ -L "$inventory" ]; then
        check_file "$inventory"
        [ "$(digest "$inventory")" = "$inventory_hash" ] || die "removal inventory changed"
    fi
    if [ -s "$work/live" ]; then
        [ "$(cat "$work/live")" = "$helper_hash uninstall.sh" ] || die "deployment changed during removal"
    elif [ "$operation" = uninstall ] && [ "$helper_hash" != - ]; then
        check_file "$0" stage
        [ "$(digest "$0")" = "$helper_hash" ] || die "retry with uninstall.sh from the same verified package"
    fi
    [ ! -e "$inventory" ] || rm -- "$inventory"
    if [ -s "$work/live" ]; then
        remove_owned "$helper_hash uninstall.sh"
    fi
    rm -- "$pending"
}

data_root_identity() {
    check_directories "$data_root"
    check_directory_owner "$data_root"
    file_stat '%d:%i' "$data_root"
}

raw_marker_matches() {
    printf '%s' "$1" > "$work/marker-expected"
    cmp -s "$work/marker-expected" "$pending"
}

report_removal() {
    case "$removal" in
        binaries) printf 'Dissect3D binaries removed from %s. User data was preserved.\n' "$root" ;;
        default) printf 'Dissect3D binaries and disposable managed data removed. Results and required metadata were preserved.\n' ;;
        full) printf 'Dissect3D binaries and the selected managed data were removed.\n' ;;
    esac
}

prepare_data_removal() {
    data_identity=$(data_root_identity)
    candidate_pending=$(read_if_present "$pending")
    case "$candidate_pending" in
        uninstall-complete\|*) return ;;
    esac
    current_version=$(read_if_present "$receipt" | sed -n 's/^  "version": "\([0-9A-Za-z.-]*\)",$/\1/p')
    if [ -z "$current_version" ]; then
        case "$candidate_pending" in
            "settled|$removal|"*) current_version=${candidate_pending#*|*|}; current_version=${current_version%%|*} ;;
            *) die "no recognized install receipt" ;;
        esac
    fi
    check_file "$inventory"
    data_intent="$removal|$current_version|$(digest "$inventory")|$data_identity"
    case "$candidate_pending" in
        "settled|$data_intent")
            raw_marker_matches "$candidate_pending" || die "unrecognized settled removal marker"
            return
            ;;
        "pending|$data_intent")
            raw_marker_matches "$candidate_pending" || die "unrecognized pending removal marker"
            ;;
        '') ;;
        *) die "another maintenance operation is pending. Retry the original operation." ;;
    esac
    case "$removal" in
        default)
            helper=bin/dissect3d-engine
            printf '%s\n' 'Default reclamation removes managed runtimes, weights, caches and access. Export results first. Renew access after reinstalling.'
            ;;
        full)
            helper=bin/dissect3d-maintenance
            printf '%s\n' 'Full removal deletes managed data including results. Export results first.'
            ;;
    esac
    read_if_present "$inventory" > "$work/previous"
    validate_inventory "$work/previous"
    : > "$work/retry"
    take_inventory "$root" "$work/live"
    if [ "$removal" = default ]; then
        cmp -s "$work/previous" "$work/live" || die "verified binaries are required for reclamation. Repair the installation and retry."
    else
        assert_live_owned "$removal"
    fi
    check_file "$root/$helper"
    grep -Fqx -- "$(digest "$root/$helper") $helper" "$work/previous" || die "unrecognized removal helper"
    "$root/$helper" --uninstall-data "$removal" "$data_root" --yes || die "managed data removal failed"
}

adjust_shell_link() {
    shim_dir="$HOME/.local/bin"
    shim="$shim_dir/dissect3d"
    target="$root/bin/dissect3d"
    link_record="$root/.path-entry"
    case "$operation" in
        install)
            # Shell integration is optional. Preserve existing files and links.
            [ "${DISSECT3D_ADD_TO_PATH:-0}" = 1 ] || return 0
            if ! (check_directories "$shim_dir"); then
                return 0
            fi
            mkdir -p "$shim_dir"
            if ! (check_directory_owner "$shim_dir"); then
                return 0
            fi
            if [ ! -e "$shim" ] && [ ! -L "$shim" ]; then
                atomic_metadata "$link_record" <<EOF
$shim
EOF
                ln -s -- "$target" "$shim"
            fi
            ;;
        uninstall)
            if [ "$(read_if_present "$link_record")" = "$shim" ]; then
                if (check_directories "$shim_dir" && check_directory_owner "$shim_dir") &&
                   [ -L "$shim" ] && [ "$(readlink "$shim")" = "$target" ]; then
                    rm -- "$shim"
                fi
                rm -- "$link_record"
            fi
            ;;
    esac
}

if [ "$removal" != binaries ]; then
    prepare_data_removal
fi
acquire_deployment_lock
if [ "$removal" != binaries ]; then
    [ "$(data_root_identity)" = "$data_identity" ] || die "data root changed during maintenance"
fi

old_receipt=$(read_if_present "$receipt")
old_version=$(printf '%s\n' "$old_receipt" | sed -n 's/^  "version": "\([0-9A-Za-z.-]*\)",$/\1/p')
read_if_present "$inventory" > "$work/previous"
validate_inventory "$work/previous"
saved_pending=$(read_if_present "$pending")
if [ -e "$pending" ] && [ -z "$saved_pending" ]; then
    die "unrecognized pending maintenance marker"
fi
: > "$work/retry"
take_inventory "$root" "$work/live"
case "$saved_pending" in
    uninstall-complete\|*)
        if [ "$operation" = uninstall ]; then
            finish_uninstall "$saved_pending"
            report_removal
            exit 0
        fi
        ;;
esac

if [ "$operation" = install ]; then
    case "$os:$source" in
        Darwin:pkg|Linux:install_script) ;;
        *) die "unexpected install source" ;;
    esac
    printf '%s\n' "$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-dev|-rc\.[1-9][0-9]*)?$' ||
        die "invalid package version"
    check_directories "$staged"
    take_inventory "$staged" "$work/candidate" stage
    check_file "$staged/uninstall.sh" stage
    verify_package "$staged/bin" "$version"

    case "$saved_pending" in
        uninstall-complete\|*)
            finish_uninstall "$saved_pending"
            saved_pending=''
            : > "$work/previous"
            : > "$work/live"
            ;;
    esac

    expected_pending="install|$version|$(digest "$work/candidate")"
    if [ -n "$saved_pending" ]; then
        [ "$saved_pending" = "$expected_pending" ] ||
            die "another maintenance operation is pending. Retry the original operation."
        cp "$work/candidate" "$work/retry"
    elif [ -n "$old_receipt" ]; then
        [ -n "$old_version" ] && [ -s "$work/previous" ] ||
            die "unrecognized receipt or missing payload inventory"
    elif [ -s "$work/previous" ]; then
        die "payload inventory has no install receipt"
    fi
    if [ "$old_version" = "$version" ]; then
        assert_live_owned repair
    else
        [ -z "$old_version" ] || can_upgrade "$old_version" "$version" ||
            die "this deployment cannot be upgraded to the selected version"
        assert_live_owned
    fi
    if [ -z "$saved_pending" ]; then
        atomic_metadata "$pending" <<EOF
$expected_pending
EOF
    fi
    while IFS= read -r entry; do
        relative=${entry#* }
        if ! awk -v path="$relative" '$2 == path { found=1 } END { exit !found }' "$work/candidate"; then
            remove_owned "$entry"
        fi
    done < "$work/live"
    while IFS= read -r entry; do
        relative=${entry#* }
        parent="$root"
        case "$relative" in */*) parent="$root/${relative%/*}" ;; esac
        check_directories "$parent"
        mkdir -p "$parent"
        check_directory_owner "$parent"
        if [ -e "$root/$relative" ] || [ -L "$root/$relative" ]; then
            check_file "$root/$relative"
        fi
        cp -- "$staged/$relative" "$work/payload"
        case "$relative" in
            bin/dissect3d|bin/dissect3d-engine|bin/dissect3d-worker-guardian|bin/dissect3d-maintenance|uninstall.sh)
                chmod 0755 "$work/payload"
                ;;
        esac
        [ "$(digest "$work/payload")" = "${entry%% *}" ] || die "staged payload changed: $relative"
        mv -f -- "$work/payload" "$root/$relative"
    done < "$work/candidate"
    take_inventory "$root" "$work/live"
    cmp -s "$work/live" "$work/candidate" || die "installed inventory does not match the package"
    verify_package "$root/bin" "$version"
    atomic_metadata "$inventory" < "$work/candidate"
    {
        printf '{\n  "schema_version": "1.0",\n  "version": "%s",\n' "$version"
        printf '  "install_source": "%s",\n  "installed_at": "%s"\n}\n' "$source" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    } > "$work/receipt"
    atomic_metadata "$receipt" < "$work/receipt"
    [ "$(digest "$inventory")" = "$(digest "$work/candidate")" ] ||
        die "installed inventory receipt failed verification"
    cmp -s "$receipt" "$work/receipt" || die "installed deployment receipt failed verification"
    adjust_shell_link
    rm -- "$pending"
    printf 'Dissect3D %s installed in %s/bin\n' "$version" "$root"
    exit 0
fi

[ -s "$work/previous" ] || die "no recognized Dissect3D payload inventory"
if [ -z "$old_version" ]; then
    case "$saved_pending" in
        uninstall\|*\|*) old_version=${saved_pending#*|}; old_version=${old_version%%|*} ;;
        "settled|$removal|"*) old_version=${saved_pending#*|*|}; old_version=${old_version%%|*} ;;
        *) die "no recognized Dissect3D install receipt" ;;
    esac
fi
inventory_hash=$(digest "$work/previous")
if [ "$removal" = binaries ]; then
    expected_pending="uninstall|$old_version|$inventory_hash"
    [ -z "$saved_pending" ] || [ "$saved_pending" = "$expected_pending" ] ||
        die "another maintenance operation is pending. Retry the original operation."
else
    expected_pending="settled|$removal|$old_version|$inventory_hash|$data_identity"
    [ "$saved_pending" = "$expected_pending" ] && raw_marker_matches "$expected_pending" ||
        die "managed data removal has no matching settled marker"
fi
assert_live_owned "$removal"
if [ -z "$saved_pending" ]; then
    atomic_metadata "$pending" <<EOF
$expected_pending
EOF
fi
while IFS= read -r entry; do
    # Leave the entry point available until the rest of the payload is gone.
    [ "${entry#* }" = uninstall.sh ] || remove_owned "$entry"
done < "$work/live"
if [ -e "$root/bin" ]; then
    awk '$2 ~ /^bin\// { path = $2; while (sub(/\/[^/]+$/, "", path)) print path }' "$work/previous" > "$work/parents"
    LC_ALL=C sort -ru "$work/parents" > "$work/directories"
    while IFS= read -r directory_to_remove; do
        check_directories "$root/$directory_to_remove"
        rmdir -- "$root/$directory_to_remove" 2>/dev/null || :
    done < "$work/directories"
fi
take_inventory "$root" "$work/live"
if [ "$(wc -l < "$work/live")" -gt 1 ] || grep -q ' bin/' "$work/live"; then
    die "binary removal is incomplete. Rerun the same uninstaller."
fi
adjust_shell_link
[ ! -e "$receipt" ] || rm -- "$receipt"
helper_hash=-
if [ -s "$work/live" ]; then
    helper_entry=$(cat "$work/live")
    helper_hash=${helper_entry%% *}
fi
completed_pending="uninstall-complete|$removal|${data_identity:--}|$inventory_hash|$helper_hash"
atomic_metadata "$pending" <<EOF
$completed_pending
EOF
finish_uninstall "$completed_pending"
report_removal
