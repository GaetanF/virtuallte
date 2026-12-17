#!/bin/sh
# The build finds the tree's own pjproject (tools/build-pjproject.sh installs
# it in third_party/pjproject) without help from the shell: with an empty
# environment, and ahead of another libpjproject a PKG_CONFIG_PATH of the
# environment names. GNU make before 4.4 (3.81 on macOS, 4.3 on Ubuntu 24.04)
# does not hand the variables a Makefile exports to $(shell ...), so this
# fails wherever the Makefile relies on that.
#
# A throwaway directory holds a fake third_party/pjproject (only its .pc,
# with a marker in Cflags) and a second, "stale" one; make is run there on
# this Makefile, asked only for the values it computed.
# Usage: tests/makefile_pjproject_local_test.sh [Makefile]
set -u

mk=$(CDPATH= cd -- "$(dirname -- "${1:-Makefile}")" && pwd)/$(basename -- "${1:-Makefile}")
command -v pkg-config >/dev/null 2>&1 || {
    echo "SKIP $0: pkg-config not found"
    exit 0
}
base=${TMPDIR:-/tmp}
work=$(mktemp -d "$base/vlte-mkpc.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT INT TERM

pc() {   # pc <dir> <marker>
    mkdir -p "$1"
    cat > "$1/libpjproject.pc" <<EOF
prefix=/nonexistent/$2
Name: libpjproject
Description: test stand-in
Version: 2.18
Libs: -L\${prefix}/lib -lpj-$2
Cflags: -I\${prefix}/include -D$2
EOF
}
pc "$work/tree/third_party/pjproject/lib/pkgconfig" VLTE_PINNED_PJ
pc "$work/stale" VLTE_STALE_PJ

# The Makefile, and one rule that prints what it computed (no --eval in
# make 3.81).
printf 'include %s\nvlte-mkpc-show:\n\t@echo "HAVE_PJSIP=$(HAVE_PJSIP) CPPFLAGS=$(CPPFLAGS)"\n' \
    "$mk" > "$work/show.mk"

show() {   # show <env...>: HAVE_PJSIP and CPPFLAGS as the Makefile computed them
    env -i PATH="$PATH" "$@" "${MAKE:-make}" -s -C "$work/tree" \
        -f "$work/show.mk" vlte-mkpc-show 2>&1
}

rc=0
check() {   # check <name> <output>
    case $2 in
    *HAVE_PJSIP=1*VLTE_PINNED_PJ*)
        case $2 in
        *VLTE_STALE_PJ*) echo "FAIL $0: $1: the stale pjproject is used too: $2"; rc=1 ;;
        *) echo "PASS $0: $1: the tree's pjproject" ;;
        esac ;;
    *) echo "FAIL $0: $1: not the tree's pjproject: $2"; rc=1 ;;
    esac
}
check "empty environment" "$(show)"
check "a stale PKG_CONFIG_PATH in the environment" \
      "$(show PKG_CONFIG_PATH="$work/stale")"
exit $rc
