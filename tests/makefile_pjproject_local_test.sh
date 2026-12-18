#!/bin/sh
# Which libpjproject the Makefile selects, without building anything.
#
# The tree's own pjproject (tools/build-pjproject.sh installs it in
# third_party/pjproject) is found without help from the shell: with an empty
# environment, and ahead of another libpjproject a PKG_CONFIG_PATH of the
# environment names. GNU make before 4.4 (3.81 on macOS, 4.3 on Ubuntu 24.04)
# does not hand the variables a Makefile exports to $(shell ...), so this
# fails wherever the Makefile relies on that.
#
# It is found only when it is built for the build's target: the triplet of
# its library names (-lpj-<triplet> in its .pc) against DEB_HOST_GNU_TYPE or
# $(CC) -dumpmachine. One built for another target is left out with a line
# saying so; one selected explicitly (PJPROJECT_PREFIX, PKG_CONFIG_PATH) that
# is built for another target stops make with both targets named.
#
# Throwaway directories hold fake installs (only their .pc, with a marker in
# Cflags) and fake compilers that only answer -dumpmachine, so every target
# (aarch64/x86_64 Linux, arm64 macOS, cross) is checked on any host. make is
# run there on this Makefile, asked only for the values it computed.
# Usage: tests/makefile_pjproject_local_test.sh [Makefile]
set -u

mk=$(CDPATH= cd -- "$(dirname -- "${1:-Makefile}")" && pwd)/$(basename -- "${1:-Makefile}")
command -v pkg-config >/dev/null 2>&1 || {
    echo "SKIP $0: pkg-config not found"
    exit 0
}
base=${TMPDIR:-/tmp}
base=${base%/}
work=$(mktemp -d "$base/vlte-mkpc.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT INT TERM
case $work in *[!A-Za-z0-9/._-]*)
    echo "SKIP $0: the temporary directory's path ($work) holds blanks or quotes"
    exit 0 ;;
esac

pc() {   # pc <pkgconfig dir> <marker> <triplet>: a pjproject-style .pc
    mkdir -p "$1"
    cat > "$1/libpjproject.pc" <<EOF
prefix=/nonexistent/$2
Name: libpjproject
Description: test stand-in
Version: 2.18
Libs: -L\${prefix}/lib -lpjsua-$3 -lpjsip-$3 -lpjlib-util-$3 -lpj-$3
Libs.private: -lsrtp-$3 -lm
Cflags: -I\${prefix}/include -D$2
EOF
}
tree() {   # tree <name> <triplet>: a source tree whose third_party holds it
    pc "$work/$1/third_party/pjproject/lib/pkgconfig" VLTE_TREE_PJ "$2"
}
fakecc() {   # fakecc <name> <triplet>: a compiler that only answers -dumpmachine
    printf '#!/bin/sh\n[ "$1" = -dumpmachine ] && echo %s\n' "$2" > "$work/$1"
    chmod +x "$work/$1"
}
fakecc cc-a64-linux aarch64-linux-gnu
fakecc cc-x86-linux x86_64-linux-gnu
fakecc cc-arm64-mac arm64-apple-darwin25.6.0
tree t-a64 aarch64-unknown-linux-gnu
tree t-x86 x86_64-pc-linux-gnu
tree t-mac aarch64-apple-darwin25.6.0
pc "$work/sys-mac" VLTE_SYS_PJ aarch64-apple-darwin25.6.0
pc "$work/stale-x86" VLTE_STALE_PJ x86_64-pc-linux-gnu
pc "$work/explicit-a64/lib/pkgconfig" VLTE_EXPLICIT_PJ aarch64-unknown-linux-gnu
mkdir -p "$work/nolib"

# The Makefile, and one rule that prints what it computed (no --eval in
# make 3.81).
printf 'include %s\nvlte-mkpc-show:\n\t@echo "HAVE_PJSIP=$(HAVE_PJSIP) CPPFLAGS=$(CPPFLAGS)"\n' \
    "$mk" > "$work/show.mk"

# show <tree> <make args...>: make's output ($out) and status ($st), run in
# <tree> with only PATH and the assignments in $envs as its environment.
out= st= envs=
show() {
    t=$1; shift
    # $envs is split on blanks on purpose: the paths in it have none.
    out=$(env -i PATH="$PATH" $envs "${MAKE:-make}" -s -C "$work/$t" -f "$work/show.mk" "$@" 2>&1)
    st=$?
}

rc=0
check() {   # check <name> <ok|fail> <pattern that must match> [<pattern that must not>]
    if { [ "$2" = ok ] && [ "$st" -ne 0 ]; } || { [ "$2" = fail ] && [ "$st" -eq 0 ]; }; then
        echo "FAIL $0: $1: make status $st: $out"; rc=1; return
    fi
    case $out in
    $3) ;;
    *) echo "FAIL $0: $1: no '$3' in: $out"; rc=1; return ;;
    esac
    if [ $# -ge 4 ]; then
        case $out in
        $4) echo "FAIL $0: $1: '$4' in: $out"; rc=1; return ;;
        esac
    fi
    echo "PASS $0: $1"
}

# The tree's install, built by the host's default compiler, with an empty
# environment (make's default CC, cc), then ahead of a PKG_CONFIG_PATH.
if host=$(cc -dumpmachine 2>/dev/null) && [ -n "$host" ]; then
    tree t-host "$host"
    pc "$work/stale-host" VLTE_STALE_PJ "$host"
    envs=
    show t-host vlte-mkpc-show
    check "empty environment: the tree's pjproject" ok '*HAVE_PJSIP=1*VLTE_TREE_PJ*' '*VLTE_STALE_PJ*'
    envs="PKG_CONFIG_PATH=$work/stale-host"
    show t-host vlte-mkpc-show
    check "a stale PKG_CONFIG_PATH in the environment: the tree's pjproject" ok \
          '*HAVE_PJSIP=1*VLTE_TREE_PJ*' '*VLTE_STALE_PJ*'
else
    echo "SKIP $0: host cases: cc -dumpmachine gave nothing"
fi

# From here on no system libpjproject (Homebrew's, a distribution's): the
# default pkg-config path is replaced by an empty directory.
iso="PKG_CONFIG_LIBDIR=$work/nolib"

# A tree install built for the build's target: the vendor (unknown, pc,
# apple), the OS version and arm64 = aarch64 do not count.
envs=$iso
show t-a64 CC="$work/cc-a64-linux" vlte-mkpc-show
check "aarch64-linux-gnu build, aarch64-unknown-linux-gnu tree: used" ok '*HAVE_PJSIP=1*VLTE_TREE_PJ*' '*left out*'
show t-x86 CC="$work/cc-x86-linux" vlte-mkpc-show
check "x86_64-linux-gnu (cross) build, x86_64-pc-linux-gnu tree: used" ok '*HAVE_PJSIP=1*VLTE_TREE_PJ*' '*left out*'
show t-mac CC="$work/cc-arm64-mac" vlte-mkpc-show
check "arm64-apple-darwin build, aarch64-apple-darwin tree: used" ok '*HAVE_PJSIP=1*VLTE_TREE_PJ*' '*left out*'
envs="$iso DEB_HOST_GNU_TYPE=x86_64-linux-gnu"
show t-x86 CC="$work/cc-a64-linux" vlte-mkpc-show
check "DEB_HOST_GNU_TYPE x86_64-linux-gnu, x86_64 tree: used" ok '*HAVE_PJSIP=1*VLTE_TREE_PJ*' '*left out*'

# A tree install built for another target: left out, one line saying so,
# then whatever pkg-config finds otherwise.
envs="$iso PKG_CONFIG_PATH=$work/sys-mac"
show t-x86 CC="$work/cc-arm64-mac" vlte-mkpc-show
check "macOS build, Linux x86_64 tree: left out for the system's" ok \
      '*left out: built for x86_64-pc-linux-gnu, not for this build*arm64-apple-darwin25.6.0*HAVE_PJSIP=1*VLTE_SYS_PJ*' '*VLTE_TREE_PJ*'
envs=$iso
show t-x86 CC="$work/cc-a64-linux" vlte-mkpc-show
check "aarch64 Linux build, x86_64 tree, nothing else: left out, no PJSIP" ok \
      '*left out: built for x86_64-pc-linux-gnu*aarch64-linux-gnu*HAVE_PJSIP=0*' '*VLTE_TREE_PJ*'
show t-a64 CC="$work/cc-x86-linux" vlte-mkpc-show
check "x86_64 (cross) build, aarch64 tree: left out" ok \
      '*left out: built for aarch64-unknown-linux-gnu*x86_64-linux-gnu*HAVE_PJSIP=0*' '*VLTE_TREE_PJ*'

# Explicit selection.
envs=$iso
show t-a64 CC="$work/cc-a64-linux" PJPROJECT_PREFIX="$work/explicit-a64" vlte-mkpc-show
check "PJPROJECT_PREFIX built for the target: used ahead of the tree" ok \
      '*HAVE_PJSIP=1*VLTE_EXPLICIT_PJ*' '*VLTE_TREE_PJ*'
envs="$iso PJPROJECT_PREFIX=$work/t-x86/third_party/pjproject"
show t-x86 CC="$work/cc-arm64-mac" vlte-mkpc-show
check "PJPROJECT_PREFIX built for another target: make stops, both named" fail \
      '*through PJPROJECT_PREFIX*built for x86_64-pc-linux-gnu, but this build targets arm64-apple-darwin25.6.0*'
show t-x86 CC="$work/cc-arm64-mac" -n clean
check "make clean is never stopped" ok '*rm -f*'
envs="$iso PKG_CONFIG_PATH=$work/stale-x86"
show t-mac CC="$work/cc-a64-linux" vlte-mkpc-show
check "PKG_CONFIG_PATH built for another target (tree left out): make stops" fail \
      "*$work/stale-x86/libpjproject.pc*built for x86_64-pc-linux-gnu, but this build targets aarch64-linux-gnu*"
envs=$iso
show t-a64 CC="$work/cc-a64-linux" PJPROJECT_PREFIX="$work/nolib" vlte-mkpc-show
check "PJPROJECT_PREFIX without libpjproject.pc: make stops" fail '*PJPROJECT_PREFIX=*holds no lib/pkgconfig/libpjproject.pc*'
exit $rc
