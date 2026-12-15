#!/bin/sh
# Four real daemons against one scripted loopback gNB (tools/bench/fake_core):
# each takes its own RLS link identity (STI), and a radio link failure of one
# renews its identity alone: the others keep theirs and their registration.
# The failure is a one-way loss, scripted with fake_core's `mute <ue>`: the
# gNB hears the UE and stops acknowledging its heartbeats.
# A daemon registers only with a provisioned USIM state (S3-5d), and four
# instances need four distinct USIMs (the USIM lock holds one per IMSI). The
# daemons are the test build (tests/virtuallte-test: the USIM registry and
# locks under $VLTE_USIM_TEST_ROOT), the four USIMs (distinct IMSI, K, OPc)
# are provisioned there as the user by tests/virtuallte-usim-test
# (setup-host, provision --new-usim), and fake_core knows the four
# subscribers' keys (--subscriber). Every check of the USIM state module
# runs as in production; only its registry and lock paths are a scratch tree.
# Linux only (the daemon does not build elsewhere).
# Usage: tests/vlte_sti_instances_test.sh tests/virtuallte-test tests/virtuallte-usim-test
#            [tools/bench/fake_core]
# Every wait is a bounded poll with a deadline; no fixed sleep synchronises.
set -eu

DAEMON=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
ADMIN=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
HERE=$(cd "$(dirname "$0")" && pwd)
FAKE_CORE=${3:-$HERE/../tools/bench/fake_core}
VLTE_BIN="$HERE/../tools/vlte"
TMP=$(mktemp -d)
export VLTE_RUNTIME_DIR="$TMP/run"
export VLTE_USIM_TEST_ROOT="$TMP/usim"
unset VLTE_INSTANCE VLTE_USIM_TEST_META_UID STATE_DIRECTORY || true
PIDS=""

cleanup() {
    trap '' EXIT INT TERM HUP
    for p in $PIDS; do
        pkill -9 -P "$p" 2>/dev/null || true   # the watchdog's sleep
        kill -9 "$p" 2>/dev/null || true
    done
    { for p in $PIDS; do wait "$p" || true; done; } 2>/dev/null
    rm -rf "$TMP"
}
trap cleanup EXIT
trap 'cleanup; exit 1' INT TERM HUP
# Whatever blocks, the script ends within 240 s (every wait below also has
# its own, shorter deadline).
( sleep 240; echo "vlte_sti_instances_test: FAIL: overall timeout" >&2; kill -TERM $$ ) &
PIDS="$PIDS $!"

if [ ! -x "$FAKE_CORE" ]; then
    echo "SKIP tests/vlte_sti_instances_test.sh: $FAKE_CORE is not built"
    exit 0
fi

fail() {
    echo "vlte_sti_instances_test: FAIL: $*" >&2
    echo "--- fake_core" >&2
    tail -n 40 "$TMP/core.out" >&2 2>/dev/null || true
    for f in "$TMP"/b*.log; do
        [ -f "$f" ] || continue
        echo "--- $f" >&2
        tail -n 15 "$f" >&2
    done
    exit 1
}

vlte() { python3 -I "$VLTE_BIN" "$@"; }

# The test build only: the production daemon would look for its USIM state
# in the canonical registry, never in this scratch tree.
LC_ALL=C grep -a -q VLTE_USIM_TEST_ROOT "$DAEMON" \
    || fail "$DAEMON is not the test daemon (tests/virtuallte-test)"
[ -x "$ADMIN" ] || fail "$ADMIN is not built"

# Bounded wait for a predicate (a shell command), 0.05 s apart.
# until_ok SECONDS DESCRIPTION COMMAND...
until_ok() {
    _secs=$1; _what=$2; shift 2
    _deadline=$(python3 -I -c 'import sys,time; print(time.monotonic() + float(sys.argv[1]))' "$_secs")
    while ! "$@"; do
        python3 -I -c 'import sys,time; sys.exit(time.monotonic() > float(sys.argv[1]))' "$_deadline" \
            || fail "timeout ($_secs s): $_what"
        python3 -I -c 'import time; time.sleep(0.05)'
    done
}

# ports: four usbip TCP ports (one per daemon), one UDP port for the gNB
PORTS=$(python3 -I -c '
import socket
socks = [socket.socket() for _ in range(4)]
for s in socks: s.bind(("127.0.0.1", 0))
u = socket.socket(type=socket.SOCK_DGRAM); u.bind(("127.0.0.1", 0))
print(*(s.getsockname()[1] for s in socks), u.getsockname()[1])')
set -- $PORTS
GNB=$5

# Four distinct USIMs: IMSI, K and OPc of instance bN.
imsi_of() { echo "20801000000010$1"; }
key_of() { echo "0${1}1${1}2${1}3${1}4${1}5${1}6${1}7${1}8${1}9${1}a${1}b${1}c${1}d${1}e${1}f${1}"; }
opc_of() { echo "${1}f${1}e${1}d${1}c${1}b${1}a${1}9${1}8${1}7${1}6${1}5${1}4${1}3${1}2${1}1${1}0"; }

mkconf() {   # mkconf N USBIP_PORT: instance bN
    cat > "$TMP/b$1.conf" <<CONF_END
[sim]
sim_present=true
imsi=$(imsi_of $1)
mnc_length=2
key=$(key_of $1)
opc=$(opc_of $1)
state_dir=$TMP/state/b$1
[network]
mcc=208
mnc=01
dnn=internet
[ran]
gnb_address=127.0.0.1
gnb_port=$GNB
[ims]
enabled=false
[voice]
enabled=false
[usb]
backend=usbip
[usbip]
listen=127.0.0.1
port=$2
busid=1-1
auto_attach=false
[logging]
level=warn
CONF_END
}

# The USIM states, as root would provision them on a host (here the user
# stands for root in the test build's registry): setup-host once, then one
# new-declared USIM per instance, in the instance's own state directory.
# Never --lab-zero-sqn.
mkdir -m 0700 "$TMP/usim" "$TMP/state"
"$ADMIN" setup-host > "$TMP/admin.log" 2>&1 || { cat "$TMP/admin.log" >&2; fail "setup-host"; }
i=1
for P in "$1" "$2" "$3" "$4"; do
    mkconf $i "$P"
    mkdir -m 0700 "$TMP/state/b$i"
    "$ADMIN" --config "$TMP/b$i.conf" --instance b$i provision --new-usim "$(imsi_of $i)" \
        confirm >> "$TMP/admin.log" 2>&1 || { cat "$TMP/admin.log" >&2; fail "provision b$i"; }
    i=$((i + 1))
done

mkfifo "$TMP/cmd"
"$FAKE_CORE" -p "$GNB" --cmd-fifo "$TMP/cmd" \
    --subscriber "$(imsi_of 1):$(key_of 1):$(opc_of 1)" \
    --subscriber "$(imsi_of 2):$(key_of 2):$(opc_of 2)" \
    --subscriber "$(imsi_of 3):$(key_of 3):$(opc_of 3)" \
    --subscriber "$(imsi_of 4):$(key_of 4):$(opc_of 4)" > "$TMP/core.out" 2>&1 &
PIDS="$PIDS $!"
core_up() { grep -q "listening" "$TMP/core.out"; }
until_ok 10 "fake_core did not start" core_up

for i in 1 2 3 4; do
    "$DAEMON" --config "$TMP/b$i.conf" --instance b$i >> "$TMP/b$i.log" 2>&1 &
    PIDS="$PIDS $!"
done

ctl_up() { [ -S "$VLTE_RUNTIME_DIR/b$1/control.sock" ]; }
for i in 1 2 3 4; do
    until_ok 30 "b$i control socket" ctl_up $i
done
for i in 1 2 3 4; do
    vlte -i b$i radio on > /dev/null || fail "b$i radio on"
done

# fake_core numbers its UEs in the order it first hears them: ue0..ue3.
registered_count() {   # registered_count UE: milestone lines "ueN ... registered"
    grep -c "^ue$1 [^ ]* registered\$" "$TMP/core.out" || true
}
all_registered() {
    for u in 0 1 2 3; do
        [ "$(registered_count $u)" -ge 1 ] || return 1
    done
}
until_ok 40 "the four UEs registered" all_registered

sti_of() {   # sti_of UE: the identity last heard, 0x...
    grep "^ue$1 [^ ]* link identity" "$TMP/core.out" | tail -n 1 | sed 's/.* //'
}
renewals_of() {
    grep -c "^ue$1 [^ ]* link identity renewed" "$TMP/core.out" || true
}

# --- 1. four distinct identities -------------------------------------------
S0=$(sti_of 0); S1=$(sti_of 1); S2=$(sti_of 2); S3=$(sti_of 3)
for s in "$S0" "$S1" "$S2" "$S3"; do
    [ -n "$s" ] || fail "a UE has no link identity in the gNB's log"
done
[ "$(printf '%s\n' "$S0" "$S1" "$S2" "$S3" | sort -u | wc -l)" = 4 ] \
    || fail "link identities not distinct: $S0 $S1 $S2 $S3"
for u in 0 1 2 3; do
    [ "$(renewals_of $u)" = 0 ] || fail "ue$u renewed before any loss"
done

# --- 2. a one-way loss of ue2 renews its identity alone --------------------
reply_seen() { tail -n +"$((REPLY_FROM + 1))" "$TMP/core.out" | grep -q "^ok $REPLY_WORD"; }
core_cmd() {   # core_cmd WORD ARGS...: one command, its "ok WORD" reply
    REPLY_FROM=$(wc -l < "$TMP/core.out")
    REPLY_WORD=$1
    printf '%s\n' "$*" > "$TMP/cmd"
    until_ok 5 "reply to '$*'" reply_seen
}
core_cmd mute 2
renewed2() { [ "$(renewals_of 2)" -ge 1 ]; }
until_ok 20 "ue2 renewed its link identity" renewed2
[ "$(sti_of 2)" != "$S2" ] || fail "ue2's identity did not change"
core_cmd unmute 2

# --- 3. its recovery: one renewal, a new registration, the others untouched -
# The recovery path is fake_core's model, not the UE's choice: on an
# RRCSetupRequest (tools/bench/fake_core.c, serve(), the UL CCCH branch)
# fake_core clears its record of the UE (memset, keeping only address,
# index, mute flag and last STI) and, at the RRCSetupComplete, sends an
# Authentication Request (send_auth) whatever the UE's GUTI says. So the
# renewed UE registers again by a full authentication, security mode and
# Registration Accept ("registered" a second time); a GUTI-based update
# without authentication is not a path this model offers. The UEs that kept
# their identity send no RRCSetupRequest and register once.
recovered2() { [ "$(registered_count 2)" -ge 2 ]; }
until_ok 30 "ue2 registered again after the loss" recovered2
[ "$(renewals_of 2)" = 1 ] || fail "ue2 renewed $(renewals_of 2) times for one loss"
for u in 0 1 3; do
    [ "$(renewals_of $u)" = 0 ] || fail "ue$u renewed: an instance followed another's loss"
    [ "$(registered_count $u)" = 1 ] || fail "ue$u registered again: it was disturbed"
done
[ "$(sti_of 0)" = "$S0" ] && [ "$(sti_of 1)" = "$S1" ] && [ "$(sti_of 3)" = "$S3" ] \
    || fail "an unaffected instance changed its identity"
for p in $PIDS; do
    kill -0 "$p" 2>/dev/null || fail "pid $p died"
done
echo "four instances: identities $S0 $S1 $S2 $S3; ue2 renewed once ($(sti_of 2)), the others kept theirs"
