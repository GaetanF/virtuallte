#!/bin/sh
# A6 test_control_socket_collision, on the real daemon (Linux, usbip backend
# on the loopback, no gNB needed):
#   (a) a stale control.sock left by a killed daemon (socket file, no
#       listener) is replaced on start;
#   (b) a live control.sock is never replaced: a second daemon for the same
#       instance is refused by the instance lock before touching it;
#   and SIGTERM unlinks control.sock and exits 0;
#   (c) the instance lock survives the removal of the instance directory
#       (systemd removes /run/virtuallte/<i> when a unit stops): a second
#       daemon is still refused. The first one has lost its control.sock
#       (unreachable until restarted): accepted, the invariant is "never
#       two daemons with one name";
#   (d) --instance=NAME is honoured; an invalid name, from --instance=NAME
#       or from the config file name, exits 2;
#   (e) [ims] ipsec=required starts and serves its socket, with one WARN
#       under ipsec_policy=lab-compat, none under standard.
# Usage: tests/ctl_daemon_test.sh ./virtuallte
set -eu

DAEMON=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
TMP=$(mktemp -d)
export VLTE_RUNTIME_DIR="$TMP/run"
# The instances' USIM state directories (S3-5d) stay in the scratch tree:
# never under $HOME nor /var/lib (root ignores $XDG_STATE_HOME).
export XDG_STATE_HOME="$TMP/state"
if [ "$(id -u)" = 0 ]; then export STATE_DIRECTORY="$TMP/state/root"; else unset STATE_DIRECTORY; fi
PIDS=""

cleanup() {
    for p in $PIDS; do kill -9 "$p" 2>/dev/null || true; done
    rm -rf "$TMP"
}
trap cleanup EXIT
trap 'cleanup; exit 1' INT TERM

# Package build environments may forbid sockets: the only reason to SKIP.
if ! WHY=$(python3 -I -c '
import socket, sys, tempfile, os
d = tempfile.mkdtemp()
try:
    u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    u.bind(os.path.join(d, "probe.sock")); u.close()
except OSError as e:
    sys.exit("AF_UNIX socket unavailable: %s" % e)
finally:
    try: os.unlink(os.path.join(d, "probe.sock"))
    except OSError: pass
    os.rmdir(d)
try:
    t = socket.socket(); t.bind(("127.0.0.1", 0)); t.listen(1); t.close()
except OSError as e:
    sys.exit("TCP bind on 127.0.0.1 unavailable: %s" % e)
' 2>&1); then
    echo "SKIP tests/ctl_daemon_test.sh: $WHY"
    exit 0
fi

fail() {
    echo "ctl_daemon_test: FAIL: $*" >&2
    for f in "$TMP"/*.log; do
        [ -f "$f" ] || continue
        echo "--- $f" >&2
        tail -n 30 "$f" >&2
    done
    exit 1
}

# Free TCP (usbip) and UDP (gNB, nobody answers) ports on the loopback.
PORTS=$(python3 -I -c '
import socket
t = socket.socket(); t.bind(("127.0.0.1", 0))
u = socket.socket(type=socket.SOCK_DGRAM); u.bind(("127.0.0.1", 0))
print(t.getsockname()[1], u.getsockname()[1])')
USBIP_PORT=${PORTS% *}
GNB_PORT=${PORTS#* }

CONF="$TMP/ctltest.conf"
cat > "$CONF" <<EOF
[ran]
gnb_address=127.0.0.1
gnb_port=$GNB_PORT
[ims]
enabled=false
[usb]
backend=usbip
[usbip]
listen=127.0.0.1
port=$USBIP_PORT
[logging]
level=warn
EOF
SOCK="$VLTE_RUNTIME_DIR/ctltest/control.sock"

# ctl wait|hello|req [LINE]: talks to $SOCK with a bounded deadline.
#   wait   poll connect until the daemon serves the socket (10 s)
#   hello  print the hello line
#   req    print the response to LINE
ctl() {
    python3 -I - "$SOCK" "$@" <<'EOF'
import json, socket, sys, time
path, op = sys.argv[1], sys.argv[2]
deadline = time.monotonic() + 10
while True:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        s.connect(path)
        break
    except OSError:
        s.close()
        if op != "wait" or time.monotonic() > deadline:
            sys.exit("connect %s failed" % path)
        time.sleep(0.05)
f = s.makefile("rwb")
hello = f.readline()
if op in ("wait", "hello"):
    sys.stdout.write(hello.decode())
    sys.exit(0)
f.write((sys.argv[3] + "\n").encode())
f.flush()
sys.stdout.write(f.readline().decode())
EOF
}

field() {   # field JSON KEY: a top-level number/string of a JSON line
    python3 -I -c 'import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$1" "$2"
}

start() {   # start LOG: launch the daemon in the background, sets $PID
    "$DAEMON" --config "$CONF" > "$TMP/$1.log" 2>&1 &
    PID=$!
    PIDS="$PIDS $PID"
}

# Wait for a pid to exit within 10 s; sets $STATUS.
wait_exit() {
    i=0
    while kill -0 "$1" 2>/dev/null; do
        i=$((i + 1))
        [ $i -le 200 ] || fail "pid $1 did not exit"
        python3 -I -c 'import time; time.sleep(0.05)'
    done
    STATUS=0
    wait "$1" || STATUS=$?
}

# --- first daemon serves the socket ------------------------------------
start a
A=$PID
HELLO=$(ctl wait) || fail "daemon A never served $SOCK"
[ "$(field "$HELLO" pid)" = "$A" ] || fail "hello pid $(field "$HELLO" pid) != $A"
[ "$(field "$HELLO" instance)" = ctltest ] || fail "hello instance: $HELLO"
MODE=$(stat -c %a "$SOCK")
[ "$MODE" = 660 ] || fail "control.sock mode $MODE"
R=$(ctl req "1 status")
case "$R" in *'"ok":true'*'"instance":"ctltest"'*) ;; *) fail "status: $R" ;; esac
# The USIM state (S3-5d): reported, and here never "ok" (no USIM of the
# scratch tree is provisioned in the canonical registry), with one ERROR in
# the daemon log. Non-root, the state directory is under $XDG_STATE_HOME,
# whose virtuallte/ parent the daemon creates (0700).
case "$R" in *'"usim_state":"'*) ;; *) fail "status without usim_state: $R" ;; esac
case "$R" in *'"usim_state":"ok"'*) fail "usim_state ok without provisioning: $R" ;; esac
grep -q '\[ERR\].*usim_state: .*registration is not started' "$TMP/a.log" ||
    fail "no usim_state ERROR in the daemon log"
if [ "$(id -u)" != 0 ]; then
    [ -d "$XDG_STATE_HOME/virtuallte" ] || fail "no $XDG_STATE_HOME/virtuallte"
fi
# vlte usim (S3-5e): the daemon's own uid passes the peer check of the
# real socket (SO_PEERCRED / getpeereid); the root verbs never go through
# the daemon.
R=$(ctl req "u1 usim status")
case "$R" in *'"ok":true'*'"usim_state":"'*) ;; *) fail "usim status: $R" ;; esac
R=$(ctl req "u2 usim setup-host")
case "$R" in *'"code":"not_supported"'*) ;; *) fail "usim setup-host via the daemon: $R" ;; esac
R=$(ctl req "2 diag crypto status")
case "$R" in *'"ok":true'*'"crypto":false'*) ;; *) fail "diag crypto status: $R" ;; esac
# The IPsec export over the real socket (S3-A3): the daemon's own uid
# passes the peer check; then the crypto diagnostic is required; then IMS
# IPsec (here IMS is off). Never a key, never a file.
R=$(ctl req "e1 ims ipsec export wireshark")
case "$R" in *'"code":"not_supported"'*'diag crypto on'*) ;; *) fail "export without diag: $R" ;; esac
R=$(ctl req "e2 diag crypto on")
case "$R" in *'"ok":true'*) ;; *) fail "diag crypto on: $R" ;; esac
R=$(ctl req "e3 ims ipsec export wireshark")
case "$R" in *'"code":"not_supported"'*'not required'*) ;; *) fail "export with IMS off: $R" ;; esac
R=$(ctl req "e4 diag crypto off")
case "$R" in *'"ok":true'*) ;; *) fail "diag crypto off: $R" ;; esac

# --- (b) a live socket is never replaced --------------------------------
INODE=$(stat -c %i "$SOCK")
start b
B=$PID
wait_exit "$B"
[ "$STATUS" = 1 ] || fail "second daemon exit status $STATUS, want 1"
grep -q "already running" "$TMP/b.log" || fail "second daemon did not report the lock"
[ "$(stat -c %i "$SOCK")" = "$INODE" ] || fail "live control.sock replaced"
HELLO=$(ctl hello) || fail "daemon A no longer reachable"
[ "$(field "$HELLO" pid)" = "$A" ] || fail "socket now served by pid $(field "$HELLO" pid)"

# --- (a) a stale socket is replaced -------------------------------------
kill -9 "$A"
wait_exit "$A"
[ -S "$SOCK" ] || fail "killed daemon left no control.sock (test premise)"
if ctl hello >/dev/null 2>&1; then fail "stale control.sock still accepts"; fi
start c
C=$PID
HELLO=$(ctl wait) || fail "daemon C never served $SOCK"
[ "$(field "$HELLO" pid)" = "$C" ] || fail "stale socket not replaced (pid $(field "$HELLO" pid))"

# --- SIGTERM: socket removed, exit 0 ------------------------------------
kill -TERM "$C"
wait_exit "$C"
[ "$STATUS" = 0 ] || fail "SIGTERM exit status $STATUS, want 0"
[ ! -e "$SOCK" ] || fail "control.sock left after SIGTERM"

# --- (c) the lock survives the removal of the instance directory ---------
start d
D=$PID
HELLO=$(ctl wait) || fail "daemon D never served $SOCK"
[ "$(field "$HELLO" pid)" = "$D" ] || fail "hello pid $(field "$HELLO" pid) != $D"
rm -rf "$VLTE_RUNTIME_DIR/ctltest"          # what systemd does on unit stop
[ -f "$VLTE_RUNTIME_DIR/ctltest.lock" ] || fail "instance lock not in the base"
start e
E=$PID
wait_exit "$E"
[ "$STATUS" = 1 ] || fail "daemon E exit status $STATUS, want 1"
grep -q "already running" "$TMP/e.log" || fail "daemon E was not refused by the lock"
kill -0 "$D" 2>/dev/null || fail "daemon D died"
kill -TERM "$D"
wait_exit "$D"

# --- (d) --instance=NAME; invalid names exit 2 ---------------------------
"$DAEMON" --config "$CONF" --instance=ue9 > "$TMP/f.log" 2>&1 &
F=$!
PIDS="$PIDS $F"
SOCK="$VLTE_RUNTIME_DIR/ue9/control.sock"
HELLO=$(ctl wait) || fail "--instance=ue9 never served $SOCK"
[ "$(field "$HELLO" instance)" = ue9 ] || fail "--instance=ue9 hello: $HELLO"
kill -TERM "$F"
wait_exit "$F"
"$DAEMON" --config "$CONF" --instance=UE9 > "$TMP/g.log" 2>&1 &
wait_exit $!
[ "$STATUS" = 2 ] || fail "--instance=UE9 exit status $STATUS, want 2"
grep -q "first one a-z or 0-9" "$TMP/g.log" || fail "--instance=UE9: no usage"
cp "$CONF" "$TMP/Bad.conf"
"$DAEMON" --config "$TMP/Bad.conf" > "$TMP/h.log" 2>&1 &
wait_exit $!
[ "$STATUS" = 2 ] || fail "Bad.conf exit status $STATUS, want 2"
grep -q "invalid instance name" "$TMP/h.log" || fail "Bad.conf: no message"

# --- [ims] ipsec=required starts (with lab-compat: one WARN) ------------
sed -e 's/^enabled=false/enabled=true\nipsec=required/' "$CONF" > "$TMP/ipsec.conf"
grep -q '^ipsec=required' "$TMP/ipsec.conf" || fail "ipsec.conf premise"
for POLICY in standard lab-compat; do
    sed -e "s/^ipsec=required/ipsec=required\nipsec_policy=$POLICY/" "$TMP/ipsec.conf" \
        > "$TMP/ipsec-$POLICY.conf"
    "$DAEMON" --config "$TMP/ipsec-$POLICY.conf" --instance=ipsec1 > "$TMP/i-$POLICY.log" 2>&1 &
    I=$!
    PIDS="$PIDS $I"
    SOCK="$VLTE_RUNTIME_DIR/ipsec1/control.sock"
    ctl wait > /dev/null || fail "ipsec=required ($POLICY) never served $SOCK"
    R=$(ctl req "i1 status")
    case "$R" in *'"ok":true'*'"instance":"ipsec1"'*) ;; *) fail "ipsec=required status: $R" ;; esac
    kill -0 "$I" 2>/dev/null || fail "ipsec=required ($POLICY) daemon exited"
    if grep -q "refusing to start\|not available in this build" "$TMP/i-$POLICY.log"; then
        fail "ipsec=required ($POLICY): refusal logged"
    fi
    N=$(grep -c "ipsec_policy=lab-compat offers the weaker" "$TMP/i-$POLICY.log" || true)
    if [ "$POLICY" = lab-compat ]; then
        [ "$N" = 1 ] || fail "lab-compat: $N WARN lines, want 1"
    else
        [ "$N" = 0 ] || fail "standard: $N lab-compat WARN lines, want 0"
    fi
    kill -TERM "$I"
    wait_exit "$I"
    [ "$STATUS" = 0 ] || fail "ipsec=required ($POLICY) SIGTERM exit status $STATUS, want 0"
done

echo "ctl_daemon_test: test_control_socket_collision passed"
