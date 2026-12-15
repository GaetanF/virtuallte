#!/bin/sh
# Several real daemons at once, driven by the real `vlte` CLI (Linux, usbip
# backend on the loopback, no gNB needed). Covers the A6 scenarios on live
# daemons: parallel clients, global queue saturation, abrupt disconnect,
# crash restart, socket collision, plus instance selection and exit codes.
# Usage: tests/vlte_multi_instance_test.sh ./virtuallte
# Every wait is a bounded poll with a deadline; no fixed sleep synchronises.
set -eu

DAEMON=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
HERE=$(cd "$(dirname "$0")" && pwd)
VLTE_BIN="$HERE/../tools/vlte"
TMP=$(mktemp -d)
export VLTE_RUNTIME_DIR="$TMP/run"
# The instances' USIM state directories (S3-5d) stay in the scratch tree:
# never under $HOME nor /var/lib (root ignores $XDG_STATE_HOME).
export XDG_STATE_HOME="$TMP/state"
if [ "$(id -u)" = 0 ]; then export STATE_DIRECTORY="$TMP/state/root"; else unset STATE_DIRECTORY; fi
unset VLTE_INSTANCE || true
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
    echo "SKIP tests/vlte_multi_instance_test.sh: $WHY"
    exit 0
fi

fail() {
    echo "vlte_multi_instance_test: FAIL: $*" >&2
    for f in "$TMP"/*.log; do
        [ -f "$f" ] || continue
        echo "--- $f" >&2
        tail -n 30 "$f" >&2
    done
    exit 1
}

vlte() { python3 -I "$VLTE_BIN" "$@"; }
# vlte_rc VAR ARGS...: run vlte, output in $TMP/out and $TMP/err, rc in $VAR.
vlte_rc() {
    _var=$1; shift
    _rc=0
    vlte "$@" > "$TMP/out" 2> "$TMP/err" || _rc=$?
    eval "$_var=\$_rc"
}
jfield() {   # jfield JSON PATH...: dotted path into a JSON line
    python3 -I -c '
import json, sys
v = json.loads(sys.argv[1])
for k in sys.argv[2].split("."):
    v = v[k]
print(json.dumps(v) if isinstance(v, (bool, type(None))) else v)' "$1" "$2"
}

# Python helper for what the CLI cannot do: bounded polling on `vlte list`
# and raw control-socket clients.
cat > "$TMP/h.py" <<'EOF'
import json, os, socket, subprocess, sys, time

VLTE = os.environ["VLTE_BIN"]
RUN = os.environ["VLTE_RUNTIME_DIR"]


def listing():
    out = subprocess.run([sys.executable, "-I", VLTE, "list", "--json"],
                         capture_output=True, text=True, timeout=20)
    return {i["name"]: i for i in json.loads(out.stdout)["instances"]}


def wait(pairs, secs=20.0):
    """wait NAME=STATE...: poll `vlte list --json` until all match."""
    want = dict(p.split("=") for p in pairs)
    deadline = time.monotonic() + secs
    while True:
        got = listing()
        if all(got.get(n, {}).get("state") == s for n, s in want.items()):
            print(json.dumps(got, separators=(",", ":")))
            return 0
        if time.monotonic() > deadline:
            sys.exit("timeout waiting for %s; have %s" % (
                want, {n: i["state"] for n, i in got.items()}))
        time.sleep(0.05)


def conn(name, timeout=10):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(os.path.join(RUN, name, "control.sock"))
    f = s.makefile("rwb", buffering=0)
    hello = json.loads(f.readline())
    assert hello["event"] == "hello" and hello["instance"] == name, hello
    return s, f


def shut(s, f):
    """Close for real: the makefile holds the fd open until closed too."""
    f.close()
    s.close()


def readlines_until(f, n, secs=10):
    """Read exactly n JSON lines (replies; events skipped), bounded."""
    out, deadline = [], time.monotonic() + secs
    while len(out) < n:
        if time.monotonic() > deadline:
            sys.exit("timeout: got %d of %d replies" % (len(out), n))
        line = f.readline()
        if not line:
            sys.exit("connection closed after %d of %d replies" % (len(out), n))
        msg = json.loads(line)
        if "id" in msg:
            out.append(msg)
    return out


def flood(name, clients=12, per=40, rounds=5):
    """12 clients (cap 16) each pipeline `per` status lines in one write:
    12 x 8 per-client slots exceed the global queue of 64, so some replies
    must be `overloaded` with the global reason ("control queue full"), not
    only the per-client one. Never blocks; one reply per request."""
    glob = ok = ovl = 0
    for _ in range(rounds):
        cs = [conn(name) for _ in range(clients)]
        for ci, (s, f) in enumerate(cs):
            f.write(b"".join(b"c%dr%d status\n" % (ci, i) for i in range(per)))
        for ci, (s, f) in enumerate(cs):
            replies = readlines_until(f, per)
            ids = sorted(r["id"] for r in replies)
            assert ids == sorted("c%dr%d" % (ci, i) for i in range(per)), \
                "client %d: ids differ" % ci
            for r in replies:
                if r["ok"]:
                    ok += 1
                else:
                    assert r["error"]["code"] == "overloaded", r
                    ovl += 1
                    glob += "control queue full" in r["error"]["message"]
        for s, f in cs:
            shut(s, f)
        if glob:
            break
    assert ok > 0, "no request served"
    assert glob > 0, "no global-queue overloaded in %d rounds (%d overloaded)" % (rounds, ovl)
    # the daemon is still healthy: a fresh client gets an answer
    s, f = conn(name)
    f.write(b"z status\n")
    r = readlines_until(f, 1)[0]
    assert r["ok"] and r["result"]["instance"] == name, r
    shut(s, f)
    print("%s: %d ok, %d overloaded (%d global)" % (name, ok, ovl, glob))


def too_many(name, secs=10):
    """16 clients max: the 17th is told `overloaded` and closed. Earlier
    connections are reaped asynchronously: retry until all 16 get in."""
    deadline = time.monotonic() + secs
    while True:
        cs = []
        try:
            for _ in range(16):
                cs.append(conn(name))
            break
        except (AssertionError, OSError, ValueError):
            for c, g in cs:
                shut(c, g)
            if time.monotonic() > deadline:
                sys.exit("16 fresh connections not accepted within %ss" % secs)
            time.sleep(0.05)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(os.path.join(RUN, name, "control.sock"))
    f = s.makefile("rb", buffering=0)
    lines = []
    while True:
        line = f.readline()
        if not line:
            break
        lines.append(json.loads(line))
    assert any(m.get("event") == "error" and m.get("code") == "overloaded"
               for m in lines), lines
    for c, g in cs:
        shut(c, g)
    shut(s, f)


def abrupt(name):
    """RST-close a subscribed client mid-reply; a bystander subscriber must
    still get its events and the daemon its requests."""
    import struct
    bs, bf = conn(name)
    bf.write(b"b1 subscribe\n")
    assert readlines_until(bf, 1)[0]["ok"]
    for variant in range(2):
        s, f = conn(name)
        f.write(b"a1 subscribe\n")
        assert readlines_until(f, 1)[0]["ok"]
        # a burst of requests, then close before reading the replies; with
        # SO_LINGER 0 the close is a RST. Variant 1 closes right after the
        # write (between request and execution on the EP0).
        f.write(b"".join(b"a%d status\n" % i for i in range(2, 40)))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        if not variant:
            f.readline()
        shut(s, f)
    # the bystander is alive: a request and an event (radio toggled by the
    # shell around this helper) both reach it.
    bf.write(b"b2 status\n")
    assert readlines_until(bf, 1)[0]["ok"]
    print("bystander ok")
    return bs, bf


def main():
    op, args = sys.argv[1], sys.argv[2:]
    if op == "wait":
        return wait(args)
    if op == "flood":
        return flood(args[0])
    if op == "toomany":
        return too_many(args[0])
    if op == "abrupt":
        return abrupt_with_event(args[0])
    sys.exit("unknown op " + op)


def abrupt_with_event(name):
    bs, bf = abrupt(name)
    # now provoke a state event with the real CLI and see the bystander get it
    env = dict(os.environ)
    for state in ("off", "on"):
        subprocess.run([sys.executable, "-I", VLTE, "-i", name, "radio", state],
                       check=True, capture_output=True, timeout=20, env=env)
    deadline, seen = time.monotonic() + 10, False
    while not seen and time.monotonic() < deadline:
        msg = json.loads(bf.readline())
        seen = msg.get("event") == "state"
    assert seen, "bystander got no state event after the abrupt disconnects"
    print("bystander event ok")
    shut(bs, bf)
    too_many(name)      # the RST-closed clients freed their slots


sys.exit(main() or 0)
EOF
export VLTE_BIN
H() { python3 -I "$TMP/h.py" "$@"; }

# ports: one usbip TCP port per daemon, one UDP port for the (silent) gNB
PORTS=$(python3 -I -c '
import socket
socks = [socket.socket() for _ in range(4)]
for s in socks: s.bind(("127.0.0.1", 0))
u = socket.socket(type=socket.SOCK_DGRAM); u.bind(("127.0.0.1", 0))
print(*(s.getsockname()[1] for s in socks), u.getsockname()[1])')
set -- $PORTS
P1=$1; P2=$2; P3=$3; GNB=$5
mkdir -p "$TMP/audio/sub"
AUDIO="$TMP/audio/ue1.sock"
AUDIO_DOTS="$TMP/audio/sub/../ue1.sock"

mkconf() {   # mkconf NAME USBIP_PORT AUDIO_SOCKET: $TMP/NAME.conf
    cat > "$TMP/$1.conf" <<EOF
[ran]
gnb_address=127.0.0.1
gnb_port=$GNB
[ims]
enabled=true
[voice]
enabled=true
audio_socket=$3
[usb]
backend=usbip
[usbip]
listen=127.0.0.1
port=$2
[logging]
level=warn
EOF
}
mkconf ue1 "$P1" "$AUDIO"
mkconf ue2 "$P2" "$TMP/audio/ue2.sock"
mkconf ue3 "$P3" "$AUDIO_DOTS"

start() {   # start NAME: daemon in the background, sets $PID, log NAME.log
    "$DAEMON" --config "$TMP/$1.conf" >> "$TMP/$1.log" 2>&1 &
    PID=$!
    PIDS="$PIDS $PID"
}
wait_exit() {   # wait_exit PID: bounded (10 s), sets $STATUS
    i=0
    while kill -0 "$1" 2>/dev/null; do
        i=$((i + 1))
        [ $i -le 200 ] || fail "pid $1 did not exit"
        python3 -I -c 'import time; time.sleep(0.05)'
    done
    STATUS=0
    wait "$1" || STATUS=$?
    PIDS=$(printf '%s\n' $PIDS | grep -vx "$1" | tr '\n' ' ') || true
}

# --- 1. two instances at once ----------------------------------------------
start ue1; PID1=$PID
start ue2; PID2=$PID
LIST=$(H wait ue1=running ue2=running) || fail "instances never ran: $LIST"
[ "$(jfield "$LIST" ue1.pid)" = "$PID1" ] || fail "ue1 pid mismatch: $LIST"
[ "$(jfield "$LIST" ue2.pid)" = "$PID2" ] || fail "ue2 pid mismatch: $LIST"
vlte_rc rc list
[ "$rc" = 0 ] && grep -q ue1 "$TMP/out" && grep -q ue2 "$TMP/out" \
    || fail "vlte list: rc $rc: $(cat "$TMP/out" "$TMP/err")"

# --- 2. no implicit selection among several --------------------------------
vlte_rc rc status
[ "$rc" = 3 ] || fail "status without --instance: rc $rc, want 3"
grep -q ue1 "$TMP/err" && grep -q ue2 "$TMP/err" \
    || fail "ambiguity message does not list both: $(cat "$TMP/err")"

# --- 3. selection: env, and --instance over env ----------------------------
S=$(VLTE_INSTANCE=ue2 vlte status --json) || fail "VLTE_INSTANCE=ue2 status"
[ "$(jfield "$S" instance)" = ue2 ] || fail "VLTE_INSTANCE=ue2 gave $S"
S=$(VLTE_INSTANCE=ue1 vlte -i ue2 status --json) || fail "-i over env"
[ "$(jfield "$S" instance)" = ue2 ] || fail "--instance did not win over the env: $S"
vlte_rc rc -i nosuch status
[ "$rc" = 3 ] || fail "unknown instance: rc $rc, want 3"

# --- 4. a command reaches one instance only ---------------------------------
R1=$(vlte -i ue1 status --json); R2=$(vlte -i ue2 status --json)
[ "$(jfield "$R1" radio.on)" = "false" ] || fail "ue1 radio initially: $R1"
[ "$(jfield "$R2" radio.on)" = "false" ] || fail "ue2 radio initially: $R2"
vlte -i ue2 radio on > /dev/null || fail "ue2 radio on"
[ "$(jfield "$(vlte -i ue2 status --json)" radio.on)" = "true" ] || fail "ue2 radio still off"
[ "$(jfield "$(vlte -i ue1 status --json)" radio.on)" = "false" ] || fail "ue1 radio changed by a ue2 command"
vlte -i ue2 radio off > /dev/null || fail "ue2 radio off"

# --- 5. parallel CLI clients on both instances at once ----------------------
# 12 per instance: under the daemon's 16-client cap even if a closed
# connection is not yet reaped.
i=0
while [ $i -lt 12 ]; do
    for n in ue1 ue2; do
        ( vlte -i $n status --json > "$TMP/par.$n.$i" 2>&1 ) &
        PARPIDS="${PARPIDS:-} $!"
    done
    i=$((i + 1))
done
for p in $PARPIDS; do wait "$p" || fail "a parallel status failed (pid $p)"; done
for f in "$TMP"/par.*; do
    n=${f#"$TMP"/par.}; n=${n%.*}
    [ "$(jfield "$(cat "$f")" instance)" = "$n" ] || fail "$f: $(cat "$f")"
done

# --- 6. saturation: overloaded replies, daemons stay healthy ----------------
H flood ue1 > "$TMP/flood1.out" 2>&1 & F1=$!
H flood ue2 > "$TMP/flood2.out" 2>&1 & F2=$!
wait $F1 || fail "flood ue1: $(cat "$TMP/flood1.out")"
wait $F2 || fail "flood ue2: $(cat "$TMP/flood2.out")"
H toomany ue1 || fail "17th client not refused with overloaded"
vlte_rc rc -i ue1 status
[ "$rc" = 0 ] || fail "ue1 unhealthy after saturation: rc $rc $(cat "$TMP/err")"

# --- 7. abrupt disconnects do not disturb other clients ---------------------
H abrupt ue1 || fail "abrupt disconnect"
vlte_rc rc -i ue1 status
[ "$rc" = 0 ] || fail "ue1 unhealthy after abrupt disconnects"

# --- 8. monitor, through the real CLI --------------------------------------
python3 -I "$VLTE_BIN" -i ue1 monitor --json > "$TMP/monitor.out" 2> "$TMP/monitor.err" &
MON=$!
PIDS="$PIDS $MON"
deadline=$(python3 -I -c 'import time; print(time.monotonic() + 15)')
state=off
while ! grep -q '"event":"state"' "$TMP/monitor.out" 2>/dev/null; do
    python3 -I -c 'import sys,time; sys.exit(time.monotonic() > float(sys.argv[1]))' "$deadline" \
        || fail "monitor saw no state event within 15 s: $(cat "$TMP/monitor.out" "$TMP/monitor.err")"
    # the subscription is racy by nature: toggle until a line shows up
    vlte -i ue1 radio $state > /dev/null || fail "radio $state"
    [ $state = off ] && state=on || state=off
done
kill "$MON" 2>/dev/null || true
wait "$MON" 2>/dev/null || true
PIDS=$(printf '%s\n' $PIDS | grep -vx "$MON" | tr '\n' ' ') || true
vlte -i ue1 radio off > /dev/null || fail "ue1 radio off"

# --- 9. same instance started twice: refused, first untouched ---------------
INODE=$(stat -c %i "$VLTE_RUNTIME_DIR/ue1/control.sock")
start ue1
wait_exit "$PID"
[ "$STATUS" = 1 ] || fail "second ue1: exit $STATUS, want 1"
grep -q "already running" "$TMP/ue1.log" || fail "second ue1 did not say 'already running'"
[ "$(stat -c %i "$VLTE_RUNTIME_DIR/ue1/control.sock")" = "$INODE" ] || fail "live ue1 socket replaced"
LIST=$(H wait ue1=running) || fail "ue1 lost after the second start"
[ "$(jfield "$LIST" ue1.pid)" = "$PID1" ] || fail "ue1 is no longer pid $PID1"
vlte_rc rc -i ue1 status
[ "$rc" = 0 ] || fail "ue1 does not answer after the second start"

# --- 10. audio socket shared through '..': refused --------------------------
start ue3
wait_exit "$PID"
[ "$STATUS" = 1 ] || fail "ue3 with ue1's audio socket: exit $STATUS, want 1"
grep -q "held by another instance" "$TMP/ue3.log" || fail "ue3 log: $(cat "$TMP/ue3.log")"
vlte_rc rc -i ue1 status
[ "$rc" = 0 ] || fail "ue1 unhealthy after ue3 attempt"

# --- 11. crash: stale, the other lives on, restart replaces -----------------
kill -9 "$PID2"
wait_exit "$PID2"
H wait ue2=stale ue1=running > /dev/null || fail "ue2 never listed stale"
vlte_rc rc -i ue2 status
[ "$rc" = 3 ] || fail "stale ue2: rc $rc, want 3"
grep -q "not running" "$TMP/err" || fail "stale message: $(cat "$TMP/err")"
vlte_rc rc -i ue1 status
[ "$rc" = 0 ] || fail "ue1 affected by ue2 crash"
start ue2; PID2N=$PID
LIST=$(H wait ue2=running) || fail "ue2 not running after restart"
[ "$(jfield "$LIST" ue2.pid)" = "$PID2N" ] || fail "ue2 restart not served by the new pid"
vlte_rc rc -i ue2 status
[ "$rc" = 0 ] || fail "restarted ue2 does not answer"

# --- 12. clean stop ---------------------------------------------------------
kill -TERM "$PID1" "$PID2N"
wait_exit "$PID1"; [ "$STATUS" = 0 ] || fail "ue1 SIGTERM exit $STATUS"
wait_exit "$PID2N"; [ "$STATUS" = 0 ] || fail "ue2 SIGTERM exit $STATUS"
[ ! -e "$VLTE_RUNTIME_DIR/ue1/control.sock" ] || fail "ue1 control.sock left"

echo "vlte_multi_instance_test: OK"
