#!/bin/sh
# The host data session and the IMS session of a real daemon against a network
# (tools/bench/fake_core) whose subscription allows IPv4, IPv6 or both: with no
# host to say otherwise the daemon asks for both, and takes the type the
# network allows. IMS registers with the first P-CSCF given: the IPv6 one where
# there are two, unless the IPv6 address never comes ("nora": both types, no
# Router Advertisement), when it falls to the IPv4 one after a bounded wait.
# The "-ipsec" ones have ipsec=required, against the registrar with IMS AKA.
# One daemon and one fake_core per type, on USIM states in a scratch tree as
# in vlte_sti_instances_test.sh.
# Linux only (the daemon does not build elsewhere).
# Usage: tests/vlte_ip_type_test.sh tests/virtuallte-test tests/virtuallte-usim-test
#            tools/bench/fake_core
set -eu

DAEMON=$1 ADMIN=$2 FAKE_CORE=$3
VLTE_BIN="$(dirname "$0")/../tools/vlte"
TMP=$(mktemp -d)
export VLTE_RUNTIME_DIR="$TMP/run" VLTE_USIM_TEST_ROOT="$TMP/usim"
unset VLTE_INSTANCE VLTE_USIM_TEST_META_UID STATE_DIRECTORY || true
PIDS=""

cleanup() {
    trap '' EXIT INT TERM HUP
    for p in $PIDS; do kill -9 "$p" 2>/dev/null || true; done
    { for p in $PIDS; do wait "$p" || true; done; } 2>/dev/null
    rm -rf "$TMP"
}
trap cleanup EXIT
trap 'cleanup; exit 1' INT TERM HUP

fail() {
    echo "vlte_ip_type_test: FAIL: $*" >&2
    tail -n 30 "$TMP"/*.log >&2 || true
    exit 1
}

mkdir -m 0700 "$TMP/usim" "$TMP/state"
"$ADMIN" setup-host > "$TMP/admin.log" 2>&1 || fail "setup-host"

n=1
for type in ipv4 ipv6 ipv4v6 nora ipv6-ipsec ipv4v6-ipsec; do
    ipsec=disabled
    case $type in
    nora) allow="ipv4v6 --no-ra" ;;
    *-ipsec) allow="${type%-ipsec} --ims-ipsec" ipsec=required ;;
    *) allow=$type ;;
    esac
    PORTS=$(python3 -I -c '
import socket
t = socket.socket(); t.bind(("127.0.0.1", 0))
u = socket.socket(type=socket.SOCK_DGRAM); u.bind(("127.0.0.1", 0))
print(t.getsockname()[1], u.getsockname()[1])')
    imsi=20801000000020$n key=0${n}112233445566778899aabbccddeeff
    key=$(echo "$key" | cut -c1-32)
    cat > "$TMP/$type.conf" <<CONF_END
[sim]
sim_present=true
imsi=$imsi
mnc_length=2
key=$key
opc=$key
state_dir=$TMP/state/$type
[network]
mcc=208
mnc=01
dnn=internet
[ran]
gnb_address=127.0.0.1
gnb_port=${PORTS#* }
[ims]
enabled=true
ipsec=$ipsec
[voice]
enabled=false
[usb]
backend=usbip
[usbip]
listen=127.0.0.1
port=${PORTS% *}
busid=1-1
auto_attach=false
CONF_END
    mkdir -m 0700 "$TMP/state/$type"
    "$ADMIN" --config "$TMP/$type.conf" --instance "$type" provision --new-usim "$imsi" \
        confirm >> "$TMP/admin.log" 2>&1 || fail "provision $type"
    "$FAKE_CORE" -p "${PORTS#* }" --pdu-type $allow --subscriber "$imsi:$key:$key" \
        > "$TMP/core-$type.log" 2>&1 &
    PIDS="$PIDS $!"
    "$DAEMON" --config "$TMP/$type.conf" --instance "$type" > "$TMP/$type.log" 2>&1 &
    PIDS="$PIDS $!"
    n=$((n + 1))
done

# Each session as `vlte status` tells it, within 60 s for them all.
python3 -I - "$VLTE_BIN" <<'PY_END' || fail "the sessions are not the ones expected"
import json, subprocess, sys, time
V4, V6 = {"ipv4"}, {"ipv6", "ipv6_prefix_len", "gateway6"}
want = {"ipv4": V4, "ipv6": V6, "ipv4v6": V4 | V6, "nora": V4,
        "ipv6-ipsec": V6, "ipv4v6-ipsec": V4 | V6}
on, last, end = set(), {}, time.monotonic() + 60

def vlte(name, *args):
    return subprocess.run([sys.executable, "-I", sys.argv[1], "-i", name, *args],
                          capture_output=True, text=True, timeout=20)

while want and time.monotonic() < end:
    for name in list(want):
        if name not in on:
            if vlte(name, "radio", "on").returncode == 0:
                on.add(name)
            continue
        r = vlte(name, "--json", "status")
        if r.returncode:
            continue
        last[name] = d = json.loads(r.stdout)["data"]
        if d["state"] == "active" and want[name] <= d.keys():
            kind = "ipv4v6" if name == "nora" else name.removesuffix("-ipsec")
            assert d["type"] == kind and (V4 | V6) & d.keys() == want[name], d
            ims = vlte(name, "--json", "ims", "status")
            ims = json.loads(ims.stdout) if ims.returncode == 0 else {}
            if not ims.get("registered"):
                last[name] = ims
                time.sleep(0.1)
                continue
            assert ims["pcscf"] == ("10.46.255.1" if name in ("ipv4", "nora") else "2001:db8:ffff::1"), ims
            if name.endswith("-ipsec"):
                assert ims["ipsec"]["state"] == "established" and ims["ipsec"]["n_sets"] == 1, ims
            if "ipv6" in d:
                assert d["ipv6"].startswith("2001:db8:45:") and d["gateway6"].startswith("fe80:"), d
            print(name, "->", {k: d[k] for k in sorted((V4 | V6) & d.keys())},
                  "IMS registered with", ims["pcscf"])
            del want[name]
    time.sleep(0.1)
if want:
    sys.exit("not up in 60 s: %s" % {k: last.get(k) for k in want})
PY_END
