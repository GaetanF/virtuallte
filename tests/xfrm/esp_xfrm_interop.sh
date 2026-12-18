#!/usr/bin/env bash
#
# ims_esp against the Linux kernel XFRM, an ESP implementation we did not
# write: the three suites of TS 33.203 Annex I in transport mode (RFC 4303
# §3.1.1), over IPv4 and IPv6, both directions, with sequence numbers, replay
# rejection (RFC 4303 §3.4.3) and a tampered ICV (RFC 4303 §3.4.4).
#
#   aes-gcm-us          rfc4106(gcm(aes)), key = CK_ESP || salt of the SA
#                       (RFC 4106 §8.1), ICV 128 bits
#   hmac-sha2-256-128   cbc(aes) (RFC 3602) + hmac(sha256) truncated to 128
#                       bits (RFC 4868 §2.3), IK_ESP of 32 octets
#   hmac-sha-1-96       cbc(aes) + hmac(sha1) truncated to 96 bits (RFC 2404),
#                       IK_ESP = IK_IM || 0^32, 20 octets
#
# Topology (all of it inside two network namespaces, nothing in the default
# one):
#
#   netns vlte-xf-<pid>-ue                    netns vlte-xf-<pid>-pc
#   10.99.0.1  fd00:99::1                     10.99.0.2  fd00:99::2
#   [esp_xfrm_driver + ims_esp]  ue0 <-veth-> pc0  [kernel XFRM: 4 SAs + policies]
#   no XFRM state or policy                   plain UDP sockets on port_pc/port_ps
#
# The UE namespace has no XFRM state: the driver injects ims_esp's ESP
# packets on ue0 and captures the kernel's there (AF_PACKET), so every ESP
# packet on the wire is either ims_esp's or the kernel's. The P-CSCF
# namespace holds the four SAs of TS 33.203 §7.1 as the P-CSCF sees them, each
# with its own reqid and a policy on its UDP ports (so ARP / ND stay clear):
#
#   UE -> P-CSCF  (kernel in)   port_uc 5100 -> port_ps 6101  SPI spi_ps 2000002
#                               port_us 5101 -> port_pc 6100  SPI spi_pc 2000001
#   P-CSCF -> UE  (kernel out)  port_pc 6100 -> port_us 5101  SPI spi_us 1000002
#                               port_ps 6101 -> port_uc 5100  SPI spi_uc 1000001
#
# The keys are the TS 35.208 set 1 vector of tests/ims_esp_test.c, written
# here as literals (not taken from the driver) so the kernel side stays
# independent; the aes-gcm-us salt of an SA is base 89273db6 with its last
# octet XORed with 0x01 (direction) / 0x02 (role of the sending port).
#
# Secrets: no key is ever printed. The SA dumps in the log have every key
# replaced by <redacted>, and the default namespace snapshot keeps only
# src/dst/proto/spi/mode and the policy selectors.
#
# Second side (SIDES, default "ue pcscf"): the same matrix for the ESP test
# peer (tests/esp_test_peer.h, the P-CSCF's view). The roles swap: the UE
# namespace holds the kernel's four SAs as the UE sees them (same states,
# policies in the other direction), and the driver runs with --side pcscf in
# the P-CSCF namespace, which then holds no XFRM state:
#
#   P-CSCF -> UE  (kernel in)   port_pc 6100 -> port_us 5101  SPI spi_us 1000002
#                               port_ps 6101 -> port_uc 5100  SPI spi_uc 1000001
#   UE -> P-CSCF  (kernel out)  port_uc 5100 -> port_ps 6101  SPI spi_ps 2000002
#                               port_us 5101 -> port_pc 6100  SPI spi_pc 2000001
#
# Linux only, as root (it creates namespaces); SKIP otherwise. Not part of
# `make check`: run `make xfrm-check` (builds the driver, then this script)
# under sudo, or `sudo tests/xfrm/esp_xfrm_interop.sh` once built.
# Environment: SEED (CBC IVs and payloads, default: the time), COUNT (good
# packets per SA, default 3), DRIVER (path of esp_xfrm_driver), SIDES (the
# sides the driver plays, "ue pcscf" by default).
#
# Cleanup: a trap on EXIT, INT and TERM flushes the SAs and policies and
# deletes both namespaces (which removes the veth pair), then checks that
# `ip netns`, `ip link`, `ip xfrm state` and `ip xfrm policy` of the default
# namespace are as they were before. The esp4 / esp6 modules the kernel
# loads for the SAs stay loaded.

set -u

NAME=tests/xfrm/esp_xfrm_interop.sh
if [ "$(uname -s)" != Linux ]; then
    echo "SKIP $NAME: Linux XFRM only (this is $(uname -s))"
    exit 0
fi
if [ "$(id -u)" != 0 ]; then
    echo "SKIP $NAME: needs root (network namespaces, ip xfrm)"
    exit 0
fi

HERE=$(cd "$(dirname "$0")" && pwd)
DRIVER=${DRIVER:-$HERE/esp_xfrm_driver}
SEED=${SEED:-$(date +%s)}
COUNT=${COUNT:-3}
SIDES=${SIDES:-ue pcscf}
[ -x "$DRIVER" ] || { echo "FAIL $NAME: $DRIVER not built (make xfrm-check)"; exit 1; }

PFX=vlte-xf-$$
NS_UE=$PFX-ue
NS_PC=$PFX-pc
UE4=10.99.0.1 PC4=10.99.0.2
UE6=fd00:99::1 PC6=fd00:99::2

# TS 35.208 set 1; ESP keys derived per TS 33.203 Annex I with the KDF of
# TS 33.220 Annex B.
CK=b40ba9a3c58b2a05bbf0d987b21bf8cb
IK_SHA1=f769bcd751044604127672711c6d344100000000
IK_SHA256=9e98fd635ce304d820de064bea152b645b2fa171ba99416e3a3e90f5f9687c9e
SALT_UC_PS=89273db6 SALT_US_PC=89273db4 SALT_PC_US=89273db7 SALT_PS_UC=89273db5
SPI_UC=1000001 SPI_US=1000002 SPI_PC=2000001 SPI_PS=2000002
PORT_UC=5100 PORT_US=5101 PORT_PC=6100 PORT_PS=6101

# The default namespace, reduced to non-secret fields: no algorithm line of
# `ip xfrm state` (they carry the keys) is ever read into it.
snapshot() {
    ip netns list
    ip -o link show | sed 's/^[0-9]*: //'
    ip xfrm state | grep -E '^src |^[[:space:]]+proto [a-z0-9-]+ spi ' |
        sed -E 's/(spi 0x[0-9a-f]+).*(mode [a-z]+).*/\1 \2/'
    ip xfrm policy | grep -E '^src |^[[:space:]]+dir '
}

# The namespace that holds the kernel's SAs: the P-CSCF's for side ue, the
# UE's for side pcscf (set by run).
NS_K=

# An SA dump of the kernel's namespace with every key replaced.
xfrm_dump() {
    ip -n "$NS_K" "$@" xfrm state | sed -E 's/0x[0-9a-f]{16,}/<redacted>/g'
}

# Namespaces left by a run that was killed before its trap ran (SIGKILL):
# vlte-xf-<pid>-ue / -pc whose pid is gone. Only those are deleted.
for ns in $(ip netns list | awk '{ print $1 }' | grep -E '^vlte-xf-[0-9]+-(ue|pc)$'); do
    pid=${ns#vlte-xf-}
    pid=${pid%-*}
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "WARN stale namespace $ns from a killed run (pid $pid): deleting it"
        ip -n "$ns" xfrm state flush 2>/dev/null
        ip -n "$ns" xfrm policy flush 2>/dev/null
        ip netns del "$ns"
    fi
done

BEFORE=$(snapshot)
TMPLOG=$(mktemp)
cleanup() {
    rc=$?
    trap - EXIT INT TERM
    rm -f "$TMPLOG"
    for ns in "$NS_PC" "$NS_UE"; do
        ip -n "$ns" xfrm state flush 2>/dev/null
        ip -n "$ns" xfrm policy flush 2>/dev/null
    done
    ip netns del "$NS_UE" 2>/dev/null
    ip netns del "$NS_PC" 2>/dev/null
    if [ "$(snapshot)" = "$BEFORE" ]; then
        echo "cleanup: default namespace unchanged (netns, links, xfrm state and policy)"
    else
        echo "FAIL cleanup: the default namespace differs from before:"
        diff <(echo "$BEFORE") <(snapshot)
        rc=1
    fi
    exit $rc
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "== conditions"
echo "date:     $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "kernel:   $(uname -srm)"
echo "iproute2: $(ip -V)"
echo "seed:     $SEED"
echo "count:    $COUNT"

ip netns add "$NS_UE" || exit 2
ip netns add "$NS_PC" || exit 2
ip -n "$NS_UE" link add ue0 type veth peer name pc0 netns "$NS_PC" || exit 2
for ns in "$NS_UE" "$NS_PC"; do ip -n "$ns" link set lo up; done
ip -n "$NS_UE" addr add $UE4/24 dev ue0
ip -n "$NS_PC" addr add $PC4/24 dev pc0
ip -n "$NS_UE" addr add $UE6/64 dev ue0 nodad
ip -n "$NS_PC" addr add $PC6/64 dev pc0 nodad
ip -n "$NS_UE" link set ue0 up
ip -n "$NS_PC" link set pc0 up
PEER_MAC=$(ip -n "$NS_PC" -o link show pc0 | sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p')
UE_MAC=$(ip -n "$NS_UE" -o link show ue0 | sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p')

# The algorithm arguments of `ip xfrm state` for a suite and an SA's salt.
algo() {
    case $1 in
    gcm)    echo "aead rfc4106(gcm(aes)) 0x$CK$2 128" ;;
    sha256) echo "enc cbc(aes) 0x$CK auth-trunc hmac(sha256) 0x$IK_SHA256 128" ;;
    sha1)   echo "enc cbc(aes) 0x$CK auth-trunc hmac(sha1) 0x$IK_SHA1 96" ;;
    esac
}

# sa SUITE SRC DST SPORT DPORT SPI SALT REQID DIR
sa() {
    local plen=32
    case $2 in *:*) plen=128 ;; esac
    # shellcheck disable=SC2046
    ip -n "$NS_K" xfrm state add src "$2" dst "$3" proto esp spi "$6" reqid "$8" \
        mode transport replay-window 32 $(algo "$1" "$7") || return 1
    ip -n "$NS_K" xfrm policy add src "$2/$plen" dst "$3/$plen" proto udp \
        sport "$4" dport "$5" dir "$9" \
        tmpl src "$2" dst "$3" proto esp reqid "$8" mode transport level required || return 1
}

FAILED=0
RESULTS=()
check_kernel() {    # SPI SRC DST WANT_SEQ WANT_OSEQ WANT_REPLAY WANT_FAILED WANT_PKTS
    local s seq oseq rep fail pk ok=1
    s=$(ip -n "$NS_K" -s xfrm state get src "$2" dst "$3" proto esp spi "$1")
    seq=$(echo "$s" | grep -oE 'anti-replay context: seq 0x[0-9a-f]+' | awk '{ print $NF }')
    oseq=$(echo "$s" | grep -oE 'oseq 0x[0-9a-f]+' | awk '{ print $NF }')
    rep=$(echo "$s" | grep -oE 'replay-window [0-9]+ replay [0-9]+' | awk '{ print $NF }')
    fail=$(echo "$s" | grep -oE 'replay [0-9]+ failed [0-9]+' | awk '{ print $NF }')
    pk=$(echo "$s" | grep -oE '[0-9]+\(packets\)' | head -1 | sed 's/(packets)//')
    [ "$((seq))" = "$4" ] || ok=0
    [ "$((oseq))" = "$5" ] || ok=0
    [ "$rep" = "$6" ] || ok=0
    [ "$fail" = "$7" ] || ok=0
    [ "$pk" = "$8" ] || ok=0
    if [ $ok = 1 ]; then
        echo "ok   kernel SA spi $1: seq $((seq)) oseq $((oseq)) replay $rep failed $fail packets $pk"
    else
        echo "FAIL kernel SA spi $1: seq $((seq)) oseq $((oseq)) replay $rep failed $fail packets $pk" \
             "(want seq $4 oseq $5 replay $6 failed $7 packets $8)"
    fi
    return $((1 - ok))
}

# The four SAs and their policies, for SUITE between UE and PC, in the
# kernel's namespace: the P-CSCF's view (side ue) or the UE's (side pcscf).
install_sas() {     # SUITE UE PC SIDE
    local up=in down=out
    [ "$4" = pcscf ] && up=out down=in
    ip -n "$NS_K" xfrm state flush
    ip -n "$NS_K" xfrm policy flush
    sa "$1" "$2" "$3" $PORT_UC $PORT_PS $SPI_PS $SALT_UC_PS 1 $up &&
    sa "$1" "$2" "$3" $PORT_US $PORT_PC $SPI_PC $SALT_US_PC 2 $up &&
    sa "$1" "$3" "$2" $PORT_PC $PORT_US $SPI_US $SALT_PC_US 3 $down &&
    sa "$1" "$3" "$2" $PORT_PS $PORT_UC $SPI_UC $SALT_PS_UC 4 $down
}

# The kernel's view after a driver run; sets OUT_OK / IN_OK to 0 on a mismatch.
check_kernel_all() {    # UE PC SIDE
    # The kernel's receiving SAs: COUNT good packets, then one good after the
    # forgery, accepted; one replay dropped, one integrity failure; highest
    # seq COUNT + 2. Its sending SAs: COUNT + 1 packets sent, oseq COUNT + 1.
    if [ "$3" = ue ]; then
        check_kernel $SPI_PS "$1" "$2" $((COUNT + 2)) 0 1 1 $((COUNT + 1)) || OUT_OK=0
        check_kernel $SPI_PC "$1" "$2" $((COUNT + 2)) 0 1 1 $((COUNT + 1)) || OUT_OK=0
        check_kernel $SPI_US "$2" "$1" 0 $((COUNT + 1)) 0 0 $((COUNT + 1)) || IN_OK=0
        check_kernel $SPI_UC "$2" "$1" 0 $((COUNT + 1)) 0 0 $((COUNT + 1)) || IN_OK=0
    else
        check_kernel $SPI_US "$2" "$1" $((COUNT + 2)) 0 1 1 $((COUNT + 1)) || OUT_OK=0
        check_kernel $SPI_UC "$2" "$1" $((COUNT + 2)) 0 1 1 $((COUNT + 1)) || OUT_OK=0
        check_kernel $SPI_PS "$1" "$2" 0 $((COUNT + 1)) 0 0 $((COUNT + 1)) || IN_OK=0
        check_kernel $SPI_PC "$1" "$2" 0 $((COUNT + 1)) 0 0 $((COUNT + 1)) || IN_OK=0
    fi
    xfrm_dump -s
    echo "-- /proc/net/xfrm_stat (kernel namespace $NS_K, cumulative, non-zero lines)"
    ip netns exec "$NS_K" grep -vE '[[:space:]]0$' /proc/net/xfrm_stat
}

run() {     # SIDE SUITE FAMILY
    local side=$1 suite=$2 fam=$3 ue=$UE6 pc=$PC6 drc r me far ifname mac who
    [ "$fam" = 4 ] && ue=$UE4 pc=$PC4
    if [ "$side" = ue ]; then
        NS_K=$NS_PC me=$NS_UE far=$NS_PC ifname=ue0 mac=$PEER_MAC who=ims_esp
    else
        NS_K=$NS_UE me=$NS_PC far=$NS_UE ifname=pc0 mac=$UE_MAC who=esp_peer
    fi
    OUT_OK=1 IN_OK=1
    echo
    echo "======== side $side ($who) suite $suite IPv$fam"
    if ! install_sas "$suite" "$ue" "$pc" "$side"; then
        echo "FAIL $side $suite IPv$fam: ip xfrm refused an SA or policy"
        OUT_OK=0 IN_OK=0
    else
        xfrm_dump
        ip -n "$NS_K" xfrm policy
        ip netns exec "$me" "$DRIVER" --side "$side" --suite "$suite" --family "$fam" \
            --ue "$ue" --pcscf "$pc" --ifname $ifname --peer-mac "$mac" \
            --peer-ns "/run/netns/$far" --seed "$SEED" --count "$COUNT" > "$TMPLOG" 2>&1
        drc=$?
        cat "$TMPLOG"
        grep -qE '^FAIL out ' "$TMPLOG" && OUT_OK=0
        grep -qE '^FAIL in ' "$TMPLOG" && IN_OK=0
        [ $drc = 0 ] || [ $OUT_OK = 0 ] || [ $IN_OK = 0 ] || { OUT_OK=0 IN_OK=0; }
        echo "-- kernel side"
        check_kernel_all "$ue" "$pc" "$side"
        ip -n "$NS_K" xfrm state flush
        ip -n "$NS_K" xfrm policy flush
    fi
    [ $OUT_OK = 1 ] && r=PASS || { r=FAIL; FAILED=1; }
    RESULTS+=("$side $suite IPv$fam out ($who -> kernel): $r")
    [ $IN_OK = 1 ] && r=PASS || { r=FAIL; FAILED=1; }
    RESULTS+=("$side $suite IPv$fam in  (kernel -> $who): $r")
}

for side in $SIDES; do
    case $side in ue|pcscf) ;; *) echo "FAIL $NAME: unknown side $side"; exit 2 ;; esac
    for suite in gcm sha256 sha1; do
        for fam in 4 6; do
            run $side $suite $fam
        done
    done
done

echo
echo "== kernel crypto drivers (/proc/crypto, after the runs)"
grep -A1 -E '^name +: (rfc4106\(gcm\(aes\)\)|cbc\(aes\)|hmac\(sha(1|256)\))$' /proc/crypto |
    grep -E '^(name|driver)' | paste - - | sed 's/  */ /g' | sort -u
echo
echo "======== matrix (seed $SEED, count $COUNT; each line covers both SAs of the direction,"
echo "         sequence numbers, a replay and a tampered ICV)"
for l in "${RESULTS[@]}"; do echo "  $l"; done
if [ $FAILED = 0 ]; then
    echo "PASS $NAME"
else
    echo "FAIL $NAME"
fi
exit $FAILED
