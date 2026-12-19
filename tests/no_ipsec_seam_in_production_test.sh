#!/bin/sh
# ipsec = required runs in the IPsec test build only: its seam
# (ims_service_test_ipsec, IMS_IPSEC_TESTING) is compiled there and in no
# object of the daemon. Checked with nm on the daemon's object of the
# service's IPsec side, which builds wherever PJSIP and OpenSSL do (Darwin
# included), against the test binary that must carry the seam: a check
# that cannot see the seam where it is proves nothing where it is not.
# ims_service.o is not checked here: what IMS_IPSEC_TESTING changes in it
# is a static function (ipsec_available) that leaves no symbol either way.
# That the daemon refuses `required` is tests/ims_shutdown_test's.
# Usage: tests/no_ipsec_seam_in_production_test.sh \
#            src/ims_service/ims_service_ipsec.o tests/ims_service_ipsec_test
set -u

ipsec_obj=${1:?usage: $0 ims_service_ipsec.o tests/ims_service_ipsec_test}
test_bin=${2:?usage: $0 ims_service_ipsec.o tests/ims_service_ipsec_test}
seams="ims_service_test_ipsec"
anchor="ims_svc_ipsec_tx"

for f in "$ipsec_obj" "$test_bin"; do
    if [ ! -f "$f" ]; then
        echo "FAIL $0: $f not found (it must be built first)"
        exit 1
    fi
done
if ! test_syms=$(nm "$test_bin"); then
    echo "FAIL $0: nm $test_bin failed"
    exit 1
fi
for sym in $seams; do
    if ! printf '%s\n' "$test_syms" | grep -q "$sym"; then
        echo "FAIL $0: no $sym in $test_bin: the check cannot see the seam"
        exit 1
    fi
done
if ! syms=$(nm "$ipsec_obj"); then
    echo "FAIL $0: nm $ipsec_obj failed"
    exit 1
fi
# The object itself must be visible: an empty or stripped one would
# otherwise pass without having been checked.
if ! printf '%s\n' "$syms" | grep -q "$anchor"; then
    echo "FAIL $0: no $anchor in $ipsec_obj: nothing checked"
    exit 1
fi
for sym in $seams; do
    n=$(printf '%s\n' "$syms" | grep -c "$sym" || true)
    if [ "$n" != 0 ]; then
        echo "FAIL $0: $ipsec_obj has $n $sym symbol(s)"
        exit 1
    fi
done
echo "PASS $0: $seams in the test build $test_bin, none in $ipsec_obj"
