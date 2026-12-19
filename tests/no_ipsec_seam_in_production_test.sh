#!/bin/sh
# ipsec = required runs in the IPsec test build only: its seam
# (ims_service_test_ipsec, IMS_IPSEC_TESTING) is compiled there and in no
# object of the daemon. Checked with nm on the daemon's objects of the
# service and of its IPsec side, which build wherever PJSIP and OpenSSL do
# (Darwin included), against the test binary that must carry the seam: a
# check that cannot see the seam where it is proves nothing where it is not.
# That the daemon refuses `required` is tests/ims_shutdown_test's.
# Usage: tests/no_ipsec_seam_in_production_test.sh \
#            src/ims_service/ims_service_ipsec.o src/ims_service/ims_service.o \
#            tests/ims_service_ipsec_test
set -u

ipsec_obj=${1:?usage: $0 ims_service_ipsec.o ims_service.o tests/ims_service_ipsec_test}
svc_obj=${2:?usage: $0 ims_service_ipsec.o ims_service.o tests/ims_service_ipsec_test}
test_bin=${3:?usage: $0 ims_service_ipsec.o ims_service.o tests/ims_service_ipsec_test}
seams="ims_service_test_ipsec"

for f in "$ipsec_obj" "$svc_obj" "$test_bin"; do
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
for pair in "$ipsec_obj:ims_svc_ipsec_tx" "$svc_obj:ims_service_init"; do
    obj=${pair%%:*}
    anchor=${pair#*:}
    if ! syms=$(nm "$obj"); then
        echo "FAIL $0: nm $obj failed"
        exit 1
    fi
    # The object itself must be visible: an empty or stripped one would
    # otherwise pass without having been checked.
    if ! printf '%s\n' "$syms" | grep -q "$anchor"; then
        echo "FAIL $0: no $anchor in $obj: nothing checked"
        exit 1
    fi
    for sym in $seams; do
        n=$(printf '%s\n' "$syms" | grep -c "$sym" || true)
        if [ "$n" != 0 ]; then
            echo "FAIL $0: $obj has $n $sym symbol(s)"
            exit 1
        fi
    done
done
echo "PASS $0: $seams in the test build $test_bin, none in $ipsec_obj or $svc_obj"
