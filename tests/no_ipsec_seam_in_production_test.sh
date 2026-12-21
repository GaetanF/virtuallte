#!/bin/sh
# The IPsec test seams (IMS_IPSEC_TESTING) are compiled in the IPsec test
# build only, never in an object of the daemon, nor in the test binary that
# runs ipsec = required as the daemon builds it. Checked with nm on the
# daemon's objects that hold them, which build wherever PJSIP and OpenSSL
# do (Darwin included), against the test binary that must carry every
# seam: a check that cannot see a seam where it is proves nothing where it
# is not.
#  - ims_service_ipsec.o: ims_service_test_ipsec (the worker-side test
#    function);
#  - ims_ipsec.o: ims_ipsec_test_on_set_expiry, ims_ipsec_test_slot,
#    ims_ipsec_test_fail_installs (an install of a temporary set refused);
#  - ims_service.o: ims_service_test_register_result (a REGISTER's end
#    handed to the service);
#  - tests/ims_ipsec_enable_test (optional fifth argument): all of them.
# Usage: tests/no_ipsec_seam_in_production_test.sh tests/ims_service_ipsec_test \
#            src/ims_service/ims_service_ipsec.o src/ims_service/ims_ipsec.o \
#            src/ims_service/ims_service.o [tests/ims_ipsec_enable_test]
set -u

usage="usage: $0 tests/ims_service_ipsec_test ims_service_ipsec.o ims_ipsec.o ims_service.o [ims_ipsec_enable_test]"
test_bin=${1:?$usage}
[ $# -eq 4 ] || [ $# -eq 5 ] || { echo "FAIL $usage"; exit 1; }
shift

# The anchor (a symbol every build of the object has) and the seams of
# each object, by its file name.
anchor_of() {
    case $(basename "$1") in
    ims_service_ipsec.o) echo ims_svc_ipsec_tx ;;
    ims_ipsec.o) echo ims_ipsec_on_challenge ;;
    ims_service.o) echo ims_service_init ;;
    ims_ipsec_enable_test) echo ims_service_init ;;
    *) echo "" ;;
    esac
}
seams_of() {
    case $(basename "$1") in
    ims_service_ipsec.o) echo ims_service_test_ipsec ;;
    ims_ipsec.o) echo ims_ipsec_test_on_set_expiry ims_ipsec_test_slot ims_ipsec_test_fail_installs ;;
    ims_service.o) echo ims_service_test_register_result ;;
    ims_ipsec_enable_test) echo ims_service_test_ipsec ims_ipsec_test_on_set_expiry \
                           ims_ipsec_test_slot ims_ipsec_test_fail_installs \
                           ims_service_test_register_result ;;
    *) echo "" ;;
    esac
}

for f in "$test_bin" "$@"; do
    if [ ! -f "$f" ]; then
        echo "FAIL $0: $f not found (it must be built first)"
        exit 1
    fi
done
if ! test_syms=$(nm "$test_bin"); then
    echo "FAIL $0: nm $test_bin failed"
    exit 1
fi
all=""
for obj in "$@"; do
    anchor=$(anchor_of "$obj")
    seams=$(seams_of "$obj")
    if [ -z "$anchor" ]; then
        echo "FAIL $0: $obj: not an object this check knows"
        exit 1
    fi
    for sym in $seams; do
        if ! printf '%s\n' "$test_syms" | grep -q "$sym"; then
            echo "FAIL $0: no $sym in $test_bin: the check cannot see the seam"
            exit 1
        fi
    done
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
    for sym in $seams; do
        case " $all " in *" $sym "*) ;; *) all="$all $sym" ;; esac
    done
done
echo "PASS $0:$all in the test build $test_bin, none in $*"
