#!/bin/sh
# The SIP transaction timers keep PJSIP's values in production: their
# override (ims_sip_engine_test_set_timers, VLTE_TEST_HOOKS) is compiled in
# test builds only. Checked with nm on the daemon's object of the SIP engine,
# which builds wherever PJSIP does (Darwin included, where the daemon itself
# does not link), against a test binary that must carry the override: a
# check that cannot see the seam where it is proves nothing where it is not.
# Usage: tests/no_sip_timer_seam_in_production_test.sh \
#            src/ims_service/ims_sip_engine.o tests/ims_sip_tools_test
set -u

obj=${1:?usage: $0 src/ims_service/ims_sip_engine.o tests/ims_sip_tools_test}
test_bin=${2:?usage: $0 src/ims_service/ims_sip_engine.o tests/ims_sip_tools_test}
seam=ims_sip_engine_test_set_timers

for f in "$obj" "$test_bin"; do
    if [ ! -f "$f" ]; then
        echo "FAIL $0: $f not found (it must be built first)"
        exit 1
    fi
done
if ! test_syms=$(nm "$test_bin"); then
    echo "FAIL $0: nm $test_bin failed"
    exit 1
fi
if ! printf '%s\n' "$test_syms" | grep -q "$seam"; then
    echo "FAIL $0: no $seam in $test_bin: the check cannot see the seam"
    exit 1
fi
if ! syms=$(nm "$obj"); then
    echo "FAIL $0: nm $obj failed"
    exit 1
fi
# The engine itself must be visible: an empty or stripped object would
# otherwise pass without having been checked.
if ! printf '%s\n' "$syms" | grep -q ims_sip_engine_create; then
    echo "FAIL $0: no ims_sip_engine_create in $obj: nothing checked"
    exit 1
fi
for sym in $seam g_test_timers test_apply_timers; do
    n=$(printf '%s\n' "$syms" | grep -c "$sym" || true)
    if [ "$n" != 0 ]; then
        echo "FAIL $0: $obj has $n $sym symbol(s)"
        exit 1
    fi
done
echo "PASS $0: $seam in the test build $test_bin, none of $seam, g_test_timers, test_apply_timers in $obj (ims_sip_engine_create present)"
