#!/bin/sh
# The daemon carries none of the test seams: the advance of
# ue_timers_now_ms() and the RLS heartbeat timeout setter exist only in test
# builds (VLTE_TEST_HOOKS).
# Linux only, where the daemon is built: a missing daemon is a failure. On
# Darwin the daemon does not build, so the check is skipped, never passed.
# Usage: tests/no_offset_in_production_symbols_test.sh ./virtuallte
set -u

if [ "$(uname -s)" = Darwin ]; then
    echo "SKIP $0: the daemon does not build on Darwin (needs <linux/usb/raw_gadget.h>)"
    exit 0
fi
bin=${1:?usage: $0 ./virtuallte}
if [ ! -f "$bin" ]; then
    echo "FAIL $0: $bin not found (the daemon must be built first)"
    exit 1
fi
if ! syms=$(nm "$bin"); then
    echo "FAIL $0: nm $bin failed"
    exit 1
fi
# The engine clock itself must be visible: a stripped or LTO-merged binary
# would otherwise pass without having been checked.
if ! printf '%s\n' "$syms" | grep -q ue_timers_to_mono_ms; then
    echo "FAIL $0: no ue_timers_to_mono_ms in $bin (stripped?): nothing checked"
    exit 1
fi
for sym in ue_timers_test_advance_ms g_test_offset_ms \
           ue_ran_transport_test_set_hb_timeout; do
    n=$(printf '%s\n' "$syms" | grep -c "$sym" || true)
    if [ "$n" != 0 ]; then
        echo "FAIL $0: $bin has $n $sym symbol(s)"
        exit 1
    fi
done
echo "PASS $0: ue_timers_to_mono_ms present, no ue_timers_test_advance_ms, g_test_offset_ms nor ue_ran_transport_test_set_hb_timeout in $bin"
