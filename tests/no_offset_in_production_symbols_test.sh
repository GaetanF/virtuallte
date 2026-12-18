#!/bin/sh
# The daemon carries none of the test seams: the advance of
# ue_timers_now_ms() and the RLS heartbeat timeout setter exist only in test
# builds (VLTE_TEST_HOOKS), nor the SIP transaction timers' override, nor
# the AKAv2 password hook (VLTE_TEST_HOOKS), nor the configuration loader's
# buffer entry and wipe observer (-DUE_CONFIG_TESTING), nor the IPsec SA
# sets' expiry spy and slot accessor (-DIMS_IPSEC_TESTING); nor
# the USIM state's injected paths (S3-5d:
# usim_test_* and the bridge's path setter exist only with
# -DUSIM_STATE_TESTING, never in production), nor the test daemon's
# (tests/virtuallte-test: VLTE_USIM_TEST_ROOT, read by src/main.c).
# Given the test daemon too, the same checks must find its USIM seam: a
# check that cannot see the seam where it is proves nothing where it is not.
# Linux only, where the daemon is built: a missing daemon is a failure. On
# Darwin the daemon does not build, so the check is skipped, never passed.
# Usage: tests/no_offset_in_production_symbols_test.sh ./virtuallte [tests/virtuallte-test]
set -u

if [ "$(uname -s)" = Darwin ]; then
    echo "SKIP $0: the daemon does not build on Darwin (needs <linux/usb/raw_gadget.h>)"
    exit 0
fi
bin=${1:?usage: $0 ./virtuallte [tests/virtuallte-test]}
test_bin=${2:-}
if [ ! -f "$bin" ]; then
    echo "FAIL $0: $bin not found (the daemon must be built first)"
    exit 1
fi
if [ -n "$test_bin" ]; then
    if [ ! -f "$test_bin" ]; then
        echo "FAIL $0: $test_bin not found (the test daemon must be built first)"
        exit 1
    fi
    if ! test_syms=$(nm "$test_bin"); then
        echo "FAIL $0: nm $test_bin failed"
        exit 1
    fi
    for sym in state_bridge_test_set_usim_paths g_usim_test_root; do
        if ! printf '%s\n' "$test_syms" | grep -q "$sym"; then
            echo "FAIL $0: no $sym in the test daemon $test_bin: the check cannot see the seam"
            exit 1
        fi
    done
    if ! LC_ALL=C grep -a -q VLTE_USIM_TEST_ROOT "$test_bin"; then
        echo "FAIL $0: no VLTE_USIM_TEST_ROOT in the test daemon $test_bin: the check cannot see the seam"
        exit 1
    fi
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
if ! printf '%s\n' "$syms" | grep -q usim_state_open; then
    echo "FAIL $0: no usim_state_open in $bin (stripped?): nothing checked"
    exit 1
fi
for sym in ue_timers_test_advance_ms g_test_offset_ms \
           ue_ran_transport_test_set_hb_timeout \
           state_bridge_test_set_usim_paths g_usim_test_paths usim_test_ \
           state_bridge_test_ims_usim_ops state_bridge_test_usim_cmds \
           ims_reg_test_ \
           ims_sip_engine_test_set_timers \
           ue_instance_config_test_ ue_instance_config_load_with_buffer \
           ims_digest_test_ ims_ipsec_test_; do
    n=$(printf '%s\n' "$syms" | grep -c "$sym" || true)
    if [ "$n" != 0 ]; then
        echo "FAIL $0: $bin has $n $sym symbol(s)"
        exit 1
    fi
done
# The test daemon's environment variable, wherever it would be read.
if LC_ALL=C grep -a -q VLTE_USIM_TEST_ROOT "$bin"; then
    echo "FAIL $0: $bin reads VLTE_USIM_TEST_ROOT (the test daemon's USIM seam)"
    exit 1
fi
[ -z "$test_bin" ] || echo "the test daemon $test_bin carries the USIM seam (seen by these checks)"
echo "PASS $0: no VLTE_USIM_TEST_ROOT, ue_timers_to_mono_ms and usim_state_open present, no ue_timers_test_advance_ms, g_test_offset_ms, ue_ran_transport_test_set_hb_timeout, state_bridge_test_set_usim_paths, g_usim_test_paths, usim_test_* nor ims_sip_engine_test_set_timers in $bin"
