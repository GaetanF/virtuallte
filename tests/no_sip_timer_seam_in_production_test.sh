#!/bin/sh
# The SIP transaction timers keep PJSIP's values in production: their
# override (ims_sip_engine_test_set_timers, VLTE_TEST_HOOKS) is compiled in
# test builds only. Checked with nm on the daemon's object of the SIP engine,
# which builds wherever PJSIP does (Darwin included, where the daemon itself
# does not link), against a test binary that must carry the override: a
# check that cannot see the seam where it is proves nothing where it is not.
# Usage: tests/no_sip_timer_seam_in_production_test.sh \
#            src/ims_service/ims_sip_engine.o tests/ims_sip_tools_test \
#            [src/ims_service/ims_registration.o tests/ims_sip_recovery_test \
#             [src/ims_service/ims_call.o src/ims_service/ims_service_voice.o \
#              tests/ims_call_end_test src/ims_service/ims_service.o \
#              [src/ims_service/ims_levels.o tests/ims_sip_recovery_test]]]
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

# The registration's retry delay (RFC 5626 base-time and max-time) has a
# test seam as well, ims_reg_test_set_backoff: the same check on the
# daemon's object of the registration, against a test binary that uses it.
reg_obj=${3:-}
reg_test=${4:-}
[ -n "$reg_obj" ] || exit 0
reg_seam=ims_reg_test_set_backoff
for f in "$reg_obj" "$reg_test"; do
    if [ ! -f "$f" ]; then
        echo "FAIL $0: $f not found (it must be built first)"
        exit 1
    fi
done
if ! printf '%s\n' "$(nm "$reg_test")" | grep -q "$reg_seam"; then
    echo "FAIL $0: no $reg_seam in $reg_test: the check cannot see the seam"
    exit 1
fi
if ! syms=$(nm "$reg_obj"); then
    echo "FAIL $0: nm $reg_obj failed"
    exit 1
fi
if ! printf '%s\n' "$syms" | grep -q ims_reg_init; then
    echo "FAIL $0: no ims_reg_init in $reg_obj: nothing checked"
    exit 1
fi
for sym in $reg_seam g_test_backoff_base_ms g_test_backoff_max_ms \
           ims_reg_test_set_mark_extra g_test_mark_extra_ms; do
    n=$(printf '%s\n' "$syms" | grep -c "$sym" || true)
    if [ "$n" != 0 ]; then
        echo "FAIL $0: $reg_obj has $n $sym symbol(s)"
        exit 1
    fi
done
echo "PASS $0: $reg_seam in the test build $reg_test, none of $reg_seam, g_test_backoff_base_ms, g_test_backoff_max_ms, ims_reg_test_set_mark_extra, g_test_mark_extra_ms in $reg_obj (ims_reg_init present)"

# The call tests' seams: the in-dialog requests the UE never sends itself
# (re-INVITE, UPDATE, INFO: ims_call_test_request and the service's
# ims_service_test_call_request), media periods run at once
# (ims_service_test_media_frames), the audio STOPs decided
# (ims_service_test_audio_stops) and the worker's passes
# (ims_service_test_worker_cycles): the same check on the daemon's objects
# of the call layer and the voice service.
call_obj=${5:-}
voice_obj=${6:-}
call_test=${7:-}
svc_obj=${8:-}
[ -n "$call_obj" ] || exit 0
for f in "$call_obj" "$voice_obj" "$call_test" "$svc_obj"; do
    if [ ! -f "$f" ]; then
        echo "FAIL $0: $f not found (it must be built first)"
        exit 1
    fi
done
call_test_syms=$(nm "$call_test")
seams="ims_call_test_request ims_service_test_call_request ims_service_test_media_frames ims_service_test_audio_stops ims_service_test_worker_cycles"
for sym in $seams; do
    if ! printf '%s\n' "$call_test_syms" | grep -q "$sym"; then
        echo "FAIL $0: no $sym in $call_test: the check cannot see the seam"
        exit 1
    fi
done
for pair in "$call_obj:ims_call_mgr_create" "$voice_obj:ims_voice_cycle" \
            "$svc_obj:ims_service_init"; do
    obj=${pair%%:*}
    anchor=${pair#*:}
    if ! syms=$(nm "$obj"); then
        echo "FAIL $0: nm $obj failed"
        exit 1
    fi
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
echo "PASS $0: $seams in the test build $call_test, none in $call_obj, $voice_obj or $svc_obj"

# The recovery levels' N4 back-off has a test seam too,
# ims_levels_test_set_backoff: the same check on the daemon's object of the
# levels, against a test binary that uses it.
lv_obj=${9:-}
lv_test=${10:-}
[ -n "$lv_obj" ] || exit 0
lv_seam=ims_levels_test_set_backoff
for f in "$lv_obj" "$lv_test"; do
    if [ ! -f "$f" ]; then
        echo "FAIL $0: $f not found (it must be built first)"
        exit 1
    fi
done
if ! printf '%s\n' "$(nm "$lv_test")" | grep -q "$lv_seam"; then
    echo "FAIL $0: no $lv_seam in $lv_test: the check cannot see the seam"
    exit 1
fi
if ! syms=$(nm "$lv_obj"); then
    echo "FAIL $0: nm $lv_obj failed"
    exit 1
fi
if ! printf '%s\n' "$syms" | grep -q ims_levels_init; then
    echo "FAIL $0: no ims_levels_init in $lv_obj: nothing checked"
    exit 1
fi
for sym in $lv_seam g_test_n4_base_ms g_test_n4_max_ms; do
    n=$(printf '%s\n' "$syms" | grep -c "$sym" || true)
    if [ "$n" != 0 ]; then
        echo "FAIL $0: $lv_obj has $n $sym symbol(s)"
        exit 1
    fi
done
echo "PASS $0: $lv_seam in the test build $lv_test, none of $lv_seam, g_test_n4_base_ms, g_test_n4_max_ms in $lv_obj (ims_levels_init present)"
