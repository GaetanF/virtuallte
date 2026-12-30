#!/bin/sh
# reg-await-auth is twice the Timer F the SIP stack applies (a choice of this UE
# that applies the note of TS 24.229 table 7.8.1, "2 times Timer F", to the
# UE's own Timer F): derived from the stack (ims_sip_engine_reg_await_auth_ms),
# never a constant of its own. Checked on the sources: no REG_AWAIT
# identifier holds a number, no reg_await variable is set from a number.
# The check first finds the derivation itself: a tree where it cannot be
# seen proves nothing.
# Usage: tests/no_reg_await_literal_test.sh [src-dir]
set -u

src=${1:-src}
if [ ! -d "$src" ]; then
    echo "FAIL $0: $src is not a directory"
    exit 1
fi
if ! grep -rqs 'ims_sip_engine_reg_await_auth_ms' "$src"; then
    echo "FAIL $0: no ims_sip_engine_reg_await_auth_ms in $src: nothing checked"
    exit 1
fi
# A #define of a REG_AWAIT name to a number, or a REG_AWAIT / reg_await
# name assigned or initialised from a number (casts and u/l suffixes too).
hits=$(grep -rnEis \
    -e '#[[:space:]]*define[[:space:]]+[A-Za-z0-9_]*REG_?AWAIT[A-Za-z0-9_]*[[:space:]]+\(?[[:space:]]*[0-9]' \
    -e 'reg_?await[A-Za-z0-9_]*[[:space:]]*=[[:space:]]*(\([^)]*\)[[:space:]]*)?[0-9]' \
    "$src" --include='*.c' --include='*.h' || true)
if [ -n "$hits" ]; then
    echo "FAIL $0: a reg-await-auth number in $src:"
    printf '%s\n' "$hits"
    exit 1
fi
echo "PASS $0: reg-await-auth derived (ims_sip_engine_reg_await_auth_ms), no REG_AWAIT number in $src"
