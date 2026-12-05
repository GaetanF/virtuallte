#!/bin/sh
# Check the voice contract (MBIM voice service + PCM audio) against the
# Cuttlefish sources: compiles Cuttlefish's own mbim_voice_codec.cpp and the
# header helpers of modem_audio_bridge.cpp with VirtualLTE's C encoder and
# handler, and cross-checks bytes in both directions.
#
#   tools/check-cuttlefish-contract.sh /path/to/android-cuttlefish
#
# Needs a C and a C++17 compiler; with libmbim-glib (pkg-config mbim-glib,
# Debian: libmbim-glib-dev) it also parses our complete MBIM messages with
# the libmbim calls Cuttlefish makes. Nothing is installed or modified.
set -eu
CF_REPO=${1:?usage: $0 ANDROID_CUTTLEFISH_CHECKOUT}
CF=$CF_REPO/base/cvd/cuttlefish
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$HERE/../src
CODEC=$CF/host/commands/modem_simulator/mbim_voice_codec.cpp
BRIDGE=$CF/host/frontend/webrtc/modem_audio_bridge.cpp
for f in "$CODEC" "$BRIDGE" "${CODEC%.cpp}.h" "${BRIDGE%.cpp}.h" \
         "$CF/host/commands/modem_simulator/mbim_backend.h"; do
    [ -f "$f" ] || { echo "missing: $f" >&2; exit 2; }
done
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT INT TERM

# Include tree: the real Cuttlefish headers, except the backend and fd
# headers that pull in the whole tree, which are replaced by stubs.
mkdir -p "$W/inc/cuttlefish/host/commands/modem_simulator" \
         "$W/inc/cuttlefish/host/frontend/webrtc" \
         "$W/inc/cuttlefish/common/libs/fs"
cp "${CODEC%.cpp}.h" "$W/inc/cuttlefish/host/commands/modem_simulator/"
cp "${BRIDGE%.cpp}.h" "$W/inc/cuttlefish/host/frontend/webrtc/"
echo 'namespace cuttlefish { class SharedFD {}; }' \
    > "$W/inc/cuttlefish/common/libs/fs/shared_fd.h"

# MbimBackend: only VoiceCall and CallState are used by the codec; copy them
# verbatim out of the real header so a change there is seen here.
B=$CF/host/commands/modem_simulator/mbim_backend.h
{
    echo '#pragma once'
    echo '#include <cstdint>'
    echo '#include <string>'
    echo 'namespace cuttlefish { class MbimBackend { public:'
    sed -n '/^  enum StatusCode : uint32_t {/,/^  };/p' "$B"
    sed -n '/^  enum CallState : int {/,/^  };/p' "$B"
    sed -n '/^  struct VoiceCall {/,/^  };/p' "$B"
    echo '}; }'
} > "$W/inc/cuttlefish/host/commands/modem_simulator/mbim_backend.h"
grep -q 'call_id' "$W/inc/cuttlefish/host/commands/modem_simulator/mbim_backend.h" ||
    { echo "VoiceCall not found in $B" >&2; exit 2; }

# modem_audio_bridge.cpp: only the modem_audio namespace (header codec and
# format helpers); the bridge class needs the Cuttlefish fd/select libs.
{
    echo '#include "cuttlefish/host/frontend/webrtc/modem_audio_bridge.h"'
    echo 'namespace cuttlefish {'
    sed -n '/^namespace modem_audio {/,/^}  \/\/ namespace modem_audio/p' "$BRIDGE"
    echo '}'
} > "$W/bridge_helpers.cpp"

CC=${CC:-cc}
CXX=${CXX:-c++}
for c in mbim_frontend/mbim_voice.c mbim_frontend/mbim_wire.c \
         mbim_frontend/mbim_protocol.c mbim_frontend/mbim_handlers.c \
         mbim_frontend/mbim_connect.c mbim_frontend/mbim_indications.c \
         modem_state/modem_state.c common/sms_address.c \
         voice/voice_audio.c common/log.c common/utils.c; do
    "$CC" -std=gnu11 -O1 -g -c "$SRC/$c" -o "$W/$(basename "$c" .c).o"
done
# libmbim-glib (as used by Cuttlefish) adds the message-level checks.
MBIM_DEF= MBIM_LIBS= MBIM_SRC=
if pkg-config --exists mbim-glib 2>/dev/null; then
    MBIM_DEF=-DHAVE_LIBMBIM
    MBIM_LIBS=$(pkg-config --libs mbim-glib)
    # shellcheck disable=SC2046
    "$CXX" -std=c++17 -O1 -g -I"$W/inc" $(pkg-config --cflags mbim-glib) \
        -c "$HERE/cuttlefish-contract/libmbim_check.cpp" -o "$W/inc/libmbim_check.o"
    MBIM_SRC=$W/inc/libmbim_check.o
fi
# shellcheck disable=SC2086
"$CXX" -std=c++17 -O1 -g -I"$W/inc" -I"$SRC" $MBIM_DEF \
    "$HERE/cuttlefish-contract/check.cpp" "$CODEC" "$W/bridge_helpers.cpp" \
    "$W"/*.o $MBIM_SRC -o "$W/check" -pthread $MBIM_LIBS
"$W/check"
