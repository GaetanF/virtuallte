#!/bin/sh
#
# Build the pinned pjproject release VirtualLTE links against (statically) on
# Linux, without vendoring its sources: no distribution ships libpjproject-dev.
#
#   tools/build-pjproject.sh      (installs into third_party/pjproject)
#
# Optional:
#   PJPROJECT_VERSION  (default 2.18)
#   PJPROJECT_SHA256   (default: the digest recorded for the pinned version)
#   PJPROJECT_PREFIX   (default: <repo>/third_party/pjproject)
#   PJPROJECT_CACHE    (default: <repo>/third_party/.cache)
#
# The checksum is mandatory: a reproducible build must not accept whatever the
# network returns. The digest for the pinned version is recorded below and
# verified on every run; overriding it is a deliberate re-pin.

set -eu

VERSION="${PJPROJECT_VERSION:-2.18}"
# SHA-256 of https://github.com/pjsip/pjproject/archive/refs/tags/2.18.tar.gz,
# recorded from the upstream release archive. This is the pinned digest the
# reproducible Linux build verifies; bump it deliberately together with
# VERSION. Override only for a deliberate re-pin.
SHA256="${PJPROJECT_SHA256:-3b5e875d6023e608b3230901cc50b08582d8483a647d0c11578ac29f39101634}"
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PREFIX="${PJPROJECT_PREFIX:-$HERE/../third_party/pjproject}"
CACHE="${PJPROJECT_CACHE:-$HERE/../third_party/.cache}"
TARBALL="$CACHE/pjproject-$VERSION.tar.gz"
URL="https://github.com/pjsip/pjproject/archive/refs/tags/$VERSION.tar.gz"
SRC="$CACHE/pjproject-$VERSION"

if [ -z "$SHA256" ]; then
    echo "error: PJPROJECT_SHA256 is required (pinned upstream checksum)" >&2
    echo "       example: PJPROJECT_SHA256=<sha256> $0" >&2
    exit 1
fi

command -v curl >/dev/null 2>&1 || { echo "error: curl required" >&2; exit 1; }
command -v tar  >/dev/null 2>&1 || { echo "error: tar required" >&2; exit 1; }

mkdir -p "$CACHE"

if [ ! -f "$TARBALL" ]; then
    echo "==> downloading pjproject $VERSION"
    curl -fL "$URL" -o "$TARBALL"
fi

echo "==> verifying checksum"
if command -v sha256sum >/dev/null 2>&1; then
    printf '%s  %s\n' "$SHA256" "$TARBALL" | sha256sum -c -
elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "$TARBALL" | awk '{print $1}')
    [ "$actual" = "$SHA256" ] || {
        echo "error: checksum mismatch: $actual != $SHA256" >&2
        exit 1
    }
else
    echo "error: sha256sum or shasum required" >&2
    exit 1
fi

echo "==> extracting"
rm -rf "$SRC"
mkdir -p "$SRC"
tar -xzf "$TARBALL" -C "$SRC" --strip-components=1

# IPv6 is off in PJSIP unless asked for. In config_site.h, not in CFLAGS: the
# header is installed, so what includes PJSIP is built with the same value.
echo "#define PJ_HAS_IPV6 1" >> "$SRC/pjlib/include/pj/config_site.h"

echo "==> configuring (prefix=$PREFIX)"
(
    cd "$SRC"
    # G.711 is built in; video and sound devices are not needed: call audio
    # goes through the VirtualLTE PCM socket, and headless CI stays reproducible.
    # No TLS/SRTP (out of scope): --disable-ssl drops the OpenSSL dependency.
    # The other codecs and media libraries are never used, and two of them
    # are not free software (iLBC: RFC 3951 code without a licence; G.722.1:
    # Polycom patent terms): none of them is built.
    CFLAGS="${CFLAGS:-} -fPIC" ./configure --prefix="$PREFIX" --disable-video \
        --disable-sound --disable-shared --disable-ssl \
        --disable-ilbc-codec --disable-g7221-codec --disable-gsm-codec \
        --disable-speex-codec --disable-speex-aec --disable-g722-codec \
        --disable-l16-codec \
        --disable-opencore-amr --disable-opus --disable-bcg729 \
        --disable-libsrtp --disable-libyuv --disable-libwebrtc
)

echo "==> building"
make -C "$SRC" -j"${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}"

echo "==> installing"
make -C "$SRC" install

echo "==> done"
echo "    export PKG_CONFIG_PATH=\"$PREFIX/lib/pkgconfig:\$PKG_CONFIG_PATH\""
pkg-config --modversion libpjproject 2>/dev/null || \
    PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig" pkg-config --modversion libpjproject
