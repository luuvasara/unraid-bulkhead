#!/bin/bash
# build.sh VERSION - build src/usr/local/sbin/bulkhead-oomd (and its copy bulkhead-procread): a static musl binary, compiled in an Alpine container
# on a build machine (DOCKER_CONTEXT picks another Docker host). Never on a server, nothing installed on a host.
# The image is pinned by digest, so the same source gives the same bytes; BUILDINFO records image, compiler and sha256.
# Generic x86-64 (no -march): runs on every x86-64 CPU Unraid supports (S1: no more than x86-64-v2).
set -euo pipefail
VER=${1:?usage: build.sh VERSION}
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$HERE/../../src/usr/local/sbin/bulkhead-oomd
IMG=alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
CTX=${DOCKER_CONTEXT:-}
docker ${CTX:+--context "$CTX"} run --rm -i "$IMG" sh -c '
  set -e
  apk add --no-cache gcc musl-dev binutils >/dev/null
  mkdir /b && cat > /b/oomd.c
  gcc -static -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -DVERSION="\"'"$VER"'\"" -o /b/oomd /b/oomd.c
  strip /b/oomd
  gcc --version | head -n 1 >&2
  cat /b/oomd' <"$HERE/bulkhead-oomd.c" >"$OUT.new" 2>"$HERE/.build.log"
chmod 755 "$OUT.new"
mv "$OUT.new" "$OUT"
# the reader of /proc files is the same program under its own file name: Bulkhead finds a left-over killer by its
# program file, and that must never match the reader
cp -p "$OUT" "$(dirname "$OUT")/bulkhead-procread.new"
mv "$(dirname "$OUT")/bulkhead-procread.new" "$(dirname "$OUT")/bulkhead-procread"
{ echo "version: $VER"; echo "image: $IMG"; echo "compiler: $(grep -m1 gcc "$HERE/.build.log")"
  echo "flags: -static -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong, strip"
  echo "sha256: $(sha256sum <"$OUT" | cut -d' ' -f1)"; } >"$HERE/BUILDINFO"
rm -f "$HERE/.build.log"
cat "$HERE/BUILDINFO"
