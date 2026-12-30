#!/bin/bash
# build + publish ota images for BOTH fleet architectures in one shot.
#
# one pinned docker toolchain builds esp32s3 and esp32c5 - there is no reason
# to maintain two, and one-tree/two-target is what keeps feature parity
# automatic. bumping the toolchain = changing IDF_IMAGE below, then running
# this script; the compile either passes for both targets or nothing ships.
#
# publish streams are per-target (firmware.bin/version.txt for s3 legacy
# names, firmware-c5.bin/version-c5.txt for c5) because a board that consumed
# the other architecture's image would be a manual-reflash brick.
set -e
cd "$(dirname "$0")/.."

IDF_IMAGE=${IDF_IMAGE:-espressif/idf:v6.1.1}
OTA_HOST=${OTA_HOST:-192.168.7.31}
OTA_DIR=${OTA_DIR:-/home/adaubman/wifi-sniffer-ota}

if grep -q "your-ssid" main/secrets.h 2>/dev/null; then
  echo "REFUSING BUILD: main/secrets.h still has template placeholders" >&2
  exit 1
fi

V=$(date +%Y%m%d%H%M%S)
printf '// overwritten by deploy script before each build\n#define FW_VERSION "%s"\n' "$V" > main/version.h

build_target() {
  local target=$1 builddir=$2 sdkcfg=$3
  echo "== building $target (sdkconfig: $sdkcfg, build dir: $builddir)"
  docker run --rm -v "$PWD:/project" -w /project \
    -e HOME=/tmp -e SDKCONFIG="$sdkcfg" \
    "$IDF_IMAGE" \
    bash -c "idf.py -B $builddir set-target $target >/dev/null && idf.py -B $builddir build" \
    || { echo "BUILD FAILED for $target - nothing published" >&2; exit 1; }
}

# s3 first: it is the larger fleet, and a tree that breaks s3 compilation
# should never reach the c5 stream either.
build_target esp32s3 build-s3 sdkconfig.s3
build_target esp32c5 build-c5 sdkconfig.c5

echo "== publishing version $V to $OTA_HOST:$OTA_DIR"
scp -q build-s3/wifi_sniffer.bin "$OTA_HOST:$OTA_DIR/firmware.bin.new"
scp -q build-c5/wifi_sniffer.bin "$OTA_HOST:$OTA_DIR/firmware-c5.bin.new"
echo -n "$V" | ssh "$OTA_HOST" "cat > $OTA_DIR/version.txt.new"
echo -n "$V" | ssh "$OTA_HOST" "cat > $OTA_DIR/version-c5.txt.new"
# atomic-ish activation: binaries land before version stamps, so no board
# ever sees a version whose binary is missing or half-written.
ssh "$OTA_HOST" "
  mv $OTA_DIR/firmware.bin.new $OTA_DIR/firmware.bin
  mv $OTA_DIR/firmware-c5.bin.new $OTA_DIR/firmware-c5.bin
  mv $OTA_DIR/version.txt.new $OTA_DIR/version.txt
  mv $OTA_DIR/version-c5.txt.new $OTA_DIR/version-c5.txt
"
echo "published ota version $V for esp32s3 + esp32c5 - both fleets self-update within one cycle"
echo "WATCH: per-board frame counters in victoriametrics for the next 10 minutes -"
echo "       a capture regression passes ota validation (mqtt still publishes) and"
echo "       only the data plane reveals it. rollback: git revert + rerun this script."
