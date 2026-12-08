#!/bin/bash
# build + publish an ota image. meant to run on the machine that hosts your
# ota directory (see docs/ota.md). adjust OTA_DIR to where your static
# server serves from.
set -e
OTA_DIR=${OTA_DIR:-/srv/sniffer-ota}
cd "$(dirname "$0")/.."
if grep -q "your-ssid" main/secrets.h 2>/dev/null; then
  echo "REFUSING BUILD: main/secrets.h still has template placeholders" >&2
  exit 1
fi
V=$(date +%Y%m%d%H%M%S)
printf '// overwritten by deploy script before each build\n#define FW_VERSION "%s"\n' "$V" > main/version.h
idf.py build
mkdir -p "$OTA_DIR"
cp build/wifi_sniffer.bin "$OTA_DIR/firmware.bin"
echo -n "$V" > "$OTA_DIR/version.txt"
echo "published ota version $V - devices will self-update within one cycle"
