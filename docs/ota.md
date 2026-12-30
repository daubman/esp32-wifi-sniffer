# OTA updates

## How it works

The firmware layout is factory + ota_0 + ota_1 (see partitions.csv). Once
per uplink window, right after publishing, the device fetches
`http://<OTA_HOST>:8088/version.txt`. If the contents differ from the
version string baked into the running firmware, it downloads
`http://<OTA_HOST>:8088/firmware.bin` into the next OTA slot and reboots.

## Per-architecture streams

The fleet has two silicon architectures with incompatible images. Each
target consumes its own stream and can never see the other's:

| target   | version file      | firmware file      |
|----------|-------------------|--------------------|
| esp32s3  | `version.txt`     | `firmware.bin`     |
| esp32c5  | `version-c5.txt`  | `firmware-c5.bin`  |

A board that flashed the other architecture's image is a manual-reflash
brick (wrong instruction set - xtensa vs risc-v), so the streams are
separate by construction in `ota_update.c`, not by convention.

`tools/deploy.sh` builds BOTH targets with one pinned docker toolchain
(`espressif/idf:v6.1.1` - v6 supports s3 fully; two toolchains would be pure
overhead) and publishes both streams in one run. Feature parity is automatic
because both images compile from the same tree; target differences are
compile-time `#if` branches.

## Toolchain bumps

To move the fleet to a newer ESP-IDF: change `IDF_IMAGE` in
`tools/deploy.sh` (or export it), run the script. The compile either passes
for both targets or nothing ships. Major-version bumps will break compile
in the capture path first (rxctrl struct layouts change) - that is the
intended early warning, fix the shim before anything publishes. Runtime
regressions that pass compile are caught by the rollback machinery for
uplink breakage and by per-board frame-counter metrics for capture
breakage; rollback is checkout-of-last-good-tree + rerun deploy.sh, or copy
the `*.good` snapshot in the ota dir back over the live filenames.

## Safety model

`CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE` is on. New OTA firmware boots in the
pending-verification state and only validates itself after the first
successful MQTT publish. If uplink fails four times in a row, the device
reboots and the bootloader reverts to the previous slot. A broken build
(bad wifi creds, connect path broken, mqtt broken) self-heals in a few
minutes with no physical access.

## Server side

Any static file server works. Example with nginx in docker:

```sh
docker run -d --name sniffer-ota --restart unless-stopped \
  -p 8088:80 \
  -v /srv/sniffer-ota:/usr/share/nginx/html:ro nginx:alpine
```

Example build+publish script:

```sh
#!/bin/bash
set -e
cd /path/to/esp32-wifi-sniffer
V=$(date +%Y%m%d%H%M%S)
printf '#define FW_VERSION "%s"\n' "$V" > main/version.h
idf.py build
cp build/wifi_sniffer.bin /srv/sniffer-ota/firmware.bin
echo -n "$V" > /srv/sniffer-ota/version.txt
```

Port 8088 is hardcoded in ota_update.c - change it there if you want another
one. Plain HTTP is intentional: this is a firmware blob your own build
produced, on your own LAN. If you want TLS, esp_https_ota supports it with a
cert bundle, but that is out of scope for the default setup.
