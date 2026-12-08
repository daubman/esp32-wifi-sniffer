# OTA updates

## How it works

The firmware layout is factory + ota_0 + ota_1 (see partitions.csv). Once
per uplink window, right after publishing, the device fetches
`http://<OTA_HOST>:8088/version.txt`. If the contents differ from the
version string baked into the running firmware, it downloads
`http://<OTA_HOST>:8088/firmware.bin` into the next OTA slot and reboots.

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
