# Flashing guide

## First flash

Any ESP32-S3 dev board works. Flash with esptool:

```sh
esptool --port /dev/ttyUSB0 --baud 460800 write-flash \
  --flash-mode dio --flash-size 16MB --flash-freq 80m \
  0x0 build/bootloader/bootloader.bin \
  0x8000 build/partition_table/partition-table.bin \
  0x10000 build/wifi_sniffer.bin
```

Adjust paths/ports for your platform (`/dev/cu.usbmodemXXXX` on macOS,
`COMx` on Windows). `idf.py flash` does the same thing if you have the full
ESP-IDF environment installed locally.

## Board-specific notes

### ESP32-S3 boards with two USB-C ports

Many S3 devkits have two ports: one labeled **USB** (native USB-OTG/JTAG,
directly on the chip) and one labeled **UART/COM** (a USB-serial bridge).

- The **USB** port is the reliable flashing path, but the chip does not
  auto-reset into the app afterward - tap RESET once when flashing finishes.
- If flashing fails with checksum errors or `Failed to write to target RAM`,
  put the chip in download mode manually: hold BOOT, tap RESET, release BOOT.
- Some macOS versions corrupt large serial writes through common bridge
  chips (CH343/CH9102). If every flash fails at the write stage on a Mac,
  use the native USB port instead of the UART port.

### After flashing: power-cycle, do not just reset

A board flashed while powered can come up with a warm power rail and stale RF
calibration state. The signature is subtle: the firmware runs, the survey
hears beacons fine, but authentication to the uplink AP expires repeatedly
(reason 2 / AUTH_EXPIRE) because the transmit path never calibrates. A true
cold power cycle (unplug, wait a few seconds, replug) fixes it. USB resets
and software restarts do not - they do not cycle the rail.

### Serial console

Logs go to UART0 at 115200. On dual-port boards that is the port labeled
UART/COM. Reading is reliable even where writing is not.

## After the first flash

If you configure `OTA_HOST` you should never need cables again - see
[ota.md](ota.md). The rollback machinery means even a bad push recovers on
its own.
