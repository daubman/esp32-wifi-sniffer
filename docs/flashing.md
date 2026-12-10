# Flashing guide

Read AGENTS.md first - it carries the failure catalog this procedure is
designed around. The short version: flash sizes differ across the fleet,
bridge chips are unreliable write paths, and a flash that completes
"successfully" can still leave the board parked in download mode.

## The one-command path

```sh
python3 tools/sniffer_flash.py --bin-dir <dir-with-the-four-bins>
```

The tool parks the chip in download mode through the bridge control lines,
flashes bootloader + partition table + otadata + app through the native USB
port, resets through the bridge, and captures the first 40 seconds of boot
console to `/tmp/sniffer-boot.log`. **Read that log before walking away** -
a flash that verified but never boots the app is the single most common
failure in this fleet's history. If no boot output appears within 20s,
power-cycle the board once and look again before re-flashing.

## Flash size: always build and flash the universal 8MB image

The fleet contains BOTH 8MB and 16MB boards, indistinguishable from outside.
A 16MB image on an 8MB board does not degrade - it asserts in the bootloader
(`spi_flash: Detected size(8192k) smaller than the size in the binary image
header`) and the board boot-loops forever without running one byte of the
app. Every hour spent debugging such a board as a connectivity or power
problem is wasted. The universal 8MB image runs on both sizes; the extra
flash on 16MB boards is simply unused. esptool flash flags:

```
--flash-mode dio --flash-size 8MB --flash-freq 80m
```

## Port roles on dual-port boards

- **native USB** (short device name, e.g. `usbmodem101`): the flash/download
  path. esptool's "hard resetting via RTS pin" does NOT propagate through
  it - expect the board to need a power cycle or a bridge-side reset after
  flashing.
- **UART/COM bridge** (long hex device name): console output at 115200, and
  the working reset/control lines. NOT a reliable flash path - several fleet
  bridges corrupt the esptool stub upload (`Failed to write to target RAM
  (result was 0107: Checksum error)`), and retrying or lowering baud does
  not help. Do not fight it; use the native port.

If the chip will not enter download mode on its own: unplug, hold BOOT,
plug in, release BOOT after two seconds. Download mode is confirmed when
`esptool chip-id` syncs and prints the MAC.

## After flashing: what matters and what does not

The boot log should show: correct flash size detection, the blackbox flight
recorder banner, the first sniff window, and (on networks it can reach) a
connect + publish inside the first cycle. Historical guidance about warm
power rails and RF calibration was written before the fleet crash-loop was
root-caused to a main-task stack overflow - most "needs a cold power cycle
or auth fails forever" behavior was crash aftermath, not calibration. See
AGENTS.md for the full taxonomy.

## After the first flash

With `OTA_HOST` configured you should never need cables again - see
[ota.md](ota.md). The rollback machinery means even a bad push recovers on
its own, and the blackbox recorder means a board that does fail carries its
own evidence home.
