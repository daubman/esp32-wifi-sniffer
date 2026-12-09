#!/usr/bin/env python3
# one-command device flasher for the sniffer fleet. replaces the manual
# park/kick/pray dance that made flashing fragile:
#
#   1. park the chip in download mode via the bridge control lines
#   2. flash all four images through the native usb port
#   3. hard-reset into normal boot through the bridge
#   4. capture the first boot console output to a log
#
# usage: python3 sniffer_flash.py --bin-dir /tmp/fixbin [--no-boot-capture]
# after flashing, validate with tools/validate_device.py
import argparse, glob, os, subprocess, sys, time

def pick_ports():
    ports = sorted(glob.glob("/dev/cu.usbmodem*"))
    bridge = None
    native = None
    for p in ports:
        suffix = p.replace("/dev/cu.usbmodem", "")
        if len(suffix) > 4:
            bridge = p
        else:
            native = p
    return bridge, native

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin-dir", required=True)
    ap.add_argument("--baud", default="460800")
    ap.add_argument("--no-boot-capture", action="store_true")
    args = ap.parse_args()

    need = ["bootloader.bin", "partition-table.bin", "ota_data_initial.bin", "wifi_sniffer.bin"]
    for f in need:
        if not os.path.exists(os.path.join(args.bin_dir, f)):
            print("missing %s in %s" % (f, args.bin_dir), file=sys.stderr)
            return 1

    import serial
    bridge, native = pick_ports()
    if not bridge:
        print("no bridge port found - is the board attached?", file=sys.stderr)
        return 1
    print("bridge: %s  native: %s" % (bridge, native))

    # 1. park in download mode: io0 low, pulse en, hold io0 low
    print("parking in download mode...")
    b = serial.Serial(bridge, 115200, timeout=1)
    b.setDTR(True)
    b.setRTS(True)
    time.sleep(0.2)
    b.setRTS(False)
    time.sleep(1.5)
    b.close()   # NOTE: on these boards the lines hold after close in practice;
                # if a board refuses to stay parked the flash simply fails fast
    time.sleep(2)

    # re-enumeration can reshuffle ports; the download-mode native port is
    # whichever short-named port exists now
    _, native = pick_ports()
    if not native:
        print("no native port after parking", file=sys.stderr)
        return 1

    # 2. flash
    print("flashing via %s..." % native)
    esptool = [sys.executable, "-m", "esptool", "--chip", "esp32s3", "--port", native, "-b", args.baud, "write-flash",
               "0x0", os.path.join(args.bin_dir, "bootloader.bin"),
               "0x8000", os.path.join(args.bin_dir, "partition-table.bin"),
               "0xd000", os.path.join(args.bin_dir, "ota_data_initial.bin"),
               "0x10000", os.path.join(args.bin_dir, "wifi_sniffer.bin")]
    rc = subprocess.run(esptool, capture_output=True, text=True, timeout=240)
    if rc.returncode != 0:
        print("flash FAILED:\n" + (rc.stdout + rc.stderr)[-800:], file=sys.stderr)
        return 1
    print("flash ok, verified")

    if args.no_boot_capture:
        return 0

    # 3+4. reset into normal boot and capture console from byte zero
    print("resetting into app, capturing 40s of console to /tmp/sniffer-boot.log")
    here = os.path.dirname(os.path.abspath(__file__))
    subprocess.run([sys.executable, os.path.join(here, "sniffer_console.py"),
                    "--bridge", bridge, "--seconds", "40", "--out", "/tmp/sniffer-boot.log"],
                   timeout=60)
    print("boot log at /tmp/sniffer-boot.log")
    return 0

if __name__ == "__main__":
    sys.exit(main())
