#!/usr/bin/env python3
# continuous console capture for esp32 sniffer boards, done right:
# opens the serial port FIRST, then pulses the bridge reset lines, so boot
# output is captured from byte zero - no more attaching late and missing the
# one crash that mattered.
#
# usage: python3 sniffer_console.py [--bridge /dev/cu.usbmodemXXXX] [--seconds 60] [--out log.txt]
# if --bridge is omitted it picks the port whose name is NOT plain usbmodemNNN
# (the bridge chips enumerate with long hex names on these boards).
import argparse, serial, time, sys, glob

def pick_bridge():
    ports = sorted(glob.glob("/dev/cu.usbmodem*"))
    for p in ports:
        # bridge chips enumerate with long serial-ish suffixes; the native
        # usb-serial-jtag shows up as short numeric names
        suffix = p.replace("/dev/cu.usbmodem", "")
        if len(suffix) > 4:
            return p
    return ports[0] if ports else None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bridge")
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--out")
    ap.add_argument("--no-reset", action="store_true", help="capture without pulsing reset")
    ap.add_argument("--baud", type=int, default=115200)
    args = ap.parse_args()

    port = args.bridge or pick_bridge()
    if not port:
        print("no serial port found", file=sys.stderr)
        return 1
    out_f = open(args.out, "w") if args.out else None
    def emit(line):
        print(line, flush=True)
        if out_f:
            out_f.write(line + "\n")
            out_f.flush()

    s = serial.Serial(port, args.baud, timeout=1)
    if not args.no_reset:
        # normal boot: io0 high, pulse en. opening the port first is the whole
        # point - the reset lines only work because we hold them deliberately.
        s.setDTR(False)
        s.setRTS(True)
        time.sleep(0.3)
        s.setRTS(False)
    t0 = time.time()
    while time.time() - t0 < args.seconds:
        raw = s.readline()
        if not raw:
            continue
        line = raw.decode(errors="replace").rstrip()
        if line:
            emit("%7.2f %s" % (time.time() - t0, line))
    s.close()
    if out_f:
        out_f.close()
    return 0

if __name__ == "__main__":
    sys.exit(main())
