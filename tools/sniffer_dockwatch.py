#!/usr/bin/env python3
"""Standing dock watcher: detect any sniffer board attachment, capture identity
and blackbox immediately, log to dock-captures/. Run persistently; exits never.

Usage: python3 sniffer_dockwatch.py [--capture-secs 15]
"""
import glob, os, re, subprocess, sys, time, datetime

HERE = os.path.dirname(os.path.abspath(__file__))
CONSOLE = os.path.join(HERE, "sniffer_console.py")
OUTDIR = os.path.join(HERE, "..", "dock-captures")
os.makedirs(OUTDIR, exist_ok=True)

def ports():
    return sorted(glob.glob("/dev/cu.usbmodem*") + glob.glob("/dev/cu.usbserial*") + glob.glob("/dev/cu.wchusbserial*"))

def capture(port, secs):
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    out = os.path.join(OUTDIR, f"dock-{ts}.log")
    try:
        subprocess.run([sys.executable, CONSOLE, "--port", port, "--seconds", str(secs), "--out", out],
                       timeout=secs + 30, capture_output=True)
    except Exception as e:
        print(f"[dockwatch] capture error: {e}", flush=True)
    return out

def summarize(path):
    try:
        text = open(path, errors="replace").read()
    except Exception:
        return "capture unreadable"
    macs = sorted(set(re.findall(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", text)))
    boots = re.findall(r"boot #(\d+)", text)
    life = re.search(r"lifetime: pubs=(\d+) connfails=(\d+) noip=(\d+)", text)
    parts = []
    if macs: parts.append(f"macs={','.join(macs[:3])}")
    if boots: parts.append(f"boot#{max(int(b) for b in boots)}")
    if life: parts.append(f"pubs={life.group(1)} connfails={life.group(2)}")
    return " ".join(parts) or "no identity found in capture"

def main():
    secs = 15
    if "--capture-secs" in sys.argv:
        secs = int(sys.argv[sys.argv.index("--capture-secs") + 1])
    print(f"[dockwatch] watching for boards, captures -> {OUTDIR}", flush=True)
    attached = set()
    while True:
        now = set(ports())
        for p in now - attached:
            print(f"[dockwatch] BOARD ATTACHED on {p} at {datetime.datetime.now().isoformat()}", flush=True)
            out = capture(p, secs)
            print(f"[dockwatch] capture {out}: {summarize(out)}", flush=True)
        attached = now
        time.sleep(2)

if __name__ == "__main__":
    main()
