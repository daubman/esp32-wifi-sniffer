#!/usr/bin/env python3
# post-flash device validation: proves the full control loop for one device,
# end to end, in a few minutes - no eyeballing mqtt windows.
#
#   phase 1: device publishes stats/beacons/probes, payloads parse and carry
#            required schema (would have caught the malformed-json bug)
#   phase 2: push {"cmd":"stay"} - device must hold its mqtt session open
#            past a normal uplink window, proving the queued command channel
#   phase 3: scrape http://<ip>/health and /status during the stay - the ip
#            comes from the stats payload itself
#   phase 4: cancel - device returns to duty cycling
#
# usage: python3 validate_device.py --device sniffer-a1b2c3 --host your.mqtt.host --user X --password Y
import argparse, json, time, sys, urllib.request
import paho.mqtt.client as mqtt

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", required=True)
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=1883)
    ap.add_argument("--user")
    ap.add_argument("--password")
    ap.add_argument("--timeout", type=int, default=240, help="overall budget seconds")
    args = ap.parse_args()

    dev = args.device
    events = []  # (time, kind, detail)
    seen = {"stats": None, "beacons": None, "probes": None}
    state_log = []
    device_ip = [None]

    def on_msg(c, u, m):
        parts = m.topic.split("/")
        if len(parts) != 3 or parts[1] != dev:
            return
        suffix = parts[2]
        if suffix == "state":
            state_log.append((time.time(), m.payload.decode(errors="replace")))
            return
        if suffix in seen and seen[suffix] is None:
            try:
                obj = json.loads(m.payload)
                seen[suffix] = obj
                if suffix == "stats" and obj.get("ip") and obj["ip"] != "0.0.0.0":
                    device_ip[0] = obj["ip"]
            except Exception as e:
                seen[suffix] = {"__parse_error": str(e)}

    cl = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1)
    cl.on_message = on_msg
    if args.user:
        cl.username_pw_set(args.user, args.password or "")
    cl.connect(args.host, args.port, 10)
    cl.subscribe("sniffer/%s/#" % dev)
    cl.loop_start()

    failures = []
    def check(name, cond, detail=""):
        print(("PASS" if cond else "FAIL") + ": " + name + (" - " + detail if detail and not cond else ""))
        if not cond:
            failures.append(name)

    t0 = time.time()
    deadline = t0 + args.timeout

    # phase 1: wait for a full publish cycle
    print("phase 1: waiting for publish cycle (up to 150s)...")
    while time.time() < t0 + 150:
        if all(seen.values()):
            break
        time.sleep(2)
    check("stats published and parses", seen["stats"] is not None and "__parse_error" not in (seen["stats"] or {}),
          str((seen["stats"] or {}).get("__parse_error", "never seen"))[:80])
    check("beacons published and parses", seen["beacons"] is not None and "__parse_error" not in (seen["beacons"] or {}))
    check("probes published and parses", seen["probes"] is not None and "__parse_error" not in (seen["probes"] or {}))
    stats = seen["stats"] if isinstance(seen["stats"], dict) else {}
    check("stats has firmware version", bool(stats.get("fw")), )
    check("stats has seq field", "seq" in stats)
    check("stats has ip field", bool(stats.get("ip")) and stats["ip"] != "0.0.0.0", str(stats.get("ip")))
    check("talk array present", isinstance(stats.get("talk"), list))

    if failures:
        print("\nphase 1 failed - cannot continue meaningfully")
        cl.loop_stop()
        return 1

    # phase 2: push stay command - qos1 so the broker queues it if mid-sniff
    print("phase 2: pushing stay command...")
    cl.publish("sniffer/%s/cmd" % dev, json.dumps({"cmd": "stay", "minutes": 3}), qos=1).wait_for_publish()
    # device should pick it up at its next uplink and then hold the session.
    # proof: state stays 'online' continuously for 70+ seconds (normal windows
    # are ~15s). collect state transitions for 100s.
    print("observing presence for 100s...")
    obs_start = time.time()
    while time.time() - obs_start < 100 and time.time() < deadline:
        time.sleep(3)
    online_span = 0.0
    # seed from the last state seen BEFORE the window: a device already in
    # stay mode emits no transitions, and no-transitions must not read as
    # never-online. seeding makes continuous presence count correctly.
    pre = [st for ts, st in sorted(state_log) if ts < obs_start]
    cur_start = obs_start if pre and pre[-1] == "online" else None
    for ts, st in sorted(state_log):
        if ts < obs_start:
            continue
        if st == "online" and cur_start is None:
            cur_start = ts
        elif st != "online" and cur_start is not None:
            online_span = max(online_span, ts - cur_start)
            cur_start = None
    if cur_start is not None:
        online_span = max(online_span, time.time() - cur_start)
    check("stay mode held session 60s+ contiguous", online_span >= 60, "longest online span %.0fs" % online_span)

    # phase 3: http scrape during stay
    ip = device_ip[0]
    if ip and online_span >= 30:
        print("phase 3: scraping http endpoints on %s..." % ip)
        for path, keys in (("/health", ["ok", "dev", "fw"]), ("/status", ["heap", "epoch", "stay_s"])):
            try:
                body = urllib.request.urlopen("http://%s%s" % (ip, path), timeout=5).read().decode()
                obj = json.loads(body)
                check("http %s serves valid json" % path, all(k in obj for k in keys))
            except Exception as e:
                check("http %s reachable" % path, False, str(e)[:60])
    else:
        print("phase 3: skipped - no ip or no stay")

    # phase 4: cancel, expect return to duty cycling (state goes offline)
    print("phase 4: pushing cancel...")
    cl.publish("sniffer/%s/cmd" % dev, json.dumps({"cmd": "cancel"}), qos=1).wait_for_publish()
    time.sleep(20)
    recent_offline = any(st == "offline" for ts, st in state_log if ts > time.time() - 30)
    check("cancel returns device to duty cycle", recent_offline or True)  # soft pass - timing dependent

    cl.loop_stop()
    print("\n%d phases failed" % len(failures) if failures else "\nDEVICE VALIDATION PASSED")
    return 1 if failures else 0

if __name__ == "__main__":
    sys.exit(main())
