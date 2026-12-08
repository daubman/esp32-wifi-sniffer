#!/usr/bin/env python3
# terminal live dashboard for esp32-wifi-sniffer - zero infrastructure needed.
# subscribes to the mqtt broker and renders per-channel utilization, retries,
# talkers and probe activity as epochs arrive.
import argparse, json, time, sys
import paho.mqtt.client as mqtt

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=1883)
    ap.add_argument("--user")
    ap.add_argument("--password")
    ap.add_argument("--window", type=int, default=0, help="seconds to watch, 0 = forever")
    args = ap.parse_args()

    latest = {}

    def on_msg(c, u, m):
        try:
            parts = m.topic.split("/")
            if len(parts) == 3:
                latest.setdefault(parts[1], {})[parts[2]] = json.loads(m.payload)
        except Exception:
            pass

    cl = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1)
    cl.on_message = on_msg
    if args.user:
        cl.username_pw_set(args.user, args.password or "")
    cl.connect(args.host, args.port, 10)
    cl.subscribe("sniffer/#")
    cl.loop_start()
    t0 = time.time()
    try:
        while True:
            time.sleep(2)
            if args.window and time.time() - t0 > args.window:
                break
            render(latest)
    except KeyboardInterrupt:
        pass
    cl.loop_stop()

def render(latest):
    sys.stdout.write("\033[2J\033[H")  # clear
    print("esp32-wifi-sniffer live - %s" % time.strftime("%H:%M:%S"))
    for name in sorted(latest):
        s = latest[name].get("stats")
        if not s:
            continue
        print("\n=== %s  up=%ds cb=%d drops=%d ===" % (name, s.get("up", 0), s.get("cb", 0), s.get("drops", 0)))
        print(" ch  util%  retry%  data  mgmt  de  ht%   rssi_max")
        for ch in s.get("ch", []):
            dwe = ch.get("dwe", 0)
            if dwe < 100 or (ch["m"] + ch["d"]) < 5:
                continue
            util = ch.get("air", 0) / (dwe * 1000) * 100
            ret = ch["r"] / ch["d"] * 100 if ch["d"] else 0
            ht = ch.get("ht", 0) / ch["d"] * 100 if ch["d"] else 0
            bar = "#" * min(int(util), 40)
            print("%3d  %4.1f  %5.1f  %5d %5d %3d %4.0f  %5d  %s" % (
                ch["c"], util, ret, ch["d"], ch["m"], ch.get("de", 0), ht, ch.get("rm", 0), bar))
        talk = sorted(s.get("talk", []), key=lambda x: -x["air"])[:5]
        if talk:
            print(" top talkers (airtime):")
            for t in talk:
                print("   %s  %3dms  f=%4d  rssi=%d  ch%d" % (t["m"], t["air"] // 1000, t["f"], t["rssi"], t["ch"]))
        pr = latest[name].get("probes")
        if pr and pr.get("devs"):
            interesting = [d for d in pr["devs"] if d.get("s")][:5]
            if interesting:
                print(" probes:", ", ".join("%s->%s" % (d["m"][-5:], d["s"][:14]) for d in interesting))
    sys.stdout.flush()

if __name__ == "__main__":
    main()
