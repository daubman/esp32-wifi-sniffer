#!/usr/bin/env python3
# mqtt-to-prometheus bridge for esp32-wifi-sniffer.
# subscribes to sniffer/# and exposes the latest epoch as prometheus metrics
# on :9109/metrics. scrape with prometheus or victoriametrics, then use the
# grafana dashboard in ../grafana/.
import argparse, json, time, threading
from http.server import HTTPServer, BaseHTTPRequestHandler
import paho.mqtt.client as mqtt

state = {}  # device -> topic-suffix -> payload dict
lock = threading.Lock()

def esc(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"')

def render():
    out = []
    with lock:
        snap = {k: dict(v) for k, v in state.items()}
    for dev, topics in sorted(snap.items()):
        s = topics.get("stats")
        if not s:
            continue
        lbl = 'device="%s"' % esc(dev)
        out.append('sniffer_uptime_seconds{%s} %s' % (lbl, s.get("up", 0)))
        out.append('sniffer_capture_callbacks{%s} %s' % (lbl, s.get("cb", 0)))
        out.append('sniffer_drops{%s} %s' % (lbl, s.get("drops", 0)))
        out.append('sniffer_sniff_window_ms{%s} %s' % (lbl, s.get("sniffms", 0)))
        out.append('sniffer_connect_failures{%s} %s' % (lbl, s.get("connfails", 0)))
        for ch in s.get("ch", []):
            c = ch.get("c", 0)
            dwe = ch.get("dwe", 0)
            cl_ = '%s,channel="%d"' % (lbl, c)
            out.append('sniffer_channel_airtime_us{%s} %d' % (cl_, ch.get("air", 0)))
            out.append('sniffer_channel_dwell_ms{%s} %d' % (cl_, dwe))
            if dwe > 0:
                out.append('sniffer_channel_utilization_ratio{%s} %.6f' % (cl_, ch.get("air", 0) / (dwe * 1000)))
            out.append('sniffer_channel_frames{%s,type="mgmt"} %d' % (cl_, ch.get("m", 0)))
            out.append('sniffer_channel_frames{%s,type="data"} %d' % (cl_, ch.get("d", 0)))
            out.append('sniffer_channel_frames{%s,type="ctrl"} %d' % (cl_, ch.get("x", 0)))
            out.append('sniffer_channel_frames{%s,type="misc"} %d' % (cl_, ch.get("e", 0)))
            out.append('sniffer_channel_retries{%s} %d' % (cl_, ch.get("r", 0)))
            out.append('sniffer_channel_deauths{%s} %d' % (cl_, ch.get("de", 0)))
            out.append('sniffer_channel_ht_frames{%s} %d' % (cl_, ch.get("ht", 0)))
            out.append('sniffer_channel_rssi_max{%s} %d' % (cl_, ch.get("rm", 0)))
            if ch.get("nf"):
                out.append('sniffer_channel_noise_floor_dbm{%s} %d' % (cl_, ch.get("nf", 0)))
            if ch.get("nfx"):
                out.append('sniffer_channel_noise_floor_max_dbm{%s} %d' % (cl_, ch.get("nfx", 0)))
        jb = s.get("jb", "")
        if jb:
            out.append('sniffer_joined_ap_rssi{%s,bssid="%s"} %d' % (lbl, esc(jb), s.get("jr", 0)))
            # join-quality: how many same-ssid bssids did this board hear
            # STRONGER than the one it joined - and by how much. healthy is
            # zero: the uplink logic targets the strongest survey hit. a
            # sustained positive value means the strongest ap cannot be
            # joined - the wedge signature at device level.
            aps = (topics.get("beacons") or {}).get("aps", [])
            joined_ssid = None
            joined_survey_rssi = None
            for b in aps:
                if b.get("b", "").lower() == jb.lower():
                    joined_ssid = b.get("s", "")
                    joined_survey_rssi = b.get("rssi")
                    break
            if joined_ssid is not None:
                ref = joined_survey_rssi if joined_survey_rssi is not None else s.get("jr", 0)
                stronger = [b.get("rssi", -99) for b in aps if b.get("s") == joined_ssid and b.get("b", "").lower() != jb.lower() and b.get("rssi", -99) > ref]
                out.append('sniffer_join_stronger_options{%s} %d' % (lbl, len(stronger)))
                out.append('sniffer_join_rssi_deficit_db{%s} %d' % (lbl, max(stronger) - ref if stronger else 0))
        for t in s.get("tracked", []):
            tl = '%s,mac="%s"' % (lbl, esc(t.get("m", "")))
            out.append('sniffer_tracked_frames{%s} %d' % (tl, t.get("f", 0)))
            out.append('sniffer_tracked_to_frames{%s} %d' % (tl, t.get("to", 0)))
            out.append('sniffer_tracked_retries{%s} %d' % (tl, t.get("r", 0)))
            out.append('sniffer_tracked_airtime_us{%s} %d' % (tl, t.get("air", 0)))
            out.append('sniffer_tracked_rssi_max{%s} %d' % (tl, t.get("rssi", 0)))
            for kind, key in (("probe_wild","pw"),("probe_dir","pd"),("auth","au"),("assoc","as"),("deauth_tx","dt"),("deauth_rx","dr"),("other","mo")):
                out.append('sniffer_tracked_mgmt_frames{%s,kind="%s"} %d' % (tl, kind, t.get(key, 0)))
        for t in s.get("talk", []):
            tl = '%s,mac="%s",channel="%d"' % (lbl, esc(t.get("m", "")), t.get("ch", 0))
            out.append('sniffer_talker_airtime_us{%s} %d' % (tl, t.get("air", 0)))
            out.append('sniffer_talker_frames{%s} %d' % (tl, t.get("f", 0)))
            out.append('sniffer_talker_retries{%s} %d' % (tl, t.get("r", 0)))
            out.append('sniffer_talker_rssi_max{%s} %d' % (tl, t.get("rssi", 0)))
        for d in s.get("dea", []):
            dl = '%s,target="%s",source="%s"' % (lbl, esc(d.get("t", "")), esc(d.get("s", "")))
            out.append('sniffer_deauth_target_count{%s} %d' % (dl, d.get("n", 0)))
        b = topics.get("beacons")
        if b:
            for ap_ in b.get("aps", []):
                if ap_.get("s"):
                    bl = '%s,bssid="%s",ssid="%s",channel="%d"' % (lbl, esc(ap_.get("b", "")), esc(ap_.get("s", "")), ap_.get("apch", 0))
                    out.append('sniffer_beacon_rssi_max{%s} %d' % (bl, ap_.get("rssi", 0)))
        p = topics.get("probes")
        if p:
            out.append('sniffer_probe_devices{%s} %d' % (lbl, p.get("n", 0)))
    return "\n".join(out) + "\n"

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = render().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=1883)
    ap.add_argument("--user")
    ap.add_argument("--password")
    ap.add_argument("--listen", type=int, default=9109)
    args = ap.parse_args()

    def on_msg(c, u, m):
        try:
            parts = m.topic.split("/")
            if len(parts) == 3:
                with lock:
                    state.setdefault(parts[1], {})[parts[2]] = json.loads(m.payload)
        except Exception:
            pass

    cl = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1)
    cl.on_message = on_msg
    if args.user:
        cl.username_pw_set(args.user, args.password or "")
    cl.connect(args.host, args.port, 10)
    cl.subscribe("sniffer/#")
    cl.loop_start()
    HTTPServer(("0.0.0.0", args.listen), Handler).serve_forever()

if __name__ == "__main__":
    main()
