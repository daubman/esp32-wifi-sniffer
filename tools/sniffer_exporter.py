#!/usr/bin/env python3
# mqtt-to-prometheus bridge for esp32-wifi-sniffer.
# CANONICAL HOME: this repo. Deployments may vendor a copy elsewhere;
# edit here and re-vendor, never edit the vendored copy.
# subscribes to sniffer/# and exposes the latest epoch as prometheus metrics
# on :9109/metrics. scrape with prometheus or victoriametrics, then use the
# grafana dashboard in ../grafana/.
#
# freshness model: devices are duty-cycled - they publish once per uplink
# window, roughly once a minute when healthy. sniffer_last_publish_timestamp
# is stamped by THIS exporter at message arrival (wall clock), so
# time() - sniffer_last_publish_timestamp is the definitive liveness answer.
# everything else in the payload is last-known state and must not be read as
# proof of life.
import argparse, json, time, threading, os, re
from http.server import HTTPServer, BaseHTTPRequestHandler
import paho.mqtt.client as mqtt

state = {}       # device -> topic-suffix -> payload dict
arrival = {}     # device -> wallclock of last stats message
presence = {}    # device -> 1/0 from retained state topic
last_online = {}  # device -> epoch of last device-originated message. unlike
                  # presence (a point-in-time state the scraper almost never
                  # catches during the 15-30s uplink window), this is the
                  # death-detection primitive: any live message proves life,
                  # and the timestamp persists accurately across scrapes.
lock = threading.Lock()

CAPTURE_DIR = os.environ.get("CAPTURE_DIR", "/data/captures")

# per-device series expiry: everything except the liveness series
# (last_publish_timestamp/age, online) is last-known state rendered at every
# scrape. before 2027-01-01 it rendered FOREVER, so absence-based alerting
# (home-ap beacon disappearance) was impossible: a dead device kept
# publishing its final epoch's beacon table indefinitely. device series now
# expire after this many seconds without a stats message - healthy boards
# publish every ~60s, so 20 minutes is ~20 missed epochs, never a transient.
# liveness series never expire: they ARE the death evidence.
EXPIRE_S = int(os.environ.get("EXPIRE_S", "1200"))

# cumulative counters: the firmware publishes per-epoch gauges that reset every
# epoch (on c5 hardware every ~47s). time-series queries against resetting
# gauges lose every epoch the scrape interval skips and make rate() unusable,
# so the exporter accumulates them into monotonic counters here. counters
# restart at zero when the exporter restarts, which promql rate()/increase()
# tolerate natively. epoch-seq dedup keeps a redelivered stats payload from
# double counting.
counters = {}
last_stats_seq = {}

def counter_add(key, delta):
    if delta and delta > 0:
        counters[key] = counters.get(key, 0) + delta

# own-network ssids, for deauth own/foreign separation. a deauth frame carries
# no ssid - separation is by bssid/mac. the own-bssid set is built dynamically
# from the fleet's own beacon surveys: every bssid observed broadcasting one of
# these ssids (covers base macs and derived per-ssid bssids automatically, and
# tracks ap swaps/channel moves with zero config). override via env.
OWN_SSIDS = set(x for x in os.environ.get("OWN_SSIDS", "C1EveryDay,IoT24,WPA2Only,Bridge5G,C1MLO,7Larsen").split(",") if x)


def fleet_mac_suffixes(snap):
    # board macs end with the device-name hex: sniffer-ced358 -> ...ce:d3:58.
    # collision space is 24 bits across a household - negligible.
    sfx = set()
    for dev in snap:
        if dev.startswith("sniffer-"):
            h = dev[len("sniffer-"):]
            if len(h) == 6:
                sfx.add(":".join((h[0:2], h[2:4], h[4:6])))
    return sfx

def own_bssids(snap):
    # union across all devices - a bssid heard by any board counts. boards
    # roam and positions differ, so the union is the complete census.
    own = set()
    for _dev, topics in snap.items():
        for ap_ in (topics.get("beacons") or {}).get("aps", []):
            if ap_.get("s") in OWN_SSIDS and ap_.get("b"):
                own.add(ap_["b"].lower())
    return own

def esc(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"')

def process_message(topic, payload, retained=False):
    # one mqtt message -> state/presence/arrival/capture-spool. module-level so
    # unit tests drive it without a broker. payload is bytes.
    try:
        parts = topic.split("/")
        if len(parts) != 3:
            return
        dev, suffix = parts[1], parts[2]
        if suffix == "state":
            # retained presence: plain string payload, not json. online is
            # device-originated proof of life; offline is broker lwt and
            # proves nothing about the device being alive.
            with lock:
                presence[dev] = 1 if payload.strip() == b"online" else 0
                if payload.strip() == b"online" and not retained:
                    last_online[dev] = time.time()
            return
        if suffix == "capture":
            spool_capture(dev, payload)
            with lock:
                arrival[dev] = time.time()
                if not retained:
                    last_online[dev] = time.time()
            return
        obj = json.loads(payload)
        if not retained:
            with lock:
                last_online[dev] = time.time()
        with lock:
            state.setdefault(dev, {})[suffix] = obj
            if suffix == "stats":
                arrival[dev] = time.time()
                seq = obj.get("seq", 0)
                if seq and seq == last_stats_seq.get(dev):
                    return  # replay duplicate - already counted this epoch
                if seq:
                    last_stats_seq[dev] = seq
                for ch in obj.get("ch", []):
                    c = ch.get("c", 0)
                    counter_add((dev, "ch_mgmt", c), ch.get("m", 0))
                    counter_add((dev, "ch_data", c), ch.get("d", 0))
                    counter_add((dev, "ch_ctrl", c), ch.get("x", 0))
                    counter_add((dev, "ch_misc", c), ch.get("e", 0))
                    counter_add((dev, "ch_retries", c), ch.get("r", 0))
                    counter_add((dev, "ch_deauths", c), ch.get("de", 0))
                    counter_add((dev, "ch_airtime", c), ch.get("air", 0))
                    # own-vs-foreign BSS split (firmware 2027-01-02+): absent on older
                    # builds, so only accumulate when keys exist.
                    if "od" in ch or "fd" in ch:
                        counter_add((dev, "ch_own_data", c), ch.get("od", 0))
                        counter_add((dev, "ch_own_retries", c), ch.get("or", 0))
                        counter_add((dev, "ch_own_airtime", c), ch.get("oa", 0))
                        counter_add((dev, "ch_for_data", c), ch.get("fd", 0))
                        counter_add((dev, "ch_for_retries", c), ch.get("fr", 0))
                        counter_add((dev, "ch_for_airtime", c), ch.get("fa", 0))
                pr = obj.get("pr")
                if pr:
                    counter_add((dev, "probe_total", 0), 1)
                    if pr.get("ok"):
                        counter_add((dev, "probe_ok", 0), 1)
                for t in obj.get("tracked", []):
                    mac = t.get("m", "")
                    if not mac:
                        continue
                    counter_add((dev, "vict_frames", mac), t.get("f", 0))
                    counter_add((dev, "vict_retries", mac), t.get("r", 0))
                    counter_add((dev, "vict_airtime", mac), t.get("air", 0))
            elif suffix == "probes":
                for t in obj.get("devs", []):
                    mac = t.get("m", "")
                    if not mac:
                        continue
                    for kind, key in (("probe_wild", "pw"), ("probe_dir", "pd"), ("auth", "au"), ("assoc", "as"), ("deauth_tx", "dt"), ("deauth_rx", "dr"), ("other", "mo")):
                        counter_add((dev, "vict_" + kind, mac), t.get(key, 0))
    except Exception:
        pass


def render():
    out = []
    with lock:
        snap = {k: dict(v) for k, v in state.items()}
        arr = dict(arrival)
        pres = dict(presence)
    now = time.time()
    expired = set(dev for dev, t in arr.items() if now - t > EXPIRE_S)
    ownset = own_bssids(snap)
    lon = dict(last_online)
    for dev in sorted(set(list(snap) + list(arr) + list(pres) + list(lon))):
        lbl = 'device="%s"' % esc(dev)
        if dev in arr:
            out.append('sniffer_last_publish_timestamp{%s} %.3f' % (lbl, arr[dev]))
            out.append('sniffer_last_publish_age_seconds{%s} %.1f' % (lbl, max(0.0, now - arr[dev])))
        if dev in lon:
            out.append('sniffer_last_online_timestamp{%s} %.3f' % (lbl, lon[dev]))
            out.append('sniffer_last_online_age_seconds{%s} %.1f' % (lbl, max(0.0, now - lon[dev])))
        if dev in pres:
            out.append('sniffer_online{%s} %d' % (lbl, pres[dev]))
    for dev, topics in sorted(snap.items()):
        if dev in expired:
            continue
        s = topics.get("stats")
        if not s:
            continue
        lbl = 'device="%s"' % esc(dev)
        out.append('sniffer_uptime_seconds{%s} %s' % (lbl, s.get("up", 0)))
        out.append('sniffer_capture_callbacks{%s} %s' % (lbl, s.get("cb", 0)))
        out.append('sniffer_drops{%s} %s' % (lbl, s.get("drops", 0)))
        out.append('sniffer_sniff_window_ms{%s} %s' % (lbl, s.get("sniffms", 0)))
        out.append('sniffer_epoch_seq{%s} %s' % (lbl, s.get("seq", 0)))
        out.append('sniffer_boot_count{%s} %s' % (lbl, s.get("boots", 0)))
        out.append('sniffer_connect_failures{%s} %s' % (lbl, s.get("connfails", 0)))
        # primary-connect latency in ms - the slow-uplink measurement. zero
        # means the primary connect failed outright (see connfails). this is
        # what diagnoses position-marginal rf vs driver disease in the
        # publish-age gaps: 200-800s gaps with zero connfails on ced2c8/
        # ced358 were invisible until this existed (2027-01-01).
        if "connms" in s:
            out.append('sniffer_connect_ms{%s} %s' % (lbl, s.get("connms", 0)))
        # reset reason of this boot. 8 = deep-sleep wake (ESP_RST_DEEPSLEEP).
        out.append('sniffer_reset_reason{%s} %s' % (lbl, s.get("rr", 0)))
        if "heap" in s:
            out.append('sniffer_heap_free_bytes{%s} %s' % (lbl, s.get("heap", 0)))
        if "mheap" in s:
            out.append('sniffer_heap_min_bytes{%s} %s' % (lbl, s.get("mheap", 0)))
        # rx wedge detector: count of scan-strong channels capture was deaf to
        # this epoch. absent on pre-detector firmware - no series emitted.
        if "wd" in s:
            out.append('sniffer_rx_wedge_divergent{%s} %s' % (lbl, s.get("wd", 0)))
        # secondary-ssid probe: association canary injected as "pr" in stats by
        # dual-ssid firmware. absent on single-ssid boards - no series emitted.
        pr = s.get("pr")
        if pr:
            out.append('sniffer_ssid_probe_ok{%s} %d' % (lbl, 1 if pr.get("ok") else 0))
            out.append('sniffer_ssid_probe_ms{%s} %d' % (lbl, pr.get("ms", 0)))
            out.append('sniffer_ssid_probe_rssi{%s} %d' % (lbl, pr.get("rssi", 0)))
            out.append('sniffer_ssid_probe_channel{%s} %d' % (lbl, pr.get("ch", 0)))
        bb = s.get("bb")
        if bb:
            out.append('sniffer_bb_panics{%s} %s' % (lbl, bb.get("pan", 0)))
            out.append('sniffer_bb_brownouts{%s} %s' % (lbl, bb.get("bo", 0)))
            out.append('sniffer_bb_wdt{%s} %s' % (lbl, bb.get("wdt", 0)))
            out.append('sniffer_bb_noip{%s} %s' % (lbl, bb.get("noip", 0)))
            out.append('sniffer_bb_rxwedge_events{%s} %s' % (lbl, bb.get("rxw", 0)))
            # recent boot reset reasons as a small labeled histogram: presence
            # of rr 8 proves deep-sleep wake works on that board; absence after
            # rxwedge events is the negative evidence. exported as one series
            # per distinct reason with the count in the last-8 window.
            rrs = bb.get("rrs") or []
            seen = {}
            for rr in rrs:
                seen[rr] = seen.get(rr, 0) + 1
            for rr, cnt in sorted(seen.items()):
                out.append('sniffer_bb_boot_rr_count{%s,rr="%s"} %s' % (lbl, rr, cnt))
        fw = s.get("fw", "")
        out.append('sniffer_firmware_info{%s,version="%s"} 1' % (lbl, esc(fw)))
        # per-boot scan census: neighbor-environment ground truth. ap count
        # per channel is the congestion answer scan-side (vs airtime which is
        # traffic-side); max rssi is proximity; phy bitmask shows neighborhood
        # modernization (1=b 2=g 4=n 8=ax 16=lr). c5-only - s3 firmware has no
        # scan census.
        for sc_ in s.get("scan", []):
            sl = '%s,channel="%d"' % (lbl, sc_.get("c", 0))
            out.append('sniffer_scan_ap_count{%s} %d' % (sl, sc_.get("n", 0)))
            out.append('sniffer_scan_max_rssi_dbm{%s} %d' % (sl, sc_.get("r", 0)))
            out.append('sniffer_scan_phy_bitmask{%s} %d' % (sl, sc_.get("p", 0)))
        for ch in s.get("ch", []):
            c = ch.get("c", 0)
            dwe = ch.get("dwe", 0)
            cl_ = '%s,channel="%d"' % (lbl, c)
            out.append('sniffer_channel_airtime_us{%s} %d' % (cl_, ch.get("air", 0)))
            out.append('sniffer_channel_dwell_ms{%s} %d' % (cl_, dwe))
            if dwe > 0:
                out.append('sniffer_channel_utilization_ratio{%s} %.6f' % (cl_, ch.get("air", 0) / (dwe * 1000)))
                if "oa" in ch:
                    out.append('sniffer_channel_own_utilization_ratio{%s} %.6f' % (cl_, ch.get("oa", 0) / (dwe * 1000)))
                if "fa" in ch:
                    out.append('sniffer_channel_foreign_utilization_ratio{%s} %.6f' % (cl_, ch.get("fa", 0) / (dwe * 1000)))
            out.append('sniffer_channel_frames{%s,type="mgmt"} %d' % (cl_, ch.get("m", 0)))
            out.append('sniffer_channel_frames{%s,type="data"} %d' % (cl_, ch.get("d", 0)))
            out.append('sniffer_channel_frames{%s,type="ctrl"} %d' % (cl_, ch.get("x", 0)))
            out.append('sniffer_channel_frames{%s,type="misc"} %d' % (cl_, ch.get("e", 0)))
            out.append('sniffer_channel_retries{%s} %d' % (cl_, ch.get("r", 0)))
            out.append('sniffer_channel_deauths{%s} %d' % (cl_, ch.get("de", 0)))
            out.append('sniffer_channel_ht_frames{%s} %d' % (cl_, ch.get("ht", 0)))
            if ch.get("nf"):
                out.append('sniffer_channel_noise_floor_dbm{%s} %d' % (cl_, ch.get("nf", 0)))
            if ch.get("nfx"):
                out.append('sniffer_channel_noise_floor_max_dbm{%s} %d' % (cl_, ch.get("nfx", 0)))
            out.append('sniffer_channel_rssi_max{%s} %d' % (cl_, ch.get("rm", 0)))
        jb = s.get("jb", "")
        if jb:
            out.append('sniffer_joined_ap_rssi{%s,bssid="%s"} %d' % (lbl, esc(jb), s.get("jr", 0)))
            # join-quality: how many same-ssid bssids did this board hear
            # STRONGER than the one it joined - and by how much. healthy is
            # zero: the uplink logic targets the strongest survey hit. a
            # sustained positive value means the strongest ap cannot be
            # joined - the device-level wedge signature.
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
        # deauth/disassoc attribution, classified own vs foreign. the firmware
        # publishes a per-epoch victim table (dea: target/source/count); the
        # raw channel aggregate cannot tell a neighbor's eviction storm from
        # our own clients being mass-disconnected - 2026-12-25 measured 37k
        # foreign deauths overnight against 14 own-network reconnects.
        # classes: own_tx = our ap deauthed a client (evictions, wedges, and
        # forged attacks spoofing our bssids - all correctly alarming);
        # own_rx = a client deauthed from our ap (mostly normal departures,
        # including the fleet's own duty-cycle departures); foreign = neither
        # party ours (neighborhood churn - context, never a page).
        fleetsfx = fleet_mac_suffixes(snap)
        cls_counts = {"own_tx": 0, "own_rx": 0, "foreign": 0, "fleet": 0}
        # distinct victims matter more than raw frames: unicast deauths are
        # acked and retried at the mac layer, so one flapping client inflates
        # frame counts severalfold while a mass event (radio reset, band-steer
        # sweep) is what actually deserves a page. 2026-12-29: 1855 frames in
        # one epoch traced to single-digit victim counts.
        cls_victims = {"own_tx": {}, "own_rx": {}, "foreign": {}, "fleet": {}}
        for d in s.get("dea", []):
            src = (d.get("s") or "").lower()
            tgt = (d.get("t") or "").lower()
            n = d.get("n", 0)
            party_is_fleet = (tgt and any(tgt.endswith(sfx) for sfx in fleetsfx)) or (src and any(src.endswith(sfx) for sfx in fleetsfx))
            if party_is_fleet:
                cls = "fleet"
            elif src in ownset:
                cls = "own_tx"
            elif tgt in ownset:
                cls = "own_rx"
            else:
                cls = "foreign"
            cls_counts[cls] += n
            if tgt:
                cls_victims[cls][tgt] = cls_victims[cls].get(tgt, 0) + n
        for cls, cnt in sorted(cls_counts.items()):
            out.append('sniffer_deauth_attr_frames{%s,class="%s"} %d' % (lbl, cls, cnt))
        for cls in sorted(cls_victims):
            out.append('sniffer_deauth_attr_victims{%s,class="%s"} %d' % (lbl, cls, len(cls_victims[cls])))
            # per-victim detail: own classes always; foreign only above the
            # flood threshold. everyday foreign churn is random neighbor noise
            # not worth the cardinality, but a persistent foreign flood (the
            # ch1 storm measured 2027-01-01: 5-15k frames/h concentrated on
            # 1-2 victims) is exactly the case where identity matters, and
            # flooding victims are high-count by definition.
            for vic, n in sorted(cls_victims[cls].items()):
                if cls != "foreign" or n >= 10:
                    out.append('sniffer_deauth_victim_frames{%s,class="%s",victim="%s"} %d' % (lbl, cls, esc(vic), n))
        # reason-code histogram per victim - the mechanism discriminator.
        # reason 4 = ap inactivity eviction; 7 = class-3 frame from a
        # nonassociated sta (state-mismatch amplification loop); 2 = prev
        # auth invalid; 3/8 = voluntary departure. fold bucket 23 = >=23.
        for d in s.get("dea", []):
            tgt = (d.get("t") or "").lower()
            src = (d.get("s") or "").lower()
            rcs = d.get("rc") or {}
            if not tgt or not rcs:
                continue
            cls2 = "own_tx" if src in ownset else "own_rx" if tgt in ownset else "foreign"
            if cls2 == "foreign":
                continue
            for rc_, cnt in rcs.items():
                try:
                    out.append('sniffer_deauth_victim_reason_frames{%s,class="%s",victim="%s",reason="%s"} %d' % (lbl, cls2, esc(tgt), esc(str(rc_)), int(cnt)))
                except (TypeError, ValueError):
                    pass
            # deauth/disassoc split: forcible teardown (deauth) vs polite
            # eviction (disassoc) discriminates state-mismatch loops from
            # steering-style kicks.
            for kind, key in (("deauth", "nd"), ("disassoc", "ns")):
                v = d.get(key, 0)
                if v:
                    out.append('sniffer_deauth_victim_subtype_frames{%s,class="%s",victim="%s",kind="%s"} %d' % (lbl, cls2, esc(tgt), kind, int(v)))
        # channel switch announcements - the radar/dfs evacuation detector.
        # presence in an epoch is the signal; seen-count is the confidence.
        # a dfs-channel csa followed by the ap landing on the target channel
        # is a radar event chain visible end to end.
        for ev in s.get("csa", []):
            try:
                lbl2 = '%s,bssid="%s",from_ch="%d",to_ch="%d"' % (lbl, esc(ev.get("b", "")), int(ev.get("from", 0)), int(ev.get("to", 0)))
                out.append('sniffer_csa_beacons{%s} %d' % (lbl2, int(ev.get("seen", 0))))
                out.append('sniffer_csa_countdown{%s} %d' % (lbl2, int(ev.get("cnt", 0))))
            except (TypeError, ValueError):
                pass
        for t in s.get("talk", []):
            tl = '%s,mac="%s",channel="%d"' % (lbl, esc(t.get("m", "")), t.get("ch", 0))
            out.append('sniffer_talker_airtime_us{%s} %d' % (tl, t.get("air", 0)))
            out.append('sniffer_talker_frames{%s} %d' % (tl, t.get("f", 0)))
            out.append('sniffer_talker_retries{%s} %d' % (tl, t.get("r", 0)))
            out.append('sniffer_talker_rssi_max{%s} %d' % (tl, t.get("rssi", 0)))
        b = topics.get("beacons")
        if b:
            for ap_ in b.get("aps", []):
                if ap_.get("s"):
                    bl = '%s,bssid="%s",ssid="%s",channel="%d"' % (lbl, esc(ap_.get("b", "")), esc(ap_.get("s", "")), ap_.get("apch", 0))
                    out.append('sniffer_beacon_rssi_max{%s} %d' % (bl, ap_.get("rssi", 0)))
        p = topics.get("probes")
        if p:
            out.append('sniffer_probe_devices{%s} %d' % (lbl, p.get("n", 0)))
    # cumulative counters - monotonic series suitable for rate()/increase() at
    # any scrape interval. the per-epoch gauges above remain for instantaneous
    # state; these are for trends, totals, and alerting.
    for (dev, kind, key), val in sorted(counters.items()):
        if dev in expired:
            continue
        dl = 'device="%s"' % esc(dev)
        if kind.startswith("ch_"):
            cl = '%s,channel="%d"' % (dl, key)
            if kind == "ch_airtime":
                out.append('sniffer_channel_airtime_us_total{%s} %d' % (cl, val))
            elif kind == "ch_retries":
                out.append('sniffer_channel_retries_total{%s} %d' % (cl, val))
            elif kind == "ch_deauths":
                out.append('sniffer_channel_deauths_total{%s} %d' % (cl, val))
            elif kind == "ch_own_data":
                out.append('sniffer_channel_own_frames_total{%s} %d' % (cl, val))
            elif kind == "ch_own_retries":
                out.append('sniffer_channel_own_retries_total{%s} %d' % (cl, val))
            elif kind == "ch_own_airtime":
                out.append('sniffer_channel_own_airtime_us_total{%s} %d' % (cl, val))
            elif kind == "ch_for_data":
                out.append('sniffer_channel_foreign_frames_total{%s} %d' % (cl, val))
            elif kind == "ch_for_retries":
                out.append('sniffer_channel_foreign_retries_total{%s} %d' % (cl, val))
            elif kind == "ch_for_airtime":
                out.append('sniffer_channel_foreign_airtime_us_total{%s} %d' % (cl, val))
            else:
                tmap = {"ch_mgmt": "mgmt", "ch_data": "data", "ch_ctrl": "ctrl", "ch_misc": "misc"}
                out.append('sniffer_channel_frames_total{%s,type="%s"} %d' % (cl, tmap.get(kind, kind), val))
        elif kind == "probe_total":
            out.append('sniffer_ssid_probe_total{%s} %d' % (dl, val))
        elif kind == "probe_ok":
            out.append('sniffer_ssid_probe_ok_total{%s} %d' % (dl, val))
        elif kind == "vict_frames":
            out.append('sniffer_tracked_data_frames_total{%s,mac="%s"} %d' % (dl, esc(key), val))
        elif kind == "vict_retries":
            out.append('sniffer_tracked_data_retries_total{%s,mac="%s"} %d' % (dl, esc(key), val))
        elif kind == "vict_airtime":
            out.append('sniffer_tracked_airtime_us_total{%s,mac="%s"} %d' % (dl, esc(key), val))
        elif kind.startswith("vict_"):
            kl = '%s,mac="%s",kind="%s"' % (dl, esc(key), kind[5:])
            out.append('sniffer_tracked_mgmt_frames_total{%s} %d' % (kl, val))
    return "\n".join(out) + "\n"

def safe_name(s):
    return re.sub(r"[^a-zA-Z0-9_.-]", "_", s)

def spool_capture(dev, payload):
    # capture chunks are frame data, not metrics - victoriametrics is the wrong
    # home for them. spool jsonl per device+capture-id; consumers read files.
    try:
        obj = json.loads(payload)
    except Exception:
        return
    capid = safe_name(obj.get("id", "unknown"))
    try:
        os.makedirs(CAPTURE_DIR, exist_ok=True)
        path = os.path.join(CAPTURE_DIR, "%s-%s.jsonl" % (safe_name(dev), capid))
        with open(path, "a") as f:
            f.write(json.dumps({
                "recv": time.time(),
                "device": dev,
                "id": obj.get("id"),
                "seq": obj.get("seq"),
                "last": obj.get("last"),
                "frames": obj.get("frames", []),
            }) + "\n")
    except Exception:
        pass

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

    last_msg_at = [time.time()]

    def on_msg(c, u, m):
        last_msg_at[0] = time.time()
        process_message(m.topic, m.payload, retained=getattr(m, "retain", False))

    cl = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1)
    cl.on_message = on_msg
    if args.user:
        cl.username_pw_set(args.user, args.password or "")
    cl.connect(args.host, args.port, 10)
    cl.subscribe("sniffer/#")
    cl.loop_start()

    def watchdog():
        # 2026-12-24: a network blip during the controller upgrade killed
        # the broker TCP connection silently - loop_start never noticed,
        # metrics froze for 7h while the fleet published normally. Boards
        # publish every ~30s, so minutes of total silence means the pipe
        # is broken, not the fleet. Exit and let the container restart
        # policy rebuild the connection from scratch.
        while True:
            time.sleep(30)
            if time.time() - last_msg_at[0] > 300:
                os._exit(1)

    threading.Thread(target=watchdog, daemon=True).start()
    HTTPServer(("0.0.0.0", args.listen), Handler).serve_forever()

if __name__ == "__main__":
    main()
