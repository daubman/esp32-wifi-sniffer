# esp32-wifi-sniffer

A passive 2.4GHz Wi-Fi metadata sniffer for ESP32 that publishes what the RF
environment actually looks like - airtime utilization, retries, deauths,
beacons, probe requests, talker breakdowns - to MQTT, in JSON, every 30
seconds. Built for continuous deployment: self-updates over the air, heals
itself from bad firmware pushes, and runs for months unattended.

Cheap enough (~$5-10 a board) to put one in every room you care about.

## What it measures

| Metric | Per | Notes |
|---|---|---|
| Airtime utilization | channel | estimated from frame length x PHY rate, normalized by exact dwell time. The real "how busy is this channel" number, measured where the sensor sits - not where the AP sits |
| Retry rate | channel | data frames with the retry bit set. Congestion/interference fingerprint |
| Deauth + disassoc count | channel | attack or network-pathology signal |
| Frame counts | channel x type | mgmt/data/ctrl/misc split |
| HT/legacy PHY mix | channel | how modern the traffic is |
| Noise floor | channel | per-packet noise floor where the hardware reports it (see caveats) |
| Top talkers | epoch | top 16 transmitters by airtime with MAC, frame count, RSSI |
| Beacon survey | AP | every AP heard: RSSI max/last, rx vs advertised channel, full IE list |
| Full beacon IE hex | chosen SSIDs | complete tagged-parameters hex for SSIDs you care about - answer "what is my AP actually advertising" definitively |
| Probe requests | client | who is probing, for what SSID, how loud, on which channel |

All of it publishes to `sniffer/<board-mac-suffix>/{stats,beacons,probes}`
roughly every 30 seconds.

## The architecture, and why it looks like this

The ESP32 Wi-Fi driver only delivers promiscuous-mode frames reliably when
the station is **not associated**. Scan-gating in the closed-source radio
blobs means management frames dry up once you connect - every framework hits
this (ESP-IDF #9064, #19550), and every working open-source sniffer either
stays unassociated forever or duty-cycles. This firmware duty-cycles and owns
the whole connection lifecycle:

```
+-------------------------------------------------+
|  sniff window (~24s)        uplink window (~4s) |
|  driver up, unassociated    connect (scanless), |
|  hop ch1-13 @ 250ms dwell   publish mqtt,       |
|  promiscuous capture        ota check,          |
|                             disconnect          |
+-------------------------------------------------+
```

Two design points worth knowing:

1. **Scanless reconnect.** Scanning after a promiscuous hopping window is
   unreliable on current silicon. Instead of scanning, the firmware uses its
   own capture data: it already knows exactly which BSSID is the strongest
   transmitter of its uplink SSID and on which channel, so it pins both and
   connects directly. Typical connect time is under 200ms.
2. **Self-healing OTA.** New firmware boots unvalidated. It validates itself
   only after the first successful publish - publishing is the proof of life.
   Four consecutive uplink failures force a reboot, and the bootloader
   reverts unvalidated firmware to the previous working slot. A bad push
   self-heals in minutes with zero physical access.

## The blackbox flight recorder

Every board carries a small NVS-backed flight recorder (main/blackbox.c) -
the only telemetry that survives everything short of a flash erase. At boot,
before anything else runs, the board prints:

- **boot history** - the last 8 boots with reset reasons (poweron, panic,
  brownout, watchdog, software)
- **wifi failure events** - a ring of recent authfail/deauth/noip/connect
  events with 802.11 reason codes, RSSI and channel
- **lifetime counters** - publishes, connect failures, no-ip timeouts,
  brownouts, panics, watchdogs across all boots
- **heartbeat watermark** - the furthest uptime reached in the final boot,
  which tells you whether a dark board died young or was running fine but
  unable to publish

This exists because remote boards fail in ways that are invisible until
retrieved, and by the time you hold one, every theory sounds plausible. The
recorder settles most of them in one read: crash-looping vs power-starved
vs healthy-but-network-refused are three different counters moving. The
interpretation keys, and what each failure family actually looks like, are
in AGENTS.md - including the flash-corruption syndrome (scan perfect, auth
universally dead) that erase_flash cures and that is nearly impossible to
diagnose correctly without the counters.

Writes are deliberately deferred out of radio-active contexts: events
accumulate in RAM in the wifi event handler and flush once per cycle after
the radio stops, plus before every intentional restart.

## Hardware

**Recommended: any ESP32-S3 dev board.** Developed and tested on a
ESP32-S3-DevKitC-1-N16R8 (16MB flash, 8MB PSRAM - overkill on both, but they
are the common cheap boards). About $5-8 each in small quantities.

Should also work on classic ESP32 and other S3/C3 variants with target
changes (`idf.py set-target`), but only the S3 is tested. PSRAM is not
required. 4MB flash is tight for the 2MB x 3 OTA layout - adjust
partitions.csv or drop OTA for smaller flash.

Notes on antennas: the onboard PCB antenna is what you want. A gain antenna
makes the sensor hear *better than the clients it is modeling*, which skews
exactly the client-experience data this is for. For a dedicated weak-signal
sentry, sure, use a u.fl board with a dipole - but never through long thin
coax: RG174 loses roughly 1dB per foot at 2.4GHz.

Two things the board does not do: 5GHz and 6GHz are invisible (the radios do
not exist on these chips - if you need 5GHz, look at ESP32-C5 boards), and
capture is sampled, not continuous (each channel gets ~2s of dwell per 24s
window - plenty for utilization and beacon work, not enough for
forensic-grade frame analysis).

## Quickstart

You need ESP-IDF v5.4+ and a board.

```sh
cp secrets.h.template main/secrets.h   # fill in wifi + mqtt
idf.py set-target esp32s3
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor   # or esptool; see docs/flashing.md
```

The board boots into its first sniff window immediately. Within a minute you
should see JSON landing on your MQTT broker under `sniffer/sniffer-xxxxxx/`.

Check it with the terminal dashboard:

```sh
pip install paho-mqtt
python3 tools/sniffwatch.py --host your.mqtt.host --user user --pass pass
```

## MQTT schema

`sniffer/<name>/stats` - one object per epoch:

```jsonc
{
  "up": 3795,        // device uptime seconds
  "rr": 1,           // reset reason (esp_reset_reason)
  "boots": 1,        // boot counter
  "sniffms": 24000,  // sniff window length
  "cb": 2192,        // raw promiscuous callbacks - capture liveness truth
  "lmiss": 0,        // lock misses in the capture path
  "drops": 0,        // table-full drops - should stay 0
  "ch": [
    { "c": 1,             // channel
      "m": 39, "d": 657, "x": 0, "e": 0,   // mgmt/data/ctrl/misc frames
      "r": 192,           // retries (data frames with retry bit)
      "ra": -67, "rm": -36,                // rssi avg / max
      "air": 120000,      // estimated airtime, microseconds
      "ht": 527,          // ht/vht frames - phy modernization
      "nf": -97, "nfx": -97,               // noise floor avg / max (caveat!)
      "dwe": 2000,        // dwell time ms - the utilization denominator
      "de": 0 },          // deauth + disassoc
    ...
  ],
  "talk": [
    { "m": "aa:bb:cc:dd:ee:ff", "f": 286, "air": 55000, "rssi": -27, "ch": 11 },
    ...
  ]
}
```

Utilization percent per channel is `air / (dwe * 1000) * 100`.

`sniffer/<name>/beacons` - `{n, aps: [{b, s, rssi, last, rxch, apch, cnt,
ies[], hex?}]}`. `hex` is the full tagged-parameter hex blob, present only
for your detail SSIDs. `rxch` is where the radio was tuned when it heard the
beacon (strong beacons bleed one or two channels over - trust `apch`, the
advertised channel, not `rxch`).

`sniffer/<name>/probes` - `{n, devs: [{m, s, rssi, ch, cnt}]}`.

## OTA self-updates (optional but recommended)

Define `OTA_HOST` in secrets.h and run any static HTTP server on that host
serving a directory with two files:

```
firmware.bin   # the compiled app binary
version.txt    # a version string that changes every build
```

Once per uplink window the device fetches version.txt, and if it differs
from the baked-in version, pulls firmware.bin into the next OTA slot and
reboots into it. A minimal build+publish script and further detail are in
[docs/ota.md](docs/ota.md). The rollback machinery makes this safe to use
unattended.

## Visualisation

Three levels, depending on what you already run:

1. **`tools/sniffwatch.py`** - zero-infrastructure terminal dashboard: live
   per-channel utilization, retries, talkers, probe activity straight from
   MQTT. Start here.
2. **`tools/sniffer_exporter.py`** - MQTT-to-Prometheus bridge. Exposes
   per-channel airtime/utilization/retry/deauth metrics, per-talker airtime,
   beacon surveys, join-quality metrics and device liveness on
   `:9109/metrics` for Prometheus or VictoriaMetrics to scrape. Unit tests
   in `tools/test_sniffer_exporter.py` (`pytest`, no broker needed).
3. **`grafana/wifi-sniffer-dashboard.json`** - a dashboard for the exported
   metrics: utilization heatmap, retry rates, channel airtime share, talker
   table, beacon RSSI of your own SSIDs, probe activity, publish liveness.
   Import, point at your datasource, done.

## What it is good for

- Answering "what does the RF environment look like *here*" - where clients
  actually live, rather than where APs sit
- Roaming and client-troubleshooting data: probes, retries, RSSI truth at
  the problem location
- Verifying what your APs actually advertise (full IE hex) - band steering
  behavior, capability mismatches, beacon regressions after firmware updates
- Neighbor noise tracking over time: who is on which channel, how loud, how
  much airtime they consume, overlapping-channel interference signatures
- Deauth/disassoc events as an early-warning signal

## License

MIT - see LICENSE.
