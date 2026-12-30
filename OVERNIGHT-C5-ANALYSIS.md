# C5 overnight collection - morning analysis plan

First dual-band dataset in fleet history: sniffer-ced2c8 collecting since
2026-12-29 ~23:30 local, inverted-epoch firmware (boot -> pristine uplink ->
sniff -> esp_restart, ~47s cadence). Each 5ghz channel gets ~750ms dwell per
epoch (~1.6% duty); 2.4ghz channels get 6s. Overnight (~10h) that is still
~11 minutes of listening per 5ghz channel - enough for occupancy statistics,
thin for rare events.

## questions to answer, in priority order

1. **Mesh backhaul visibility**: which 5ghz channels carry the omada mesh
   backhaul traffic overnight, and is it stable? ch52 is DFS - if backhaul
   lives there, look for evacuation patterns (mgmt frame bursts then silence).
   query: sniffer_channel_frames{device="sniffer-ced2c8",channel=~"[3-9][0-9]|1[0-9][0-9]"}
   over time, broken down by type.

2. **Deauth/disassoc on 5ghz vs 2.4ghz**: sniffer_channel_deauths per channel.
   does the victim-keyed story (b8:06:0d:15:04:24 Tuya dominates 2.4ghz) have
   any 5ghz counterpart? overnight should be quiet - anything systematic
   stands out.

3. **Noise floor and airtime by channel/band**: sniffer_channel_noise_floor_dbm
   and sniffer_channel_utilization_ratio. 5ghz should be much quieter -
   quantifies how much of the 2.4ghz pain is spectrum congestion.

4. **Canary stability overnight**: sniffer_ssid_probe_ok and _ms. any failure
   periods in either ssid, and latency distribution. correlate failures with
   rf events in the same window.

5. **Neighbor environment on 5ghz**: beacons payload survey - how many
   networks, which channels, what channel widths. compare against the 61/35
   scan counts from the smoke test.

6. **Phy modernization on 5ghz**: sniffer_channel_ht_frames - the ht/vht/he
   mix on 5ghz vs 2.4ghz.

## caveats when reading the data

- boot count and epoch seq reset if usb serial attaches (rr=11 usb reset
  wipes noinit state). not a crash - an artifact of desk debugging.
- sniffer_online flapping is normal duty-cycling. liveness =
  sniffer_last_publish_age_seconds staying under ~180s.
- ctrl frames are zero everywhere - the driver does not pass them up,
  fleet-normal, not a c5 defect.
- probe associates on ch6 (2.4ghz) even though C1EveryDay is dual-band -
  driver preference, not a failure.

## queries are victoriametrics at 192.168.7.31:8428, device="sniffer-ced2c8"
