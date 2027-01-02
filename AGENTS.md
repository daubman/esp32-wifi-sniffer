# ESP32 Wi-Fi Sniffer - Operator Guide

Hard-won operational lessons from running a multi-board fleet of these for
months. Read before debugging any board behavior, flashing, or changing the
firmware. Every entry cost real hours; most cost them in the wrong place
first, which is why they are written down.

## Current fleet state (2027-01-02)

Six c5 boards deployed, five live. Positions are owned by the homelab
repo (`.claude/CLAUDE.md` "Wi-Fi sniffer fleet positions" table) - update
THERE on any physical move, here on firmware/state truth.

- Firmware fleet-wide: epoch-inversion architecture, uplink migration to
  C1EveryDay with 5GHz enforcement ladder + adaptive window + census-seeded
  hints, plus **2027-01-02 BSS-level own-vs-foreign channel separation**
  (`od/or/oa` own data/retries/airtime vs `fd/fr/fa` foreign data/retries/
  airtime classified in `capture_rx_cb` via 802.11 ToDS/FromDS BSSID lookup
  against census+beacon learned home BSSIDs), 11b CCK 192us preamble timing,
  bounded `jcat()` JSON serialization, cold-boot `__NOINIT_ATTR` zeroing
  (`g_wedge_strikes_ch`, `g_enf_fail_streak`, persistent tracked MACs/own
  BSSIDs), and heap telemetry (`heap`/`mheap`). Uplink connms uniform
  1.7-1.95s fleet-wide; pre-migration worst case was mean 6s / peak 16.4s.
- All five live boards uplink on 5GHz radios with position-correct AP
  diversity (gym board on 5G-gym ch149 at -32, upstairs-adjacent on
  5G-upst ch132, fringe on 5G-main ch100).
- cf585c (window-fan position): DARK since 19:29:56 EST 2027-01-01.
  Power-event signature - zero panic/brownout/wdt counters, publish
  stream simply stops. Verified 2027-01-02: all four
  `light-bwee-livingroom-fan-window-1..4` bulbs in the same window-fan
  fixture went offline at the exact same timestamp (15.0h ago), indicating
  the wall switch or circuit was turned off. Check switch/power before
  pulling or reflashing. SnifferStale fired correctly (first true positive
  of the redesigned alert pipeline).
- ced2c8 (front position) is genuinely marginal on both bands (-66/-68)
  and oscillates between them by design - connms holds either way.
  5GHz purity was never the goal; reliable fast uplinks were.
- The s3 era is over: all s3 boards retired to spare parts 2026-12-30/31.
  1a3a20 (s3) is still deployed somewhere unknown - position uncertain,
  find-and-reflash is low priority since c5 coverage is complete without
  it.

## Clone-board hardware reality

Scope note: this section is about the cheap clone ESP32-S3 dev boards. The
Seeed XIAO ESP32-C5 boards are genuine, uniform hardware - do NOT cite
clone-bin variance (flash brand, power-component lottery) when a c5
misbehaves. The verified c5 failure modes are the control-line traps
documented in the flashing section below.

Cheap ESP32-S3 dev boards are NOT uniform, even within one order. Traits
that vary and matter:

| trait | varies across boards | consequence |
|---|---|---|
| flash size | 8MB and 16MB both exist, indistinguishable from outside | images built for 16MB assert at boot on 8MB boards: `spi_flash: Detected size(8192k) smaller than the size in the binary image header`, then a boot loop with zero successful boots. Build the universal 8MB image - 16MB boards boot it fine and waste the rest. Never build 16MB. |
| flash brand | budget brands (e.g. `boya`) mixed into nominally identical batches | correlated with the flash-corruption syndrome below. Note the brand from the boot banner when a board misbehaves; prefer name-brand flash when buying. |
| USB bridge quality | some bridges corrupt esptool stub uploads (`Failed to write to target RAM (result was 0107: Checksum error)`) | never flash through the bridge port - park via bridge, flash via native port. `tools/sniffer_flash.py` does this correctly. |
| MAC OUI | multiple batches even in one purchase | useful for telling board revisions apart at a glance |

USB port roles on dual-port boards: the **native** port (short device name
like `usbmodem101`) is the flash/download path; the **bridge** port (long
hex name) carries the console and the DTR/RTS reset lines. esptool's
`hard resetting via RTS pin` does NOT propagate through the native port -
a freshly flashed board often sits in download mode until power-cycled or
reset through the bridge.

Keep a per-board inventory (flash size, flash brand, OUI batch, position).
When a board misbehaves, the first question is always whether it is
hardware-different from the healthy ones, and you cannot answer that from
memory. Read flash size and brand off the boot banner at first power-up and
write them down.

## The scan-fine / auth-dead syndrome (S3) - and what we got wrong about it

A board was within hours of being thrown out when the cure took ten
minutes. The empirical facts below are solid; the original mechanism
explanation (flash corruption of phy calibration) was substantially wrong
and is corrected here so nobody repeats the misdiagnosis.

**Observed signature** (all of these together, on an esp32-s3):

- scanning works perfectly - surveys hear every AP at strong RSSI
- 100% of association attempts die in AUTH_EXPIRE (reason=2) on every AP,
  every channel, at any distance including 2m line-of-sight
- sibling boards on identical firmware connect flawlessly
- blackbox shows rising `connfails` over days while `brownouts=0 panics=0
  wdt=0`
- erase_flash + reflash + power cycle cured it completely and permanently:
  associated-in-40ms, IP-in-1.2s, clean since

**What was wrong with the original writeup**:

- `phy_init: saving new calibration data due to checksum failure` is NOT
  evidence of corruption. Espressif documents it as cosmetic (esp-idf
  issue #14963): it fires on healthy boards at first boot after flashing
  and after any full chip erase, because the cal data simply isn't in NVS
  yet. Do not use it as a diagnostic.
- Phy calibration data lives in the NVS `phy` namespace and genuine
  corruption self-heals: the driver recalibrates and rewrites on boot.
  There is no documented case of cal corruption producing persistent
  band-selective or mode-selective deafness.
- No case is documented where corrupt cal data killed TX while leaving RX
  intact. The "corrupt calibration emits malformed frames" mechanism was
  speculation presented as fact.

**What probably actually happened** (informed by the C5 wedge work, see
below): the board carried a latched RF/modem state that survived warm
resets, possibly combined with genuinely stale NVS phy data. The
erase+reflash+power-cycle procedure cured it - but note the procedure
includes a true power cycle AND an NVS wipe, so it cannot discriminate
between the two. The lesson that survives either way: **erase+reflash is
cheap and effective; never bin a board before trying it.**

**What still holds**:

1. Before concluding hardware death, eliminate firmware as a variable
   with the esp-idf reference station example. On the afflicted board it
   failed identically - proving the fault lived below the application.
2. TX power reduction does nothing for this syndrome - tested down to
   8.5dBm. Do not cargo-cult it.
3. `connfails` trending upward over days is the prodrome worth alerting
   on regardless of root cause.

## The C5 RF-state wedge - the fleet's dominant failure mode (2026-12-31)

Verified end-to-end on esp32-c5; this is the correct frame for most
"deaf radio" mysteries on the C5 fleet, superseding flash-corruption
theories.

**Mechanism** (every link verified against esp-idf 6.1.1 source):

- `esp_restart()` does NOT reset peripheral/RF state - Espressif documents
  this. On the C5 specifically, modem power-down by software is an open
  unimplemented work item (`TODO: [ESP32C5] IDF-8667` in phy_init.c);
  `esp_wifi_bt_power_domain_off()` compiles to a no-op. No esp-idf API can
  power-cycle the C5 modem domain outside sleep modes.
- The RF analog/AGC state can therefore latch into a pathological mode
  that survives any number of warm resets. Independent confirmation:
  Zephyr issue documents "radio deaf after software reboot, stays deaf
  until power cycle"; a documented C5 hardware AGC oscillation defect in
  upper 5GHz (ESPARGOS/esp-sdr issue #5, reproduced on multiple boards) is
  the likely trigger under sustained strong-signal exposure.
- Deep sleep forces PMU_SLEEP_PD_MODEM off - the same rail a physical
  power cycle removes. It is the ONLY software-triggerable true RF power
  cycle. RTC memory and phy cal survive deep sleep, so wake cost is
  essentially a normal boot.

**Presentation is mode-selective and any mode can be hit**: promiscuous
capture deaf to strong channels while scan and weak-channel capture stay
healthy (the gym cf5f78 case - scan heard ch149 at -39 every epoch for 10+
hours while capture never landed a single home 5GHz beacon); or STA-mode
beacon death (bcn_timeout / reason 204 seconds after clean auth+assoc)
while promiscuous capture hears the same AP's beacons fine. Modes fail
independently because the latched state is in the analog RX path, not in
any one driver's bookkeeping.

**Firmware handles it** (build 20261231144743+): epoch-end detector
compares the pristine-radio scan census against promiscuous capture per
channel; divergence is wedge strikes. Confirmed wedge OR uplink failure
triggers a 2s deep sleep instead of warm reset, blackbox event
BB_EV_RXWEDGE is flushed to flash first. Watch `sniffer_stats_wd` and
reset reason 5 in the metrics.

**Operator rules**:

- NEVER diagnose a C5 radio as hardware-dead without a true power cycle
  (unplug, not reset) - warm resets prove nothing about RF state.
- The `sniffer_stats_wd` metric and connfail streaks are the telemetry;
  a wedge that keeps recurring after deep sleeps at one position means
  the position is triggering it - move the board or treat the position
  as a known-hostile RF environment.
- The noise-floor metric on C5 is upstream garbage (esp-idf issue
  IDFGH-14876, rx_ctrl noise_floor returns ~160 nonsense). Do not trust
  noise-floor series on this platform.

## The crash taxonomy - symptom to cause

| symptom in evidence | cause | discriminator |
|---|---|---|
| boot dies in the publish window, rr=PANIC, no coherent backtrace, uptime at publish NEVER exceeds one cycle (~30s) | stack overflow in main task | lifetime panics counter climbing in the blackbox while brownouts stay zero. The overflow destroys the stack the backtrace prints from - absence of backtrace is itself the signature. |
| authfail/assocfail storms on a board that was just crashing | crash aftermath, NOT power or RF | abrupt death mid-publish sends no deauth, so the AP keeps poisoned association state and mishandles the next connect. The failure persists until the AP ages the state out. NEVER diagnose power or RF on a board that is crashing - fix the crash first, then re-measure. |
| scans perfect, auth universally unanswered, degrading over days | scan-fine/auth-dead syndrome (see above) | erase_flash + power cycle cures it in minutes; nothing else does. NOTE: the `phy_init` checksum-failure boot log is cosmetic on healthy boards (esp-idf #14963) and is NOT part of this signature. |
| clean console output devolving into binary garbage mid-line within a single open serial session | power rail collapse in progress | host-side baud cannot change mid-session; garbage means the chip's own clock is unstable. Compare: garbage from byte zero of a `cat` capture is a methodology artifact, not evidence (see below). |
| `bcn_timeout` then disconnect reason=204 seconds after a perfect auth/assoc | radio power starvation OR ap-side eviction, environmental | auth+assoc completing in 100-200ms proves the link budget is fine at connect time; degradation after is sustained-load territory. |
| board boots, enumerates, but zero console output even after 60s | parked in download mode, never booted the app | esptool sync answers instantly in download mode - use it to discriminate. cure: power cycle. |

## esp32-s3 platform traps - verified by measurement, contradicts intuition

1. **The systimer freewheels across software resets.** esp_timer and the
   FreeRTOS tick count derive from the systimer peripheral, which lives in
   the rtc power domain and is NOT zeroed by panic resets, esp_restart, or
   en-pin resets - only by deep power loss (and even brief unplugging may not
   qualify through capacitor holdup). Consequence: any "uptime" computed from
   xTaskGetTickCount or esp_timer_get_time alone measures time since deep
   power loss, NOT time since boot. A board can panic-loop fifty times and
   still report a clean monotonic 9-hour uptime. Boot-relative uptime must be
   computed against a baseline captured in bss at boot (zeroed by every
   reset) - see boot_up_s() in sniffer_main.c.
2. **RTC_DATA_ATTR memory does not survive software resets on these chips
   either** (empirically: g_boot_count read as 1 after every reset despite
   dozens of consecutive reboots). Do not use rtc memory for cross-boot
   instrumentation on esp32-s3 - use the blackbox nvs store, which is the
   only telemetry on the board that survives everything short of a flash
   erase.
3. **boots=1 and huge uptime together are not evidence of stability** - they
   are the default signature of this platform even on a crash-looping board.
   The honest stability signal is the blackbox boot sequence and lifetime
   panic counter, or uptime computed the bss-baseline way.

## Position verification

Verifying a deployed board is actually where you think it is:

1. **Do not use controller client-list snapshots for sniffers.** They
   associate only a few seconds per publish cycle, so a snapshot shows
   NOT ASSOCIATED most of the time even for a perfectly healthy board.
   Snapshots are only useful as positive evidence (an association proves
   presence), never as negative evidence.
2. **Use the boards' own beacon surveys.** Each board publishes what it
   hears per BSSID/SSID at full strength every cycle. Map BSSIDs to APs
   (on Omada, `tools/omada_query.py aps`), then compare which AP dominates
   at the board versus which AP should dominate at the intended position.
   Useful universal detail: with multiple SSIDs per AP radio, each SSID
   typically gets a derived BSSID with the locally-administered bit flipped
   relative to the radio's base MAC. Verify against your live controller
   before trusting any written-down table - APs get swapped.
3. **Exterior positions read as uniform attenuation** - every indoor AP
   drops ~10-20 dB versus interior positions. If one AP is weak and others
   strong, the board is probably inside near the strong ones, not outside.


### Query methodology: instant queries LIE for sparse series (verified 2026-12-30)

sniffer_beacon_rssi_max series only update when the board actually heard that
channel in a recent epoch, and the values decay. An instant query therefore
misses any channel not heard in the last few minutes and makes it look like
the board never hears it - this produced a false "ch132 scan anomaly" panic
that range data immediately disproved. For any question about what a board
hears, ALWAYS use query_range with a trailing window:

  count by (device, channel) (last_over_time(sniffer_beacon_rssi_max[30m]))

stepped over hours. Presence in trailing windows is the truth; absence in an
instant query is noise.

### 6GHz is invisible to the entire fleet - hardware, not fixable in code

The EAP772 and EAP787 are tri-band Wi-Fi 7 with active 6GHz radios
(radioSetting6g in the controller). No esp32-c5 or s3 can hear 6GHz at all.
Fleet RF truth covers 2.4GHz and 5GHz only. Anything involving 6GHz -
MLO fast lanes, wifi7 client behavior, backhaul choices - has zero sniffer
visibility and must be measured client-side or controller-side.
## Wedge signature - an AP radio that cannot accept new clients

Verified on a TP-Link Omada EAP 2.4GHz radio 2026-12-10, after it silently
degraded the network for weeks: an AP radio's new-association path can die
while beacons, existing associations, controller status, and data throughput
all stay green. Signature, in detection order:

1. **Zero successful joins on the ap/band for hours-days while sibling APs
   join clients constantly.** This is the only reliable signal, and it is
   worth alerting on. Nothing in the controller UI, AP status pages, or
   SNMP-style health exposes it.
2. Zero rejection events too - attempts die before the controller-visible
   stage, so the absence is total silence, not failures.
3. Established associations persist with normal uptimes and traffic - the
   data path is unaffected. This is what makes the wedge invisible to
   client-count and RSSI checks.
4. Beacons broadcast normally with correct security IEs - RF survey sees
   nothing wrong.
5. Affected clients probe the AP's channel fine (verified in fleet probe
   captures) but never complete association. They then crowd onto the
   remaining APs - an inverted load distribution across APs was a SYMPTOM
   of the wedge, not a steering problem.

Fix: reboot the AP. Joins resume within minutes. If it recurs, suspect AP
firmware and update before rebooting.

## Measured traps, 2026-12-31 - a full night of false-positive wedge hunting

these cost hours each. read before trusting any wedge diagnosis.

**the otadata serial-flash trap.** once a board has consumed one OTA update,
the bootloader runs the ota partition forever after, and serial flashing the
factory partition at 0x10000 is a silent no-op - esptool verifies the write
and the board keeps booting the ota image. every flash after a fleet rollout
must erase-region 0xd000 0x2000 (otadata) first, or you are not testing the
code you think you are. worst part: the failure is invisible unless you
change a log string - always include a visible marker in experimental builds.

**beacon-table saturation manufactures wedge evidence.** MAX_BEACONS=48 fills
within seconds in a dense neighborhood because 2.4ghz neighbors flood in
continuously while 5ghz dwell slots are interleaved 1-in-4. first-come
no-eviction insertion meant home 5ghz beacons structurally lost the race most
epochs - and the old table-based wedge detector read exactly that as scan-vs-
capture divergence. a night of strikes, deep sleeps, and recovery experiments
traced to instrumentation, not rf. the detector now measures beacon arrival
directly (per-channel bitmask set in the frame handler, independent of table
state), tracks strikes per-channel with no-verdict neutrality, and the table
evicts weakest-rssi when full. frames-per-channel metrics are similarly
confounded: adaptive dwell evicts inactive channels, so frames=0 can mean
dwell=0, not deafness. scan-strong channels are now force-included in the hop
slots so detection cannot self-conceal.

**rx_ctrl.channel is accurate on c5.** measured 0/4188 beacon mismatches
against the tuned hop channel. do not go down the attribution-bug hole. the
ch0 entries in exports come from rare mid-hop frames, nothing more.

**the console survey print capped at first-10 entries** and export queries
truncated by hand both hid real entries during diagnosis. when a table looks
wrong, count entries before believing absence. the survey print now leads
with the band summary line (total / 2.4g / 5g and per-channel counts).

## uplink band architecture (2027-01-01, fw 142538+)

uplink transport is C1EveryDay with 5ghz enforcement: connects run under
WIFI_BAND_MODE_5G_ONLY for the first 12s of the uplink window, then drop
to AUTO for the remainder, then fall back to IoT24 transport. the ladder
means no position can go dark from band enforcement. hints cache only
primary-ssid connects; stale 2.4ghz hints are dropped pre-attempt.

rationale, measured: 2.4ghz retries hit 36% on ch6 and connect latency
was the dominant uplink failure mode (ced2c8 mean 6s, outliers 16s).
5ghz is empty spectrum and dfs association is smoke-test-proven in <2s.
verify migration health by comparing sniffer_connect_ms before/after
per device and checking omada radioId for the espressif uplinks.

outcome, verified 2027-01-01 on fw 152648: connms uniform 1.7-1.95s
fleet-wide with zero outliers in 40min windows (ced2c8 was mean 6s/peak
16.4s). joins are position-correct - cbdf00 on 5g-gym at -32, boards near
the upstairs ap on 5g-upst, fringe positions on 5g-main. marginal
positions (ced2c8 at -68 on either band) oscillate bands but hold connms
either way - that is the design working: 5ghz-purity was never the goal,
reliable fast uplinks were.

operational check: `sniffer_joined_ap_rssi` carries the uplink bssid as a
label. home-radio last-octet mapping: :51 ch100-main, :f1 ch132-upstairs,
:dc ch149-gym are the 5ghz radios; :50/:f0/:db the same ap's 2.4ghz radio.
derived bssids flip locally-administered bits in the FIRST octet only, so
the last octet still identifies the radio. one series per (device, bssid)
means transitions leave overlapping series inside the expiry window -
the freshest one is truth, or check omada radioId for the espressif mac
during an uplink window.

refinements in the same deploy line: enforcement adapts - 3 consecutive
failures shorten the window to 4s until any 5ghz success resets the
streak. uplink hints are seeded from the census scan (strongest home-ssid
5ghz bssid heard each epoch), which is what actually converges the fleet:
scan-connects under enforcement are single-attempt coin flips, but a
census-seeded hint skips scanning entirely. POSTMORTEM: all-channel-scan
+ by-signal selection was tried and reverted within hours - passive dfs
dwell consumed the whole enforcement window per attempt and the fleet
fell back to 2.4. fast-scan is load-bearing; never "optimize" scan width
in the connect path.

## probe and uplink telemetry semantics (2027-01-01 firmware)

**the ssid probe targets the FALLBACK network** (IoT24 since the 2027-01-01
migration; C1EveryDay before it) - it is a canary for the network the fleet
is NOT using for transport, so a failing probe plus healthy uplinks means
the fallback path specifically is sick. the probe runs every 4th epoch with
two genuine connect attempts.**
before this it ran every epoch as a SINGLE connect attempt - measuring the
driver coin flip, not ap acceptance (observed 8-45% success on a healthy
network). a probe failure after both retries now means the network really
did not accept a client. the probe result rides the NEXT boot's uplink
payload (phase-3 serialization), so probe metrics lag one epoch.

**sniffer_connect_ms is primary-connect latency**, boot radio-on to got_ip.
zero means the primary connect failed outright. this is the measurement
that separates position-marginal rf (slow but successful connects stretch
epochs without incrementing connfails) from driver disease. the ced2c8/
ced358 publish-age gaps (200-800s, zero connfails, zero crashes) were
undiagnosable before this existed.

**beacon channel labels fall back to the tuned rx channel** when the beacon
lacks a ds-params ie - before this they exported as channel=0 junk series.
rx attribution is proven accurate (0/4188 mismatches) so the fallback is
exact.

## post-scan connect impairment - architectural constraint (2027-01-01)

connects before any scan/promiscuous work on the pristine radio succeed
~100% in ~1.6-1.9s fleet-wide (connms measurement). connects attempted
after the census scan + stop/start cycle in phase 2 - the probe path -
succeed only 20-100% depending on position, with identical hardware and
networks. the driver carries scan/reinit state that impairs subsequent
connects even when the scan was synchronous and completed. implication:
anything that must associate should do so in phase 1 on the pristine
radio; phase-2 connects are inherently noisy measurements. this is why
the probe can never be a clean canary without moving it back into the
uplink window, which costs capture-critical seconds there.

## probe interpretation boundary (measured 2027-01-01)

the probe retry logic is confirmed working: 6041-6341ms probe successes are
second-attempt wins that were impossible before the fix. residual failures
after both attempts are EITHER genuine secondary-network rejection OR deep
driver artifacts - the current telemetry cannot separate them, and adding
failure-stage instrumentation was judged disproportionate. read probe
failure rates as "the canary is noisy but a sustained 100% failure across
the fleet means something real". first-day baseline post-fix: 20-100%
success varying by board and position, no clean fleet-wide truth yet.

**connms baseline**: healthy boards connect in 1580-1900ms tightly.
ced2c8 shows occasional 5.7s slow connects - position-marginal rf in
mechanism, the publish-age gap explanation. connms 0 means primary connect
failed outright. the long-tail distribution accumulates naturally now.

## measurement quality truths - verified over 12h of clean fleet data

**noise floor on c5 is real but boring.** the "garbage noise floor" claim was
itself wrong: idfgh-14876 reported raw values around 160, which is -96dbm as
a signed 8-bit value - the field was never broken, just unsigned-misread.
v6.1.1 reads it correctly signed. measured truth: -95/-97 invariant within
3db over 12h on every channel. it is a thermal/non-wifi-interference floor,
not congestion - use airtime utilization for congestion. do not trust any
reading of noise floor as a busyness metric, and do not waste time fixing it.

**dwell allocation is adequate for actionable measurement.** 5ghz channels
get ~250ms dwell per 8s cycle (~3% duty) and yet produced stable rich census
and utilization data for 12h. single-digit data-frame counts per epoch mean
client-level behavior analysis is statistically starved - but no actionable
question currently needs it. if one ever does, (1,6,11,x,x) shifting 5ghz to
40% dwell is the lever. do not rebalance speculatively.

**ofdma/11ax traffic may be structurally undercounted** on 5ghz in
promiscuous mode. directionally correct (5ghz reads near-empty and the
network really is near-empty) but absolute airtime figures on ax-heavy
channels are a floor, not a ceiling.

## Passive retry measurement is structurally inflated - never alert on it

Discovered 2027-01-01 when SnifferDeviceDeadLink pinned 14 simultaneous
actives for 17h (15 of 35 tracked victims above 50% retry share at once)
while the network was verifiably healthy. A passive observer cannot measure
retry share accurately because the decode probability of a frame correlates
with whether it was retried:

- first transmissions fly as high-mcs a-mpdu aggregates; at marginal
  receive positions the sniffer mis-decodes or misses them entirely
- retransmissions are repeated copies, often dropped to more robust rates,
  so they are disproportionately decodable
- the counted population is therefore skewed toward exactly the frames that
  needed retry, inflating measured retry share by an unquantifiable factor
  that varies per talker, per position, per hour

Proof of artifact: the heaviest "dead" victim (foscam camera, measured
56-91% retry share across all six boards simultaneously) showed rssi -38dbm
and omada controller health score 10 at the same moment. No threshold
separates artifact from real dead links, so no per-victim retry alert can
ever be actionable. The metrics stay exported for dashboards where relative
change in the same victim over time may still carry signal. Network-wide
aggregate ratios (SnifferRetryStorm) remain usable for acute-change
detection only because the baseline absorbs the bias. **Cross-calibration
nuance (verified 2027-01-02 over 48h pre-rotation, n=82-83 hourly points):**
at the near-AP channel-aggregate level where the sniffer sits close to the
serving AP (`cbdf00` at -28dBm from Gym, `cc7b68` at -17dBm from Upstairs),
first transmissions decode cleanly and sniffer channel retry closely tracks
AP-reported `tx_retry_pkts / tx_pkts`: `cbdf00` vs Gym `r=0.911` (mean
`0.174` vs `0.172`, ratio `1.02x`); `cc7b68` vs Upstairs `r=0.730` (mean
`0.335` vs `0.308`, ratio `1.12x`). Near-AP channel-aggregate sniffer retry
tracks own-AP retry reality (98.5-99.3% of talker frames on occupied
channels are own traffic), while per-victim ratios remain decode-inflated
and non-alertable.

## Frame-type invisibility trap

Per-device tracked stats count DATA frames only. A device that is scanning,
probing, or looping in association retries emits ONLY management frames and
looks exactly like a powered-off device in tracked metrics. Two false
diagnoses in one evening came from this: a lock-rejected camera hammering
its cached APs every few minutes read as "radio parked, needs power cycle" -
it was never silent at all. Correction procedure before ever concluding a
device is quiet: check the probe tables (per-mac probe entries publish in
the mqtt probes payload even when not metricized) and controller event
history. Firmware now counts mgmt subtypes per tracked mac
(probe_wild/probe_dir/auth/assoc/deauth_tx/deauth_rx/other) so this class
of mistake is structurally impossible going forward.

## Detection playbook - cheapest truth first

1. **Metrics before console**: publish-age for aliveness, uptime-at-publish
   for boot survival. THE key health signal: uptime at publish exceeding one
   duty cycle. A fleet where every publish reports uptime under one cycle is
   crash-looping even when publishes look regular.
2. **Blackbox before theories**: any retrieved board prints its flight
   recorder at boot before anything else runs - boot history with reset
   reasons, wifi failure events (authfail/deauth/noip with 802.11 reason
   codes, rssi, channel), lifetime counters, heartbeat watermark. Read it
   before forming a theory. Interpretation keys:
   - watermark advancing while publishes do not = powered and running but failing to connect (wifi/environment)
   - watermark frozen young = dead outright (power) or crash-looping (check panics vs brownouts)
   - severe rail collapses register as `poweron` NOT `brownout` - the detector only catches droops inside its own envelope, so brownouts=0 with young poweron deaths is still power evidence
   - events of the final partial cycle are lost in a hard death (writes are deferred out of radio-active contexts by design); the boot record always survives because it is written at the NEXT boot
3. **Console capture done right**: use `tools/sniffer_console.py`, never raw
   `cat` on the serial device - cat does not configure baud, so capture
   contents depend on whatever the previous session left behind and produce
   garbage-from-byte-zero artifacts that look like hardware failure and are
   not.
4. **Experiment discipline**: moving a board between power sources conflates
   the power variable with the cold-boot variable. A board that "works on wall
   power but not laptop power" may simply have been power-cycled clean. Design
   the comparison so only one variable changes, or treat the result as
   suggestive rather than convicting.

## Fleet toolchain + ota architecture (unified 2026-12-30)

- ONE pinned docker toolchain builds both architectures: `espressif/idf:v6.1.1`
  (in `tools/deploy.sh` as IDF_IMAGE). v6 supports esp32s3 fully - maintaining
  separate v5/v6 toolchains would be pure overhead. Toolchain bump procedure:
  change the tag, run deploy.sh, fix what the compile catches.
- `tools/deploy.sh` is the only publish path: builds esp32s3 then esp32c5
  (separate sdkconfig.s3/sdkconfig.c5 and build-s3/build-c5 dirs), publishes
  both per-architecture streams atomically-ish (binary lands before version
  stamp) to the ota host at `/home/adaubman/wifi-sniffer-ota` on the Inspiron
  (NOT /srv/sniffer-ota - that path is a decoy that does not exist).
- OTA streams are per-architecture by construction in ota_update.c: s3 reads
  version.txt/firmware.bin, c5 reads version-c5.txt/firmware-c5.bin. A board
  consuming the wrong architecture image is a manual-reflash brick.
- Feature parity is automatic because both targets compile one tree; target
  differences are compile-time `#if` branches. The v6 rxctrl struct split is
  absorbed by `phy_class()` in capture.c - he chips read cur_bb_format,
  legacy chips derive the class from sig_mode+rate.
- Migration verification: `sniffer_firmware_info` in victoriametrics shows
  per-board fw version. After any publish, boards flip within a few minutes;
  a board that does not flip has a problem. Capture regressions pass ota
  validation silently (mqtt still publishes) - check per-board frame
  counters, not just uptime. Rollback: copy the `*.good` snapshot in the ota
  dir over the live filenames, or revert+rerun deploy.sh.
- noise_floor stays dead even on v6: the field exists in the struct but the
  driver reports a flat -96/-97 on every frame on both targets (verified
  post-migration 2026-12-30). it is a nominal constant, not a measurement.
  the scan census is the congestion signal, do not chase per-frame noise.

## Firmware rules - violations caused fleet outages

1. **No large stack allocations in the uplink chain.** main task stack is now
   8192 (sdkconfig.defaults), but the rule stands: anything over ~256 bytes
   goes in static or malloc. `tracked_fetch_update` once carried ~1.5kB in one
   frame (1kB read buffer + mac table + fingerprint buffers) inside a chain
   that included the http client's own depth, on the idf-default 3584-byte
   stack - margin was tens of bytes, crash was a timing coin flip, and it
   looped the fleet while every red herring (power, flash brands, hardware
   batches) was investigated first. FreeRTOS only detects the overflow at the
   next context-switch canary check, so the crash surfaces AFTER the guilty
   frame returns - the print location lies about the damage location.
2. **No NVS/flash writes in radio-active contexts.** Blackbox events record
   to RAM in the wifi event handler and flush once per cycle after
   `esp_wifi_stop`, plus before every intentional restart. Writing flash with
   the radio live stretches the cache-off window into the radio path.
3. **Uptime-at-publish is the fleet health metric.** Add it to any dashboard
   or alert. publishes with uptime under one cycle repeating = crash loop, no
   matter how regular the publishes look.
4. **OTA rollback is load-bearing.** Unvalidated firmware reverts after
   repeated publish failure; validation requires two good publishes. Do not
   weaken either gate - they are why a bad push is an inconvenience instead of
   a fleet-wide retrieval exercise.

## Build-host trap: generated sdkconfig silently overrides flash size

sdkconfig.defaults only seeds a FRESH sdkconfig. Once generated, sdkconfig
is authoritative and never re-reads the defaults - a build host cloned in
the 16MB era keeps producing 16MB-header images forever, even after the
repo moves to universal 8MB. The image header byte 3 high nibble carries
the size (3=8MB, 4=16MB): check it with
`python3 -c "print(hex(open('build/wifi_sniffer.bin','rb').read()[3]))"`
before every OTA publish - must be 0x3x for the universal fleet image.
A 16MB-header image assert-loops every 8MB board it touches. OTA does not
update the bootloader, but do not rely on that saving you: treat anything
but 0x3x as unpublishable.

## Flashing procedure that works every time

esp32-c5 differences, verified 2026-12-30 on the xiao boards: no bridge chip
(native usb only, so there is no parking dance - esptool resets into download
mode itself), `--chip esp32c5`, and the bootloader offset is **0x2000**, not
0x0. Flashing the s3 layout onto a c5 "verifies" cleanly but the rom never
finds the bootloader - the board looks dead. sniffer_flash.py now
auto-detects chip type via esptool chip-id and picks the right offsets and
procedure for either family, so the same one command works for both.


`tools/sniffer_flash.py --bin-dir <dir>`: parks the chip in download mode via
the bridge control lines, flashes all four images through the native port,
resets through the bridge, captures the first 40s of console. If the boot log
does not appear within 20s of flash completion, power-cycle the board - do not
re-flash blindly. If esptool cannot sync at all: hold BOOT while plugging in,
release after two seconds, flash inside the download-mode window.

### c5 control-line traps - verified the hard way 2026-12-30 (sniffer-cf585c)

Two traps cost an hour on the third xiao c5, and both are host-side behavior,
not board defects:

**Trap 1: mid-flash drop contaminates every subsequent attempt.** If a flash
dies partway (serial stream stops, "no serial data received"), the board can
end up with a VALID bootloader (hash verified) but a partial app - a
bootlooping brick. esptool's post-failure reset boots it into that loop, so
every later flash attempt fights a chip in an unknown state: sometimes sync
fails outright, sometimes it connects and dies at a random point. The
inconsistent failure points are the signature. Do not probe piecemeal
(erase-region tests just deepen the hole). The only correct recovery: hold
BOOT while plugging in (guaranteed clean download mode, broken firmware never
runs), then `esptool erase-flash`, then write all four images in one pass -
in that session the flash completed in 6 seconds flat where an hour of
retries had failed.

**Trap 2: host serial sessions strap the chip into download mode.** After a
verified flash, if the board shows stable usbmodem enumeration but ZERO
console output and no metrics, check whether you have been opening the port.
Opening the serial port drives the usb control lines, and the control-line
state at reset decides the boot strap: `boot:0x8 (DOWNLOAD(UART0/USB))` in
the ROM banner means control-line state, not flash content, selected download
mode - the chip NEVER booted. Repeating console-capture attempts re-enter
download mode every time. Escape: close every host session touching the port,
have the user power-cycle with nothing attached, and judge purely by
VictoriaMetrics. Console observation of a freshly flashed c5 is only safe
BEFORE the first reset (sniffer_flash.py's built-in capture), never as a
diagnostic after poking the port.

### The strict cold-first-boot variant, and its documented negative result

The strictest cure attempt for scan-fine/auth-dead is: erase, flash with
`--after no_reset` (esptool never resets, so the board cannot warm-boot on the
new flash), then a true cold power cycle as the first boot the flash ever
executes. Theory: phy calibration values written by a warm first boot are bad
and persistent, so only a cold first boot loads clean calibration.

Verdict on sniffer-20bb9c (2026-12-28): **did not cure it**. But the hardware
verdict only became solid after a deeper elimination series, documented here so
the same ladder never needs repeating:

1. Blackbox timeline showed the board CAN connect and publish (connok ch6 at
   -48dBm, pubok) - it is marginal, not dead. Beware premature verdicts.
2. Instrumented scan diagnostic (explicit esp_wifi_scan in the uplink path):
   STA-mode scan hears our SSID fine at -32/-38dBm in the same second the
   connect fails. Scan-deafness theory dead, RX passive path proven working.
3. esp_wifi_set_ps(WIFI_PS_NONE) build: no improvement.
4. **The decisive experiment - rotated MAC.** A custom MAC must be unicast AND
   locally-administered (first octet bit1 set, e.g. 0x6a) or esp_wifi_set_mac
   returns ESP_ERR_WIFI_MAC, and it can only be set while the driver is
   stopped. Running as 6a:b6:b3:20:bb:9d - an identity the network had never
   seen, ruling out controller-side flapper suppression - the failure pattern
   was byte-identical. Network-side theories dead.

What survives: passive RX works, the auth transaction fails (TX path or
transact-level RX), failures are intermittent not total, degradation was
progressive over weeks, and nothing software-side touches it. That is clone RF
hardware decaying. Board retired to parts. Experimental firmware was reverted
everywhere and never committed or published to OTA.

### The vanilla control - the final word

The cleanest possible experiment was run last: a minimal ESP-IDF STA firmware
(no promiscuous mode ever, no duty cycling, no scan tricks - connect, log,
forced reconnect every 5 minutes for attempt statistics, nothing else). This
controls for EVERYTHING the sniffer workload does to the radio driver. Result
on 20bb9c: **55 failed connect attempts in 120 seconds, zero successes, zero
DHCP leases**, reasons 2/201 alternating from the very first post-boot attempt.
A healthy board connects in under one second on the first try. When a board
fails the most boring firmware imaginable while sitting in loud signal, the
verdict needs no further hedging: the radio hardware is done. Keep this test
in mind as the cheap final arbiter for future marginal boards - one small
firmware, two minutes of console, no inference chain required.

## Where correct flash artifacts come from - never trust a saved package

The four files needed (bootloader.bin, partition-table.bin,
ota_data_initial.bin, wifi_sniffer.bin) must be pulled FRESH from the build
tree at flash time: `/home/adaubman/esp32-wifi-sniffer/build/` on the
Inspiron (bootloader and partition-table live in build/bootloader/ and
build/partition_table/). They are also reproducible any time with
`idf.py build`. Do NOT keep or reuse a saved flash package: a stashed
`flashpkg/` in the old pre-rename checkout went stale within days of the
16MB-to-8MB migration and carried a 16MB-header app (0x4f) that would have
assert-looped every 8MB board it touched. It was deleted 2026-12-26 after
exactly that near-miss. Whatever the source, verify the universal-image
header byte before every flash (must be 0x3x):

```sh
python3 -c "print(hex(open('wifi_sniffer.bin','rb').read()[3]))"
```

Single-port reality (verified 2026-12-26 on the mac): a board connected by
one cable shows only the native short-named port, and modern esptool enters
download mode through it automatically - the erase+write-flash sequence
completes with no bridge-parking dance at all. sniffer_console.py still
captures the boot fine through the same port.

## Omada controller trap

Omada PATCH endpoints return `ec=0 Success` for bodies with WRONG field names
- the unknown fields are silently ignored and nothing changes. The client
lock field is `clientLockToApSetting`, and the rejection event string
"blocked by MAC block/MAC Filter/Lock To AP" covers three different mechanisms
generically. Always read state back after a write; never trust the success
response. The verified working auth chain and endpoint shapes are documented
in the `tools/omada_query.py` docstring.

## ESP32-C5 (XIAO) - verified facts from first contact (2026-12-29)

Hardware: genuine Espressif silicon (OUI 10:bd:a3), RISC-V 240MHz, 384KB SRAM + 8MB PSRAM + 8MB flash, dual-band WiFi 6 20MHz-max, U.FL only. Stock FPC antenna A-01 (SKU 318020748) IS dual-band 2.4/5 - do not believe the spec sheet that says 2.4-only. Battery: BAT pads only, no connector; SGM40567 charges at 200mA, battery voltage readable on GPIO6 (GPIO26 = measure enable).

Toolchain: ESP-IDF v6.1.1 minimum sane target (v5.5+ required for production C5). Flash layout DIFFERS from S3 fleet: bootloader at 0x2000 (not 0x0), partition 0x8000, app 0x10000. esptool auto-reset works over native USB-C, chip esp32c5. Default build flash size is 2MB - set 8MB explicitly in sdkconfig for production images.

Verified capabilities (c5smoke/ test firmware, in repo): dual-band scan (35 5GHz networks heard), 5GHz STA assoc on DFS ch100 in <2s incl DHCP, 5GHz promiscuous capture nonzero, dual-band via esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO) AFTER esp_wifi_start (before start it returns ESP_ERR_WIFI_NOT_STARTED and silently leaves you 2.4-only-ish).

THE C5 POWER-SAVE TRAP: with default modem sleep, association succeeds (full 11ax HE negotiation, state reaches run) then exactly 10s of silence and reason 204 beacon-timeout teardown, on both bands and both SSIDs. WIFI_PS_NONE fixes everything - the 10s is the AP's 11ax max-idle/TWT interaction with a sleeping station. Fleet firmware MUST set PS_NONE before connecting. Corollary fleet-intelligence: every normal IoT client DOES sleep, so if max-idle/TWT interop is marginal on Omada 6.4 APs, marginal clients network-wide are being silently evicted on this timer - this may be part of the deauth churn story.

## ESP32-C5 epoch inversion - the architecture that works (2026-12-29)

THE central c5 porting fact, measured across five firmware builds: **sta
connects after a promiscuous hopping window are a coin flip (~40%) no matter
how the driver is reset.** scan-first helps sometimes, stop/start does not
cure it, full deinit/init does not cure it. association completes (state run,
he negotiation fine) then the data path is silent: no beacons, no dhcp, reason
204 in 10s. meanwhile the smoke test proved connects before any promiscuous
work are 100% reliable on both bands including wpa3-transition ssids. do not
debug this further - architect around it.

The production architecture therefore inverts the s3 epoch:

    boot -> uplink on pristine radio -> sniff window -> esp_restart()

- every connect happens before promiscuous mode ever runs. measured result:
  4/4 epochs clean, probe+connect+publish every time, connfails=0.
- sniff payloads cannot publish in the boot that gathers them. they serialize
  into a ~36kb noinit dram store (publish.c) at epoch end; the next boot
  replays them over its pristine uplink and invalidates the store.
- capture state, boot counter, epoch seq, connfail counters: all must persist
  across the per-epoch reboot. RTC_DATA_ATTR DOES NOT SURVIVE esp_restart on
  c5 (measured: boot counter resets every epoch) while noinit dram does.
  use __NOINIT_ATTR for everything persistent. this cost a debugging cycle.
  CRITICAL TRAP (verified 2027-01-02): OTA updates end in a warm esp_restart(),
  so DRAM is NOT zeroed across an OTA image change. Whenever new __NOINIT_ATTR
  globals are added or reordered, you MUST bump PERSIST_MAGIC in sniffer_main.c
  (and capture.c independently guards its own table with CAP_PERSIST_MAGIC and
  bounds checks in capture_init()). Without that bump, a newly added noinit
  counter inherits garbage DRAM and silently disables the feature until cold
  power-cycle.
- ota rollback gets stronger for free: unvalidated firmware that cannot
  complete one full epoch reverts at its first epoch-end reboot. validation
  happens after exactly one full epoch with a successful publish - the
  2-publish rule from the s3 era is impossible when every epoch is one boot.
- capture-mode frame flush is the one place the coin-flip connect remains:
  frames are 28.8kb of plain ram, too big to persist beside the store. it
  retries the inline flush 3x; captures are interactive so this is acceptable.
- transport failover is real: no ssid here has client isolation, so when the
  primary fails but the secondary probe succeeded, telemetry rides the
  secondary.

5ghz production capture CONFIRMED in fleet metrics 2026-12-29: 8 distinct
5ghz channels (36/48/52/100/132/149/157/161) carrying mgmt+data frames,
including dfs ch52. mesh-backhaul visibility is real.

secondary-probe note: the C1EveryDay probe keeps landing on ch6 (2.4ghz)
even though the ssid is dual-band and the smoke test proved 5ghz assoc works.
the driver/ap prefers 2.4 when both are loud. the canary data is still valid
(assoc latency+success per ssid) but band-specific probing would need bssid
pinning if ever required.

heap headroom (fixed 2027-01-02): early builds dipped to <1KB minheap when
36KB static store + 28.8KB static `g_capframes` + 37KB inline `ie_hex[48]`
overlapped with census scan and publish mallocs. `g_capframes` is now
malloc'd only while capture mode is active, and detail-SSID IEs use a 24-slot
raw-byte pool hex-encoded on publish - reclaiming ~56KB static BSS and raising
`sniffer_heap_min_bytes` from <1KB to >50KB across the fleet.

## c5 instrumentation catalog (2026-12-30 batch)

metrics the c5 fleet now emits beyond the s3 baseline, all verified live:

- `sniffer_channel_own_{frames,retries,airtime_us}_total` and
  `sniffer_channel_foreign_{frames,retries,airtime_us}_total` plus
  `sniffer_channel_{own,foreign}_utilization_ratio` (added 2027-01-02) -
  exact BSS-classified own-vs-foreign per-channel split from `capture_rx_cb`
  (802.11 ToDS/FromDS BSSID lookup against `DETAIL_SSIDS` home BSSIDs,
  excluding separate-site `7Larsen`). Eliminates the own-load confound where
  occupied channels carried 98-99% own traffic in raw channel totals.
- `sniffer_heap_free_bytes` / `sniffer_heap_min_bytes` (added 2027-01-02) -
  remote heap headroom telemetry without needing serial console access.
- `sniffer_scan_ap_count/max_rssi_dbm/phy_bitmask{channel}` - per-boot scan
  census. neighbor-environment ground truth: scan-side congestion (vs airtime
  traffic-side), proximity, phy modernization. the scan already ran every boot
  for uplink prep; the data was being discarded. first census confirmed the
  dfs story: neighbors crowd ch44/48, dfs channels nearly empty.
- `sniffer_deauth_victim_subtype_frames{subtype}` - deauth (12) split from
  disassoc (10). state-mismatch teardowns vs steering-style evictions.
- `sniffer_deauth_victim_reason_frames{reason}` - reason codes per victim.
  7 = class-3 from nonassociated sta (deauth-flood loop), 4 = inactivity
  eviction, 8 = tp-link eviction variant seen in the tuya storm.
- `sniffer_csa_beacons{bssid,to_ch}` - channel switch announcements. a dfs
  evacuation is now visible as it happens. correlates with
  WifiApChannelChanged / SnifferCsaEvent vmalert rules.
- `sniffer_tracked_data_frames/retries/airtime_us_total{mac}` - per-victim
  cumulative counters. NOT alertable: SnifferDeviceDeadLink was deleted
  2027-01-01 because passive retry share is decode-bias-inflated (see
  "Passive retry measurement is structurally inflated") - the metric is
  still useful for relative comparison and victim census, never as an
  absolute dead-link verdict.
- adaptive 5ghz dwell: hop slots rebuilt per boot from cross-epoch activity
  ema in noinit - hot channels earn extra slots, one slot rotates the cold
  universe for discovery (ch40 appeared within an hour of deployment, proving
  the rotation). seed list only used cold.

ota timing note: a c5 ota cycle darks the board for 15-20 minutes (download
in the uplink window, validation epoch, rollback guard). SnifferStale is
tuned to 1260s to ride this - do not tune it back down.
