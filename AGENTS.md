# ESP32 Wi-Fi Sniffer - Agent & Operator Guide

Hard-won operational lessons for this fleet. Read before debugging any board
behavior, flashing, or changing the firmware. Every entry cost real hours.

## Fleet hardware reality

The fleet is NOT uniform. Board revisions differ in ways that matter:

| trait | varies across fleet | consequence |
|---|---|---|
| flash size | 8MB and 16MB both exist | images built for 16MB assert at boot on 8MB boards: `spi_flash: Detected size(8192k) smaller than the size in the binary image header` then a boot loop with zero successful boots. The fleet image is universal 8MB - the 16MB boards boot it fine and waste the rest. Never build 16MB. |
| flash brand | `boya` (budget clone) seen on at least one board | unproven as a failure source, but note it in boot logs when a board misbehaves |
| USB bridge quality | some bridges corrupt esptool stub uploads (`Failed to write to target RAM (result was 0107: Checksum error)`) | never flash through the bridge port - park via bridge, flash via native port. `tools/sniffer_flash.py` does this correctly. |
| MAC OUI | at least three batches: `68:b6:b3`, `94:a9:90`, `30:ed:a0` | useful for telling board revisions apart at a glance |

USB port roles on dual-port boards: the **native** port (short name like
`usbmodem101`) is the flash/download path; the **bridge** port (long hex name)
carries the console and the DTR/RTS reset lines. esptool's `hard resetting via
RTS pin` does NOT propagate through the native port - a freshly flashed board
often sits in download mode until power-cycled or reset through the bridge.

Per-board inventory as measured (update when a new board is opened):

| board | flash | silicon batch | notes |
|---|---|---|---|
| sniffer-0f3920 (kasa strip) | 16MB | 68:b6:b3 | fleet anchor, longest healthy runtime |
| sniffer-338db0 | 16MB | 30:ed:a0 | validation hero board |
| sniffer-33d128 | 8MB, boya flash | 68:b6:b3 | first known 8MB unit - never booted a 16MB image |
| sniffer-33d4c4 | 8MB | 68:b6:b3 | second 8MB unit - same boot-loop-until-universal-build history |
| sniffer-1a3a20 | 16MB, boya flash | 68:b6:b3 | boots 16MB images fine - not an 8MB unit; wedged silent after 17h dark on pre-fix firmware, alive on reset |
| sniffer-20bb9c | unverified | 68:b6:b3 | flash size still unverified - catch the boot banner at next console attach |

Position rotation 2026-12-10 (evening): 0f3920=kasa-strip, 338db0=fan,
33d128=outside-back, 33d4c4=c-120-basement, 20bb9c=gym (unhealthy - dark
hours, boots=12 with max uptime 36s = early deaths at that outlet or deep
marginality), 1a3a20=upstairs-bedroom-exterior-wall-center (first upstairs
measurement point; hears Main ch6 -34 louder than Upstairs ch11 -44 through
the exterior wall, Verizon neighbor ch1 audible at -61 up there).

## The crash taxonomy - symptom to cause

| symptom in evidence | cause | discriminator |
|---|---|---|
| boot dies in the publish window, rr=PANIC, no coherent backtrace, uptime at publish NEVER exceeds one cycle (~30s) | stack overflow in main task | lifetime panics counter climbing in the blackbox while brownouts stay zero. The overflow destroys the stack the backtrace prints from - absence of backtrace is itself the signature. |
| authfail/assocfail storms on a board that was just crashing | crash aftermath, NOT power or RF | abrupt death mid-publish sends no deauth, so the AP keeps poisoned association state and mishandles the next connect. The failure persists until the AP ages the state out. NEVER diagnose power or RF on a board that is crashing - fix the crash first, then re-measure. |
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

## Position verification and Omada access

Verifying a deployed board is actually where you think it is:

1. **Do not use Omada client-list snapshots for sniffers.** They associate
   only ~10s per 90s publish cycle, so a snapshot shows NOT ASSOCIATED ~85%
   of the time even for a perfectly healthy board. Snapshots are only useful
   as positive evidence (an association proves presence), never as negative
   evidence.
2. **Use the boards' own beacon surveys.** `sniffer_beacon_rssi_max` in
   VictoriaMetrics carries per-bssid/per-ssid RSSI labels - what each board
   hears, at full strength, every cycle. Map bssids to APs with
   `tools/omada_query.py aps`, then compare which AP dominates at the board
   versus which AP should dominate at the intended position. The house 2.4
   GHz map (2026-12): EAP787-Main ch6 base a8:29:48:eb:42:50, EAP772-Upstairs
   ch11 base 20:23:51:91:9e:f0, EAP723-Gym ch1 base 58:d8:12:f7:e1:db; each
   ssid gets a derived bssid with the locally-administered bit flipped
   (e.g. ae vs a8). Verify against the live controller before trusting this
   table - APs get swapped.
3. **Exterior positions read as uniform attenuation** - every indoor AP drops
   ~10-20 dB versus interior positions. If one AP is weak and others strong,
   the board is probably inside near the strong ones, not outside.

Omada access mechanics live in `tools/omada_query.py` (auth, headers,
macvlan reachability constraint, result-shape quirks) - read its docstring
before writing anything new against the controller. It must run on the
inspiron or another host that can route to 192.168.7.11.

## Wedge signature - a radio that cannot accept new clients

Verified on EAP787-Main 2.4GHz 2026-12-10, after it silently degraded the
house for weeks: an AP radio's new-association path can die while beacons,
existing associations, controller status, and data throughput all stay green.
Signature, in detection order:

1. **Zero successful joins on the ap/band for hours-days while sibling APs
   join clients constantly.** This is the ONLY reliable signal, and netmgr
   now alerts on it (netmgr_omada_ap_join_last_seen + WifiApJoinPathDead).
   Nothing in the controller UI, AP status pages, or SNMP-style health
   exposes it.
2. Zero rejection events too - attempts die before the controller-visible
   stage, so the absence is total silence, not failures.
3. Established associations persist with normal uptimes and traffic - the
   data path is unaffected. This is what makes the wedge invisible to
   client-count and RSSI checks.
4. Beacons broadcast normally with correct security IEs - RF survey sees
   nothing wrong.
5. Affected clients probe the AP's channel fine (verified in fleet probe
   captures) but never complete association. They then crowd onto the
   remaining APs - the house's inverted load distribution was a SYMPTOM,
   not a steering problem.

Fix: reboot the AP. Joins resume within minutes. If it recurs, suspect AP
firmware and update before rebooting.

## Frame-type invisibility trap

Per-device tracked stats count DATA frames only. A device that is scanning,
probing, or looping in association retries emits ONLY management frames and
looks exactly like a powered-off device in tracked metrics. Two false
diagnoses in one evening (2026-12-10) came from this: a lock-rejected camera
hammering its cached APs every few minutes read as "radio parked, needs
power cycle" - it was never silent at all. Correction procedure before ever
concluding a device is quiet: check the probe tables (per-mac probe entries
publish in the mqtt probes payload even when not metricized) and Omada
event history. Firmware now counts mgmt subtypes per tracked mac
(probe_wild/probe_dir/auth/assoc/deauth_tx/deauth_rx/other) so this class
of mistake is structurally impossible going forward.

## Detection playbook - cheapest truth first

1. **Metrics before console**: `sniffer_last_publish_age_seconds` for aliveness,
   `sniffer_uptime_seconds` at publish for boot survival. THE key health
   signal: uptime at publish exceeding one duty cycle (>60-90s). A fleet where
   every publish reports uptime <30s is crash-looping even when publishes
   look regular.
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
   `cat /dev/cu.*` - cat does not configure baud, so capture contents depend on
   whatever the previous session left behind and produce garbage-from-byte-zero
   artifacts that look like hardware failure and are not.
4. **Experiment discipline**: moving a board between power sources conflates
   the power variable with the cold-boot variable. A board that "works on wall
   power but not laptop power" may simply have been power-cycled clean. Design
   the comparison so only one variable changes, or treat the result as
   suggestive rather than convicting.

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
   or alert. publishes with uptime<30s repeating = crash loop, no matter how
   regular the publishes look.
4. **OTA rollback is load-bearing.** Unvalidated firmware reverts after
   repeated publish failure; validation requires two good publishes. Do not
   weaken either gate - they are why a bad push is an inconvenience instead of
   a fleet-wide retrieval exercise.

## Build-host trap: generated sdkconfig silently overrides flash size

sdkconfig.defaults only seeds a FRESH sdkconfig. Once generated, sdkconfig
is authoritative and never re-reads the defaults - a build host cloned in
the 16MB era keeps producing 16MB-header images forever, even after the
repo moves to universal 8MB. The image header byte 3 high nibble carries
the size (3=8MB, 4=16MB): check it with `python3 -c "print(hex(open('build/wifi_sniffer.bin','rb').read()[3]))"`
before every OTA publish - must be 0x3x for the universal fleet image.
A 16MB-header image assert-loops every 8MB board it touches. OTA does not
update the bootloader, but do not rely on that saving you: treat anything
but 0x3x as unpublishable.

## Flashing procedure that works every time

`tools/sniffer_flash.py --bin-dir <dir>`: parks the chip in download mode via
the bridge control lines, flashes all four images through the native port,
resets through the bridge, captures the first 40s of console. If the boot log
does not appear within 20s of flash completion, power-cycle the board - do not
re-flash blindly. If esptool cannot sync at all: hold BOOT while plugging in,
release after two seconds, flash inside the download-mode window.

## Omada controller trap (cross-project, cost real time here)

Omada PATCH endpoints return `ec=0 Success` for bodies with WRONG field names
- the unknown fields are silently ignored and nothing changes. The client
lock field is `clientLockToApSetting`, and the rejection event string
"blocked by MAC block/MAC Filter/Lock To AP" covers three different mechanisms
generically. Always read state back after a write; never trust the success
response. Canonical detail lives in the netmgr repo AGENTS.md.
