#pragma once
#include <stdint.h>
#include <stdbool.h>
#include "esp_wifi.h"
#include <string.h>

// capture pipeline - pure C, framework-independent frame parsing and aggregation.
// written in the wifi driver task context; publish.c reads after the sniff window.

// channel indexing covers both bands: 1-14 are 2.4ghz, 32+ are 5ghz. the
// arrays are indexed by raw channel number - sparse but constant-time in the
// driver-task callback, and the memory cost (~10KB) is noise even on the s3.
#define MAX_CHANNEL 177
#define MAX_BEACONS 48
#define MAX_PROBES 64
#define MAX_TALKERS 16
#define IE_HEX_CAP 384
#define MAX_IE_HEX 24
#define SSID_CAP 33

typedef struct {
  uint8_t bssid[6];
  char ssid[SSID_CAP];
  int8_t rssi_max;
  int8_t rssi_last;
  uint8_t rx_channel;
  uint8_t ap_channel;
  uint32_t count;
  uint8_t ie_ids[48];
  uint8_t ie_id_count;
  int8_t ie_slot;   // index into g_cap.ie_raw[] for detail ssids, -1 if none
  bool has_hex;
  bool used;
} beacon_entry_t;

typedef struct {
  uint8_t mac[6];
  char ssid[SSID_CAP];
  int8_t rssi_max;
  uint8_t channel;
  uint32_t count;
  bool used;
} probe_entry_t;

typedef struct {
  uint8_t mac[6];
  uint32_t frames;
  uint32_t retries;    // its data frames seen with retry bit - per-device retry evidence for ALL talkers
  uint32_t airtime_us;
  int8_t rssi_max;
  uint8_t channel;
  bool used;
} talker_entry_t;

// deauth/disassoc attribution: who is being kicked and who is kicking. keyed
// by target because the victim is the diagnostic; the latest source mac is
// kept alongside since authorship flips are themselves a signal.
#define MAX_DEAUTH 8
typedef struct {
  uint8_t target[6];
  uint8_t source[6];
  uint32_t count;
  // reason-code histogram: slots 0..22 are the literal 802.11 reason code,
  // slot 23 folds everything >= 23. the reason discriminates eviction
  // mechanisms that frame counts cannot: 4 = ap inactivity timeout,
  // 7 = class-3 frame from nonassociated sta (state-mismatch loop),
  // 2 = previous auth no longer valid, 3/8 = voluntary departure.
  uint16_t rc[24];
  uint32_t n_deauth;    // subtype 12 - forcible state teardown
  uint32_t n_disassoc;  // subtype 10 - polite eviction/departure. the split
                        // discriminates steering-style kicks (disassoc) from
                        // state-mismatch teardowns (deauth).
  bool used;
} deauth_entry_t;

// channel switch announcements - the radar/DFS eviction detector. when an ap
// evacuates a dfs channel it beacons a csa element (ie 37) for the whole
// countdown, so even thin dwell catches it. keyed by bssid; a burst of these
// on a dfs channel IS the radar event, no inference needed.
#define MAX_CSA 8
typedef struct {
  uint8_t bssid[6];
  uint8_t from_ch;
  uint8_t to_ch;
  uint8_t last_count;  // csa countdown - 0 means switch imminent
  uint32_t seen;       // csa-carrying beacons this epoch
  bool used;
} csa_entry_t;

// tracked-macos: devices of interest always get per-epoch stats regardless of
// airtime rank. the mac list is config (persists across epochs, set from the
// server-pulled tracked.json); the counters reset per epoch like everything else.
#define MAX_TRACKED 8
typedef struct {
  uint8_t mac[6];
  uint32_t frames;      // transmitted by it (addr2)
  uint32_t to_frames;   // addressed to it (addr1)
  uint32_t retries;
  uint32_t airtime_us;
  // mgmt-frame counters - data-only accounting blinds the fleet to scanning
  // and association behavior: a rejected client loops entirely in mgmt space
  // while looking silent in data stats (misdiagnosed as powered-off twice).
  uint32_t probe_wild;   // probe-reqs with empty ssid - genuine scanning
  uint32_t probe_dir;    // probe-reqs naming an ssid - cache replay/directed scan
  uint32_t auth;         // authentication frames transmitted
  uint32_t assoc;        // assoc/reassoc requests transmitted
  uint32_t deauth_tx;    // deauth/disassoc transmitted by it
  uint32_t deauth_rx;    // deauth/disassoc addressed to it (victim side)
  uint32_t mgmt_other;   // other mgmt subtypes transmitted (excl beacon/probe-resp)
  int8_t rssi_max;
  bool used;
} tracked_entry_t;

typedef struct {
  // per-channel aggregates, index 1..13
  uint32_t mgmt[MAX_CHANNEL + 2];
  uint32_t data[MAX_CHANNEL + 2];
  uint32_t ctrl[MAX_CHANNEL + 2];
  uint32_t misc[MAX_CHANNEL + 2];     // includes crc-error frames - noise indicator
  uint32_t retries[MAX_CHANNEL + 2];  // data frames with the retry bit set
  uint32_t deauths[MAX_CHANNEL + 2];  // deauth+disassoc mgmt - attack or pathology signal
  int32_t rssi_sum[MAX_CHANNEL + 2];
  uint32_t rssi_n[MAX_CHANNEL + 2];
  int8_t rssi_max[MAX_CHANNEL + 2];
  uint32_t airtime_us[MAX_CHANNEL + 2];  // estimated airtime, all frame types
  // exact own-network vs foreign-network per-channel split, classified in the
  // rx callback against our own home bssids (learned from census scan + beacons
  // matching detail ssids). solves the own-load confound where occupied channels
  // looked toxic simply because our own clients dominated the channel counters.
  uint32_t own_data[MAX_CHANNEL + 2];
  uint32_t own_retries[MAX_CHANNEL + 2];
  uint32_t own_airtime_us[MAX_CHANNEL + 2];
  uint32_t for_data[MAX_CHANNEL + 2];
  uint32_t for_retries[MAX_CHANNEL + 2];
  uint32_t for_airtime_us[MAX_CHANNEL + 2];
  uint32_t dwell_ms[MAX_CHANNEL + 2];    // actual time tuned per channel - utilization denominator
  uint32_t ht_frames[MAX_CHANNEL + 2];   // ht/vht frames - phy modernization mix
  int32_t noise_sum[MAX_CHANNEL + 2];    // per-packet noise floor accumulation
  uint32_t noise_n[MAX_CHANNEL + 2];
  int8_t noise_max[MAX_CHANNEL + 2];     // least negative = worst interference
  uint32_t cb_hits;       // raw callback invocations - liveness truth
  uint32_t cb_lock_miss;  // callback couldn't take lock - contention indicator
  uint32_t drops;         // table-full drops
  talker_entry_t talkers[MAX_TALKERS];
  tracked_entry_t tracked[MAX_TRACKED];
  deauth_entry_t deauths_attr[MAX_DEAUTH];
  csa_entry_t csas[MAX_CSA];
  beacon_entry_t beacons[MAX_BEACONS];
  // raw tagged-params pool for detail-ssid beacons only (24 * 384B = 9KB vs
  // 48 * 769B = 37KB inline hex strings). hex-encoded on publish.
  uint8_t ie_raw[MAX_IE_HEX][IE_HEX_CAP];
  uint16_t ie_raw_len[MAX_IE_HEX];
  uint8_t ie_raw_used;
  // per-channel beacon-seen bits, set in the frame handler before any table
  // decision. the wedge detector reads this, not the table: the table caps
  // at MAX_BEACONS with no eviction, and in dense neighborhoods it saturates
  // - entries dropped for capacity then masquerade as capture deafness.
  // channel index up to MAX_CHANNEL (177+) needs 8 words.
  uint32_t beacon_ch_bits[8];
  uint32_t bcn_rxch_tot;
  uint32_t bcn_rxch_mismatch;
  probe_entry_t probes[MAX_PROBES];
} capture_t;

extern capture_t g_cap;

void capture_reset_epoch(void);
void capture_reset_persistent(void);
void capture_init(void);
void capture_register_own_bssid(const uint8_t bssid[6], uint8_t ch);
bool capture_is_own_bssid(const uint8_t bssid[6]);
int capture_own_bssid_count(void);
bool capture_strongest_ap(const char *ssid, uint8_t bssid_out[6], uint8_t *ch_out);
// registered as the promiscuous rx callback
void capture_rx_cb(void *buf, wifi_promiscuous_pkt_type_t type);

// ie detail ssids - full hex captured for these
bool capture_wants_detail(const char *ssid);

// capture mode: fixed-channel frame log for tasking via tracked.json.
// compact ring buffer - batch-published over mqtt during uplink windows.
typedef struct {
  uint32_t ms;      // millis since capture start
  uint8_t type;     // 0 mgmt, 1 ctrl, 2 data
  uint8_t subtype;  // 802.11 subtype (mgmt) or 0
  int8_t rssi;
  uint8_t channel;
  uint16_t len;
  uint8_t tx[6];
  uint8_t rx[6];
} cap_frame_t;
#define CAP_MAX_FRAMES 1200

// replace the tracked-mac config list. persists across epochs in ram.
void capture_set_tracked(const uint8_t macs[][6], int n);
int capture_tracked_count(void);

// capture-mode interface. capture_run() parks the radio on ch and logs frames
// involving any of macs for duration_ms, then returns. buffer is global.
void capture_mode_begin(const uint8_t macs[][6], int nmacs, uint8_t channel);
int capture_frame_count(void);
const cap_frame_t *capture_frames(void);
void capture_mode_reset(void);
void capture_mode_stop(void);
bool capture_mode_active(void);

void capture_set_tuned(uint8_t ch);
