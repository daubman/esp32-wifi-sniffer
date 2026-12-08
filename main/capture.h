#pragma once
#include <stdint.h>
#include <stdbool.h>
#include "esp_wifi.h"
#include <string.h>

// capture pipeline - pure C, framework-independent frame parsing and aggregation.
// written in the wifi driver task context; publish.c reads after the sniff window.

#define MAX_CHANNEL 13
#define MAX_BEACONS 48
#define MAX_PROBES 64
#define MAX_TALKERS 16
#define IE_HEX_CAP 384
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
  char ie_hex[IE_HEX_CAP * 2 + 1];  // hex for detail ssids only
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
  uint32_t airtime_us;
  int8_t rssi_max;
  uint8_t channel;
  bool used;
} talker_entry_t;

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
  beacon_entry_t beacons[MAX_BEACONS];
  probe_entry_t probes[MAX_PROBES];
} capture_t;

extern capture_t g_cap;

void capture_reset_epoch(void);
void capture_init(void);
bool capture_strongest_ap(const char *ssid, uint8_t bssid_out[6], uint8_t *ch_out);
// registered as the promiscuous rx callback
void capture_rx_cb(void *buf, wifi_promiscuous_pkt_type_t type);

// ie detail ssids - full hex captured for these
bool capture_wants_detail(const char *ssid);

// replace the tracked-mac config list. persists across epochs in ram.
void capture_set_tracked(const uint8_t macs[][6], int n);
int capture_tracked_count(void);
