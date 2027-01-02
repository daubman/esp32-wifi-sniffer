#include "capture.h"
#include "esp_attr.h"
#include "esp_wifi.h"
#include <stdio.h>
#include <stdlib.h>
#include "secrets.h"

capture_t g_cap;

// own home-network bssids learned from census scan and beacons matching
// capture_wants_detail() (our own ssids, excluding separate-site networks like
// 7Larsen). kept in noinit so epoch-end esp_restart retains known own bssids
// immediately at the start of the next capture window.
#define MAX_OWN_BSSIDS 64
#define CAP_PERSIST_MAGIC 0xCA9B5501u
typedef struct {
  uint8_t bssid[6];
  uint8_t ch;
  bool used;
} own_bssid_t;
static __NOINIT_ATTR uint32_t g_cap_persist_magic;
static __NOINIT_ATTR own_bssid_t g_own_bssids[MAX_OWN_BSSIDS];
static __NOINIT_ATTR int g_own_bssids_n;

int capture_own_bssid_count(void) {
  return (g_own_bssids_n >= 0 && g_own_bssids_n <= MAX_OWN_BSSIDS) ? g_own_bssids_n : 0;
}

void capture_register_own_bssid(const uint8_t bssid[6], uint8_t ch) {
  if (!bssid || g_own_bssids_n < 0 || g_own_bssids_n > MAX_OWN_BSSIDS)
    return;
  for (int i = 0; i < g_own_bssids_n && i < MAX_OWN_BSSIDS; i++) {
    if (g_own_bssids[i].used && memcmp(g_own_bssids[i].bssid, bssid, 6) == 0) {
      if (ch >= 1 && ch <= MAX_CHANNEL)
        g_own_bssids[i].ch = ch;
      return;
    }
  }
  if (g_own_bssids_n >= MAX_OWN_BSSIDS)
    return;
  memcpy(g_own_bssids[g_own_bssids_n].bssid, bssid, 6);
  g_own_bssids[g_own_bssids_n].ch = ch;
  g_own_bssids[g_own_bssids_n].used = true;
  g_own_bssids_n++;
}

bool capture_is_own_bssid(const uint8_t bssid[6]) {
  if (!bssid)
    return false;
  for (int i = 0; i < g_own_bssids_n && i < MAX_OWN_BSSIDS; i++) {
    if (g_own_bssids[i].used && memcmp(g_own_bssids[i].bssid, bssid, 6) == 0)
      return true;
  }
  return false;
}

// full ie hex is captured for the uplink ssid plus anything in DETAIL_SSIDS
// (optional comma-separated list in secrets.h, e.g. "MyNet,MyIoT,MyGuest")
#define MAX_DETAIL 8
static char g_detail[MAX_DETAIL][SSID_CAP];
static int g_detail_n = 0;

void capture_detail_init(void) {
  strlcpy(g_detail[0], WIFI_SSID, SSID_CAP);
  g_detail_n = 1;
#ifdef DETAIL_SSIDS
  char buf[160];
  strlcpy(buf, DETAIL_SSIDS, sizeof(buf));
  char *save = NULL;
  for (char *t = strtok_r(buf, ",", &save); t && g_detail_n < MAX_DETAIL; t = strtok_r(NULL, ",", &save)) {
    while (*t == ' ')
      t++;
    strlcpy(g_detail[g_detail_n], t, SSID_CAP);
    g_detail_n++;
  }
#endif
}

bool capture_wants_detail(const char *ssid) {
  for (int i = 0; i < g_detail_n; i++)
    if (strcmp(ssid, g_detail[i]) == 0)
      return true;
  return false;
}

// tracked-mac config: lives in noinit so epoch-end esp_restart retains the
// watchlist even if an uplink fails to re-fetch tracked.json. cold-boot
// zeroed via capture_reset_persistent() under PERSIST_MAGIC.
static __NOINIT_ATTR uint8_t g_tracked_cfg[MAX_TRACKED][6];
static __NOINIT_ATTR int g_tracked_n;

void capture_reset_persistent(void) {
  memset(g_tracked_cfg, 0, sizeof(g_tracked_cfg));
  g_tracked_n = 0;
  memset(g_own_bssids, 0, sizeof(g_own_bssids));
  g_own_bssids_n = 0;
  g_cap_persist_magic = CAP_PERSIST_MAGIC;
}

void capture_set_tracked(const uint8_t macs[][6], int n) {
  if (n > MAX_TRACKED)
    n = MAX_TRACKED;
  if (n < 0)
    n = 0;
  memset(g_tracked_cfg, 0, sizeof(g_tracked_cfg));
  for (int i = 0; i < n; i++)
    memcpy(g_tracked_cfg[i], macs[i], 6);
  g_tracked_n = n;
}

int capture_tracked_count(void) {
  return (g_tracked_n >= 0 && g_tracked_n <= MAX_TRACKED) ? g_tracked_n : 0;
}

void capture_reset_epoch(void) {
  memset(&g_cap, 0, sizeof(g_cap));
  int tn = capture_tracked_count();
  for (int i = 0; i < tn; i++) {
    memcpy(g_cap.tracked[i].mac, g_tracked_cfg[i], 6);
    g_cap.tracked[i].used = true;
    g_cap.tracked[i].rssi_max = -127;
  }
}

static inline void track_mgmt(const uint8_t *tx, const uint8_t *rx1, uint8_t subtype, bool probe_directed) {
  for (int i = 0; i < g_tracked_n; i++) {
    tracked_entry_t *t = &g_cap.tracked[i];
    if (!t->used)
      continue;
    if (memcmp(t->mac, tx, 6) == 0) {
      if (subtype == 4) {
        if (probe_directed)
          t->probe_dir++;
        else
          t->probe_wild++;
      } else if (subtype == 11)
        t->auth++;
      else if (subtype == 0 || subtype == 2)
        t->assoc++;
      else if (subtype == 12 || subtype == 10)
        t->deauth_tx++;
      else if (subtype != 8 && subtype != 5)  // beacons/probe-resps are ap-side, never client evidence
        t->mgmt_other++;
    }
    if ((subtype == 12 || subtype == 10) && memcmp(t->mac, rx1, 6) == 0)
      t->deauth_rx++;
  }
}

static inline void track_frame(const uint8_t *tx, const uint8_t *rx1, int8_t rssi, uint32_t airtime, bool retry) {
  for (int i = 0; i < g_tracked_n; i++) {
    tracked_entry_t *t = &g_cap.tracked[i];
    if (!t->used)
      continue;
    if (tx && memcmp(t->mac, tx, 6) == 0) {
      t->frames++;
      t->airtime_us += airtime;
      if (retry)
        t->retries++;
      if (rssi > t->rssi_max)
        t->rssi_max = rssi;
    } else if (rx1 && memcmp(t->mac, rx1, 6) == 0) {
      t->to_frames++;
    }
  }
}

void capture_init(void) {
  // self-defend against OTA warm reboots whose __NOINIT_ATTR layout changed
  // or shifted without a cold power cycle.
  if (g_cap_persist_magic != CAP_PERSIST_MAGIC ||
      g_own_bssids_n < 0 || g_own_bssids_n > MAX_OWN_BSSIDS ||
      g_tracked_n < 0 || g_tracked_n > MAX_TRACKED) {
    capture_reset_persistent();
  }
  capture_detail_init();
  capture_reset_epoch();
}

static inline void sanitize_ssid(char *out, const uint8_t *in, int len) {
  if (len > 32)
    len = 32;
  for (int i = 0; i < len; i++) {
    char c = (char) in[i];
    out[i] = (c < 32 || c > 126) ? '?' : c;
  }
  out[len] = 0;
}

// csa events: keyed by bssid so a multi-ap evacuation night shows each ap's
// own target channel. count countdown tracking lets a downstream consumer
// distinguish an in-progress evacuation from a completed one.
static void record_csa(const uint8_t *bssid, uint8_t from_ch, uint8_t to_ch, uint8_t count) {
  csa_entry_t *e = NULL;
  csa_entry_t *free_slot = NULL;
  for (int i = 0; i < MAX_CSA; i++) {
    csa_entry_t *t = &g_cap.csas[i];
    if (t->used && memcmp(t->bssid, bssid, 6) == 0) {
      e = t;
      break;
    }
    if (!t->used && free_slot == NULL)
      free_slot = t;
  }
  if (e == NULL) {
    if (free_slot == NULL)
      return;
    e = free_slot;
    memset(e, 0, sizeof(*e));
    e->used = true;
    memcpy(e->bssid, bssid, 6);
  }
  e->from_ch = from_ch;
  e->to_ch = to_ch;
  e->last_count = count;
  e->seen++;
}

// the channel the radio is actually tuned to, maintained by the hop task.
// rx_ctrl.channel is untrustworthy on c5 5ghz (zero or wrong values observed
// in exported data - 5ghz ssids surfacing with channel 0), so the tuned
// channel is the authoritative attribution for frames whose rx_ctrl channel
// is invalid, and the mismatch rate between the two is itself diagnostic.
static volatile uint8_t g_tuned_ch = 0;
void capture_set_tuned(uint8_t ch) {
  g_tuned_ch = ch;
}

// beacon / probe-response: parse tagged params, track per bssid
static void handle_beacon(const wifi_promiscuous_pkt_t *pkt, uint8_t rxch, int8_t rssi) {
  const uint8_t *frame = pkt->payload;
  uint16_t len = pkt->rx_ctrl.sig_len;
  if (len < 38)
    return;
  // addr3 (bssid) at offset 16, fixed params 12 bytes after 24-byte header
  const uint8_t *bssid = frame + 16;
  const uint8_t *ies = frame + 36;
  int ies_len = len - 36;
  g_cap.beacon_ch_bits[rxch >> 5] |= (1u << (rxch & 31));
  // diagnostic: rx_ctrl channel vs tuned channel agreement on beacons.
  g_cap.bcn_rxch_tot++;
  if (pkt->rx_ctrl.channel != g_tuned_ch) {
    g_cap.bcn_rxch_mismatch++;
    if (g_cap.bcn_rxch_mismatch <= 12) {
      extern void capture_mismatch_log(uint8_t rxctrl, uint8_t tuned, int8_t r, const uint8_t *b);
      capture_mismatch_log(pkt->rx_ctrl.channel, g_tuned_ch, rssi, bssid);
    }
  }

  beacon_entry_t *e = NULL;
  beacon_entry_t *free_slot = NULL;
  for (int i = 0; i < MAX_BEACONS; i++) {
    if (g_cap.beacons[i].used && memcmp(g_cap.beacons[i].bssid, bssid, 6) == 0) {
      e = &g_cap.beacons[i];
      break;
    }
    if (!g_cap.beacons[i].used && free_slot == NULL)
      free_slot = &g_cap.beacons[i];
  }
  if (e == NULL) {
    if (free_slot == NULL) {
      // table full: evict the weakest entry rather than dropping the new
      // arrival. measured on cf5f78 2026-12-31: the table saturates within
      // seconds in a dense neighborhood (29 2.4ghz entries flooding in before
      // the first interleaved 5ghz dwell slot lands), and first-come
      // no-eviction meant 5ghz home beacons structurally lost the table race
      // every epoch - read as wedge divergence by the old table-based
      // detector, the root of a night of false-positive strikes. weakest-rssi
      // eviction keeps the strong entries that matter for wedge detection and
      // network analysis while cold weak churn cycles through.
      int weakest = -1;
      int8_t worst = 0;
      for (int i = 0; i < MAX_BEACONS; i++) {
        if (g_cap.beacons[i].used && g_cap.beacons[i].rssi_max < worst) {
          worst = g_cap.beacons[i].rssi_max;
          weakest = i;
        }
      }
      if (weakest < 0 || rssi <= worst) {
        g_cap.drops++;
        return;
      }
      free_slot = &g_cap.beacons[weakest];
    }
    e = free_slot;
    memset(e, 0, sizeof(*e));
    e->used = true;
    memcpy(e->bssid, bssid, 6);
    e->rssi_max = -127;
    e->rssi_last = -127;
    e->ie_slot = -1;
  }
  e->count++;
  if (rssi > e->rssi_max)
    e->rssi_max = rssi;
  e->rssi_last = rssi;
  e->rx_channel = rxch;

  int p = 0;
  while (p + 2 <= ies_len) {
    uint8_t id = ies[p];
    uint8_t l = ies[p + 1];
    if (p + 2 + l > ies_len)
      break;
    if (e->ie_id_count < 48) {
      bool have = false;
      for (int x = 0; x < e->ie_id_count; x++)
        if (e->ie_ids[x] == id) {
          have = true;
          break;
        }
      if (!have)
        e->ie_ids[e->ie_id_count++] = id;
    }
    if (id == 0 && l <= 32 && e->ssid[0] == 0)
      sanitize_ssid(e->ssid, ies + p + 2, l);
    if (id == 3 && l >= 1)
      e->ap_channel = ies[p + 2];
    if (id == 37 && l >= 3)
      record_csa(bssid, e->ap_channel ? e->ap_channel : rxch, ies[p + 3], ies[p + 4]);
    p += 2 + l;
  }

  // register own-network bssids dynamically as beacons arrive so data and mgmt
  // frames in this same epoch classify accurately even after an AP channel move.
  if (e->ssid[0] != 0 && capture_wants_detail(e->ssid))
    capture_register_own_bssid(bssid, e->ap_channel ? e->ap_channel : rxch);

  // full tagged-params raw bytes for detail ssids, captured once per epoch per
  // bssid into the shared pool (hex-encoded at publish time to save ~28KB RAM)
  if (!e->has_hex && e->ssid[0] != 0 && capture_wants_detail(e->ssid) && g_cap.ie_raw_used < MAX_IE_HEX) {
    int cap = ies_len < IE_HEX_CAP ? ies_len : IE_HEX_CAP;
    int slot = g_cap.ie_raw_used++;
    memcpy(g_cap.ie_raw[slot], ies, cap);
    g_cap.ie_raw_len[slot] = (uint16_t) cap;
    e->ie_slot = (int8_t) slot;
    e->has_hex = true;
  }
}

static void handle_probe_req(const wifi_promiscuous_pkt_t *pkt, uint8_t rxch, int8_t rssi) {
  const uint8_t *frame = pkt->payload;
  uint16_t len = pkt->rx_ctrl.sig_len;
  if (len < 26)
    return;
  const uint8_t *mac = frame + 10;  // addr2 = transmitter
  const uint8_t *ies = frame + 24;
  int ies_len = len - 24;

  probe_entry_t *e = NULL;
  probe_entry_t *free_slot = NULL;
  for (int i = 0; i < MAX_PROBES; i++) {
    if (g_cap.probes[i].used && memcmp(g_cap.probes[i].mac, mac, 6) == 0) {
      e = &g_cap.probes[i];
      break;
    }
    if (!g_cap.probes[i].used && free_slot == NULL)
      free_slot = &g_cap.probes[i];
  }
  if (e == NULL) {
    if (free_slot == NULL) {
      g_cap.drops++;
      return;
    }
    e = free_slot;
    memset(e, 0, sizeof(*e));
    e->used = true;
    memcpy(e->mac, mac, 6);
    e->rssi_max = -127;
  }
  e->count++;
  if (rssi > e->rssi_max)
    e->rssi_max = rssi;
  e->channel = rxch;

  // ssid is NOT always the first tag - scan forward per field notes
  int p = 0;
  while (p + 2 <= ies_len) {
    uint8_t id = ies[p];
    uint8_t l = ies[p + 1];
    if (p + 2 + l > ies_len)
      break;
    if (id == 0) {
      if (l <= 32)
        sanitize_ssid(e->ssid, ies + p + 2, l);
      break;
    }
    p += 2 + l;
  }
}


// rough airtime estimate in microseconds. exact rate tables are unnecessary for
// utilization - consistency across epochs is what matters. ht dominates modern
// traffic; legacy fallback 24mbit-ish for ofdm, 1-2mbit for long preamble cck.
// c5-era rxctrl (wifi-mac v3): the flat mcs/cwb/sgi fields are gone - he rates
// live inside raw he-siga bitfields. exact rate tables were never the point
// (consistency across epochs is), so phy class maps to a representative
// bitrate. the c5 is a 20mhz-only radio, which compresses the real rate
// spread and makes the class approximation better, not worse.
// phy class normalization across the idf v6 struct split. he-capable chips
// (c5) typedef wifi_pkt_rxctrl_t to esp_wifi_rxctrl_t which carries
// cur_bb_format (0=11b, 1=11g/a, 2=ht, 3=vht, 4-7=he variants, 11=vht-mu).
// legacy chips (s3) keep the older struct where the format field is gone and
// only sig_mode (0=non-ht, 1=ht, 3=vht) plus the rate encoding remain. the
// cck rate encodings (0xb/0xf/0xa/0xe) are the esp hardware table values the
// fleet's airtime math was validated against; non-ht frames outside that set
// are ofdm. classes returned: 0=cck, 1=ofdm, 2=ht, 3=vht, 4=he-or-newer.
static inline int phy_class(const wifi_pkt_rx_ctrl_t *rx) {
#if CONFIG_SOC_WIFI_HE_SUPPORT
  int f = rx->cur_bb_format;
  if (f <= 3)
    return f;
  return 4;
#else
  if (rx->sig_mode == 1)
    return 2;
  if (rx->sig_mode == 3)
    return 3;
  if (rx->rate == 0x0b || rx->rate == 0x0f || rx->rate == 0x0a || rx->rate == 0x0e)
    return 0;
  return 1;
#endif
}

static uint32_t estimate_airtime_us(const wifi_pkt_rx_ctrl_t *rx) {
  uint32_t len = rx->sig_len;
  if (len == 0)
    return 0;
  uint32_t bitrate_x10;  // 10x mbps to keep integer math
  uint32_t preamble_us = 20;
  switch (phy_class(rx)) {
  case 0:  // 11b cck - rate field is the hw encoding, beacons/mgmt live here
    preamble_us = 192;  // 802.11b long PLCP preamble+header (beacons/basic rates)
    switch (rx->rate) {
    case 0x0b: bitrate_x10 = 10; break;    // 1 mbit
    case 0x0f: bitrate_x10 = 20; break;    // 2 mbit
    case 0x0a: bitrate_x10 = 55; break;    // 5.5
    case 0x0e: bitrate_x10 = 110; break;   // 11
    default: bitrate_x10 = 55; break;
    }
    break;
  case 1: bitrate_x10 = 240; break;   // legacy ofdm (11a/g) mixed rates
  case 2: bitrate_x10 = 300; break;   // ht
  case 3: bitrate_x10 = 400; break;   // vht
  default: bitrate_x10 = 500; break;  // he su/mu/ersu/tb + vht-mu: modern traffic
  }
  uint32_t payload_us = (uint32_t) ((len * 8ULL * 10ULL) / bitrate_x10);
  return preamble_us + payload_us;
}

static void track_talker(const uint8_t *mac, uint8_t rxch, int8_t rssi, uint32_t airtime, bool retry) {
  talker_entry_t *e = NULL;
  talker_entry_t *free_slot = NULL;
  talker_entry_t *weakest = NULL;
  for (int i = 0; i < MAX_TALKERS; i++) {
    talker_entry_t *t = &g_cap.talkers[i];
    if (t->used && memcmp(t->mac, mac, 6) == 0) {
      e = t;
      break;
    }
    if (!t->used && free_slot == NULL)
      free_slot = t;
    if (weakest == NULL || t->airtime_us < weakest->airtime_us)
      weakest = t;
  }
  if (e == NULL) {
    e = free_slot ? free_slot : weakest;  // evict lowest-airtime when full
    if (e == NULL)
      return;
    memset(e, 0, sizeof(*e));
    e->used = true;
    memcpy(e->mac, mac, 6);
    e->rssi_max = -127;
  }
  e->frames++;
  if (retry)
    e->retries++;
  e->airtime_us += airtime;
  e->channel = rxch;
  if (rssi > e->rssi_max)
    e->rssi_max = rssi;
}

// deauth/disassoc attribution - victim-keyed table, source mac of latest seen.
// victim is the diagnostic; a victim hammered across epochs is either being
// evicted by its ap or attacked, and the source mac discriminates.
static void track_deauth(const uint8_t *target, const uint8_t *source, uint16_t reason, uint8_t subtype) {
  if (!target)
    return;
  deauth_entry_t *e = NULL;
  deauth_entry_t *free_slot = NULL;
  deauth_entry_t *weakest = NULL;
  for (int i = 0; i < MAX_DEAUTH; i++) {
    deauth_entry_t *t = &g_cap.deauths_attr[i];
    if (t->used && memcmp(t->target, target, 6) == 0) {
      e = t;
      break;
    }
    if (!t->used && free_slot == NULL)
      free_slot = t;
    if (weakest == NULL || t->count < weakest->count)
      weakest = t;
  }
  if (e == NULL) {
    e = free_slot ? free_slot : weakest;
    if (e == NULL)
      return;
    memset(e, 0, sizeof(*e));
    e->used = true;
    memcpy(e->target, target, 6);
  }
  if (source)
    memcpy(e->source, source, 6);
  e->count++;
  e->rc[reason < 23 ? reason : 23]++;
  if (subtype == 12)
    e->n_deauth++;
  else
    e->n_disassoc++;
}

// advertised channel for a bssid, checking beacon survey first then cached
// own-bssid table (populated from phase-2 scan before beacons accumulate).
static uint8_t ap_channel_of(const uint8_t *bssid) {
  if (!bssid)
    return 0;
  for (int i = 0; i < MAX_BEACONS; i++) {
    if (g_cap.beacons[i].used && memcmp(g_cap.beacons[i].bssid, bssid, 6) == 0)
      return g_cap.beacons[i].ap_channel;
  }
  for (int i = 0; i < g_own_bssids_n && i < MAX_OWN_BSSIDS; i++) {
    if (g_own_bssids[i].used && memcmp(g_own_bssids[i].bssid, bssid, 6) == 0)
      return g_own_bssids[i].ch;
  }
  return 0;
}


// ---- capture mode: fixed-channel frame log for server-tasked debugging ----
// dynamically allocated only while a capture shift is active (saves 28.8KB
// static BSS on every normal epoch, raising fleet min-heap headroom from <1KB
// to >55KB).
static cap_frame_t *g_capframes = NULL;
static int g_capframes_n = 0;
static uint8_t g_capmacs[MAX_TRACKED][6];
static int g_capmacs_n = 0;
static bool g_capmode = false;
static uint32_t g_cap_t0 = 0;

void capture_mode_begin(const uint8_t macs[][6], int nmacs, uint8_t channel) {
  g_capframes_n = 0;
  if (!g_capframes)
    g_capframes = malloc(CAP_MAX_FRAMES * sizeof(cap_frame_t));
  g_capmacs_n = nmacs > MAX_TRACKED ? MAX_TRACKED : nmacs;
  for (int i = 0; i < g_capmacs_n; i++)
    memcpy(g_capmacs[i], macs[i], 6);
  g_capmode = (g_capframes != NULL);
  g_cap_t0 = xTaskGetTickCount() * portTICK_PERIOD_MS;
  esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
}

int capture_frame_count(void) { return g_capframes_n; }
const cap_frame_t *capture_frames(void) { return g_capframes; }
void capture_mode_reset(void) {
  g_capmode = false;
  g_capframes_n = 0;
  if (g_capframes) {
    free(g_capframes);
    g_capframes = NULL;
  }
}
// end of a capture segment: stop diverting frames so normal epoch stats
// resume, but keep the buffer intact for the uplink flush that follows.
void capture_mode_stop(void) { g_capmode = false; }
bool capture_mode_active(void) { return g_capmode; }

// called from rx cb for every frame when capture mode is on. returns true if
// the frame involved a capture target (and was logged).
static bool capture_log_frame(const wifi_promiscuous_pkt_t *pkt, uint8_t type) {
  if (!g_capmode || !g_capframes || g_capframes_n >= CAP_MAX_FRAMES)
    return false;
  const uint8_t *f = pkt->payload;
  if (pkt->rx_ctrl.sig_len < 24)
    return false;
  uint8_t type_sub = f[0];
  const uint8_t *rx = f + 4;
  const uint8_t *tx = f + 10;
  const uint8_t *a3 = f + 16;
  bool hit = false;
  for (int i = 0; i < g_capmacs_n; i++) {
    if (memcmp(tx, g_capmacs[i], 6) == 0 || memcmp(rx, g_capmacs[i], 6) == 0 || memcmp(a3, g_capmacs[i], 6) == 0) {
      hit = true;
      break;
    }
  }
  if (!hit)
    return false;
  cap_frame_t *r = &g_capframes[g_capframes_n++];
  r->ms = xTaskGetTickCount() * portTICK_PERIOD_MS - g_cap_t0;
  r->type = type == WIFI_PKT_MGMT ? 0 : type == WIFI_PKT_CTRL ? 1 : 2;
  r->subtype = (type_sub >> 4) & 0xF;
  r->rssi = pkt->rx_ctrl.rssi;
  r->channel = pkt->rx_ctrl.channel;
  r->len = pkt->rx_ctrl.sig_len;
  memcpy(r->tx, tx, 6);
  memcpy(r->rx, rx, 6);
  return true;
}

void capture_rx_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
  g_cap.cb_hits++;
  if (g_capmode) {
    capture_log_frame((const wifi_promiscuous_pkt_t *) buf, type);
    return;  // capture mode: frame log only, no epoch stats
  }
  if (buf == NULL)
    return;
  const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *) buf;
  uint8_t rxch = pkt->rx_ctrl.channel;
  if ((rxch < 1 || rxch > MAX_CHANNEL) && g_tuned_ch)
    rxch = g_tuned_ch;
  if (rxch < 1 || rxch > MAX_CHANNEL)
    rxch = 0;
  int8_t rssi = pkt->rx_ctrl.rssi;

  if (type == WIFI_PKT_MGMT)
    g_cap.mgmt[rxch]++;
  else if (type == WIFI_PKT_DATA)
    g_cap.data[rxch]++;
  else if (type == WIFI_PKT_CTRL)
    g_cap.ctrl[rxch]++;
  else
    g_cap.misc[rxch]++;

  g_cap.rssi_sum[rxch] += rssi;
  g_cap.rssi_n[rxch]++;
  if (rssi > g_cap.rssi_max[rxch] || g_cap.rssi_n[rxch] == 1)
    g_cap.rssi_max[rxch] = rssi;

  uint32_t airtime = estimate_airtime_us(&pkt->rx_ctrl);
  g_cap.airtime_us[rxch] += airtime;
  // modernization mix: anything ht or newer (ht/vht/he variants all count).
  if (phy_class(&pkt->rx_ctrl) >= 2)
    g_cap.ht_frames[rxch]++;
  // noise floor: only present on some s3 frames, ignore zero garbage
  if (pkt->rx_ctrl.noise_floor < 0 && pkt->rx_ctrl.noise_floor > -128) {
    g_cap.noise_sum[rxch] += pkt->rx_ctrl.noise_floor;
    g_cap.noise_n[rxch]++;
    if (pkt->rx_ctrl.noise_floor > g_cap.noise_max[rxch] || g_cap.noise_n[rxch] == 1)
      g_cap.noise_max[rxch] = pkt->rx_ctrl.noise_floor;
  }

  if (type == WIFI_PKT_DATA) {
    bool retry = (pkt->payload[1] & 0x08) != 0;
    uint8_t ds = pkt->payload[1] & 0x03;  // bit0=ToDS, bit1=FromDS
    // transmitter is always addr2 regardless of ds direction
    const uint8_t *rx1 = pkt->rx_ctrl.sig_len >= 10 ? pkt->payload + 4 : NULL;
    const uint8_t *tx = pkt->rx_ctrl.sig_len >= 16 ? pkt->payload + 10 : NULL;
    const uint8_t *a3 = pkt->rx_ctrl.sig_len >= 22 ? pkt->payload + 16 : NULL;
    // exact 802.11 BSSID extraction by ToDS/FromDS:
    // ToDS=1,FromDS=0 (STA->AP uplink): addr1; ToDS=0,FromDS=1 (AP->STA): addr2;
    // ToDS=0,FromDS=0 (IBSS): addr3; ToDS=1,FromDS=1 (WDS): addr2.
    const uint8_t *bssid = (ds == 1) ? rx1 : (ds == 2 || ds == 3) ? tx : a3;
    if (g_tracked_n > 0 && (tx || rx1))
      track_frame(tx, rx1, rssi, airtime, retry);
    if (tx)
      track_talker(tx, rxch, rssi, airtime, retry);
    // channel attribution refinement: when the BSS's advertised channel is
    // known, move bleed accounting for BOTH downlink (AP->STA) and uplink
    // (STA->AP) frames onto the true operating channel.
    uint8_t effch = rxch;
    if (bssid) {
      uint8_t apch = ap_channel_of(bssid);
      if (apch >= 1 && apch <= MAX_CHANNEL && apch != rxch) {
        g_cap.airtime_us[rxch] -= airtime < g_cap.airtime_us[rxch] ? airtime : g_cap.airtime_us[rxch];
        g_cap.airtime_us[apch] += airtime;
        if (g_cap.data[rxch] > 0)
          g_cap.data[rxch]--;
        g_cap.data[apch]++;
        effch = apch;
      }
    }
    if (retry)
      g_cap.retries[effch]++;
    if (bssid && capture_is_own_bssid(bssid)) {
      g_cap.own_data[effch]++;
      if (retry)
        g_cap.own_retries[effch]++;
      g_cap.own_airtime_us[effch] += airtime;
    } else {
      g_cap.for_data[effch]++;
      if (retry)
        g_cap.for_retries[effch]++;
      g_cap.for_airtime_us[effch] += airtime;
    }
    return;
  }
  if (type != WIFI_PKT_MGMT)
    return;

  const uint8_t *frame = pkt->payload;
  if (pkt->rx_ctrl.sig_len < 24)
    return;
  uint16_t fc = frame[0] | (frame[1] << 8);
  uint8_t subtype = (fc >> 4) & 0xF;
  if (g_tracked_n > 0) {
    bool directed = false;
    if (subtype == 4) {
      // probe-req directedness: ssid ie present and non-empty = directed.
      // absent/empty means wildcard - the scan-vs-cache-replay discriminator.
      const uint8_t *ies = frame + 24;
      int ies_len = pkt->rx_ctrl.sig_len - 24;
      int p = 0;
      while (p + 2 <= ies_len) {
        uint8_t id = ies[p], l = ies[p + 1];
        if (p + 2 + l > ies_len)
          break;
        if (id == 0) {
          directed = l > 0;
          break;
        }
        p += 2 + l;
      }
    }
    track_mgmt(frame + 10, frame + 4, subtype, directed);
  }
  if (subtype == 8 || subtype == 5)
    handle_beacon(pkt, rxch, rssi);
  else if (subtype == 4)
    handle_probe_req(pkt, rxch, rssi);
  else if (subtype == 12 || subtype == 10) {  // deauth, disassoc - div counts these for a reason
    g_cap.deauths[rxch]++;
    // reason code sits at byte 24 of the fixed mgmt header (2 bytes le);
    // short frames (corrupt/truncated) get bucketed as reason 0.
    uint16_t reason = 0;
    if (pkt->rx_ctrl.sig_len >= 26)
      reason = frame[24] | (frame[25] << 8);
    track_deauth(frame + 4, frame + 10, reason, subtype);
  }
  // attribute management airtime (beacons, probe-resps, auth/assoc/deauth) to
  // own vs foreign after handle_beacon has had a chance to register new bssids.
  if (capture_is_own_bssid(frame + 16))
    g_cap.own_airtime_us[rxch] += airtime;
  else
    g_cap.for_airtime_us[rxch] += airtime;
}

// strongest heard beacon for ssid - lets the uplink window skip scanning entirely
bool capture_strongest_ap(const char *ssid, uint8_t bssid_out[6], uint8_t *ch_out) {
  int best = -1;
  for (int i = 0; i < MAX_BEACONS; i++) {
    beacon_entry_t *e = &g_cap.beacons[i];
    if (!e->used || !e->ssid[0])
      continue;
    if (strcmp(e->ssid, ssid) != 0)
      continue;
    if (best < 0 || e->rssi_max > g_cap.beacons[best].rssi_max)
      best = i;
  }
  if (best < 0)
    return false;
  memcpy(bssid_out, g_cap.beacons[best].bssid, 6);
  // rx_channel is where the radio happened to be tuned - strong beacons bleed
  // into adjacent channels. the advertised channel in the DS param is truth.
  uint8_t apch = g_cap.beacons[best].ap_channel;
  *ch_out = apch ? apch : g_cap.beacons[best].rx_channel;
  return true;
}
