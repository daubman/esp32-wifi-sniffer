#include "esp_attr.h"
#include "blackbox.h"
#include "esp_rom_crc.h"
#include <stddef.h>
#include "capture.h"
#include "cmd.h"
#include "secrets.h"
#include "mqtt_client.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#ifdef __has_include
#if __has_include("version.h")
#include "version.h"
#endif
#endif
#ifndef FW_VERSION
#define FW_VERSION "dev"
#endif
#include "esp_log.h"
#include "esp_system.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

// Safe bounded JSON append: snprintf returns the WOULD-BE length, which makes
// `n += snprintf(j + n, cap - n, ...)` overflow `cap - n` negative into a heap
// overrun if the buffer ever fills. Clamp strictly to cap - 1.
static int jcat(char *buf, int cap, int n, const char *fmt, ...) {
  if (n >= cap - 1)
    return cap - 1;
  va_list ap;
  va_start(ap, fmt);
  int w = vsnprintf(buf + n, (size_t) (cap - n), fmt, ap);
  va_end(ap);
  if (w < 0)
    return n;
  n += w;
  return n >= cap ? cap - 1 : n;
}

const char *publish_device_name(void);

// ip of the current association, set by the main loop after got_ip. included
// in stats so the fleet is reachable without dhcp-table archaeology -
// stay-mode http scraping, correlate-with-dhcp debugging.

static const char *TAG = "publish";
static esp_mqtt_client_handle_t g_client = NULL;
static volatile bool g_mqtt_ready = false;

static void mqtt_event_handler(void *args, esp_event_base_t base, int32_t id, void *data) {
  esp_mqtt_event_handle_t ev = (esp_mqtt_event_handle_t) data;
  if (id == MQTT_EVENT_CONNECTED) {
    g_mqtt_ready = true;
    // persistent session: the broker queues qos1 messages on these topics while
    // we are offline (sniffing) and hands them over the moment we reconnect.
    // resubscribing each connect is idempotent - the session survives.
    char topic[96];
    snprintf(topic, sizeof(topic), "sniffer/%s/cmd", publish_device_name());
    esp_mqtt_client_subscribe(g_client, topic, 1);
    esp_mqtt_client_subscribe(g_client, "sniffer/all/cmd", 1);
    // retained presence: broker knows in real time when a device is in its
    // uplink window. ungraceful loss flips it via the lwt; graceful cycling
    // publishes offline deliberately before disconnecting.
    snprintf(topic, sizeof(topic), "sniffer/%s/state", publish_device_name());
    esp_mqtt_client_publish(g_client, topic, "online", 0, 1, 1);
  } else if (id == MQTT_EVENT_DISCONNECTED) {
    g_mqtt_ready = false;
  } else if (id == MQTT_EVENT_DATA) {
    // command topics end in /cmd; payload is a json command
    if (ev->topic_len > 4 && strncmp(ev->topic + ev->topic_len - 4, "/cmd", 4) == 0)
      cmd_handle(ev->data, ev->data_len);
  }
}

void publish_mqtt_init(void) {
  static char uri[80];
  snprintf(uri, sizeof(uri), "mqtt://%s:1883", MQTT_HOST);
  char lwt_topic[96];
  snprintf(lwt_topic, sizeof(lwt_topic), "sniffer/%s/state", publish_device_name());
  esp_mqtt_client_config_t cfg = {
      .broker.address.uri = uri,
      .credentials.username = MQTT_USER,
      .credentials.authentication.password = MQTT_PASSWORD,
      // clean_session=false: subscriptions and qos1 messages survive our
      // deliberate disconnects - that is the push channel. commands sent while
      // a device sniffs are delivered at its next uplink, no polling needed.
      .session.disable_clean_session = true,
      .session.last_will = {
          .topic = lwt_topic,
          .msg = "offline",
          .qos = 1,
          .retain = 1,
      },
  };
  g_client = esp_mqtt_client_init(&cfg);
  esp_mqtt_client_register_event(g_client, ESP_EVENT_ANY_ID, mqtt_event_handler, NULL);
  esp_mqtt_client_start(g_client);
}

void publish_mqtt_stop(void) {
  if (g_client) {
    if (g_mqtt_ready) {
      char topic[96];
      snprintf(topic, sizeof(topic), "sniffer/%s/state", publish_device_name());
      esp_mqtt_client_publish(g_client, topic, "offline", 0, 1, 1);
      vTaskDelay(pdMS_TO_TICKS(150));
    }
    esp_mqtt_client_stop(g_client);
    esp_mqtt_client_destroy(g_client);
    g_client = NULL;
    g_mqtt_ready = false;
  }
}

bool publish_mqtt_ready(void) {
  return g_mqtt_ready;
}

static char g_name[32] = {0};

// one firmware image for every board: sniffer-<last3ofmac>. called once from app_main.
void publish_set_name_from_mac(const uint8_t mac[6]) {
  snprintf(g_name, sizeof(g_name), "sniffer-%02x%02x%02x", mac[3], mac[4], mac[5]);
}

const char *publish_device_name(void) {
  return g_name[0] ? g_name : "sniffer-unset";
}

static char g_ip[16] = "0.0.0.0";
void publish_set_ip(uint32_t ipaddr) {
  snprintf(g_ip, sizeof(g_ip), "%lu.%lu.%lu.%lu",
           (unsigned long) (ipaddr & 0xff), (unsigned long) ((ipaddr >> 8) & 0xff),
           (unsigned long) ((ipaddr >> 16) & 0xff), (unsigned long) ((ipaddr >> 24) & 0xff));
}

static void json_escape(char *out, size_t outsz, const char *in) {
  size_t o = 0;
  for (const char *c = in; *c && o + 2 < outsz; c++) {
    if (*c == '"' || *c == '\\')
      out[o++] = '\\';
    out[o++] = *c;
  }
  out[o] = 0;
}

static char g_bssid[18] = "";
static int g_bssid_rssi = 0;

// secondary-ssid probe results, set once per epoch before publish_stats
static int g_probe_ok = -1;  // -1 = not attempted this epoch
static uint32_t g_probe_ms = 0;
static int g_probe_rssi = 0;
static int g_probe_ch = 0;
void publish_set_probe(bool ok, uint32_t ms, int8_t rssi, uint8_t ch) {
  g_probe_ok = ok ? 1 : 0;
  g_probe_ms = ms;
  g_probe_rssi = rssi;
  g_probe_ch = ch;
}

// per-boot scan census: the uplink scan already sweeps every channel, and its
// ap records are the neighbor-environment ground truth (802.11 congestion by
// channel, band occupancy drift, dfs avoidance patterns in the wild). count
// and strongest rssi per channel, plus a phy bitmask so modernization of the
// neighborhood is visible over time.
#define SCAN_CENSUS_MAX 64
typedef struct {
  uint8_t ch;
  uint8_t n;
  int8_t rssi;
  uint8_t phy;  // bit0 b, bit1 g, bit2 n, bit3 ax, bit4 lr
} scan_census_entry_t;
static scan_census_entry_t g_scan[SCAN_CENSUS_MAX];
static int g_scan_n = 0;
void publish_set_scan(const void *entries, int n) {
  int c = n < SCAN_CENSUS_MAX ? n : SCAN_CENSUS_MAX;
  memcpy(g_scan, entries, c * sizeof(scan_census_entry_t));
  g_scan_n = c;
}

// detector-side read access to the census: parallel arrays, returns count.
int publish_scan_census(uint8_t *ch_out, int8_t *rssi_out, int max) {
  int c = g_scan_n < max ? g_scan_n : max;
  for (int i = 0; i < c; i++) {
    ch_out[i] = g_scan[i].ch;
    rssi_out[i] = g_scan[i].rssi;
  }
  return c;
}

// wedge divergence count for stats: -1 = no data this epoch
static int g_wedge_div = -1;
void publish_set_wedge(int divergent) {
  g_wedge_div = divergent;
}

void publish_set_bssid(const uint8_t bssid[6], int8_t rssi) {
  snprintf(g_bssid, sizeof(g_bssid), "%02x:%02x:%02x:%02x:%02x:%02x",
           bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]);
  g_bssid_rssi = rssi;
}

// ===== epoch payload store: replay across the per-epoch reboot =====
// on c5 silicon sta connects only work reliably on a pristine radio - after a
// promiscuous hopping window they are a coin flip no matter how the driver is
// reset (scan-first, stop/start, deinit/init all measured). so the epoch
// inverts: uplink FIRST at boot before promiscuous ever runs, sniff second,
// esp_restart to end the epoch. payloads built from sniff data therefore
// cannot be published in the same boot that gathers them - they are recorded
// here at sniff end and replayed at the next boot's uplink. noinit dram is
// not zeroed across esp_restart, only across a real power cycle.
#define STORE_MAGIC 0xC552A001u
#define STORE_MAX_MSGS 8
#define STORE_BLOB_CAP 36864

typedef struct {
  uint32_t magic;
  uint32_t crc;
  uint32_t epoch_seq;
  uint32_t nmsgs;
  uint32_t blob_used;
  struct {
    uint16_t tlen;
    uint16_t plen;
    uint32_t off;
  } dir[STORE_MAX_MSGS];
  char blob[STORE_BLOB_CAP];
} epoch_store_t;

static __NOINIT_ATTR epoch_store_t g_store;
static bool g_recording = false;

static uint32_t store_crc(void) {
  return esp_rom_crc32_le(0, (const uint8_t *) &g_store.epoch_seq,
                          sizeof(epoch_store_t) - offsetof(epoch_store_t, epoch_seq));
}

static int store_append(const char *topic, const char *payload, int len) {
  if (g_store.nmsgs >= STORE_MAX_MSGS)
    return -1;
  int tlen = strlen(topic);
  if (g_store.blob_used + (uint32_t) tlen + 1 + (uint32_t) len > STORE_BLOB_CAP)
    return -1;
  uint32_t off = g_store.blob_used;
  memcpy(g_store.blob + off, topic, tlen + 1);
  memcpy(g_store.blob + off + tlen + 1, payload, len);
  g_store.dir[g_store.nmsgs].tlen = tlen;
  g_store.dir[g_store.nmsgs].plen = len;
  g_store.dir[g_store.nmsgs].off = off;
  g_store.nmsgs++;
  g_store.blob_used += tlen + 1 + len;
  return len;
}

void publish_record_begin(void) {
  g_store.nmsgs = 0;
  g_store.blob_used = 0;
  g_store.magic = 0;  // invalid until record_end completes the crc
  g_recording = true;
}

void publish_record_end(uint32_t epoch_seq) {
  g_recording = false;
  g_store.epoch_seq = epoch_seq;
  g_store.crc = store_crc();
  g_store.magic = STORE_MAGIC;
}

bool publish_store_valid(void) {
  return g_store.magic == STORE_MAGIC && g_store.crc == store_crc();
}

// replay the stored epoch payloads over the live mqtt session. the store is
// invalidated after replay either way - data lost to a failed replay is the
// same loss class as any failed publish, but stale data must never publish
// twice.
int publish_store_replay(void) {
  if (!publish_store_valid())
    return 0;
  int n = 0;
  for (uint32_t i = 0; i < g_store.nmsgs && i < STORE_MAX_MSGS; i++) {
    const char *topic = g_store.blob + g_store.dir[i].off;
    const char *payload = topic + g_store.dir[i].tlen + 1;
    int rc = esp_mqtt_client_publish(g_client, topic, payload, g_store.dir[i].plen, 0, 0);
    if (rc >= 0)
      n++;
  }
  ESP_LOGI(TAG, "replayed %d/%lu stored payloads (epoch %lu)", n,
           (unsigned long) g_store.nmsgs, (unsigned long) g_store.epoch_seq);
  g_store.magic = 0;
  return n;
}

static int pub(const char *suffix, const char *payload, int len) {
  char topic[96];
  snprintf(topic, sizeof(topic), "sniffer/%s/%s", publish_device_name(), suffix);
  if (g_recording)
    return store_append(topic, payload, len);
  return esp_mqtt_client_publish(g_client, topic, payload, len, 0, 0);
}

// stats json: per-channel counts incl own/foreign split, retries/rssi misc, plus liveness & heap counters
int publish_stats(uint32_t uptime_s, int rr, uint32_t boots, uint32_t sniff_ms, uint32_t ts, uint32_t seq, uint32_t connfails, uint32_t connms) {
  int cap = 12288;
  char *j = malloc(cap);
  if (!j)
    return -1;
  int n = jcat(j, cap, 0, "{\"up\":%lu,\"rr\":%d,\"boots\":%lu,\"sniffms\":%lu,\"ts\":%lu,\"fw\":\"%s\",\"seq\":%lu,\"connfails\":%lu,\"connms\":%lu,\"ip\":\"%s\",\"jb\":\"%s\",\"jr\":%d,\"cb\":%lu,\"lmiss\":%lu,\"drops\":%lu,\"heap\":%lu,\"mheap\":%lu",
               (unsigned long) uptime_s, rr, (unsigned long) boots, (unsigned long) sniff_ms,
               (unsigned long) ts, FW_VERSION, (unsigned long) seq, (unsigned long) connfails, (unsigned long) connms, g_ip, g_bssid, g_bssid_rssi, (unsigned long) g_cap.cb_hits, (unsigned long) g_cap.cb_lock_miss, (unsigned long) g_cap.drops,
               (unsigned long) esp_get_free_heap_size(), (unsigned long) esp_get_minimum_free_heap_size());
  if (g_wedge_div >= 0) {
    n = jcat(j, cap, n, ",\"wd\":%d", g_wedge_div);
  }
  {
    uint32_t bp, bb_, bw, bn, brw;
    blackbox_counters(&bp, &bb_, &bw, &bn, &brw);
    uint8_t rrs[8];
    int nrr = blackbox_boot_rrs(rrs, 8);
    n = jcat(j, cap, n, ",\"bb\":{\"pan\":%lu,\"bo\":%lu,\"wdt\":%lu,\"noip\":%lu,\"rxw\":%lu,\"rrs\":[",
             (unsigned long) bp, (unsigned long) bb_, (unsigned long) bw, (unsigned long) bn, (unsigned long) brw);
    for (int i = 0; i < nrr && n < cap - 20; i++)
      n = jcat(j, cap, n, "%s%u", i ? "," : "", rrs[i]);
    n = jcat(j, cap, n, "]}");
  }
  if (g_probe_ok >= 0) {
    n = jcat(j, cap, n, ",\"pr\":{\"ok\":%d,\"ms\":%lu,\"rssi\":%d,\"ch\":%d}",
             g_probe_ok, (unsigned long) g_probe_ms, g_probe_rssi, g_probe_ch);
    g_probe_ok = -1;  // consumed - a missed probe next epoch must not replay stale data
  }
  if (g_scan_n > 0) {
    n = jcat(j, cap, n, ",\"scan\":[");
    for (int s = 0; s < g_scan_n && n < cap - 40; s++) {
      n = jcat(j, cap, n, "%s{\"c\":%d,\"n\":%d,\"r\":%d,\"p\":%d}",
               s ? "," : "", g_scan[s].ch, g_scan[s].n, g_scan[s].rssi, g_scan[s].phy);
    }
    n = jcat(j, cap, n, "]");
  }
  n = jcat(j, cap, n, ",\"ch\":[");
  bool first_ch = true;
  for (int c = 1; c <= MAX_CHANNEL; c++) {
    if (!g_cap.dwell_ms[c] && !g_cap.mgmt[c] && !g_cap.data[c] && !g_cap.ctrl[c] && !g_cap.misc[c])
      continue;
    int avg = g_cap.rssi_n[c] ? (int) (g_cap.rssi_sum[c] / g_cap.rssi_n[c]) : 0;
    int navg = g_cap.noise_n[c] ? (int) (g_cap.noise_sum[c] / (int32_t) g_cap.noise_n[c]) : 0;
    n = jcat(j, cap, n, "%s{\"c\":%d,\"m\":%lu,\"d\":%lu,\"x\":%lu,\"e\":%lu,\"r\":%lu,\"ra\":%d,\"rm\":%d,\"air\":%lu,\"ht\":%lu,\"nf\":%d,\"nfx\":%d,\"dwe\":%lu,\"de\":%lu,\"od\":%lu,\"or\":%lu,\"oa\":%lu,\"fd\":%lu,\"fr\":%lu,\"fa\":%lu}",
             first_ch ? "" : ",", c, (unsigned long) g_cap.mgmt[c], (unsigned long) g_cap.data[c],
             (unsigned long) g_cap.ctrl[c], (unsigned long) g_cap.misc[c], (unsigned long) g_cap.retries[c],
             avg, g_cap.rssi_n[c] ? (int) g_cap.rssi_max[c] : 0,
             (unsigned long) g_cap.airtime_us[c], (unsigned long) g_cap.ht_frames[c],
             navg, g_cap.noise_n[c] ? (int) g_cap.noise_max[c] : 0, (unsigned long) g_cap.dwell_ms[c],
             (unsigned long) g_cap.deauths[c],
             (unsigned long) g_cap.own_data[c], (unsigned long) g_cap.own_retries[c], (unsigned long) g_cap.own_airtime_us[c],
             (unsigned long) g_cap.for_data[c], (unsigned long) g_cap.for_retries[c], (unsigned long) g_cap.for_airtime_us[c]);
    first_ch = false;
    if (n >= cap - 160)
      break;
  }
  n = jcat(j, cap, n, "],\"talk\":[");
  {
    bool first = true;
    for (int i = 0; i < MAX_TALKERS; i++) {
      talker_entry_t *t = &g_cap.talkers[i];
      if (!t->used)
        continue;
      n = jcat(j, cap, n, "%s{\"m\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"f\":%lu,\"r\":%lu,\"air\":%lu,\"rssi\":%d,\"ch\":%d}",
               first ? "" : ",", t->mac[0], t->mac[1], t->mac[2], t->mac[3], t->mac[4], t->mac[5],
               (unsigned long) t->frames, (unsigned long) t->retries, (unsigned long) t->airtime_us, t->rssi_max, t->channel);
      first = false;
      if (n >= cap - 256)
        break;
    }
  }
  n = jcat(j, cap, n, "]");
  if (capture_tracked_count() > 0 && n < cap - 256) {
    n = jcat(j, cap, n, ",\"tracked\":[");
    bool first = true;
    for (int i = 0; i < MAX_TRACKED && n < cap - 192; i++) {
      tracked_entry_t *t = &g_cap.tracked[i];
      if (!t->used)
        continue;
      n = jcat(j, cap, n, "%s{\"m\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"f\":%lu,\"to\":%lu,\"r\":%lu,\"air\":%lu,\"rssi\":%d,\"pw\":%lu,\"pd\":%lu,\"au\":%lu,\"as\":%lu,\"dt\":%lu,\"dr\":%lu,\"mo\":%lu}",
               first ? "" : ",", t->mac[0], t->mac[1], t->mac[2], t->mac[3], t->mac[4], t->mac[5],
               (unsigned long) t->frames, (unsigned long) t->to_frames, (unsigned long) t->retries,
               (unsigned long) t->airtime_us, t->rssi_max, (unsigned long) t->probe_wild,
               (unsigned long) t->probe_dir, (unsigned long) t->auth, (unsigned long) t->assoc,
               (unsigned long) t->deauth_tx, (unsigned long) t->deauth_rx, (unsigned long) t->mgmt_other);
      first = false;
    }
    n = jcat(j, cap, n, "]");
  }
  {
    bool any = false;
    for (int i = 0; i < MAX_DEAUTH; i++)
      if (g_cap.deauths_attr[i].used)
        any = true;
    if (any && n < cap - 256) {
      n = jcat(j, cap, n, ",\"dea\":[");
      bool first = true;
      for (int i = 0; i < MAX_DEAUTH && n < cap - 160; i++) {
        deauth_entry_t *t = &g_cap.deauths_attr[i];
        if (!t->used)
          continue;
        n = jcat(j, cap, n, "%s{\"t\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"s\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"n\":%lu",
                 first ? "" : ",",
                 t->target[0], t->target[1], t->target[2], t->target[3], t->target[4], t->target[5],
                 t->source[0], t->source[1], t->source[2], t->source[3], t->source[4], t->source[5],
                 (unsigned long) t->count);
        if (t->n_deauth || t->n_disassoc)
          n = jcat(j, cap, n, ",\"nd\":%lu,\"ns\":%lu", (unsigned long) t->n_deauth, (unsigned long) t->n_disassoc);
        bool anyrc = false;
        for (int r = 0; r < 24; r++)
          if (t->rc[r])
            anyrc = true;
        if (anyrc) {
          n = jcat(j, cap, n, ",\"rc\":{");
          bool firstrc = true;
          for (int r = 0; r < 24 && n < cap - 32; r++) {
            if (!t->rc[r])
              continue;
            n = jcat(j, cap, n, "%s\"%d\":%u", firstrc ? "" : ",", r, t->rc[r]);
            firstrc = false;
          }
          n = jcat(j, cap, n, "}");
        }
        n = jcat(j, cap, n, "}");
        first = false;
      }
      n = jcat(j, cap, n, "]");
    }
  }
  {
    bool any = false;
    for (int i = 0; i < MAX_CSA; i++)
      if (g_cap.csas[i].used)
        any = true;
    if (any && n < cap - 128) {
      n = jcat(j, cap, n, ",\"csa\":[");
      bool first = true;
      for (int i = 0; i < MAX_CSA && n < cap - 96; i++) {
        csa_entry_t *t = &g_cap.csas[i];
        if (!t->used)
          continue;
        n = jcat(j, cap, n, "%s{\"b\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"from\":%u,\"to\":%u,\"cnt\":%u,\"seen\":%lu}",
                 first ? "" : ",",
                 t->bssid[0], t->bssid[1], t->bssid[2], t->bssid[3], t->bssid[4], t->bssid[5],
                 t->from_ch, t->to_ch, t->last_count, (unsigned long) t->seen);
        first = false;
      }
      n = jcat(j, cap, n, "]");
    }
  }
  n = jcat(j, cap, n, "}");
  int rc = pub("stats", j, n);
  free(j);
  return rc;
}

int publish_beacons(void) {
  int cap = 20480;
  char *j = malloc(cap);
  if (!j)
    return -1;
  int used = 0;
  for (int i = 0; i < MAX_BEACONS; i++)
    if (g_cap.beacons[i].used)
      used++;
  int n = jcat(j, cap, 0, "{\"n\":%d,\"aps\":[", used);
  bool first = true;
  static const char *hexd = "0123456789abcdef";
  for (int i = 0; i < MAX_BEACONS; i++) {
    beacon_entry_t *e = &g_cap.beacons[i];
    if (!e->used)
      continue;
    char esc[SSID_CAP * 2];
    json_escape(esc, sizeof(esc), e->ssid);
    n = jcat(j, cap, n,
             "%s{\"b\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"s\":\"%s\",\"rssi\":%d,\"last\":%d,\"rxch\":%d,\"apch\":%d,\"cnt\":%lu,\"ies\":[",
             first ? "" : ",", e->bssid[0], e->bssid[1], e->bssid[2], e->bssid[3], e->bssid[4], e->bssid[5],
             esc, e->rssi_max, e->rssi_last, e->rx_channel, e->ap_channel ? e->ap_channel : e->rx_channel, (unsigned long) e->count);
    first = false;
    for (int x = 0; x < e->ie_id_count; x++)
      n = jcat(j, cap, n, "%s%d", x ? "," : "", e->ie_ids[x]);
    n = jcat(j, cap, n, "]");
    if (e->has_hex && e->ie_slot >= 0 && e->ie_slot < MAX_IE_HEX) {
      uint16_t raw_len = g_cap.ie_raw_len[e->ie_slot];
      if (raw_len > IE_HEX_CAP)
        raw_len = IE_HEX_CAP;
      if (n + 10 + (int) raw_len * 2 < cap - 16) {
        n = jcat(j, cap, n, ",\"hex\":\"");
        const uint8_t *raw = g_cap.ie_raw[e->ie_slot];
        for (uint16_t k = 0; k < raw_len; k++) {
          j[n++] = hexd[raw[k] >> 4];
          j[n++] = hexd[raw[k] & 0xF];
        }
        j[n++] = '"';
        j[n] = 0;
      }
    }
    n = jcat(j, cap, n, "}");
    if (n >= cap - 1024)
      break;
  }
  n = jcat(j, cap, n, "]}");
  int rc = pub("beacons", j, n);
  free(j);
  return rc;
}

int publish_probes(void) {
  char *j = malloc(8192);
  if (!j)
    return -1;
  int cap = 8192;
  int used = 0;
  for (int i = 0; i < MAX_PROBES; i++)
    if (g_cap.probes[i].used)
      used++;
  int n = snprintf(j, cap, "{\"n\":%d,\"devs\":[", used);
  bool first = true;
  for (int i = 0; i < MAX_PROBES; i++) {
    probe_entry_t *e = &g_cap.probes[i];
    if (!e->used)
      continue;
    char esc[SSID_CAP * 2];
    json_escape(esc, sizeof(esc), e->ssid);
    n += snprintf(j + n, cap - n, "%s{\"m\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"s\":\"%s\",\"rssi\":%d,\"ch\":%d,\"cnt\":%lu}",
                  first ? "" : ",", e->mac[0], e->mac[1], e->mac[2], e->mac[3], e->mac[4], e->mac[5],
                  esc, e->rssi_max, e->channel, (unsigned long) e->count);
    first = false;
    if (n >= cap - 256)
      break;
  }
  n += snprintf(j + n, cap - n, "]}");
  int rc = pub("probes", j, n);
  free(j);
  return rc;
}

// upload a capture buffer in chunks. topic: sniffer/<dev>/capture
// each message: {"id":"..","seq":n,"last":0/1,"frames":[[ms,type,sub,rssi,ch,len,"tx","rx"],...]}
int publish_capture(const char *capid, const cap_frame_t *frames, int n) {
  if (!publish_mqtt_ready())
    return 0;
  char topic[96];
  snprintf(topic, sizeof(topic), "sniffer/%s/capture", publish_device_name());
  int sent = 0;
  int seq = 0;
  const int bufcap = 3600;
  char *buf = malloc(bufcap);  // heap, not stack - main task stack is 3584 total
  if (!buf)
    return 0;
  while (sent < n || (n == 0 && seq == 0)) {
    int off = snprintf(buf, bufcap, "{\"id\":\"%s\",\"seq\":%d,", capid, seq);
    int chunk = 0;
    off += snprintf(buf + off, bufcap - off, "\"frames\":[");
    while (sent + chunk < n) {
      const cap_frame_t *f = &frames[sent + chunk];
      char rec[128];
      int rl = snprintf(rec, sizeof(rec), "%s[%lu,%u,%u,%d,%u,%u,\"%02x%02x%02x%02x%02x%02x\",\"%02x%02x%02x%02x%02x%02x\"]",
                        chunk ? "," : "",
                        (unsigned long) f->ms, f->type, f->subtype, f->rssi, f->channel, f->len,
                        f->tx[0], f->tx[1], f->tx[2], f->tx[3], f->tx[4], f->tx[5],
                        f->rx[0], f->rx[1], f->rx[2], f->rx[3], f->rx[4], f->rx[5]);
      if (off + rl > (int) bufcap - 40)
        break;
      memcpy(buf + off, rec, rl);
      off += rl;
      chunk++;
    }
    sent += chunk;
    int last = sent >= n;
    off += snprintf(buf + off, bufcap - off, "],\"last\":%d}", last);
    esp_mqtt_client_publish(g_client, topic, buf, off, 0, 0);
    seq++;
    vTaskDelay(pdMS_TO_TICKS(120));  // broker + tcp pacing
    if (n == 0)
      break;
    if (chunk == 0)
      break;  // safety: a single frame must always fit
  }
  free(buf);
  return seq;
}

