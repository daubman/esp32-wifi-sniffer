#include "capture.h"
#include "secrets.h"
#include "mqtt_client.h"
#ifdef __has_include
#if __has_include("version.h")
#include "version.h"
#endif
#endif
#ifndef FW_VERSION
#define FW_VERSION "dev"
#endif
#include "esp_log.h"
#include <stdio.h>
#include <stdlib.h>

static const char *TAG = "publish";
static esp_mqtt_client_handle_t g_client = NULL;
static volatile bool g_mqtt_ready = false;

static void mqtt_event_handler(void *args, esp_event_base_t base, int32_t id, void *data) {
  if (id == MQTT_EVENT_CONNECTED)
    g_mqtt_ready = true;
  else if (id == MQTT_EVENT_DISCONNECTED)
    g_mqtt_ready = false;
}

void publish_mqtt_init(void) {
  static char uri[80];
  snprintf(uri, sizeof(uri), "mqtt://%s:1883", MQTT_HOST);
  esp_mqtt_client_config_t cfg = {
      .broker.address.uri = uri,
      .credentials.username = MQTT_USER,
      .credentials.authentication.password = MQTT_PASSWORD,
  };
  g_client = esp_mqtt_client_init(&cfg);
  esp_mqtt_client_register_event(g_client, ESP_EVENT_ANY_ID, mqtt_event_handler, NULL);
  esp_mqtt_client_start(g_client);
}

void publish_mqtt_stop(void) {
  if (g_client) {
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

static void json_escape(char *out, size_t outsz, const char *in) {
  size_t o = 0;
  for (const char *c = in; *c && o + 2 < outsz; c++) {
    if (*c == '"' || *c == '\\')
      out[o++] = '\\';
    out[o++] = *c;
  }
  out[o] = 0;
}

static int pub(const char *suffix, const char *payload, int len) {
  char topic[96];
  snprintf(topic, sizeof(topic), "sniffer/%s/%s", publish_device_name(), suffix);
  return esp_mqtt_client_publish(g_client, topic, payload, len, 0, 0);
}

// stats json: per-channel counts incl retries/rssi misc, plus liveness counters
int publish_stats(uint32_t uptime_s, int rr, uint32_t boots, uint32_t sniff_ms, uint32_t ts) {
  int cap = 6144;
  char *j = malloc(cap);
  if (!j)
    return -1;
  int n = snprintf(j, cap, "{\"up\":%lu,\"rr\":%d,\"boots\":%lu,\"sniffms\":%lu,\"ts\":%lu,\"fw\":\"%s\",\"cb\":%lu,\"lmiss\":%lu,\"drops\":%lu,\"ch\":[",
                   (unsigned long) uptime_s, rr, (unsigned long) boots, (unsigned long) sniff_ms,
                   (unsigned long) ts, FW_VERSION, (unsigned long) g_cap.cb_hits, (unsigned long) g_cap.cb_lock_miss, (unsigned long) g_cap.drops);
  for (int c = 1; c <= MAX_CHANNEL; c++) {
    int avg = g_cap.rssi_n[c] ? (int) (g_cap.rssi_sum[c] / g_cap.rssi_n[c]) : 0;
    int navg = g_cap.noise_n[c] ? (int) (g_cap.noise_sum[c] / (int32_t) g_cap.noise_n[c]) : 0;
    n += snprintf(j + n, cap - n, "%s{\"c\":%d,\"m\":%lu,\"d\":%lu,\"x\":%lu,\"e\":%lu,\"r\":%lu,\"ra\":%d,\"rm\":%d,\"air\":%lu,\"ht\":%lu,\"nf\":%d,\"nfx\":%d,\"dwe\":%lu,\"de\":%lu}",
                  c > 1 ? "," : "", c, (unsigned long) g_cap.mgmt[c], (unsigned long) g_cap.data[c],
                  (unsigned long) g_cap.ctrl[c], (unsigned long) g_cap.misc[c], (unsigned long) g_cap.retries[c],
                  avg, g_cap.rssi_n[c] ? (int) g_cap.rssi_max[c] : 0,
                  (unsigned long) g_cap.airtime_us[c], (unsigned long) g_cap.ht_frames[c],
                  navg, g_cap.noise_n[c] ? (int) g_cap.noise_max[c] : 0, (unsigned long) g_cap.dwell_ms[c],
                  (unsigned long) g_cap.deauths[c]);
    if (n >= cap - 32)
      break;
  }
  n += snprintf(j + n, cap - n, "],\"talk\":[");
  {
    bool first = true;
    for (int i = 0; i < MAX_TALKERS; i++) {
      talker_entry_t *t = &g_cap.talkers[i];
      if (!t->used)
        continue;
      n += snprintf(j + n, cap - n, "%s{\"m\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"f\":%lu,\"air\":%lu,\"rssi\":%d,\"ch\":%d}",
                    first ? "" : ",", t->mac[0], t->mac[1], t->mac[2], t->mac[3], t->mac[4], t->mac[5],
                    (unsigned long) t->frames, (unsigned long) t->airtime_us, t->rssi_max, t->channel);
      first = false;
      if (n >= cap - 128)
        break;
    }
  }
  if (capture_tracked_count() > 0) {
    n += snprintf(j + n, cap - n, ",\"tracked\":[");
    bool first = true;
    for (int i = 0; i < MAX_TRACKED; i++) {
      tracked_entry_t *t = &g_cap.tracked[i];
      if (!t->used)
        continue;
      n += snprintf(j + n, cap - n, "%s{\"m\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"f\":%lu,\"to\":%lu,\"r\":%lu,\"air\":%lu,\"rssi\":%d}",
                    first ? "" : ",", t->mac[0], t->mac[1], t->mac[2], t->mac[3], t->mac[4], t->mac[5],
                    (unsigned long) t->frames, (unsigned long) t->to_frames, (unsigned long) t->retries,
                    (unsigned long) t->airtime_us, t->rssi_max);
      first = false;
    }
    n += snprintf(j + n, cap - n, "]");
  }
  n += snprintf(j + n, cap - n, "]}");
  int rc = pub("stats", j, n);
  free(j);
  return rc;
}

int publish_beacons(void) {
  char *j = malloc(20480);
  if (!j)
    return -1;
  int cap = 20480;
  int used = 0;
  for (int i = 0; i < MAX_BEACONS; i++)
    if (g_cap.beacons[i].used)
      used++;
  int n = snprintf(j, cap, "{\"n\":%d,\"aps\":[", used);
  bool first = true;
  for (int i = 0; i < MAX_BEACONS; i++) {
    beacon_entry_t *e = &g_cap.beacons[i];
    if (!e->used)
      continue;
    char esc[SSID_CAP * 2];
    json_escape(esc, sizeof(esc), e->ssid);
    n += snprintf(j + n, cap - n,
                  "%s{\"b\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"s\":\"%s\",\"rssi\":%d,\"last\":%d,\"rxch\":%d,\"apch\":%d,\"cnt\":%lu,\"ies\":[",
                  first ? "" : ",", e->bssid[0], e->bssid[1], e->bssid[2], e->bssid[3], e->bssid[4], e->bssid[5],
                  esc, e->rssi_max, e->rssi_last, e->rx_channel, e->ap_channel, (unsigned long) e->count);
    first = false;
    for (int x = 0; x < e->ie_id_count; x++)
      n += snprintf(j + n, cap - n, "%s%d", x ? "," : "", e->ie_ids[x]);
    n += snprintf(j + n, cap - n, "]");
    if (e->has_hex)
      n += snprintf(j + n, cap - n, ",\"hex\":\"%s\"", e->ie_hex);
    n += snprintf(j + n, cap - n, "}");
    if (n >= cap - 1024)
      break;
  }
  n += snprintf(j + n, cap - n, "]}");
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
  while (sent < n || (n == 0 && seq == 0)) {
    char buf[3600];
    int off = snprintf(buf, sizeof(buf), "{\"id\":\"%s\",\"seq\":%d,", capid, seq);
    int chunk = 0;
    off += snprintf(buf + off, sizeof(buf) - off, "\"frames\":[");
    while (sent + chunk < n) {
      const cap_frame_t *f = &frames[sent + chunk];
      char rec[128];
      int rl = snprintf(rec, sizeof(rec), "%s[%lu,%u,%u,%d,%u,%u,\"%02x%02x%02x%02x%02x%02x\",\"%02x%02x%02x%02x%02x%02x\"]",
                        chunk ? "," : "",
                        (unsigned long) f->ms, f->type, f->subtype, f->rssi, f->channel, f->len,
                        f->tx[0], f->tx[1], f->tx[2], f->tx[3], f->tx[4], f->tx[5],
                        f->rx[0], f->rx[1], f->rx[2], f->rx[3], f->rx[4], f->rx[5]);
      if (off + rl > (int) sizeof(buf) - 40)
        break;
      memcpy(buf + off, rec, rl);
      off += rl;
      chunk++;
    }
    sent += chunk;
    int last = sent >= n;
    off += snprintf(buf + off, sizeof(buf) - off, "],\"last\":%d}", last);
    esp_mqtt_client_publish(g_client, topic, buf, off, 0, 0);
    seq++;
    vTaskDelay(pdMS_TO_TICKS(120));  // broker + tcp pacing
    if (n == 0)
      break;
    if (chunk == 0)
      break;  // safety: a single frame must always fit
  }
  return seq;
}

