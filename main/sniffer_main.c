// bare esp-idf wifi metadata sniffer.
// architecture: duty-cycled, because the esp wifi driver only delivers
// promiscuous frames reliably when the sta is NOT associated (scan-gated rx
// path - esp-idf 9064/19550). sniff window: driver up, no connection, free
// channel hopping. uplink window: connect, publish, disconnect.
#include <string.h>
#include "esp_partition.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_attr.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "esp_netif.h"
#include "nvs_flash.h"
#include "esp_ota_ops.h"
#include "esp_sntp.h"
#include "esp_task_wdt.h"
#include "esp_sleep.h"
#include "esp_http_client.h"
#include "cJSON.h"
#include <time.h>
#include "blackbox.h"
#include "capture.h"
#include "cmd.h"
#include "httpserver.h"
#include "secrets.h"

void publish_mqtt_init(void);
void publish_record_begin(void);
void publish_record_end(uint32_t epoch_seq);
bool publish_store_valid(void);
int publish_store_replay(void);
void publish_mqtt_stop(void);
bool publish_mqtt_ready(void);
int publish_stats(uint32_t uptime_s, int rr, uint32_t boots, uint32_t sniff_ms, uint32_t ts, uint32_t seq, uint32_t connfails, uint32_t connms);
void publish_set_scan(const void *entries, int n);
void publish_set_bssid(const uint8_t bssid[6], int8_t rssi);
const char *publish_device_name(void);
int publish_beacons(void);
int publish_probes(void);
int publish_capture(const char *capid, const cap_frame_t *frames, int n);
void publish_set_name_from_mac(const uint8_t mac[6]);
void publish_set_ip(uint32_t ipaddr);
void publish_set_probe(bool ok, uint32_t ms, int8_t rssi, uint8_t ch);
int publish_scan_census(uint8_t *ch_out, int8_t *rssi_out, int max);
void publish_set_wedge(int divergent);
bool ota_check_and_update(void);

static const char *TAG = "sniffer";

#define SNIFF_MS 24000
#define UPLINK_MAX_MS 28000
#define HOP_MS 250
#define PUBLISH_SETTLE_MS 1200

static EventGroupHandle_t g_events;
#define GOT_IP_BIT BIT0

// noinit dram is random garbage on first power-up, so every persistent
// variable needs a validity sentinel: garbage cap_pending would wedge the
// board in a phantom capture, garbage connfails inflates sniff backoff
// forever. when the magic is wrong everything persistent resets to zero.
// bump PERSIST_MAGIC whenever __NOINIT_ATTR globals are added or reordered so
// OTA warm reboots cleanly reinitialize persistent RAM instead of inheriting
// uninitialized DRAM garbage across images.
#define PERSIST_MAGIC 0xC5DA7E02u
static uint32_t __NOINIT_ATTR g_persist_magic = 0;
static uint32_t __NOINIT_ATTR g_boot_count = 0;
static uint32_t __NOINIT_ATTR g_uplink_fails = 0;
// consecutive connect failures (no ip). drives uplink backoff: rapid re-auth
// churn after abrupt disconnects is what keeps ap-side stale state fresh -
// the ap can only age it out if we stop prodding.
static uint32_t __NOINIT_ATTR g_conn_fails = 0;
// consecutive boots that never reached a publish - crash/hang loop detector.
// while firmware is unvalidated, hitting the limit reboots into rollback.
static uint32_t __NOINIT_ATTR g_boots_no_publish = 0;
// cached uplink target: direct connect with bssid+channel hint skips the
// driver's internal rescan, so each boot gets many auth attempts inside the
// window instead of one. noinit so warm reboots keep it; a power cycle or
// deep sleep falling back to scanless connect is fine - those are rare.
static uint32_t __NOINIT_ATTR g_ul_hint_magic = 0;
static uint8_t __NOINIT_ATTR g_ul_hint_bssid[6] = {0};
static uint8_t __NOINIT_ATTR g_ul_hint_ch = 0;
static uint32_t __NOINIT_ATTR g_enf_fail_streak = 0;
#define UL_HINT_MAGIC 0x5548a301
static esp_reset_reason_t g_reset_reason;
static uint32_t __NOINIT_ATTR g_epoch_seq = 0;
static uint32_t __NOINIT_ATTR g_wedge_strikes = 0;  // max per-channel strike count, for compat/logging
// per-channel consecutive-divergence strikes. a scalar counter is washout-prone:
// healthy 2.4ghz channels are almost always verdict-eligible, so capture
// "agreement" on ch1/6/11 reset the strikes of a continuously wedged 5ghz
// channel every other epoch and confirmation never fired. measured on cf5f78
// 2026-12-31: zero home-5ghz capture for hours while verdicts alternated
// suspect/cleared. eligibility and divergence are per-channel facts; strikes
// must be too.
static uint8_t __NOINIT_ATTR g_wedge_strikes_ch[MAX_CHANNEL + 2] = {0};
// recovery escalation ladder state. RTC slow memory: survives deep sleep
// (rung 2's mechanism) but resets on true power cycle - exactly right, since
// power cycle is the one proven cure and a power-cycled board should climb
// the ladder fresh if it re-wedges. rungs: 0=untried, 1=reinit done,
// 2=phy-cal erase done, 3=deinit+deep sleep done, 4=exhausted (alert only).
static RTC_DATA_ATTR uint8_t g_recovery_rung = 0;

// boot-relative uptime in seconds. the esp32-s3 systimer freewheels across
// software resets (panic, esp_restart, en-pin), so tick-derived "uptime" is
// time since deep power loss, not since boot. the baseline lives in bss,
// which every reset zeroes - subtracting it recovers true boot age.
static int64_t g_boot_t0_us;
static inline uint32_t boot_up_s(void) {
  int64_t d = esp_timer_get_time() - g_boot_t0_us;
  return d > 0 ? (uint32_t) (d / 1000000) : 0;
}

static void wifi_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data) {
  if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
    ip_event_got_ip_t *gi = (ip_event_got_ip_t *) data;
    if (gi)
      publish_set_ip(gi->ip_info.ip.addr);
    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
      publish_set_bssid(ap.bssid, (int8_t) ap.rssi);
      ESP_LOGI(TAG, "got ip via %02x:%02x:%02x:%02x:%02x:%02x ch%d rssi%d",
               ap.bssid[0], ap.bssid[1], ap.bssid[2], ap.bssid[3], ap.bssid[4], ap.bssid[5], ap.primary, ap.rssi);
    }
    xEventGroupSetBits(g_events, GOT_IP_BIT);
  } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
    wifi_event_sta_disconnected_t *d = (wifi_event_sta_disconnected_t *) data;
    ESP_LOGW(TAG, "sta disconnected, reason=%d", d->reason);
    {
      bool had_ip = (xEventGroupGetBits(g_events) & GOT_IP_BIT) != 0;
      wifi_ap_record_t ap;
      int8_t rssi = 0;
      uint8_t ch = 0;
      if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
        rssi = (int8_t) ap.rssi;
        ch = (uint8_t) ap.primary;
      }
      blackbox_event(had_ip ? BB_EV_DEAUTH : BB_EV_AUTHFAIL, d->reason, rssi, ch);
    }
  } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
    ESP_LOGI(TAG, "sta start");
  } else if (base == WIFI_EVENT && id == WIFI_EVENT_SCAN_DONE) {
    wifi_event_sta_scan_done_t *d = (wifi_event_sta_scan_done_t *) data;
    ESP_LOGI(TAG, "scan done: %u aps", d->number);
  }
}

void capture_mismatch_log(uint8_t rxctrl, uint8_t tuned, int8_t r, const uint8_t *b) {
  ESP_LOGW(TAG, "bcn rxch mismatch: rxctrl ch%d tuned ch%d rssi%d bssid %02x:%02x", rxctrl, tuned, r, b[4], b[5]);
}

// hop pattern. s3: sweep all 2.4ghz channels - overlap capture matters there.
// c5: interleave the 1/6/11 primaries with one 5ghz channel per group, so the
// iot band keeps 3/4 of dwell time. the 5ghz slot list is adaptive: rebuilt
// every boot from the cross-epoch activity ema (hot channels earn extra
// slots, one slot rotates the cold universe for discovery), falling back to
// the survey seed list when the ema is cold.
#if CONFIG_IDF_TARGET_ESP32C5
// adaptive dwell: the 5ghz slot list is rebuilt every boot from the cross-epoch
// activity ema instead of a compile-time seed. hot channels (mesh backhaul,
// occupied neighbor spectrum) earn extra slots; cold channels share one
// discovery slot that rotates through the whole band epoch by epoch, so
// nothing stays invisible forever. ema lives in noinit - survives the
// per-epoch esp_restart like everything else persistent.
#define N5G 25
static const uint8_t CH5_UNIVERSE[N5G] = {
  36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116,
  120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165,
};
// first-boot seed - everything heard in the first c5 survey. also the fallback
// when ema is cold, so behavior never regresses below the static design.
static const uint8_t CH5_SEED[] = {36, 48, 52, 100, 132, 149, 157, 161};
static float __NOINIT_ATTR g_ch5_ema[N5G];      // frames/sec-of-dwell, smoothed
static uint8_t __NOINIT_ATTR g_discovery_idx = 0;
#define HOP_GROUPS 8  // 8 repetitions of (1,6,11,x) = 32 slots of 250ms

// build the epoch's 5ghz slot list: 8 slots. top activity channels floor at
// one slot each, spare slots go to the hottest, and one slot always rotates
// through the cold universe for discovery. returns count written into out.
static int build_ch5_slots(uint8_t out[HOP_GROUPS]) {
  // rank universe indices by ema, simple insertion - n is tiny
  uint8_t idx[N5G];
  for (int i = 0; i < N5G; i++) idx[i] = i;
  for (int i = 1; i < N5G; i++) {
    uint8_t k = idx[i];
    int j = i - 1;
    while (j >= 0 && g_ch5_ema[idx[j]] < g_ch5_ema[k]) {
      idx[j + 1] = idx[j];
      j--;
    }
    idx[j + 1] = k;
  }
  bool any_activity = false;
  for (int i = 0; i < N5G; i++)
    if (g_ch5_ema[i] > 0.5f) any_activity = true;
  if (!any_activity) {
    // cold start: seed list verbatim, exactly the pre-adaptive behavior
    for (int i = 0; i < HOP_GROUPS; i++)
      out[i] = CH5_SEED[i % sizeof(CH5_SEED)];
    return HOP_GROUPS;
  }
  // candidates: channels above the noise floor of measurement, capped so the
  // discovery slot survives. ema 0.5 f/s at 250ms dwell = a frame most visits.
  uint8_t cand[N5G];
  int ncand = 0;
  for (int i = 0; i < N5G && ncand < 6; i++) {
    if (g_ch5_ema[idx[i]] > 0.5f)
      cand[ncand++] = idx[i];
  }
  // scan-strong force-include: a channel the census hears at -65dbm or better
  // always earns dwell even with zero capture activity. without this the
  // wedge is self-concealing - capture inactivity decays the ema, the channel
  // evicts from the slot list, and the detector can never verdict it again.
  {
    uint8_t scan_ch[64];
    int8_t scan_rssi[64];
    int nscan = publish_scan_census(scan_ch, scan_rssi, 64);
    for (int i = 0; i < nscan && ncand < 6; i++) {
      if (scan_rssi[i] < -65)
        continue;
      int uidx = -1;
      for (int u = 0; u < N5G; u++)
        if (CH5_UNIVERSE[u] == scan_ch[i]) { uidx = u; break; }
      if (uidx < 0)
        continue;
      bool have = false;
      for (int k = 0; k < ncand; k++)
        if (cand[k] == uidx) { have = true; break; }
      if (!have)
        cand[ncand++] = uidx;
    }
  }
  int pos = 0;
  // floor: one slot per candidate
  for (int i = 0; i < ncand && pos < HOP_GROUPS - 1; i++)
    out[pos++] = CH5_UNIVERSE[cand[i]];
  // spare slots to the hottest candidates in order
  for (int i = 0; i < ncand && pos < HOP_GROUPS - 1; i++)
    out[pos++] = CH5_UNIVERSE[cand[i]];
  // final slot(s): discovery rotation through channels with no activity
  while (pos < HOP_GROUPS) {
    uint8_t di = g_discovery_idx % N5G;
    g_discovery_idx++;
    out[pos++] = CH5_UNIVERSE[di];
  }
  return HOP_GROUPS;
}

// epoch-end ema update: frames per second of dwell on each 5ghz channel this
// epoch, folded into the ema. called before the epoch-ending esp_restart.
static void adapt_ch5_update(void) {
  for (int i = 0; i < N5G; i++) {
    uint8_t ch = CH5_UNIVERSE[i];
    uint32_t dwell = g_cap.dwell_ms[ch];
    if (dwell == 0)
      continue;
    uint32_t frames = g_cap.mgmt[ch] + g_cap.data[ch] + g_cap.ctrl[ch] + g_cap.misc[ch];
    float rate = (float) frames * 1000.0f / (float) dwell;
    g_ch5_ema[i] = 0.7f * g_ch5_ema[i] + 0.3f * rate;
  }
}

static uint8_t g_hop_ch5[HOP_GROUPS];
#define HOP_PATTERN_LEN (4 * HOP_GROUPS)
#else
static const uint8_t HOP_PATTERN[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13};
#define HOP_PATTERN_LEN (sizeof(HOP_PATTERN) / sizeof(HOP_PATTERN[0]))
#endif

static void hop_task(void *arg) {
  int idx = 0;
  int cycles = 0;
  int fail5 = 0, fail24 = 0;
  while (1) {
#if CONFIG_IDF_TARGET_ESP32C5
    // 1,6,11,x repeating - x from the adaptive per-boot slot list
    int slot = idx % HOP_PATTERN_LEN;
    int pos = slot % 4;
    uint8_t ch = pos == 0 ? 1 : pos == 1 ? 6 : pos == 2 ? 11 : g_hop_ch5[(slot / 4) % HOP_GROUPS];
#else
    uint8_t ch = HOP_PATTERN[idx % HOP_PATTERN_LEN];
#endif
    capture_set_tuned(ch);
    esp_err_t rc = esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
    if (rc != ESP_OK) {
      if (ch > 14) fail5++; else fail24++;
    }
    vTaskDelay(1);  // let the switch land before counting dwell - marauder does this
    g_cap.dwell_ms[ch] += HOP_MS;
    idx = idx + 1;
    if (idx % HOP_PATTERN_LEN == 0) {
      cycles++;
      if (cycles % 5 == 0 && (fail5 || fail24))
        ESP_LOGW(TAG, "hop: set_channel fails 24g=%d 5g=%d in %d cycles", fail24, fail5, cycles);
    }
    vTaskDelay(pdMS_TO_TICKS(HOP_MS));
  }
}

static void promiscuous_on(void) {
  wifi_promiscuous_filter_t filter = {0};
  filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA | WIFI_PROMIS_FILTER_MASK_CTRL | WIFI_PROMIS_FILTER_MASK_MISC;
  esp_wifi_set_promiscuous_filter(&filter);
  esp_wifi_set_promiscuous_rx_cb(capture_rx_cb);
  esp_wifi_set_promiscuous(true);
}

// secondary-ssid probe. once per epoch, before the primary uplink connect,
// associate+dhcp against the secondary network purely as a client-experience
// measurement: latency, success, band, channel, rssi. this is the canary for
// the wedge/auth-death diseases - per-ssid association health as a time
// series, on the network the sniffer does not depend on for transport.
// cost is ~2s when healthy, capped at 8s when the probe network is unwell.
#ifdef WIFI_FALLBACK_SSID
static bool g_probe_ok = false;
static uint32_t g_probe_ms = 0;
static int8_t g_probe_rssi = 0;
static uint8_t g_probe_ch = 0;
static int g_probe_reason = 0;

static uint32_t g_conn_ms = 0;
uint32_t sniffer_conn_ms(void) { return g_conn_ms; }

static void probe_secondary_ssid(void) {
  g_probe_ok = false;
  g_probe_reason = 0;
  wifi_config_t wc = {0};
  strlcpy((char *) wc.sta.ssid, WIFI_FALLBACK_SSID, sizeof(wc.sta.ssid));
  strlcpy((char *) wc.sta.password, WIFI_FALLBACK_PASSWORD, sizeof(wc.sta.password));
  wc.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
  esp_wifi_set_config(WIFI_IF_STA, &wc);
  xEventGroupClearBits(g_events, GOT_IP_BIT);
  int64_t t0 = esp_timer_get_time();
  // retry discipline, same lesson as the primary uplink: a single connect
  // attempt on this driver is a coin flip, so a probe without retries
  // measures driver flakiness, not ap health. two genuine attempts inside
  // the budget - a failure after both means the network really did not
  // accept a client. per-attempt 3s covers scan+auth+assoc+dhcp when healthy
  // (~2.5s measured fleet-wide) with little slack.
  esp_err_t rc = esp_wifi_connect();
  if (rc != ESP_OK) {
    g_probe_ms = 0;
    g_probe_reason = -1;
    ESP_LOGW(TAG, "probe: connect rc=%s", esp_err_to_name(rc));
    return;
  }
  uint32_t waited = 0;
  uint32_t next_retry = 3000;
  while (waited < 6500) {
    if (xEventGroupWaitBits(g_events, GOT_IP_BIT, pdFALSE, pdFALSE, pdMS_TO_TICKS(200)) & GOT_IP_BIT) {
      g_probe_ok = true;
      break;
    }
    waited += 200;
    if (!g_probe_ok && waited >= next_retry) {
      esp_wifi_disconnect();
      vTaskDelay(pdMS_TO_TICKS(150));
      if (esp_wifi_connect() != ESP_OK)
        break;
      next_retry = waited + 3000;
    }
  }
  g_probe_ms = (uint32_t) ((esp_timer_get_time() - t0) / 1000);
  if (g_probe_ok) {
    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
      g_probe_rssi = (int8_t) ap.rssi;
      g_probe_ch = (uint8_t) ap.primary;
    }
  }
  esp_wifi_disconnect();
  vTaskDelay(pdMS_TO_TICKS(300));  // let the deauth land before reconfiguring
  xEventGroupClearBits(g_events, GOT_IP_BIT);
  ESP_LOGI(TAG, "probe %s: %s %lums ch%d rssi%d", WIFI_FALLBACK_SSID,
           g_probe_ok ? "ok" : "FAIL", (unsigned long) g_probe_ms, g_probe_ch, g_probe_rssi);
}
#endif

#ifdef OTA_HOST
// pull tracked.json from the ota host once per uplink. format:
// {"global": ["aa:bb:.."], "devices": {"sniffer-xxxxxx": ["cc:dd:.."]}}
// a device watches the union of global plus its own entry. missing file or
// fetch failure just keeps the previous list - nonfatal by design.
// capture tasking state, filled by tracked_fetch_update when config changes
#define CAP_ID_LEN 24
static char g_cap_id[CAP_ID_LEN];
// capture state is rtc-persistent: epochs end in esp_restart now, and a capture
// spanning multiple segments spans multiple boots.
static uint8_t __NOINIT_ATTR g_cap_macs[MAX_TRACKED][6];
static int __NOINIT_ATTR g_cap_macs_n = 0;
static uint8_t __NOINIT_ATTR g_cap_channel = 0;
static uint32_t __NOINIT_ATTR g_cap_minutes = 0;
static bool __NOINIT_ATTR g_cap_pending = false;
static bool __NOINIT_ATTR g_cap_flush_pending = false;  // capture completed - report even if zero frames
static uint32_t __NOINIT_ATTR g_cap_done_hash = 0;
static uint32_t __NOINIT_ATTR g_cap_remaining_ms = 0;


static uint32_t cap_id_hash(const char *s) {
  uint32_t h = 5381;
  while (*s)
    h = h * 33 + (uint8_t) *s++;
  return h;
}

static char last_fp[96] = "";
void config_invalidate_fp(void) {
  last_fp[0] = 0;
}

static void tracked_fetch_update(void) {
  char url[128];
  snprintf(url, sizeof(url), "http://%s:8088/tracked.json", OTA_HOST);
  esp_http_client_config_t vc = {.url = url, .timeout_ms = 3000};
  esp_http_client_handle_t h = esp_http_client_init(&vc);
  if (!h)
    return;
  // conditional fetch: HEAD first, compare a length+last-modified fingerprint.
  // unchanged config costs a few hundred bytes instead of the full body.
  esp_http_client_set_method(h, HTTP_METHOD_HEAD);
  if (esp_http_client_open(h, 0) != ESP_OK) {
    esp_http_client_cleanup(h);
    return;
  }
  esp_http_client_fetch_headers(h);
  char fp[96];
  char *lm = NULL;
  int clen = esp_http_client_get_content_length(h);
  // last-modified header value if present - strongest cheap fingerprint
  char lmbuf[48] = "";
  if (esp_http_client_get_header(h, "Last-Modified", &lm) == ESP_OK && lm)
    strlcpy(lmbuf, lm, sizeof(lmbuf));
  esp_http_client_close(h);
  snprintf(fp, sizeof(fp), "%d:%s", clen, lmbuf);
  if (fp[0] && strcmp(fp, last_fp) == 0) {
    esp_http_client_cleanup(h);
    return;  // unchanged - skip the body entirely
  }
  esp_http_client_set_method(h, HTTP_METHOD_GET);
  if (esp_http_client_open(h, 0) != ESP_OK) {
    esp_http_client_cleanup(h);
    return;
  }
  esp_http_client_fetch_headers(h);
  static char buf[1024];   // 1kB frames do not belong on a small task stack
  int rlen = esp_http_client_read(h, buf, sizeof(buf) - 1);
  esp_http_client_close(h);
  esp_http_client_cleanup(h);
  if (rlen <= 0)
    return;
  buf[rlen] = 0;
  cJSON *root = cJSON_Parse(buf);
  if (!root)
    return;
  static uint8_t macs[MAX_TRACKED][6];
  int n = 0;
  const char *keys[2] = {"global", publish_device_name()};
  // "devices" object holds per-device keys; global is a top-level array
  for (int k = 0; k < 2 && n < MAX_TRACKED; k++) {
    cJSON *arr;
    if (k == 0)
      arr = cJSON_GetObjectItem(root, "global");
    else {
      cJSON *devs = cJSON_GetObjectItem(root, "devices");
      arr = devs ? cJSON_GetObjectItem(devs, keys[1]) : NULL;
    }
    if (!cJSON_IsArray(arr))
      continue;
    cJSON *it;
    cJSON_ArrayForEach(it, arr) {
      if (n >= MAX_TRACKED)
        break;
      if (!cJSON_IsString(it))
        continue;
      unsigned int b[6];
      if (sscanf(it->valuestring, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6) {
        bool dup = false;
        for (int d = 0; d < n; d++) {
          if (memcmp(macs[d], b, 6) == 0) {
            dup = true;
            break;
          }
        }
        if (!dup) {
          for (int x = 0; x < 6; x++)
            macs[n][x] = (uint8_t) b[x];
          n++;
        }
      }
    }
  }
  // capture tasking: {"capture": {"id":"tag","device":"name|all","macs":[...],"channel":N,"minutes":M}}
  cJSON *cap = cJSON_GetObjectItem(root, "capture");
  if (cJSON_IsObject(cap)) {
    cJSON *cid = cJSON_GetObjectItem(cap, "id");
    cJSON *cdev = cJSON_GetObjectItem(cap, "device");
    cJSON *cch = cJSON_GetObjectItem(cap, "channel");
    cJSON *cmin = cJSON_GetObjectItem(cap, "minutes");
    cJSON *cmacs = cJSON_GetObjectItem(cap, "macs");
    const char *ids = cJSON_IsString(cid) ? cid->valuestring : "";
    const char *devs = cJSON_IsString(cdev) ? cdev->valuestring : "";
    bool for_us = strcmp(devs, "all") == 0 || strcmp(devs, publish_device_name()) == 0;
    if (for_us && ids[0] && cap_id_hash(ids) != g_cap_done_hash && cJSON_IsArray(cmacs)) {
      int cm = 0;
      cJSON *it;
      cJSON_ArrayForEach(it, cmacs) {
        if (cm >= MAX_TRACKED)
          break;
        if (!cJSON_IsString(it))
          continue;
        unsigned int b[6];
        if (sscanf(it->valuestring, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6) {
          for (int x = 0; x < 6; x++)
            g_cap_macs[cm][x] = (uint8_t) b[x];
          cm++;
        }
      }
      if (cm > 0) {
        strlcpy(g_cap_id, ids, sizeof(g_cap_id));
        g_cap_macs_n = cm;
        g_cap_channel = cJSON_IsNumber(cch) ? (uint8_t) cch->valueint : 6;
        g_cap_minutes = cJSON_IsNumber(cmin) ? (uint32_t) cmin->valueint : 15;
        g_cap_pending = true;
        ESP_LOGI(TAG, "capture tasked: id=%s macs=%d ch%d %lumin", g_cap_id, cm, g_cap_channel, (unsigned long) g_cap_minutes);
      }
    }
  }
  cJSON_Delete(root);
  strlcpy(last_fp, fp, sizeof(last_fp));
  if (n > 0) {
    capture_set_tracked((const uint8_t (*)[6]) macs, n);
    ESP_LOGI(TAG, "tracked-macs updated: %d entries", n);
  }
}
#endif

void cap_remaining_reset(void) {
  g_cap_remaining_ms = 0;
}

// stay-connected mode: commanded via push. while active the device skips its
// disconnect and keeps wifi+mqtt+http fully up - interactive access, at the
// explicit cost of sniff coverage. expiry always returns it to duty.
static volatile uint32_t g_stay_request_s = 0;  // set by cmd consumption
static uint32_t g_stay_until_s = 0;             // absolute uptime-seconds deadline

// ---- rx wedge detector ----------------------------------------------------
// the uplink scan census runs on the pristine radio before promiscuous ever
// starts, so it is ground truth for what the neighborhood looks like. capture
// then dwells on the same channels. a channel the scan heard strongly that
// received real dwell but produced zero beacon table entries is divergent:
// the radio could decode beacons at scan time and then could not decode them
// in capture. the c5 failure this hunts is a latched rx/agc state that no
// warm reset clears - the modem power domain never drops across esp_restart
// (SOC_PM_MODEM_PD_BY_SW is compiled out on c5, IDF-8667) - so once latched,
// capture stays deaf forever while scans keep hearing everything. the only
// software-triggerable cure is deep sleep, which powers the modem domain
// down. confirmed wedges cost a deep-sleep reboot; the noinit epoch store is
// lost with it, but the store contents of a wedged epoch are the deaf data
// itself, and the blackbox event carries the evidence into flash.
#define WEDGE_SCAN_STRONG_DBM (-65)
#define WEDGE_MIN_DWELL_MS 400
#define WEDGE_STRIKES_TRIGGER 2
// 0 = alert-only fleet posture, 1 = bench escalation experiment
#define WEDGE_RECOVERY_LADDER 0
// returns -1 when no channel was verdict-eligible this epoch (scan census
// weak or empty, or dwell insufficient everywhere) - a no-verdict epoch must
// be neutral to the strike counter, because the scan census itself is flaky
// on exactly the channels that matter and resetting strikes on those epochs
// means a persistent wedge almost never reaches the trigger. measured on
// cf5f78 2026-12-31: persistent capture deafness on home 5ghz across hours,
// strikes alternating with spurious "cleared" verdicts, never confirming.
// returns the worst per-channel strike count after folding this epoch's
// verdicts into the per-channel counters; -1 when no channel was
// verdict-eligible at all. strike reset is also per-channel: a channel
// verdict-eligible and heard resets only its own counter.
static int wedge_divergent_count(int8_t *strongest_rssi, uint8_t *strongest_ch) {
  uint8_t scan_ch[64];
  int8_t scan_rssi[64];
  int nscan = publish_scan_census(scan_ch, scan_rssi, 64);
  int worst_strikes = -1;
  int worst_div = 0;
  *strongest_rssi = -127;
  *strongest_ch = 0;
  bool any_eligible = false;
  for (int i = 0; i < nscan; i++) {
    uint8_t ch = scan_ch[i];
    if (ch < 1 || ch > MAX_CHANNEL)
      continue;
    if (scan_rssi[i] < WEDGE_SCAN_STRONG_DBM)
      continue;
    if (g_cap.dwell_ms[ch] < WEDGE_MIN_DWELL_MS)
      continue;  // insufficient capture opportunity this epoch - no verdict
    any_eligible = true;
    bool heard = (g_cap.beacon_ch_bits[ch >> 5] & (1u << (ch & 31))) != 0;
    ESP_LOGW(TAG, "  verdict input: ch%d scan %ddbm dwell %lums heard %d",
             ch, scan_rssi[i], (unsigned long) g_cap.dwell_ms[ch], (int) heard);
    if (heard) {
      g_wedge_strikes_ch[ch] = 0;
    } else {
      g_wedge_strikes_ch[ch]++;
      worst_div++;
      if ((int) g_wedge_strikes_ch[ch] > worst_strikes) {
        worst_strikes = g_wedge_strikes_ch[ch];
      }
      if (scan_rssi[i] > *strongest_rssi) {
        *strongest_rssi = scan_rssi[i];
        *strongest_ch = ch;
      }
    }
  }
  if (!any_eligible)
    return -1;
  g_wedge_strikes = worst_strikes > 0 ? (uint32_t) worst_strikes : 0;
  return worst_div;
}


void app_main(void) {
  g_boot_t0_us = esp_timer_get_time();
  if (g_persist_magic != PERSIST_MAGIC) {
    g_boot_count = 0;
    g_uplink_fails = 0;
    g_conn_fails = 0;
    g_boots_no_publish = 0;
    g_epoch_seq = 0;
    g_wedge_strikes = 0;
    memset(g_wedge_strikes_ch, 0, sizeof(g_wedge_strikes_ch));
    g_enf_fail_streak = 0;
    g_ul_hint_magic = 0;
    g_ul_hint_ch = 0;
    memset(g_ul_hint_bssid, 0, sizeof(g_ul_hint_bssid));
    g_cap_pending = false;
    g_cap_flush_pending = false;
    g_cap_remaining_ms = 0;
    g_cap_done_hash = 0;
    capture_reset_persistent();
#if CONFIG_IDF_TARGET_ESP32C5
    for (int i = 0; i < N5G; i++)
      g_ch5_ema[i] = 0.0f;
    g_discovery_idx = 0;
#endif
    g_persist_magic = PERSIST_MAGIC;
  }
  g_boot_count++;
  g_boots_no_publish++;
  g_reset_reason = esp_reset_reason();
  // note: the old "5 boots without publish -> early reboot" guard is gone. it
  // existed to fast-path rollback for crash-looping firmware, but epochs end
  // in esp_restart now, so unvalidated firmware rolls back at the first
  // epoch-end reboot anyway, and for validated firmware the guard only ever
  // produced a boot loop that never attempted an uplink again.
  esp_err_t r = nvs_flash_init();
  if (r == ESP_ERR_NVS_NO_FREE_PAGES || r == ESP_ERR_NVS_NEW_VERSION_FOUND) {
    nvs_flash_erase();
    nvs_flash_init();
  }
  // flight recorder first - a board pulled from the field prints its whole
  // story before anything else can go wrong.
  blackbox_boot((int) g_reset_reason);
  esp_netif_init();
  esp_event_loop_create_default();
  esp_netif_create_default_wifi_sta();
  g_events = xEventGroupCreate();

  wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
  esp_wifi_init(&cfg);
  esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_event_handler, NULL, NULL);
  esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_event_handler, NULL, NULL);
  esp_wifi_set_mode(WIFI_MODE_STA);
  esp_wifi_set_storage(WIFI_STORAGE_RAM);

  capture_init();
  {
    uint8_t mac[6];
    esp_wifi_get_mac(WIFI_IF_STA, mac);
    publish_set_name_from_mac(mac);
  }
  ESP_LOGI(TAG, "boot %lu rr=%d: sniff %dms uplink-max %dms hop %dms store=%s",
           (unsigned long) g_boot_count, (int) g_reset_reason, SNIFF_MS, UPLINK_MAX_MS, HOP_MS,
           publish_store_valid() ? "valid" : "empty");

  esp_wifi_start();
  // band mode must be asserted after every start - AUTO enables the 5ghz half
  // of the hop pattern on c5 and is a harmless no-op on single-band chips.
  // ps_none is mandatory on c5: default modem sleep against omada 11ax aps
  // dies in exactly 10s with beacon-timeout (max-idle/twt interop), proven by
  // the smoke test. harmless on the s3 fleet.
  esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
  esp_wifi_set_ps(WIFI_PS_NONE);

  // ================= PHASE 1: uplink window on the pristine radio =================
  // c5 porting fact, measured on the desk soak: sta connects after a
  // promiscuous hopping window are a coin flip regardless of driver reset
  // strategy (scan-first, stop/start, full deinit/init all failed to cure it),
  // while connects before any promiscuous work are fast and reliable - the
  // smoke test passed every association on both bands. so the epoch inverts
  // versus the s3 fleet: connect+publish FIRST, sniff SECOND, and the epoch
  // ends in esp_restart so every uplink runs on a pristine radio. sniff data
  // is recorded into noinit memory at epoch end and replayed at the next
  // boot's uplink (see publish.c).
  g_epoch_seq++;
  bool published_ok = false;
  bool got_ip = false;
  bool uplink_primary = false;
  int64_t conn_t0 = esp_timer_get_time();
  {
    // connect-first, before anything else touches the radio. measured on
    // cf5f78: the old scan-first order burned 15s of the 28s window on a
    // passive all-channel scan, then the driver rescanned internally to
    // find the ap - one effective auth attempt per boot, a coin flip.
    // with a cached bssid+channel the driver skips its scan entirely and
    // the window fits many attempts instead of one.
    wifi_config_t wc = {0};
    strlcpy((char *) wc.sta.ssid, WIFI_SSID, sizeof(wc.sta.ssid));
    strlcpy((char *) wc.sta.password, WIFI_PASSWORD, sizeof(wc.sta.password));
    wc.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
    // uplink is 5ghz-enforced on dual-band chips: the measured 2.4ghz
    // environment (36% retry share, neighbor deauth storm) made connect
    // latency the dominant uplink failure mode, while 5ghz is empty
    // spectrum. the capture phase sets WIFI_BAND_MODE_AUTO when it starts,
    // so this costs capture nothing. if no 5ghz connect lands inside the
    // enforcement window the ladder drops to AUTO below, then to the
    // fallback ssid - a board can never go dark from band enforcement alone.
#ifdef CONFIG_SOC_WIFI_SUPPORT_5G
    esp_wifi_set_band_mode(WIFI_BAND_MODE_5G_ONLY);
    bool band_enforced = true;
#else
    bool band_enforced = false;
#endif
    const uint32_t enforce_ms = (g_enf_fail_streak >= 3) ? 4000 : 12000;
    if (g_enf_fail_streak >= 3)
      ESP_LOGW(TAG, "5ghz enforcement shortened to 4s (streak %lu)", (unsigned long) g_enf_fail_streak);
    bool hinted = (g_ul_hint_magic == UL_HINT_MAGIC && g_ul_hint_ch);
    if (hinted && g_ul_hint_ch <= 13) {
      // a 2.4ghz hint is useless under band enforcement - drop it now
      // rather than burning a guaranteed-fail attempt on it.
      hinted = false;
      g_ul_hint_magic = 0;
    }
    if (hinted) {
      memcpy(wc.sta.bssid, g_ul_hint_bssid, 6);
      wc.sta.bssid_set = true;
      wc.sta.channel = g_ul_hint_ch;
      ESP_LOGI(TAG, "uplink connect with cached hint ch%d", g_ul_hint_ch);
    }
    esp_wifi_set_config(WIFI_IF_STA, &wc);
    xEventGroupClearBits(g_events, GOT_IP_BIT);
    conn_t0 = esp_timer_get_time();
    esp_err_t crc = esp_wifi_connect();
    if (crc != ESP_OK)
      ESP_LOGW(TAG, "esp_wifi_connect rc=%s", esp_err_to_name(crc));

    uint32_t waited = 0;
    uint32_t next_retry = hinted ? 4000 : 6000;
    while (waited < UPLINK_MAX_MS) {
      if (xEventGroupWaitBits(g_events, GOT_IP_BIT, pdFALSE, pdFALSE, pdMS_TO_TICKS(500)) & GOT_IP_BIT) {
        got_ip = true;
        uplink_primary = true;
        if (band_enforced && g_enf_fail_streak) {
          g_enf_fail_streak = 0;
          ESP_LOGI(TAG, "5ghz connect succeeded, enforcement streak reset");
        }
        break;
      }
      waited += 500;
      // band ladder rung 2: enforcement gets the first 12s of the window
      // (3 genuine 5ghz attempts), then the restriction drops so the rest of
      // the window can land the primary ssid on 2.4ghz where that is the
      // only band that reaches. positions with no 5ghz coverage pay 12s of
      // the 28s budget once per boot, never darkness. positions that fail
      // enforcement repeatedly adapt the window down (see enforce_ms).
      if (!got_ip && band_enforced && waited >= enforce_ms) {
        band_enforced = false;
        g_enf_fail_streak++;
        esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
        ESP_LOGW(TAG, "no 5ghz connect in %lums, dropping band enforcement (streak %lu)",
                 (unsigned long) waited, (unsigned long) g_enf_fail_streak);
      }
      if (waited >= next_retry) {
        // a hinted attempt that fails fast probably means the ap moved or
        // the hint went stale: drop it so retries scan. unhinted failures
        // just retry - each attempt is an independent coin flip and the
        // window fits several.
        if (hinted) {
          hinted = false;
          g_ul_hint_magic = 0;
          wc.sta.bssid_set = false;
          wc.sta.channel = 0;
          memset(wc.sta.bssid, 0, 6);
          esp_wifi_set_config(WIFI_IF_STA, &wc);
          ESP_LOGW(TAG, "hinted connect failed fast, dropping hint");
        }
        // esp-idf #16981: esp_wifi_connect while the driver is mid-attempt is
        // a no-op (ESP_ERR_WIFI_CONN) - observed on cf5f78 burning 13s of the
        // window before the original attempt timed out on its own. disconnect
        // first so each retry is a genuine fresh attempt.
        ESP_LOGW(TAG, "no ip after %lums, retrying connect", (unsigned long) waited);
        esp_wifi_disconnect();
        vTaskDelay(pdMS_TO_TICKS(150));
        crc = esp_wifi_connect();
        if (crc != ESP_OK)
          ESP_LOGW(TAG, "retry esp_wifi_connect rc=%s", esp_err_to_name(crc));
        next_retry = waited + 5000;
      }
    }
  }
  g_conn_ms = got_ip ? (uint32_t) ((esp_timer_get_time() - conn_t0) / 1000) : 0;
#ifdef WIFI_FALLBACK_SSID
  // transport failover: no ssid in this network has client isolation, so the
  // secondary carries telemetry whenever the primary cannot. only attempted
  // when the probe proved the secondary is associable at all.
  if (!got_ip) {
    ESP_LOGW(TAG, "primary ssid failed, falling back to %s for transport", WIFI_FALLBACK_SSID);
    wifi_config_t wc = {0};
    strlcpy((char *) wc.sta.ssid, WIFI_FALLBACK_SSID, sizeof(wc.sta.ssid));
    strlcpy((char *) wc.sta.password, WIFI_FALLBACK_PASSWORD, sizeof(wc.sta.password));
    wc.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
    esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
    esp_wifi_set_config(WIFI_IF_STA, &wc);
    xEventGroupClearBits(g_events, GOT_IP_BIT);
    esp_wifi_connect();
    uint32_t waited = 0;
    while (waited < 12000) {
      if (xEventGroupWaitBits(g_events, GOT_IP_BIT, pdFALSE, pdFALSE, pdMS_TO_TICKS(500)) & GOT_IP_BIT) {
        got_ip = true;
        break;
      }
      waited += 500;
    }
  }
#endif

  if (got_ip) {
    {
      wifi_ap_record_t ap;
      if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
        blackbox_event(BB_EV_CONNOK, 0, (int8_t) ap.rssi, (uint8_t) ap.primary);
        if (uplink_primary) {
          memcpy(g_ul_hint_bssid, ap.bssid, 6);
          g_ul_hint_ch = (uint8_t) ap.primary;
          g_ul_hint_magic = UL_HINT_MAGIC;
        } else {
          g_ul_hint_magic = 0;
        }
        ESP_LOGI(TAG, "got ip via %02x:%02x:%02x:%02x:%02x:%02x ch%d rssi%d%s",
                 ap.bssid[0], ap.bssid[1], ap.bssid[2], ap.bssid[3], ap.bssid[4], ap.bssid[5],
                 ap.primary, ap.rssi, uplink_primary ? "" : " (fallback, hint not cached)");
      } else {
        blackbox_event(BB_EV_CONNOK, 0, 0, 0);
      }
    }
    httpd_start_if_needed();
    httpd_set_status(g_epoch_seq, g_conn_fails, g_uplink_fails);
    if (g_conn_fails)
      ESP_LOGI(TAG, "connect recovered after %lu failures", (unsigned long) g_conn_fails);
    g_conn_fails = 0;
    esp_sntp_setoperatingmode(SNTP_OPMODE_POLL);
#ifdef NTP_HOST
    esp_sntp_setservername(0, NTP_HOST);
#else
    esp_sntp_setservername(0, "pool.ntp.org");
#endif
    esp_sntp_init();
    publish_mqtt_init();
    uint32_t mw = 0;
    while (mw < 5000 && !publish_mqtt_ready()) {
      vTaskDelay(pdMS_TO_TICKS(200));
      mw += 200;
    }
    if (publish_mqtt_ready()) {
      vTaskDelay(pdMS_TO_TICKS(PUBLISH_SETTLE_MS / 4));
      // consume pushed commands now that mqtt delivery has had its settle time
      {
        uint32_t mins = 0;
        if (cmd_take_capture(g_cap_id, sizeof(g_cap_id), g_cap_macs, &g_cap_macs_n, &g_cap_channel, &g_cap_minutes)) {
          g_cap_pending = true;
          cap_remaining_reset();
          ESP_LOGI(TAG, "capture tasked via push: id=%s ch%d", g_cap_id, g_cap_channel);
        }
        if (cmd_take_config_refresh())
          config_invalidate_fp();
        if (cmd_take_stay(&mins))
          g_stay_request_s = mins * 60;
        if (cmd_take_cancel()) {
          g_cap_pending = false;
          g_stay_request_s = 0;
          g_stay_until_s = 0;
          ESP_LOGI(TAG, "cancel consumed: capture+stay cleared");
        }
      }
      // the store holds last epoch's sniff data - replay it over the live
      // session. invalidated after replay so stale data never double-publishes.
      publish_store_replay();
      ESP_LOGI(TAG, "published epoch");
      blackbox_event(BB_EV_PUBOK, 0, 0, 0);
      published_ok = true;
      g_uplink_fails = 0;
      g_boots_no_publish = 0;
      vTaskDelay(pdMS_TO_TICKS(800));  // tcp flush margin
#ifdef OTA_HOST
      // ota check runs FIRST among the optional work: if anything later wedges
      // the device, the rescue path has already had its chance to update.
      // the reboot it triggers is the same esp_restart the epoch ends with
      // anyway, so an ota epoch simply skips its sniff window.
      bool updated = ota_check_and_update();
      tracked_fetch_update();
      if (updated) {
        blackbox_flush();
        publish_mqtt_stop();
        esp_wifi_disconnect();
        vTaskDelay(pdMS_TO_TICKS(700));  // let the deauth reach the ap before the radio dies
        esp_restart();
      }
#endif
    } else {
      ESP_LOGW(TAG, "mqtt never ready, skipping publish");
      blackbox_event(BB_EV_PUBFAIL, 0, 0, 0);
    }

    // ---- stay-connected mode: skip the disconnect entirely while active ----
    if (g_stay_request_s) {
      uint32_t now_s = xTaskGetTickCount() * portTICK_PERIOD_MS / 1000;
      g_stay_until_s = now_s + g_stay_request_s;
      ESP_LOGI(TAG, "stay mode: connected for %lus", (unsigned long) g_stay_request_s);
      g_stay_request_s = 0;
    }
    while (g_stay_until_s) {
      uint32_t now_s = xTaskGetTickCount() * portTICK_PERIOD_MS / 1000;
      if (now_s >= g_stay_until_s) {
        g_stay_until_s = 0;
        cmd_set_stay_active(0);
        ESP_LOGI(TAG, "stay mode expired, resuming duty cycle");
        break;
      }
      cmd_set_stay_active(g_stay_until_s - now_s);
      httpd_set_status(g_epoch_seq, g_conn_fails, g_uplink_fails);
      vTaskDelay(pdMS_TO_TICKS(500));
      uint32_t mins = 0;
      if (cmd_take_stay(&mins)) {
        g_stay_until_s = now_s + mins * 60;
        ESP_LOGI(TAG, "stay extended: %lus more", (unsigned long) (mins * 60));
      }
      if (cmd_take_cancel()) {
        g_stay_until_s = 0;
        g_cap_pending = false;
        cmd_set_stay_active(0);
        ESP_LOGI(TAG, "stay cancelled by command");
        break;
      }
      if (cmd_take_config_refresh()) {
#ifdef OTA_HOST
        config_invalidate_fp();
        tracked_fetch_update();
#endif
      }
    }
  } else {
    g_conn_fails++;
    blackbox_event(BB_EV_NOIP, 0, 0, 0);
    ESP_LOGW(TAG, "no ip in uplink window, skipping publish (connfails=%lu)", (unsigned long) g_conn_fails);
  }

  publish_mqtt_stop();
  esp_wifi_disconnect();
  vTaskDelay(pdMS_TO_TICKS(600));  // deauth needs airtime or the ap keeps stale state
  esp_wifi_stop();
  httpd_stop_if_running();

  // ================= PHASE 2: sniff window (or capture segment) =================
  esp_wifi_start();
  esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
  esp_wifi_set_ps(WIFI_PS_NONE);

  // census scan - moved out of the uplink window (it cost 15 of 28s there).
  // still pre-promiscuous in this boot, and now adjacent in time to the
  // capture window it is compared against for wedge detection.
{
    int64_t scan_t0 = esp_timer_get_time();
    wifi_scan_config_t sc = {
      .ssid = NULL, .bssid = NULL, .channel = 0,
      .show_hidden = false, .scan_type = WIFI_SCAN_TYPE_PASSIVE,
    };
    esp_wifi_scan_start(&sc, true);
    ESP_LOGI(TAG, "uplink scan done in %lums", (unsigned long) ((esp_timer_get_time() - scan_t0) / 1000));
    // harvest the census before the driver reuses the scan buffers: per-channel
    // ap count, strongest rssi, phy modes. this is the neighbor-environment
    // dataset - occupancy drift, modernization, dfs avoidance in the wild.
    {
      typedef struct {
        uint8_t ch, n;
        int8_t rssi;
        uint8_t phy;
      } census_t;
      static census_t census[64];
      memset(census, 0, sizeof(census));
      uint16_t apnum = 0;
      esp_wifi_scan_get_ap_num(&apnum);
      if (apnum > 100)
        apnum = 100;
      wifi_ap_record_t *recs = malloc(apnum * sizeof(wifi_ap_record_t));
      if (recs) {
        uint16_t got = apnum;
        if (esp_wifi_scan_get_ap_records(&got, recs) == ESP_OK) {
          // census-seeded uplink hint: the scan hears home 5ghz strongly at
          // every position every epoch, while scan-connects under band
          // enforcement are single-attempt coin flips. seeding the hint from
          // census truth means next boot's enforced connect skips scanning
          // entirely and lands in ~1.5s. this converges the fleet to 5ghz
          // even after a forced 2.4 detour, because the census re-seeds the
          // 5ghz hint in the same boot that detoured.
          int8_t best5_rssi = -127;
          uint8_t best5_bssid[6] = {0};
          uint8_t best5_ch = 0;
          for (int a = 0; a < got; a++) {
            wifi_ap_record_t *r = &recs[a];
            // seed own-network BSSID table from census truth so data/mgmt frames
            // classify own vs foreign from the very first millisecond of capture.
            char sbuf[SSID_CAP];
            memcpy(sbuf, r->ssid, 32);
            sbuf[32] = 0;
            if (sbuf[0] && capture_wants_detail(sbuf))
              capture_register_own_bssid(r->bssid, r->primary);
            if (r->primary > 13 && r->rssi > best5_rssi &&
                strncmp((char *) r->ssid, WIFI_SSID, 32) == 0) {
              best5_rssi = r->rssi;
              memcpy(best5_bssid, r->bssid, 6);
              best5_ch = r->primary;
            }
          }
          if (best5_ch) {
            memcpy(g_ul_hint_bssid, best5_bssid, 6);
            g_ul_hint_ch = best5_ch;
            g_ul_hint_magic = UL_HINT_MAGIC;
            ESP_LOGI(TAG, "uplink hint seeded from census: ch%d rssi%d", best5_ch, best5_rssi);
          }
          ESP_LOGI(TAG, "own-network bssids tracked: %d", capture_own_bssid_count());
          for (int a = 0; a < got; a++) {
            wifi_ap_record_t *r = &recs[a];
            int slot = -1;
            for (int s = 0; s < 64; s++) {
              if (census[s].ch == r->primary) { slot = s; break; }
              if (census[s].ch == 0 && census[s].n == 0) {
                census[s].ch = r->primary;
                census[s].rssi = -127;
                slot = s;
                break;
              }
            }
            if (slot < 0)
              continue;
            census[slot].n++;
            if (r->rssi > census[slot].rssi)
              census[slot].rssi = r->rssi;
            census[slot].phy |= (r->phy_11b ? 1 : 0) | (r->phy_11g ? 2 : 0) |
                                (r->phy_11n ? 4 : 0) | (r->phy_11ax ? 8 : 0) | (r->phy_lr ? 16 : 0);
          }
          int cn = 0;
          for (int s = 0; s < 64 && census[s].ch; s++)
            cn++;
          publish_set_scan(census, cn);
        }
        free(recs);
      }
    }
  }
#ifdef WIFI_FALLBACK_SSID
  static uint8_t __NOINIT_ATTR g_probe_epoch_mod = 0;
  g_probe_epoch_mod = (g_probe_epoch_mod + 1) % 4;
  if (g_probe_epoch_mod == 0) {
    probe_secondary_ssid();
    publish_set_probe(g_probe_ok, g_probe_ms, g_probe_rssi, g_probe_ch);
  }
#endif

  TaskHandle_t hopper = NULL;
  if (g_cap_pending) {
    // capture shift: fixed channel, frame log for target macs. one segment per
    // boot in the reboot-per-epoch architecture - frames live in plain ram and
    // cannot survive the epoch-end restart, so each segment flushes inline
    // below before the reboot.
    if (g_cap_remaining_ms == 0)
      g_cap_remaining_ms = g_cap_minutes * 60000UL;
    uint32_t seg = g_cap_remaining_ms < 240000UL ? g_cap_remaining_ms : 240000UL;
    ESP_LOGI(TAG, "capture segment: %lums on ch%d (remaining %lums)", (unsigned long) seg, g_cap_channel, (unsigned long) g_cap_remaining_ms);
    capture_mode_begin((const uint8_t (*)[6]) g_cap_macs, g_cap_macs_n, g_cap_channel);
    uint32_t waited = 0;
    while (waited < seg) {
      vTaskDelay(pdMS_TO_TICKS(1000));
      waited += 1000;
      if (capture_frame_count() >= CAP_MAX_FRAMES - 20) {
        ESP_LOGW(TAG, "capture buffer near full, flushing early");
        break;
      }
    }
    capture_mode_stop();
    g_cap_remaining_ms -= waited < g_cap_remaining_ms ? waited : g_cap_remaining_ms;
    if (g_cap_remaining_ms == 0) {
      g_cap_done_hash = cap_id_hash(g_cap_id);
      g_cap_pending = false;
      g_cap_flush_pending = true;
      ESP_LOGI(TAG, "capture %s complete, id marked done", g_cap_id);
    }
  } else {
    capture_reset_epoch();
    promiscuous_on();
#if CONFIG_IDF_TARGET_ESP32C5
    build_ch5_slots(g_hop_ch5);
#endif
    xTaskCreate(hop_task, "hop", 2048, NULL, 5, &hopper);
    uint32_t backoff_ms = 0;
    if (g_conn_fails > 0) {
      backoff_ms = 15000UL * (1UL << (g_conn_fails > 4 ? 4 : g_conn_fails));
      if (backoff_ms > 240000)
        backoff_ms = 240000;
    }
    uint32_t sniff_ms = SNIFF_MS + backoff_ms;
    ESP_LOGI(TAG, "sniff window start (%lums, connfails=%lu)", (unsigned long) sniff_ms, (unsigned long) g_conn_fails);
    vTaskDelay(pdMS_TO_TICKS(sniff_ms));
    if (hopper) {
      vTaskDelete(hopper);
      hopper = NULL;
    }
    esp_wifi_set_promiscuous(false);
  }

  ESP_LOGI(TAG, "sniff window end, cb=%lu drops=%lu heap=%lu minheap=%lu",
           (unsigned long) g_cap.cb_hits, (unsigned long) g_cap.drops,
           (unsigned long) esp_get_free_heap_size(), (unsigned long) esp_get_minimum_free_heap_size());
  {
    // band summary instead of a first-10 truncated print - the cap hid
    // exactly the entries that mattered and cost an evening of wedge
    // misdiagnosis. per-channel presence is what the detector consumes.
    int used = 0, n24 = 0, n5 = 0;
    int chcount[MAX_CHANNEL + 2];
    memset(chcount, 0, sizeof(chcount));
    for (int i = 0; i < MAX_BEACONS; i++) {
      beacon_entry_t *e = &g_cap.beacons[i];
      if (!e->used)
        continue;
      used++;
      chcount[e->rx_channel]++;
      if (e->rx_channel > 14)
        n5++;
      else if (e->rx_channel >= 1)
        n24++;
    }
    ESP_LOGI(TAG, "  survey: %d entries (%d at 2.4g, %d at 5g)", used, n24, n5);
    if (!used)
      ESP_LOGW(TAG, "  survey: beacon table EMPTY");
    else {
      char line[160];
      int n = snprintf(line, sizeof(line), "  chans:");
      for (int ch = 1; ch <= MAX_CHANNEL && n < (int) sizeof(line) - 8; ch++)
        if (chcount[ch])
          n += snprintf(line + n, sizeof(line) - n, " %d:%d", ch, chcount[ch]);
      ESP_LOGI(TAG, "%s", line);
    }
    int shown = 0;
    for (int i = 0; i < MAX_BEACONS && shown < 10; i++) {
      beacon_entry_t *e = &g_cap.beacons[i];
      if (!e->used)
        continue;
      ESP_LOGI(TAG, "  survey: '%s' ch%d rssi%d cnt%lu", e->ssid, e->rx_channel, e->rssi_max, (unsigned long) e->count);
      shown++;
    }
    ESP_LOGW(TAG, "  bcn rxch: %lu of %lu mismatched", (unsigned long) g_cap.bcn_rxch_mismatch, (unsigned long) g_cap.bcn_rxch_tot);
  }

  // capture flush: frames cannot survive the epoch-end reboot, so they publish
  // here over a best-effort inline uplink. this is the one place the
  // post-promiscuous coin-flip connect remains in the architecture: captures
  // are interactive and operator-supervised, and the retries shift the odds.
  if (capture_frame_count() > 0 || g_cap_flush_pending) {
    for (int attempt = 0; attempt < 3; attempt++) {
      esp_wifi_stop();
      vTaskDelay(pdMS_TO_TICKS(50));
      esp_wifi_start();
      esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
      esp_wifi_set_ps(WIFI_PS_NONE);
      wifi_scan_config_t sc = {
        .ssid = NULL, .bssid = NULL, .channel = 0,
        .show_hidden = false, .scan_type = WIFI_SCAN_TYPE_PASSIVE,
      };
      esp_wifi_scan_start(&sc, true);
      wifi_config_t wc = {0};
      strlcpy((char *) wc.sta.ssid, WIFI_SSID, sizeof(wc.sta.ssid));
      strlcpy((char *) wc.sta.password, WIFI_PASSWORD, sizeof(wc.sta.password));
      wc.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
      esp_wifi_set_config(WIFI_IF_STA, &wc);
      xEventGroupClearBits(g_events, GOT_IP_BIT);
      esp_wifi_connect();
      uint32_t waited = 0;
      bool flush_ip = false;
      while (waited < 10000) {
        if (xEventGroupWaitBits(g_events, GOT_IP_BIT, pdFALSE, pdFALSE, pdMS_TO_TICKS(500)) & GOT_IP_BIT) {
          flush_ip = true;
          break;
        }
        waited += 500;
      }
      if (!flush_ip)
        continue;
      publish_mqtt_init();
      uint32_t mw = 0;
      while (mw < 4000 && !publish_mqtt_ready()) {
        vTaskDelay(pdMS_TO_TICKS(200));
        mw += 200;
      }
      if (publish_mqtt_ready()) {
        int chunks = publish_capture(g_cap_id, capture_frames(), capture_frame_count());
        ESP_LOGI(TAG, "capture uploaded: %d frames in %d chunks", capture_frame_count(), chunks);
        capture_mode_reset();
        g_cap_flush_pending = false;
        vTaskDelay(pdMS_TO_TICKS(500));
      }
      publish_mqtt_stop();
      esp_wifi_disconnect();
      vTaskDelay(pdMS_TO_TICKS(400));
      break;
    }
  }


  // ================= PHASE 3: record, validate, reboot =================
  // payloads built now cannot publish this boot - the radio is
  // promiscuous-contaminated. they serialize into the noinit store and the
  // next boot replays them on its pristine-radio uplink.
  int8_t wedge_rssi = -127;
  uint8_t wedge_ch = 0;
  int wedge_div = wedge_divergent_count(&wedge_rssi, &wedge_ch);
  publish_set_wedge(wedge_div);
  if (wedge_div > 0) {
    ESP_LOGW(TAG, "rx wedge suspect: %d divergent channels (strongest ch%d at %ddBm), worst strike %lu, rung %d",
             wedge_div, wedge_ch, wedge_rssi, (unsigned long) g_wedge_strikes, (int) g_recovery_rung);
  } else if (wedge_div == 0) {
    ESP_LOGI(TAG, "rx wedge verdict: capture agrees with scan census this epoch");
    if (g_recovery_rung)
      g_recovery_rung = 0;
  }  // wedge_div == -1: no verdict this epoch, per-channel strikes unchanged
  publish_record_begin();
  {
    uint32_t up_s = boot_up_s();
    time_t now = time(NULL);
    uint32_t ts = now > 1700000000 ? (uint32_t) now : 0;
    publish_stats(up_s, (int) g_reset_reason, blackbox_boot_seq(), SNIFF_MS, ts, g_epoch_seq, g_conn_fails, g_conn_ms);
    publish_beacons();
    publish_probes();
  }
  publish_record_end(g_epoch_seq);

  // validation: one full epoch - boot, pristine uplink publish, sniff, record
  // - proves every stage of the pipeline. unvalidated firmware that fails any
  // of them reboots unmarked here and the bootloader rolls it back.
  if (published_ok) {
    const esp_partition_t *running = esp_ota_get_running_partition();
    if (running && running->subtype != ESP_PARTITION_SUBTYPE_APP_FACTORY) {
      esp_err_t mv = esp_ota_mark_app_valid_cancel_rollback();
      if (mv == ESP_OK)
        ESP_LOGI(TAG, "firmware validated after one full epoch");
    }
  }

  // flight recorder: flush the cycle's events (nvs writes with the radio live
  // were the crash-loop), then the heartbeat watermark.
  blackbox_flush();
  {
    static uint32_t last_hb_up = 0;
    uint32_t up_s = boot_up_s();
    if (up_s - last_hb_up >= 300 || (last_hb_up == 0 && up_s >= 60)) {
      last_hb_up = up_s;
      blackbox_heartbeat(up_s);
    }
  }
  ESP_LOGI(TAG, "epoch %lu complete, rebooting for pristine uplink", (unsigned long) g_epoch_seq);
  vTaskDelay(pdMS_TO_TICKS(100));
#if CONFIG_IDF_TARGET_ESP32C5
  adapt_ch5_update();
#endif
  // unified rf-state recovery. two diseases, one mechanism: the modem power
  // domain never drops across esp_restart on c5 (the force-pd path is
  // compiled out entirely, IDF-8667), so latched rx/tx state persists across
  // every warm reboot - capture wedges and sta-mode beacon death alike. deep
  // sleep is the only software path that power-cycles the modem domain.
  // triggers:
  //   - wedge strikes: scan-strong channels capture cannot hear
  //   - uplink failure: no ip this boot. cost analysis: an uplink-failed
  //     epoch's sniff data was already doomed in the old design (the store
  //     overwrite chain means it could only publish if the next boot's
  //     uplink succeeded - exactly what the rf contamination prevents), so
  //     losing it to deep sleep costs nothing and the next boot gets a
  //     genuinely pristine radio instead of another coin flip.
  // the noinit store dies with the sleep either way; blackbox events are
  // flushed to flash first and carry the evidence.
  bool rf_suspect = false;
  uint8_t rf_cause = 0;
  int8_t rf_rssi = 0;
  uint8_t rf_ch = 0;
  if (g_wedge_strikes >= WEDGE_STRIKES_TRIGGER) {
    rf_suspect = true;
    rf_cause = (uint8_t) wedge_div;
    rf_rssi = wedge_rssi;
    rf_ch = wedge_ch;
    ESP_LOGW(TAG, "rx wedge confirmed - attempting rf reinit power cycle");
  }
  // note: uplink failure deliberately does NOT trigger deep sleep. measured
  // on cf5f78 2026-12-31: the sta-mode failure is not latched rf state
  // (deep sleep did not cure it across many cycles) and the trigger turned
  // a coin-flip disease into a doom loop - every deep sleep wiped the store
  // before a lucky-connect boot could publish it. wedge-only from here.
  if (rf_suspect) {
    blackbox_event(BB_EV_RXWEDGE, rf_cause, rf_rssi, rf_ch);
    blackbox_flush();
    memset(g_wedge_strikes_ch, 0, sizeof(g_wedge_strikes_ch));
    g_wedge_strikes = 0;
    // escalation ladder - each rung tests a different cure mechanism against
    // the live wedge, and the blackbox rung record makes the cure
    // attributable when capture recovers. measured facts so far (cf5f78 desk,
    // 2026-12-31): warm restart no cure, deep sleep no cure (modem digital
    // domain DOES power down in deep sleep on c5 - so the wedge is not modem
    // digital state; rf afe analog is never powered down by any sleep config).
#if !WEDGE_RECOVERY_LADDER
    // fleet posture: detect and alert only. every rung costs capture data
    // (reboots, store-wiping deep sleep) and none has proven benefit under
    // accurate measurement yet - the bench ladder experiment decides whether
    // any of this ever turns on fleet-wide.
    if (0) {
#else
    if (g_recovery_rung == 0) {
#endif
      g_recovery_rung = 1;
      ESP_LOGW(TAG, "wedge recovery rung 1: driver deinit+init cycle");
      esp_wifi_stop();
      esp_err_t dr = esp_wifi_deinit();
      vTaskDelay(pdMS_TO_TICKS(200));
      wifi_init_config_t rcfg = WIFI_INIT_CONFIG_DEFAULT();
      esp_err_t ir = esp_wifi_init(&rcfg);
      esp_wifi_set_mode(WIFI_MODE_STA);
      esp_wifi_set_storage(WIFI_STORAGE_RAM);
      esp_err_t sr = esp_wifi_start();
      ESP_LOGW(TAG, "rf reinit cycle: deinit=%s init=%s start=%s",
               esp_err_to_name(dr), esp_err_to_name(ir), esp_err_to_name(sr));
      vTaskDelay(pdMS_TO_TICKS(500));
    } else if (g_recovery_rung == 1) {
      g_recovery_rung = 2;
      ESP_LOGW(TAG, "wedge recovery rung 2: erase phy cal data");
      const esp_partition_t *phy = esp_partition_find_first(
          ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_PHY, NULL);
      if (phy)
        esp_partition_erase_range(phy, 0, phy->size);
    } else if (g_recovery_rung == 2) {
      g_recovery_rung = 3;
      ESP_LOGW(TAG, "wedge recovery rung 3: deinit then deep sleep");
      esp_wifi_stop();
      esp_wifi_deinit();
      esp_sleep_enable_timer_wakeup(3000000);
      esp_deep_sleep_start();
    } else {
      ESP_LOGW(TAG, "wedge recovery exhausted - alert only, capture continues degraded");
    }
  }
  esp_restart();
}
