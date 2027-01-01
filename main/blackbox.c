#include "blackbox.h"
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "nvs.h"

static const char *TAG = "bb";

#define BB_MAGIC 0x62626c31  // "bbl1"
#define BB_NEV 12
#define BB_NBOOT 8

typedef struct {
  uint32_t up_s;
  uint16_t bootseq;
  uint8_t type;
  uint8_t reason;
  int8_t rssi;
  uint8_t ch;
} bb_ev_t;  // 12 bytes

typedef struct {
  uint32_t seq;
  uint8_t rr;
  uint8_t pad[3];
} bb_boot_t;  // 8 bytes

typedef struct {
  uint32_t magic;
  uint32_t seq;            // current boot sequence number (monotonic, flash-backed)
  uint32_t alive_up_s;     // furthest uptime reached in the current boot
  uint32_t total_up_s;     // lifetime uptime across boots, heartbeat granularity
  uint32_t pubs;           // lifetime successful publishes
  uint32_t connfails;      // lifetime uplink windows with no ip
  uint16_t noip;           // lifetime no-ip timeouts
  uint16_t brownouts;      // lifetime brownout resets observed at boot
  uint16_t panics;         // lifetime panic resets observed at boot
  uint16_t wdt;            // lifetime watchdog resets
  uint32_t boot_head;
  uint32_t ev_head;
  bb_boot_t boots[BB_NBOOT];
  bb_ev_t ev[BB_NEV];
} bb_t;

static bb_t g;
static bool g_have;
// events can storm when auth flaps - coalesce writes, counters stay exact in
// ram and the next heartbeat/event flush catches them up.
static uint32_t g_last_write_ms;
static bool g_dirty;

static uint32_t now_ms(void) {
  return (uint32_t) (xTaskGetTickCount() * portTICK_PERIOD_MS);
}

static void bb_load(void) {
  nvs_handle_t h;
  memset(&g, 0, sizeof(g));
  g_have = false;
  if (nvs_open("bb", NVS_READWRITE, &h) != ESP_OK)
    return;
  size_t len = sizeof(g);
  if (nvs_get_blob(h, "state", &g, &len) == ESP_OK && len == sizeof(g) && g.magic == BB_MAGIC)
    g_have = true;
  nvs_close(h);
  if (!g_have)
    memset(&g, 0, sizeof(g));
}

static void bb_flush(void) {
  g.magic = BB_MAGIC;
  nvs_handle_t h;
  if (nvs_open("bb", NVS_READWRITE, &h) != ESP_OK)
    return;
  nvs_set_blob(h, "state", &g, sizeof(g));
  nvs_commit(h);
  nvs_close(h);
  g_dirty = false;
  g_last_write_ms = now_ms();
}

static const char *rr_name(int rr) {
  switch (rr) {
    case 1: return "poweron";
    case 2: return "extpin";
    case 3: return "sw";
    case 4: return "PANIC";
    case 5: return "intwdt";
    case 6: return "taskwdt";
    case 7: return "wdt";
    case 8: return "deepsleep";
    case 9: return "BROWNOUT";
    case 10: return "sdio";
    case 11: return "usb";
    case 12: return "jtag";
    case 15: return "cpulockup";
    default: return "?";
  }
}

static const char *ev_name(uint8_t t) {
  switch (t) {
    case BB_EV_AUTHFAIL: return "authfail";
    case BB_EV_DEAUTH: return "deauth";
    case BB_EV_NOIP: return "noip";
    case BB_EV_CONNOK: return "connok";
    case BB_EV_PUBOK: return "pubok";
    case BB_EV_PUBFAIL: return "pubfail";
    case BB_EV_RXWEDGE: return "rxwedge";
    default: return "?";
  }
}

void blackbox_boot(int reset_reason) {
  bb_load();
  uint32_t prev_seq = g.seq;
  uint32_t prev_alive = g.alive_up_s;
  g.seq++;
  g.boots[g.boot_head % BB_NBOOT].seq = g.seq;
  g.boots[g.boot_head % BB_NBOOT].rr = (uint8_t) reset_reason;
  g.boot_head++;
  if (reset_reason == 9)
    g.brownouts++;
  if (reset_reason == 4)
    g.panics++;
  if (reset_reason == 5 || reset_reason == 6 || reset_reason == 7)
    g.wdt++;
  g.alive_up_s = 0;
  bb_flush();

  ESP_LOGI(TAG, "=== flight recorder: boot #%lu rr=%s(%d) ===", (unsigned long) g.seq, rr_name(reset_reason), reset_reason);
  if (prev_seq) {
    ESP_LOGI(TAG, "prev boot #%lu reached up=%lus before dying", (unsigned long) prev_seq, (unsigned long) prev_alive);
    if (prev_alive < 90)
      ESP_LOGW(TAG, "prev boot died inside one cycle - crash loop or power loss");
  }
  ESP_LOGI(TAG, "lifetime: pubs=%lu connfails=%lu noip=%u brownouts=%u panics=%u wdt=%u",
           (unsigned long) g.pubs, (unsigned long) g.connfails, g.noip, g.brownouts, g.panics, g.wdt);
  // boot history, newest first
  for (int i = 1; i < BB_NBOOT; i++) {
    int idx = (int) ((g.boot_head - 1 - i + BB_NBOOT * 2) % BB_NBOOT);
    if (!g.boots[idx].seq)
      break;
    ESP_LOGI(TAG, "  boot #%lu rr=%s(%d)", (unsigned long) g.boots[idx].seq,
             rr_name(g.boots[idx].rr), g.boots[idx].rr);
  }
  // event history, newest first - the meat of the postmortem
  int shown = 0;
  for (int i = 1; i <= BB_NEV; i++) {
    int idx = (int) ((g.ev_head - i + BB_NEV * 2) % BB_NEV);
    if (!g.ev[idx].type)
      break;
    bb_ev_t *e = &g.ev[idx];
    ESP_LOGI(TAG, "  b%u+%lus %s r=%u rssi%d ch%u", e->bootseq, (unsigned long) e->up_s,
             ev_name(e->type), e->reason, e->rssi, e->ch);
    if (++shown >= 8)
      break;
  }
  if (!shown)
    ESP_LOGI(TAG, "  no events recorded yet");
  ESP_LOGI(TAG, "=== end flight recorder ===");
}

void blackbox_event(uint8_t type, uint8_t reason, int8_t rssi, uint8_t channel) {
  uint32_t up_s = now_ms() / 1000;
  bb_ev_t *e = &g.ev[g.ev_head % BB_NEV];
  e->up_s = up_s;
  e->bootseq = (uint16_t) g.seq;
  e->type = type;
  e->reason = reason;
  e->rssi = rssi;
  e->ch = channel;
  g.ev_head++;
  if (type == BB_EV_PUBOK)
    g.pubs++;
  if (type == BB_EV_NOIP) {
    g.noip++;
    g.connfails++;
  }
  // never flush from here: event hooks run inside the wifi event handler and
  // other radio-active contexts, and an nvs write there stretches the flash
  // cache-off window into the radio path - the boot loop this produced on the
  // desk was 12 panics in 15 boots. the record is slightly delayed instead:
  // the main loop flushes once per cycle with the radio stopped, which bounds
  // event loss to the final partial cycle of a hard death.
  g_dirty = true;
}

uint32_t blackbox_boot_seq(void) {
  return g.seq;
}

void blackbox_flush(void) {
  if (g_dirty)
    bb_flush();
}

void blackbox_heartbeat(uint32_t uptime_s) {
  // accumulate wall-time-under-power: delta since last watermark, once per beat
  if (uptime_s > g.alive_up_s) {
    g.total_up_s += uptime_s - g.alive_up_s;
    g.alive_up_s = uptime_s;
  }
  bb_flush();
}

// compact counters for the stats payload - blackbox data must be visible in
// metrics, not only on a console nobody is watching.
void blackbox_counters(uint32_t *panics, uint32_t *brownouts, uint32_t *wdt, uint32_t *noip, uint32_t *rxwedge) {
  if (panics) *panics = g.panics;
  if (brownouts) *brownouts = g.brownouts;
  if (wdt) *wdt = g.wdt;
  if (noip) *noip = g.noip;
  if (rxwedge) {
    uint32_t n = 0;
    for (int i = 0; i < BB_NEV; i++)
      if (g.ev[i].type == BB_EV_RXWEDGE) n++;
    *rxwedge = n;
  }
}

// last n boot reset reasons, newest first. buf filled with rr values, count returned.
int blackbox_boot_rrs(uint8_t *buf, int n) {
  int cnt = 0;
  for (int i = 0; i < n && i < BB_NBOOT; i++) {
    int idx = (int) ((g.boot_head - 1 - i + BB_NBOOT * 2) % BB_NBOOT);
    if (!g.boots[idx].seq)
      break;
    buf[cnt++] = g.boots[idx].rr;
  }
  return cnt;
}
