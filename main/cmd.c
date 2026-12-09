#include "cmd.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "cJSON.h"
#include "esp_log.h"
#include "esp_system.h"
#include <string.h>
#include <stdio.h>

static const char *TAG = "cmd";

// one-deep mailboxes: a second identical command before the first is consumed
// just overwrites - command streams are rare and idempotent by design.
static volatile bool g_stay_req = false;
static uint32_t g_stay_minutes = 0;

static volatile bool g_cap_req = false;
static char g_cap_id[24];
static uint8_t g_cap_macs[8][6];
static int g_cap_nmacs = 0;
static uint8_t g_cap_channel = 6;
static uint32_t g_cap_minutes = 15;

static volatile bool g_config_req = false;
static volatile bool g_cancel_req = false;

static volatile uint32_t g_stay_remaining_s = 0;

static int parse_mac(const char *s, uint8_t out[6]) {
  unsigned int b[6];
  if (sscanf(s, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
    return -1;
  for (int i = 0; i < 6; i++)
    out[i] = (uint8_t) b[i];
  return 0;
}

void cmd_handle(const char *payload, int len) {
  if (!payload || len <= 0)
    return;
  char buf[512];
  if (len >= (int) sizeof(buf))
    len = sizeof(buf) - 1;
  memcpy(buf, payload, len);
  buf[len] = 0;
  cJSON *root = cJSON_Parse(buf);
  if (!root) {
    ESP_LOGW(TAG, "unparseable command: %.60s", buf);
    return;
  }
  cJSON *cj = cJSON_GetObjectItem(root, "cmd");
  const char *cs = cJSON_IsString(cj) ? cj->valuestring : "";
  if (strcmp(cs, "stay") == 0) {
    cJSON *cm = cJSON_GetObjectItem(root, "minutes");
    uint32_t m = cJSON_IsNumber(cm) ? (uint32_t) cm->valueint : 10;
    if (m > 120)
      m = 120;
    g_stay_minutes = m;
    g_stay_req = true;
    ESP_LOGI(TAG, "cmd: stay %lu min", (unsigned long) m);
  } else if (strcmp(cs, "capture") == 0) {
    cJSON *cid = cJSON_GetObjectItem(root, "id");
    cJSON *cmacs = cJSON_GetObjectItem(root, "macs");
    cJSON *cch = cJSON_GetObjectItem(root, "channel");
    cJSON *cmin = cJSON_GetObjectItem(root, "minutes");
    const char *ids = cJSON_IsString(cid) ? cid->valuestring : "";
    if (!ids[0] || !cJSON_IsArray(cmacs)) {
      ESP_LOGW(TAG, "capture cmd missing id or macs");
      cJSON_Delete(root);
      return;
    }
    int n = 0;
    cJSON *it;
    cJSON_ArrayForEach(it, cmacs) {
      if (n >= 8)
        break;
      if (!cJSON_IsString(it))
        continue;
      if (parse_mac(it->valuestring, g_cap_macs[n]) == 0)
        n++;
    }
    if (n == 0) {
      ESP_LOGW(TAG, "capture cmd: no valid macs");
      cJSON_Delete(root);
      return;
    }
    strlcpy(g_cap_id, ids, sizeof(g_cap_id));
    g_cap_nmacs = n;
    g_cap_channel = cJSON_IsNumber(cch) ? (uint8_t) cch->valueint : 6;
    g_cap_minutes = cJSON_IsNumber(cmin) ? (uint32_t) cmin->valueint : 15;
    g_cap_req = true;
    ESP_LOGI(TAG, "cmd: capture id=%s macs=%d ch%d %lumin", g_cap_id, n, g_cap_channel, (unsigned long) g_cap_minutes);
  } else if (strcmp(cs, "config") == 0) {
    g_config_req = true;
    ESP_LOGI(TAG, "cmd: config refresh");
  } else if (strcmp(cs, "cancel") == 0) {
    g_cancel_req = true;
    ESP_LOGI(TAG, "cmd: cancel");
  } else if (strcmp(cs, "reboot") == 0) {
    ESP_LOGW(TAG, "cmd: reboot");
    cJSON_Delete(root);
    vTaskDelay(pdMS_TO_TICKS(300));
    esp_restart();
  } else {
    ESP_LOGW(TAG, "unknown cmd '%s'", cs);
  }
  cJSON_Delete(root);
}

bool cmd_take_stay(uint32_t *minutes_out) {
  if (!g_stay_req)
    return false;
  g_stay_req = false;
  *minutes_out = g_stay_minutes;
  return true;
}

bool cmd_take_capture(char *id_out, int id_cap_len, uint8_t macs[][6], int *nmacs_out, uint8_t *channel_out, uint32_t *minutes_out) {
  if (!g_cap_req)
    return false;
  g_cap_req = false;
  strlcpy(id_out, g_cap_id, id_cap_len);
  memcpy(macs, g_cap_macs, sizeof(g_cap_macs));
  *nmacs_out = g_cap_nmacs;
  *channel_out = g_cap_channel;
  *minutes_out = g_cap_minutes;
  return true;
}

bool cmd_take_config_refresh(void) {
  if (!g_config_req)
    return false;
  g_config_req = false;
  return true;
}

bool cmd_take_cancel(void) {
  if (!g_cancel_req)
    return false;
  g_cancel_req = false;
  return true;
}

void cmd_set_stay_active(uint32_t remaining_s) {
  g_stay_remaining_s = remaining_s;
}

uint32_t cmd_stay_remaining_s(void) {
  return g_stay_remaining_s;
}
