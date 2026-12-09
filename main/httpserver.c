#include "httpserver.h"
#include "cmd.h"
#include "capture.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include <stdio.h>
#include <string.h>

#ifdef __has_include
#if __has_include("version.h")
#include "version.h"
#endif
#endif
#ifndef FW_VERSION
#define FW_VERSION "dev"
#endif

const char *publish_device_name(void);

static const char *TAG = "httpd";
static httpd_handle_t g_srv = NULL;
static uint32_t g_epoch_seq = 0;
static uint32_t g_connfails = 0;
static uint32_t g_uplink_fails = 0;

void httpd_set_status(uint32_t epoch_seq, uint32_t connfails, uint32_t uplink_fails) {
  g_epoch_seq = epoch_seq;
  g_connfails = connfails;
  g_uplink_fails = uplink_fails;
}

static void fill_status(char *j, size_t cap) {
  wifi_ap_record_t ap;
  int rssi = 0;
  uint8_t ch = 0;
  if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
    rssi = ap.rssi;
    ch = ap.primary;
  }
  esp_netif_ip_info_t ip;
  ip.ip.addr = 0;
  esp_netif_t *netif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  if (netif)
    esp_netif_get_ip_info(netif, &ip);
  uint32_t up_s = (uint32_t) (esp_timer_get_time() / 1000000);
  snprintf(j, cap,
           "{\"dev\":\"%s\",\"fw\":\"%s\",\"up\":%lu,\"ip\":\"" IPSTR "\",\"rssi\":%d,\"ch\":%d,"
           "\"heap\":%lu,\"minheap\":%lu,\"epoch\":%lu,\"connfails\":%lu,\"uplinkfails\":%lu,"
           "\"stay_s\":%lu,\"capture_active\":%d,\"capture_frames\":%d,\"tracked\":%d}",
           publish_device_name(), FW_VERSION, (unsigned long) up_s,
           IP2STR(&ip.ip), rssi, ch,
           (unsigned long) esp_get_free_heap_size(), (unsigned long) esp_get_minimum_free_heap_size(),
           (unsigned long) g_epoch_seq, (unsigned long) g_connfails, (unsigned long) g_uplink_fails,
           (unsigned long) cmd_stay_remaining_s(),
           capture_mode_active() ? 1 : 0, capture_frame_count(), capture_tracked_count());
}

static esp_err_t health_handler(httpd_req_t *req) {
  char buf[128];
  snprintf(buf, sizeof(buf), "{\"ok\":true,\"dev\":\"%s\",\"fw\":\"%s\"}", publish_device_name(), FW_VERSION);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, buf, HTTPD_RESP_USE_STRLEN);
  return ESP_OK;
}

static esp_err_t status_handler(httpd_req_t *req) {
  char *j = malloc(1024);
  if (!j)
    return ESP_ERR_NO_MEM;
  fill_status(j, 1024);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, j, HTTPD_RESP_USE_STRLEN);
  free(j);
  return ESP_OK;
}

static esp_err_t cmd_handler(httpd_req_t *req) {
  char buf[512];
  int total = req->content_len;
  if (total >= (int) sizeof(buf))
    total = sizeof(buf) - 1;
  int got = 0;
  while (got < total) {
    int r = httpd_req_recv(req, buf + got, total - got);
    if (r <= 0)
      break;
    got += r;
  }
  buf[got] = 0;
  if (got > 0)
    cmd_handle(buf, got);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_sendstr(req, "{\"accepted\":true}");
  return ESP_OK;
}

void httpd_start_if_needed(void) {
  if (g_srv)
    return;
  httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
  cfg.max_uri_handlers = 6;
  cfg.lru_purge_enable = true;
  if (httpd_start(&g_srv, &cfg) != ESP_OK) {
    ESP_LOGW(TAG, "httpd_start failed");
    g_srv = NULL;
    return;
  }
  httpd_uri_t h = {.uri = "/health", .method = HTTP_GET, .handler = health_handler};
  httpd_register_uri_handler(g_srv, &h);
  httpd_uri_t s = {.uri = "/status", .method = HTTP_GET, .handler = status_handler};
  httpd_register_uri_handler(g_srv, &s);
  httpd_uri_t c = {.uri = "/cmd", .method = HTTP_POST, .handler = cmd_handler};
  httpd_register_uri_handler(g_srv, &c);
  ESP_LOGI(TAG, "http server up");
}

void httpd_stop_if_running(void) {
  if (g_srv) {
    httpd_stop(g_srv);
    g_srv = NULL;
  }
}
