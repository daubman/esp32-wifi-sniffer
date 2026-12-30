// dev-loop ota: once per uplink window, GET version.txt from the build host.
// if it differs from the baked-in FW_VERSION, pull firmware.bin with
// esp_https_ota and reboot into it. http on the flat lan is fine - no pii.
#include <string.h>
#include <stdlib.h>
#include "esp_http_client.h"
#include "esp_https_ota.h"
#include "esp_log.h"
#include "secrets.h"
#ifdef OTA_HOST
#include "version.h"

#ifndef FW_VERSION
#define FW_VERSION "dev"
#endif

// per-target ota streams: a c5 must never consume the s3 fleet image (wrong
// architecture = manual-reflash brick), and the s3 fleet must never see the
// c5 experiments. the s3 keeps the legacy filenames for fleet compatibility.
#if CONFIG_IDF_TARGET_ESP32C5
#define OTA_VERSION_FILE "version-c5.txt"
#define OTA_FIRMWARE_FILE "firmware-c5.bin"
#else
#define OTA_VERSION_FILE "version.txt"
#define OTA_FIRMWARE_FILE "firmware.bin"
#endif

static const char *TAG = "ota";

// check + update. returns true if an update was applied (caller should reboot).
bool ota_check_and_update(void) {
  char url[128];
  snprintf(url, sizeof(url), "http://%s:8088/%s", OTA_HOST, OTA_VERSION_FILE);
  esp_http_client_config_t vc = {.url = url, .timeout_ms = 4000};
  esp_http_client_handle_t h = esp_http_client_init(&vc);
  if (!h)
    return false;
  esp_err_t err = esp_http_client_open(h, 0);
  if (err != ESP_OK) {
    esp_http_client_cleanup(h);
    ESP_LOGW(TAG, "version fetch open failed: %s", esp_err_to_name(err));
    return false;
  }
  esp_http_client_fetch_headers(h);
  char vbuf[48] = {0};
  int rlen = esp_http_client_read(h, vbuf, sizeof(vbuf) - 1);
  esp_http_client_close(h);
  esp_http_client_cleanup(h);
  if (rlen <= 0)
    return false;
  // strip trailing whitespace/newline
  for (int i = rlen - 1; i >= 0; i--) {
    if (vbuf[i] == '\n' || vbuf[i] == '\r' || vbuf[i] == ' ')
      vbuf[i] = 0;
    else
      break;
  }
  // versions are yyyymmddhhmmss timestamps; only a strictly-newer publish is
  // an update. plain inequality flashes backwards over dev/test builds (a
  // desk-validated image self-reverted to the published build mid-validation)
  // and can downgrade-loop a fleet onto stale code. non-numeric versions
  // (dev) never self-update - flash those deliberately or stamp the build.
  long long published = atoll(vbuf);
  long long running = atoll(FW_VERSION);
  if (published == 0 || running == 0 || published <= running) {
    ESP_LOGI(TAG, "firmware current (%s vs published %s)", FW_VERSION, vbuf);
    return false;
  }
  ESP_LOGW(TAG, "update available: %s -> %s, downloading", FW_VERSION, vbuf);

  char fwurl[128];
  snprintf(fwurl, sizeof(fwurl), "http://%s:8088/%s", OTA_HOST, OTA_FIRMWARE_FILE);
  esp_http_client_config_t fc = {.url = fwurl, .timeout_ms = 15000, .keep_alive_enable = true};
  esp_https_ota_config_t oc = {
      .http_config = &fc,
  };
  esp_err_t ret = esp_https_ota(&oc);
  if (ret == ESP_OK) {
    ESP_LOGW(TAG, "ota success, rebooting");
    return true;
  }
  ESP_LOGE(TAG, "ota failed: %s", esp_err_to_name(ret));
  return false;
}
#endif  // OTA_HOST
