// c5smoke - XIAO ESP32-C5 dual-band capability proof.
// verifies, in order, printing PASS/FAIL per line:
//   1. dual-band scan: hears beacons on both 2.4 and 5 GHz
//   2. STA association + DHCP on each configured SSID, reporting band/channel/rssi/time
//   3. promiscuous capture on one 2.4 GHz and one 5 GHz channel: nonzero frame counts
// loops the whole battery every 30 s so flaky behavior shows statistically.
#include <string.h>
#include <sys/time.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "nvs_flash.h"
#include "secrets_c5.h"

static const char *TAG = "c5smoke";
static volatile bool s_got_ip = false;
static volatile int s_disconn_reason = -1;
static volatile bool s_connected = false;
static int s_promis_count = 0;

static void on_wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data) {
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        wifi_event_sta_disconnected_t *d = data;
        s_disconn_reason = d->reason;
        s_connected = false;
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_CONNECTED) {
        s_connected = true;
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        s_got_ip = true;
    }
}

static void promis_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
    s_promis_count++;
}

static long now_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

static void do_scan(void) {
    wifi_scan_config_t sc = {
        .ssid = NULL, .bssid = NULL, .channel = 0,
        .show_hidden = true, .scan_type = WIFI_SCAN_TYPE_PASSIVE,
    };
    // passive scan is required for DFS channels on 5 GHz
    esp_wifi_scan_start(&sc, true);
    uint16_t n = 0;
    esp_wifi_scan_get_ap_num(&n);
    wifi_ap_record_t *aps = malloc(sizeof(wifi_ap_record_t) * n);
    uint16_t got = n;
    esp_wifi_scan_get_ap_records(&got, aps);
    int n24 = 0, n5 = 0;
    bool saw_iot24 = false, saw_c1 = false;
    int c1_5g_ch = 0;
    for (int i = 0; i < got; i++) {
        bool is5 = aps[i].primary > 14;
        if (is5) n5++; else n24++;
        if (!strcmp((char *)aps[i].ssid, "IoT24")) saw_iot24 = true;
        if (!strcmp((char *)aps[i].ssid, "C1EveryDay")) {
            saw_c1 = true;
            if (is5 && !c1_5g_ch) c1_5g_ch = aps[i].primary;
        }
    }
    printf("SMOKE scan: total=%d band24=%d band5=%d iot24=%s c1=%s c1_5g_ch=%d\n",
           got, n24, n5, saw_iot24 ? "yes" : "NO", saw_c1 ? "yes" : "NO", c1_5g_ch);
    printf("SMOKE scan-5ghz: %s\n", n5 > 0 ? "PASS" : "FAIL");
    for (int i = 0; i < got && i < 40; i++) {
        printf("  ap %-16s ch%-3d %s rssi=%d\n", aps[i].ssid, aps[i].primary,
               aps[i].primary > 14 ? "5g" : "24g", aps[i].rssi);
    }
    free(aps);
}

static bool try_connect(const char *ssid, const char *pass) {
    wifi_config_t c = {0};
    strlcpy((char *)c.sta.ssid, ssid, sizeof(c.sta.ssid));
    strlcpy((char *)c.sta.password, pass, sizeof(c.sta.password));
    c.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
    s_got_ip = false; s_disconn_reason = -1; s_connected = false;
    esp_wifi_disconnect();
    vTaskDelay(pdMS_TO_TICKS(200));
    esp_wifi_set_config(WIFI_IF_STA, &c);
    long t0 = now_ms();
    esp_wifi_connect();
    long deadline = t0 + 12000;
    while (now_ms() < deadline) {
        if (s_got_ip) break;
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    long dt = now_ms() - t0;
    if (s_got_ip) {
        wifi_ap_record_t ap;
        esp_wifi_sta_get_ap_info(&ap);
        printf("SMOKE connect %-12s: PASS band=%s ch=%d rssi=%d assoc+dhcp=%ldms\n",
               ssid, ap.primary > 14 ? "5g" : "24g", ap.primary, ap.rssi, dt);
        return true;
    }
    printf("SMOKE connect %-12s: FAIL reason=%d after %ldms\n", ssid, s_disconn_reason, dt);
    return false;
}

static void do_promis(int channel, const char *label) {
    esp_wifi_disconnect();
    vTaskDelay(pdMS_TO_TICKS(300));
    esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
    s_promis_count = 0;
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_promiscuous_rx_cb(promis_cb);
    vTaskDelay(pdMS_TO_TICKS(3000));
    esp_wifi_set_promiscuous(false);
    printf("SMOKE promis %-8s ch%-3d: %s frames=%d\n", label, channel,
           s_promis_count > 0 ? "PASS" : "FAIL", s_promis_count);
}

void app_main(void) {
    esp_err_t r = nvs_flash_init();
    if (r == ESP_ERR_NVS_NO_FREE_PAGES || r == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nvs_flash_init();
    }
    esp_netif_init();
    esp_event_loop_create_default();
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    esp_wifi_init(&cfg);
    esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_wifi_event, NULL);
    esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_wifi_event, NULL);
    esp_wifi_set_mode(WIFI_MODE_STA);
    esp_wifi_start();
    esp_err_t bm = esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
    esp_err_t ps = esp_wifi_set_ps(WIFI_PS_NONE);
    printf("SMOKE boot: band_mode rc=%s ps_none rc=%s\n", esp_err_to_name(bm), esp_err_to_name(ps));

    int iter = 0;
    while (1) {
        printf("=== smoke iteration %d ===\n", ++iter);
        bool c1pre = try_connect(C1_SSID, C1_PASS);
        bool iotpre = try_connect(IOT_SSID, IOT_PASS);
        do_scan();
        bool c1ok = try_connect(C1_SSID, C1_PASS);
        bool iotok = try_connect(IOT_SSID, IOT_PASS);
        printf("=== prescan-connect: c1=%s iot24=%s ===\n", c1pre ? "PASS" : "FAIL", iotpre ? "PASS" : "FAIL");
        // pick capture channels: ch1 for 2.4, and the C1EveryDay 5g channel if known, else 36
        do_promis(1, "2.4g");
        // re-scan quickly for the c1 5g channel: cheap approximation, use 36/40/44 sweep if unknown
        wifi_scan_config_t sc2 = {.channel = 0, .scan_type = WIFI_SCAN_TYPE_PASSIVE, .show_hidden = false};
        esp_wifi_scan_start(&sc2, true);
        uint16_t n = 0; esp_wifi_scan_get_ap_num(&n);
        wifi_ap_record_t aps[24]; uint16_t got = n > 24 ? 24 : n;
        esp_wifi_scan_get_ap_records(&got, aps);
        int ch5 = 0;
        for (int i = 0; i < got; i++)
            if (!strcmp((char *)aps[i].ssid, "C1EveryDay") && aps[i].primary > 14) { ch5 = aps[i].primary; break; }
        if (!ch5) for (int i = 0; i < got; i++) if (aps[i].primary > 14) { ch5 = aps[i].primary; break; }
        if (!ch5) ch5 = 36;
        do_promis(ch5, "5g");
        printf("=== iteration %d done: c1=%s iot24=%s ===\n", iter,
               c1ok ? "PASS" : "FAIL", iotok ? "PASS" : "FAIL");
        vTaskDelay(pdMS_TO_TICKS(15000));
    }
}
