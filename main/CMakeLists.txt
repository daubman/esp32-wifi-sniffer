# c5 needs cjson/mqtt as managed components (removed from idf core in v6);
# older targets carry them built-in and resolve everything implicitly.
if(IDF_TARGET STREQUAL "esp32c5")
  set(target_reqs espressif__cjson espressif__mqtt)
else()
  set(target_reqs)
endif()
idf_component_register(SRCS "sniffer_main.c" "capture.c" "publish.c" "ota_update.c" "cmd.c" "httpserver.c" "blackbox.c"
                       INCLUDE_DIRS "."
                       REQUIRES ${target_reqs} esp_wifi esp_event esp_netif nvs_flash esp_http_client esp_http_server esp_https_ota app_update esp_timer spi_flash driver lwip heap freertos log)
