# cjson/mqtt left idf core in v6 and are managed components there. key on the
# idf version, not the target: the fleet toolchain is unified on v6 for BOTH
# targets (s3 and c5), so both need the managed requires. a hypothetical v5
# build still resolves them from core.
if(IDF_VERSION_MAJOR GREATER_EQUAL 6)
  set(target_reqs espressif__cjson espressif__mqtt)
else()
  set(target_reqs)
endif()
idf_component_register(SRCS "sniffer_main.c" "capture.c" "publish.c" "ota_update.c" "cmd.c" "httpserver.c" "blackbox.c"
                       INCLUDE_DIRS "."
                       REQUIRES ${target_reqs} esp_wifi esp_event esp_netif nvs_flash esp_http_client esp_http_server esp_https_ota app_update esp_timer spi_flash driver lwip heap freertos log)
