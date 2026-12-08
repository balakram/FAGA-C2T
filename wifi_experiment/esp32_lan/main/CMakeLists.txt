idf_component_register(SRCS "main.c" "faga_client.c" "faga_crypto.c"
                       INCLUDE_DIRS "."
                       REQUIRES mbedtls esp_timer esp_wifi esp_netif esp_event nvs_flash)
