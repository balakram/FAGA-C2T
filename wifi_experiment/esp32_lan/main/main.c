/* FAGA-C2T networked experiment -- ESP32 entry point (ESP-IDF v5.3).
 * Connects to Wi-Fi (station mode, power save OFF so that latency is not
 * inflated by modem sleep), then runs the device side of the protocol
 * against the LA given in menuconfig. Written December 2026. */
#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_chip_info.h"
#include "esp_idf_version.h"
#include "nvs_flash.h"
#include "sdkconfig.h"
#include "faga_client.h"

int64_t plat_now_us(void) { return esp_timer_get_time(); }
void plat_rand(uint8_t *b, size_t n) { esp_fill_random(b, n); }
void plat_yield(void) { vTaskDelay(1); }

static EventGroupHandle_t ev;
#define GOT_IP BIT0

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) esp_wifi_connect();
    else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        printf("INFO,wifi,disconnected,retrying\n");
        esp_wifi_connect();
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = (ip_event_got_ip_t *)data;
        printf("INFO,wifi,got_ip," IPSTR "\n", IP2STR(&e->ip_info.ip));
        xEventGroupSetBits(ev, GOT_IP);
    }
}

static void wifi_up(void)
{
    ev = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL));
    wifi_config_t wc = { 0 };
    strncpy((char *)wc.sta.ssid, CONFIG_FAGA_WIFI_SSID, sizeof wc.sta.ssid);
    strncpy((char *)wc.sta.password, CONFIG_FAGA_WIFI_PASSWORD, sizeof wc.sta.password);
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));
    xEventGroupWaitBits(ev, GOT_IP, pdFALSE, pdTRUE, portMAX_DELAY);
    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK)
        printf("INFO,wifi,channel=%d,rssi_dbm=%d,power_save=off\n", ap.primary, ap.rssi);
}

static void task(void *arg)
{
    (void)arg;
    esp_chip_info_t ci; esp_chip_info(&ci);
    printf("INFO,idf_version,%s\n", esp_get_idf_version());
    printf("INFO,chip,model=%d,cores=%d,revision=%d\n", ci.model, ci.cores, ci.revision);
    printf("INFO,cpu_mhz,%d\n", CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ);
    printf("INFO,heap_free_start_bytes,%u\n", (unsigned)esp_get_free_heap_size());
    faga_client_run(CONFIG_FAGA_LA_IP, CONFIG_FAGA_LA_PORT);
    printf("INFO,heap_free_end_bytes,%u\n", (unsigned)esp_get_free_heap_size());
    printf("INFO,heap_min_free_bytes,%u\n", (unsigned)esp_get_minimum_free_heap_size());
    printf("INFO,task_stack_high_water_bytes,%u\n", (unsigned)uxTaskGetStackHighWaterMark(NULL) * (unsigned)sizeof(StackType_t));
    vTaskDelete(NULL);
}

void app_main(void)
{
    esp_err_t r = nvs_flash_init();
    if (r == ESP_ERR_NVS_NO_FREE_PAGES || r == ESP_ERR_NVS_NEW_VERSION_FOUND) { nvs_flash_erase(); nvs_flash_init(); }
    vTaskDelay(pdMS_TO_TICKS(1000));
    wifi_up();
    xTaskCreatePinnedToCore(task, "faga", 16384, NULL, 5, NULL, 1);
}
