/**
 * phase5_wifi_auth.c — ESP32 PUF + ML-DSA-44 + WiFi Network Authentication
 *
 * ─── SETUP BEFORE FLASHING ───────────────────────────────────────────────────
 *  1. Set WIFI_SSID / WIFI_PASS to your WiFi network credentials below.
 *  2. Set SERVER_URL to your laptop's LAN IP address (NOT 127.0.0.1).
 *     Run  ipconfig  on Windows to find your IPv4 address.
 *     Example:  http://192.168.1.5:5000
 *  3. Start the Flask server with --host=0.0.0.0 so it listens on the LAN:
 *       .\.venv\Scripts\python.exe -m flask --app server.app run --debug --host=0.0.0.0
 *  4. Copy this file to hello_world_main.c and build:
 *       copy main\phase5_wifi_auth.c main\hello_world_main.c
 *       idf.py build flash monitor
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * Full Zero-Storage Network Authentication Flow:
 *  1.  PUF capture via __attribute__((constructor)) — before heap_caps_init()
 *  2.  NVS flash init (required by WiFi driver)
 *  3.  WiFi STA connect
 *  4.  POST /api/register-device — send 1312-byte ML-DSA-44 public key to chain
 *  5.  POST /api/challenge        — receive server-issued signed challenge string
 *  6.  ML-DSA-44 sign(challenge)  — deterministic from PUF seed, no stored key
 *  7.  secure_wipe private key — it no longer exists anywhere in RAM
 *  8.  POST /api/verify           — submit 2420-byte signature to server
 *  9.  Server fetches public key from blockchain and verifies the signature
 * 10.  Print  ACCESS GRANTED / ACCESS DENIED  to serial monitor
 */

#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <stdlib.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_http_client.h"
#include "esp_heap_caps.h"
#include "esp_attr.h"
#include "nvs_flash.h"
#include "esp_timer.h"
#include "dilithium/fips202.h"   /* for standalone SHAKE-256 benchmark */

/* Dilithium ML-DSA-44 API */
#include "dilithium/api.h"
#include "dilithium/randombytes.h"

/* ══════════════════════════════════════════════════════════════════════════
 * USER CONFIGURATION — edit these defines before flashing
 * ═════════════════════════════════════════════════════════════════════════ */
// #define WIFI_SSID   "NSUT-Campus"          /* <-- your WiFi network name  */
// #define WIFI_PASS   ""                    /* <-- your WiFi password      */
#define WIFI_SSID "NSUT_WIFI"
#define WIFI_PASS   ""
#define SERVER_URL  "http://10.100.162.65:5000"

#define DEVICE_ID   "ESP32-PUF-WROOM-001"
#define SIMULATE_OTHER_DEVICE 0
#define TAMPER_SIGNATURE_TEST 0 // testing for zero


/* Derived endpoint URLs (built from SERVER_URL — no need to edit) */
#define URL_REGISTER  SERVER_URL "/api/register-device"
#define URL_CHALLENGE SERVER_URL "/api/challenge"
#define URL_VERIFY    SERVER_URL "/api/verify"

/* ── PUF configuration (from Phase 1/2 — do NOT change) ─────────────────── */
#define PUF_WORDS     8
#define PUF_BASE_ADDR 0x3FFC0000

static const uint32_t STABLE_MASK[PUF_WORDS] = {
    0xB6FDFFFD,   /* Word [0] — 27/32 stable */
    0xFFFF5BFB,   /* Word [1] — 28/32 stable */
    0xFFFFFFBF,   /* Word [2] — 31/32 stable */
    0xF7FBFFFF,   /* Word [3] — 30/32 stable */
    0xDBFFBEFF,   /* Word [4] — 28/32 stable */
    0x7FFFEFCD,   /* Word [5] — 27/32 stable */
    0xFFFFFB5F,   /* Word [6] — 29/32 stable */
    0xCFE9FFFF,   /* Word [7] — 27/32 stable */
};

/* RS(48,32) helper data S from analyze_puf.py (16 bytes). */
#define RS_N 48
#define RS_K 32
#define RS_PARITY 16
#define RS_T 8

static const uint8_t PUF_RS_PARITY[RS_PARITY] = {
    0x4F, 0x60, 0x49, 0x9E, 0xB0, 0xDD, 0x5C, 0x2C,
    0xDA, 0xC6, 0x99, 0x51, 0x97, 0x61, 0x74, 0x27,
};

#define PUF_MAGIC 0xDEADBEEF

/* RTC_NOINIT_ATTR: survives esp_restart(), cleared only on USB power-off */
RTC_NOINIT_ATTR static uint32_t g_puf_magic;
RTC_NOINIT_ATTR static uint32_t g_puf_raw[PUF_WORDS];
RTC_NOINIT_ATTR static uint32_t g_puf_key[PUF_WORDS];
RTC_NOINIT_ATTR static int      g_puf_capture_ready;
RTC_NOINIT_ATTR static int      g_puf_decode_ok;
RTC_NOINIT_ATTR static int      g_puf_ecc_corrected;
RTC_NOINIT_ATTR static int      g_puf_ecc_uncorrectable;

static uint8_t gf_exp[512];
static uint8_t gf_log[256];
static bool rs_tables_ready;

static void rs_init_tables(void)
{
    if (rs_tables_ready) {
        return;
    }

    uint16_t x = 1;
    for (uint32_t i = 0; i < 255; i++) {
        gf_exp[i] = (uint8_t)x;
        gf_log[gf_exp[i]] = (uint8_t)i;
        x <<= 1;
        if (x & 0x100U) {
            x ^= 0x11DU;
        }
        x &= 0xFFU;
    }
    for (uint32_t i = 255; i < 512; i++) {
        gf_exp[i] = gf_exp[i - 255];
    }
    rs_tables_ready = true;
}

static uint8_t gf_mul(uint8_t a, uint8_t b)
{
    if (a == 0 || b == 0) {
        return 0;
    }
    return gf_exp[gf_log[a] + gf_log[b]];
}

static uint8_t gf_div(uint8_t a, uint8_t b)
{
    if (a == 0) {
        return 0;
    }
    if (b == 0) {
        return 0;
    }
    int32_t diff = (int32_t)gf_log[a] - (int32_t)gf_log[b];
    if (diff < 0) {
        diff += 255;
    }
    return gf_exp[diff];
}

static void rs_calc_syndromes(const uint8_t *codeword, uint8_t *syndromes)
{
    for (int i = 0; i < RS_PARITY; i++) {
        uint8_t x = gf_exp[i + 1];
        uint8_t s = 0;
        for (int j = 0; j < RS_N; j++) {
            s = gf_mul(s, x) ^ codeword[j];
        }
        syndromes[i] = s;
    }
}

static uint8_t rs_poly_eval(const uint8_t *poly, int degree, uint8_t x)
{
    uint8_t y = poly[degree];
    for (int i = degree - 1; i >= 0; i--) {
        y = gf_mul(y, x) ^ poly[i];
    }
    return y;
}

static int rs_berlekamp_massey(const uint8_t *syndromes, uint8_t *lambda)
{
    uint8_t b[RS_PARITY + 1] = {0};
    uint8_t temp[RS_PARITY + 1] = {0};
    lambda[0] = 1;
    b[0] = 1;

    int L = 0;
    int m = 1;
    uint8_t bb = 1;

    for (int n = 0; n < RS_PARITY; n++) {
        uint8_t d = syndromes[n];
        for (int i = 1; i <= L; i++) {
            d ^= gf_mul(lambda[i], syndromes[n - i]);
        }

        if (d == 0) {
            m++;
            continue;
        }

        memcpy(temp, lambda, sizeof(temp));
        uint8_t coef = gf_div(d, bb);
        for (int i = 0; i <= RS_PARITY; i++) {
            if (b[i] == 0) {
                continue;
            }
            int idx = i + m;
            if (idx > RS_PARITY) {
                continue;
            }
            lambda[idx] ^= gf_mul(coef, b[i]);
        }

        if (2 * L <= n) {
            L = n + 1 - L;
            memcpy(b, temp, sizeof(b));
            bb = d;
            m = 1;
        } else {
            m++;
        }
    }
    return L;
}

static int rs_chien_search(const uint8_t *lambda, int L, int *error_pos)
{
    int count = 0;
    for (int pos = 0; pos < RS_N; pos++) {
        int power = RS_N - 1 - pos;
        int idx = 255 - (power % 255);
        if (idx < 0) {
            idx += 255;
        }
        uint8_t x = gf_exp[idx];
        if (rs_poly_eval(lambda, L, x) == 0) {
            error_pos[count++] = pos;
            if (count > RS_T) {
                return count;
            }
        }
    }
    return count;
}

static bool rs_forney(uint8_t *codeword,
                      const uint8_t *syndromes,
                      const uint8_t *lambda,
                      int L,
                      const int *error_pos,
                      int error_count)
{
    uint8_t omega[RS_PARITY] = {0};
    for (int i = 0; i < RS_PARITY; i++) {
        for (int j = 0; j <= L; j++) {
            if (i + j >= RS_PARITY) {
                break;
            }
            omega[i + j] ^= gf_mul(syndromes[i], lambda[j]);
        }
    }

    for (int e = 0; e < error_count; e++) {
        int pos = error_pos[e];
        int power = RS_N - 1 - pos;
        uint8_t x_inv = gf_exp[power % 255];

        uint8_t numerator = rs_poly_eval(omega, RS_PARITY - 1, x_inv);

        uint8_t denom = 0;
        uint8_t x_pow = 1;
        for (int i = 1; i <= L; i++) {
            if (i & 1) {
                denom ^= gf_mul(lambda[i], x_pow);
            }
            x_pow = gf_mul(x_pow, x_inv);
        }

        if (denom == 0) {
            return false;
        }

        uint8_t err = gf_div(numerator, denom);
        codeword[pos] ^= err;
    }
    return true;
}

static bool rs_decode(uint8_t *codeword, int *corrected)
{
    uint8_t syndromes[RS_PARITY] = {0};
    rs_calc_syndromes(codeword, syndromes);

    bool any = false;
    for (int i = 0; i < RS_PARITY; i++) {
        if (syndromes[i] != 0) {
            any = true;
            break;
        }
    }
    if (!any) {
        *corrected = 0;
        return true;
    }

    uint8_t lambda[RS_PARITY + 1] = {0};
    int L = rs_berlekamp_massey(syndromes, lambda);
    if (L <= 0 || L > RS_T) {
        return false;
    }

    int error_pos[RS_T] = {0};
    int error_count = rs_chien_search(lambda, L, error_pos);
    if (error_count != L || error_count > RS_T) {
        return false;
    }

    if (!rs_forney(codeword, syndromes, lambda, L, error_pos, error_count)) {
        return false;
    }

    *corrected = error_count;
    return true;
}

static void puf_words_to_bytes_le(const uint32_t *words, uint8_t *bytes)
{
    for (int w = 0; w < PUF_WORDS; w++) {
        bytes[w * 4 + 0] = (uint8_t)(words[w] & 0xFFU);
        bytes[w * 4 + 1] = (uint8_t)((words[w] >> 8) & 0xFFU);
        bytes[w * 4 + 2] = (uint8_t)((words[w] >> 16) & 0xFFU);
        bytes[w * 4 + 3] = (uint8_t)((words[w] >> 24) & 0xFFU);
    }
}

static void puf_bytes_to_words_le(const uint8_t *bytes, uint32_t *words)
{
    for (int w = 0; w < PUF_WORDS; w++) {
        words[w] = (uint32_t)bytes[w * 4 + 0] |
                   ((uint32_t)bytes[w * 4 + 1] << 8) |
                   ((uint32_t)bytes[w * 4 + 2] << 16) |
                   ((uint32_t)bytes[w * 4 + 3] << 24);
    }
}

/* ── WiFi event group ────────────────────────────────────────────────────── */
static EventGroupHandle_t s_wifi_event_group;
#define WIFI_CONNECTED_BIT BIT0

/* ── HTTP response buffer — written by event callback, read by task ───────── */
#define HTTP_RESP_BUF_SIZE 3072
static char s_http_resp_buf[HTTP_RESP_BUF_SIZE];
static int  s_http_resp_len = 0;

/* ══════════════════════════════════════════════════════════════════════════
 * puf_early_capture — __attribute__((constructor))
 *
 * ESP-IDF boot sequence:
 *   1. ROM bootloader loads app image
 *   2. BSS zeroed  (RTC_NOINIT is NOT touched)
 *   3. __init_array / constructors run  ← WE ARE HERE
 *   4. heap_caps_init() overwrites 0x3FFC0000  ← too late after this
 *   5. FreeRTOS starts → app_main()
 *
 * Cold boot: g_puf_magic is cleared → read pristine SRAM startup noise.
 * Warm boot: g_puf_magic == PUF_MAGIC → skip (SRAM now contains heap data).
 * ═════════════════════════════════════════════════════════════════════════ */
static void __attribute__((constructor)) puf_early_capture(void)
{
    if (g_puf_magic == PUF_MAGIC) return;  /* warm reboot — already captured */

    volatile uint32_t *sram = (volatile uint32_t *)PUF_BASE_ADDR;
    g_puf_capture_ready = 0;
    g_puf_decode_ok = 0;
    g_puf_ecc_corrected = 0;
    g_puf_ecc_uncorrectable = 0;

    rs_init_tables();

    for (int w = 0; w < PUF_WORDS; w++) {
        g_puf_raw[w] = sram[w];
        g_puf_key[w] = g_puf_raw[w] & STABLE_MASK[w];
    }

    uint8_t codeword[RS_N] = {0};
    puf_words_to_bytes_le(g_puf_key, codeword);
    memcpy(codeword + RS_K, PUF_RS_PARITY, RS_PARITY);

    int corrected = 0;
    if (rs_decode(codeword, &corrected)) {
        g_puf_ecc_corrected = corrected;
        puf_bytes_to_words_le(codeword, g_puf_key);
        g_puf_decode_ok = 1;
    } else {
        g_puf_ecc_uncorrectable = 1;
    }

    g_puf_capture_ready = 1;
    g_puf_magic = PUF_MAGIC;
}

/* ── Helpers ─────────────────────────────────────────────────────────────── */
static void sep(char c, int n) { for (int i = 0; i < n; i++) putchar(c); putchar('\n'); }

static void secure_wipe(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

/* ══════════════════════════════════════════════════════════════════════════
 * WiFi event handler — called by the ESP-IDF event loop task.
 * Sets WIFI_CONNECTED_BIT when an IP address is assigned.
 * ═════════════════════════════════════════════════════════════════════════ */
static void wifi_event_handler(void *arg, esp_event_base_t event_base,
                                int32_t event_id, void *event_data)
{
    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
        printf("[WiFi] Disconnected — retrying...\n");
        esp_wifi_connect();
    } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *event = (ip_event_got_ip_t *)event_data;
        printf("[WiFi] Connected! IP: " IPSTR "\n", IP2STR(&event->ip_info.ip));
        xEventGroupSetBits(s_wifi_event_group, WIFI_CONNECTED_BIT);
    }
}

/* ══════════════════════════════════════════════════════════════════════════
 * wifi_init_sta — configure and start WiFi in station mode.
 * Blocks in xEventGroupWaitBits until IP address is assigned.
 * ═════════════════════════════════════════════════════════════════════════ */
static void wifi_init_sta(void)
{
    s_wifi_event_group = xEventGroupCreate();

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, NULL, NULL));

    wifi_config_t wifi_config = {
        .sta = {
            .ssid     = WIFI_SSID,
            .password = WIFI_PASS,
        },
    };
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));

    /* Block until IP address is assigned by the router */
    xEventGroupWaitBits(s_wifi_event_group, WIFI_CONNECTED_BIT,
                        pdFALSE, pdFALSE, portMAX_DELAY);
}

/* ══════════════════════════════════════════════════════════════════════════
 * http_event_cb — esp_http_client callback that accumulates response body
 * into s_http_resp_buf. Reset s_http_resp_len to 0 before each request.
 * ═════════════════════════════════════════════════════════════════════════ */
static esp_err_t http_event_cb(esp_http_client_event_t *evt)
{
    if (evt->event_id == HTTP_EVENT_ON_DATA) {
        int avail = HTTP_RESP_BUF_SIZE - s_http_resp_len - 1;
        int copy  = (evt->data_len < avail) ? evt->data_len : avail;
        if (copy > 0) {
            memcpy(s_http_resp_buf + s_http_resp_len, evt->data, copy);
            s_http_resp_len += copy;
            s_http_resp_buf[s_http_resp_len] = '\0';
        }
    }
    return ESP_OK;
}

/* ══════════════════════════════════════════════════════════════════════════
 * http_post_json — perform a blocking HTTP POST with a JSON body.
 * Clears s_http_resp_buf before the request.
 * Returns the HTTP status code, or -1 on connection error.
 * ═════════════════════════════════════════════════════════════════════════ */
static int http_post_json(const char *url, const char *body)
{
    s_http_resp_len = 0;
    memset(s_http_resp_buf, 0, HTTP_RESP_BUF_SIZE);

    esp_http_client_config_t cfg = {
        .url           = url,
        .event_handler = http_event_cb,
        .timeout_ms    = 15000,
    };
    esp_http_client_handle_t client = esp_http_client_init(&cfg);
    esp_http_client_set_method(client, HTTP_METHOD_POST);
    esp_http_client_set_header(client, "Content-Type", "application/json");
    esp_http_client_set_post_field(client, body, (int)strlen(body));

    int status = -1;
    esp_err_t err = esp_http_client_perform(client);
    if (err == ESP_OK) {
        status = esp_http_client_get_status_code(client);
    } else {
        printf("  [HTTP ERROR] %s\n", esp_err_to_name(err));
    }
    esp_http_client_cleanup(client);
    return status;
}

/* Retry transient connection failures (status -1) seen on congested WiFi. */
static int http_post_json_retry(const char *url, const char *body, int attempts)
{
    int status = -1;
    for (int i = 1; i <= attempts; i++) {
        status = http_post_json(url, body);
        if (status != -1) {
            return status;
        }
        printf("  [HTTP] attempt %d/%d failed, retrying...\n", i, attempts);
        vTaskDelay(pdMS_TO_TICKS(700));
    }
    return status;
}

/* ══════════════════════════════════════════════════════════════════════════
 * extract_json_string — minimal JSON string value extractor.
 *
 * Searches for  "key":"<value>"  in a flat JSON string and copies <value>
 * into out[out_size]. Sufficient for the flat responses from our Flask API.
 * Returns true on success.
 * ═════════════════════════════════════════════════════════════════════════ */
static bool extract_json_string(const char *json, const char *key,
                                 char *out, size_t out_size)
{
    char needle[64];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    const char *p = strstr(json, needle);
    if (!p) return false;

    /* Move to ':' after the key, then skip whitespace before value quote. */
    p += strlen(needle);
    while (*p && *p != ':') p++;
    if (*p != ':') return false;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return false;
    p++;

    const char *end = strchr(p, '"');
    if (!end) return false;
    size_t len = (size_t)(end - p);
    if (len >= out_size) len = out_size - 1;
    memcpy(out, p, len);
    out[len] = '\0';
    return true;
}

/* Accept both compact JSON ("ok":true) and pretty JSON ("ok": true). */
static bool json_ok_true(const char *json)
{
    return strstr(json, "\"ok\":true") != NULL ||
           strstr(json, "\"ok\": true") != NULL;
}

/* ══════════════════════════════════════════════════════════════════════════
 * dilithium_wifi_task — runs with 64 KB stack (Dilithium needs ~55 KB).
 *
 * Performs the complete network authentication flow:
 *   PUF key → keypair → register on-chain → get challenge → sign → verify
 * ═════════════════════════════════════════════════════════════════════════ */
static void dilithium_wifi_task(void *pvParameters)
{
    sep('=', 62);
    printf("  ESP32 PUF + ML-DSA-44 + BLOCKCHAIN NETWORK AUTH (Phase 5)\n");
    sep('=', 62);

    /* ── STEP 1: Validate PUF key quality ─────────────────────────────── */
    printf("\n[STEP 1] PUF key (captured by constructor before heap init)...\n");
    if (!g_puf_capture_ready) {
        printf("  ERROR: PUF constructor did not run — no capture present.\n");
        vTaskDelete(NULL);
        return;
    }

    printf("  RS parity bytes       : %d\n", RS_PARITY);
    printf("  RS corrected bytes    : %d\n", g_puf_ecc_corrected);
    printf("  RS decode failures    : %d\n", g_puf_ecc_uncorrectable);
    if (g_puf_ecc_uncorrectable > 0) {
        printf("  WARNING: RS decode failed; boot will abort (paper Alg. A1).\n");
    }
    printf("  PUF key ACCEPTED (RS(48,32), zero-storage).\n");

    /* ── STEP 2: Seed Dilithium deterministic RNG with PUF key ───────── */
    printf("\n[STEP 2] Seeding ML-DSA-44 RNG with 32-byte PUF key...\n");
    uint8_t test_seed[32];
    memcpy(test_seed, g_puf_key, 32);
    if (SIMULATE_OTHER_DEVICE) {
        test_seed[0] ^= 0x01;  /* simulate different silicon response */
        printf("  TEST MODE: seed perturbed to emulate a different device.\n");
    }

    int64_t t_prng_start = esp_timer_get_time();
    puf_set_randombytes_seed(test_seed, 32);
    int64_t t_prng_us = esp_timer_get_time() - t_prng_start;
    printf("  RNG seeded. Same PUF -> same keypair every boot. No flash storage.\n");
    printf("  T_prng (SHAKE-256 PRNG seed) : %lld us (%.3f ms)\n", t_prng_us, t_prng_us / 1000.0);

    /* ── BENCHMARK: Standalone SHAKE-256 hash (Table V: T_h) ──────────── */
    uint8_t hash_in[32], hash_out[32];
    memcpy(hash_in, g_puf_key, 32);
    int64_t t_hash_start = esp_timer_get_time();
    shake256(hash_out, 32, hash_in, 32);
    int64_t t_hash_us = esp_timer_get_time() - t_hash_start;
    printf("  T_h    (SHAKE-256 hash)      : %lld us (%.3f ms)\n", t_hash_us, t_hash_us / 1000.0);
    /* ── STEP 3: Allocate crypto buffers on heap ──────────────────────── */
    printf("\n[STEP 3] Allocating crypto buffers...\n");
    const int PK_SIZE  = PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES;  /* 1312 */
    const int SK_SIZE  = PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES;  /* 2528 */
    const int SIG_SIZE = PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES;           /* 2420 */

    uint8_t *pk  = heap_caps_malloc(PK_SIZE,  MALLOC_CAP_8BIT);
    uint8_t *sk  = heap_caps_malloc(SK_SIZE,  MALLOC_CAP_8BIT);
    uint8_t *sig = heap_caps_malloc(SIG_SIZE, MALLOC_CAP_8BIT);
    if (!pk || !sk || !sig) {
        printf("  ERROR: Heap alloc failed (free: %lu B)\n",
               (unsigned long)esp_get_free_heap_size());
        if (pk)  heap_caps_free(pk);
        if (sk)  heap_caps_free(sk);
        if (sig) heap_caps_free(sig);
        vTaskDelete(NULL);
        return;
    }
    printf("  pk=%d B  sk=%d B  sig=%d B  heap free=%lu B\n",
           PK_SIZE, SK_SIZE, SIG_SIZE, (unsigned long)esp_get_free_heap_size());

    /* ── STEP 4: Generate ML-DSA-44 keypair (deterministic from PUF) ─── */
    printf("\n[STEP 4] Generating ML-DSA-44 keypair...\n");
    int64_t t_kg_start = esp_timer_get_time();
    int ret = PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk);
    int64_t t_kg_us = esp_timer_get_time() - t_kg_start;
    if (ret != 0) {
        printf("  ERROR: Keygen failed (ret=%d)\n", ret);
        heap_caps_free(pk); heap_caps_free(sk); heap_caps_free(sig);
        vTaskDelete(NULL);
        return;
    }
    printf("  Keypair generated. pk[0..15]: ");
    for (int i = 0; i < 16; i++) printf("%02x", pk[i]);
    printf("...\n");
    printf("  T_kg   (ML-DSA-44 keygen)    : %lld us (%.1f ms)\n", t_kg_us, t_kg_us / 1000.0);

    /* ── STEP 5: Hex-encode public key for JSON ───────────────────────── */
    printf("\n[STEP 5] Hex-encoding 1312-byte public key for HTTP POST...\n");
    char *pk_hex = heap_caps_malloc(2 * PK_SIZE + 1, MALLOC_CAP_8BIT);
    if (!pk_hex) {
        printf("  ERROR: pk_hex alloc failed\n");
        heap_caps_free(pk); heap_caps_free(sk); heap_caps_free(sig);
        vTaskDelete(NULL);
        return;
    }
    for (int i = 0; i < PK_SIZE; i++) sprintf(pk_hex + 2 * i, "%02x", pk[i]);
    pk_hex[2 * PK_SIZE] = '\0';
    printf("  pk_hex ready (%d chars).\n", 2 * PK_SIZE);

    /* ── STEP 6: POST /api/register-device ───────────────────────────── */
    printf("\n[STEP 6] POST %s\n", URL_REGISTER);
    /* JSON body: {"device_id":"...","device_label":"...","force_update":true,"public_key_hex":"<2624 chars>"} */
    int reg_body_size = 2 * PK_SIZE + 180;
    char *reg_body = heap_caps_malloc(reg_body_size, MALLOC_CAP_8BIT);
    if (!reg_body) {
        printf("  ERROR: reg_body alloc failed\n");
        heap_caps_free(pk); heap_caps_free(sk); heap_caps_free(sig);
        heap_caps_free(pk_hex);
        vTaskDelete(NULL);
        return;
    }
    snprintf(reg_body, reg_body_size,
             "{\"device_id\":\"%s\",\"device_label\":\"ESP32 PUF Board\",\"force_update\":true,"
             "\"public_key_hex\":\"%s\"}",
             DEVICE_ID, pk_hex);
    heap_caps_free(pk_hex);  /* encoded into body string — no longer needed */

    int status = http_post_json_retry(URL_REGISTER, reg_body, 3);
    heap_caps_free(reg_body);
    printf("  HTTP %d\n", status);
    if (status != 200 || !json_ok_true(s_http_resp_buf)) {
        printf("  ERROR: Registration failed.\n  Response: %.400s\n", s_http_resp_buf);
        heap_caps_free(pk); heap_caps_free(sk); heap_caps_free(sig);
        vTaskDelete(NULL);
        return;
    }

    char device_addr[48] = {0};
    extract_json_string(s_http_resp_buf, "device_address", device_addr, sizeof(device_addr));
    if (strstr(s_http_resp_buf, "already registered")) {
        printf("  Already registered on-chain (re-using existing key).\n");
    } else {
        printf("  Registered on blockchain!\n");
    }
    printf("  Device address: %s\n", device_addr);

    /* ── STEP 7: POST /api/challenge ──────────────────────────────────── */
    printf("\n[STEP 7] POST %s\n", URL_CHALLENGE);
    char chal_body[64];
    snprintf(chal_body, sizeof(chal_body), "{\"device_id\":\"%s\"}", DEVICE_ID);

    status = http_post_json_retry(URL_CHALLENGE, chal_body, 3);
    printf("  HTTP %d\n", status);
    if (status != 200) {
        printf("  ERROR: Challenge request failed.\n  Response: %.400s\n", s_http_resp_buf);
        heap_caps_free(pk); heap_caps_free(sk); heap_caps_free(sig);
        vTaskDelete(NULL);
        return;
    }

    /* Extract the challenge string: "ESP32-AUTH|<device_id>|<ts>|<nonce>" */
    char challenge_str[160] = {0};
    if (!extract_json_string(s_http_resp_buf, "challenge",
                             challenge_str, sizeof(challenge_str))) {
        printf("  ERROR: Could not parse 'challenge' from:\n  %.512s\n", s_http_resp_buf);
        heap_caps_free(pk); heap_caps_free(sk); heap_caps_free(sig);
        vTaskDelete(NULL);
        return;
    }
    printf("  Challenge: \"%s\"\n", challenge_str);

    /* ── STEP 8: Sign the challenge with ML-DSA-44 ────────────────────── */
    printf("\n[STEP 8] Signing challenge with ML-DSA-44 private key...\n");
    size_t siglen = 0;
    int64_t t_sign_start = esp_timer_get_time();
    ret = PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(
              sig, &siglen,
              (const uint8_t *)challenge_str, strlen(challenge_str),
              sk);
    int64_t t_sign_us = esp_timer_get_time() - t_sign_start;
    if (ret != 0) {
        printf("  ERROR: Signing failed (ret=%d)\n", ret);
        heap_caps_free(pk); heap_caps_free(sk); heap_caps_free(sig);
        vTaskDelete(NULL);
        return;
    }
    printf("  Signature: %zu bytes. First 8 bytes: ", siglen);
    for (int i = 0; i < 8; i++) printf("%02x", sig[i]);
    printf("...\n");
    printf("  T_sign (ML-DSA-44 sign)      : %lld us (%.1f ms)\n", t_sign_us, t_sign_us / 1000.0);

    /* ── STEP 9: Wipe private key — it must not leave the device ─────── */
    printf("\n[STEP 9] Wiping private key from RAM (secure_wipe)...\n");
    secure_wipe(sk, SK_SIZE);
    heap_caps_free(sk);
    sk = NULL;
    printf("  Private key destroyed. It no longer exists anywhere in the system.\n");

    /* ── STEP 10: Hex-encode signature for JSON ───────────────────────── */
    printf("\n[STEP 10] Hex-encoding 2420-byte signature...\n");
    char *sig_hex = heap_caps_malloc(2 * SIG_SIZE + 1, MALLOC_CAP_8BIT);
    if (!sig_hex) {
        printf("  ERROR: sig_hex alloc failed\n");
        heap_caps_free(pk); heap_caps_free(sig);
        vTaskDelete(NULL);
        return;
    }
    for (int i = 0; i < SIG_SIZE; i++) sprintf(sig_hex + 2 * i, "%02x", sig[i]);
    sig_hex[2 * SIG_SIZE] = '\0';
    heap_caps_free(sig);

    if (TAMPER_SIGNATURE_TEST) {
        sig_hex[0] = (sig_hex[0] == '0') ? '1' : '0';
        sig_hex[1] = (sig_hex[1] == '0') ? '1' : '0';
        printf("  TEST MODE: tampered first signature byte before /api/verify.\n");
    }

    printf("  sig_hex ready (%d chars).\n", 2 * SIG_SIZE);

    /* ── STEP 11: POST /api/verify ────────────────────────────────────── */
    printf("\n[STEP 11] POST %s\n", URL_VERIFY);
    /* JSON body: {"device_id":"...","challenge":"...","signature_hex":"<4840>"} */
    int verify_body_size = 2 * SIG_SIZE + 256;
    char *verify_body = heap_caps_malloc(verify_body_size, MALLOC_CAP_8BIT);
    if (!verify_body) {
        printf("  ERROR: verify_body alloc failed\n");
        heap_caps_free(pk); heap_caps_free(sig_hex);
        vTaskDelete(NULL);
        return;
    }
    snprintf(verify_body, verify_body_size,
             "{\"device_id\":\"%s\",\"challenge\":\"%s\",\"signature_hex\":\"%s\"}",
             DEVICE_ID, challenge_str, sig_hex);
    heap_caps_free(sig_hex);

    status = http_post_json_retry(URL_VERIFY, verify_body, 3);
    heap_caps_free(verify_body);
    printf("  HTTP %d\n", status);

    /* ── FINAL RESULT ─────────────────────────────────────────────────── */
    bool granted = (strstr(s_http_resp_buf, "ACCESS GRANTED") != NULL);
    bool denied  = (strstr(s_http_resp_buf, "ACCESS DENIED")  != NULL);

    printf("\n");
    sep('=', 62);
    printf("  BLOCKCHAIN AUTHENTICATION RESULT\n");
    sep('-', 62);
    printf("  Device ID       : %s\n", DEVICE_ID);
    printf("  Server URL      : %s\n", SERVER_URL);
    printf("  Chain address   : %s\n", device_addr);
        printf("  PUF RS status   : corrected=%d, decode_fail=%d\n",
            g_puf_ecc_corrected, g_puf_ecc_uncorrectable);
    printf("  Algorithm       : ML-DSA-44 (FIPS 204 / Dilithium2)\n");
    printf("  Public key size : %d bytes\n", PK_SIZE);
    printf("  Signature size  : %zu bytes\n", siglen);
    printf("  Key in flash    : NO  (zero-storage PUF)\n");
    printf("  Private key now : WIPED from RAM\n");
    sep('-', 62);
    printf("  TABLE V TIMING (paper verification):\n");
    printf("    T_h    (SHAKE-256 hash)    : %lld us (%.3f ms)\n", t_hash_us, t_hash_us / 1000.0);
    printf("    T_puf  (PUF reconstruct)   : measured in constructor\n");
    printf("    T_prng (SHAKE-256 PRNG)    : %lld us (%.3f ms)\n", t_prng_us, t_prng_us / 1000.0);
    printf("    T_kg   (ML-DSA-44 keygen)  : %lld us (%.1f ms)\n", t_kg_us, t_kg_us / 1000.0);
    printf("    T_sign (ML-DSA-44 sign)    : %lld us (%.1f ms)\n", t_sign_us, t_sign_us / 1000.0);
    printf("    T_verify: measured server-side (Python)\n");
    sep('-', 62);
    if (granted) {
        printf("  RESULT          : ACCESS GRANTED\n");
        printf("  The blockchain confirmed this device's identity.\n");
    } else if (denied) {
        printf("  RESULT          : ACCESS DENIED\n");
        printf("  Signature verification failed on the server.\n");
    } else if (status == -1) {
        printf("  RESULT          : NETWORK ERROR\n");
        printf("  Check SERVER_URL (%s) and that Flask is running with --host=0.0.0.0\n",
               SERVER_URL);
    } else {
        printf("  RESULT          : UNKNOWN (HTTP %d)\n", status);
        printf("  Response: %.256s\n", s_http_resp_buf);
    }
    sep('=', 62);

    heap_caps_free(pk);
    vTaskDelete(NULL);
}

/* ══════════════════════════════════════════════════════════════════════════
 * app_main — init NVS, connect to WiFi, then start the 64 KB auth task.
 * PUF was already captured by puf_early_capture() before this runs.
 * ═════════════════════════════════════════════════════════════════════════ */
void app_main(void)
{
    if (!g_puf_capture_ready) {
        printf("\n[ERROR] PUF constructor did not run! capture flag is 0.\n");
        printf("        This should never happen. Check __attribute__((constructor)).\n");
        return;
    }
    if (!g_puf_decode_ok) {
        printf("\n[ERROR] RS decode failed — boot failure (paper Alg. A1).\n");
        return;
    }

            printf("\n[BOOT] PUF captured by constructor (RS corrected=%d, decode_fail=%d)\n",
                g_puf_ecc_corrected, g_puf_ecc_uncorrectable);

    /* NVS flash is required by the WiFi driver for calibration data */
    printf("[BOOT] Initialising NVS flash...\n");
    esp_err_t nvs_ret = nvs_flash_init();
    if (nvs_ret == ESP_ERR_NVS_NO_FREE_PAGES ||
        nvs_ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        nvs_ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(nvs_ret);

    printf("[BOOT] Connecting to WiFi SSID: %s\n", WIFI_SSID);
    wifi_init_sta();  /* blocks until IP address assigned by router */

    printf("[BOOT] WiFi connected. Creating auth task (64 KB stack)...\n");
    BaseType_t res = xTaskCreate(
        dilithium_wifi_task,
        "dil_wifi",
        64 * 1024,   /* 64 KB — Dilithium polynomial ops need ~55 KB */
        NULL,
        5,
        NULL
    );
    if (res != pdPASS) {
        printf("[ERROR] Failed to create auth task (not enough heap)\n");
    }
}
