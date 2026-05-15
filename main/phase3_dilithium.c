/**
 * phase3_dilithium.c — ESP32 PUF + ML-DSA-44 (Dilithium2) Demo
 *
 * Full Zero-Storage Authentication Flow:
 *
 *  1. Read raw SRAM at 0x3FFC0000 (PUF source)
 *  2. Apply stability mask → reconstruct stable 256-bit key
 *  3. Verify key matches expected (>= 95% bit match)
 *  4. Seed Dilithium's RNG with the PUF key
 *  5. Generate ML-DSA-44 keypair (deterministic from PUF)
 *  6. Sign a challenge message with the private key
 *  7. Wipe private key from RAM using secure_wipe
 *  8. Verify the signature using only the public key
 *
 * No key is ever stored in flash. Every power-on reconstructs the
 * same keypair from the physical chip fingerprint.
 *
 * NOTE: Dilithium needs ~55 KB of stack. A dedicated FreeRTOS task
 * with 64 KB stack is created for this — do NOT call Dilithium from
 * app_main directly (default stack = 3.5 KB, will overflow instantly).
 */

#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_system.h"
#include "esp_heap_caps.h"
#include "esp_attr.h"

/* Dilithium ML-DSA-44 API */
#include "dilithium/api.h"
#include "dilithium/randombytes.h"

/* ── PUF configuration (from Phase 1/2) ─────────────────────────────────── */
#define PUF_WORDS      8
#define PUF_BASE_ADDR  0x3FFC0000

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

/* ── Challenge (in Phase 4 this arrives over WiFi from the server) ───────── */
static const char *CHALLENGE = "ESP32-AUTH-CHALLENGE-2026";

/* ── Magic sentinel to detect cold vs warm boot ──────────────────────────── */
#define PUF_MAGIC 0xDEADBEEF

/* ── RTC_NOINIT_ATTR: survives esp_restart(), cleared on USB power-off ──── */
/* These MUST be in RTC slow RAM so BSS zeroing does not clear them before   */
/* the constructor runs, and heap_caps_init does not overwrite them.         */
RTC_NOINIT_ATTR static uint32_t g_puf_magic;
RTC_NOINIT_ATTR static uint32_t g_puf_raw[PUF_WORDS];
RTC_NOINIT_ATTR static uint32_t g_puf_key[PUF_WORDS];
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

/* ══════════════════════════════════════════════════════════════════════════
 * puf_early_capture — __attribute__((constructor))
 *
 * Runs BEFORE heap_caps_init() in the ESP-IDF startup sequence:
 *   1. ROM bootloader loads app
 *   2. BSS zeroed (but RTC_NOINIT is NOT zeroed)
 *   3. __init_array / constructors run  ← WE ARE HERE
 *   4. heap_caps_init() overwrites 0x3FFC0000  ← TOO LATE after this
 *   5. FreeRTOS starts → app_main()
 *
 * On warm reboot (esp_restart), g_puf_magic == PUF_MAGIC so we skip
 * re-reading (SRAM would contain heap metadata, not PUF noise).
 * On cold boot (USB replug), RTC RAM is cleared, magic != PUF_MAGIC,
 * so we capture the pristine SRAM startup values.
 * ═════════════════════════════════════════════════════════════════════════ */
static void __attribute__((constructor)) puf_early_capture(void)
{
    if (g_puf_magic == PUF_MAGIC) return;  /* warm reboot — already captured */

    volatile uint32_t *sram = (volatile uint32_t *)PUF_BASE_ADDR;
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

    g_puf_magic = PUF_MAGIC;  /* mark as captured */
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
 * dilithium_task — runs in a 64 KB stack FreeRTOS task
 * ═════════════════════════════════════════════════════════════════════════ */
static void dilithium_task(void *pvParameters)
{
    sep('=', 62);
    printf("  ESP32 PUF + ML-DSA-44 (FIPS 204 / Dilithium2) DEMO\n");
    sep('=', 62);

    /* ── STEP 1: Use PUF key captured by constructor BEFORE heap init ────── */
    printf("\n[STEP 1] PUF key captured by __attribute__((constructor)).\n");
    printf("  (Ran before heap_caps_init — SRAM was pristine at capture time)\n");

    if (!g_puf_decode_ok) {
        printf("  ERROR: RS decode failed — boot failure (paper Alg. A1).\n");
        vTaskDelete(NULL);
        return;
    }
    printf("  RS corrected bytes : %d\n", g_puf_ecc_corrected);
    printf("  PUF key ACCEPTED (RS(48,32)).\n");

    uint8_t *seed_bytes = (uint8_t *)g_puf_key;
    printf("  PUF seed (32 bytes): ");
    for (int i = 0; i < 32; i++) printf("%02X", seed_bytes[i]);
    printf("\n");

    /* ── STEP 2: Seed Dilithium RNG with PUF key ─────────────────────────── */
    printf("\n[STEP 2] Seeding ML-DSA-44 RNG with PUF key...\n");
    puf_set_randombytes_seed(seed_bytes, 32);
    printf("  RNG seeded. Dilithium will now generate keys deterministically.\n");
    printf("  Same PUF key → same keypair every boot. No key stored in flash.\n");

    /* ── STEP 3: Allocate buffers on heap (too large for stack) ──────────── */
    printf("\n[STEP 3] Allocating crypto buffers...\n");
    printf("  Public key : %d bytes\n", PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES);
    printf("  Private key: %d bytes\n", PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES);
    printf("  Signature  : %d bytes\n", PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES);
    printf("  Heap free  : %lu bytes\n", (unsigned long)esp_get_free_heap_size());

    uint8_t *pk  = heap_caps_malloc(PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES, MALLOC_CAP_8BIT);
    uint8_t *sk  = heap_caps_malloc(PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES, MALLOC_CAP_8BIT);
    uint8_t *sig = heap_caps_malloc(PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES,          MALLOC_CAP_8BIT);

    if (!pk || !sk || !sig) {
        printf("  ERROR: Heap allocation failed! Free heap: %lu bytes\n",
               (unsigned long)esp_get_free_heap_size());
        if (pk)  heap_caps_free(pk);
        if (sk)  heap_caps_free(sk);
        if (sig) heap_caps_free(sig);
        vTaskDelete(NULL);
        return;
    }
    printf("  Buffers allocated OK.\n");

    /* ── STEP 4: Generate keypair ─────────────────────────────────────────── */
    printf("\n[STEP 4] Generating ML-DSA-44 keypair...\n");
    printf("  (This uses the PUF seed via randombytes_puf.c)\n");

    int ret = PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk);
    if (ret != 0) {
        printf("  ERROR: Keygen failed (ret = %d)\n", ret);
        heap_caps_free(pk); heap_caps_free(sk); heap_caps_free(sig);
        vTaskDelete(NULL);
        return;
    }
    printf("  Keypair generated successfully!\n");
    printf("  Public key  (first 16 bytes): ");
    for (int i = 0; i < 16; i++) printf("%02X", pk[i]);
    printf("...\n");

    /* ── STEP 5: Sign challenge ───────────────────────────────────────────── */
    printf("\n[STEP 5] Signing challenge message...\n");
    printf("  Challenge: \"%s\"\n", CHALLENGE);

    size_t siglen = 0;
    ret = PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature(
              sig, &siglen,
              (const uint8_t *)CHALLENGE, strlen(CHALLENGE),
              sk);

    if (ret != 0) {
        printf("  ERROR: Signing failed (ret = %d)\n", ret);
        heap_caps_free(pk); heap_caps_free(sk); heap_caps_free(sig);
        vTaskDelete(NULL);
        return;
    }
    printf("  Signature generated: %zu bytes\n", siglen);
    printf("  Signature (first 16 bytes): ");
    for (int i = 0; i < 16; i++) printf("%02X", sig[i]);
    printf("...\n");

    /* ── STEP 6: Wipe private key from RAM ───────────────────────────────── */
    printf("\n[STEP 6] Wiping private key from RAM (secure_wipe)...\n");
    secure_wipe(sk, PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES);
    heap_caps_free(sk);
    sk = NULL;
    printf("  Private key wiped with secure_wipe and freed.\n");
    printf("  It no longer exists anywhere in the system.\n");

    /* ── STEP 7: Verify signature ─────────────────────────────────────────── */
    printf("\n[STEP 7] Verifying signature using public key only...\n");
    ret = PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify(
              sig, siglen,
              (const uint8_t *)CHALLENGE, strlen(CHALLENGE),
              pk);

    /* ── Final summary ────────────────────────────────────────────────────── */
    printf("\n");
    sep('=', 62);
    printf("  FINAL RESULT\n");
    sep('-', 62);
    printf("  RS corrected bytes: %d\n", g_puf_ecc_corrected);
    printf("  Algorithm         : ML-DSA-44 (FIPS 204)\n");
    printf("  Public key size   : %d bytes\n", PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES);
    printf("  Signature size    : %zu bytes\n", siglen);
    printf("  Key stored flash  : NO  (zero-storage PUF)\n");
    printf("  Private key now   : WIPED from RAM\n");
    sep('-', 62);
    if (ret == 0) {
        printf("  VERIFICATION      : SUCCESS\n");
        printf("  STATUS            : DEVICE AUTHENTICATED\n");
    } else {
        printf("  VERIFICATION      : FAILED (ret = %d)\n", ret);
        printf("  STATUS            : ACCESS DENIED\n");
    }
    sep('=', 62);

    heap_caps_free(pk);
    heap_caps_free(sig);
    vTaskDelete(NULL);
}

/* ══════════════════════════════════════════════════════════════════════════
 * app_main — creates the Dilithium task with 64 KB stack
 * Default main task stack (3.5 KB) is far too small for Dilithium operations.
 *
 * PUF was already captured by the constructor — we just read the results.
 * ═════════════════════════════════════════════════════════════════════════ */
void app_main(void)
{
    /* PUF was already captured in puf_early_capture() constructor.
     * g_puf_raw[], g_puf_key[], g_puf_match, g_puf_total are filled. */

    if (g_puf_total == 0) {
        printf("\n[ERROR] PUF constructor did not run! g_puf_total is 0.\n");
        printf("        This should never happen. Check __attribute__((constructor)).\n");
        return;
    }

    printf("\n[BOOT] PUF captured by constructor (before heap_caps_init): %d/%d (%.1f%%)\n",
           g_puf_match, g_puf_total,
           100.0f * g_puf_match / g_puf_total);
    printf("[BOOT] Creating Dilithium task (64 KB stack)...\n");

    BaseType_t res = xTaskCreate(
        dilithium_task,
        "dilithium",
        64 * 1024,   /* 64 KB stack — Dilithium needs ~55 KB for polynomial ops */
        NULL,
        5,
        NULL
    );

    if (res != pdPASS) {
        printf("[ERROR] Failed to create dilithium task! Not enough heap.\n");
    }
}
