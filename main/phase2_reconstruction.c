/**
 * phase2_reconstruction.c - ESP32 PUF Key Reconstruction
 *
 * Reads raw SRAM at 0x3FFC0000 using __attribute__((constructor))
 * (before heap_caps_init overwrites it), applies the hardcoded
 * stability mask, and reconstructs the key via RS(48,32) secure sketch.
 *
 * The mask and RS helper data come from Python analysis of cold boots.
 * Update STABLE_MASK[] and PUF_RS_PARITY[] with your own device values.
 */

#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_system.h"
#include "esp_attr.h"

/* -- PUF configuration --------------------------------------------------- */
#define PUF_WORDS      8
#define PUF_BASE_ADDR  0x3FFC0000
#define PUF_MAGIC      0xDEADBEEF

/* -- Hardcoded mask from Python 4-run cold-boot analysis (227/256 stable) - */
static const uint32_t STABLE_MASK[PUF_WORDS] = {
    0xB6FDFFFD,   /* Word [0] - 27/32 stable */
    0xFFFF5BFB,   /* Word [1] - 28/32 stable */
    0xFFFFFFBF,   /* Word [2] - 31/32 stable */
    0xF7FBFFFF,   /* Word [3] - 30/32 stable */
    0xDBFFBEFF,   /* Word [4] - 28/32 stable */
    0x7FFFEFCD,   /* Word [5] - 27/32 stable */
    0xFFFFFB5F,   /* Word [6] - 29/32 stable */
    0xCFE9FFFF,   /* Word [7] - 27/32 stable */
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

/* -- RTC_NOINIT_ATTR: survives esp_restart(), cleared on USB power-off ---- */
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

/* =========================================================================
 * Constructor - runs BEFORE heap_caps_init() overwrites 0x3FFC0000
 *
 * Startup sequence:
 *   1. ROM bootloader loads app
 *   2. BSS zeroed (RTC_NOINIT is NOT zeroed)
 *   3. Constructors run  <- WE ARE HERE (SRAM is pristine)
 *   4. heap_caps_init()  <- overwrites 0x3FFC0000 (too late after this)
 *   5. FreeRTOS starts -> app_main()
 * ========================================================================= */
static void __attribute__((constructor)) puf_early_capture(void)
{
    if (g_puf_magic == PUF_MAGIC) return;  /* warm reboot - already captured */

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

    g_puf_magic = PUF_MAGIC;
}

/* -- Helpers -------------------------------------------------------------- */
static void sep(char c, int n) { for (int i = 0; i < n; i++) putchar(c); putchar('\n'); }

/* ========================================================================= */
void app_main(void)
{
    sep('=', 60);
    printf("  ESP32 PUF KEY RECONSTRUCTION (Phase 2)\n");
    sep('=', 60);

    if (!g_puf_decode_ok) {
        printf("\n  [ERROR] RS decode failed — boot failure (paper Alg. A1).\n");
        return;
    }

    /* -- Step 1: Show raw SRAM captured by constructor -------------------- */
    printf("\n  [STEP 1] Raw SRAM (captured by constructor before heap_caps_init):\n");
    sep('-', 60);
    for (int w = 0; w < PUF_WORDS; w++) {
        printf("  Word [%d]  Raw: 0x%08lX\n", w, (unsigned long)g_puf_raw[w]);
    }

    /* -- Step 2: Show masked key ------------------------------------------ */
    printf("\n  [STEP 2] After applying stability mask:\n");
    sep('-', 60);
    for (int w = 0; w < PUF_WORDS; w++) {
         printf("  Word [%d]  Masked: 0x%08lX\n",
             w,
             (unsigned long)g_puf_key[w]);
    }

    /* -- Step 3: Final result --------------------------------------------- */
    printf("\n");
    sep('=', 60);
    printf("  RS corrected bytes : %d\n", g_puf_ecc_corrected);
    printf("  RS decode failures : %d\n", g_puf_ecc_uncorrectable);
    printf("  STATUS : KEY ACCEPTED (RS(48,32))\n");
    sep('=', 60);

    /* -- Print final key -------------------------------------------------- */
    printf("\n  YOUR 256-BIT PUF KEY:\n  ");
    for (int w = 0; w < PUF_WORDS; w++) {
        printf("%08lX ", (unsigned long)g_puf_key[w]);
    }
    printf("\n\n  This key is ready to seed Dilithium key generation.\n");
    sep('=', 60);
}
