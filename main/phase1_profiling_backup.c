/**
 * phase1_profiling_backup.c - ESP32 SRAM PUF Cold-Boot Key Collector
 *
 * Captures 8 words (256 bits) of raw SRAM at 0x3FFC0000 using
 * __attribute__((constructor)) BEFORE heap_caps_init() can overwrite it.
 *
 * Usage:
 *   1. Flash this firmware once
 *   2. Unplug USB, wait 3 seconds, replug -> note the printed key
 *   3. Repeat step 2 three more times (4 cold boots total)
 *   4. Paste all 4 keys into analyze_puf.py and run it
 *   5. Python outputs STABLE_MASK and EXPECTED_KEY for Phase 2/3
 *
 * Each cold boot discharges SRAM capacitors, producing the chip's
 * unique power-up fingerprint with natural bit noise.
 */

#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_system.h"
#include "esp_attr.h"

/* -- Configuration -------------------------------------------------------- */
#define PUF_BASE_ADDR   0x3FFC0000
#define PUF_WORDS       8          /* 8 x 32 = 256 bits */

/* -- Early PUF capture (before heap_caps_init overwrites SRAM) ------------ */
static uint32_t captured_sram[PUF_WORDS];

static void __attribute__((constructor)) capture_puf_early(void)
{
    volatile uint32_t *sram = (volatile uint32_t *)PUF_BASE_ADDR;
    for (int i = 0; i < PUF_WORDS; i++) {
        captured_sram[i] = sram[i];
    }
}

/* -- Helpers -------------------------------------------------------------- */
static void sep(char c, int n) { for (int i = 0; i < n; i++) putchar(c); putchar('\n'); }

void app_main(void)
{
    printf("\n");
    sep('=', 62);
    printf("  ESP32 SRAM PUF - COLD BOOT KEY COLLECTOR (Phase 1)\n");
    sep('=', 62);

    printf("\n  [CAPTURED] Raw SRAM at 0x3FFC0000 (before heap_caps_init):\n\n");

    for (int w = 0; w < PUF_WORDS; w++) {
        printf("  Word [%d]  0x%08lX\n", w, (unsigned long)captured_sram[w]);
    }

    /* Print compact hex line for easy copy-paste into Python */
    printf("\n  PUF KEY (copy this line into analyze_puf.py):\n");
    printf("  ");
    for (int w = 0; w < PUF_WORDS; w++) {
        printf("0x%08lX", (unsigned long)captured_sram[w]);
        if (w < PUF_WORDS - 1) printf(", ");
    }
    printf("\n");

    sep('=', 62);
    printf("\n  INSTRUCTIONS:\n");
    printf("  1. Note down the key above\n");
    printf("  2. Unplug USB cable (do NOT press EN/RST)\n");
    printf("  3. Wait 3 seconds\n");
    printf("  4. Replug USB cable\n");
    printf("  5. Note the NEW key (it will differ slightly)\n");
    printf("  6. Repeat until you have 4 cold-boot keys\n");
    printf("  7. Paste all 4 into analyze_puf.py and run it\n\n");
    sep('=', 62);
}
