/**
 * randombytes_puf.c
 *
 * PUF-seeded deterministic RNG for Dilithium (ML-DSA-44).
 *
 * Replaces the OS-based randombytes() that PQClean normally uses.
 * Instead of asking the OS for random bytes, we derive all randomness
 * deterministically from the ESP32's PUF key using SHAKE-256.
 *
 * This makes Dilithium key generation REPRODUCIBLE:
 *   Same PUF seed → same private key → same public key → same device identity.
 *
 * SHAKE-256 is used for expansion because it is already compiled into the
 * project via fips202.c (required by Dilithium itself).
 */

#include "randombytes.h"
#include "fips202.h"
#include <string.h>
#include <stdint.h>

/* 32-byte PUF seed set by the application before calling Dilithium */
static uint8_t  puf_seed[32]  = {0};
static uint32_t call_counter  = 0;   /* increments each randombytes() call    */
static int      seed_ready    = 0;   /* guard — ensure seed was set           */

/**
 * puf_set_randombytes_seed()
 *
 * Call this ONCE before any Dilithium operation, passing your 32-byte PUF key.
 * Resets the call counter so every keygen session is deterministic from index 0.
 */
void puf_set_randombytes_seed(const uint8_t *seed, size_t len)
{
    memset(puf_seed, 0, sizeof(puf_seed));
    if (len > 32) len = 32;
    memcpy(puf_seed, seed, len);
    call_counter = 0;
    seed_ready   = 1;
}

/**
 * randombytes()
 *
 * Called internally by Dilithium keygen and sign operations.
 * Produces `n` deterministic pseudo-random bytes via:
 *
 *   output = SHAKE256(puf_seed || call_counter || n,  output_len = n)
 *
 * Each call gets a unique counter so repeated calls produce different output.
 * The construction is a standard domain-separated XOF derivation.
 */
void randombytes(uint8_t *output, size_t n)
{
    if (!seed_ready) {
        /* FATAL: Dilithium called randombytes() before PUF seed was set.
         * This would silently generate keys from an all-zero seed.       */
        memset(output, 0xAA, n);  /* fill with obvious garbage pattern */
        return;
    }

    /* Build input: 32-byte seed | 4-byte counter | 4-byte length */
    uint8_t input[40];
    memcpy(input, puf_seed, 32);

    input[32] = (uint8_t)(call_counter);
    input[33] = (uint8_t)(call_counter >> 8);
    input[34] = (uint8_t)(call_counter >> 16);
    input[35] = (uint8_t)(call_counter >> 24);

    input[36] = (uint8_t)(n);
    input[37] = (uint8_t)(n >> 8);
    input[38] = (uint8_t)(n >> 16);
    input[39] = (uint8_t)(n >> 24);

    /* SHAKE-256 expands the 40-byte input into exactly n output bytes */
    shake256(output, n, input, sizeof(input));

    call_counter++;
}
