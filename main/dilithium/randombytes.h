#ifndef RANDOMBYTES_H
#define RANDOMBYTES_H

#include <stddef.h>
#include <stdint.h>

/**
 * randombytes() — called internally by Dilithium keygen and sign.
 * Implemented in randombytes_puf.c using your ESP32 PUF seed.
 * Call puf_set_randombytes_seed() BEFORE any Dilithium operation.
 */
void randombytes(uint8_t *output, size_t n);

/**
 * puf_set_randombytes_seed() — inject your PUF key as the RNG seed.
 * Must be called once before crypto_sign_keypair().
 */
void puf_set_randombytes_seed(const uint8_t *seed, size_t len);

#endif /* RANDOMBYTES_H */
