/*
 * Wires the Tropos Lite QRNG device into mbedTLS as an additional
 * (weak, supplementary) entropy source via mbedtls_entropy_add_source().
 * It augments, and does not replace, mbedTLS's default strong sources
 * (platform /dev/urandom, hardware RNG, etc.) used to seed CTR-DRBG.
 */
#ifndef TROPOS_ENTROPY_SOURCE_H
#define TROPOS_ENTROPY_SOURCE_H

#include <mbedtls/entropy.h>
#include "tropos_qrng.h"

/*
 * Registers a Tropos QRNG-backed entropy source on `entropy`. `cfg` must
 * remain valid for the lifetime of `entropy` (its address is stored, not
 * copied). Returns the mbedtls_entropy_add_source() return code (0 on
 * success).
 *
 * If the device is unreachable, the source callback fails gracefully by
 * reporting zero bytes gathered rather than aborting the seed operation,
 * so the default entropy sources still seed CTR-DRBG on their own.
 */
int tropos_entropy_source_register(mbedtls_entropy_context *entropy,
                                    const tropos_qrng_config *cfg);

#endif /* TROPOS_ENTROPY_SOURCE_H */
