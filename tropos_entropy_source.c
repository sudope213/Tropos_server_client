#include "tropos_entropy_source.h"

#include <string.h>

/* Cap what one poll will request; entropy.h polls in bounded chunks anyway. */
#define TROPOS_POLL_MAX_BYTES 64

static int tropos_entropy_poll(void *data, unsigned char *output, size_t len,
                                size_t *olen) {
    const tropos_qrng_config *cfg = (const tropos_qrng_config *)data;

    if (len > TROPOS_POLL_MAX_BYTES) {
        len = TROPOS_POLL_MAX_BYTES;
    }

    if (tropos_qrng_fetch(cfg, (int)len, output) != 0) {
        /* Device unreachable/erroring: contribute nothing rather than
         * fail the whole entropy gather, so default sources still work. */
        *olen = 0;
        return 0;
    }

    *olen = len;
    return 0;
}

int tropos_entropy_source_register(mbedtls_entropy_context *entropy,
                                    const tropos_qrng_config *cfg) {
    /* threshold = 0: mbedtls_entropy_func() loops (up to 256 times) until
     * *every* registered source's cumulative bytes reach its threshold,
     * "weak" or not. A nonzero threshold here would mean an unreachable
     * device stalls every TLS handshake seed for minutes. With threshold
     * 0 the source is immediately considered satisfied and only ever
     * contributes opportunistically when the device happens to respond. */
    return mbedtls_entropy_add_source(entropy, tropos_entropy_poll,
                                       (void *)cfg, 0,
                                       MBEDTLS_ENTROPY_SOURCE_WEAK);
}
