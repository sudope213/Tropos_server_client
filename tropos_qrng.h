/*
 * Shared Tropos Lite (QuNu Labs) QRNG REST client, factored out of
 * tropos_lite_client.c so it can be reused both as a standalone tool and
 * as an mbedTLS entropy source / relay payload source.
 */
#ifndef TROPOS_QRNG_H
#define TROPOS_QRNG_H

#include <stddef.h>

typedef struct {
    const char *host;      /* Data port IP, e.g. "172.168.1.10" */
    int port;               /* HTTPS port, default 443 */
    const char *api_key;
    const char *api_salt;
    int rand_type;          /* numeric type code, manual's example uses 3 */
    int verify_peer;        /* 1 to verify TLS with ca_path, 0 to skip (self-signed device cert) */
    const char *ca_path;    /* path to Tropos-Lite-rootCA.pem, used when verify_peer is 1 */
    long timeout_seconds;   /* per-attempt curl timeout; <= 0 defaults to 10 */
    int max_retries;        /* attempts before giving up; <= 0 defaults to 3 */
} tropos_qrng_config;

/*
 * Fetches `length` random bytes (as raw binary) from the device's
 * /api/v1/randhex endpoint (hex-decoded here for the caller's convenience).
 *
 * out_buf must be at least `length` bytes. Returns 0 on success, -1 on
 * failure after internal retries.
 */
int tropos_qrng_fetch(const tropos_qrng_config *cfg, int length,
                       unsigned char *out_buf);

#endif /* TROPOS_QRNG_H */
