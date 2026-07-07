/*
 * mbedTLS TLS server that relays quantum random bytes from a Tropos Lite
 * QRNG device to clients over a TLS 1.2/1.3 connection.
 *
 * Protocol (after the TLS handshake), all integers big-endian:
 *   client -> server: uint32 requested_length   (1..4096)
 *   server -> client: uint32 response_length    (0xFFFFFFFF on error)
 *                      followed by response_length raw bytes if not an error
 *
 * The TLS handshake's own CTR-DRBG is seeded from mbedTLS's default
 * entropy sources, supplemented (not replaced) by an extra weak entropy
 * source that pulls bytes from the same Tropos device - see
 * tropos_entropy_source.c.
 *
 * Compile: see Makefile (target: mbedtls_server)
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/pk.h>
#include <mbedtls/error.h>

#include "tropos_qrng.h"
#include "tropos_entropy_source.h"

#define SERVER_PORT   "4433"
#define SERVER_CERT   "server.crt"
#define SERVER_KEY    "server.key"
#define MAX_REQUEST_LEN 4096

/* Tropos Lite device used both (a) as a supplementary entropy source for
 * the TLS handshake's own RNG and (b) as the source of bytes relayed to
 * clients. Replace with real values from the Management Interface. */
static const tropos_qrng_config g_qrng_cfg = {
    .host = "172.168.1.10",
    .port = 443,
    .api_key = "a3cbe686-0849-5050-2975-84d5353b33d0",
    .api_salt = "$2a$04$vfRAT1K.g2Foq7G7PB9Ocu6zuClUC/wKfOrCZlQ1Y6O3s3OrfleLa",
    .rand_type = 3,
    .verify_peer = 0,
    .ca_path = NULL,
    .timeout_seconds = 10,
    .max_retries = 3,
};

/* Same device, but with a short fail-fast timeout and a single attempt.
 * This is what seeds the RNG during startup, and blocking TLS setup for
 * up to 30s (the relay config's 3 x 10s) just because the device is
 * unreachable would be a bad tradeoff for a supplementary entropy source. */
static const tropos_qrng_config g_qrng_entropy_cfg = {
    .host = "172.168.1.10",
    .port = 443,
    .api_key = "a3cbe686-0849-5050-2975-84d5353b33d0",
    .api_salt = "$2a$04$vfRAT1K.g2Foq7G7PB9Ocu6zuClUC/wKfOrCZlQ1Y6O3s3OrfleLa",
    .rand_type = 3,
    .verify_peer = 0,
    .ca_path = NULL,
    .timeout_seconds = 2,
    .max_retries = 1,
};

static void print_mbedtls_error(const char *msg, int ret) {
    char err_buf[256];
    mbedtls_strerror(ret, err_buf, sizeof(err_buf));
    fprintf(stderr, "%s: -0x%04x - %s\n", msg, (unsigned int)-ret, err_buf);
}

static uint32_t read_be32(const unsigned char *buf) {
    return ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
           ((uint32_t)buf[2] << 8) | (uint32_t)buf[3];
}

static void write_be32(unsigned char *buf, uint32_t value) {
    buf[0] = (unsigned char)(value >> 24);
    buf[1] = (unsigned char)(value >> 16);
    buf[2] = (unsigned char)(value >> 8);
    buf[3] = (unsigned char)value;
}

static int ssl_write_all(mbedtls_ssl_context *ssl, const unsigned char *buf, size_t len) {
    size_t written = 0;
    while (written < len) {
        int ret = mbedtls_ssl_write(ssl, buf + written, len - written);
        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            continue;
        }
        if (ret < 0) return ret;
        written += (size_t)ret;
    }
    return 0;
}

static int ssl_read_all(mbedtls_ssl_context *ssl, unsigned char *buf, size_t len) {
    size_t read_total = 0;
    while (read_total < len) {
        int ret = mbedtls_ssl_read(ssl, buf + read_total, len - read_total);
        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            continue;
        }
        if (ret <= 0) return ret == 0 ? MBEDTLS_ERR_SSL_CONN_EOF : ret;
        read_total += (size_t)ret;
    }
    return 0;
}

/* Handles one client connection: reads the requested length, fetches that
 * many bytes from the Tropos device, and relays them back. */
static void handle_client(mbedtls_ssl_context *ssl) {
    unsigned char len_buf[4];
    int ret = ssl_read_all(ssl, len_buf, sizeof(len_buf));
    if (ret != 0) {
        print_mbedtls_error("ssl_read_all(request)", ret);
        return;
    }

    uint32_t requested = read_be32(len_buf);
    unsigned char resp_buf[MAX_REQUEST_LEN];

    if (requested == 0 || requested > MAX_REQUEST_LEN ||
        tropos_qrng_fetch(&g_qrng_cfg, (int)requested, resp_buf) != 0) {
        unsigned char err_hdr[4];
        write_be32(err_hdr, 0xFFFFFFFFu);
        ssl_write_all(ssl, err_hdr, sizeof(err_hdr));
        fprintf(stderr, "Failed to satisfy request for %u bytes\n", requested);
        return;
    }

    unsigned char ok_hdr[4];
    write_be32(ok_hdr, requested);
    if ((ret = ssl_write_all(ssl, ok_hdr, sizeof(ok_hdr))) != 0) {
        print_mbedtls_error("ssl_write_all(header)", ret);
        return;
    }
    if ((ret = ssl_write_all(ssl, resp_buf, requested)) != 0) {
        print_mbedtls_error("ssl_write_all(payload)", ret);
        return;
    }

    printf("Served %u QRNG bytes to client\n", requested);
}

int main(void) {
    int ret;
    mbedtls_net_context listen_fd, client_fd;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt srvcert;
    mbedtls_pk_context pkey;
    const char *pers = "tropos_mbedtls_server";

    mbedtls_net_init(&listen_fd);
    mbedtls_net_init(&client_fd);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&srvcert);
    mbedtls_pk_init(&pkey);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

    /* Supplement the default (strong) entropy sources with bytes pulled
     * from the Tropos QRNG device. If the device is unreachable this
     * source just contributes nothing; it never blocks seeding. */
    if ((ret = tropos_entropy_source_register(&entropy, &g_qrng_entropy_cfg)) != 0) {
        print_mbedtls_error("tropos_entropy_source_register", ret);
        goto cleanup;
    }

    if ((ret = mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                                      (const unsigned char *)pers, strlen(pers))) != 0) {
        print_mbedtls_error("mbedtls_ctr_drbg_seed", ret);
        goto cleanup;
    }

    if ((ret = mbedtls_x509_crt_parse_file(&srvcert, SERVER_CERT)) != 0) {
        print_mbedtls_error("mbedtls_x509_crt_parse_file(" SERVER_CERT ")", ret);
        goto cleanup;
    }

    if ((ret = mbedtls_pk_parse_keyfile(&pkey, SERVER_KEY, NULL,
                                        mbedtls_ctr_drbg_random, &ctr_drbg)) != 0) {
        print_mbedtls_error("mbedtls_pk_parse_keyfile(" SERVER_KEY ")", ret);
        goto cleanup;
    }

    if ((ret = mbedtls_net_bind(&listen_fd, NULL, SERVER_PORT, MBEDTLS_NET_PROTO_TCP)) != 0) {
        print_mbedtls_error("mbedtls_net_bind", ret);
        goto cleanup;
    }

    if ((ret = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER,
                                            MBEDTLS_SSL_TRANSPORT_STREAM,
                                            MBEDTLS_SSL_PRESET_DEFAULT)) != 0) {
        print_mbedtls_error("mbedtls_ssl_config_defaults", ret);
        goto cleanup;
    }

    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &ctr_drbg);

    if ((ret = mbedtls_ssl_conf_own_cert(&conf, &srvcert, &pkey)) != 0) {
        print_mbedtls_error("mbedtls_ssl_conf_own_cert", ret);
        goto cleanup;
    }

    if ((ret = mbedtls_ssl_setup(&ssl, &conf)) != 0) {
        print_mbedtls_error("mbedtls_ssl_setup", ret);
        goto cleanup;
    }

    printf("Listening on 0.0.0.0:%s\n", SERVER_PORT);
    fflush(stdout);

    for (;;) {
        mbedtls_net_free(&client_fd);
        mbedtls_ssl_session_reset(&ssl);

        if ((ret = mbedtls_net_accept(&listen_fd, &client_fd, NULL, 0, NULL)) != 0) {
            print_mbedtls_error("mbedtls_net_accept", ret);
            continue;
        }

        mbedtls_ssl_set_bio(&ssl, &client_fd, mbedtls_net_send, mbedtls_net_recv, NULL);

        while ((ret = mbedtls_ssl_handshake(&ssl)) != 0) {
            if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
                print_mbedtls_error("mbedtls_ssl_handshake", ret);
                goto next_client;
            }
        }

        handle_client(&ssl);

        while ((ret = mbedtls_ssl_close_notify(&ssl)) < 0) {
            if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
                break;
            }
        }

    next_client:
        continue;
    }

cleanup:
    mbedtls_net_free(&client_fd);
    mbedtls_net_free(&listen_fd);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&srvcert);
    mbedtls_pk_free(&pkey);
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);

    return ret == 0 ? 0 : 1;
}
