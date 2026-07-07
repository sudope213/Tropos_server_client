/*
 * mbedTLS TLS client that requests quantum random bytes from
 * mbedtls_server.c over a TLS connection and prints/saves them.
 *
 * Protocol: see mbedtls_server.c.
 *
 * Compile: see Makefile (target: mbedtls_client)
 * Run:     ./mbedtls_client <host> [length]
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
#include <mbedtls/error.h>

#define SERVER_PORT   "4433"
#define SERVER_CA     "server.crt"   /* self-signed cert, also used as its own trust anchor */
#define DEFAULT_LENGTH 32
#define MAX_REQUEST_LEN 4096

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

int main(int argc, char *argv[]) {
    int ret;
    mbedtls_net_context server_fd;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt cacert;
    const char *pers = "tropos_mbedtls_client";

    if (argc < 2) {
        fprintf(stderr, "Usage: %s <server-host> [length]\n", argv[0]);
        return 1;
    }
    const char *host = argv[1];
    long length = argc >= 3 ? strtol(argv[2], NULL, 10) : DEFAULT_LENGTH;
    if (length <= 0 || length > MAX_REQUEST_LEN) {
        fprintf(stderr, "length must be between 1 and %d\n", MAX_REQUEST_LEN);
        return 1;
    }

    mbedtls_net_init(&server_fd);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&cacert);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

    if ((ret = mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                                      (const unsigned char *)pers, strlen(pers))) != 0) {
        print_mbedtls_error("mbedtls_ctr_drbg_seed", ret);
        goto cleanup;
    }

    if ((ret = mbedtls_x509_crt_parse_file(&cacert, SERVER_CA)) != 0) {
        print_mbedtls_error("mbedtls_x509_crt_parse_file(" SERVER_CA ")", ret);
        goto cleanup;
    }

    if ((ret = mbedtls_net_connect(&server_fd, host, SERVER_PORT, MBEDTLS_NET_PROTO_TCP)) != 0) {
        print_mbedtls_error("mbedtls_net_connect", ret);
        goto cleanup;
    }

    if ((ret = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                            MBEDTLS_SSL_TRANSPORT_STREAM,
                                            MBEDTLS_SSL_PRESET_DEFAULT)) != 0) {
        print_mbedtls_error("mbedtls_ssl_config_defaults", ret);
        goto cleanup;
    }

    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&conf, &cacert, NULL);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &ctr_drbg);

    if ((ret = mbedtls_ssl_setup(&ssl, &conf)) != 0) {
        print_mbedtls_error("mbedtls_ssl_setup", ret);
        goto cleanup;
    }

    if ((ret = mbedtls_ssl_set_hostname(&ssl, host)) != 0) {
        print_mbedtls_error("mbedtls_ssl_set_hostname", ret);
        goto cleanup;
    }

    mbedtls_ssl_set_bio(&ssl, &server_fd, mbedtls_net_send, mbedtls_net_recv, NULL);

    while ((ret = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
            print_mbedtls_error("mbedtls_ssl_handshake", ret);
            goto cleanup;
        }
    }

    uint32_t flags = mbedtls_ssl_get_verify_result(&ssl);
    if (flags != 0) {
        char vrfy_buf[512];
        mbedtls_x509_crt_verify_info(vrfy_buf, sizeof(vrfy_buf), "  ! ", flags);
        fprintf(stderr, "Certificate verification failed:\n%s\n", vrfy_buf);
        ret = -1;
        goto cleanup;
    }

    unsigned char req_buf[4];
    write_be32(req_buf, (uint32_t)length);
    if ((ret = ssl_write_all(&ssl, req_buf, sizeof(req_buf))) != 0) {
        print_mbedtls_error("ssl_write_all(request)", ret);
        goto cleanup;
    }

    unsigned char resp_hdr[4];
    if ((ret = ssl_read_all(&ssl, resp_hdr, sizeof(resp_hdr))) != 0) {
        print_mbedtls_error("ssl_read_all(header)", ret);
        goto cleanup;
    }

    uint32_t resp_len = read_be32(resp_hdr);
    if (resp_len == 0xFFFFFFFFu) {
        fprintf(stderr, "Server reported an error fetching QRNG bytes\n");
        ret = -1;
        goto cleanup;
    }
    if (resp_len > MAX_REQUEST_LEN) {
        fprintf(stderr, "Server reported an implausible response length: %u\n", resp_len);
        ret = -1;
        goto cleanup;
    }

    unsigned char *data = malloc(resp_len);
    if (!data) {
        ret = -1;
        goto cleanup;
    }

    if ((ret = ssl_read_all(&ssl, data, resp_len)) != 0) {
        print_mbedtls_error("ssl_read_all(payload)", ret);
        free(data);
        goto cleanup;
    }

    printf("Received %u QRNG bytes:\n", resp_len);
    for (uint32_t i = 0; i < resp_len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");

    FILE *f = fopen("qrng_output.txt", "w");
    if (f) {
        for (uint32_t i = 0; i < resp_len; i++) {
            fprintf(f, "%02x", data[i]);
        }
        fclose(f);
    }
    free(data);

    mbedtls_ssl_close_notify(&ssl);
    ret = 0;

cleanup:
    mbedtls_net_free(&server_fd);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&cacert);
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);

    return ret == 0 ? 0 : 1;
}
