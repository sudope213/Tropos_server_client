/*
 * Shared Tropos Lite (QuNu Labs) QRNG REST client implementation.
 * See tropos_qrng.h and tropos_lite_client.c for the request/response
 * shape and references to the Tropos Lite User Manual.
 */
#include "tropos_qrng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <curl/curl.h>
#include <openssl/sha.h>

#define DEFAULT_TIMEOUT_SECONDS 10L
#define DEFAULT_MAX_RETRIES 3

struct tropos_buffer {
    char *data;
    size_t size;
};

static size_t write_callback(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t total = size * nmemb;
    struct tropos_buffer *buf = (struct tropos_buffer *)userp;

    char *ptr = realloc(buf->data, buf->size + total + 1);
    if (!ptr) return 0;

    buf->data = ptr;
    memcpy(&(buf->data[buf->size]), contents, total);
    buf->size += total;
    buf->data[buf->size] = '\0';

    return total;
}

/* hash = sha512("API_Key|Rand_type|Length|APISalt") as lowercase hex */
static void compute_hash(const tropos_qrng_config *cfg, int length,
                          char out_hex[SHA512_DIGEST_LENGTH * 2 + 1]) {
    char payload[1024];
    unsigned char digest[SHA512_DIGEST_LENGTH];

    snprintf(payload, sizeof(payload), "%s|%d|%d|%s",
             cfg->api_key, cfg->rand_type, length, cfg->api_salt);

    SHA512((unsigned char *)payload, strlen(payload), digest);

    for (int i = 0; i < SHA512_DIGEST_LENGTH; i++) {
        sprintf(out_hex + (i * 2), "%02x", digest[i]);
    }
    out_hex[SHA512_DIGEST_LENGTH * 2] = '\0';
}

/* Extracts the string value of "field":"..." from a flat JSON response. */
static int json_extract_string(const char *json, const char *field, char *out, size_t out_size) {
    char needle[64];
    snprintf(needle, sizeof(needle), "\"%s\":\"", field);

    const char *start = strstr(json, needle);
    if (!start) return 0;
    start += strlen(needle);

    const char *end = strchr(start, '"');
    if (!end) return 0;

    size_t len = (size_t)(end - start);
    if (len >= out_size) len = out_size - 1;

    memcpy(out, start, len);
    out[len] = '\0';
    return 1;
}

static int hex_decode(const char *hex, unsigned char *out, int out_len) {
    for (int i = 0; i < out_len; i++) {
        unsigned int byte;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) return -1;
        out[i] = (unsigned char)byte;
    }
    return 0;
}

int tropos_qrng_fetch(const tropos_qrng_config *cfg, int length, unsigned char *out_buf) {
    if (length <= 0 || length > 4096) return -1;

    /* This device's "Length" request field counts output hex characters,
     * not bytes (confirmed empirically: requesting Length=10 returns a
     * 10-character "random" string and echoes "length":10). To get
     * `length` bytes back we need `length * 2` hex characters, so the
     * API's Length field - and the hash computed over it - must use the
     * doubled value, not the byte count the caller asked for. */
    int api_length = length * 2;

    struct tropos_buffer buf = { .data = malloc(1), .size = 0 };
    if (!buf.data) return -1;

    char hash_hex[SHA512_DIGEST_LENGTH * 2 + 1];
    compute_hash(cfg, api_length, hash_hex);

    char json_body[2048];
    snprintf(json_body, sizeof(json_body),
        "{\"API_Key\":\"%s\",\"APISalt\":\"%s\",\"Rand_type\":%d,\"Length\":%d,\"Hash\":\"%s\"}",
        cfg->api_key, cfg->api_salt, cfg->rand_type, api_length, hash_hex);

    char url[256];
    snprintf(url, sizeof(url), "https://%s:%d/api/v1/randhex", cfg->host, cfg->port);

    long timeout = cfg->timeout_seconds > 0 ? cfg->timeout_seconds : DEFAULT_TIMEOUT_SECONDS;
    int max_retries = cfg->max_retries > 0 ? cfg->max_retries : DEFAULT_MAX_RETRIES;

    int succeeded = 0;
    for (int attempt = 1; attempt <= max_retries && !succeeded; attempt++) {
        buf.size = 0;
        buf.data = realloc(buf.data, 1);
        buf.data[0] = '\0';

        CURL *curl = curl_easy_init();
        if (!curl) break;

        struct curl_slist *headers = NULL;
        headers = curl_slist_append(headers, "Content-Type: application/json");

        curl_easy_setopt(curl, CURLOPT_URL, url);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_body);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&buf);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, timeout);

        if (cfg->verify_peer && cfg->ca_path) {
            curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
            curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
            curl_easy_setopt(curl, CURLOPT_CAINFO, cfg->ca_path);
        } else {
            curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
            curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
        }

        CURLcode res = curl_easy_perform(curl);
        long status_code = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status_code);

        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);

        if (res != CURLE_OK) {
            fprintf(stderr, "tropos_qrng_fetch: attempt %d/%d to %s: curl error: %s\n",
                    attempt, max_retries, url, curl_easy_strerror(res));
            continue;
        }
        if (status_code != 200 || buf.size == 0) {
            fprintf(stderr, "tropos_qrng_fetch: attempt %d/%d to %s: HTTP %ld, body=\"%s\"\n",
                    attempt, max_retries, url, status_code, buf.data ? buf.data : "");
            continue;
        }

        char error_msg[256] = "";
        json_extract_string(buf.data, "errorMsg", error_msg, sizeof(error_msg));
        if (error_msg[0] != '\0') {
            fprintf(stderr, "tropos_qrng_fetch: attempt %d/%d to %s: device error: %s\n",
                    attempt, max_retries, url, error_msg);
            continue;
        }

        char random_hex[8192] = "";
        if (!json_extract_string(buf.data, "random", random_hex, sizeof(random_hex))) {
            fprintf(stderr, "tropos_qrng_fetch: attempt %d/%d to %s: no \"random\" field in response body=\"%s\"\n",
                    attempt, max_retries, url, buf.data ? buf.data : "");
            continue;
        }

        if ((int)strlen(random_hex) < length * 2 ||
            hex_decode(random_hex, out_buf, length) != 0) {
            fprintf(stderr, "tropos_qrng_fetch: attempt %d/%d to %s: \"random\" field too short/malformed "
                    "(got %zu hex chars, need %d)\n",
                    attempt, max_retries, url, strlen(random_hex), length * 2);
            continue;
        }

        succeeded = 1;
    }

    free(buf.data);
    return succeeded ? 0 : -1;
}
