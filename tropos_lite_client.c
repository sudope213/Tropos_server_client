/*
 * Tropos Lite (QuNu Labs) - REST API client for fetching quantum random
 * numbers, per the "Tropos Lite User Manual" (Section 6: REST API Output
 * Interface).
 *
 * Request body (JSON):
 *   {
 *     "API_Key":   "<api key>",
 *     "APISalt":   "<api salt>",
 *     "Rand_type": <int>,
 *     "Length":    <int>,
 *     "Hash":      sha512("API_Key|Rand_type|Length|APISalt")
 *   }
 *
 * Endpoint used here: POST /api/v1/randhex
 * (randbin / rawbin / randbase64 use the same request/response shape)
 *
 * Compile:
 *   gcc tropos_lite_client.c -o tropos_lite_client -lcurl -lssl -lcrypto
 * Run:
 *   ./tropos_lite_client
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <curl/curl.h>
#include <openssl/sha.h>

/* Real values from the Management Interface (https://<mgmt-ip>:8443 ->
 * "Fetch QRNG"). */
#define API_KEY   "a3cbe686-0849-5050-2975-84d5353b33d0"
#define API_SALT  "$2a$04$vfRAT1K.g2Foq7G7PB9Ocu6zuClUC/wKfOrCZlQ1Y6O3s3OrfleLa"
#define QRNG_HOST "172.168.1.10"   /* Data port IP */
#define QRNG_PORT 443
#define MAX_RETRIES 3

struct Buffer {
    char *data;
    size_t size;
};

static size_t write_callback(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t total = size * nmemb;
    struct Buffer *buf = (struct Buffer *)userp;

    char *ptr = realloc(buf->data, buf->size + total + 1);
    if (!ptr) return 0;

    buf->data = ptr;
    memcpy(&(buf->data[buf->size]), contents, total);
    buf->size += total;
    buf->data[buf->size] = '\0';

    return total;
}

/* hash = sha512("API_Key|Rand_type|Length|APISalt") as lowercase hex */
static void compute_hash(int rand_type, int length, char out_hex[SHA512_DIGEST_LENGTH * 2 + 1]) {
    char payload[1024];
    unsigned char digest[SHA512_DIGEST_LENGTH];

    snprintf(payload, sizeof(payload), "%s|%d|%d|%s", API_KEY, rand_type, length, API_SALT);

    SHA512((unsigned char *)payload, strlen(payload), digest);

    for (int i = 0; i < SHA512_DIGEST_LENGTH; i++) {
        sprintf(out_hex + (i * 2), "%02x", digest[i]);
    }
    out_hex[SHA512_DIGEST_LENGTH * 2] = '\0';
}

/* Extracts the string value of "field":"..." from a flat JSON response.
 * Returns 1 on success, 0 if the field wasn't found. Good enough for this
 * device's fixed, non-nested response shape. */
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

int main(void) {
    struct Buffer buf = { .data = malloc(1), .size = 0 };

    int rand_type = 3;   /* per manual's example pseudo-code */
    int length;

    printf("Enter number of random bytes to request: ");
    if (scanf("%d", &length) != 1 || length <= 0) {
        fprintf(stderr, "Invalid length\n");
        free(buf.data);
        return 1;
    }

    char hash_hex[SHA512_DIGEST_LENGTH * 2 + 1];
    compute_hash(rand_type, length, hash_hex);

    char json_body[2048];
    snprintf(json_body, sizeof(json_body),
        "{\"API_Key\":\"%s\",\"APISalt\":\"%s\",\"Rand_type\":%d,\"Length\":%d,\"Hash\":\"%s\"}",
        API_KEY, API_SALT, rand_type, length, hash_hex);

    char url[256];
    snprintf(url, sizeof(url), "https://%s:%d/api/v1/randhex", QRNG_HOST, QRNG_PORT);

    curl_global_init(CURL_GLOBAL_DEFAULT);

    int succeeded = 0;
    for (int attempt = 1; attempt <= MAX_RETRIES && !succeeded; attempt++) {
        buf.size = 0;
        buf.data = realloc(buf.data, 1);
        buf.data[0] = '\0';

        CURL *curl = curl_easy_init();
        if (!curl) {
            fprintf(stderr, "curl_easy_init() failed\n");
            break;
        }

        struct curl_slist *headers = NULL;
        headers = curl_slist_append(headers, "Content-Type: application/json");

        curl_easy_setopt(curl, CURLOPT_URL, url);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_body);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&buf);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);

        /* Device uses a self-signed / internal CA cert. Set these to 1L and
         * provide CURLOPT_CAINFO with the Tropos-Lite-rootCA.pem path once
         * you've imported it, for a verified connection instead. */
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);

        CURLcode res = curl_easy_perform(curl);
        long status_code = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status_code);

        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);

        if (res != CURLE_OK) {
            fprintf(stderr, "Attempt %d: curl_easy_perform() failed: %s\n",
                    attempt, curl_easy_strerror(res));
            continue;
        }

        if (status_code != 200 || buf.size == 0) {
            fprintf(stderr, "Attempt %d: HTTP %ld, empty/unexpected response\n",
                    attempt, status_code);
            continue;
        }

        char error_msg[256] = "";
        json_extract_string(buf.data, "errorMsg", error_msg, sizeof(error_msg));
        if (error_msg[0] != '\0') {
            fprintf(stderr, "Attempt %d: QRNG returned error: %s\n", attempt, error_msg);
            continue;
        }

        char random_hex[8192] = "";
        char hash_out[256] = "";
        json_extract_string(buf.data, "random", random_hex, sizeof(random_hex));
        json_extract_string(buf.data, "hash", hash_out, sizeof(hash_out));

        printf("Random value : %s\n", random_hex);
        printf("Length       : %d\n", length);
        printf("Hash         : %s\n", hash_out);

        FILE *f = fopen("qrng_output.txt", "w");
        if (f) {
            fputs(random_hex, f);
            fclose(f);
        }

        succeeded = 1;
    }

    if (!succeeded) {
        fprintf(stderr, "Failed to fetch random data after %d attempts\n", MAX_RETRIES);
    }

    free(buf.data);
    curl_global_cleanup();
    return succeeded ? 0 : 1;
}
