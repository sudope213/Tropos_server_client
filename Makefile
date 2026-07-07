CC       ?= cc
CFLAGS   += -Wall -Wextra -std=c11
MBEDTLS_DIR := third_party/mbedtls

OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
OPENSSL_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null)
CURL_CFLAGS    := $(shell pkg-config --cflags libcurl 2>/dev/null)
CURL_LIBS      := $(shell pkg-config --libs libcurl 2>/dev/null || echo -lcurl)

MBEDTLS_CFLAGS := -I$(MBEDTLS_DIR)/include
MBEDTLS_LIBS   := -L$(MBEDTLS_DIR)/library -lmbedtls -lmbedx509 -lmbedcrypto

QRNG_OBJS := tropos_qrng.o

.PHONY: all clean mbedtls-lib

all: tropos_lite_client mbedtls_server mbedtls_client

# Vendored mbedTLS 3.6 LTS static libs (classic entropy/ctr_drbg API).
mbedtls-lib:
	$(MAKE) -C $(MBEDTLS_DIR) lib

tropos_lite_client: tropos_lite_client.c
	$(CC) $(CFLAGS) $(CURL_CFLAGS) $(OPENSSL_CFLAGS) $< -o $@ $(CURL_LIBS) $(OPENSSL_LIBS)

tropos_qrng.o: tropos_qrng.c tropos_qrng.h
	$(CC) $(CFLAGS) $(CURL_CFLAGS) $(OPENSSL_CFLAGS) -c $< -o $@

tropos_entropy_source.o: tropos_entropy_source.c tropos_entropy_source.h tropos_qrng.h
	$(CC) $(CFLAGS) $(MBEDTLS_CFLAGS) -c $< -o $@

mbedtls_server.o: mbedtls_server.c tropos_qrng.h tropos_entropy_source.h
	$(CC) $(CFLAGS) $(MBEDTLS_CFLAGS) -c $< -o $@

mbedtls_client.o: mbedtls_client.c
	$(CC) $(CFLAGS) $(MBEDTLS_CFLAGS) -c $< -o $@

mbedtls_server: mbedtls-lib mbedtls_server.o tropos_entropy_source.o $(QRNG_OBJS)
	$(CC) $(CFLAGS) mbedtls_server.o tropos_entropy_source.o $(QRNG_OBJS) -o $@ \
		$(MBEDTLS_LIBS) $(CURL_LIBS) $(OPENSSL_LIBS)

mbedtls_client: mbedtls-lib mbedtls_client.o
	$(CC) $(CFLAGS) mbedtls_client.o -o $@ $(MBEDTLS_LIBS)

clean:
	rm -f tropos_lite_client mbedtls_server mbedtls_client *.o qrng_output.txt
