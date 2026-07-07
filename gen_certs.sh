#!/bin/bash
# Generates a throwaway self-signed cert/key pair for the mbedTLS demo
# server (mbedtls_server.c / mbedtls_client.c). Not for production use.
set -euo pipefail

CN="${1:-localhost}"
DAYS="${2:-365}"

openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout server.key -out server.crt \
    -days "$DAYS" -subj "/CN=$CN"

echo "Generated server.crt / server.key for CN=$CN, valid $DAYS days."
