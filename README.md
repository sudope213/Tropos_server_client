# Tropos Lite QRNG Clients

Clients for the Tropos Lite (QuNu Labs) quantum random number generator's
REST API, per the "Tropos Lite User Manual" (Section 6: REST API Output
Interface). The device exposes 4 endpoints on its Data port (default HTTPS
port 443): `randbin`, `rawbin`, `randbase64`, `randhex`, all sharing the same
request/response shape.

Request body:

```json
{
    "API_Key":   "<api key>",
    "APISalt":   "<api salt>",
    "Rand_type": 3,
    "Length":    32,
    "Hash":      "sha512(API_Key|Rand_type|Length|APISalt)"
}
```

API key/salt come from the device's Management Interface
(`https://<mgmt-ip>:8443` -> "Fetch QRNG").

## Contents

| File | Purpose |
|---|---|
| `tropos_lite_client.c` | Standalone C REST client (libcurl + OpenSSL) |
| `tropos_lite_client.py` | Standalone Python REST client |
| `tropos_qrng.h` / `tropos_qrng.c` | Shared C fetch logic, reused by the mbedTLS demo below |
| `tropos_entropy_source.h` / `tropos_entropy_source.c` | Wires the QRNG into mbedTLS as a supplementary entropy source |
| `mbedtls_server.c` / `mbedtls_client.c` | TLS demo: server fetches QRNG bytes and relays them to the client |
| `gen_certs.sh` | Generates a throwaway self-signed cert/key for the TLS demo |
| `setup_eth0.sh` | Flushes/configures `eth0` with a static IP, for wiring the device directly to a NIC |

## Standalone REST clients

```bash
# C
make tropos_lite_client
./tropos_lite_client

# Python
pip install requests
python3 tropos_lite_client.py
```

Both prompt for a byte length, print the random value/hash, and write the
hex value to `qrng_output.txt`. Edit the `API_KEY` / `API_SALT` / `QRNG_HOST`
constants at the top of each file with real values from the Management
Interface before use.

The device uses a self-signed/internal CA certificate, so TLS verification
is disabled by default in both clients (`verify_ssl=False` / `CURLOPT_SSL_VERIFYPEER 0`).
Import the device's root CA and flip that to a verified connection for
production use.

## mbedTLS TLS server/client demo

`mbedtls_server.c` and `mbedtls_client.c` show the QRNG device used two ways
at once:

1. **Entropy source** – the server registers the device as a weak,
   best-effort `mbedtls_entropy_add_source()` that supplements (not
   replaces) mbedTLS's default entropy sources when seeding CTR-DRBG for
   the TLS handshake. Registered with threshold 0, so an unreachable
   device never blocks startup — see the comment in
   `tropos_entropy_source.c` for why that matters (mbedTLS's entropy
   gather loop requires every registered source, weak or strong, to hit
   its threshold before it will return).
2. **Payload relay** – after the TLS handshake, the client requests N
   bytes; the server fetches them from the device over the REST API and
   relays them back over the already-established TLS channel.

Wire protocol after the handshake (all integers big-endian):

```
client -> server: uint32 requested_length   (1..4096)
server -> client: uint32 response_length    (0xFFFFFFFF on error)
                   followed by response_length raw bytes if not an error
```

### mbedTLS dependency

Homebrew's `mbedtls` is currently 4.x, which dropped the classic
`mbedtls_entropy_context` / `mbedtls_ctr_drbg_context` API this code uses in
favor of PSA Crypto. To keep the classic API (and match the mbedTLS version
most embedded/automotive TLS stacks still run), mbedTLS 3.6 LTS is vendored
as a git submodule under `third_party/mbedtls`.

```bash
git submodule update --init --recursive
```

### Build and run

```bash
make                      # builds tropos_lite_client, mbedtls_server, mbedtls_client
./gen_certs.sh localhost  # generates server.crt / server.key (throwaway, self-signed)

./mbedtls_server &        # listens on 0.0.0.0:4433
./mbedtls_client localhost 32   # requests 32 QRNG bytes
```

Before running, edit `g_qrng_cfg` / `g_qrng_entropy_cfg` at the top of
`mbedtls_server.c` with the real device host/API key/salt (same values used
by the standalone clients above). If the device is unreachable the server
still starts and the client will get a clean "Server reported an error"
instead of hanging.

`gen_certs.sh` produces a throwaway cert for local testing only — not for
production use.

### Cleaning up

```bash
make clean   # removes binaries, .o files, and qrng_output.txt
```

`server.crt`, `server.key`, and other generated artifacts are gitignored.
