# Architecture: mbedTLS Server/Client with Tropos Lite QRNG

How the mbedTLS TLS server/client demo is built on top of the existing
Tropos Lite QRNG REST clients, why it's structured this way, and the bugs
that came up getting it working end-to-end.

## Goal

Relay quantum-random bytes from a Tropos Lite (QuNu Labs) hardware QRNG to
a TLS client, and additionally use the same device as a supplementary
entropy source when the server seeds its own TLS RNG.

## Component overview

```mermaid
graph TB
    subgraph Existing["Existing (pre-existing REST clients)"]
        PYC[tropos_lite_client.py]
        CC[tropos_lite_client.c]
    end

    subgraph Shared["Shared module (factored out for reuse)"]
        QH[tropos_qrng.h / .c<br/>REST fetch, hash, hex-decode]
    end

    subgraph MbedtlsLayer["mbedTLS integration"]
        ES[tropos_entropy_source.h / .c<br/>mbedtls_entropy_add_source callback]
        SRV[mbedtls_server.c<br/>TLS server]
        CLI[mbedtls_client.c<br/>TLS client]
    end

    subgraph Vendor["Vendored dependency"]
        MB[third_party/mbedtls<br/>git submodule, v3.6.7 LTS]
    end

    Device[(Tropos Lite QRNG device<br/>REST API :443)]

    PYC --> Device
    CC --> Device
    QH --> Device
    ES --> QH
    SRV --> QH
    SRV --> ES
    SRV -.links against.-> MB
    CLI -.links against.-> MB
    CLI <-->|TLS 1.2/1.3| SRV
```

`tropos_qrng.c` was pulled out of the original `tropos_lite_client.c` so
the fetch/hash/retry logic has exactly one implementation, reused by the
standalone C client, the entropy source, and the relay path in the server.

## Two uses of the same device

The server touches the Tropos device for two independent purposes, each
with its own config struct (`g_qrng_cfg` for the relay, `g_qrng_entropy_cfg`
for entropy) because they need different timeout/retry behavior — see
"Bugs found" below.

```mermaid
graph LR
    D[(Tropos QRNG device)]
    D -->|"1. supplementary entropy<br/>(best-effort, threshold=0)"| ENT[mbedtls_entropy_context]
    ENT --> DRBG[mbedtls_ctr_drbg_context]
    DRBG --> HS[TLS handshake<br/>key exchange / session keys]

    D -->|"2. payload relay<br/>(on client request)"| REL[handle_client]
    REL -->|over the already-established<br/>TLS channel| Client
```

Path 1 only strengthens the RNG that seeds the handshake; it never carries
application data. Path 2 is the actual payload the client asked for, sent
after the handshake completes.

## End-to-end sequence

```mermaid
sequenceDiagram
    participant C as mbedtls_client
    participant S as mbedtls_server
    participant E as entropy/CTR-DRBG
    participant D as Tropos Lite device

    Note over S,E: Startup (once)
    S->>E: mbedtls_entropy_add_source(tropos_entropy_poll, threshold=0)
    S->>D: POST /api/v1/randhex (short timeout, 1 retry)
    D-->>S: hex bytes (or timeout/error - non-fatal)
    S->>E: mbedtls_ctr_drbg_seed()
    S->>S: bind 0.0.0.0:4433, mbedtls_ssl_setup()

    Note over C,S: Per connection
    C->>S: TCP connect
    C<<->>S: TLS handshake (cert verify, hostname check)
    C->>S: uint32 requested_length (big-endian)
    S->>D: POST /api/v1/randhex {Length: requested_length*2, Hash: sha512(...)}
    D-->>S: {"random": "<hex, requested_length*2 chars>", "length": ..., "hash": ...}
    S->>S: hex-decode into requested_length bytes
    S->>C: uint32 response_length + raw bytes (or 0xFFFFFFFF on error)
    C->>C: print hex, write qrng_output.txt
    C->>S: close_notify
```

## Wire protocol (post-handshake)

All integers big-endian, over the TLS channel:

```
client -> server: uint32 requested_length     (1..4096)
server -> client: uint32 response_length      (0xFFFFFFFF on error)
                   [response_length raw bytes if not an error]
```

## Key design decisions

**Vendored mbedTLS 3.6 LTS instead of Homebrew's mbedTLS 4.x.**
Homebrew only ships 4.x, which removed the classic
`mbedtls_entropy_context` / `mbedtls_ctr_drbg_context` API in favor of PSA
Crypto. That API shape matches almost every mbedTLS tutorial and most
current embedded/automotive TLS stacks, so mbedTLS 3.6.7 is vendored as a
git submodule under `third_party/mbedtls` and built with its own
`Makefile` (`make -C third_party/mbedtls lib`) rather than depending on
whatever mbedTLS version Homebrew happens to carry.

**Entropy source registered with threshold 0.** `mbedtls_entropy_func()`
loops (up to 256 times) until *every* registered source — weak or
strong — has delivered at least its `threshold` bytes; "weak" only
affects how the byte is weighted, not whether it's required. A nonzero
threshold on a source that depends on a network device would mean an
unreachable device stalls every TLS handshake seed for minutes (256
retries x whatever the per-call timeout is). Threshold 0 means the
source's requirement is trivially satisfied from the start, so it only
ever contributes opportunistically.

**Separate timeout/retry settings for entropy vs. relay.** The entropy
source (`g_qrng_entropy_cfg`) uses a short timeout (2s) and a single
attempt, because it runs once at startup and shouldn't hold up the server
coming up. The relay path (`g_qrng_cfg`) uses the original 10s x 3
retries, because it's a foreground fetch explicitly requested by a
connected client, where waiting a bit is an acceptable tradeoff for a
successful response.

## Bugs found while getting this working

1. **Startup blocked for minutes.** First test run: entropy source
   registered with threshold 32, device unreachable → each poll returned
   0 bytes → `mbedtls_entropy_func`'s gather loop never saw
   `thresholds_reached`, so it retried up to 256 times. Fixed by using
   threshold 0 (see above).

2. **`Length` field is hex characters, not bytes.** The server fetch kept
   failing even once the entropy blocking issue was fixed and the device
   was reachable. Added logging of the raw curl error/HTTP status/response
   body to `tropos_qrng.c`, which showed `"random"` fields coming back at
   half the expected hex-character count. Cross-checked against the
   already-working `tropos_lite_client.py` (via a scratch venv, without
   modifying the real client) with `length=10`: the response's own
   `"length"` field echoed back `10`, and `"random"` was a 10-character
   string — 5 bytes, not 10. So the device's `Length` request parameter
   counts output hex characters, not bytes. Fixed by requesting
   `Length = N*2` (and hashing over that same doubled value, since the
   hash must match whatever `Length` is actually sent) to get `N` bytes
   back. Verified with both 16- and 32-byte requests end-to-end.

## File map

| File | Role |
|---|---|
| `tropos_qrng.h` / `.c` | Shared REST fetch: builds the request, computes the SHA-512 hash, parses the response, hex-decodes into raw bytes. Configurable timeout/retries. |
| `tropos_entropy_source.h` / `.c` | Thin adapter: wraps `tropos_qrng_fetch` in the `mbedtls_entropy_f_source_ptr` signature and registers it via `mbedtls_entropy_add_source`. |
| `mbedtls_server.c` | Seeds CTR-DRBG (default sources + Tropos), loads `server.crt`/`server.key`, accepts TLS connections, relays QRNG bytes per the wire protocol above. |
| `mbedtls_client.c` | Connects, verifies the server cert against `server.crt` as trust anchor, requests N bytes, prints/saves the result. |
| `gen_certs.sh` | Throwaway self-signed cert/key for the demo. |
| `third_party/mbedtls` | Vendored mbedTLS 3.6.7 LTS (git submodule). |
