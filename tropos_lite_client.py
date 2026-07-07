"""
Tropos Lite (QuNu Labs) - REST API client for fetching quantum random numbers.

Based on the "Tropos Lite User Manual" (Section 6: REST API Output Interface).

The device exposes 4 endpoints on its Data port (default HTTPS port 443),
all using the same request/response schema:

    POST /api/v1/randbin      -> random binary
    POST /api/v1/rawbin       -> raw binary
    POST /api/v1/randbase64   -> random value, base64 encoded
    POST /api/v1/randhex      -> random value, hex encoded

Request body (JSON):
    {
        "API_Key":  <string>,   API key shown in Management UI -> "Fetch QRNG"
        "APISalt":  <string>,   API salt shown in Management UI -> "Fetch QRNG"
        "Rand_type": <int>,     numeric type code for the random value
        "Length":   <int>,      number of bytes requested
        "Hash":     <string>    sha512("API_Key|Rand_type|Length|APISalt")
    }

Response body (JSON):
    {
        "errorMsg": <string>,
        "random":   <string>,
        "length":   <int>,
        "hash":     <string>
    }

The device uses a self-signed / internal CA certificate, so TLS verification
is disabled by default here (mirrors the manual's own example). If you've
imported the Tropos-Lite root CA (see manual Section 5), pass verify_ssl=True
and cert_path=<path to Tropos-Lite-rootCA.pem> for a properly verified
connection instead.
"""

import hashlib
import json
import urllib3
import requests

# Suppress the InsecureRequestWarning that comes from verify=False.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class ToposLiteClient:
    ENDPOINTS = {
        "bin": "randbin",
        "raw": "rawbin",
        "base64": "randbase64",
        "hex": "randhex",
    }

    def __init__(self, host, api_key, api_salt, port=443,
                 verify_ssl=False, cert_path=None, timeout=10):
        """
        host:      IP/hostname of the Tropos Lite Data port (e.g. "192.168.11.29")
        api_key:   API_Key from Management Interface -> "Fetch QRNG"
        api_salt:  APISalt from Management Interface -> "Fetch QRNG"
        port:      HTTPS port (default 443, per manual)
        verify_ssl: True to verify TLS using cert_path
        cert_path: path to Tropos-Lite-rootCA.pem (required if verify_ssl=True)
        """
        self.base_url = f"https://{host}:{port}/api/v1"
        self.api_key = api_key
        self.api_salt = api_salt
        self.timeout = timeout
        self.verify = cert_path if (verify_ssl and cert_path) else verify_ssl

    def _compute_hash(self, rand_type: int, length: int) -> str:
        """hash = sha512(API_Key|Rand_type|Length|APISalt)"""
        payload = f"{self.api_key}|{rand_type}|{length}|{self.api_salt}"
        return hashlib.sha512(payload.encode()).hexdigest()

    def fetch(self, output="hex", rand_type=3, length=32, retries=3):
        """
        Fetch a quantum random value from the QRNG.

        output:    one of "bin", "raw", "base64", "hex" (selects the endpoint)
        rand_type: numeric type code expected by the device (see device docs;
                   the manual's example pseudo-code uses 3)
        length:    number of random bytes to request
        retries:   number of attempts before giving up

        Returns the parsed JSON response (dict) on success.
        Raises RuntimeError on failure.
        """
        if output not in self.ENDPOINTS:
            raise ValueError(f"output must be one of {list(self.ENDPOINTS)}")

        url = f"{self.base_url}/{self.ENDPOINTS[output]}"
        body = {
            "API_Key": self.api_key,
            "APISalt": self.api_salt,
            "Rand_type": int(rand_type),
            "Length": int(length),
        }
        body["Hash"] = self._compute_hash(rand_type, length)

        last_error = None
        for attempt in range(1, retries + 1):
            try:
                resp = requests.post(
                    url,
                    data=json.dumps(body),
                    headers={"Content-Type": "application/json"},
                    verify=self.verify,
                    timeout=self.timeout,
                )
                resp.raise_for_status()
                data = resp.json()

                if data.get("errorMsg"):
                    raise RuntimeError(f"QRNG returned error: {data['errorMsg']}")

                return data

            except (requests.RequestException, ValueError) as exc:
                last_error = exc

        raise RuntimeError(
            f"Failed to fetch random data after {retries} attempts: {last_error}"
        )


if __name__ == "__main__":
    # Example usage - replace with real values from the Management Interface
    # (https://<mgmt-ip>:8443 -> "Fetch QRNG").
    client = ToposLiteClient(
        host="172.168.1.10",          # Data port IP
        api_key="a3cbe686-0849-5050-2975-84d5353b33d0",
        api_salt="$2a$04$vfRAT1K.g2Foq7G7PB9Ocu6zuClUC/wKfOrCZlQ1Y6O3s3OrfleLa",
    )

    length = int(input("Enter number of random bytes to request: "))
    result = client.fetch(output="hex", rand_type=3, length=length)

    print(f"Random value : {result['random']}")
    print(f"Length       : {result['length']}")
    print(f"Hash         : {result['hash']}")

    with open("qrng_output.txt", "w") as f:
        f.write(result["random"])
