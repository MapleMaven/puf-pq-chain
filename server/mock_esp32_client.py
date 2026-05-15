from __future__ import annotations

import os

import requests
from pqcrypto.sign import ml_dsa_44


SERVER_URL = os.getenv("PHASE5_SERVER_URL", "http://127.0.0.1:5000")
DEVICE_ID = os.getenv("PHASE5_DEVICE_ID", "ESP32-MOCK-001")
DEVICE_LABEL = os.getenv("PHASE5_DEVICE_LABEL", "ESP32 Mock Device")


def _post_json(path: str, payload: dict):
    url = f"{SERVER_URL}{path}"
    try:
        return requests.post(url, json=payload, timeout=15)
    except requests.exceptions.ConnectionError as exc:
        print("[ERROR] Cannot connect to Flask server.")
        print(f"        Tried: {url}")
        print("        Start the server first:")
        print("        .\\.venv\\Scripts\\python.exe -m flask --app server.app run --debug")
        raise SystemExit(1) from exc


def main() -> None:
    try:
        health = requests.get(f"{SERVER_URL}/api/health", timeout=5)
        if health.status_code != 200:
            print(f"[ERROR] Flask server is up but unhealthy: HTTP {health.status_code}")
            raise SystemExit(1)
    except requests.exceptions.ConnectionError as exc:
        print("[ERROR] Flask server is not running on 127.0.0.1:5000")
        print("        Start it first in another terminal:")
        print("        .\\.venv\\Scripts\\python.exe -m flask --app server.app run --debug")
        raise SystemExit(1) from exc

    print("[1] Generating ML-DSA-44 keypair for mock ESP32...")
    public_key, secret_key = ml_dsa_44.generate_keypair()

    print("[2] Registering device on blockchain via Flask server...")
    register_response = _post_json(
        "/api/register-device",
        {
            "device_id": DEVICE_ID,
            "device_label": DEVICE_LABEL,
            "public_key_hex": public_key.hex(),
        },
    )
    print(register_response.status_code, register_response.text)
    register_response.raise_for_status()

    print("[3] Requesting fresh challenge from Flask server...")
    challenge_response = _post_json("/api/challenge", {"device_id": DEVICE_ID})
    print(challenge_response.status_code, challenge_response.text)
    challenge_response.raise_for_status()
    challenge = challenge_response.json()["challenge"]

    print("[4] Signing challenge like an ESP32 would do...")
    signature = ml_dsa_44.sign(secret_key, challenge.encode("utf-8"))

    print("[5] Sending signature back for verification...")
    verify_response = _post_json(
        "/api/verify",
        {
            "device_id": DEVICE_ID,
            "challenge": challenge,
            "signature_hex": signature.hex(),
        },
    )
    print(verify_response.status_code, verify_response.text)
    verify_response.raise_for_status()

    result = verify_response.json()
    print("\n[RESULT]", result["status"])


if __name__ == "__main__":
    main()
