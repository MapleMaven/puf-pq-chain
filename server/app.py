from __future__ import annotations

import secrets
import time
from dataclasses import asdict, dataclass
from typing import Any

from flask import Flask, jsonify, render_template, request
from pqcrypto.sign import ml_dsa_44

from server.blockchain_client import BlockchainClient


CHALLENGE_TTL_SECONDS = 180
PUBLIC_KEY_SIZE = 1312
SIGNATURE_SIZE = 2420


@dataclass(slots=True)
class ChallengeRecord:
    challenge: str
    issued_at: int
    expires_at: int


app = Flask(__name__)
blockchain = BlockchainClient()
pending_challenges: dict[str, ChallengeRecord] = {}
last_verification: dict[str, Any] | None = None


def _json_error(message: str, status: int = 400):
    return jsonify({"ok": False, "error": message}), status


def _cleanup_expired_challenges() -> None:
    now = int(time.time())
    expired = [device_id for device_id, record in pending_challenges.items() if record.expires_at <= now]
    for device_id in expired:
        pending_challenges.pop(device_id, None)


def _normalise_hex(raw_hex: str) -> str:
    return raw_hex.strip().replace(" ", "").removeprefix("0x")


def _build_challenge(device_id: str) -> str:
    now = int(time.time())
    nonce = secrets.token_hex(16)
    return f"ESP32-AUTH|{device_id}|{now}|{nonce}"


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/health")
def health():
    _cleanup_expired_challenges()
    return jsonify({
        "ok": True,
        "service": "phase5-flask-server",
        "blockchain": blockchain.chain_summary(),
        "registered_devices": blockchain.get_device_count(),
        "pending_challenges": len(pending_challenges),
    })


@app.get("/api/devices")
def list_devices():
    devices = [asdict(device) for device in blockchain.list_devices()]
    for device in devices:
        device["public_key_preview"] = device["public_key_hex"][:32]
        device.pop("public_key_hex", None)
    return jsonify({"ok": True, "devices": devices})


@app.post("/api/register-device")
def register_device():
    payload = request.get_json(silent=True) or {}
    device_id = (payload.get("device_id") or "ESP32-PUF-WROOM-001").strip()
    device_label = (payload.get("device_label") or device_id).strip()
    public_key_hex = _normalise_hex(payload.get("public_key_hex") or "")
    force_update = bool(payload.get("force_update", False))

    if not device_id:
        return _json_error("device_id is required")
    if not public_key_hex:
        return _json_error("public_key_hex is required")

    try:
        public_key_bytes = bytes.fromhex(public_key_hex)
    except ValueError:
        return _json_error("public_key_hex is not valid hex")

    if len(public_key_bytes) != PUBLIC_KEY_SIZE:
        return _json_error(f"public_key_hex must decode to {PUBLIC_KEY_SIZE} bytes")

    device_address = blockchain.derive_device_address(device_id)
    if blockchain.is_registered(device_address):
        record = blockchain.get_device_record(device_address)

        # If device is already enrolled with the same key, return success idempotently.
        if record.public_key_hex.lower() == public_key_hex.lower():
            return jsonify({
                "ok": True,
                "message": "Device already registered",
                "device_id": device_id,
                "device_address": device_address,
                "record": asdict(record),
            })

        # Key mismatch for same device_id: optionally rotate registration on-chain.
        if not force_update:
            return _json_error(
                "Device is registered with a different public key. "
                "Send force_update=true to rotate the key.",
                409,
            )

        revoke_receipt = blockchain.revoke_device(device_address)
        register_receipt = blockchain.register_device(device_address, public_key_bytes, device_label)
        record = blockchain.get_device_record(device_address)
        return jsonify({
            "ok": True,
            "message": "Device key updated",
            "device_id": device_id,
            "device_address": device_address,
            "revoke_receipt": revoke_receipt,
            "receipt": register_receipt,
            "record": asdict(record),
        })

    receipt = blockchain.register_device(device_address, public_key_bytes, device_label)
    record = blockchain.get_device_record(device_address)
    return jsonify({
        "ok": True,
        "message": "Device registered successfully",
        "device_id": device_id,
        "device_address": device_address,
        "receipt": receipt,
        "record": asdict(record),
    })


@app.post("/api/challenge")
def issue_challenge():
    payload = request.get_json(silent=True) or {}
    device_id = (payload.get("device_id") or "").strip()
    if not device_id:
        return _json_error("device_id is required")

    device_address = blockchain.derive_device_address(device_id)
    if not blockchain.is_registered(device_address):
        return _json_error("Device is not registered on the blockchain", 404)

    now = int(time.time())
    challenge = _build_challenge(device_id)
    pending_challenges[device_id] = ChallengeRecord(
        challenge=challenge,
        issued_at=now,
        expires_at=now + CHALLENGE_TTL_SECONDS,
    )
    return jsonify({
        "ok": True,
        "device_id": device_id,
        "device_address": device_address,
        "challenge": challenge,
        "issued_at": now,
        "expires_at": now + CHALLENGE_TTL_SECONDS,
    })


@app.post("/api/revoke-device")
def revoke_device():
    payload = request.get_json(silent=True) or {}
    device_id = (payload.get("device_id") or "").strip()
    device_address = (payload.get("device_address") or "").strip()

    if not device_id and not device_address:
        return _json_error("device_id or device_address is required")

    if device_id:
        device_address = blockchain.derive_device_address(device_id)
    else:
        try:
            device_address = blockchain.web3.to_checksum_address(device_address)
        except ValueError:
            return _json_error("device_address is not a valid Ethereum address")

    if not blockchain.is_registered(device_address):
        return _json_error("Device is not registered on the blockchain", 404)

    receipt = blockchain.revoke_device(device_address)
    record = blockchain.get_device_record(device_address)

    # Remove pending challenge entries for this device if present.
    if device_id:
        pending_challenges.pop(device_id, None)
    else:
        # Fallback: derive ID candidate matches if dashboard initiated by address.
        for key_device_id in list(pending_challenges.keys()):
            if blockchain.derive_device_address(key_device_id) == device_address:
                pending_challenges.pop(key_device_id, None)

    return jsonify({
        "ok": True,
        "message": "Device revoked successfully",
        "device_id": device_id or None,
        "device_address": device_address,
        "receipt": receipt,
        "record": asdict(record),
    })


@app.post("/api/verify")
def verify_signature():
    global last_verification

    _cleanup_expired_challenges()
    payload = request.get_json(silent=True) or {}
    device_id = (payload.get("device_id") or "").strip()
    challenge = payload.get("challenge") or ""
    signature_hex = _normalise_hex(payload.get("signature_hex") or "")

    if not device_id:
        return _json_error("device_id is required")
    if not challenge:
        return _json_error("challenge is required")
    if not signature_hex:
        return _json_error("signature_hex is required")

    challenge_record = pending_challenges.get(device_id)
    if not challenge_record:
        return _json_error("No active challenge for this device", 404)
    if challenge_record.challenge != challenge:
        return _json_error("Challenge does not match the active server challenge")

    try:
        signature_bytes = bytes.fromhex(signature_hex)
    except ValueError:
        return _json_error("signature_hex is not valid hex")

    if len(signature_bytes) != SIGNATURE_SIZE:
        return _json_error(f"signature_hex must decode to {SIGNATURE_SIZE} bytes")

    device_address = blockchain.derive_device_address(device_id)
    if not blockchain.is_registered(device_address):
        return _json_error("Device is not registered on the blockchain", 404)

    public_key = blockchain.get_public_key(device_address)
    verified = bool(ml_dsa_44.verify(public_key, challenge.encode("utf-8"), signature_bytes))

    last_verification = {
        "device_id": device_id,
        "device_address": device_address,
        "challenge": challenge,
        "verified": verified,
        "timestamp": int(time.time()),
        "public_key_preview": public_key[:16].hex(),
        "signature_preview": signature_bytes[:16].hex(),
    }

    if verified:
        pending_challenges.pop(device_id, None)

    return jsonify({
        "ok": True,
        "verified": verified,
        "status": "ACCESS GRANTED" if verified else "ACCESS DENIED",
        "device_id": device_id,
        "device_address": device_address,
        "last_verification": last_verification,
    })


@app.get("/api/dashboard-state")
def dashboard_state():
    _cleanup_expired_challenges()
    challenges = {
        device_id: asdict(record)
        for device_id, record in pending_challenges.items()
    }
    devices = [asdict(device) for device in blockchain.list_devices()]
    for device in devices:
        device["public_key_preview"] = device["public_key_hex"][:32]
        device.pop("public_key_hex", None)
    return jsonify({
        "ok": True,
        "blockchain": blockchain.chain_summary(),
        "devices": devices,
        "pending_challenges": challenges,
        "last_verification": last_verification,
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
