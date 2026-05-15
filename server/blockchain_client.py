from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from web3 import Web3


PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONTRACT_ARTIFACT = PROJECT_ROOT / "blockchain" / "build" / "contracts" / "DeviceRegistry.json"
GANACHE_URL = os.getenv("GANACHE_URL", "http://127.0.0.1:7545")
DEVICE_REGISTRY_ADDRESS = os.getenv("DEVICE_REGISTRY_ADDRESS")


@dataclass(slots=True)
class DeviceRecord:
    device_address: str
    label: str
    registered_at: int
    is_registered: bool
    public_key_hex: str


class BlockchainClient:
    def __init__(self, rpc_url: str = GANACHE_URL, artifact_path: Path = CONTRACT_ARTIFACT) -> None:
        self.rpc_url = rpc_url
        self.artifact_path = artifact_path
        self.web3 = Web3(Web3.HTTPProvider(rpc_url))
        if not self.web3.is_connected():
            raise RuntimeError(f"Cannot connect to Ganache at {rpc_url}")

        artifact = json.loads(self.artifact_path.read_text())
        self.abi = artifact["abi"]
        networks = artifact.get("networks", {})
        if not networks:
            raise RuntimeError("DeviceRegistry contract is not deployed. Run truffle migrate first.")

        if DEVICE_REGISTRY_ADDRESS:
            self.contract_address = Web3.to_checksum_address(DEVICE_REGISTRY_ADDRESS)
        else:
            network_id = sorted(networks.keys())[-1]
            self.contract_address = Web3.to_checksum_address(networks[network_id]["address"])
        self.contract = self.web3.eth.contract(address=self.contract_address, abi=self.abi)

    @property
    def owner_account(self) -> str:
        return self.web3.eth.accounts[0]

    def derive_device_address(self, device_id: str) -> str:
        digest = self.web3.keccak(text=device_id)
        return Web3.to_checksum_address(digest[-20:].hex())

    def is_registered(self, device_address: str) -> bool:
        checksum = Web3.to_checksum_address(device_address)
        return bool(self.contract.functions.isDeviceRegistered(checksum).call())

    def register_device(self, device_address: str, public_key_bytes: bytes, label: str) -> dict[str, Any]:
        checksum = Web3.to_checksum_address(device_address)
        tx_hash = self.contract.functions.registerDevice(
            checksum,
            public_key_bytes,
            label,
        ).transact({"from": self.owner_account})
        receipt = self.web3.eth.wait_for_transaction_receipt(tx_hash)
        return {
            "tx_hash": receipt["transactionHash"].hex(),
            "block_number": receipt["blockNumber"],
            "gas_used": receipt["gasUsed"],
        }

    def revoke_device(self, device_address: str) -> dict[str, Any]:
        checksum = Web3.to_checksum_address(device_address)
        tx_hash = self.contract.functions.revokeDevice(checksum).transact({"from": self.owner_account})
        receipt = self.web3.eth.wait_for_transaction_receipt(tx_hash)
        return {
            "tx_hash": receipt["transactionHash"].hex(),
            "block_number": receipt["blockNumber"],
            "gas_used": receipt["gasUsed"],
        }

    def get_public_key(self, device_address: str) -> bytes:
        checksum = Web3.to_checksum_address(device_address)
        return bytes(self.contract.functions.getPublicKey(checksum).call())

    def get_device_count(self) -> int:
        return int(self.contract.functions.getDeviceCount().call())

    def get_device_record(self, device_address: str) -> DeviceRecord:
        checksum = Web3.to_checksum_address(device_address)
        public_key, registered_at, is_registered, label = self.contract.functions.devices(checksum).call()
        return DeviceRecord(
            device_address=checksum,
            label=label,
            registered_at=int(registered_at),
            is_registered=bool(is_registered),
            public_key_hex=bytes(public_key).hex(),
        )

    def list_devices(self) -> list[DeviceRecord]:
        devices: list[DeviceRecord] = []
        for index in range(self.get_device_count()):
            device_address = self.contract.functions.deviceList(index).call()
            devices.append(self.get_device_record(device_address))
        return devices

    def chain_summary(self) -> dict[str, Any]:
        return {
            "rpc_url": self.rpc_url,
            "chain_id": self.web3.eth.chain_id,
            "block_number": self.web3.eth.block_number,
            "contract_address": self.contract_address,
            "owner_account": self.owner_account,
        }
