// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * DeviceRegistry.sol
 *
 * Stores ESP32 ML-DSA-44 public keys on-chain.
 *
 * Each physical ESP32 device is identified by an Ethereum address.
 * Its 1312-byte ML-DSA-44 public key (derived from SRAM PUF) is stored
 * immutably on the blockchain. Any verifier can fetch the key and verify
 * a Dilithium signature without trusting any central server.
 *
 * Why blockchain instead of a database?
 *   - Tamper-proof: no one can silently swap a device's public key
 *   - Auditable: every registration and revocation is a public transaction
 *   - Decentralised: no single server can be compromised or go down
 */
contract DeviceRegistry {

    address public owner;

    struct Device {
        bytes   publicKey;       // ML-DSA-44 public key — always 1312 bytes
        uint256 registeredAt;    // Unix timestamp of registration
        bool    isRegistered;    // false = device revoked or never registered
        string  deviceInfo;      // human-readable label e.g. "ESP32-PUF-001"
    }

    // deviceId (an Ethereum address used as a unique device handle) → Device
    mapping(address => Device) public devices;

    // Ordered list of all device addresses ever registered
    address[] public deviceList;

    event DeviceRegistered(address indexed deviceId, uint256 timestamp);
    event DeviceRevoked(address indexed deviceId, uint256 timestamp);

    modifier onlyOwner() {
        require(msg.sender == owner, "Only owner can call this");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /**
     * registerDevice
     *
     * Called once per physical device during provisioning.
     * The Flask server calls this after the ESP32 sends its public key
     * on first boot.
     *
     * @param deviceId  Ethereum address used as the device's unique ID
     * @param pubKey    The 1312-byte ML-DSA-44 public key from the PUF
     * @param info      Human-readable label for the device
     */
    function registerDevice(
        address deviceId,
        bytes memory pubKey,
        string memory info
    ) public onlyOwner {
        require(!devices[deviceId].isRegistered, "Device already registered");
        require(pubKey.length == 1312, "Invalid ML-DSA-44 public key length");

        devices[deviceId] = Device({
            publicKey:    pubKey,
            registeredAt: block.timestamp,
            isRegistered: true,
            deviceInfo:   info
        });

        deviceList.push(deviceId);
        emit DeviceRegistered(deviceId, block.timestamp);
    }

    /**
     * getPublicKey
     *
     * Called by the Flask server during authentication.
     * Returns the stored ML-DSA-44 public key for a device so the
     * server can verify the Dilithium signature.
     *
     * @param deviceId  The device's Ethereum address
     * @return          The 1312-byte ML-DSA-44 public key
     */
    function getPublicKey(address deviceId) public view returns (bytes memory) {
        require(devices[deviceId].isRegistered, "Device not registered");
        return devices[deviceId].publicKey;
    }

    /**
     * isDeviceRegistered
     *
     * Quick check used by the server before attempting verification.
     *
     * @param deviceId  The device's Ethereum address
     * @return          true if the device is registered and not revoked
     */
    function isDeviceRegistered(address deviceId) public view returns (bool) {
        return devices[deviceId].isRegistered;
    }

    /**
     * revokeDevice
     *
     * Marks a device as no longer trusted (e.g. lost or compromised).
     * The public key is kept on-chain for audit purposes, but
     * isDeviceRegistered will return false.
     *
     * @param deviceId  The device to revoke
     */
    function revokeDevice(address deviceId) public onlyOwner {
        require(devices[deviceId].isRegistered, "Device not registered");
        devices[deviceId].isRegistered = false;
        emit DeviceRevoked(deviceId, block.timestamp);
    }

    /**
     * getDeviceCount — returns number of devices ever registered (incl. revoked)
     */
    function getDeviceCount() public view returns (uint256) {
        return deviceList.length;
    }
}
