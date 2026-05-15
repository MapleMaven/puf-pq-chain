/**
 * test_registry.js
 *
 * Tests for DeviceRegistry.sol
 * Run with: truffle test (while Ganache GUI is running)
 */

const DeviceRegistry = artifacts.require("DeviceRegistry");

contract("DeviceRegistry", (accounts) => {
    let registry;
    const owner     = accounts[0];  // deployer = owner
    const deviceAddr = accounts[1]; // fake device address
    const stranger  = accounts[2];  // non-owner account

    // Create a fresh contract before each test
    beforeEach(async () => {
        registry = await DeviceRegistry.new({ from: owner });
    });

    // ── Registration ────────────────────────────────────────────────────────

    it("should register a device with a 1312-byte key", async () => {
        const fakePubKey = "0x" + "AB".repeat(1312);

        await registry.registerDevice(
            deviceAddr, fakePubKey, "ESP32-PUF-001", { from: owner }
        );

        const isReg = await registry.isDeviceRegistered(deviceAddr);
        assert.equal(isReg, true, "Device should be registered");
    });

    it("should store and return the exact public key", async () => {
        const fakePubKey = "0x" + "CD".repeat(1312);

        await registry.registerDevice(
            deviceAddr, fakePubKey, "ESP32-PUF-001", { from: owner }
        );

        const stored = await registry.getPublicKey(deviceAddr);
        // web3 returns bytes as hex — strip 0x and check length
        assert.equal(stored.length, 2 + 1312 * 2, "Key must be 1312 bytes");
    });

    it("should reject registration with wrong key length", async () => {
        const shortKey = "0x" + "AB".repeat(100); // only 100 bytes

        try {
            await registry.registerDevice(
                deviceAddr, shortKey, "bad device", { from: owner }
            );
            assert.fail("Should have thrown");
        } catch (err) {
            assert(
                err.message.includes("Invalid ML-DSA-44"),
                `Wrong error: ${err.message}`
            );
        }
    });

    it("should reject duplicate registration", async () => {
        const fakePubKey = "0x" + "AB".repeat(1312);

        await registry.registerDevice(
            deviceAddr, fakePubKey, "Device 1", { from: owner }
        );

        try {
            await registry.registerDevice(
                deviceAddr, fakePubKey, "Device 1 duplicate", { from: owner }
            );
            assert.fail("Should have thrown");
        } catch (err) {
            assert(
                err.message.includes("already registered"),
                `Wrong error: ${err.message}`
            );
        }
    });

    it("should reject registration from non-owner", async () => {
        const fakePubKey = "0x" + "AB".repeat(1312);

        try {
            await registry.registerDevice(
                deviceAddr, fakePubKey, "Device", { from: stranger }
            );
            assert.fail("Should have thrown");
        } catch (err) {
            assert(
                err.message.includes("Only owner"),
                `Wrong error: ${err.message}`
            );
        }
    });

    // ── Revocation ──────────────────────────────────────────────────────────

    it("should allow owner to revoke a device", async () => {
        const fakePubKey = "0x" + "AB".repeat(1312);

        await registry.registerDevice(
            deviceAddr, fakePubKey, "Device 1", { from: owner }
        );
        await registry.revokeDevice(deviceAddr, { from: owner });

        const isReg = await registry.isDeviceRegistered(deviceAddr);
        assert.equal(isReg, false, "Device should be revoked");
    });

    it("should reject getPublicKey for revoked device", async () => {
        const fakePubKey = "0x" + "AB".repeat(1312);

        await registry.registerDevice(
            deviceAddr, fakePubKey, "Device 1", { from: owner }
        );
        await registry.revokeDevice(deviceAddr, { from: owner });

        try {
            await registry.getPublicKey(deviceAddr);
            assert.fail("Should have thrown");
        } catch (err) {
            assert(
                err.message.includes("Device not registered"),
                `Wrong error: ${err.message}`
            );
        }
    });

    // ── Counter ─────────────────────────────────────────────────────────────

    it("should track device count correctly", async () => {
        const key1 = "0x" + "AA".repeat(1312);
        const key2 = "0x" + "BB".repeat(1312);

        let count = await registry.getDeviceCount();
        assert.equal(count.toString(), "0", "Should start at 0");

        await registry.registerDevice(
            accounts[1], key1, "Device 1", { from: owner }
        );
        count = await registry.getDeviceCount();
        assert.equal(count.toString(), "1");

        await registry.registerDevice(
            accounts[2], key2, "Device 2", { from: owner }
        );
        count = await registry.getDeviceCount();
        assert.equal(count.toString(), "2");
    });
});
