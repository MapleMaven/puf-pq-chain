module.exports = {
    networks: {
        development: {
            host:       "127.0.0.1",
            port:       7545,       // Ganache GUI default — check top bar of Ganache
            network_id: "*",        // Accept any network id
        },
    },
    compilers: {
        solc: {
            // Ganache GUI often runs a pre-Shanghai EVM. 0.8.21 may emit
            // newer opcodes not supported there, causing "invalid opcode".
            version: "0.8.19",
            settings: {
                optimizer: {
                    enabled: true,
                    runs: 200,
                },
                evmVersion: "london",
            },
        },
    },
};
