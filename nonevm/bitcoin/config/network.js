module.exports = {
  bitcoin: {
    enable: 1,

    name: "Bitcoin Testnet4",
    reportName: "Bitcoin Testnet4",
    slug: "bitcoin",
    publicPath: "/bitcoin",

    chain: "testnet4",
    // Any remote Bitcoin-Core-compatible Testnet4 endpoint. Keep credentials
    // out of this file: set BITCOIN_RPC_URL in the deployment environment.
    rpc: process.env.BITCOIN_RPC_URL || "",
    // REST indexer used for address UTXOs, fees, and confirmations. It is
    // deliberately separate from RPC, so no local chain scan is required.
    utxoApi: process.env.BITCOIN_UTXO_API_URL || "https://blockstream.info/testnet4/api",
    symbol: "tBTC",
    explorer: "https://blockstream.info/testnet4",
    amount: "0.00001"
  }
}
