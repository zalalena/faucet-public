module.exports = {
  movement: {
    enable: 1,

    name: "Movement Testnet",
    reportName: "MOVEMENT",
    slug: "movement",
    publicPath: "/movement",

    // Native Movement Move (Bardock) REST endpoint; this is not an EVM RPC.
    rpc: "https://testnet.movementnetwork.xyz/v1",

    fallbackRpc: [
      "https://testnet.bardock.movementnetwork.xyz/v1"
    ],

    symbol: "MOVE",
    explorer: "https://explorer.movementnetwork.xyz",
    explorerNetwork: "bardock testnet",
    chainId: 250,
    amount: "0.05"
  }
}
